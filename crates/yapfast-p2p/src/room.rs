//! Per-call P2P room coordinator running inside the main Yapfast voice call:
//! - Tracks which fork peers in the same voice channel are P2P screen-sharing
//!   or P2P filming their camera (without touching Discord's servers).
//! - Broadcasts this user's camera directly over E2EE P2P (Direct UDP or Relay)
//!   to every peer whose tile is showing it.
//! - Receives remote fork peers' cameras and feeds them straight into Yapfast's
//!   existing camera decoding thread.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as channel,
    },
    time::{Duration, Instant},
};

use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    config::P2pConfig,
    crypto::{EphemeralKeypair, HEADER_LEN, SessionCipher, Side, decode_header},
    identity::{Identity, hex_decode_fixed, hex_encode},
    packet::{
        ControlPacket, FragmentHistory, FrameReassembler, KIND_CONTROL, KIND_VIDEO_FRAG,
        decode_video_frag, encode_whole_video_frame, fragment_video,
    },
    protocol::{
        ClientRole, EncodedFrame, MediaKind, ReceivedCameraFrame, RoomPeer, RoomSnapshot,
        SignalingMsg, VideoCodec, WATCH_ACC_DOMAIN, WATCH_REQ_DOMAIN, watch_accept_transcript,
        watch_request_transcript,
    },
    screen::{P2pShareSession, P2pWatchSession},
    signaling::{SignalingEvent, SignalingSession},
    transport::{PeerLink, bind_udp_and_discover, parse_candidates},
};

const PLI_THROTTLE: Duration = Duration::from_millis(450);

/// Handle for pushing encoded local camera frames into the P2P room broadcaster.
#[derive(Clone)]
pub struct P2pCameraSender {
    frames: mpsc::Sender<EncodedFrame>,
    keyframe: Arc<AtomicBool>,
}

impl P2pCameraSender {
    /// Queues a frame; if the room's queue is full, drops it and asks for a keyframe.
    pub fn send(&self, frame: EncodedFrame) {
        if self.frames.try_send(frame).is_err() {
            self.keyframe.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the next camera frame should be a keyframe.
    pub fn take_keyframe_request(&self) -> bool {
        self.keyframe.swap(false, Ordering::Relaxed)
    }
}

enum RoomCmd {
    StartCamera {
        frames: mpsc::Receiver<EncodedFrame>,
        keyframe: Arc<AtomicBool>,
    },
    StopCamera,
    WantCameras(Vec<u64>),
}

/// Active P2P room handle owned by a Discord voice call.
/// Dropping it cleanly stops P2P camera sessions and closes signaling.
pub struct P2pRoom {
    config: P2pConfig,
    channel_id: String,
    user_id: String,
    identity_path: Option<PathBuf>,
    snapshots: watch::Receiver<RoomSnapshot>,
    cmds: mpsc::UnboundedSender<RoomCmd>,
    camera_frames: Option<channel::Receiver<ReceivedCameraFrame>>,
    _stop: oneshot::Sender<()>,
}

impl P2pRoom {
    /// Spawns a background room task on the current Tokio runtime.
    /// Reconnects automatically if signaling is temporarily unreachable so it
    /// never disrupts the Discord voice call.
    pub fn connect(
        config: P2pConfig,
        channel_id: String,
        user_id: String,
        identity_path: Option<PathBuf>,
    ) -> Self {
        let (snap_tx, snap_rx) = watch::channel(RoomSnapshot::default());
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (cam_tx, cam_rx) = channel::sync_channel(16);
        let (stop_tx, stop_rx) = oneshot::channel();

        let task_cfg = config.clone();
        let task_channel = channel_id.clone();
        let task_user = user_id.clone();
        let task_id_path = identity_path.clone();

        tokio::spawn(async move {
            run_room_loop(
                task_cfg,
                task_channel,
                task_user,
                task_id_path,
                snap_tx,
                cmd_rx,
                cam_tx,
                stop_rx,
            )
            .await;
        });

        Self {
            config,
            channel_id,
            user_id,
            identity_path,
            snapshots: snap_rx,
            cmds: cmd_tx,
            camera_frames: Some(cam_rx),
            _stop: stop_tx,
        }
    }

    pub fn config(&self) -> &P2pConfig {
        &self.config
    }

    pub fn snapshots(&self) -> watch::Receiver<RoomSnapshot> {
        self.snapshots.clone()
    }

    pub fn snapshot(&self) -> RoomSnapshot {
        self.snapshots.borrow().clone()
    }

    pub fn is_streaming(&self, user_id: &str) -> bool {
        self.snapshots
            .borrow()
            .peers
            .iter()
            .any(|p| p.user_id == user_id && p.streaming)
    }

    pub fn is_filming(&self, user_id: &str) -> bool {
        self.snapshots
            .borrow()
            .peers
            .iter()
            .any(|p| p.user_id == user_id && p.filming)
    }

    pub fn filming_users(&self) -> Vec<u64> {
        self.snapshots
            .borrow()
            .peers
            .iter()
            .filter(|p| p.filming && p.user_id != self.user_id)
            .filter_map(|p| p.user_id.parse().ok())
            .collect()
    }

    pub fn viewers_of(&self, streamer_user_id: &str) -> Vec<String> {
        self.snapshots
            .borrow()
            .viewers
            .get(streamer_user_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Starts broadcasting this user's camera over P2P (zero Discord traffic).
    pub fn start_camera(&self) -> P2pCameraSender {
        let (tx, rx) = mpsc::channel(4);
        let keyframe = Arc::new(AtomicBool::new(true));
        let _ = self.cmds.send(RoomCmd::StartCamera {
            frames: rx,
            keyframe: keyframe.clone(),
        });
        P2pCameraSender {
            frames: tx,
            keyframe,
        }
    }

    /// Stops broadcasting this user's camera over P2P.
    pub fn stop_camera(&self) {
        let _ = self.cmds.send(RoomCmd::StopCamera);
    }

    /// Updates which remote users' P2P cameras are currently visible on screen.
    pub fn want_cameras(&self, users: Vec<u64>) {
        let _ = self.cmds.send(RoomCmd::WantCameras(users));
    }

    /// Takes the receiver of decoded-ready remote P2P camera frames.
    pub fn take_camera_frames(&mut self) -> Option<channel::Receiver<ReceivedCameraFrame>> {
        self.camera_frames.take()
    }

    /// Builds a serializable session descriptor for the `--stream-worker` share job.
    pub fn share_session(&self) -> P2pShareSession {
        P2pShareSession {
            config: self.config.clone(),
            channel_id: self.channel_id.clone(),
            user_id: self.user_id.clone(),
            identity_path: self.identity_path.clone(),
        }
    }

    /// Builds a serializable session descriptor for the `--stream-worker` watch job.
    pub fn watch_session(&self, streamer_user_id: String) -> P2pWatchSession {
        P2pWatchSession {
            config: self.config.clone(),
            channel_id: self.channel_id.clone(),
            user_id: self.user_id.clone(),
            streamer_user_id,
            identity_path: self.identity_path.clone(),
        }
    }
}

struct PendingCamWatch {
    target_user: String,
    target_uid: u64,
    session_id: u64,
    eph: EphemeralKeypair,
    sent_at: Instant,
}

struct ActiveCamWatch {
    target_uid: u64,
    link: PeerLink,
    reassembler: FrameReassembler,
    last_pli: Instant,
}

struct LocalCamera {
    frames: mpsc::Receiver<EncodedFrame>,
    keyframe: Arc<AtomicBool>,
    viewers: HashMap<u64, PeerLink>,
    history: FragmentHistory,
    next_frame_id: u32,
}

#[allow(
    clippy::too_many_arguments,
    reason = "background room loop owns config, channels, and shutdown signal"
)]
async fn run_room_loop(
    config: P2pConfig,
    channel_id: String,
    user_id: String,
    identity_path: Option<PathBuf>,
    snap_tx: watch::Sender<RoomSnapshot>,
    mut cmd_rx: mpsc::UnboundedReceiver<RoomCmd>,
    cam_tx: channel::SyncSender<ReceivedCameraFrame>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let identity = Identity::load_or_create(identity_path.as_deref());
    let room_id = config.room_id(&channel_id);
    let allow_ws_relay = !config.is_nostr();
    let mut local_cam: Option<LocalCamera> = None;
    let mut wanted_cams: HashSet<u64> = HashSet::new();
    let mut backoff = Duration::from_millis(300);

    loop {
        let (udp, local_candidates) = bind_udp_and_discover(&config).await.unwrap_or_default();

        let mut sig = tokio::select! {
            _ = &mut stop_rx => return,
            cmd = cmd_rx.recv() => {
                apply_offline_cmd(cmd, &mut local_cam, &mut wanted_cams);
                continue;
            }
            res = SignalingSession::connect(&config, &room_id, &user_id, ClientRole::Call, &identity) => match res {
                Ok(sig) => sig,
                Err(error) => {
                    tracing::warn!(error = format!("{error:#}"), "P2P signaling unavailable; retrying");
                    snap_tx.send_modify(|s| s.connected = false);
                    tokio::select! {
                        _ = &mut stop_rx => return,
                        cmd = cmd_rx.recv() => {
                            apply_offline_cmd(cmd, &mut local_cam, &mut wanted_cams);
                        }
                        () = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_secs(5));
                        }
                    }
                    continue;
                }
            }
        };

        backoff = Duration::from_millis(300);
        let mut peers: HashMap<String, RoomPeer> = std::mem::take(&mut sig.initial_peers)
            .into_iter()
            .map(|p| (p.user_id.clone(), p))
            .collect();
        let mut viewer_map = std::mem::take(&mut sig.initial_viewers);
        publish_snapshot(&snap_tx, &peers, &viewer_map, true);

        if local_cam.is_some() {
            sig.send_msg(&SignalingMsg::UpdateState {
                streaming: None,
                filming: Some(true),
            });
        }

        let mut pending_watches: HashMap<u64, PendingCamWatch> = HashMap::new();
        let mut active_watches: HashMap<u64, ActiveCamWatch> = HashMap::new();
        reconcile_camera_watches(
            &wanted_cams,
            &peers,
            &user_id,
            &room_id,
            &identity,
            &config,
            &local_candidates,
            &mut pending_watches,
            &mut active_watches,
            &sig.out_tx,
        );

        let mut udp_buf = vec![0u8; 2048];
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let stop_all = loop {
            tokio::select! {
                _ = &mut stop_rx => break true,
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None => break true,
                        Some(RoomCmd::StartCamera { frames, keyframe }) => {
                            local_cam = Some(LocalCamera {
                                frames,
                                keyframe,
                                viewers: HashMap::new(),
                                history: FragmentHistory::default(),
                                next_frame_id: 1,
                            });
                            sig.send_msg(&SignalingMsg::UpdateState {
                                streaming: None,
                                filming: Some(true),
                            });
                        }
                        Some(RoomCmd::StopCamera) => {
                            if let Some(mut cam) = local_cam.take() {
                                let bye = ControlPacket::Bye.encode();
                                for link in cam.viewers.values_mut() {
                                    let _ = link
                                        .send_encrypted(
                                            KIND_CONTROL,
                                            &bye,
                                            udp.as_deref(),
                                            sig.relay_tx.as_ref(),
                                        )
                                        .await;
                                }
                            }
                            sig.send_msg(&SignalingMsg::UpdateState {
                                streaming: None,
                                filming: Some(false),
                            });
                        }
                        Some(RoomCmd::WantCameras(users)) => {
                            wanted_cams = users.into_iter().collect();
                            reconcile_camera_watches(
                                &wanted_cams,
                                &peers,
                                &user_id,
                                &room_id,
                                &identity,
                                &config,
                                &local_candidates,
                                &mut pending_watches,
                                &mut active_watches,
                                &sig.out_tx,
                            );
                        }
                    }
                }
                frame = recv_local_cam(&mut local_cam) => {
                    if let (Some(frame), Some(cam)) = (frame, local_cam.as_mut()) {
                        if cam.viewers.is_empty() {
                            continue;
                        }
                        let frame_id = cam.next_frame_id;
                        cam.next_frame_id = cam.next_frame_id.wrapping_add(1).max(1);
                        let any_direct = cam.viewers.values().any(|l| l.is_direct());
                        let any_relayed = cam
                            .viewers
                            .values()
                            .any(|l| !l.is_direct() && l.allow_ws_relay);
                        if any_relayed
                            && let Some(whole) = encode_whole_video_frame(frame_id, &frame)
                        {
                            for link in cam.viewers.values_mut() {
                                if !link.is_direct() && link.allow_ws_relay {
                                    let _ = link
                                        .send_encrypted(
                                            KIND_VIDEO_FRAG,
                                            &whole,
                                            udp.as_deref(),
                                            sig.relay_tx.as_ref(),
                                        )
                                        .await;
                                }
                            }
                        }
                        if any_direct {
                            for (frag_idx, payload) in fragment_video(frame_id, &frame) {
                                cam.history.remember(frame_id, frag_idx, payload.clone());
                                for link in cam.viewers.values_mut() {
                                    if link.is_direct() {
                                        let _ = link
                                            .send_encrypted(
                                                KIND_VIDEO_FRAG,
                                                &payload,
                                                udp.as_deref(),
                                                sig.relay_tx.as_ref(),
                                            )
                                            .await;
                                    }
                                }
                            }
                        }
                    }
                }
                ev = sig.events_rx.recv() => {
                    match ev {
                        Some(SignalingEvent::Msg(msg)) => {
                            handle_room_signaling(
                                msg,
                                &config,
                                &room_id,
                                &user_id,
                                &identity,
                                &local_candidates,
                                allow_ws_relay,
                                &mut peers,
                                &mut viewer_map,
                                &mut local_cam,
                                &wanted_cams,
                                &mut pending_watches,
                                &mut active_watches,
                                &sig.out_tx,
                                sig.relay_tx.as_ref(),
                                udp.as_deref(),
                            ).await;
                            publish_snapshot(&snap_tx, &peers, &viewer_map, true);
                        }
                        Some(SignalingEvent::Relay { session_id, packet, .. }) => {
                            handle_room_packet(
                                session_id,
                                &packet,
                                None,
                                &mut local_cam,
                                &mut active_watches,
                                &cam_tx,
                                udp.as_deref(),
                                sig.relay_tx.as_ref(),
                            ).await;
                        }
                        Some(SignalingEvent::Closed(reason)) => {
                            tracing::warn!(%reason, "P2P room signaling closed; reconnecting");
                            break false;
                        }
                        None => break false,
                    }
                }
                udp_res = recv_udp(udp.as_deref(), &mut udp_buf), if udp.is_some() => {
                    if let Ok((len, from)) = udp_res {
                        let pkt = &udp_buf[..len];
                        if pkt.len() >= HEADER_LEN {
                            let (_, sid, _) = decode_header(&pkt[..HEADER_LEN]);
                            let mut handled_punch = false;
                            if let Some(cam) = local_cam.as_mut()
                                && let Some(link) = cam.viewers.get_mut(&sid)
                            {
                                let was_direct = link.is_direct();
                                handled_punch = link.handle_udp_punch(pkt, from, udp.as_deref()).await;
                                if !was_direct && link.is_direct() {
                                    cam.keyframe.store(true, Ordering::Relaxed);
                                }
                            }
                            if !handled_punch
                                && let Some(watch) = active_watches.get_mut(&sid)
                            {
                                let was_direct = watch.link.is_direct();
                                handled_punch = watch.link.handle_udp_punch(pkt, from, udp.as_deref()).await;
                                if !was_direct && watch.link.is_direct() {
                                    let pli = ControlPacket::Pli.encode();
                                    let _ = watch
                                        .link
                                        .send_encrypted(
                                            KIND_CONTROL,
                                            &pli,
                                            udp.as_deref(),
                                            sig.relay_tx.as_ref(),
                                        )
                                        .await;
                                    watch.last_pli = Instant::now();
                                }
                            }
                            if !handled_punch {
                                handle_room_packet(
                                    sid,
                                    pkt,
                                    Some(from),
                                    &mut local_cam,
                                    &mut active_watches,
                                    &cam_tx,
                                    udp.as_deref(),
                                    sig.relay_tx.as_ref(),
                                ).await;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    if let Some(cam) = local_cam.as_mut() {
                        for link in cam.viewers.values_mut() {
                            link.maybe_punch(udp.as_deref()).await;
                        }
                    }
                    let now = Instant::now();
                    let before_pending = pending_watches.len();
                    pending_watches.retain(|_, p| now.duration_since(p.sent_at) < Duration::from_secs(3));
                    if pending_watches.len() != before_pending {
                        reconcile_camera_watches(
                            &wanted_cams,
                            &peers,
                            &user_id,
                            &room_id,
                            &identity,
                            &config,
                            &local_candidates,
                            &mut pending_watches,
                            &mut active_watches,
                            &sig.out_tx,
                        );
                    }
                    for watch in active_watches.values_mut() {
                        watch.link.maybe_punch(udp.as_deref()).await;
                        let poll_out = watch.reassembler.poll(now);
                        for (frame_id, missing) in &poll_out.nacks {
                            let nack = ControlPacket::Nack {
                                frame_id: *frame_id,
                                missing: missing.clone(),
                            }
                            .encode();
                            let _ = watch
                                .link
                                .send_encrypted(
                                    KIND_CONTROL,
                                    &nack,
                                    udp.as_deref(),
                                    sig.relay_tx.as_ref(),
                                )
                                .await;
                        }
                        if poll_out.request_pli && watch.last_pli.elapsed() >= PLI_THROTTLE {
                            let pli = ControlPacket::Pli.encode();
                            let _ = watch
                                .link
                                .send_encrypted(
                                    KIND_CONTROL,
                                    &pli,
                                    udp.as_deref(),
                                    sig.relay_tx.as_ref(),
                                )
                                .await;
                            watch.last_pli = Instant::now();
                        }
                    }
                }
            }
        };

        if let Some(cam) = local_cam.as_mut() {
            cam.viewers.clear();
        }
        drop(sig);
        snap_tx.send_modify(|s| {
            s.connected = false;
            s.peers.clear();
            s.viewers.clear();
        });
        if stop_all {
            return;
        }
    }
}

fn apply_offline_cmd(
    cmd: Option<RoomCmd>,
    local_cam: &mut Option<LocalCamera>,
    wanted_cams: &mut HashSet<u64>,
) {
    match cmd {
        Some(RoomCmd::StartCamera { frames, keyframe }) => {
            *local_cam = Some(LocalCamera {
                frames,
                keyframe,
                viewers: HashMap::new(),
                history: FragmentHistory::default(),
                next_frame_id: 1,
            });
        }
        Some(RoomCmd::StopCamera) => *local_cam = None,
        Some(RoomCmd::WantCameras(users)) => *wanted_cams = users.into_iter().collect(),
        None => {}
    }
}

async fn recv_local_cam(local_cam: &mut Option<LocalCamera>) -> Option<EncodedFrame> {
    match local_cam.as_mut() {
        Some(cam) => cam.frames.recv().await,
        None => std::future::pending().await,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "reconciles desired camera tiles against room peers and active handshakes"
)]
fn reconcile_camera_watches(
    wanted: &HashSet<u64>,
    peers: &HashMap<String, RoomPeer>,
    my_user_id: &str,
    room_id: &str,
    identity: &Identity,
    config: &P2pConfig,
    local_candidates: &[String],
    pending: &mut HashMap<u64, PendingCamWatch>,
    active: &mut HashMap<u64, ActiveCamWatch>,
    ws_tx: &mpsc::UnboundedSender<Message>,
) {
    let mut to_stop = Vec::new();
    for (&sid, w) in active.iter() {
        let still_filming = peers
            .get(&w.target_uid.to_string())
            .is_some_and(|p| p.filming);
        if !wanted.contains(&w.target_uid) || !still_filming {
            to_stop.push((sid, w.link.peer_user.clone()));
        }
    }
    for (sid, target_user) in to_stop {
        active.remove(&sid);
        send_ws_json(
            ws_tx,
            &SignalingMsg::StopWatch {
                from_user: my_user_id.to_owned(),
                to_user: target_user,
                kind: MediaKind::Camera,
                session_id: sid,
            },
        );
    }
    pending.retain(|_, p| {
        wanted.contains(&p.target_uid) && peers.get(&p.target_user).is_some_and(|peer| peer.filming)
    });

    for &uid in wanted {
        let target_user = uid.to_string();
        if target_user == my_user_id {
            continue;
        }
        if !peers.get(&target_user).is_some_and(|p| p.filming) {
            continue;
        }
        let already = active.values().any(|w| w.target_uid == uid)
            || pending.values().any(|p| p.target_uid == uid);
        if already {
            continue;
        }
        let session_id = rand::random::<u64>().max(1);
        let eph = EphemeralKeypair::generate();
        let epk = eph.public_bytes();
        let transcript = watch_request_transcript(
            room_id,
            MediaKind::Camera,
            my_user_id,
            &target_user,
            session_id,
            &epk,
        );
        let sig = identity.sign(WATCH_REQ_DOMAIN, &transcript);
        send_ws_json(
            ws_tx,
            &SignalingMsg::WatchRequest {
                from_user: my_user_id.to_owned(),
                to_user: target_user.clone(),
                from_pubkey: identity.pubkey_hex().to_owned(),
                kind: MediaKind::Camera,
                session_id,
                ephemeral_pk: hex_encode(&epk),
                signature: hex_encode(&sig),
                candidates: if config.privacy_relay_only {
                    Vec::new()
                } else {
                    local_candidates.to_vec()
                },
                decode_codecs: vec![VideoCodec::H264],
            },
        );
        pending.insert(
            session_id,
            PendingCamWatch {
                target_user,
                target_uid: uid,
                session_id,
                eph,
                sent_at: Instant::now(),
            },
        );
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "room signaling updates peer presence, camera broadcasts, and camera watches"
)]
async fn handle_room_signaling(
    msg: SignalingMsg,
    config: &P2pConfig,
    room_id: &str,
    my_user_id: &str,
    identity: &Identity,
    local_candidates: &[String],
    allow_ws_relay: bool,
    peers: &mut HashMap<String, RoomPeer>,
    viewer_map: &mut HashMap<String, Vec<String>>,
    local_cam: &mut Option<LocalCamera>,
    wanted_cams: &HashSet<u64>,
    pending_watches: &mut HashMap<u64, PendingCamWatch>,
    active_watches: &mut HashMap<u64, ActiveCamWatch>,
    ws_tx: &mpsc::UnboundedSender<Message>,
    relay_tx: Option<&mpsc::Sender<Message>>,
    udp: Option<&UdpSocket>,
) {
    match msg {
        SignalingMsg::PeerState(peer) => {
            let prev = peers.get(&peer.user_id);
            let changed =
                prev.is_none_or(|p| p.streaming != peer.streaming || p.filming != peer.filming);
            if changed {
                tracing::info!(
                    peer = %peer.user_id,
                    streaming = peer.streaming,
                    filming = peer.filming,
                    "P2P peer state updated"
                );
            }
            peers.insert(peer.user_id.clone(), peer);
            reconcile_camera_watches(
                wanted_cams,
                peers,
                my_user_id,
                room_id,
                identity,
                config,
                local_candidates,
                pending_watches,
                active_watches,
                ws_tx,
            );
        }
        SignalingMsg::PeerLeft { user_id, role } => match role {
            ClientRole::Call => {
                peers.remove(&user_id);
                if let Some(cam) = local_cam.as_mut() {
                    cam.viewers.retain(|_, v| v.peer_user != user_id);
                }
                active_watches.retain(|_, w| w.link.peer_user != user_id);
                pending_watches.retain(|_, p| p.target_user != user_id);
            }
            ClientRole::ScreenShare => {
                if let Some(peer) = peers.get_mut(&user_id) {
                    peer.streaming = false;
                }
                viewer_map.remove(&user_id);
            }
            ClientRole::ScreenWatch => {}
        },
        SignalingMsg::Viewers {
            streamer_user_id,
            viewers,
        } => {
            viewer_map.insert(streamer_user_id, viewers);
        }
        SignalingMsg::WatchRequest {
            from_user,
            to_user,
            from_pubkey,
            kind: MediaKind::Camera,
            session_id,
            ephemeral_pk,
            signature,
            candidates,
            ..
        } if to_user == my_user_id => {
            let Some(cam) = local_cam.as_mut() else {
                send_ws_json(
                    ws_tx,
                    &SignalingMsg::WatchReject {
                        from_user: my_user_id.to_owned(),
                        to_user: from_user,
                        kind: MediaKind::Camera,
                        session_id,
                        reason: "camera is off".into(),
                    },
                );
                return;
            };
            let Some(viewer_epk) = hex_decode_fixed::<32>(&ephemeral_pk) else {
                return;
            };
            let Some(sig_bytes) = hex_decode_fixed::<64>(&signature) else {
                return;
            };
            let transcript = watch_request_transcript(
                room_id,
                MediaKind::Camera,
                &from_user,
                &to_user,
                session_id,
                &viewer_epk,
            );
            if !Identity::verify(&from_pubkey, WATCH_REQ_DOMAIN, &transcript, &sig_bytes) {
                tracing::warn!("rejected P2P camera watch with invalid Ed25519 signature");
                return;
            }
            let eph = EphemeralKeypair::generate();
            let streamer_epk = eph.public_bytes();
            let shared_secret = eph.diffie_hellman(viewer_epk);
            let cipher = SessionCipher::derive(
                Side::Streamer,
                shared_secret,
                &config.group_secret,
                room_id,
                session_id,
                streamer_epk,
                viewer_epk,
            );
            let acc_transcript = watch_accept_transcript(
                room_id,
                MediaKind::Camera,
                my_user_id,
                &from_user,
                session_id,
                &viewer_epk,
                &streamer_epk,
            );
            let acc_sig = identity.sign(WATCH_ACC_DOMAIN, &acc_transcript);
            let relay_only = config.privacy_relay_only || candidates.is_empty();
            let mut link = PeerLink::new(
                from_user.clone(),
                ClientRole::Call,
                session_id,
                cipher,
                parse_candidates(&candidates),
                relay_only,
                allow_ws_relay,
            );
            link.maybe_punch(udp).await;
            cam.viewers.retain(|_, v| v.peer_user != from_user);
            cam.viewers.insert(session_id, link);
            cam.keyframe.store(true, Ordering::Relaxed);
            send_ws_json(
                ws_tx,
                &SignalingMsg::WatchAccept {
                    from_user: my_user_id.to_owned(),
                    to_user: from_user,
                    from_pubkey: identity.pubkey_hex().to_owned(),
                    kind: MediaKind::Camera,
                    session_id,
                    ephemeral_pk: hex_encode(&streamer_epk),
                    signature: hex_encode(&acc_sig),
                    candidates: if config.privacy_relay_only {
                        Vec::new()
                    } else {
                        local_candidates.to_vec()
                    },
                    chosen_codec: VideoCodec::H264,
                },
            );
        }
        SignalingMsg::WatchAccept {
            from_user,
            to_user,
            from_pubkey,
            kind: MediaKind::Camera,
            session_id,
            ephemeral_pk,
            signature,
            candidates,
            ..
        } if to_user == my_user_id => {
            let Some(pending) = pending_watches.remove(&session_id) else {
                return;
            };
            if pending.target_user != from_user {
                return;
            }
            let Some(streamer_epk) = hex_decode_fixed::<32>(&ephemeral_pk) else {
                return;
            };
            let Some(sig_bytes) = hex_decode_fixed::<64>(&signature) else {
                return;
            };
            let viewer_epk = pending.eph.public_bytes();
            let acc_transcript = watch_accept_transcript(
                room_id,
                MediaKind::Camera,
                &from_user,
                &to_user,
                session_id,
                &viewer_epk,
                &streamer_epk,
            );
            if !Identity::verify(&from_pubkey, WATCH_ACC_DOMAIN, &acc_transcript, &sig_bytes) {
                tracing::warn!("camera streamer Ed25519 signature verification failed");
                return;
            }
            let shared_secret = pending.eph.diffie_hellman(streamer_epk);
            let cipher = SessionCipher::derive(
                Side::Viewer,
                shared_secret,
                &config.group_secret,
                room_id,
                session_id,
                streamer_epk,
                viewer_epk,
            );
            let relay_only = config.privacy_relay_only || candidates.is_empty();
            let mut link = PeerLink::new(
                from_user,
                ClientRole::Call,
                pending.session_id,
                cipher,
                parse_candidates(&candidates),
                relay_only,
                allow_ws_relay,
            );
            link.maybe_punch(udp).await;
            let pli = ControlPacket::Pli.encode();
            let _ = link.send_encrypted(KIND_CONTROL, &pli, udp, relay_tx).await;
            active_watches.insert(
                pending.session_id,
                ActiveCamWatch {
                    target_uid: pending.target_uid,
                    link,
                    reassembler: FrameReassembler::default(),
                    last_pli: Instant::now(),
                },
            );
        }
        SignalingMsg::StopWatch {
            kind: MediaKind::Camera,
            session_id,
            ..
        } => {
            if let Some(cam) = local_cam.as_mut() {
                cam.viewers.remove(&session_id);
            }
        }
        _ => {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "room packet handler updates transport source and routes camera frames and control replies"
)]
async fn handle_room_packet(
    session_id: u64,
    packet: &[u8],
    udp_from: Option<std::net::SocketAddr>,
    local_cam: &mut Option<LocalCamera>,
    active_watches: &mut HashMap<u64, ActiveCamWatch>,
    cam_tx: &channel::SyncSender<ReceivedCameraFrame>,
    udp: Option<&UdpSocket>,
    relay_tx: Option<&mpsc::Sender<Message>>,
) {
    if let Some(cam) = local_cam.as_mut()
        && let Some(link) = cam.viewers.get_mut(&session_id)
    {
        if let Ok((KIND_CONTROL, _, plain)) = link.cipher.open_packet(packet) {
            if let Some(from) = udp_from {
                link.note_udp_source(from);
            }
            if let Ok(ctrl) = ControlPacket::decode(&plain) {
                match ctrl {
                    ControlPacket::Pli => cam.keyframe.store(true, Ordering::Relaxed),
                    ControlPacket::Nack { frame_id, missing } => {
                        for frag_idx in missing {
                            if let Some(bytes) = cam.history.get(frame_id, frag_idx) {
                                let _ = link
                                    .send_encrypted(KIND_VIDEO_FRAG, bytes, udp, relay_tx)
                                    .await;
                            }
                        }
                    }
                    ControlPacket::Bye => {
                        cam.viewers.remove(&session_id);
                    }
                    _ => {}
                }
            }
        }
        return;
    }

    if let Some(watch) = active_watches.get_mut(&session_id)
        && let Ok((kind, _, plain)) = watch.link.cipher.open_packet(packet)
    {
        if let Some(from) = udp_from {
            watch.link.note_udp_source(from);
        }
        match kind {
            KIND_VIDEO_FRAG => {
                if let Ok(frag) = decode_video_frag(&plain) {
                    let res = watch.reassembler.push(frag, Instant::now());
                    for (frame_id, missing) in &res.nacks {
                        let nack = ControlPacket::Nack {
                            frame_id: *frame_id,
                            missing: missing.clone(),
                        }
                        .encode();
                        let _ = watch
                            .link
                            .send_encrypted(KIND_CONTROL, &nack, udp, relay_tx)
                            .await;
                    }
                    if res.request_pli && watch.last_pli.elapsed() >= PLI_THROTTLE {
                        let pli = ControlPacket::Pli.encode();
                        let _ = watch
                            .link
                            .send_encrypted(KIND_CONTROL, &pli, udp, relay_tx)
                            .await;
                        watch.last_pli = Instant::now();
                    }
                    for frame in res.frames {
                        let _ = cam_tx.try_send(ReceivedCameraFrame {
                            user: watch.target_uid,
                            frame,
                        });
                    }
                }
            }
            KIND_CONTROL => {
                if let Ok(ControlPacket::Bye) = ControlPacket::decode(&plain) {
                    active_watches.remove(&session_id);
                }
            }
            _ => {}
        }
    }
}

fn publish_snapshot(
    tx: &watch::Sender<RoomSnapshot>,
    peers: &HashMap<String, RoomPeer>,
    viewers: &HashMap<String, Vec<String>>,
    connected: bool,
) {
    let mut list: Vec<RoomPeer> = peers.values().cloned().collect();
    list.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    tx.send_replace(RoomSnapshot {
        peers: list,
        viewers: viewers.clone(),
        connected,
    });
}

fn send_ws_json(ws_tx: &mpsc::UnboundedSender<Message>, msg: &SignalingMsg) {
    if let Ok(text) = serde_json::to_string(msg) {
        let _ = ws_tx.send(Message::Text(text.into()));
    }
}

async fn recv_udp(
    udp: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr)> {
    match udp {
        Some(sock) => sock.recv_from(buf).await,
        None => std::future::pending().await,
    }
}
