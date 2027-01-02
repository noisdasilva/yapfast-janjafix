//! P2P screen-share sender & receiver designed to plug directly into
//! `yapfast-core`'s isolated `stream_worker` child process.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc as channel,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    config::P2pConfig,
    crypto::{EphemeralKeypair, HEADER_LEN, SessionCipher, Side, decode_header},
    identity::{Identity, hex_decode_fixed, hex_encode},
    packet::{
        ControlPacket, FragmentHistory, FrameReassembler, KIND_AUDIO_OPUS, KIND_CONTROL,
        KIND_VIDEO_FRAG, decode_audio, decode_video_frag, encode_audio, encode_whole_video_frame,
        fragment_video,
    },
    protocol::{
        AudioFrame, ClientRole, EncodedFrame, LinkState, MediaKind, SentStats, SignalingMsg,
        VideoCodec, WATCH_ACC_DOMAIN, WATCH_REQ_DOMAIN, watch_accept_transcript,
        watch_request_transcript,
    },
    signaling::{SignalingEvent, SignalingSession},
    transport::{PeerLink, bind_udp_and_discover, discover_candidates_on_socket, parse_candidates},
};

const BURST_PACKETS: usize = 8;
const PLI_THROTTLE: Duration = Duration::from_millis(400);
/// Interval for lightweight encrypted Ping keepalives from viewer to streamer.
const PEER_PING_INTERVAL: Duration = Duration::from_secs(2);
/// Tear down a watch session if no encrypted packet or Pong arrives from the
/// streamer for this long (catches abrupt exits when Bye/PeerLeft is missed).
const PEER_STALL_DIRECT: Duration = Duration::from_secs(6);
const PEER_STALL_INITIAL: Duration = Duration::from_secs(12);
/// How long a viewer waits for the first packet after the streamer accepts
/// before it asks again from a fresh socket (see [`WatchAttempt::start`]).
const DIRECT_RETRY_AFTER: Duration = Duration::from_secs(2);
const DIRECT_RETRIES: u32 = 2;
/// How often a viewer that asks again keeps its NAT open towards the streamer
/// until the streamer accepts.
const PREPUNCH_EVERY: Duration = Duration::from_millis(500);
/// Opens the NAT towards a peer; too short to be a packet, so it's ignored.
const PREPUNCH: &[u8] = &[0];
/// Cap screen-share bitrate when relaying through TCP WebSocket so it stays
/// crisp 1080p60 without saturating a micro relay VM (direct UDP uses the
/// full configured cap, up to 20 Mbps at 1080p and 32 Mbps at 1440p/4K).
const RELAY_MAX_BITRATE_BPS: u64 = 5_000_000;

/// Serializable parameters passed from the parent call process to the
/// `--stream-worker` child process to start a P2P screen share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pShareSession {
    pub config: P2pConfig,
    pub channel_id: String,
    pub user_id: String,
    pub identity_path: Option<PathBuf>,
}

/// Serializable parameters passed from the parent call process to the
/// `--stream-worker` child process to watch a remote peer's P2P screen share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pWatchSession {
    pub config: P2pConfig,
    pub channel_id: String,
    pub user_id: String,
    pub streamer_user_id: String,
    pub identity_path: Option<PathBuf>,
}

struct Shared {
    link: Mutex<LinkState>,
    keyframe: AtomicBool,
    size: Mutex<(u32, u32)>,
    target: AtomicU64,
    offers: Mutex<Vec<VideoCodec>>,
    chosen: Mutex<Option<VideoCodec>>,
    video_bytes: AtomicU64,
    keyframe_requests: AtomicU64,
    resent: AtomicU64,
    viewers: Mutex<Vec<String>>,
}

impl Shared {
    fn new(size: (u32, u32), max_bitrate: u64, offers: Vec<VideoCodec>) -> Arc<Self> {
        let start_bitrate = max_bitrate.clamp(500_000, 8_000_000);
        Arc::new(Self {
            link: Mutex::new(LinkState::Connecting),
            keyframe: AtomicBool::new(true),
            size: Mutex::new(size),
            target: AtomicU64::new(start_bitrate),
            offers: Mutex::new(offers),
            chosen: Mutex::new(None),
            video_bytes: AtomicU64::new(0),
            keyframe_requests: AtomicU64::new(0),
            resent: AtomicU64::new(0),
            viewers: Mutex::new(Vec::new()),
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn spawn_thread(
    name: &str,
    shared: Arc<Shared>,
    run: impl FnOnce(Arc<Shared>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>>>>
    + Send
    + 'static,
) -> Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|rt| rt.block_on(run(shared.clone())));
            let reason = match result {
                Ok(()) => "stopped".to_owned(),
                Err(error) => {
                    tracing::warn!(error = format!("{error:#}"), "P2P stream ended");
                    format!("{error:#}")
                }
            };
            *lock(&shared.link) = LinkState::Ended(reason);
        })
        .context("could not start P2P stream thread")
}

/// Sends a screen share over E2EE P2P (Direct UDP + optional E2EE relay)
/// with 1->N fan-out to all authenticated fork viewers.
pub struct P2pStreamSender {
    frames: mpsc::Sender<EncodedFrame>,
    sounds: mpsc::Sender<AudioFrame>,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for P2pStreamSender {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl P2pStreamSender {
    pub fn start(
        session: P2pShareSession,
        width: u32,
        height: u32,
        fps: u32,
        offers: Vec<VideoCodec>,
    ) -> Result<Self> {
        let max_bitrate = session.config.max_bitrate_for_height(height);
        let shared = Shared::new((width, height), max_bitrate, offers);
        let (frames, frame_rx) = mpsc::channel(4);
        let (sounds, sound_rx) = mpsc::channel(8);
        let (stop, stop_rx) = oneshot::channel();
        let thread = spawn_thread("yapfast-p2p-send", shared.clone(), move |shared| {
            Box::pin(
                async move { run_sender(session, fps, shared, frame_rx, sound_rx, stop_rx).await },
            )
        })?;
        Ok(Self {
            frames,
            sounds,
            shared,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn sound(&self) -> mpsc::Sender<AudioFrame> {
        self.sounds.clone()
    }

    pub fn send(&self, frame: EncodedFrame) {
        if self.frames.try_send(frame).is_err() {
            self.shared.keyframe.store(true, Ordering::Relaxed);
        }
    }

    pub fn resize(&self, width: u32, height: u32) {
        *lock(&self.shared.size) = (width, height);
    }

    pub fn take_keyframe_request(&self) -> bool {
        self.shared.keyframe.swap(false, Ordering::Relaxed)
    }

    pub fn target(&self) -> u64 {
        self.shared.target.load(Ordering::Relaxed)
    }

    pub fn link(&self) -> LinkState {
        lock(&self.shared.link).clone()
    }

    pub fn codec(&self) -> Option<VideoCodec> {
        let chosen = (*lock(&self.shared.chosen))?;
        let offers = lock(&self.shared.offers);
        Some(chosen)
            .filter(|c| offers.contains(c))
            .or_else(|| offers.first().copied())
    }

    pub fn sent(&self) -> SentStats {
        SentStats {
            video_bytes: self.shared.video_bytes.load(Ordering::Relaxed),
            keyframe_requests: self.shared.keyframe_requests.load(Ordering::Relaxed),
            resent: self.shared.resent.load(Ordering::Relaxed),
        }
    }

    pub fn viewers(&self) -> Vec<String> {
        lock(&self.shared.viewers).clone()
    }

    pub fn withdraw(&self, codec: VideoCodec) {
        let mut offers = lock(&self.shared.offers);
        if offers.len() > 1 && offers.contains(&codec) {
            offers.retain(|&offered| offered != codec);
        }
    }
}

struct ActiveViewer {
    link: PeerLink,
    decode_codecs: Vec<VideoCodec>,
}

async fn run_sender(
    session: P2pShareSession,
    _fps: u32,
    shared: Arc<Shared>,
    mut frame_rx: mpsc::Receiver<EncodedFrame>,
    mut sound_rx: mpsc::Receiver<AudioFrame>,
    mut stop_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let identity = Identity::load_or_create(session.identity_path.as_deref());
    let room_id = session.config.room_id(&session.channel_id);
    let (udp, local_candidates) = tokio::select! {
        _ = &mut stop_rx => return Ok(()),
        res = bind_udp_and_discover(&session.config) => res?,
    };
    let allow_ws_relay = !session.config.is_nostr();

    let mut sig = tokio::select! {
        _ = &mut stop_rx => return Ok(()),
        res = SignalingSession::connect(
            &session.config,
            &room_id,
            &session.user_id,
            ClientRole::ScreenShare,
            &identity,
        ) => res?,
    };

    // Announce P2P screen share is live (zero Discord traffic!).
    sig.send_msg(&SignalingMsg::UpdateState {
        streaming: Some(true),
        filming: None,
    });
    tracing::info!(user = %session.user_id, "P2P screen share is live");
    *lock(&shared.link) = LinkState::Connected;

    let mut viewers: HashMap<u64, ActiveViewer> = HashMap::new();
    let mut history = FragmentHistory::default();
    let mut next_frame_id = 1u32;
    let mut udp_buf = vec![0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ramp_tick = Instant::now();

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            ev = sig.events_rx.recv() => {
                match ev {
                    Some(SignalingEvent::Msg(msg)) => {
                        handle_sender_signaling(
                            msg,
                            &session,
                            &room_id,
                            &identity,
                            &local_candidates,
                            allow_ws_relay,
                            &shared,
                            &mut viewers,
                            &sig.out_tx,
                            udp.as_deref(),
                        ).await;
                    }
                    Some(SignalingEvent::Relay { session_id, packet, .. }) => {
                        handle_sender_peer_packet(
                            session_id,
                            &packet,
                            None,
                            &shared,
                            &mut viewers,
                            &history,
                            udp.as_deref(),
                            sig.relay_tx.as_ref(),
                        ).await;
                    }
                    Some(SignalingEvent::Closed(reason)) => {
                        tracing::warn!(%reason, "P2P screen-share signaling dropped; reconnecting");
                        match reconnect_sender_signaling(
                            &session,
                            &room_id,
                            &identity,
                            &mut stop_rx,
                        )
                        .await
                        {
                            Ok(Some(new_sig)) => {
                                sig = new_sig;
                                sig.send_msg(&SignalingMsg::UpdateState {
                                    streaming: Some(true),
                                    filming: None,
                                });
                                tracing::info!(user = %session.user_id, "P2P screen-share signaling reconnected");
                            }
                            Ok(None) => break,
                            Err(err) => bail!("{err}"),
                        }
                    }
                    None => {
                        tracing::warn!("P2P screen-share signaling ended; reconnecting");
                        match reconnect_sender_signaling(
                            &session,
                            &room_id,
                            &identity,
                            &mut stop_rx,
                        )
                        .await
                        {
                            Ok(Some(new_sig)) => {
                                sig = new_sig;
                                sig.send_msg(&SignalingMsg::UpdateState {
                                    streaming: Some(true),
                                    filming: None,
                                });
                                tracing::info!(user = %session.user_id, "P2P screen-share signaling reconnected");
                            }
                            Ok(None) => break,
                            Err(err) => bail!("{err}"),
                        }
                    }
                }
            }
            udp_res = recv_udp(udp.as_deref(), &mut udp_buf), if udp.is_some() => {
                if let Ok((len, from)) = udp_res {
                    let pkt = &udp_buf[..len];
                    if pkt.len() >= HEADER_LEN {
                        let (_, session_id, _) = decode_header(&pkt[..HEADER_LEN]);
                        if let Some(viewer) = viewers.get_mut(&session_id) {
                            let was_direct = viewer.link.is_direct();
                            let handled_punch = viewer.link.handle_udp_punch(pkt, from, udp.as_deref()).await;
                            if !was_direct && viewer.link.is_direct() {
                                shared.keyframe.store(true, Ordering::Relaxed);
                            }
                            if !handled_punch {
                                handle_sender_peer_packet(
                                    session_id,
                                    pkt,
                                    Some(from),
                                    &shared,
                                    &mut viewers,
                                    &history,
                                    udp.as_deref(),
                                    sig.relay_tx.as_ref(),
                                ).await;
                            }
                        }
                    }
                }
            }
            Some(frame) = frame_rx.recv() => {
                if viewers.is_empty() {
                    continue;
                }
                let frame_id = next_frame_id;
                next_frame_id = next_frame_id.wrapping_add(1).max(1);
                let any_direct = viewers.values().any(|v| v.link.is_direct());
                let any_relayed = viewers
                    .values()
                    .any(|v| !v.link.is_direct() && v.link.allow_ws_relay);

                // Relayed TCP WebSocket viewers receive one whole frame per WS
                // message (20–100x less framing/TLS overhead and never slices a
                // 1080p keyframe in half).
                if any_relayed
                    && let Some(whole) = encode_whole_video_frame(frame_id, &frame)
                {
                    let mut congested = false;
                    for viewer in viewers.values_mut() {
                        if !viewer.link.is_direct() && viewer.link.allow_ws_relay {
                            match viewer
                                .link
                                .send_encrypted(
                                    KIND_VIDEO_FRAG,
                                    &whole,
                                    udp.as_deref(),
                                    sig.relay_tx.as_ref(),
                                )
                                .await
                            {
                                Ok(bytes) if bytes > 0 => {
                                    shared.video_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                                }
                                Ok(_) => congested = true,
                                Err(_) => {}
                            }
                        }
                    }
                    if congested {
                        let cur = shared.target.load(Ordering::Relaxed);
                        let lowered = (cur * 85 / 100).max(1_000_000);
                        shared.target.store(lowered, Ordering::Relaxed);
                        shared.keyframe.store(true, Ordering::Relaxed);
                    }
                }

                // Direct UDP viewers receive MTU-safe 1120B fragments with NACK history.
                if any_direct {
                    let frags = fragment_video(frame_id, &frame);
                    for (i, (frag_idx, payload)) in frags.into_iter().enumerate() {
                        history.remember(frame_id, frag_idx, payload.clone());
                        for viewer in viewers.values_mut() {
                            if viewer.link.is_direct()
                                && let Ok(bytes) = viewer
                                    .link
                                    .send_encrypted(
                                        KIND_VIDEO_FRAG,
                                        &payload,
                                        udp.as_deref(),
                                        sig.relay_tx.as_ref(),
                                    )
                                    .await
                            {
                                shared.video_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                            }
                        }
                        if (i + 1).is_multiple_of(BURST_PACKETS * 2) {
                            tokio::task::yield_now().await;
                        }
                    }
                }
            }
            Some(audio) = sound_rx.recv() => {
                if viewers.is_empty() {
                    continue;
                }
                let payload = encode_audio(&audio);
                for viewer in viewers.values_mut() {
                    let _ = viewer
                        .link
                        .send_encrypted(KIND_AUDIO_OPUS, &payload, udp.as_deref(), sig.relay_tx.as_ref())
                        .await;
                }
            }
            _ = tick.tick() => {
                for viewer in viewers.values_mut() {
                    viewer.link.maybe_punch(udp.as_deref()).await;
                }
                if ramp_tick.elapsed() >= Duration::from_secs(1) {
                    ramp_tick = Instant::now();
                    let height = lock(&shared.size).1;
                    let mut cap = session.config.max_bitrate_for_height(height);
                    let any_relayed = viewers.values().any(|v| !v.link.is_direct());
                    if any_relayed {
                        cap = cap.min(RELAY_MAX_BITRATE_BPS);
                    }
                    let cur = shared.target.load(Ordering::Relaxed);
                    let next = if cur > cap {
                        cap
                    } else {
                        ((cur.saturating_mul(125)) / 100).min(cap)
                    };
                    shared.target.store(next, Ordering::Relaxed);
                }
            }
        }
    }

    let bye = ControlPacket::Bye.encode();
    for pass in 0..2 {
        for viewer in viewers.values_mut() {
            let _ = viewer
                .link
                .send_encrypted(KIND_CONTROL, &bye, udp.as_deref(), sig.relay_tx.as_ref())
                .await;
        }
        if pass == 0 && !viewers.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    sig.send_msg(&SignalingMsg::UpdateState {
        streaming: Some(false),
        filming: None,
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    Ok(())
}

async fn reconnect_sender_signaling(
    session: &P2pShareSession,
    room_id: &str,
    identity: &Identity,
    stop_rx: &mut oneshot::Receiver<()>,
) -> Result<Option<SignalingSession>> {
    for attempt in 0..5u32 {
        let backoff = Duration::from_secs(1 << attempt.min(3));
        tokio::select! {
            _ = &mut *stop_rx => return Ok(None),
            () = tokio::time::sleep(backoff) => {}
        }
        match SignalingSession::connect(
            &session.config,
            room_id,
            &session.user_id,
            ClientRole::ScreenShare,
            identity,
        )
        .await
        {
            Ok(new_sig) => return Ok(Some(new_sig)),
            Err(error) => {
                tracing::warn!(
                    attempt = attempt + 1,
                    error = format!("{error:#}"),
                    "P2P screen-share signaling reconnect attempt failed"
                );
            }
        }
    }
    bail!("P2P signaling disconnected and could not reconnect")
}

#[allow(
    clippy::too_many_arguments,
    reason = "signaling handler needs session, identity, viewer table, and socket handles"
)]
async fn handle_sender_signaling(
    msg: SignalingMsg,
    session: &P2pShareSession,
    room_id: &str,
    identity: &Identity,
    local_candidates: &[String],
    allow_ws_relay: bool,
    shared: &Arc<Shared>,
    viewers: &mut HashMap<u64, ActiveViewer>,
    ws_tx: &mpsc::UnboundedSender<Message>,
    udp: Option<&UdpSocket>,
) {
    match msg {
        SignalingMsg::WatchRequest {
            from_user,
            to_user,
            from_pubkey,
            kind: MediaKind::Screen,
            session_id,
            ephemeral_pk,
            signature,
            candidates,
            decode_codecs,
        } if to_user == session.user_id => {
            let Some(viewer_epk) = hex_decode_fixed::<32>(&ephemeral_pk) else {
                return;
            };
            let Some(sig_bytes) = hex_decode_fixed::<64>(&signature) else {
                return;
            };
            let transcript = watch_request_transcript(
                room_id,
                MediaKind::Screen,
                &from_user,
                &to_user,
                session_id,
                &viewer_epk,
            );
            if !Identity::verify(&from_pubkey, WATCH_REQ_DOMAIN, &transcript, &sig_bytes) {
                tracing::warn!("rejected P2P screen watch with invalid Ed25519 signature");
                return;
            }

            let streamer_eph = EphemeralKeypair::generate();
            let streamer_epk = streamer_eph.public_bytes();
            let shared_secret = streamer_eph.diffie_hellman(viewer_epk);
            let cipher = SessionCipher::derive(
                Side::Streamer,
                shared_secret,
                &session.config.group_secret,
                room_id,
                session_id,
                streamer_epk,
                viewer_epk,
            );

            let acc_transcript = watch_accept_transcript(
                room_id,
                MediaKind::Screen,
                &session.user_id,
                &from_user,
                session_id,
                &viewer_epk,
                &streamer_epk,
            );
            let acc_sig = identity.sign(WATCH_ACC_DOMAIN, &acc_transcript);

            viewers.retain(|_, v| v.link.peer_user != from_user);

            // Refresh STUN candidates BEFORE punching so symmetric NATs predict
            // the exact next port that `maybe_punch` will allocate for this viewer.
            let fresh_candidates = if session.config.privacy_relay_only {
                Vec::new()
            } else if let Some(sock) = udp {
                let fresh = discover_candidates_on_socket(sock, &session.config).await;
                if fresh.is_empty() {
                    local_candidates.to_vec()
                } else {
                    fresh
                }
            } else {
                local_candidates.to_vec()
            };

            let relay_only = session.config.privacy_relay_only || candidates.is_empty();
            let link = PeerLink::new(
                from_user.clone(),
                ClientRole::ScreenWatch,
                session_id,
                cipher,
                parse_candidates(&candidates),
                relay_only,
                allow_ws_relay,
            );
            viewers.insert(
                session_id,
                ActiveViewer {
                    link,
                    decode_codecs,
                },
            );

            let chosen_codec = negotiate_codec(shared, viewers);
            sync_viewers(shared, viewers);
            shared.keyframe.store(true, Ordering::Relaxed);
            tracing::info!(
                viewer = %from_user,
                ?chosen_codec,
                candidates = candidates.len(),
                "accepted P2P screen viewer"
            );

            let accept = SignalingMsg::WatchAccept {
                from_user: session.user_id.clone(),
                to_user: from_user,
                from_pubkey: identity.pubkey_hex().to_owned(),
                kind: MediaKind::Screen,
                session_id,
                ephemeral_pk: hex_encode(&streamer_epk),
                signature: hex_encode(&acc_sig),
                candidates: fresh_candidates,
                chosen_codec,
            };
            if let Ok(text) = serde_json::to_string(&accept) {
                let _ = ws_tx.send(Message::Text(text.into()));
            }
            if let Some(viewer) = viewers.get_mut(&session_id) {
                viewer.link.maybe_punch(udp).await;
            }
        }
        SignalingMsg::StopWatch {
            session_id,
            kind: MediaKind::Screen,
            ..
        } => {
            if viewers.remove(&session_id).is_some() {
                negotiate_codec(shared, viewers);
                sync_viewers(shared, viewers);
            }
        }
        SignalingMsg::PeerLeft {
            user_id,
            role: ClientRole::ScreenWatch,
        } => {
            let before = viewers.len();
            viewers.retain(|_, v| v.link.peer_user != user_id);
            if viewers.len() != before {
                negotiate_codec(shared, viewers);
                sync_viewers(shared, viewers);
            }
        }
        _ => {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "peer packet handler updates transport source, stats, and sends retransmit replies"
)]
async fn handle_sender_peer_packet(
    session_id: u64,
    packet: &[u8],
    udp_from: Option<std::net::SocketAddr>,
    shared: &Arc<Shared>,
    viewers: &mut HashMap<u64, ActiveViewer>,
    history: &FragmentHistory,
    udp: Option<&UdpSocket>,
    relay_tx: Option<&mpsc::Sender<Message>>,
) {
    let Some(viewer) = viewers.get_mut(&session_id) else {
        return;
    };
    let Ok((kind, _, plaintext)) = viewer.link.cipher.open_packet(packet) else {
        return;
    };
    if let Some(from) = udp_from {
        viewer.link.note_udp_source(from);
    }
    if kind != KIND_CONTROL {
        return;
    }
    let Ok(ctrl) = ControlPacket::decode(&plaintext) else {
        return;
    };
    match ctrl {
        ControlPacket::Pli => {
            shared.keyframe.store(true, Ordering::Relaxed);
            shared.keyframe_requests.fetch_add(1, Ordering::Relaxed);
        }
        ControlPacket::Nack { frame_id, missing } => {
            for frag_idx in missing {
                if let Some(frag_bytes) = history.get(frame_id, frag_idx)
                    && let Ok(bytes) = viewer
                        .link
                        .send_encrypted(KIND_VIDEO_FRAG, frag_bytes, udp, relay_tx)
                        .await
                {
                    shared
                        .video_bytes
                        .fetch_add(bytes as u64, Ordering::Relaxed);
                    shared.resent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        ControlPacket::Ping(ts) => {
            let pong = ControlPacket::Pong(ts).encode();
            let _ = viewer
                .link
                .send_encrypted(KIND_CONTROL, &pong, udp, relay_tx)
                .await;
        }
        ControlPacket::ReceiverReport { loss_q8, .. } => {
            if loss_q8 > 25 {
                let cur = shared.target.load(Ordering::Relaxed);
                let lowered = (cur * 85 / 100).max(500_000);
                shared.target.store(lowered, Ordering::Relaxed);
            }
        }
        ControlPacket::Bye => {
            viewers.remove(&session_id);
            negotiate_codec(shared, viewers);
            sync_viewers(shared, viewers);
        }
        ControlPacket::CodecSwitch(_) | ControlPacket::Pong(_) => {}
    }
}

fn negotiate_codec(shared: &Arc<Shared>, viewers: &HashMap<u64, ActiveViewer>) -> VideoCodec {
    let offers = lock(&shared.offers).clone();
    let picked = offers
        .iter()
        .copied()
        .find(|codec| {
            viewers.values().all(|viewer| {
                viewer.decode_codecs.is_empty() || viewer.decode_codecs.contains(codec)
            })
        })
        .or_else(|| offers.last().copied())
        .unwrap_or(VideoCodec::H264);
    *lock(&shared.chosen) = Some(picked);
    picked
}

fn sync_viewers(shared: &Arc<Shared>, viewers: &HashMap<u64, ActiveViewer>) {
    let mut ids: Vec<String> = viewers.values().map(|v| v.link.peer_user.clone()).collect();
    ids.sort();
    ids.dedup();
    *lock(&shared.viewers) = ids;
}

/// Receives a remote peer's P2P screen share (video + Opus audio).
pub struct P2pStreamReceiver {
    frames: channel::Receiver<EncodedFrame>,
    sounds: Option<channel::Receiver<AudioFrame>>,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for P2pStreamReceiver {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl P2pStreamReceiver {
    pub fn start(session: P2pWatchSession, decodes: Vec<VideoCodec>) -> Result<Self> {
        let shared = Shared::new((0, 0), 0, decodes);
        let (frames_tx, frames_rx) = channel::sync_channel(4);
        let (sounds_tx, sounds_rx) = channel::sync_channel(16);
        let (stop, stop_rx) = oneshot::channel();
        let thread = spawn_thread("yapfast-p2p-recv", shared.clone(), move |shared| {
            Box::pin(
                async move { run_receiver(session, shared, frames_tx, sounds_tx, stop_rx).await },
            )
        })?;
        Ok(Self {
            frames: frames_rx,
            sounds: Some(sounds_rx),
            shared,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn next(&self, wait: Duration) -> Option<EncodedFrame> {
        self.frames.recv_timeout(wait).ok()
    }

    pub fn take_sounds(&mut self) -> Option<channel::Receiver<AudioFrame>> {
        self.sounds.take()
    }

    pub fn request_keyframe(&self) {
        self.shared.keyframe.store(true, Ordering::Relaxed);
    }

    pub fn link(&self) -> LinkState {
        lock(&self.shared.link).clone()
    }

    pub fn viewers(&self) -> Vec<String> {
        lock(&self.shared.viewers).clone()
    }
}

/// One request to watch: its own socket, session and keys.
struct WatchAttempt {
    udp: Option<Arc<UdpSocket>>,
    session_id: u64,
    eph: EphemeralKeypair,
    epk: [u8; 32],
    request: SignalingMsg,
    /// Where the streamer said it can be reached when it accepted before.
    known: Vec<std::net::SocketAddr>,
}

impl WatchAttempt {
    /// Prepares a request from a fresh socket. With `known`, the streamer's
    /// addresses from a request it accepted but never connected to, the
    /// socket first sends to each of them.
    ///
    /// Some NATs move a socket to another public port once a peer's packet
    /// arrives before the socket sent that peer anything. A streamer punches
    /// as soon as it accepts, so behind such a NAT the address the viewer
    /// gave it stops working. A fresh socket that sends first keeps its port.
    async fn start(
        session: &P2pWatchSession,
        room_id: &str,
        identity: &Identity,
        decode_codecs: Vec<VideoCodec>,
        known: Vec<std::net::SocketAddr>,
    ) -> Result<Self> {
        let (udp, candidates) = bind_udp_and_discover(&session.config).await?;
        let session_id = rand::random::<u64>().max(1);
        let eph = EphemeralKeypair::generate();
        let epk = eph.public_bytes();
        let transcript = watch_request_transcript(
            room_id,
            MediaKind::Screen,
            &session.user_id,
            &session.streamer_user_id,
            session_id,
            &epk,
        );
        let request = SignalingMsg::WatchRequest {
            from_user: session.user_id.clone(),
            to_user: session.streamer_user_id.clone(),
            from_pubkey: identity.pubkey_hex().to_owned(),
            kind: MediaKind::Screen,
            session_id,
            ephemeral_pk: hex_encode(&epk),
            signature: hex_encode(&identity.sign(WATCH_REQ_DOMAIN, &transcript)),
            candidates: if session.config.privacy_relay_only {
                Vec::new()
            } else {
                candidates
            },
            decode_codecs,
        };
        let attempt = Self {
            udp,
            session_id,
            eph,
            epk,
            request,
            known,
        };
        if !attempt.known.is_empty() {
            // Time for them to pass the NAT before the streamer hears of
            // the socket, and more than one as UDP loses some.
            for _ in 0..3 {
                attempt.prepunch().await;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        }
        Ok(attempt)
    }

    async fn prepunch(&self) {
        if let Some(udp) = &self.udp {
            for &addr in &self.known {
                let _ = udp.send_to(PREPUNCH, addr).await;
            }
        }
    }
}

async fn run_receiver(
    session: P2pWatchSession,
    shared: Arc<Shared>,
    frames_tx: channel::SyncSender<EncodedFrame>,
    sounds_tx: channel::SyncSender<AudioFrame>,
    mut stop_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let identity = Identity::load_or_create(session.identity_path.as_deref());
    let room_id = session.config.room_id(&session.channel_id);
    let decodes = lock(&shared.offers).clone();
    let mut attempt = tokio::select! {
        _ = &mut stop_rx => return Ok(()),
        res = WatchAttempt::start(&session, &room_id, &identity, decodes.clone(), Vec::new()) => res?,
    };
    let allow_ws_relay = !session.config.is_nostr();

    let mut sig = tokio::select! {
        _ = &mut stop_rx => return Ok(()),
        res = SignalingSession::connect(
            &session.config,
            &room_id,
            &session.user_id,
            ClientRole::ScreenWatch,
            &identity,
        ) => res?,
    };
    if let Some(list) = sig.initial_viewers.get(&session.streamer_user_id) {
        lock(&shared.viewers).clone_from(list);
    }

    sig.send_msg(&attempt.request);
    tracing::info!(
        streamer = %session.streamer_user_id,
        "requested P2P screen share"
    );

    let mut peer: Option<PeerLink> = None;
    let mut accepted_at = Instant::now();
    let mut heard_peer = false;
    let mut retries = 0;
    let mut last_prepunch = Instant::now();
    let mut sig_alive = true;
    let mut reassembler = FrameReassembler::default();
    let mut last_pli = Instant::now() - PLI_THROTTLE;
    let mut last_req = Instant::now();
    let mut last_peer_rx = Instant::now();
    let mut last_ping = Instant::now();
    let mut ping_seq = 1u64;
    let mut udp_buf = vec![0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_millis(40));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let accept_deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(accept_deadline);

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            () = &mut accept_deadline, if peer.is_none() => {
                bail!("P2P streamer did not respond in time");
            }
            ev = sig.events_rx.recv(), if sig_alive => {
                match ev {
                    Some(SignalingEvent::Msg(msg)) => {
                        match msg {
                            SignalingMsg::WatchAccept {
                                from_user,
                                to_user,
                                from_pubkey,
                                kind: MediaKind::Screen,
                                session_id: acc_sid,
                                ephemeral_pk,
                                signature,
                                candidates,
                                ..
                            } if from_user == session.streamer_user_id
                                && to_user == session.user_id
                                && acc_sid == attempt.session_id =>
                            {
                                let Some(streamer_epk) = hex_decode_fixed::<32>(&ephemeral_pk) else {
                                    bail!("invalid streamer ephemeral key");
                                };
                                let Some(sig_bytes) = hex_decode_fixed::<64>(&signature) else {
                                    bail!("invalid streamer signature");
                                };
                                let acc_transcript = watch_accept_transcript(
                                    &room_id,
                                    MediaKind::Screen,
                                    &from_user,
                                    &to_user,
                                    attempt.session_id,
                                    &attempt.epk,
                                    &streamer_epk,
                                );
                                if !Identity::verify(&from_pubkey, WATCH_ACC_DOMAIN, &acc_transcript, &sig_bytes) {
                                    bail!("streamer Ed25519 signature verification failed");
                                }
                                let shared_secret = attempt.eph.diffie_hellman(streamer_epk);
                                let cipher = SessionCipher::derive(
                                    Side::Viewer,
                                    shared_secret,
                                    &session.config.group_secret,
                                    &room_id,
                                    attempt.session_id,
                                    streamer_epk,
                                    attempt.epk,
                                );
                                let relay_only = session.config.privacy_relay_only || candidates.is_empty();
                                let mut addrs = parse_candidates(&candidates);
                                if !relay_only {
                                    for addr in &attempt.known {
                                        if !addrs.contains(addr) {
                                            addrs.push(*addr);
                                        }
                                    }
                                }
                                let mut link = PeerLink::new(
                                    from_user,
                                    ClientRole::ScreenShare,
                                    attempt.session_id,
                                    cipher,
                                    addrs,
                                    relay_only,
                                    allow_ws_relay,
                                );
                                link.maybe_punch(attempt.udp.as_deref()).await;
                                let pli = ControlPacket::Pli.encode();
                                let _ = link.send_encrypted(KIND_CONTROL, &pli, attempt.udp.as_deref(), sig.relay_tx.as_ref()).await;
                                last_pli = Instant::now();
                                last_peer_rx = Instant::now();
                                last_ping = Instant::now();
                                peer = Some(link);
                                accepted_at = Instant::now();
                                heard_peer = false;
                                tracing::info!(
                                    streamer = %session.streamer_user_id,
                                    candidates = candidates.len(),
                                    "connected to P2P screen share"
                                );
                                *lock(&shared.link) = LinkState::Connected;
                            }
                            SignalingMsg::WatchReject { reason, session_id: rej_sid, .. } if rej_sid == attempt.session_id => {
                                bail!("P2P stream rejected: {reason}");
                            }
                            SignalingMsg::PeerLeft { user_id, role: ClientRole::ScreenShare }
                                if user_id == session.streamer_user_id =>
                            {
                                break;
                            }
                            SignalingMsg::PeerState(peer_state)
                                if peer_state.user_id == session.streamer_user_id
                                    && !peer_state.streaming =>
                            {
                                break;
                            }
                            SignalingMsg::Viewers { streamer_user_id, viewers }
                                if streamer_user_id == session.streamer_user_id =>
                            {
                                *lock(&shared.viewers) = viewers;
                            }
                            _ => {}
                        }
                    }
                    Some(SignalingEvent::Relay { session_id: sid, packet, .. }) => {
                        if sid == attempt.session_id
                            && let Some(link) = peer.as_mut()
                        {
                            match handle_receiver_packet(
                                link,
                                &packet,
                                None,
                                &mut reassembler,
                                &frames_tx,
                                &sounds_tx,
                                &mut last_pli,
                                attempt.udp.as_deref(),
                                sig.relay_tx.as_ref(),
                            ).await {
                                PacketOutcome::Ignored => {}
                                PacketOutcome::Active => {
                                    last_peer_rx = Instant::now();
                                    heard_peer = true;
                                }
                                PacketOutcome::Ended => break,
                            }
                        }
                    }
                    Some(SignalingEvent::Closed(reason)) => {
                        if peer.as_ref().is_some_and(PeerLink::is_direct) {
                            tracing::warn!(%reason, "P2P watch signaling closed; continuing over direct UDP");
                            sig_alive = false;
                        } else {
                            bail!("{reason}");
                        }
                    }
                    None => {
                        if peer.as_ref().is_some_and(PeerLink::is_direct) {
                            tracing::warn!("P2P watch signaling ended; continuing over direct UDP");
                            sig_alive = false;
                        } else {
                            bail!("P2P signaling closed");
                        }
                    }
                }
            }
            udp_res = recv_udp(attempt.udp.as_deref(), &mut udp_buf), if attempt.udp.is_some() => {
                if let Ok((len, from)) = udp_res {
                    let pkt = &udp_buf[..len];
                    if let Some(link) = peer.as_mut() {
                        let was_direct = link.is_direct();
                        let handled_punch = link.handle_udp_punch(pkt, from, attempt.udp.as_deref()).await;
                        if handled_punch {
                            last_peer_rx = Instant::now();
                            heard_peer = true;
                        }
                        if !was_direct && link.is_direct() {
                            let pli = ControlPacket::Pli.encode();
                            let _ = link.send_encrypted(KIND_CONTROL, &pli, attempt.udp.as_deref(), sig.relay_tx.as_ref()).await;
                            last_pli = Instant::now();
                        }
                        if !handled_punch {
                            match handle_receiver_packet(
                                link,
                                pkt,
                                Some(from),
                                &mut reassembler,
                                &frames_tx,
                                &sounds_tx,
                                &mut last_pli,
                                attempt.udp.as_deref(),
                                sig.relay_tx.as_ref(),
                            ).await {
                                PacketOutcome::Ignored => {}
                                PacketOutcome::Active => {
                                    last_peer_rx = Instant::now();
                                    heard_peer = true;
                                }
                                PacketOutcome::Ended => break,
                            }
                        }
                    }
                }
            }
            _ = tick.tick() => {
                if peer.is_none() && last_req.elapsed() >= Duration::from_millis(2500) {
                    last_req = Instant::now();
                    sig.send_msg(&attempt.request);
                }
                if peer.is_none() && last_prepunch.elapsed() >= PREPUNCH_EVERY {
                    last_prepunch = Instant::now();
                    attempt.prepunch().await;
                }
                let silent = sig_alive
                    && attempt.udp.is_some()
                    && !heard_peer
                    && retries < DIRECT_RETRIES
                    && accepted_at.elapsed() >= DIRECT_RETRY_AFTER;
                if let Some(link) = peer.take_if(|link| silent && !link.relay_only) {
                    retries += 1;
                    tracing::info!(
                        streamer = %session.streamer_user_id,
                        retries,
                        "nothing came from the P2P streamer; asking again from a fresh socket"
                    );
                    attempt = tokio::select! {
                        _ = &mut stop_rx => return Ok(()),
                        res = WatchAttempt::start(
                            &session,
                            &room_id,
                            &identity,
                            decodes.clone(),
                            link.candidates,
                        ) => res?,
                    };
                    reassembler = FrameReassembler::default();
                    sig.send_msg(&attempt.request);
                    last_req = Instant::now();
                    last_prepunch = Instant::now();
                    accept_deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_secs(15));
                }
                if let Some(link) = peer.as_mut() {
                    link.maybe_punch(attempt.udp.as_deref()).await;
                    let now = Instant::now();
                    if last_ping.elapsed() >= PEER_PING_INTERVAL {
                        let ping = ControlPacket::Ping(ping_seq).encode();
                        ping_seq = ping_seq.wrapping_add(1);
                        let _ = link
                            .send_encrypted(KIND_CONTROL, &ping, attempt.udp.as_deref(), sig.relay_tx.as_ref())
                            .await;
                        last_ping = now;
                    }
                    let stall_limit = if link.is_direct() {
                        PEER_STALL_DIRECT
                    } else {
                        PEER_STALL_INITIAL
                    };
                    if last_peer_rx.elapsed() >= stall_limit {
                        bail!("the streamer stopped responding");
                    }
                    let poll_out = reassembler.poll(now);
                    send_reassembly_feedback(link, &poll_out.nacks, poll_out.request_pli, &mut last_pli, attempt.udp.as_deref(), sig.relay_tx.as_ref()).await;
                    if shared.keyframe.swap(false, Ordering::Relaxed)
                        && last_pli.elapsed() >= PLI_THROTTLE
                    {
                        reassembler.mark_awaiting_keyframe();
                        let pli = ControlPacket::Pli.encode();
                        let _ = link.send_encrypted(KIND_CONTROL, &pli, attempt.udp.as_deref(), sig.relay_tx.as_ref()).await;
                        last_pli = Instant::now();
                    }
                }
            }
        }
    }

    if let Some(link) = peer.as_mut() {
        let bye = ControlPacket::Bye.encode();
        let _ = link
            .send_encrypted(
                KIND_CONTROL,
                &bye,
                attempt.udp.as_deref(),
                sig.relay_tx.as_ref(),
            )
            .await;
    }
    sig.send_msg(&SignalingMsg::StopWatch {
        from_user: session.user_id,
        to_user: session.streamer_user_id,
        kind: MediaKind::Screen,
        session_id: attempt.session_id,
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    Ok(())
}

enum PacketOutcome {
    Ignored,
    Active,
    Ended,
}

#[allow(
    clippy::too_many_arguments,
    reason = "packet handler routes decrypted video, audio, and control feedback"
)]
async fn handle_receiver_packet(
    link: &mut PeerLink,
    packet: &[u8],
    udp_from: Option<std::net::SocketAddr>,
    reassembler: &mut FrameReassembler,
    frames_tx: &channel::SyncSender<EncodedFrame>,
    sounds_tx: &channel::SyncSender<AudioFrame>,
    last_pli: &mut Instant,
    udp: Option<&UdpSocket>,
    relay_tx: Option<&mpsc::Sender<Message>>,
) -> PacketOutcome {
    let Ok((kind, _, plaintext)) = link.cipher.open_packet(packet) else {
        return PacketOutcome::Ignored;
    };
    if let Some(from) = udp_from {
        link.note_udp_source(from);
    }
    match kind {
        KIND_VIDEO_FRAG => {
            if let Ok(frag) = decode_video_frag(&plaintext) {
                let res = reassembler.push(frag, Instant::now());
                send_reassembly_feedback(
                    link,
                    &res.nacks,
                    res.request_pli,
                    last_pli,
                    udp,
                    relay_tx,
                )
                .await;
                for frame in res.frames {
                    if frames_tx.try_send(frame).is_err() {
                        reassembler.mark_awaiting_keyframe();
                        if last_pli.elapsed() >= PLI_THROTTLE {
                            let pli = ControlPacket::Pli.encode();
                            let _ = link.send_encrypted(KIND_CONTROL, &pli, udp, relay_tx).await;
                            *last_pli = Instant::now();
                        }
                    }
                }
            }
        }
        KIND_AUDIO_OPUS => {
            if let Ok(audio) = decode_audio(&plaintext) {
                let _ = sounds_tx.try_send(audio);
            }
        }
        KIND_CONTROL => {
            if let Ok(ctrl) = ControlPacket::decode(&plaintext) {
                match ctrl {
                    ControlPacket::Bye => return PacketOutcome::Ended,
                    ControlPacket::Ping(ts) => {
                        let pong = ControlPacket::Pong(ts).encode();
                        let _ = link
                            .send_encrypted(KIND_CONTROL, &pong, udp, relay_tx)
                            .await;
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    PacketOutcome::Active
}

async fn send_reassembly_feedback(
    link: &mut PeerLink,
    nacks: &[(u32, Vec<u16>)],
    request_pli: bool,
    last_pli: &mut Instant,
    udp: Option<&UdpSocket>,
    relay_tx: Option<&mpsc::Sender<Message>>,
) {
    for (frame_id, missing) in nacks {
        let pkt = ControlPacket::Nack {
            frame_id: *frame_id,
            missing: missing.clone(),
        }
        .encode();
        let _ = link.send_encrypted(KIND_CONTROL, &pkt, udp, relay_tx).await;
    }
    if request_pli && last_pli.elapsed() >= PLI_THROTTLE {
        let pli = ControlPacket::Pli.encode();
        let _ = link.send_encrypted(KIND_CONTROL, &pli, udp, relay_tx).await;
        *last_pli = Instant::now();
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    /// The next request to watch, past the room's other news.
    async fn next_request(sig: &mut SignalingSession) -> (u64, [u8; 32], Vec<String>) {
        loop {
            if let Some(SignalingEvent::Msg(SignalingMsg::WatchRequest {
                session_id,
                ephemeral_pk,
                candidates,
                ..
            })) = sig.events_rx.recv().await
            {
                let key = hex_decode_fixed::<32>(&ephemeral_pk).unwrap();
                return (session_id, key, candidates);
            }
        }
    }

    /// A streamer that accepts but whose packets never come, as behind a NAT
    /// that moved the viewer's port: the viewer asks again from another
    /// socket, which sends to the streamer before the streamer hears of it.
    #[tokio::test]
    async fn a_viewer_nothing_reaches_asks_again_from_a_socket_that_sent_first() {
        let secret = "retry-secret";
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let server = p2p_signaling::start_server(bind, Some(bind), secret.to_owned())
            .await
            .unwrap();
        let config = P2pConfig {
            signaling_url: format!("ws://{}/ws", server.ws_addr),
            group_secret: secret.to_owned(),
            stun_addr: server.udp_addr.map(|addr| addr.to_string()),
            ..Default::default()
        };
        let room = config.room_id("channel");
        let identity = Identity::ephemeral();
        let mut sig =
            SignalingSession::connect(&config, &room, "1", ClientRole::ScreenShare, &identity)
                .await
                .unwrap();
        let udp = UdpSocket::bind(bind).await.unwrap();
        let here = udp.local_addr().unwrap();
        let accept = |session_id: u64, viewer: [u8; 32]| {
            let eph = EphemeralKeypair::generate();
            let transcript = watch_accept_transcript(
                &room,
                MediaKind::Screen,
                "1",
                "2",
                session_id,
                &viewer,
                &eph.public_bytes(),
            );
            let message = SignalingMsg::WatchAccept {
                from_user: "1".into(),
                to_user: "2".into(),
                from_pubkey: identity.pubkey_hex().to_owned(),
                kind: MediaKind::Screen,
                session_id,
                ephemeral_pk: hex_encode(&eph.public_bytes()),
                signature: hex_encode(&identity.sign(WATCH_ACC_DOMAIN, &transcript)),
                candidates: vec![here.to_string()],
                chosen_codec: VideoCodec::H264,
            };
            (eph, message)
        };
        let receiver = P2pStreamReceiver::start(
            P2pWatchSession {
                config: config.clone(),
                channel_id: "channel".into(),
                user_id: "2".into(),
                streamer_user_id: "1".into(),
                identity_path: None,
            },
            vec![VideoCodec::H264],
        )
        .unwrap();

        let (first, key, first_addrs) = next_request(&mut sig).await;
        sig.send_msg(&accept(first, key).1);
        let (second, key, addrs) = loop {
            // A request is sent again until its accept arrives.
            let request = next_request(&mut sig).await;
            if request.0 != first {
                break request;
            }
        };
        assert!(addrs.iter().all(|addr| !first_addrs.contains(addr)));
        // What had come by the time of the request, from the first socket too.
        let mut buf = [0u8; 2048];
        let mut sent_first = false;
        while let Ok((_, from)) = udp.try_recv_from(&mut buf) {
            sent_first |= addrs.contains(&from.to_string());
        }
        assert!(sent_first, "the new socket sends before the streamer does");

        let (eph, message) = accept(second, key);
        sig.send_msg(&message);
        let cipher = SessionCipher::derive(
            Side::Streamer,
            eph.diffie_hellman(key),
            secret,
            &room,
            second,
            eph.public_bytes(),
            key,
        );
        let mut link = PeerLink::new(
            "2".into(),
            ClientRole::ScreenWatch,
            second,
            cipher,
            parse_candidates(&addrs),
            false,
            true,
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !link.is_direct() {
                link.maybe_punch(Some(&udp)).await;
                let wait = Duration::from_millis(100);
                if let Ok(Ok((len, from))) =
                    tokio::time::timeout(wait, udp.recv_from(&mut buf)).await
                {
                    link.handle_udp_punch(&buf[..len], from, Some(&udp)).await;
                }
            }
        })
        .await
        .expect("the second request connects");
        assert_eq!(receiver.link(), LinkState::Connected);
    }
}
