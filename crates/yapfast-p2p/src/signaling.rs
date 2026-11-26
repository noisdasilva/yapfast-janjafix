//! Unified signaling session supporting both:
//! 1. **Zero-server encrypted Nostr ephemeral relays** (`nostr:wss://...`) —
//!    NIP-01 `kind: 25410` ephemeral events (never stored on disk by relays),
//!    signed with disposable per-connection BIP-340 Schnorr keys (`k256`), with
//!    the ENTIRE signaling payload encrypted using `XChaCha20-Poly1305` keyed
//!    by `HKDF(group_secret, room_id)`. Relays never see Discord IDs, user IDs,
//!    or IP candidates.
//! 2. **Private `p2p-signaling` server** (`ws://...` or `wss://...`) — adds
//!    binary E2EE relay fallback for strict double-CGNAT & Hide-IP mode.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use k256::schnorr::SigningKey as SchnorrSigningKey;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::{
    config::P2pConfig,
    identity::{Identity, hex_encode},
    protocol::{ClientRole, MediaKind, RoomPeer, SignalingMsg, decode_relay_frame},
    transport::{authenticate_ws, connect_ws},
};

/// NIP-01 ephemeral event kind (20000..=29999 are never persisted by relays).
const NOSTR_EPHEMERAL_KIND: u32 = 25410;
/// How often peers refresh their encrypted ephemeral presence in Nostr mode.
const PRESENCE_INTERVAL: Duration = Duration::from_secs(4);
/// Peer presence expires if no heartbeat is seen for this duration.
const PRESENCE_TTL: Duration = Duration::from_secs(12);
/// Maximum deduplicated Nostr event IDs kept in memory.
const MAX_SEEN_IDS: usize = 1024;

/// Events delivered from either signaling backend to `room.rs` / `screen.rs`.
pub enum SignalingEvent {
    Msg(SignalingMsg),
    /// Binary E2EE relay packet `(from_user, from_role, session_id, opaque_packet)`.
    Relay {
        from_user: String,
        from_role: ClientRole,
        session_id: u64,
        packet: Vec<u8>,
    },
    Closed(String),
}

/// Active signaling handle (works identically for Nostr zero-server & private WS).
pub struct SignalingSession {
    pub initial_peers: Vec<RoomPeer>,
    pub initial_viewers: HashMap<String, Vec<String>>,
    /// High-priority sender for JSON signaling messages (`Message::Text`).
    pub out_tx: mpsc::UnboundedSender<Message>,
    /// Bounded sender for E2EE binary relay packets (`Message::Binary`).
    /// Drops excess video packets instead of building multi-second TCP lag.
    pub relay_tx: Option<mpsc::Sender<Message>>,
    pub events_rx: mpsc::UnboundedReceiver<SignalingEvent>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for SignalingSession {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl SignalingSession {
    /// Connects to whichever signaling backend `config.signaling_url` specifies.
    pub async fn connect(
        config: &P2pConfig,
        room_id: &str,
        user_id: &str,
        role: ClientRole,
        identity: &Identity,
    ) -> Result<Self> {
        if config.is_nostr() {
            connect_nostr(config, room_id, user_id, role, identity).await
        } else {
            connect_private(config, room_id, user_id, role, identity).await
        }
    }

    pub fn send_msg(&self, msg: &SignalingMsg) {
        if let Ok(text) = serde_json::to_string(msg) {
            let _ = self.out_tx.send(Message::Text(text.into()));
        }
    }
}

async fn connect_private(
    config: &P2pConfig,
    room_id: &str,
    user_id: &str,
    role: ClientRole,
    identity: &Identity,
) -> Result<SignalingSession> {
    let ws_url = if config.signaling_url.contains('?') {
        format!("{}&room={room_id}", config.signaling_url)
    } else {
        format!("{}?room={room_id}", config.signaling_url)
    };
    let mut ws = connect_ws(&ws_url).await?;
    let (initial_peers, initial_viewers) =
        authenticate_ws(&mut ws, config, room_id, user_id, role, identity).await?;
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    // 24 whole frames/control messages (~400ms max burst at 60fps) keeps relay
    // latency tight without ever slicing a 1080p keyframe in half.
    let (relay_tx, mut relay_rx) = mpsc::channel::<Message>(24);
    let (events_tx, events_rx) = mpsc::unbounded_channel::<SignalingEvent>();

    let writer = tokio::spawn(async move {
        // Send RFC 6455 protocol pings every 25s so CGNAT routers and
        // Cloudflare Workers Hibernation edges never drop idle signaling
        // sockets (Cloudflare answers protocol pings at the edge without
        // waking the Durable Object or consuming request quota).
        let mut ping = tokio::time::interval(Duration::from_secs(25));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ping.tick().await;
        loop {
            tokio::select! {
                biased;
                msg = out_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if ws_sink.send(msg).await.is_err() {
                        break;
                    }
                }
                msg = relay_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if ws_sink.send(msg).await.is_err() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if ws_sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let reader = tokio::spawn(async move {
        while let Some(item) = ws_stream.next().await {
            match item {
                Ok(Message::Text(text)) => {
                    if let Ok(msg) = serde_json::from_str::<SignalingMsg>(&text)
                        && events_tx.send(SignalingEvent::Msg(msg)).is_err()
                    {
                        return;
                    }
                }
                Ok(Message::Binary(bin)) => {
                    if let Ok((from_user, from_role, session_id, packet)) = decode_relay_frame(&bin)
                        && events_tx
                            .send(SignalingEvent::Relay {
                                from_user: from_user.to_owned(),
                                from_role,
                                session_id,
                                packet: packet.to_vec(),
                            })
                            .is_err()
                    {
                        return;
                    }
                }
                Ok(Message::Close(_)) => {
                    let _ = events_tx.send(SignalingEvent::Closed(
                        "P2P signaling connection closed".into(),
                    ));
                    return;
                }
                Err(error) => {
                    let _ = events_tx.send(SignalingEvent::Closed(format!(
                        "P2P signaling error: {error}"
                    )));
                    return;
                }
                _ => {}
            }
        }
        let _ = events_tx.send(SignalingEvent::Closed("P2P signaling stream ended".into()));
    });

    Ok(SignalingSession {
        initial_peers,
        initial_viewers,
        out_tx,
        relay_tx: Some(relay_tx),
        events_rx,
        tasks: vec![writer, reader],
    })
}

/// Encrypted envelope carried inside NIP-01 `kind: 25410` event content.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
enum NostrPayload {
    /// Periodic or immediate encrypted presence announcement.
    Presence {
        user_id: String,
        role: ClientRole,
        pubkey: String,
        streaming: bool,
        filming: bool,
        #[serde(default)]
        watching: Option<String>,
        /// Ask other peers in the room to echo their presence immediately.
        #[serde(default)]
        ask_echo: bool,
        /// Monotonic per-connection sequence number to drop out-of-order relay deliveries.
        #[serde(default)]
        seq: u64,
    },
    /// Clean leave announcement.
    Leave { user_id: String, role: ClientRole },
    /// Point-to-point signaling message (`WatchRequest`/`WatchAccept`/`StopWatch`).
    Signal {
        sender_role: ClientRole,
        msg: SignalingMsg,
    },
}

struct NostrRoomCipher {
    cipher: XChaCha20Poly1305,
    signing: SchnorrSigningKey,
    nostr_pubkey_hex: String,
    room_tag: String,
}

impl NostrRoomCipher {
    fn new(group_secret: &str, room_id: &str) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(group_secret.as_bytes()), room_id.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(b"yapfast-p2p-nostr-sig-v1", &mut key)
            .expect("32 bytes is valid HKDF length");
        let signing = SchnorrSigningKey::random(&mut OsRng);
        let nostr_pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
        Self {
            cipher: XChaCha20Poly1305::new(&key.into()),
            signing,
            nostr_pubkey_hex,
            room_tag: room_id.to_owned(),
        }
    }

    fn build_event_json(&self, payload: &NostrPayload) -> Result<(String, String)> {
        let plain = serde_json::to_vec(payload)?;
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(&XNonce::from(nonce_bytes), plain.as_slice())
            .map_err(|_| anyhow::anyhow!("nostr signaling encrypt failed"))?;
        let mut blob = Vec::with_capacity(24 + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        let content = B64.encode(blob);

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let tags = serde_json::json!([["t", self.room_tag]]);
        let serialized = serde_json::to_string(&serde_json::json!([
            0,
            self.nostr_pubkey_hex,
            created_at,
            NOSTR_EPHEMERAL_KIND,
            tags,
            content
        ]))?;
        let id_bytes = Sha256::digest(serialized.as_bytes());
        let id_hex = hex_encode(&id_bytes);
        let mut aux_rand = [0u8; 32];
        OsRng.fill_bytes(&mut aux_rand);
        let sig = self
            .signing
            .sign_raw(&id_bytes, &aux_rand)
            .map_err(|_| anyhow::anyhow!("nostr BIP-340 Schnorr sign_raw failed"))?;
        let sig_hex = hex_encode(&sig.to_bytes());

        let event = serde_json::json!([
            "EVENT",
            {
                "id": id_hex,
                "pubkey": self.nostr_pubkey_hex,
                "created_at": created_at,
                "kind": NOSTR_EPHEMERAL_KIND,
                "tags": tags,
                "content": content,
                "sig": sig_hex
            }
        ]);
        Ok((id_hex, serde_json::to_string(&event)?))
    }

    fn decrypt_content(&self, content: &str) -> Option<NostrPayload> {
        let blob = B64.decode(content).ok()?;
        if blob.len() < 24 + 16 {
            return None;
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&blob[..24]);
        let plain = self
            .cipher
            .decrypt(&XNonce::from(nonce), &blob[24..])
            .ok()?;
        serde_json::from_slice(&plain).ok()
    }
}

struct SeenEvents {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl SeenEvents {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn insert(&mut self, id: String) -> bool {
        if !self.set.insert(id.clone()) {
            return false;
        }
        self.order.push_back(id);
        while self.order.len() > MAX_SEEN_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }
}

#[derive(Default)]
struct TrackedUser {
    pubkey: String,
    streaming: bool,
    filming: bool,
    call_seen: Option<Instant>,
    share_seen: Option<Instant>,
    watch_seen: Option<(Instant, String)>,
    call_seq: u64,
    share_seq: u64,
}

impl TrackedUser {
    fn peer(&self, user_id: &str) -> RoomPeer {
        RoomPeer {
            user_id: user_id.to_owned(),
            pubkey: self.pubkey.clone(),
            streaming: self.streaming && self.share_seen.is_some(),
            filming: self.filming && self.call_seen.is_some(),
        }
    }
}

async fn connect_nostr(
    config: &P2pConfig,
    room_id: &str,
    user_id: &str,
    role: ClientRole,
    identity: &Identity,
) -> Result<SignalingSession> {
    let relays = config.nostr_relays();
    if relays.is_empty() {
        bail!("no Nostr relay URLs configured in signaling_url");
    }

    // Connect to all relays in parallel. Once at least one connects, wait at
    // most 1.5s for the remaining relays so a single slow relay never stalls
    // joining or watching.
    let mut connected = Vec::new();
    let mut join_set = tokio::task::JoinSet::new();
    for url in relays {
        join_set.spawn(async move {
            let res = tokio::time::timeout(Duration::from_secs(6), connect_ws(&url)).await;
            (url, res)
        });
    }
    let mut extra_deadline: Option<tokio::time::Instant> = None;
    loop {
        let next = if let Some(deadline) = extra_deadline {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(joined)) => joined,
                Ok(None) | Err(_) => break,
            }
        } else {
            let Some(joined) = join_set.join_next().await else {
                break;
            };
            joined
        };
        match next {
            Ok((url, Ok(Ok(ws)))) => {
                if connected.is_empty() {
                    extra_deadline =
                        Some(tokio::time::Instant::now() + Duration::from_millis(1500));
                }
                connected.push((url, ws));
            }
            Ok((url, Ok(Err(error)))) => {
                tracing::warn!(%url, error = format!("{error:#}"), "could not connect to Nostr P2P relay");
            }
            Ok((url, Err(_))) => {
                tracing::warn!(%url, "timed out connecting to Nostr P2P relay");
            }
            Err(_) => {}
        }
    }
    join_set.abort_all();
    if connected.is_empty() {
        bail!("could not connect to any Nostr signaling relay");
    }
    let connected_urls: Vec<&str> = connected.iter().map(|(u, _)| u.as_str()).collect();
    tracing::info!(
        role = role.as_str(),
        relays = ?connected_urls,
        "connected to P2P Nostr signaling relays"
    );

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let (events_tx, events_rx) = mpsc::unbounded_channel::<SignalingEvent>();
    let (relay_in_tx, mut relay_in_rx) = mpsc::unbounded_channel::<(String, String)>();
    let mut relay_outs: Vec<mpsc::UnboundedSender<String>> = Vec::new();
    let mut tasks = Vec::new();

    let sub_req = serde_json::to_string(&serde_json::json!([
        "REQ",
        "yfp2p",
        {
            "kinds": [NOSTR_EPHEMERAL_KIND],
            "#t": [room_id]
        }
    ]))?;

    for (url, ws) in connected {
        let (mut ws_sink, mut ws_stream) = ws.split();
        let (r_tx, mut r_rx) = mpsc::unbounded_channel::<String>();
        let _ = r_tx.send(sub_req.clone());
        relay_outs.push(r_tx);

        let w = tokio::spawn(async move {
            while let Some(text) = r_rx.recv().await {
                if ws_sink.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        });
        let in_tx = relay_in_tx.clone();
        let r = tokio::spawn(async move {
            while let Some(item) = ws_stream.next().await {
                match item {
                    Ok(Message::Text(text)) => {
                        if in_tx.send((url.clone(), text.to_string())).is_err() {
                            return;
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
        });
        tasks.push(w);
        tasks.push(r);
    }
    drop(relay_in_tx);

    let cipher = NostrRoomCipher::new(&config.group_secret, room_id);
    let my_user = user_id.to_owned();
    let my_pubkey = identity.pubkey_hex().to_owned();

    let driver = tokio::spawn(async move {
        let mut seen = SeenEvents::new();
        let mut users: HashMap<String, TrackedUser> = HashMap::new();
        // A ScreenShare connection only exists while sharing; never advertise
        // `streaming: false` on startup or out-of-order relays will flap viewers.
        let mut my_streaming = role == ClientRole::ScreenShare;
        let mut my_filming = false;
        let mut my_watching: Option<String> = None;
        // Start sequence numbers from Unix milliseconds so a restarted worker
        // (e.g., starting a 2nd screen share) is always strictly newer than
        // any prior session's sequence number.
        let mut my_seq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let broadcast = |payload: &NostrPayload,
                         seen: &mut SeenEvents,
                         relay_outs: &[mpsc::UnboundedSender<String>]| {
            if let Ok((id, json)) = cipher.build_event_json(payload) {
                seen.insert(id);
                for tx in relay_outs {
                    let _ = tx.send(json.clone());
                }
            }
        };

        // Give relays a brief moment to register our REQ subscription before
        // asking existing peers to echo their presence.
        tokio::time::sleep(Duration::from_millis(120)).await;
        my_seq += 1;
        broadcast(
            &NostrPayload::Presence {
                user_id: my_user.clone(),
                role,
                pubkey: my_pubkey.clone(),
                streaming: my_streaming,
                filming: my_filming,
                watching: my_watching.clone(),
                ask_echo: true,
                seq: my_seq,
            },
            &mut seen,
            &relay_outs,
        );

        let mut second_echo_done = false;
        let second_echo = tokio::time::sleep(Duration::from_millis(1500));
        tokio::pin!(second_echo);
        let mut hb = tokio::time::interval(PRESENCE_INTERVAL);
        hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut expiry = tokio::time::interval(Duration::from_secs(2));
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                () = &mut second_echo, if !second_echo_done => {
                    second_echo_done = true;
                    my_seq += 1;
                    broadcast(
                        &NostrPayload::Presence {
                            user_id: my_user.clone(),
                            role,
                            pubkey: my_pubkey.clone(),
                            streaming: my_streaming,
                            filming: my_filming,
                            watching: my_watching.clone(),
                            ask_echo: true,
                            seq: my_seq,
                        },
                        &mut seen,
                        &relay_outs,
                    );
                }
                out_item = out_rx.recv() => {
                    let Some(msg) = out_item else {
                        broadcast(
                            &NostrPayload::Leave {
                                user_id: my_user.clone(),
                                role,
                            },
                            &mut seen,
                            &relay_outs,
                        );
                        return;
                    };
                    let Message::Text(text) = msg else {
                        // Binary relay frames aren't sent over public Nostr relays
                        // (Nostr mode uses Direct E2EE UDP via STUN).
                        continue;
                    };
                    let Ok(parsed) = serde_json::from_str::<SignalingMsg>(&text) else {
                        continue;
                    };
                    match &parsed {
                        SignalingMsg::UpdateState { streaming, filming } => {
                            if let Some(s) = streaming {
                                my_streaming = *s;
                            }
                            if let Some(f) = filming {
                                my_filming = *f;
                            }
                            my_seq += 1;
                            broadcast(
                                &NostrPayload::Presence {
                                    user_id: my_user.clone(),
                                    role,
                                    pubkey: my_pubkey.clone(),
                                    streaming: my_streaming,
                                    filming: my_filming,
                                    watching: my_watching.clone(),
                                    ask_echo: false,
                                    seq: my_seq,
                                },
                                &mut seen,
                                &relay_outs,
                            );
                        }
                        SignalingMsg::WatchRequest { to_user, kind: MediaKind::Screen, .. } => {
                            my_watching = Some(to_user.clone());
                            my_seq += 1;
                            broadcast(
                                &NostrPayload::Presence {
                                    user_id: my_user.clone(),
                                    role,
                                    pubkey: my_pubkey.clone(),
                                    streaming: my_streaming,
                                    filming: my_filming,
                                    watching: my_watching.clone(),
                                    ask_echo: false,
                                    seq: my_seq,
                                },
                                &mut seen,
                                &relay_outs,
                            );
                            broadcast(
                                &NostrPayload::Signal {
                                    sender_role: role,
                                    msg: parsed,
                                },
                                &mut seen,
                                &relay_outs,
                            );
                        }
                        SignalingMsg::StopWatch { kind: MediaKind::Screen, .. } => {
                            my_watching = None;
                            broadcast(
                                &NostrPayload::Signal {
                                    sender_role: role,
                                    msg: parsed,
                                },
                                &mut seen,
                                &relay_outs,
                            );
                        }
                        _ => {
                            broadcast(
                                &NostrPayload::Signal {
                                    sender_role: role,
                                    msg: parsed,
                                },
                                &mut seen,
                                &relay_outs,
                            );
                        }
                    }
                }
                in_item = relay_in_rx.recv() => {
                    let Some((relay_url, raw)) = in_item else {
                        let _ = events_tx.send(SignalingEvent::Closed(
                            "all Nostr signaling relays disconnected".into(),
                        ));
                        return;
                    };
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                        continue;
                    };
                    let Some(arr) = val.as_array() else { continue };
                    match arr.first().and_then(|v| v.as_str()) {
                        Some("EVENT") => {}
                        Some("OK") => {
                            if arr.get(2).and_then(serde_json::Value::as_bool) == Some(false) {
                                let reason = arr
                                    .get(3)
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown");
                                tracing::warn!(
                                    relay = %relay_url,
                                    reason,
                                    "Nostr relay rejected P2P signaling event"
                                );
                            }
                            continue;
                        }
                        Some("NOTICE") => {
                            let notice = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
                            tracing::debug!(relay = %relay_url, notice, "Nostr relay notice");
                            continue;
                        }
                        _ => continue,
                    }
                    let Some(ev) = arr.get(2) else { continue };
                    let Some(id) = ev.get("id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if !seen.insert(id.to_owned()) {
                        continue;
                    }
                    let Some(content) = ev.get("content").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    // AEAD decrypts & authenticates using HKDF(group_secret, room_id).
                    // Any event from another fork or wrong secret is silently dropped.
                    let Some(payload) = cipher.decrypt_content(content) else {
                        continue;
                    };
                    match payload {
                        NostrPayload::Presence {
                            user_id: peer_uid,
                            role: peer_role,
                            pubkey,
                            streaming,
                            filming,
                            watching,
                            ask_echo,
                            seq,
                        } => {
                            if peer_uid == my_user && peer_role == role {
                                continue;
                            }
                            let now = Instant::now();
                            let entry = users.entry(peer_uid.clone()).or_default();
                            if entry.pubkey.is_empty() || peer_role == ClientRole::Call {
                                entry.pubkey = pubkey;
                            }
                            let mut share_stopped = false;
                            match peer_role {
                                ClientRole::Call => {
                                    if seq > 0 && seq < entry.call_seq {
                                        continue;
                                    }
                                    if seq > 0 {
                                        entry.call_seq = seq;
                                    }
                                    entry.call_seen = Some(now);
                                    entry.filming = filming;
                                }
                                ClientRole::ScreenShare => {
                                    if seq > 0 && seq < entry.share_seq {
                                        continue;
                                    }
                                    if seq > 0 {
                                        entry.share_seq = seq;
                                    }
                                    let was_streaming = entry.streaming && entry.share_seen.is_some();
                                    entry.share_seen = Some(now);
                                    entry.streaming = streaming;
                                    if was_streaming && !streaming {
                                        entry.share_seq = 0;
                                        share_stopped = true;
                                    }
                                }
                                ClientRole::ScreenWatch => {
                                    entry.watch_seen = watching.map(|w| (now, w));
                                }
                            }
                            let peer_state = entry.peer(&peer_uid);
                            let _ = events_tx.send(SignalingEvent::Msg(SignalingMsg::PeerState(
                                peer_state,
                            )));
                            if share_stopped {
                                let _ = events_tx.send(SignalingEvent::Msg(SignalingMsg::PeerLeft {
                                    user_id: peer_uid.clone(),
                                    role: ClientRole::ScreenShare,
                                }));
                            }
                            emit_viewers(&users, &events_tx);

                            if ask_echo {
                                my_seq += 1;
                                broadcast(
                                    &NostrPayload::Presence {
                                        user_id: my_user.clone(),
                                        role,
                                        pubkey: my_pubkey.clone(),
                                        streaming: my_streaming,
                                        filming: my_filming,
                                        watching: my_watching.clone(),
                                        ask_echo: false,
                                        seq: my_seq,
                                    },
                                    &mut seen,
                                    &relay_outs,
                                );
                            }
                        }
                        NostrPayload::Leave {
                            user_id: peer_uid,
                            role: peer_role,
                        } => {
                            if let Some(entry) = users.get_mut(&peer_uid) {
                                match peer_role {
                                    ClientRole::Call => {
                                        entry.call_seen = None;
                                        entry.filming = false;
                                        entry.call_seq = 0;
                                    }
                                    ClientRole::ScreenShare => {
                                        entry.share_seen = None;
                                        entry.streaming = false;
                                        entry.share_seq = 0;
                                    }
                                    ClientRole::ScreenWatch => {
                                        entry.watch_seen = None;
                                    }
                                }
                            }
                            let _ = events_tx.send(SignalingEvent::Msg(SignalingMsg::PeerLeft {
                                user_id: peer_uid,
                                role: peer_role,
                            }));
                            emit_viewers(&users, &events_tx);
                        }
                        NostrPayload::Signal { sender_role: _, msg } => {
                            if should_deliver_to(&msg, &my_user, role) {
                                let _ = events_tx.send(SignalingEvent::Msg(msg));
                            }
                        }
                    }
                }
                _ = hb.tick() => {
                    my_seq += 1;
                    broadcast(
                        &NostrPayload::Presence {
                            user_id: my_user.clone(),
                            role,
                            pubkey: my_pubkey.clone(),
                            streaming: my_streaming,
                            filming: my_filming,
                            watching: my_watching.clone(),
                            ask_echo: false,
                            seq: my_seq,
                        },
                        &mut seen,
                        &relay_outs,
                    );
                }
                _ = expiry.tick() => {
                    let now = Instant::now();
                    let mut left = Vec::new();
                    for (uid, entry) in &mut users {
                        if entry.call_seen.is_some_and(|t| now.duration_since(t) > PRESENCE_TTL) {
                            entry.call_seen = None;
                            entry.filming = false;
                            left.push((uid.clone(), ClientRole::Call));
                        }
                        if entry.share_seen.is_some_and(|t| now.duration_since(t) > PRESENCE_TTL) {
                            entry.share_seen = None;
                            entry.streaming = false;
                            left.push((uid.clone(), ClientRole::ScreenShare));
                        }
                        if entry.watch_seen.as_ref().is_some_and(|(t, _)| now.duration_since(*t) > PRESENCE_TTL) {
                            entry.watch_seen = None;
                            left.push((uid.clone(), ClientRole::ScreenWatch));
                        }
                    }
                    if !left.is_empty() {
                        for (uid, r) in left {
                            let _ = events_tx.send(SignalingEvent::Msg(SignalingMsg::PeerLeft {
                                user_id: uid,
                                role: r,
                            }));
                        }
                        emit_viewers(&users, &events_tx);
                    }
                }
            }
        }
    });
    tasks.push(driver);

    Ok(SignalingSession {
        initial_peers: Vec::new(),
        initial_viewers: HashMap::new(),
        out_tx,
        relay_tx: None,
        events_rx,
        tasks,
    })
}

fn should_deliver_to(msg: &SignalingMsg, my_user: &str, my_role: ClientRole) -> bool {
    match msg {
        SignalingMsg::WatchRequest { to_user, kind, .. }
        | SignalingMsg::StopWatch { to_user, kind, .. } => {
            let expected = match kind {
                MediaKind::Screen => ClientRole::ScreenShare,
                MediaKind::Camera => ClientRole::Call,
            };
            to_user == my_user && my_role == expected
        }
        SignalingMsg::WatchAccept { to_user, kind, .. }
        | SignalingMsg::WatchReject { to_user, kind, .. } => {
            let expected = match kind {
                MediaKind::Screen => ClientRole::ScreenWatch,
                MediaKind::Camera => ClientRole::Call,
            };
            to_user == my_user && my_role == expected
        }
        _ => true,
    }
}

fn emit_viewers(
    users: &HashMap<String, TrackedUser>,
    events_tx: &mpsc::UnboundedSender<SignalingEvent>,
) {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (uid, entry) in users {
        if entry.share_seen.is_some() && entry.streaming {
            map.entry(uid.clone()).or_default();
        }
    }
    for (uid, entry) in users {
        if let Some((_, streamer)) = &entry.watch_seen {
            map.entry(streamer.clone()).or_default().push(uid.clone());
        }
    }
    for (streamer_user_id, mut viewers) in map {
        viewers.sort();
        viewers.dedup();
        let _ = events_tx.send(SignalingEvent::Msg(SignalingMsg::Viewers {
            streamer_user_id,
            viewers,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nostr_event_encrypts_and_rejects_wrong_secret() {
        let good = NostrRoomCipher::new("secret-one", "room-abc");
        let bad = NostrRoomCipher::new("secret-two", "room-abc");
        let payload = NostrPayload::Presence {
            user_id: "12345".into(),
            role: ClientRole::Call,
            pubkey: "abcd".into(),
            streaming: true,
            filming: false,
            watching: None,
            ask_echo: false,
            seq: 1,
        };
        let (id, json) = good.build_event_json(&payload).unwrap();
        assert_eq!(id.len(), 64);
        assert!(
            !json.contains("12345"),
            "user id must never appear in plaintext"
        );

        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let ev = &parsed[1];
        let content = ev["content"].as_str().unwrap();
        assert!(good.decrypt_content(content).is_some());
        assert!(bad.decrypt_content(content).is_none());

        // Verify BIP-340 Schnorr signature matches NIP-01 (raw 32-byte event id).
        let id_bytes = crate::identity::hex_decode_fixed::<32>(&id).unwrap();
        let sig_bytes =
            crate::identity::hex_decode_fixed::<64>(ev["sig"].as_str().unwrap()).unwrap();
        let pk_bytes =
            crate::identity::hex_decode_fixed::<32>(ev["pubkey"].as_str().unwrap()).unwrap();
        let vk = k256::schnorr::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig = k256::schnorr::Signature::try_from(sig_bytes.as_slice()).unwrap();
        vk.verify_raw(&id_bytes, &sig)
            .expect("NIP-01 BIP-340 signature must verify against raw 32-byte event id");
    }
}
