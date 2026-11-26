//! Private signaling + E2EE binary relay + lightweight UDP address-discovery
//! server for Yapfast P2P fork builds.
//!
//! Security properties:
//! - Authenticates every WebSocket with HMAC-SHA256 challenge-response keyed by
//!   `group_secret` (the secret is never sent on the wire).
//! - Rooms are opaque hashes (`HMAC(group_secret, channel_id)`); this server
//!   never learns real Discord channel IDs.
//! - Binary relay frames carry opaque XChaCha20-Poly1305 ciphertext; this
//!   server never sees video, audio, or session keys.
//! - Never logs secrets or peer IP addresses at info level.

use std::{collections::HashMap, fmt::Write as _, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, mpsc, oneshot},
};
use tokio_tungstenite::tungstenite::Message;

type HmacSha256 = Hmac<Sha256>;

const RELAY_MAGIC: u8 = 0x01;
const UDP_PROBE_MAGIC: &[u8] = b"YFP2P_PROBE!";
const UDP_PROBE_REPLY_PREFIX: &[u8] = b"YFP2P_ADDR:";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    Call,
    ScreenShare,
    ScreenWatch,
}

impl ClientRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::ScreenShare => "screen_share",
            Self::ScreenWatch => "screen_watch",
        }
    }

    fn to_wire_u8(self) -> u8 {
        match self {
            Self::Call => 1,
            Self::ScreenShare => 2,
            Self::ScreenWatch => 3,
        }
    }

    fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Call),
            2 => Some(Self::ScreenShare),
            3 => Some(Self::ScreenWatch),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Screen,
    Camera,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoomPeer {
    pub user_id: String,
    pub pubkey: String,
    pub streaming: bool,
    pub filming: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SignalingMsg {
    Challenge {
        nonce: String,
    },
    Auth {
        room_id: String,
        user_id: String,
        role: ClientRole,
        pubkey: String,
        auth_tag: String,
    },
    AuthOk {
        peers: Vec<RoomPeer>,
        viewers: HashMap<String, Vec<String>>,
    },
    AuthError {
        reason: String,
    },
    UpdateState {
        #[serde(default)]
        streaming: Option<bool>,
        #[serde(default)]
        filming: Option<bool>,
    },
    PeerState(RoomPeer),
    PeerLeft {
        user_id: String,
        role: ClientRole,
    },
    Viewers {
        streamer_user_id: String,
        viewers: Vec<String>,
    },
    WatchRequest {
        from_user: String,
        to_user: String,
        from_pubkey: String,
        kind: MediaKind,
        session_id: u64,
        ephemeral_pk: String,
        signature: String,
        candidates: Vec<String>,
        decode_codecs: Vec<serde_json::Value>,
    },
    WatchAccept {
        from_user: String,
        to_user: String,
        from_pubkey: String,
        kind: MediaKind,
        session_id: u64,
        ephemeral_pk: String,
        signature: String,
        candidates: Vec<String>,
        chosen_codec: serde_json::Value,
    },
    WatchReject {
        from_user: String,
        to_user: String,
        kind: MediaKind,
        session_id: u64,
        reason: String,
    },
    StopWatch {
        from_user: String,
        to_user: String,
        kind: MediaKind,
        session_id: u64,
    },
}

struct ClientSlot {
    conn_id: u64,
    tx: mpsc::UnboundedSender<Message>,
    relay_tx: mpsc::Sender<Message>,
}

#[derive(Default)]
struct UserEntry {
    pubkey: String,
    streaming: bool,
    filming: bool,
    call: Option<ClientSlot>,
    screen_share: Option<ClientSlot>,
    screen_watch: Option<ClientSlot>,
    /// If this user's `screen_watch` is watching a streamer, which streamer user_id.
    watching_streamer: Option<String>,
}

impl UserEntry {
    fn is_empty(&self) -> bool {
        self.call.is_none() && self.screen_share.is_none() && self.screen_watch.is_none()
    }

    fn peer(&self, user_id: &str) -> RoomPeer {
        RoomPeer {
            user_id: user_id.to_owned(),
            pubkey: self.pubkey.clone(),
            streaming: self.streaming && self.screen_share.is_some(),
            filming: self.filming && self.call.is_some(),
        }
    }

    fn slot(&self, role: ClientRole) -> Option<&ClientSlot> {
        match role {
            ClientRole::Call => self.call.as_ref(),
            ClientRole::ScreenShare => self.screen_share.as_ref(),
            ClientRole::ScreenWatch => self.screen_watch.as_ref(),
        }
    }

    fn slot_mut(&mut self, role: ClientRole) -> &mut Option<ClientSlot> {
        match role {
            ClientRole::Call => &mut self.call,
            ClientRole::ScreenShare => &mut self.screen_share,
            ClientRole::ScreenWatch => &mut self.screen_watch,
        }
    }
}

#[derive(Default)]
struct Room {
    users: HashMap<String, UserEntry>,
}

impl Room {
    fn peers_snapshot(&self) -> Vec<RoomPeer> {
        self.users
            .iter()
            .filter(|(_, u)| u.call.is_some() || u.screen_share.is_some())
            .map(|(uid, u)| u.peer(uid))
            .collect()
    }

    fn viewers_map(&self) -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for (uid, entry) in &self.users {
            if entry.screen_watch.is_some()
                && let Some(streamer) = &entry.watching_streamer
            {
                map.entry(streamer.clone()).or_default().push(uid.clone());
            }
        }
        for list in map.values_mut() {
            list.sort();
            list.dedup();
        }
        map
    }

    fn broadcast_all(&self, msg: &SignalingMsg) {
        let Ok(text) = serde_json::to_string(msg) else {
            return;
        };
        let frame = Message::Text(text.into());
        for entry in self.users.values() {
            for slot in [&entry.call, &entry.screen_share, &entry.screen_watch]
                .into_iter()
                .flatten()
            {
                let _ = slot.tx.send(frame.clone());
            }
        }
    }

    fn send_to(&self, user_id: &str, role: ClientRole, msg: &SignalingMsg) {
        if let Some(entry) = self.users.get(user_id)
            && let Some(slot) = entry.slot(role)
            && let Ok(text) = serde_json::to_string(msg)
        {
            let _ = slot.tx.send(Message::Text(text.into()));
        }
    }
}

struct State {
    secret: String,
    rooms: Mutex<HashMap<String, Room>>,
    next_conn_id: std::sync::atomic::AtomicU64,
}

/// Handle to a running signaling + relay server. Dropping it stops the server.
pub struct ServerHandle {
    pub ws_addr: SocketAddr,
    pub udp_addr: Option<SocketAddr>,
    _stop: oneshot::Sender<()>,
}

/// Starts the signaling WebSocket server (and optional UDP address-discovery
/// echo responder). Pass port `0` for ephemeral ports in tests.
pub async fn start_server(
    ws_bind: SocketAddr,
    udp_bind: Option<SocketAddr>,
    secret: String,
) -> Result<ServerHandle> {
    let listener = TcpListener::bind(ws_bind)
        .await
        .with_context(|| format!("could not bind TCP {ws_bind}"))?;
    let ws_addr = listener.local_addr()?;

    let udp = match udp_bind {
        Some(addr) => Some(
            UdpSocket::bind(addr)
                .await
                .with_context(|| format!("could not bind UDP {addr}"))?,
        ),
        None => None,
    };
    let udp_addr = udp.as_ref().and_then(|s| s.local_addr().ok());

    let state = Arc::new(State {
        secret,
        rooms: Mutex::new(HashMap::new()),
        next_conn_id: std::sync::atomic::AtomicU64::new(1),
    });

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    if let Some(udp_sock) = udp {
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((len, from)) = udp_sock.recv_from(&mut buf).await {
                if &buf[..len] == UDP_PROBE_MAGIC {
                    let reply = format!(
                        "{}{}",
                        std::str::from_utf8(UDP_PROBE_REPLY_PREFIX).unwrap_or(""),
                        from
                    );
                    let _ = udp_sock.send_to(reply.as_bytes(), from).await;
                }
            }
        });
    }

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _ = handle_client(stream, st).await;
                        });
                    }
                }
            }
        }
    });

    Ok(ServerHandle {
        ws_addr,
        udp_addr,
        _stop: stop_tx,
    })
}

async fn handle_client(stream: TcpStream, state: Arc<State>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let ws = tokio_tungstenite::accept_async(stream).await?;
    let (mut sink, mut rx) = ws.split();

    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let challenge = hex_encode(&nonce_bytes);
    sink.send(Message::Text(
        serde_json::to_string(&SignalingMsg::Challenge {
            nonce: challenge.clone(),
        })?
        .into(),
    ))
    .await?;

    // Wait for Auth message.
    let (room_id, user_id, role, pubkey) = loop {
        let Some(Ok(msg)) = rx.next().await else {
            return Ok(());
        };
        if let Message::Text(text) = msg {
            match serde_json::from_str::<SignalingMsg>(&text) {
                Ok(SignalingMsg::Auth {
                    room_id,
                    user_id,
                    role,
                    pubkey,
                    auth_tag: provided,
                }) => {
                    let expected = compute_auth_tag(
                        &state.secret,
                        &challenge,
                        &room_id,
                        &user_id,
                        role.as_str(),
                        &pubkey,
                    );
                    if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
                        let _ = sink
                            .send(Message::Text(
                                serde_json::to_string(&SignalingMsg::AuthError {
                                    reason: "invalid group secret".into(),
                                })?
                                .into(),
                            ))
                            .await;
                        return Ok(());
                    }
                    break (room_id, user_id, role, pubkey);
                }
                _ => return Ok(()),
            }
        }
    };

    let conn_id = state
        .next_conn_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let (relay_tx, mut relay_rx) = mpsc::channel::<Message>(64);
    let writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(std::time::Duration::from_secs(25));
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ping.tick().await;
        loop {
            tokio::select! {
                biased;
                msg = out_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if sink.send(msg).await.is_err() {
                        break;
                    }
                }
                msg = relay_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if sink.send(msg).await.is_err() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    {
        let mut rooms = state.rooms.lock().await;
        let room = rooms.entry(room_id.clone()).or_default();
        let entry = room.users.entry(user_id.clone()).or_default();
        if entry.pubkey.is_empty() || role == ClientRole::Call {
            entry.pubkey = pubkey;
        }
        *entry.slot_mut(role) = Some(ClientSlot {
            conn_id,
            tx: tx.clone(),
            relay_tx: relay_tx.clone(),
        });
        let peer_state = entry.peer(&user_id);
        let auth_ok = SignalingMsg::AuthOk {
            peers: room.peers_snapshot(),
            viewers: room.viewers_map(),
        };
        let _ = tx.send(Message::Text(serde_json::to_string(&auth_ok)?.into()));
        room.broadcast_all(&SignalingMsg::PeerState(peer_state));
    }

    while let Some(Ok(msg)) = rx.next().await {
        match msg {
            Message::Text(text) => {
                let Ok(parsed) = serde_json::from_str::<SignalingMsg>(&text) else {
                    continue;
                };
                let mut rooms = state.rooms.lock().await;
                let Some(room) = rooms.get_mut(&room_id) else {
                    break;
                };
                match parsed {
                    SignalingMsg::UpdateState { streaming, filming } => {
                        let mut changed_peer = None;
                        if let Some(entry) = room.users.get_mut(&user_id) {
                            if let Some(s) = streaming
                                && role == ClientRole::ScreenShare
                            {
                                entry.streaming = s;
                            }
                            if let Some(f) = filming
                                && role == ClientRole::Call
                            {
                                entry.filming = f;
                            }
                            changed_peer = Some(entry.peer(&user_id));
                        }
                        if let Some(peer) = changed_peer {
                            room.broadcast_all(&SignalingMsg::PeerState(peer));
                        }
                    }
                    SignalingMsg::WatchRequest {
                        ref to_user, kind, ..
                    } => {
                        let target_role = match kind {
                            MediaKind::Screen => ClientRole::ScreenShare,
                            MediaKind::Camera => ClientRole::Call,
                        };
                        if kind == MediaKind::Screen && role == ClientRole::ScreenWatch {
                            let streamer = to_user.clone();
                            if let Some(entry) = room.users.get_mut(&user_id) {
                                entry.watching_streamer = Some(streamer.clone());
                            }
                            let viewers = room.viewers_map().remove(&streamer).unwrap_or_default();
                            room.broadcast_all(&SignalingMsg::Viewers {
                                streamer_user_id: streamer,
                                viewers,
                            });
                        }
                        room.send_to(to_user, target_role, &parsed);
                    }
                    SignalingMsg::WatchAccept {
                        ref to_user, kind, ..
                    }
                    | SignalingMsg::WatchReject {
                        ref to_user, kind, ..
                    } => {
                        let target_role = match kind {
                            MediaKind::Screen => ClientRole::ScreenWatch,
                            MediaKind::Camera => ClientRole::Call,
                        };
                        room.send_to(to_user, target_role, &parsed);
                    }
                    SignalingMsg::StopWatch {
                        ref to_user, kind, ..
                    } => {
                        let target_role = match kind {
                            MediaKind::Screen => ClientRole::ScreenShare,
                            MediaKind::Camera => ClientRole::Call,
                        };
                        if kind == MediaKind::Screen && role == ClientRole::ScreenWatch {
                            let old = room
                                .users
                                .get_mut(&user_id)
                                .and_then(|e| e.watching_streamer.take());
                            if let Some(streamer) = old {
                                let viewers =
                                    room.viewers_map().remove(&streamer).unwrap_or_default();
                                room.broadcast_all(&SignalingMsg::Viewers {
                                    streamer_user_id: streamer,
                                    viewers,
                                });
                            }
                        }
                        room.send_to(to_user, target_role, &parsed);
                    }
                    _ => {}
                }
            }
            Message::Binary(bin) => {
                // Opaque E2EE binary relay frame:
                // [0x01][to_role: u8][session_id: u64][to_user_len: u16][to_user][payload]
                // Forwarded replacing peer_user with sender's user_id and role.
                if let Some((to_user, to_role, session_id, payload)) = decode_relay(&bin) {
                    let rooms = state.rooms.lock().await;
                    if let Some(room) = rooms.get(&room_id)
                        && let Some(target_entry) = room.users.get(to_user)
                        && let Some(slot) = target_entry.slot(to_role)
                    {
                        let fwd = encode_relay(&user_id, role, session_id, payload);
                        // Drop excess binary relay frames when the viewer's TCP link
                        // is saturated so we never build multi-second bufferbloat.
                        let _ = slot.relay_tx.try_send(Message::Binary(fwd.into()));
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Disconnect cleanup.
    {
        let mut rooms = state.rooms.lock().await;
        if let Some(room) = rooms.get_mut(&room_id) {
            let mut cleared_watcher_of = None;
            let mut should_broadcast_left = false;
            if let Some(entry) = room.users.get_mut(&user_id) {
                let matches = entry.slot(role).is_some_and(|slot| slot.conn_id == conn_id);
                if matches {
                    *entry.slot_mut(role) = None;
                    should_broadcast_left = true;
                    match role {
                        ClientRole::ScreenShare => entry.streaming = false,
                        ClientRole::Call => entry.filming = false,
                        ClientRole::ScreenWatch => {
                            cleared_watcher_of = entry.watching_streamer.take();
                        }
                    }
                }
                if entry.is_empty() {
                    room.users.remove(&user_id);
                }
            }
            if should_broadcast_left {
                room.broadcast_all(&SignalingMsg::PeerLeft {
                    user_id: user_id.clone(),
                    role,
                });
            }
            if let Some(streamer) = cleared_watcher_of {
                let viewers = room.viewers_map().remove(&streamer).unwrap_or_default();
                room.broadcast_all(&SignalingMsg::Viewers {
                    streamer_user_id: streamer,
                    viewers,
                });
            }
            if room.users.is_empty() {
                rooms.remove(&room_id);
            }
        }
    }
    drop(tx);
    drop(relay_tx);
    let _ = writer.await;
    Ok(())
}

fn decode_relay(bytes: &[u8]) -> Option<(&str, ClientRole, u64, &[u8])> {
    if bytes.len() < 12 || bytes[0] != RELAY_MAGIC {
        return None;
    }
    let role = ClientRole::from_wire_u8(bytes[1])?;
    let session_id = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
    let peer_len = usize::from(u16::from_be_bytes(bytes[10..12].try_into().ok()?));
    if bytes.len() < 12 + peer_len {
        return None;
    }
    let peer_user = std::str::from_utf8(&bytes[12..12 + peer_len]).ok()?;
    Some((peer_user, role, session_id, &bytes[12 + peer_len..]))
}

fn encode_relay(peer_user: &str, role: ClientRole, session_id: u64, payload: &[u8]) -> Vec<u8> {
    let peer_bytes = peer_user.as_bytes();
    let peer_len = u16::try_from(peer_bytes.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(12 + usize::from(peer_len) + payload.len());
    out.push(RELAY_MAGIC);
    out.push(role.to_wire_u8());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&peer_len.to_be_bytes());
    out.extend_from_slice(&peer_bytes[..usize::from(peer_len)]);
    out.extend_from_slice(payload);
    out
}

fn compute_auth_tag(
    secret: &str,
    challenge: &str,
    room_id: &str,
    user_id: &str,
    role: &str,
    pubkey: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(b"yapfast-p2p-auth-v1:");
    for part in [challenge, room_id, user_id, role, pubkey] {
        mac.update(part.as_bytes());
        mac.update(b"\x1f");
    }
    hex_encode(&mac.finalize().into_bytes())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
