//! Shared signaling messages, media frame types, and binary relay framing.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Role of a signaling WebSocket connection in a room.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    /// Main call process: presence + P2P camera broadcast & watch.
    Call,
    /// Dedicated child stream-worker process sharing this user's screen.
    ScreenShare,
    /// Dedicated child stream-worker process watching someone's screen.
    ScreenWatch,
}

impl ClientRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::ScreenShare => "screen_share",
            Self::ScreenWatch => "screen_watch",
        }
    }

    pub fn to_wire_u8(self) -> u8 {
        match self {
            Self::Call => 1,
            Self::ScreenShare => 2,
            Self::ScreenWatch => 3,
        }
    }

    pub fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Call),
            2 => Some(Self::ScreenShare),
            3 => Some(Self::ScreenWatch),
            _ => None,
        }
    }
}

/// Whether a P2P media session carries a Go Live screen share or a call camera.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Screen,
    Camera,
}

/// Video codec carried over P2P (mirrors Yapfast's native codecs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    Vp8,
    H264,
    H265,
    Av1,
}

impl VideoCodec {
    pub fn name(self) -> &'static str {
        match self {
            Self::Vp8 => "VP8",
            Self::H264 => "H264",
            Self::H265 => "H265",
            Self::Av1 => "AV1",
        }
    }

    pub fn to_wire_u8(self) -> u8 {
        match self {
            Self::Vp8 => 1,
            Self::H264 => 2,
            Self::H265 => 3,
            Self::Av1 => 4,
        }
    }

    pub fn from_wire_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Vp8),
            2 => Some(Self::H264),
            3 => Some(Self::H265),
            4 => Some(Self::Av1),
            _ => None,
        }
    }
}

/// Video orientation metadata (quarter turns clockwise + optional flip).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoOrientation {
    pub turns: u8,
    pub flip: bool,
}

/// One encoded video frame entering or leaving P2P transport.
#[derive(Clone, Debug)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub codec: VideoCodec,
    pub timestamp: u32,
    pub keyframe: bool,
    pub orientation: VideoOrientation,
}

/// One 20 ms Opus audio frame (48 kHz stereo) for screen-share audio.
#[derive(Clone, Debug)]
pub struct AudioFrame {
    pub opus: Vec<u8>,
    pub timestamp: u32,
}

/// One received remote P2P camera frame ready for decoding.
#[derive(Clone, Debug)]
pub struct ReceivedCameraFrame {
    pub user: u64,
    pub frame: EncodedFrame,
}

/// Connection lifecycle state for stream senders and receivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    Connected,
    Ended(String),
}

/// Counters reported to Yapfast's Connection Details -> Stream tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentStats {
    pub video_bytes: u64,
    pub keyframe_requests: u64,
    pub resent: u64,
}

/// A fork user currently present in the same opaque P2P room.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomPeer {
    pub user_id: String,
    pub pubkey: String,
    pub streaming: bool,
    pub filming: bool,
}

/// Snapshot of room state observed by the call loop.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomSnapshot {
    pub peers: Vec<RoomPeer>,
    /// Viewers watching each streamer's P2P screen share (`streamer_user_id -> viewers`).
    pub viewers: std::collections::HashMap<String, Vec<String>>,
    /// Whether the signaling connection is currently authenticated.
    pub connected: bool,
}

/// JSON messages exchanged on the private signaling WebSocket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingMsg {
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
        #[serde(default)]
        viewers: std::collections::HashMap<String, Vec<String>>,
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
        /// Hex-encoded 32-byte ephemeral X25519 public key.
        ephemeral_pk: String,
        /// Hex-encoded 64-byte Ed25519 signature over handshake transcript.
        signature: String,
        /// Empty when sender enabled `privacy_relay_only`.
        candidates: Vec<String>,
        decode_codecs: Vec<VideoCodec>,
    },
    WatchAccept {
        from_user: String,
        to_user: String,
        from_pubkey: String,
        kind: MediaKind,
        session_id: u64,
        /// Hex-encoded 32-byte ephemeral X25519 public key.
        ephemeral_pk: String,
        /// Hex-encoded 64-byte Ed25519 signature over handshake transcript.
        signature: String,
        /// Empty when streamer enabled `privacy_relay_only`.
        candidates: Vec<String>,
        chosen_codec: VideoCodec,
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

/// Builds the signed transcript bytes for `WatchRequest`.
pub fn watch_request_transcript(
    room_id: &str,
    kind: MediaKind,
    from_user: &str,
    to_user: &str,
    session_id: u64,
    ephemeral_pk: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(room_id.len() + from_user.len() + to_user.len() + 48);
    out.extend_from_slice(room_id.as_bytes());
    out.push(0);
    out.push(match kind {
        MediaKind::Screen => 1,
        MediaKind::Camera => 2,
    });
    out.extend_from_slice(from_user.as_bytes());
    out.push(0);
    out.extend_from_slice(to_user.as_bytes());
    out.push(0);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(ephemeral_pk);
    out
}

/// Builds the signed transcript bytes for `WatchAccept`.
pub fn watch_accept_transcript(
    room_id: &str,
    kind: MediaKind,
    from_user: &str,
    to_user: &str,
    session_id: u64,
    viewer_epk: &[u8; 32],
    streamer_epk: &[u8; 32],
) -> Vec<u8> {
    let mut out =
        watch_request_transcript(room_id, kind, to_user, from_user, session_id, viewer_epk);
    out.extend_from_slice(streamer_epk);
    out
}

pub const WATCH_REQ_DOMAIN: &[u8] = b"yapfast-p2p-watch-req-v1";
pub const WATCH_ACC_DOMAIN: &[u8] = b"yapfast-p2p-watch-acc-v1";

/// Binary WebSocket relay envelope magic byte.
/// Format: `[0x01][role: u8][session_id: u64 BE][peer_len: u16 BE][peer_utf8][opaque_packet]`
pub const RELAY_MAGIC: u8 = 0x01;

pub fn encode_relay_frame(
    peer_user: &str,
    peer_role: ClientRole,
    session_id: u64,
    packet: &[u8],
) -> Vec<u8> {
    let peer_bytes = peer_user.as_bytes();
    let peer_len = u16::try_from(peer_bytes.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(12 + usize::from(peer_len) + packet.len());
    out.push(RELAY_MAGIC);
    out.push(peer_role.to_wire_u8());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&peer_len.to_be_bytes());
    out.extend_from_slice(&peer_bytes[..usize::from(peer_len)]);
    out.extend_from_slice(packet);
    out
}

pub fn decode_relay_frame(bytes: &[u8]) -> Result<(&str, ClientRole, u64, &[u8])> {
    if bytes.len() < 12 || bytes[0] != RELAY_MAGIC {
        bail!("invalid relay frame");
    }
    let role =
        ClientRole::from_wire_u8(bytes[1]).ok_or_else(|| anyhow::anyhow!("unknown relay role"))?;
    let session_id = u64::from_be_bytes(bytes[2..10].try_into().expect("8 bytes"));
    let peer_len = usize::from(u16::from_be_bytes(
        bytes[10..12].try_into().expect("2 bytes"),
    ));
    if bytes.len() < 12 + peer_len {
        bail!("truncated relay peer id");
    }
    let peer_user = std::str::from_utf8(&bytes[12..12 + peer_len])?;
    Ok((peer_user, role, session_id, &bytes[12 + peer_len..]))
}
