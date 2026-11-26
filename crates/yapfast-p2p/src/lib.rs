//! Fork-exclusive end-to-end encrypted P2P screen sharing and camera video for
//! Yapfast. Media and signaling never touch Discord's servers: rooms are keyed
//! by `HMAC-SHA256(group_secret, channel_id)`, sessions use ephemeral X25519 +
//! Ed25519 authentication + XChaCha20-Poly1305 AEAD, and signaling works out of
//! the box with zero server setup over encrypted ephemeral Nostr relays +
//! RFC 5389 STUN + Direct UDP (or optionally a private `p2p-signaling` server
//! for double-CGNAT / Hide-IP E2EE relay).

pub mod config;
pub mod crypto;
pub mod identity;
pub mod packet;
pub mod protocol;
pub mod room;
pub mod screen;
pub mod signaling;
pub mod transport;

pub use config::P2pConfig;
pub use protocol::{
    AudioFrame, ClientRole, EncodedFrame, LinkState, MediaKind, ReceivedCameraFrame, RoomPeer,
    RoomSnapshot, SentStats, VideoCodec, VideoOrientation,
};
pub use room::{P2pCameraSender, P2pRoom};
pub use screen::{P2pShareSession, P2pStreamReceiver, P2pStreamSender, P2pWatchSession};
