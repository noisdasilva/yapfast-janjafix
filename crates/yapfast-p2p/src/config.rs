//! Configuration for exclusive fork-only P2P screen sharing and camera video.
//!
//! By default, signaling runs **serverless** over encrypted ephemeral NIP-01
//! Nostr events (`nostr:wss://nos.lol,wss://relay.primal.net,wss://nostr.mom`)
//! paired with standard RFC 5389 STUN (`stun.cloudflare.com:3478`,
//! `stun.l.google.com:19302`) and Direct E2EE UDP hole-punching — so two
//! friends anywhere on the internet can simply open the fork executable with
//! zero servers to rent or configure.
//!
//! Pointing `signaling_url` at a private `tools/p2p-signaling` server
//! (`wss://your-domain/ws`) additionally enables the E2EE binary relay
//! fallback for strict double-CGNAT and `privacy_relay_only` IP-hiding mode.

use std::{
    fmt,
    path::{Path, PathBuf},
};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::identity::hex_encode;

type HmacSha256 = Hmac<Sha256>;

/// Default signaling endpoint baked into the fork unless overridden via
/// build-time `YAPFAST_P2P_DEFAULT_SIGNALING` or runtime `p2p.json`.
pub const DEFAULT_SIGNALING_URL: &str = match option_env!("YAPFAST_P2P_DEFAULT_SIGNALING") {
    Some(url) => url,
    None => "wss://yapfast-p2p-signaling.yfp2p-sig.workers.dev/yfp2p",
};

/// Default group secret baked into the fork unless overridden via build-time
/// `YAPFAST_P2P_DEFAULT_SECRET` (e.g. GitHub Actions secret).
pub const DEFAULT_GROUP_SECRET: &str = match option_env!("YAPFAST_P2P_DEFAULT_SECRET") {
    Some(secret) => secret,
    None => "yfp2p-7f9c2e41b8d63a05e1c94f82d7b3a6e09c14f5a8d2e7b1c3",
};

/// Default UDP STUN address baked into the fork, if explicitly overridden.
pub const DEFAULT_STUN_ADDR: Option<&str> = option_env!("YAPFAST_P2P_DEFAULT_STUN");

/// Default public RFC 5389 STUN servers used in serverless (`nostr:`) mode.
pub const DEFAULT_PUBLIC_STUN: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

/// File name inside Yapfast's data directory for optional local overrides.
pub const CONFIG_FILE: &str = "p2p.json";

/// File name inside Yapfast's data directory for the persisted Ed25519 keypair.
pub const IDENTITY_FILE: &str = "p2p_identity.key";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pConfig {
    /// Use P2P exclusively for outgoing screen sharing and camera video.
    /// Defaults to `true` so outgoing media never touches Discord's servers.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Signaling backend:
    /// - `"nostr:wss://relay1,wss://relay2"` for zero-server encrypted signaling
    /// - `"ws://..."` or `"wss://..."` for a private `p2p-signaling` server
    #[serde(default = "default_signaling_url")]
    pub signaling_url: String,
    /// Pre-shared group secret. Never transmitted over the wire; used to derive
    /// opaque room IDs, signaling encryption keys, auth tags, and HKDF salt.
    #[serde(default = "default_group_secret")]
    pub group_secret: String,
    /// Optional UDP STUN/probe server (`host:port`) for public address discovery.
    /// Ignored when `privacy_relay_only` is true.
    #[serde(default = "default_stun_addr")]
    pub stun_addr: Option<String>,
    /// When `true`, NEVER gathers or sends any local/public UDP IP candidates
    /// to peers. All E2EE media flows through a private signaling server's
    /// binary WebSocket relay so even viewers never learn this peer's IP.
    #[serde(default)]
    pub privacy_relay_only: bool,
    /// Maximum screen-share bitrate (kbit/s) above 1080p (1440p / 4K).
    #[serde(default = "default_max_bitrate_uhd_kbps")]
    pub max_bitrate_uhd_kbps: u32,
    /// Maximum screen-share bitrate (kbit/s) above 720p up to 1080p (no Nitro cap).
    #[serde(default = "default_max_bitrate_kbps")]
    pub max_bitrate_kbps: u32,
    /// Maximum screen-share bitrate (kbit/s) at or below 720p.
    #[serde(default = "default_max_bitrate_720p_kbps")]
    pub max_bitrate_720p_kbps: u32,
    /// Target camera bitrate (kbit/s).
    #[serde(default = "default_camera_bitrate_kbps")]
    pub camera_bitrate_kbps: u32,
}

fn default_true() -> bool {
    true
}

fn default_signaling_url() -> String {
    DEFAULT_SIGNALING_URL.to_owned()
}

fn default_group_secret() -> String {
    DEFAULT_GROUP_SECRET.to_owned()
}

fn default_stun_addr() -> Option<String> {
    DEFAULT_STUN_ADDR.map(str::to_owned)
}

fn default_max_bitrate_uhd_kbps() -> u32 {
    24_000
}

fn default_max_bitrate_kbps() -> u32 {
    14_000
}

fn default_max_bitrate_720p_kbps() -> u32 {
    10_000
}

fn default_camera_bitrate_kbps() -> u32 {
    3_500
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            signaling_url: default_signaling_url(),
            group_secret: default_group_secret(),
            stun_addr: default_stun_addr(),
            privacy_relay_only: false,
            max_bitrate_uhd_kbps: default_max_bitrate_uhd_kbps(),
            max_bitrate_kbps: default_max_bitrate_kbps(),
            max_bitrate_720p_kbps: default_max_bitrate_720p_kbps(),
            camera_bitrate_kbps: default_camera_bitrate_kbps(),
        }
    }
}

impl fmt::Debug for P2pConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pConfig")
            .field("enabled", &self.enabled)
            .field("signaling_url", &self.signaling_url)
            .field("group_secret", &"<redacted>")
            .field("stun_addr", &self.stun_addr)
            .field("privacy_relay_only", &self.privacy_relay_only)
            .field("max_bitrate_uhd_kbps", &self.max_bitrate_uhd_kbps)
            .field("max_bitrate_kbps", &self.max_bitrate_kbps)
            .field("max_bitrate_720p_kbps", &self.max_bitrate_720p_kbps)
            .field("camera_bitrate_kbps", &self.camera_bitrate_kbps)
            .finish()
    }
}

impl P2pConfig {
    /// Loads configuration from `data_dir/p2p.json` (or Yapfast's standard data
    /// directory when `data_dir` is `None`), then applies `YAPFAST_P2P_*`
    /// environment variable overrides.
    pub fn load(data_dir: Option<&Path>) -> Self {
        let dir = data_dir.map(Path::to_path_buf).or_else(default_data_dir);
        let mut config = dir
            .as_deref()
            .and_then(|root| std::fs::read(root.join(CONFIG_FILE)).ok())
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .unwrap_or_default();

        if let Ok(value) = std::env::var("YAPFAST_P2P_ENABLED")
            && let Some(parsed) = parse_bool(&value)
        {
            config.enabled = parsed;
        }
        if let Ok(url) = std::env::var("YAPFAST_P2P_SIGNALING")
            && !url.trim().is_empty()
        {
            url.trim().clone_into(&mut config.signaling_url);
        }
        if let Ok(secret) = std::env::var("YAPFAST_P2P_SECRET")
            && !secret.is_empty()
        {
            config.group_secret = secret;
        }
        if let Ok(stun) = std::env::var("YAPFAST_P2P_STUN") {
            let trimmed = stun.trim();
            config.stun_addr = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
        if let Ok(value) = std::env::var("YAPFAST_P2P_RELAY_ONLY")
            && let Some(parsed) = parse_bool(&value)
        {
            config.privacy_relay_only = parsed;
        }
        if let Ok(value) = std::env::var("YAPFAST_P2P_MAX_BITRATE_KBPS")
            && let Ok(kbps) = value.trim().parse::<u32>()
            && kbps >= 500
        {
            config.max_bitrate_kbps = kbps;
        }
        if let Ok(value) = std::env::var("YAPFAST_P2P_MAX_BITRATE_UHD_KBPS")
            && let Ok(kbps) = value.trim().parse::<u32>()
            && kbps >= 500
        {
            config.max_bitrate_uhd_kbps = kbps;
        }
        config
    }

    /// True when using zero-server encrypted Nostr signaling (`nostr:...`).
    pub fn is_nostr(&self) -> bool {
        self.signaling_url.starts_with("nostr:")
    }

    /// Parsed Nostr relay URLs when `is_nostr()` is true.
    pub fn nostr_relays(&self) -> Vec<String> {
        self.signaling_url
            .strip_prefix("nostr:")
            .map(|rest| {
                rest.split(',')
                    .map(str::trim)
                    .filter(|s| s.starts_with("wss://") || s.starts_with("ws://"))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Derives an opaque room identifier from `channel_id` using HMAC-SHA256
    /// keyed by `group_secret`. Neither Discord nor any relay can correlate
    /// this room ID back to a Discord channel without the secret.
    pub fn room_id(&self, channel_id: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(self.group_secret.as_bytes()).expect("HMAC accepts any key");
        mac.update(b"yapfast-p2p-room-v1:");
        mac.update(channel_id.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }

    /// Maximum screen-share bitrate in bit/s for frames of `height` lines.
    pub fn max_bitrate_for_height(&self, height: u32) -> u64 {
        let kbps = if height > 1080 {
            self.max_bitrate_uhd_kbps
        } else if height > 720 {
            self.max_bitrate_kbps
        } else {
            self.max_bitrate_720p_kbps
        };
        u64::from(kbps.max(500)) * 1_000
    }

    /// UDP STUN/probe endpoints for public address discovery.
    /// Always empty when `privacy_relay_only` is true.
    /// Includes two public STUN servers by default so symmetric NAT detection
    /// and port prediction work reliably without wasting time probing HTTPS-only
    /// signaling hosts.
    pub fn stun_servers(&self) -> Vec<String> {
        if self.privacy_relay_only {
            return Vec::new();
        }
        let mut servers = Vec::new();
        if let Some(addr) = &self.stun_addr {
            servers.push(addr.clone());
        }
        for stun in DEFAULT_PUBLIC_STUN {
            let s = stun.to_owned();
            if !servers.contains(&s) {
                servers.push(s);
            }
        }
        servers
    }

    /// Default path for the persisted Ed25519 identity key.
    pub fn default_identity_path(data_dir: Option<&Path>) -> Option<PathBuf> {
        data_dir
            .map(Path::to_path_buf)
            .or_else(default_data_dir)
            .map(|dir| dir.join(IDENTITY_FILE))
    }
}

fn default_data_dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "yapfast")
        .map(|dirs| dirs.data_local_dir().to_path_buf())
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_id_is_deterministic_and_secret_dependent() {
        let a = P2pConfig {
            group_secret: "secret-a".into(),
            ..Default::default()
        };
        let b = P2pConfig {
            group_secret: "secret-b".into(),
            ..Default::default()
        };
        assert_eq!(a.room_id("12345"), a.room_id("12345"));
        assert_ne!(a.room_id("12345"), a.room_id("67890"));
        assert_ne!(a.room_id("12345"), b.room_id("12345"));
        assert!(!a.room_id("12345").contains("12345"));
    }

    #[test]
    fn debug_redacts_group_secret() {
        let cfg = P2pConfig {
            group_secret: "super-top-secret-key".into(),
            ..Default::default()
        };
        let formatted = format!("{cfg:?}");
        assert!(!formatted.contains("super-top-secret-key"));
        assert!(formatted.contains("<redacted>"));
    }

    #[test]
    fn relay_only_disables_stun_discovery() {
        let cfg = P2pConfig {
            privacy_relay_only: true,
            stun_addr: Some("1.2.3.4:3478".into()),
            ..Default::default()
        };
        assert!(cfg.stun_servers().is_empty());
    }

    #[test]
    fn default_uses_private_signaling_and_public_stun() {
        let cfg = P2pConfig::default();
        assert!(cfg.signaling_url.starts_with("wss://"));
        assert!(!cfg.is_nostr());
        assert!(!cfg.stun_servers().is_empty());
    }

    #[test]
    fn max_bitrate_scales_with_resolution() {
        let cfg = P2pConfig::default();
        assert_eq!(cfg.max_bitrate_for_height(720), 10_000_000);
        assert_eq!(cfg.max_bitrate_for_height(1080), 14_000_000);
        assert_eq!(cfg.max_bitrate_for_height(1440), 24_000_000);
        assert_eq!(cfg.max_bitrate_for_height(2160), 24_000_000);
    }
}
