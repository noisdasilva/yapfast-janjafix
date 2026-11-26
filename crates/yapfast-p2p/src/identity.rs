//! Persistent Ed25519 peer identity and HMAC challenge-response helpers.

use std::{fmt::Write as _, path::Path};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Local Ed25519 peer identity used to authenticate handshakes.
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
    pubkey_hex: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("pubkey", &self.pubkey_hex)
            .finish()
    }
}

impl Identity {
    /// Generates a fresh ephemeral Ed25519 identity.
    pub fn ephemeral() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let pubkey_hex = hex_encode(signing.verifying_key().as_bytes());
        Self {
            signing,
            pubkey_hex,
        }
    }

    /// Loads an identity from `path`, creating and saving one if missing.
    /// Falls back to an ephemeral identity on any filesystem error.
    pub fn load_or_create(path: Option<&Path>) -> Self {
        let Some(path) = path else {
            return Self::ephemeral();
        };
        if let Ok(bytes) = std::fs::read(path)
            && let Some(raw) = decode_key_file(&bytes)
        {
            let signing = SigningKey::from_bytes(&raw);
            let pubkey_hex = hex_encode(signing.verifying_key().as_bytes());
            return Self {
                signing,
                pubkey_hex,
            };
        }
        let identity = Self::ephemeral();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = hex_encode(identity.signing.as_bytes());
        if let Err(error) = std::fs::write(path, encoded.as_bytes()) {
            tracing::warn!(%error, "could not persist P2P identity key");
        }
        identity
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    /// Signs `domain || 0x00 || payload` with this identity's Ed25519 key.
    pub fn sign(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
        msg.extend_from_slice(domain);
        msg.push(0);
        msg.extend_from_slice(payload);
        self.signing.sign(&msg).to_bytes()
    }

    /// Verifies an Ed25519 signature produced by [`Self::sign`].
    pub fn verify(pubkey_hex: &str, domain: &[u8], payload: &[u8], sig_bytes: &[u8]) -> bool {
        let Some(pk_raw) = hex_decode_fixed::<32>(pubkey_hex) else {
            return false;
        };
        let Ok(verifying) = VerifyingKey::from_bytes(&pk_raw) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(sig_bytes) else {
            return false;
        };
        let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
        msg.extend_from_slice(domain);
        msg.push(0);
        msg.extend_from_slice(payload);
        verifying.verify(&msg, &sig).is_ok()
    }
}

fn decode_key_file(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        return Some(arr);
    }
    let text = std::str::from_utf8(bytes).ok()?.trim();
    hex_decode_fixed::<32>(text)
}

/// Computes the HMAC-SHA256 challenge-response authentication tag for the
/// signaling server. The secret itself is never transmitted.
pub fn auth_tag(
    secret: &str,
    challenge: &str,
    room_id: &str,
    user_id: &str,
    role: &str,
    pubkey_hex: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(b"yapfast-p2p-auth-v1:");
    for part in [challenge, room_id, user_id, role, pubkey_hex] {
        mac.update(part.as_bytes());
        mac.update(b"\x1f");
    }
    hex_encode(&mac.finalize().into_bytes())
}

/// Encodes `bytes` as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Decodes lowercase/uppercase hex into `Vec<u8>`.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Decodes hex into a fixed-size byte array.
pub fn hex_decode_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let decoded = hex_decode(hex)?;
    if decoded.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let id = Identity::ephemeral();
        let sig = id.sign(b"test-domain", b"hello world");
        assert!(Identity::verify(
            id.pubkey_hex(),
            b"test-domain",
            b"hello world",
            &sig
        ));
        assert!(!Identity::verify(
            id.pubkey_hex(),
            b"other-domain",
            b"hello world",
            &sig
        ));
        assert!(!Identity::verify(
            id.pubkey_hex(),
            b"test-domain",
            b"tampered",
            &sig
        ));
    }

    #[test]
    fn persists_and_reloads_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id.key");
        let first = Identity::load_or_create(Some(&path));
        let second = Identity::load_or_create(Some(&path));
        assert_eq!(first.pubkey_hex(), second.pubkey_hex());
    }
}
