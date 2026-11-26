//! End-to-end encryption for P2P media sessions: ephemeral X25519 ECDH +
//! HKDF-SHA256 directional key derivation + XChaCha20-Poly1305 AEAD with
//! 64-packet sliding-window replay protection.

use anyhow::{Result, bail};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

/// Ephemeral X25519 keypair generated fresh for every streamer<->viewer session.
pub struct EphemeralKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl EphemeralKeypair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn diffie_hellman(&self, peer_public: [u8; 32]) -> [u8; 32] {
        self.secret
            .diffie_hellman(&PublicKey::from(peer_public))
            .to_bytes()
    }
}

/// Which side of a media session holds a [`SessionCipher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Streamer,
    Viewer,
}

const DIR_STREAMER_TO_VIEWER: u8 = 0x01;
const DIR_VIEWER_TO_STREAMER: u8 = 0x02;

/// Bidirectional authenticated E2EE cipher for one streamer<->viewer session.
pub struct SessionCipher {
    session_id: u64,
    tx_dir: u8,
    rx_dir: u8,
    tx_cipher: XChaCha20Poly1305,
    rx_cipher: XChaCha20Poly1305,
    punch_key: [u8; 32],
    next_seq: u64,
    replay: ReplayWindow,
}

impl SessionCipher {
    /// Derives fresh directional keys from the X25519 shared secret, bound to
    /// the group secret, room ID, session ID, and both ephemeral public keys.
    pub fn derive(
        side: Side,
        shared_secret: [u8; 32],
        group_secret: &str,
        room_id: &str,
        session_id: u64,
        streamer_epk: [u8; 32],
        viewer_epk: [u8; 32],
    ) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(group_secret.as_bytes()), &shared_secret);
        let mut info = Vec::with_capacity(32 + room_id.len() + 8 + 64);
        info.extend_from_slice(b"yapfast-p2p-e2ee-v1:");
        info.extend_from_slice(room_id.as_bytes());
        info.extend_from_slice(&session_id.to_be_bytes());
        info.extend_from_slice(&streamer_epk);
        info.extend_from_slice(&viewer_epk);

        let mut okm = [0u8; 96];
        hk.expand(&info, &mut okm)
            .expect("96 bytes is within HKDF-SHA256 limit");

        let mut k_s2v = [0u8; 32];
        let mut k_v2s = [0u8; 32];
        let mut punch_key = [0u8; 32];
        k_s2v.copy_from_slice(&okm[0..32]);
        k_v2s.copy_from_slice(&okm[32..64]);
        punch_key.copy_from_slice(&okm[64..96]);

        let (tx_key, rx_key, tx_dir, rx_dir) = match side {
            Side::Streamer => (k_s2v, k_v2s, DIR_STREAMER_TO_VIEWER, DIR_VIEWER_TO_STREAMER),
            Side::Viewer => (k_v2s, k_s2v, DIR_VIEWER_TO_STREAMER, DIR_STREAMER_TO_VIEWER),
        };

        Self {
            session_id,
            tx_dir,
            rx_dir,
            tx_cipher: XChaCha20Poly1305::new(&tx_key.into()),
            rx_cipher: XChaCha20Poly1305::new(&rx_key.into()),
            punch_key,
            next_seq: 1,
            replay: ReplayWindow::default(),
        }
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Encrypts `plaintext` into a full wire packet `[header(17B)][ciphertext+tag]`.
    pub fn seal_packet(&mut self, kind: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let header = encode_header(kind, self.session_id, seq);
        let nonce = make_nonce(self.tx_dir, self.session_id, seq);
        let ciphertext = self
            .tx_cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;
        let mut out = Vec::with_capacity(header.len() + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Verifies and decrypts a full wire packet, returning `(kind, seq, plaintext)`.
    pub fn open_packet(&mut self, packet: &[u8]) -> Result<(u8, u64, Vec<u8>)> {
        if packet.len() < HEADER_LEN + 16 {
            bail!("packet too short");
        }
        let header = &packet[..HEADER_LEN];
        let (kind, session_id, seq) = decode_header(header);
        if session_id != self.session_id {
            bail!("mismatched session id");
        }
        if !self.replay.check(seq) {
            bail!("replayed or stale packet");
        }
        let nonce = make_nonce(self.rx_dir, session_id, seq);
        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet[HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| anyhow::anyhow!("AEAD decryption failed"))?;
        self.replay.accept(seq);
        Ok((kind, seq, plaintext))
    }

    /// Builds an authenticated UDP hole-punch packet (`PUNCH` or `PUNCH_ACK`).
    pub fn build_punch(&self, kind: u8, nonce: u64) -> Vec<u8> {
        let header = encode_header(kind, self.session_id, nonce);
        let tag = self.punch_mac(&header);
        let mut out = Vec::with_capacity(HEADER_LEN + tag.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&tag);
        out
    }

    /// Verifies an incoming authenticated UDP hole-punch packet.
    pub fn verify_punch(&self, packet: &[u8]) -> Option<(u8, u64)> {
        if packet.len() != HEADER_LEN + 16 {
            return None;
        }
        let header = &packet[..HEADER_LEN];
        let (kind, session_id, nonce) = decode_header(header);
        if session_id != self.session_id {
            return None;
        }
        let expected = self.punch_mac(header);
        if constant_time_eq(&expected, &packet[HEADER_LEN..]) {
            Some((kind, nonce))
        } else {
            None
        }
    }

    fn punch_mac(&self, header: &[u8]) -> [u8; 16] {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.punch_key).expect("HMAC accepts any key");
        mac.update(b"yapfast-p2p-punch-v1:");
        mac.update(header);
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

pub const HEADER_LEN: usize = 17;

pub fn encode_header(kind: u8, session_id: u64, seq: u64) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = kind;
    header[1..9].copy_from_slice(&session_id.to_be_bytes());
    header[9..17].copy_from_slice(&seq.to_be_bytes());
    header
}

pub fn decode_header(header: &[u8]) -> (u8, u64, u64) {
    let kind = header[0];
    let session_id = u64::from_be_bytes(header[1..9].try_into().expect("8 bytes"));
    let seq = u64::from_be_bytes(header[9..17].try_into().expect("8 bytes"));
    (kind, session_id, seq)
}

fn make_nonce(direction: u8, session_id: u64, seq: u64) -> XNonce {
    let mut nonce = [0u8; 24];
    nonce[0] = direction;
    nonce[1..9].copy_from_slice(&session_id.to_be_bytes());
    nonce[9..17].copy_from_slice(&seq.to_be_bytes());
    XNonce::from(nonce)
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

#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let delta = self.highest - seq;
        if delta >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    fn accept(&mut self, seq: u64) {
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = seq;
        } else {
            let delta = self.highest - seq;
            if delta < 64 {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SessionCipher, SessionCipher) {
        let s = EphemeralKeypair::generate();
        let v = EphemeralKeypair::generate();
        let shared_s = s.diffie_hellman(v.public_bytes());
        let shared_v = v.diffie_hellman(s.public_bytes());
        assert_eq!(shared_s, shared_v);
        let streamer = SessionCipher::derive(
            Side::Streamer,
            shared_s,
            "fork-secret",
            "room-abc",
            42,
            s.public_bytes(),
            v.public_bytes(),
        );
        let viewer = SessionCipher::derive(
            Side::Viewer,
            shared_v,
            "fork-secret",
            "room-abc",
            42,
            s.public_bytes(),
            v.public_bytes(),
        );
        (streamer, viewer)
    }

    #[test]
    fn e2ee_roundtrip_tamper_and_replay_rejected() {
        let (mut streamer, mut viewer) = pair();
        let packet = streamer.seal_packet(1, b"secret video frame").unwrap();
        let (kind, seq, plain) = viewer.open_packet(&packet).unwrap();
        assert_eq!((kind, seq), (1, 1));
        assert_eq!(plain, b"secret video frame");

        // Replay must be rejected.
        assert!(viewer.open_packet(&packet).is_err());

        // Tampering with AAD header must be rejected.
        let mut tampered = streamer.seal_packet(1, b"frame 2").unwrap();
        tampered[0] ^= 0x02;
        assert!(viewer.open_packet(&tampered).is_err());

        // Reverse direction works independently.
        let ctrl = viewer.seal_packet(3, b"pli").unwrap();
        let (kind, _, plain) = streamer.open_packet(&ctrl).unwrap();
        assert_eq!(kind, 3);
        assert_eq!(plain, b"pli");
    }

    #[test]
    fn punch_authentication_rejects_spoofing() {
        let (streamer, viewer) = pair();
        let punch = streamer.build_punch(4, 999);
        assert_eq!(viewer.verify_punch(&punch), Some((4, 999)));
        let mut spoofed = punch;
        spoofed[HEADER_LEN] ^= 0xff;
        assert_eq!(viewer.verify_punch(&spoofed), None);
    }
}
