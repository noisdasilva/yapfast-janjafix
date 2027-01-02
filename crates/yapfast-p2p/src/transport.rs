//! WebSocket signaling connection (plain `ws://` or `wss://` via rustls),
//! standard RFC 5389 STUN + lightweight UDP address discovery, and hybrid
//! Direct-UDP / E2EE-Relay peer link.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, tungstenite::Message};

use crate::{
    config::P2pConfig,
    crypto::SessionCipher,
    identity::{Identity, auth_tag},
    packet::{KIND_CONTROL, KIND_PUNCH, KIND_PUNCH_ACK},
    protocol::{ClientRole, RoomPeer, SignalingMsg, encode_relay_frame},
};

pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Magic payload for lightweight UDP address discovery against `p2p-signaling`.
pub const UDP_PROBE_MAGIC: &[u8] = b"YFP2P_PROBE!";
/// Reply prefix sent by `p2p-signaling`'s UDP discovery socket.
pub const UDP_PROBE_REPLY_PREFIX: &[u8] = b"YFP2P_ADDR:";

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Connects a WebSocket to `url`, using system-trusted TLS for `wss://` when
/// the `tls` feature is enabled.
pub async fn connect_ws(url: &str) -> Result<WsStream> {
    #[cfg(feature = "tls")]
    {
        use rustls::ClientConfig;
        use rustls_platform_verifier::ConfigVerifierExt;
        use std::sync::OnceLock;
        use tokio_tungstenite::{Connector, connect_async_tls_with_config};

        static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
        let config = if let Some(existing) = TLS_CONFIG.get() {
            existing.clone()
        } else {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let built = Arc::new(
                ClientConfig::with_platform_verifier()
                    .context("could not build rustls platform verifier")?,
            );
            TLS_CONFIG.get_or_init(|| built).clone()
        };
        let connector = Connector::Rustls(config);
        let (ws, _) = connect_async_tls_with_config(url, None, true, Some(connector))
            .await
            .context("could not connect to P2P signaling server")?;
        Ok(ws)
    }
    #[cfg(not(feature = "tls"))]
    {
        if url.starts_with("wss://") {
            bail!("wss:// requires the yapfast-p2p `tls` feature");
        }
        let (ws, _) = tokio_tungstenite::connect_async_with_config(url, None, true)
            .await
            .context("could not connect to P2P signaling server")?;
        Ok(ws)
    }
}

/// Runs the HMAC-SHA256 challenge-response handshake on a freshly opened WS.
pub async fn authenticate_ws(
    ws: &mut WsStream,
    config: &P2pConfig,
    room_id: &str,
    user_id: &str,
    role: ClientRole,
    identity: &Identity,
) -> Result<(Vec<RoomPeer>, HashMap<String, Vec<String>>)> {
    let challenge = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(item) = ws.next().await {
            let msg = item.context("signaling socket error waiting for challenge")?;
            if let Message::Text(text) = msg
                && let Ok(SignalingMsg::Challenge { nonce }) = serde_json::from_str(&text)
            {
                return Ok(nonce);
            }
        }
        bail!("signaling server closed before challenge")
    })
    .await
    .context("timed out waiting for signaling challenge")??;

    let tag = auth_tag(
        &config.group_secret,
        &challenge,
        room_id,
        user_id,
        role.as_str(),
        identity.pubkey_hex(),
    );
    let auth = SignalingMsg::Auth {
        room_id: room_id.to_owned(),
        user_id: user_id.to_owned(),
        role,
        pubkey: identity.pubkey_hex().to_owned(),
        auth_tag: tag,
    };
    ws.send(Message::Text(serde_json::to_string(&auth)?.into()))
        .await
        .context("could not send signaling auth")?;

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(item) = ws.next().await {
            let msg = item.context("signaling socket error waiting for auth ok")?;
            if let Message::Text(text) = msg {
                match serde_json::from_str::<SignalingMsg>(&text) {
                    Ok(SignalingMsg::AuthOk { peers, viewers }) => return Ok((peers, viewers)),
                    Ok(SignalingMsg::AuthError { reason }) => {
                        bail!("P2P signaling rejected auth: {reason}");
                    }
                    _ => {}
                }
            }
        }
        bail!("signaling server closed before auth ok")
    })
    .await
    .context("timed out waiting for signaling auth ok")?
}

/// Binds a local UDP socket and discovers public (via RFC 5389 STUN or
/// `p2p-signaling` UDP echo) + local LAN/loopback candidates, unless
/// `config.privacy_relay_only` is true.
pub async fn bind_udp_and_discover(
    config: &P2pConfig,
) -> Result<(Option<Arc<UdpSocket>>, Vec<String>)> {
    if config.privacy_relay_only {
        return Ok((None, Vec::new()));
    }
    let socket = match UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await {
        Ok(sock) => Arc::new(sock),
        Err(error) => {
            tracing::warn!(%error, "could not bind P2P UDP socket");
            return Ok((None, Vec::new()));
        }
    };
    let candidates = discover_candidates_on_socket(&socket, config).await;
    Ok((Some(socket), candidates))
}

/// Discovers fresh public (STUN / symmetric-NAT predicted window), LAN, and
/// loopback UDP candidates for an already-bound `socket`. Calling this right
/// when a viewer joins keeps symmetric-NAT port predictions fresh.
pub async fn discover_candidates_on_socket(socket: &UdpSocket, config: &P2pConfig) -> Vec<String> {
    if config.privacy_relay_only {
        return Vec::new();
    }
    let Ok(local) = socket.local_addr() else {
        return Vec::new();
    };
    let port = local.port();
    let mut candidates = Vec::new();

    // Public address via RFC 5389 STUN (and/or private signaling UDP echo).
    // Query up to 2 distinct STUN IPs on the same socket to detect whether this
    // NAT is cone (stable port) or symmetric (sequential port allocation).
    let mut probed: Vec<SocketAddr> = Vec::new();
    let mut queried_ips: Vec<IpAddr> = Vec::new();
    for stun_str in config.stun_servers() {
        if let Ok(addrs) = tokio::net::lookup_host(&stun_str).await
            && let Some(target) = addrs
                .filter(SocketAddr::is_ipv4)
                .find(|a| !queried_ips.contains(&a.ip()))
        {
            queried_ips.push(target.ip());
            if let Some(public_addr) = discover_public_addr(socket, target, config.is_nostr()).await
            {
                probed.push(public_addr);
                if probed.len() >= 2 {
                    break;
                }
            }
        }
    }

    match probed.as_slice() {
        [first, second] if first.ip() == second.ip() && first.port() != second.port() => {
            let delta = i32::from(second.port()) - i32::from(first.port());
            let step: i32 = if delta >= 0 { 1 } else { -1 };
            tracing::info!(
                nat = "symmetric",
                delta,
                "detected symmetric NAT; adding predicted UDP port window"
            );
            // Put predicted next sequential ports first (e.g. CGNAT +1..+16,
            // plus -1/-2 in case an adjacent mapping was already allocated).
            for offset in (1..=16i32).chain([-1, -2]) {
                let predicted = i32::from(second.port()) + step * offset;
                if (1024..=65535).contains(&predicted) {
                    let cand = SocketAddr::new(second.ip(), predicted as u16).to_string();
                    if !candidates.contains(&cand) {
                        candidates.push(cand);
                    }
                }
            }
            for addr in [second, first] {
                let formatted = addr.to_string();
                if !candidates.contains(&formatted) {
                    candidates.push(formatted);
                }
            }
        }
        [first, ..] => {
            tracing::info!(nat = "cone", "detected cone NAT via STUN");
            let formatted = first.to_string();
            if !candidates.contains(&formatted) {
                candidates.push(formatted);
            }
        }
        [] => {}
    }

    // Best-effort local LAN IPv4 address (no packets actually sent).
    if let Some(lan_ip) = detect_local_ipv4() {
        let lan = SocketAddr::new(IpAddr::V4(lan_ip), port).to_string();
        if !candidates.contains(&lan) {
            candidates.push(lan);
        }
    }

    // Loopback candidate enables instant direct UDP on localhost/same machine.
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port).to_string();
    if !candidates.contains(&lo) {
        candidates.push(lo);
    }

    tracing::info!(
        candidates = candidates.len(),
        "prepared P2P UDP socket and candidates"
    );
    candidates
}

async fn discover_public_addr(
    socket: &UdpSocket,
    target: SocketAddr,
    prefer_stun: bool,
) -> Option<SocketAddr> {
    if prefer_stun {
        if let Some(addr) = stun_binding_query(socket, target).await {
            return Some(addr);
        }
        return probe_custom_echo(socket, target).await;
    }
    if let Some(addr) = probe_custom_echo(socket, target).await {
        return Some(addr);
    }
    stun_binding_query(socket, target).await
}

/// Sends a standard RFC 5389 STUN Binding Request and parses `XOR-MAPPED-ADDRESS`
/// (or `MAPPED-ADDRESS`) to discover this socket's public IPv4 and port.
pub async fn stun_binding_query(socket: &UdpSocket, server: SocketAddr) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);
    let req = build_stun_binding_request(tx_id);

    for _ in 0..2 {
        if socket.send_to(&req, server).await.is_err() {
            return None;
        }
        let mut buf = [0u8; 2048];
        // A streamer asks on the socket its viewers already send to, so
        // others' packets may come before the answer.
        let answer = async {
            loop {
                if let Ok((len, _)) = socket.recv_from(&mut buf).await
                    && let Some(addr) = parse_stun_binding_response(&buf[..len], &tx_id)
                {
                    return addr;
                }
            }
        };
        if let Ok(addr) = tokio::time::timeout(Duration::from_millis(350), answer).await {
            return Some(addr);
        }
    }
    None
}

pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

pub fn parse_stun_binding_response(bytes: &[u8], expected_tx: &[u8; 12]) -> Option<SocketAddr> {
    if bytes.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    let msg_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let cookie = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if msg_type != STUN_BINDING_RESPONSE
        || cookie != STUN_MAGIC_COOKIE
        || &bytes[8..20] != expected_tx
        || bytes.len() < 20 + msg_len
    {
        return None;
    }
    let mut offset = 20;
    let end = 20 + msg_len;
    let mut fallback_mapped = None;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]));
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &bytes[offset..offset + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 && val[1] == 0x01 {
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), xport));
        }
        if attr_type == STUN_ATTR_MAPPED_ADDRESS && attr_len >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback_mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        // STUN attributes are padded to 4-byte boundaries.
        offset += (attr_len + 3) & !3;
    }
    fallback_mapped
}

async fn probe_custom_echo(socket: &UdpSocket, target: SocketAddr) -> Option<SocketAddr> {
    for _ in 0..2 {
        if socket.send_to(UDP_PROBE_MAGIC, target).await.is_err() {
            return None;
        }
        let mut buf = [0u8; 128];
        match tokio::time::timeout(Duration::from_millis(180), socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                if let Some(rest) = buf[..len].strip_prefix(UDP_PROBE_REPLY_PREFIX)
                    && let Ok(text) = std::str::from_utf8(rest)
                    && let Ok(addr) = text.trim().parse::<SocketAddr>()
                {
                    return Some(addr);
                }
            }
            _ => continue,
        }
    }
    None
}

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((Ipv4Addr::new(8, 8, 8, 8), 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Parses string candidates (`"ip:port"`), discarding invalid entries.
pub fn parse_candidates(raw: &[String]) -> Vec<SocketAddr> {
    raw.iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .take(28)
        .collect()
}

/// Hybrid encrypted transport to one authenticated remote peer:
/// - In Direct UDP mode (default): races authenticated UDP hole-punching to
///   all discovered candidates; if a private relay is available, streams
///   immediately over E2EE Binary WS Relay until UDP hole-punching succeeds.
/// - In `relay_only` mode (with private `p2p-signaling`): disables UDP
///   punching completely so even viewers never see this peer's IP.
pub struct PeerLink {
    pub peer_user: String,
    pub peer_role: ClientRole,
    pub session_id: u64,
    pub cipher: SessionCipher,
    pub candidates: Vec<SocketAddr>,
    pub direct_addr: Option<SocketAddr>,
    direct_confirmed: bool,
    pub relay_only: bool,
    pub allow_ws_relay: bool,
    punch_started: Instant,
    last_punch: Option<Instant>,
    punch_nonce: u64,
    warned_no_udp: bool,
}

impl PeerLink {
    pub fn new(
        peer_user: String,
        peer_role: ClientRole,
        session_id: u64,
        cipher: SessionCipher,
        candidates: Vec<SocketAddr>,
        relay_only: bool,
        allow_ws_relay: bool,
    ) -> Self {
        Self {
            peer_user,
            peer_role,
            session_id,
            cipher,
            candidates: if relay_only { Vec::new() } else { candidates },
            direct_addr: None,
            direct_confirmed: false,
            relay_only,
            allow_ws_relay,
            punch_started: Instant::now(),
            last_punch: None,
            punch_nonce: rand::random::<u64>().max(1),
            warned_no_udp: false,
        }
    }

    pub fn is_direct(&self) -> bool {
        !self.relay_only && self.direct_addr.is_some()
    }

    /// Locks onto `from` after verifying an authentic encrypted UDP packet from
    /// this peer (handles cases where `PUNCH` was dropped or NAT rewrote the port).
    /// Never downgrades a confirmed loopback/LAN path to a public hairpin port.
    pub fn note_udp_source(&mut self, from: SocketAddr) {
        self.set_direct_addr(from, true);
    }

    fn set_direct_addr(&mut self, from: SocketAddr, confirmed: bool) {
        if self.relay_only {
            return;
        }
        if let Some(current) = self.direct_addr {
            if current == from {
                self.direct_confirmed |= confirmed;
                return;
            }
            // Never overwrite a confirmed bidirectional link with an unconfirmed
            // inbound probe, and prefer loopback/LAN over public hairpin paths.
            if self.direct_confirmed && !confirmed {
                return;
            }
            if addr_rank(current) < addr_rank(from) && self.direct_confirmed {
                return;
            }
            if !confirmed {
                return;
            }
        }
        let first = self.direct_addr.is_none();
        self.direct_addr = Some(from);
        self.direct_confirmed |= confirmed;
        if first {
            tracing::info!(
                peer = %self.peer_user,
                role = self.peer_role.as_str(),
                "established direct UDP P2P link"
            );
        }
    }

    /// Sends authenticated UDP hole-punch probes to all peer candidates until a
    /// direct path is established (fast burst for 4s, then steady retries up to
    /// 30s), and periodic NAT keepalives once connected.
    pub async fn maybe_punch(&mut self, udp: Option<&UdpSocket>) {
        if self.relay_only {
            return;
        }
        let Some(udp) = udp else { return };
        let now = Instant::now();
        if self.direct_confirmed
            && let Some(addr) = self.direct_addr
        {
            if self
                .last_punch
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(10))
            {
                self.last_punch = Some(now);
                let packet = self.cipher.build_punch(KIND_PUNCH, self.punch_nonce);
                let _ = udp.send_to(&packet, addr).await;
            }
            return;
        }
        if self.candidates.is_empty() && self.direct_addr.is_none() {
            return;
        }
        let elapsed = now.duration_since(self.punch_started);
        if !self.allow_ws_relay && !self.warned_no_udp && elapsed >= Duration::from_secs(8) {
            self.warned_no_udp = true;
            tracing::warn!(
                peer = %self.peer_user,
                role = self.peer_role.as_str(),
                candidates = self.candidates.len(),
                "direct UDP hole-punching has not connected after 8s (likely strict double-CGNAT or firewall; configure a private p2p-signaling relay if this persists)"
            );
        }
        if elapsed > Duration::from_secs(30) {
            return;
        }
        let interval = if elapsed < Duration::from_secs(4) {
            Duration::from_millis(120)
        } else {
            Duration::from_millis(800)
        };
        if self
            .last_punch
            .is_some_and(|last| now.duration_since(last) < interval)
        {
            return;
        }
        self.last_punch = Some(now);
        let packet = self.cipher.build_punch(KIND_PUNCH, self.punch_nonce);
        if let Some(addr) = self.direct_addr {
            let _ = udp.send_to(&packet, addr).await;
        }
        for &addr in &self.candidates {
            let _ = udp.send_to(&packet, addr).await;
        }
    }

    /// Handles an incoming UDP packet that might be a `PUNCH` or `PUNCH_ACK`.
    /// Returns `true` if the packet was consumed as a punch packet.
    pub async fn handle_udp_punch(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        udp: Option<&UdpSocket>,
    ) -> bool {
        if self.relay_only {
            return false;
        }
        let Some((kind, nonce)) = self.cipher.verify_punch(packet) else {
            return false;
        };
        match kind {
            KIND_PUNCH => {
                // Only tentatively adopt an unconfirmed inbound punch source if
                // we have no address yet; always reply PUNCH_ACK so the peer can
                // confirm the exact bidirectional NAT mapping.
                self.set_direct_addr(from, false);
                if let Some(udp) = udp {
                    let ack = self.cipher.build_punch(KIND_PUNCH_ACK, nonce);
                    let _ = udp.send_to(&ack, from).await;
                }
                true
            }
            KIND_PUNCH_ACK if nonce == self.punch_nonce => {
                self.set_direct_addr(from, true);
                true
            }
            _ => false,
        }
    }

    /// Encrypts and sends a packet via Direct UDP (if established) or E2EE
    /// Binary WebSocket Relay (when connected to a private signaling server).
    /// Returns the wire byte length sent, or `0` if dropped due to relay
    /// backpressure (preventing TCP bufferbloat).
    pub async fn send_encrypted(
        &mut self,
        kind: u8,
        plaintext: &[u8],
        udp: Option<&UdpSocket>,
        relay_tx: Option<&mpsc::Sender<Message>>,
    ) -> Result<usize> {
        let sealed = self.cipher.seal_packet(kind, plaintext)?;
        let len = sealed.len();
        if !self.relay_only
            && let Some(addr) = self.direct_addr
            && let Some(udp) = udp
            && udp.send_to(&sealed, addr).await.is_ok()
        {
            return Ok(len);
        }
        if self.allow_ws_relay
            && let Some(tx) = relay_tx
        {
            let relay =
                encode_relay_frame(&self.peer_user, self.peer_role, self.session_id, &sealed);
            if kind == KIND_CONTROL {
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    tx.send(Message::Binary(relay.into())),
                )
                .await;
                return Ok(len);
            }
            return match tx.try_send(Message::Binary(relay.into())) {
                Ok(()) => Ok(len),
                Err(mpsc::error::TrySendError::Full(_)) => Ok(0),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    bail!("signaling relay channel closed")
                }
            };
        }
        // In direct-only serverless mode before punch completes, only send
        // small control packets (PLI) across candidates so we don't flood NATs
        // with duplicated video fragments before a direct route is confirmed.
        if !self.relay_only
            && kind == KIND_CONTROL
            && let Some(udp) = udp
        {
            let mut sent = false;
            for &addr in &self.candidates {
                if udp.send_to(&sealed, addr).await.is_ok() {
                    sent = true;
                }
            }
            if sent {
                return Ok(len);
            }
        }
        Ok(0)
    }
}

fn addr_rank(addr: SocketAddr) -> u8 {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => 0,
        IpAddr::V4(ip) if ip.is_private() => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc5389_xor_mapped_address() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx);
        // XOR-MAPPED-ADDRESS attribute for 203.0.113.42:54321
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(1); // IPv4
        let xport = 54321u16 ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let ip = u32::from(Ipv4Addr::new(203, 0, 113, 42)) ^ STUN_MAGIC_COOKIE;
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&ip.to_be_bytes());

        let parsed = parse_stun_binding_response(&resp, &tx).unwrap();
        assert_eq!(parsed, SocketAddr::from(([203, 0, 113, 42], 54321)));
    }
}
