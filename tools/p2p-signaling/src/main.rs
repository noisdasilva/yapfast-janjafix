use std::net::SocketAddr;

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind: SocketAddr = std::env::var("P2P_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8787".into())
        .parse()?;
    let udp_bind: Option<SocketAddr> = match std::env::var("P2P_UDP_BIND") {
        Ok(val) if val.trim().is_empty() || val.eq_ignore_ascii_case("off") => None,
        Ok(val) => Some(val.parse()?),
        Err(_) => Some(bind),
    };
    let secret = std::env::var("P2P_GROUP_SECRET")
        .unwrap_or_else(|_| "yapfast-fork-private-secret-change-me".into());

    let handle = p2p_signaling::start_server(bind, udp_bind, secret).await?;
    tracing::info!(
        ws = %handle.ws_addr,
        udp = ?handle.udp_addr,
        "yapfast p2p-signaling server listening"
    );

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down p2p-signaling server");
    Ok(())
}
