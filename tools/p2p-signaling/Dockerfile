FROM rust:1.97-slim AS builder
WORKDIR /app
COPY Cargo.toml src ./
RUN mkdir -p src && mv lib.rs main.rs src/ 2>/dev/null || true
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/p2p-signaling /usr/local/bin/p2p-signaling
ENV P2P_BIND=0.0.0.0:8787
ENV P2P_UDP_BIND=0.0.0.0:8787
EXPOSE 8787/tcp 8787/udp
ENTRYPOINT ["/usr/local/bin/p2p-signaling"]
