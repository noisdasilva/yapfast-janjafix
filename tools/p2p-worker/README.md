# Yapfast P2P Signaling — Cloudflare Worker (Free Plan)

Zero-VM, signaling-only WebSocket server using **Cloudflare Workers + SQLite-backed Durable Objects + WebSocket Hibernation API**.

- **Free Tier friendly**: 100,000 requests/day + 0 idle compute duration (hibernates automatically between signaling messages).
- **Privacy**: Never reads or logs client IP headers; ignores binary frames (no video relay — all video/audio flows over Direct E2EE UDP at up to 32 Mbps / 120 fps).
- **Compatible** with `yapfast-p2p` (`wss://<worker>.<subdomain>.workers.dev/yfp2p`).

## Deploy

```bash
cd tools/p2p-worker
npx wrangler login
npx wrangler deploy
npx wrangler secret put P2P_GROUP_SECRET
```

Then configure `YAPFAST_P2P_DEFAULT_SIGNALING` (e.g. `wss://yapfast-p2p-signaling.<your-subdomain>.workers.dev/yfp2p`) and `YAPFAST_P2P_DEFAULT_SECRET` in GitHub Actions Secrets (or `p2p.json`).
