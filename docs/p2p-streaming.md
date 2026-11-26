# Fork-Exclusive P2P Screen Sharing & Camera

This fork routes **Go Live screen sharing** (video + per-app/system Opus audio)
and **call camera video** exclusively over end-to-end encrypted P2P (`crates/yapfast-p2p`),
keeping the user interface 100% unchanged for the person using Yapfast.

## Works Out of the Box (Zero Server Required!)

By default, signaling runs **serverless** over 3 redundant public Nostr relays
(`nostr:wss://nos.lol,wss://relay.primal.net,wss://nostr.mom`) using NIP-01
ephemeral events (`kind: 25410`, never stored on disk), with **the entire
signaling payload encrypted with `XChaCha20-Poly1305`** keyed by your fork's
secret (`group_secret`), paired with **RFC 5389 STUN** (`stun.cloudflare.com:3478`,
`stun.l.google.com:19302`) and **Direct E2EE UDP hole-punching**.

Just build `yapfast.exe` (for example via GitHub Actions) and send it to your
friends — **no server to rent, no config files, no codes to copy/paste**.

## Security & Privacy Guarantees

1. **Zero Discord API / Gateway traffic for your screen or camera:**
   - Sharing your screen does **not** send Discord opcodes `18`, `19`, `20`, `22`
     or `POST /streams/{key}/preview`.
   - Turning on your camera does **not** send `self_video: true` on Discord's
     gateway and does **not** send `op 12` / RTP camera video to Discord's voice
     server.
   - Watching a fork peer's P2P screen or camera never notifies Discord.
   - Watching official Discord users who stream or film via Discord still works
     seamlessly alongside P2P.
2. **Exclusive to your fork (`group_secret`):**
   - Rooms are keyed by `HMAC-SHA256(group_secret, "yapfast-p2p-room-v1:" || channel_id)`.
   - In serverless Nostr mode, every signaling event is encrypted with
     `HKDF-SHA256(group_secret, room_id)` + `XChaCha20-Poly1305` and signed with
     a disposable secp256k1 key. Relays never see Discord IDs, user IDs, or IPs.
3. **End-to-End Encryption (E2EE) on Media:**
   - Every streamer↔viewer session (screen or camera) generates ephemeral
     `X25519` keys signed with each peer's persistent `Ed25519` identity key,
     derives directional keys via `HKDF-SHA256`, and encrypts every packet with
     `XChaCha20-Poly1305` (with AAD header binding and 64-packet replay protection).
4. **Optional Private Server (`tools/p2p-signaling`) for Double-CGNAT or Hide-IP:**
   - Direct UDP hole-punching works across most home routers, but if both peers
     are behind strict symmetric CGNAT — or if you want to hide your IP even from
     viewers (`privacy_relay_only: true`) — point `YAPFAST_P2P_DEFAULT_SIGNALING`
     (or `p2p.json`) to your own `tools/p2p-signaling` server (`wss://your-domain/ws`).

## Compiling `yapfast.exe` via GitHub Actions (Recommended)

1. Push this folder to a **private** GitHub repository.
2. *(Recommended)* In GitHub → **Settings → Secrets and variables → Actions**,
   add a Repository Secret named `YAPFAST_P2P_DEFAULT_SECRET` with any strong
   random passphrase (so only builds from your private repo can talk to each other).
3. Go to **Actions → Build Private Fork (Windows) → Run workflow**.
4. Download the artifact **`yapfast-p2p-windows-x64`** (`yapfast.exe`) and send
   it to your friends.
