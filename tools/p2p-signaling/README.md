# Yapfast P2P Signaling & E2EE Relay Server

Servidor leve em Rust puro para parear usuários da sua fork do Yapfast em
compartilhamentos de tela e câmera **100% fora dos servidores do Discord**.

## O que este servidor vê (e o que NUNCA vê)

- **Nunca vê** vídeo ou áudio: todo pacote retransmitido via relay binário já
  está criptografado ponta a ponta (`XChaCha20-Poly1305` com chaves efêmeras
  `X25519` + autenticação `Ed25519`).
- **Nunca vê** o `channel_id` real do Discord: as salas usam
  `HMAC-SHA256(P2P_GROUP_SECRET, channel_id)`.
- **Nunca recebe** `P2P_GROUP_SECRET` em texto puro: a autenticação usa
  challenge-response `HMAC-SHA256`.

## Rodar localmente (teste rápido)

```powershell
$env:P2P_GROUP_SECRET = "troque-por-um-segredo-forte"
cargo run --release
```

Por padrão escuta em:
- TCP (WebSocket signaling + relay binário E2EE): `0.0.0.0:8787`
- UDP (descoberta de IP/porta público estilo STUN): `0.0.0.0:8787`

## Variáveis de ambiente

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `P2P_BIND` | `0.0.0.0:8787` | Endereço TCP do WebSocket |
| `P2P_UDP_BIND` | mesmo de `P2P_BIND` | Endereço UDP para descoberta de NAT (`off` desativa) |
| `P2P_GROUP_SECRET` | *(obrigatório em prod)* | Segredo compartilhado exclusivo da sua fork |

## Deploy em VPS / Fly.io / Oracle Free Tier

Suba atrás de TLS (Caddy, Nginx, Cloudflare Tunnel ou Fly.io) para expor em
`wss://seu-dominio/ws` e compile sua fork do Yapfast com:

```powershell
$env:YAPFAST_P2P_DEFAULT_SIGNALING = "wss://seu-dominio/ws"
$env:YAPFAST_P2P_DEFAULT_SECRET = "troque-por-um-segredo-forte"
cargo build --release
```

Assim seus amigos apenas abrem o executável da sua fork — **zero configuração**.
