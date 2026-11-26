<p align="center">
  <img src="packaging/icon.svg" width="96" height="96" alt="">
</p>

<h1 align="center">yapfast-janjafix</h1>

<p align="center">
  <a href="https://github.com/yapfast/yapfast"><img src="https://img.shields.io/badge/fork%20of-yapfast%2Fyapfast-f0b232" alt="Fork of yapfast/yapfast"></a>
  <a href="https://github.com/noisdasilva/yapfast-janjafix/releases/latest"><img src="https://img.shields.io/badge/Windows%20%7C%20Linux-0078D4" alt="Windows and Linux"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="License: GPL 3.0"></a>
</p>

<p align="center">
  <b>This is a fork of <a href="https://github.com/yapfast/yapfast">Yapfast</a>, a Discord client without the web browser.</b><br>
  Use this fork if your country has a bad government and blocks screen sharing or camera use on Discord.
</p>

<p align="center">
  Native app written in Rust · About 30 MB of RAM idle · P2P screen share &amp; camera (up to 1440p/4K, 120 fps)
</p>

<p align="center">
  <a href="https://github.com/noisdasilva/yapfast-janjafix/releases/latest"><b>Download (Windows &amp; Linux)</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/yapfast/yapfast">Original Yapfast</a>
</p>

<p align="center">
  <img src="docs/images/p2p-golive.png" alt="Go Live menu with 1440p and 120 fps options" width="560">
</p>

## Como funciona

Você entra na sua conta, servidores, DMs e calls de voz do Discord normalmente dentro do Yapfast. A diferença deste fork é que o compartilhamento de tela (vídeo e áudio) e a câmera não passam pelos servidores do Discord. Tudo vai direto em P2P entre quem está usando o cliente.

Não precisa de VPN, não precisa alugar VPS e quem usa não precisa configurar nada. É só baixar o executável, entrar na call e clicar em Go Live (ou ligar a câmera) dentro do próprio app, sem abrir navegador externo.

Quando você entra numa call, o cliente usa um Cloudflare Worker só para avisar outros usuários do fork quem está em live e trocar os endereços de conexão (nenhum vídeo ou áudio passa por lá). A partir daí, os clientes usam STUN e UDP hole punching (com suporte a CGNAT simétrico) para conectar um PC direto no outro.

```mermaid
flowchart TD
    A["Quem transmite (Yapfast)"]
    B["Quem assiste (Yapfast)"]
    D["Servidores do Discord"]
    W["Cloudflare Worker (signaling)"]

    A <-->|"Chat, servidores e voz"| D
    B <-->|"Chat, servidores e voz"| D

    A -.->|"Aviso de live + STUN (sem vídeo)"| W
    B -.->|"Aviso de live + STUN (sem vídeo)"| W

    A <==>|"Tela, áudio e câmera em Direct UDP (E2EE)"| B
```

O vídeo e o áudio são criptografados de ponta a ponta com `X25519`, `Ed25519` e `XChaCha20-Poly1305`. A codificação roda nativamente na GPU (`NVENC`, `AMF` ou `VA-API`, em `AV1`, `H.265` ou `H.264`), com áudio isolado (sem vazar a voz da call), suporte a 1440p/Source (4K), 120 fps e bitrate de até 20 Mbps em 1080p ou 32 Mbps acima disso.

Algumas coisas para ter em mente:
- Só quem está usando este fork consegue assistir às lives P2P. Quem estiver no Discord oficial não vê nada, porque nada é enviado para o Discord.
- Como a conexão é P2P direta, quem transmite e quem assiste trocam pacotes UDP diretamente entre si (o IP fica visível em nível de rede entre quem está naquela live, como no Parsec ou em jogos P2P).
- O upload de quem transmite multiplica pelo número de pessoas assistindo ao mesmo tempo.

## Download e atualizações

Baixe a versão mais recente (sem precisar de conta no GitHub) na página de [Releases](https://github.com/noisdasilva/yapfast-janjafix/releases/latest):
- **Windows:** `yapfast-windows-x64.exe`
- **Linux:** `yapfast-linux-x64.tar.gz`

O repositório sincroniza automaticamente todo dia com o [yapfast/yapfast](https://github.com/yapfast/yapfast) e publica uma nova release sempre que sai atualização lá.

## Sobre o Yapfast

O [Yapfast](https://github.com/yapfast/yapfast) é um cliente nativo de Discord escrito em Rust com [iced](https://iced.rs), sem Electron/Chromium. Em vez de gastar ~720 MB de RAM parado como o app oficial do Discord, ele roda em ~30 MB e abre em fração de segundo.

### Measured against Discord

<table>
  <tr><th></th><th>Vesktop memory</th><th>Yapfast memory</th><th>Vesktop CPU</th><th>Yapfast CPU</th></tr>
  <tr><td>Idle</td><td>724 MB</td><td>30 MB (-96%)</td><td>0.11%</td><td>0.015% (-86%)</td></tr>
  <tr><td>Image-heavy channel</td><td>706 MB</td><td>41 MB (-94%)</td><td>0.17%</td><td>0.008% (-95%)</td></tr>
  <tr><td>In a call</td><td>888 MB</td><td>44 MB (-95%)</td><td>0.46%</td><td>0.33% (-28%)</td></tr>
  <tr><td>Sharing your screen¹</td><td>1,013 MB</td><td>113 MB (-89%)</td><td>2.15%</td><td>1.1% (-48%)</td></tr>
  <tr><th></th><th colspan="2">Discord</th><th colspan="2">Yapfast</th></tr>
  <tr><td>Opening the app²</td><td colspan="2" align="center">8 s</td><td colspan="2" align="center">0.22 s (36× faster)</td></tr>
</table>

<details>
<summary><b>About these numbers</b></summary>

<br>

Vesktop is basically Discord's own app: the same Discord web app, in the same Electron, with Vencord on top. So its numbers stand in for Discord's. CPU counts the whole processor as 100%.

¹ Sharing a 1920×1080 monitor at 30 frames a second, while in the call. Yapfast encodes on the graphics card when it has an encoder, here an NVIDIA RTX 3090 sending H264. Encoding on the processor with x264 instead, it takes 2.5%, a little more than Vesktop.

² From clicking the icon to reading your messages, against Discord's own app rather than Vesktop, timed on a Windows PC. Yapfast shows the messages it saved last time and catches up while you read.

</details>

## License

GPL-3.0-or-later, same as upstream [yapfast/yapfast](https://github.com/yapfast/yapfast). See [LICENSE](LICENSE).
