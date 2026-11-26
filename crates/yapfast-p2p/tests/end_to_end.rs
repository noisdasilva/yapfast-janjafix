use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use k256::schnorr::{Signature as SchnorrSig, VerifyingKey as SchnorrVk};
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpListener,
    sync::{Mutex, mpsc},
};
use tokio_tungstenite::tungstenite::Message;
use yapfast_p2p::{
    AudioFrame, ClientRole, EncodedFrame, LinkState, P2pConfig, P2pRoom, P2pShareSession,
    P2pStreamReceiver, P2pStreamSender, P2pWatchSession, VideoCodec, VideoOrientation,
    identity::{Identity, hex_decode_fixed, hex_encode},
    transport::{authenticate_ws, connect_ws},
};

async fn spawn_test_server(secret: &str) -> p2p_signaling::ServerHandle {
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    p2p_signaling::start_server(bind, Some(bind), secret.to_owned())
        .await
        .expect("start signaling server")
}

/// Minimal in-process NIP-01 Nostr relay (ephemeral events only) for testing
/// zero-server Nostr signaling end-to-end without touching the internet.
async fn spawn_mock_nostr_relay() -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    type Subs = HashMap<u64, (String, mpsc::UnboundedSender<Message>)>;
    let subs: Arc<Mutex<Subs>> = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(std::sync::atomic::AtomicU64::new(1));

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let subs = subs.clone();
            let id = next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut rx) = ws.split();
                let (tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
                let w = tokio::spawn(async move {
                    while let Some(m) = out_rx.recv().await {
                        if sink.send(m).await.is_err() {
                            break;
                        }
                    }
                });
                while let Some(Ok(Message::Text(text))) = rx.next().await {
                    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    let Some(arr) = val.as_array() else { continue };
                    match arr.first().and_then(|v| v.as_str()) {
                        Some("REQ") => {
                            let sub_id = arr.get(1).and_then(|v| v.as_str()).unwrap_or("s");
                            let tag = arr
                                .get(2)
                                .and_then(|f| f.get("#t"))
                                .and_then(|t| t.get(0))
                                .and_then(|s| s.as_str())
                                .unwrap_or("")
                                .to_owned();
                            subs.lock().await.insert(id, (tag, tx.clone()));
                            let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                            let _ = tx.send(Message::Text(eose.into()));
                        }
                        Some("EVENT") => {
                            if let Some(ev) = arr.get(1) {
                                let id_str = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
                                if !verify_nip01_event(ev) {
                                    let reject = serde_json::json!([
                                        "OK",
                                        id_str,
                                        false,
                                        "invalid: event signature verification failed"
                                    ])
                                    .to_string();
                                    let _ = tx.send(Message::Text(reject.into()));
                                    continue;
                                }
                                let ok = serde_json::json!(["OK", id_str, true, ""]).to_string();
                                let _ = tx.send(Message::Text(ok.into()));
                                let ev_tag = ev
                                    .get("tags")
                                    .and_then(|t| t.as_array())
                                    .and_then(|tags| {
                                        tags.iter().find_map(|item| {
                                            let pair = item.as_array()?;
                                            (pair.first()?.as_str()? == "t")
                                                .then(|| pair.get(1)?.as_str())
                                                .flatten()
                                        })
                                    })
                                    .unwrap_or("");
                                let msg = serde_json::json!(["EVENT", "yfp2p", ev]).to_string();
                                let guard = subs.lock().await;
                                for (sub_tag, peer_tx) in guard.values() {
                                    if sub_tag == ev_tag {
                                        let _ = peer_tx.send(Message::Text(msg.clone().into()));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                subs.lock().await.remove(&id);
                drop(tx);
                let _ = w.await;
            });
        }
    });
    addr
}

/// Strictly verifies a NIP-01 event's SHA-256 id and BIP-340 Schnorr signature,
/// matching real public Nostr relays (`nos.lol`, `relay.primal.net`, etc.).
fn verify_nip01_event(ev: &serde_json::Value) -> bool {
    let Some(id_hex) = ev.get("id").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(pubkey_hex) = ev.get("pubkey").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(created_at) = ev.get("created_at").and_then(serde_json::Value::as_u64) else {
        return false;
    };
    let Some(kind) = ev.get("kind").and_then(serde_json::Value::as_u64) else {
        return false;
    };
    let Some(tags) = ev.get("tags") else {
        return false;
    };
    let Some(content) = ev.get("content").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(sig_hex) = ev.get("sig").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(serialized) = serde_json::to_string(&serde_json::json!([
        0, pubkey_hex, created_at, kind, tags, content
    ])) else {
        return false;
    };
    let expected_id = Sha256::digest(serialized.as_bytes());
    if hex_encode(&expected_id) != id_hex {
        return false;
    }
    let (Some(pk_bytes), Some(sig_bytes)) = (
        hex_decode_fixed::<32>(pubkey_hex),
        hex_decode_fixed::<64>(sig_hex),
    ) else {
        return false;
    };
    let Ok(vk) = SchnorrVk::from_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(sig) = SchnorrSig::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify_raw(&expected_id, &sig).is_ok()
}

fn test_config(server: &p2p_signaling::ServerHandle, secret: &str, relay_only: bool) -> P2pConfig {
    P2pConfig {
        enabled: true,
        signaling_url: format!("ws://{}/ws", server.ws_addr),
        group_secret: secret.to_owned(),
        stun_addr: server.udp_addr.map(|addr| addr.to_string()),
        privacy_relay_only: relay_only,
        ..Default::default()
    }
}

fn nostr_test_config(relay: SocketAddr, secret: &str) -> P2pConfig {
    P2pConfig {
        enabled: true,
        signaling_url: format!("nostr:ws://{relay}"),
        group_secret: secret.to_owned(),
        stun_addr: None,
        privacy_relay_only: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn rejects_wrong_group_secret() {
    let server = spawn_test_server("correct-fork-secret").await;
    let bad_cfg = test_config(&server, "wrong-secret", true);
    let room_id = bad_cfg.room_id("channel-1");
    let id = Identity::ephemeral();
    let mut ws = connect_ws(&bad_cfg.signaling_url).await.unwrap();
    let err = authenticate_ws(&mut ws, &bad_cfg, &room_id, "100", ClientRole::Call, &id)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("invalid group secret"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn screen_share_end_to_end_direct_udp() {
    let secret = "my-private-fork-secret-2026";
    let server = spawn_test_server(secret).await;
    run_screen_share_test(test_config(&server, secret, false)).await;
}

#[tokio::test]
async fn screen_share_end_to_end_privacy_relay_only() {
    let secret = "my-private-fork-secret-2026";
    let server = spawn_test_server(secret).await;
    run_screen_share_test(test_config(&server, secret, true)).await;
}

#[tokio::test]
async fn screen_share_end_to_end_serverless_nostr_direct_udp() {
    let relay = spawn_mock_nostr_relay().await;
    run_screen_share_test(nostr_test_config(relay, "zero-server-nostr-secret")).await;
}

async fn run_screen_share_test(cfg: P2pConfig) {
    let room_a = P2pRoom::connect(cfg.clone(), "999001".into(), "1001".into(), None);
    let room_b = P2pRoom::connect(cfg.clone(), "999001".into(), "2002".into(), None);

    let mut snap_b = room_b.snapshots();
    tokio::time::timeout(Duration::from_secs(5), snap_b.wait_for(|s| s.connected))
        .await
        .unwrap()
        .unwrap();

    let share_session: P2pShareSession = room_a.share_session();
    let sender = P2pStreamSender::start(
        share_session,
        1920,
        1080,
        60,
        vec![VideoCodec::Av1, VideoCodec::H264],
    )
    .unwrap();

    tokio::time::timeout(
        Duration::from_secs(5),
        snap_b.wait_for(|s| s.peers.iter().any(|p| p.user_id == "1001" && p.streaming)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sender.link(), LinkState::Connected);

    let watch_session: P2pWatchSession = room_b.watch_session("1001".into());
    let mut receiver = P2pStreamReceiver::start(watch_session, vec![VideoCodec::H264]).unwrap();
    let audio_rx = receiver.take_sounds().expect("sound channel");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while receiver.link() != LinkState::Connected {
        assert!(
            tokio::time::Instant::now() < deadline,
            "receiver did not connect"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sender.codec(), Some(VideoCodec::H264));

    // Give UDP punch a brief moment on localhost before sending big frame.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let big_video: Vec<u8> = (0..65_536u32).map(|i| ((i * 31) % 253) as u8).collect();
    let sound_tx = sender.sound();
    sender.send(EncodedFrame {
        data: big_video.clone(),
        codec: VideoCodec::H264,
        timestamp: 90_000,
        keyframe: true,
        orientation: VideoOrientation {
            turns: 0,
            flip: false,
        },
    });
    sound_tx
        .send(AudioFrame {
            opus: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            timestamp: 960,
        })
        .await
        .unwrap();

    let received_frame = tokio::task::spawn_blocking(move || {
        let frame = receiver.next(Duration::from_secs(5)).expect("video frame");
        let audio = audio_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("audio frame");
        (frame, audio, receiver)
    })
    .await
    .unwrap();

    assert_eq!(received_frame.0.data, big_video);
    assert_eq!(received_frame.0.codec, VideoCodec::H264);
    assert!(received_frame.0.keyframe);
    assert_eq!(received_frame.1.opus, vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert_eq!(received_frame.1.timestamp, 960);

    assert_eq!(sender.viewers(), vec!["2002".to_owned()]);
    assert!(sender.sent().video_bytes > 65_000);
    drop(received_frame.2);
    drop(sender);

    tokio::time::timeout(
        Duration::from_secs(5),
        snap_b.wait_for(|s| !s.peers.iter().any(|p| p.user_id == "1001" && p.streaming)),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn camera_end_to_end_direct_udp() {
    let secret = "camera-fork-secret";
    let server = spawn_test_server(secret).await;
    run_camera_test(test_config(&server, secret, false)).await;
}

#[tokio::test]
async fn camera_end_to_end_privacy_relay_only() {
    let secret = "camera-fork-secret";
    let server = spawn_test_server(secret).await;
    run_camera_test(test_config(&server, secret, true)).await;
}

#[tokio::test]
async fn camera_end_to_end_serverless_nostr_direct_udp() {
    let relay = spawn_mock_nostr_relay().await;
    run_camera_test(nostr_test_config(relay, "zero-server-camera-secret")).await;
}

async fn run_camera_test(cfg: P2pConfig) {
    let room_a = P2pRoom::connect(cfg.clone(), "777001".into(), "1001".into(), None);
    let mut room_b = P2pRoom::connect(cfg.clone(), "777001".into(), "2002".into(), None);
    let cam_rx = room_b.take_camera_frames().expect("camera frame rx");

    let mut snap_b = room_b.snapshots();
    tokio::time::timeout(Duration::from_secs(5), snap_b.wait_for(|s| s.connected))
        .await
        .unwrap()
        .unwrap();

    let cam_tx = room_a.start_camera();
    tokio::time::timeout(
        Duration::from_secs(5),
        snap_b.wait_for(|s| s.peers.iter().any(|p| p.user_id == "1001" && p.filming)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(room_b.is_filming("1001"));
    assert_eq!(room_b.filming_users(), vec![1001]);

    room_b.want_cameras(vec![1001]);

    let cam_payload: Vec<u8> = (0..18_000u32).map(|i| ((i * 17) % 251) as u8).collect();
    let expected = cam_payload.clone();
    let sender_task = tokio::spawn(async move {
        for i in 0..30u32 {
            cam_tx.send(EncodedFrame {
                data: cam_payload.clone(),
                codec: VideoCodec::H264,
                timestamp: i * 3000,
                keyframe: true,
                orientation: VideoOrientation {
                    turns: 0,
                    flip: false,
                },
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    });

    let received = tokio::task::spawn_blocking(move || {
        cam_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("received P2P camera frame")
    })
    .await
    .unwrap();

    assert_eq!(received.user, 1001);
    assert_eq!(received.frame.codec, VideoCodec::H264);
    assert!(received.frame.keyframe);
    assert_eq!(received.frame.data, expected);

    sender_task.abort();
    room_a.stop_camera();
    tokio::time::timeout(
        Duration::from_secs(5),
        snap_b.wait_for(|s| !s.peers.iter().any(|p| p.user_id == "1001" && p.filming)),
    )
    .await
    .unwrap()
    .unwrap();
}
