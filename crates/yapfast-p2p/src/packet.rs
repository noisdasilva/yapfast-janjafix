//! Video/audio packetization, fragment reassembly, NACK retransmission history,
//! and control packet encoding.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};

use crate::protocol::{AudioFrame, EncodedFrame, VideoCodec, VideoOrientation};

/// Wire packet kind tags carried in the 17-byte AAD header.
pub const KIND_VIDEO_FRAG: u8 = 1;
pub const KIND_AUDIO_OPUS: u8 = 2;
pub const KIND_CONTROL: u8 = 3;
pub const KIND_PUNCH: u8 = 4;
pub const KIND_PUNCH_ACK: u8 = 5;

/// Max raw video bytes per UDP/relay fragment (leaves ample room for headers + AEAD tag).
pub const MAX_FRAG_PAYLOAD: usize = 1120;
/// Maximum encrypted fragments kept in sender history for NACK retransmit.
pub const MAX_HISTORY_PACKETS: usize = 4096;
/// Maximum time an incomplete video frame waits for missing fragments before giving up.
const FRAME_GAP_TIMEOUT: Duration = Duration::from_millis(250);
/// Maximum frames buffered concurrently while reassembling.
const MAX_PENDING_FRAMES: usize = 8;

/// Encodes one video frame into raw fragment payloads ready for `SessionCipher::seal_packet`.
/// Each returned item is `(frag_idx, plaintext_payload)`.
pub fn fragment_video(frame_id: u32, frame: &EncodedFrame) -> Vec<(u16, Vec<u8>)> {
    if frame.data.is_empty() {
        return Vec::new();
    }
    let total_chunks = frame.data.len().div_ceil(MAX_FRAG_PAYLOAD);
    if total_chunks > usize::from(u16::MAX) {
        return Vec::new();
    }
    let frag_count = total_chunks as u16;
    let flags = u8::from(frame.keyframe)
        | ((frame.orientation.turns & 0x03) << 1)
        | (u8::from(frame.orientation.flip) << 3);
    let codec = frame.codec.to_wire_u8();

    frame
        .data
        .chunks(MAX_FRAG_PAYLOAD)
        .enumerate()
        .map(|(idx, chunk)| {
            let frag_idx = idx as u16;
            let mut buf = Vec::with_capacity(14 + chunk.len());
            buf.extend_from_slice(&frame_id.to_be_bytes());
            buf.extend_from_slice(&frag_idx.to_be_bytes());
            buf.extend_from_slice(&frag_count.to_be_bytes());
            buf.push(codec);
            buf.push(flags);
            buf.extend_from_slice(&frame.timestamp.to_be_bytes());
            buf.extend_from_slice(chunk);
            (frag_idx, buf)
        })
        .collect()
}

/// Encodes an entire video frame as a single `frag_idx=0, frag_count=1` payload
/// for reliable TCP WebSocket relay links (avoids 20–100x WebSocket framing and
/// TLS overhead on the relay server while staying 100% compatible with
/// [`decode_video_frag`] and [`FrameReassembler`]).
pub fn encode_whole_video_frame(frame_id: u32, frame: &EncodedFrame) -> Option<Vec<u8>> {
    if frame.data.is_empty() {
        return None;
    }
    let flags = u8::from(frame.keyframe)
        | ((frame.orientation.turns & 0x03) << 1)
        | (u8::from(frame.orientation.flip) << 3);
    let codec = frame.codec.to_wire_u8();
    let mut buf = Vec::with_capacity(14 + frame.data.len());
    buf.extend_from_slice(&frame_id.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.push(codec);
    buf.push(flags);
    buf.extend_from_slice(&frame.timestamp.to_be_bytes());
    buf.extend_from_slice(&frame.data);
    Some(buf)
}

pub struct VideoFragView<'a> {
    pub frame_id: u32,
    pub frag_idx: u16,
    pub frag_count: u16,
    pub codec: VideoCodec,
    pub keyframe: bool,
    pub orientation: VideoOrientation,
    pub timestamp: u32,
    pub data: &'a [u8],
}

pub fn decode_video_frag(bytes: &[u8]) -> Result<VideoFragView<'_>> {
    if bytes.len() < 14 {
        bail!("truncated video fragment");
    }
    let frame_id = u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes"));
    let frag_idx = u16::from_be_bytes(bytes[4..6].try_into().expect("2 bytes"));
    let frag_count = u16::from_be_bytes(bytes[6..8].try_into().expect("2 bytes"));
    if frag_count == 0 || frag_idx >= frag_count {
        bail!("invalid fragment indices");
    }
    let codec =
        VideoCodec::from_wire_u8(bytes[8]).ok_or_else(|| anyhow::anyhow!("unknown video codec"))?;
    let flags = bytes[9];
    let keyframe = (flags & 0x01) != 0;
    let orientation = VideoOrientation {
        turns: (flags >> 1) & 0x03,
        flip: (flags & 0x08) != 0,
    };
    let timestamp = u32::from_be_bytes(bytes[10..14].try_into().expect("4 bytes"));
    Ok(VideoFragView {
        frame_id,
        frag_idx,
        frag_count,
        codec,
        keyframe,
        orientation,
        timestamp,
        data: &bytes[14..],
    })
}

pub fn encode_audio(frame: &AudioFrame) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + frame.opus.len());
    buf.extend_from_slice(&frame.timestamp.to_be_bytes());
    buf.extend_from_slice(&frame.opus);
    buf
}

pub fn decode_audio(bytes: &[u8]) -> Result<AudioFrame> {
    if bytes.len() < 4 {
        bail!("truncated audio frame");
    }
    let timestamp = u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes"));
    Ok(AudioFrame {
        opus: bytes[4..].to_vec(),
        timestamp,
    })
}

/// Encrypted control packets exchanged between streamer and viewer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlPacket {
    Nack {
        frame_id: u32,
        missing: Vec<u16>,
    },
    Pli,
    CodecSwitch(VideoCodec),
    ReceiverReport {
        rtt_ms: u16,
        loss_q8: u8,
        recv_kbps: u32,
    },
    Ping(u64),
    Pong(u64),
    Bye,
}

impl ControlPacket {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Nack { frame_id, missing } => {
                let count = missing.len().min(128) as u16;
                let mut buf = Vec::with_capacity(7 + usize::from(count) * 2);
                buf.push(1);
                buf.extend_from_slice(&frame_id.to_be_bytes());
                buf.extend_from_slice(&count.to_be_bytes());
                for &idx in missing.iter().take(usize::from(count)) {
                    buf.extend_from_slice(&idx.to_be_bytes());
                }
                buf
            }
            Self::Pli => vec![2],
            Self::CodecSwitch(codec) => vec![3, codec.to_wire_u8()],
            Self::ReceiverReport {
                rtt_ms,
                loss_q8,
                recv_kbps,
            } => {
                let mut buf = Vec::with_capacity(8);
                buf.push(4);
                buf.extend_from_slice(&rtt_ms.to_be_bytes());
                buf.push(*loss_q8);
                buf.extend_from_slice(&recv_kbps.to_be_bytes());
                buf
            }
            Self::Ping(ts) => {
                let mut buf = Vec::with_capacity(9);
                buf.push(5);
                buf.extend_from_slice(&ts.to_be_bytes());
                buf
            }
            Self::Pong(ts) => {
                let mut buf = Vec::with_capacity(9);
                buf.push(6);
                buf.extend_from_slice(&ts.to_be_bytes());
                buf
            }
            Self::Bye => vec![7],
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Some(&tag) = bytes.first() else {
            bail!("empty control packet");
        };
        match tag {
            1 => {
                if bytes.len() < 7 {
                    bail!("truncated nack");
                }
                let frame_id = u32::from_be_bytes(bytes[1..5].try_into().expect("4 bytes"));
                let count =
                    usize::from(u16::from_be_bytes(bytes[5..7].try_into().expect("2 bytes")));
                if bytes.len() < 7 + count * 2 {
                    bail!("truncated nack entries");
                }
                let mut missing = Vec::with_capacity(count);
                for chunk in bytes[7..7 + count * 2].chunks_exact(2) {
                    missing.push(u16::from_be_bytes([chunk[0], chunk[1]]));
                }
                Ok(Self::Nack { frame_id, missing })
            }
            2 => Ok(Self::Pli),
            3 => {
                if bytes.len() < 2 {
                    bail!("truncated codec switch");
                }
                let codec = VideoCodec::from_wire_u8(bytes[1])
                    .ok_or_else(|| anyhow::anyhow!("unknown codec"))?;
                Ok(Self::CodecSwitch(codec))
            }
            4 => {
                if bytes.len() < 8 {
                    bail!("truncated receiver report");
                }
                Ok(Self::ReceiverReport {
                    rtt_ms: u16::from_be_bytes(bytes[1..3].try_into().expect("2 bytes")),
                    loss_q8: bytes[3],
                    recv_kbps: u32::from_be_bytes(bytes[4..8].try_into().expect("4 bytes")),
                })
            }
            5 => {
                if bytes.len() < 9 {
                    bail!("truncated ping");
                }
                Ok(Self::Ping(u64::from_be_bytes(
                    bytes[1..9].try_into().expect("8 bytes"),
                )))
            }
            6 => {
                if bytes.len() < 9 {
                    bail!("truncated pong");
                }
                Ok(Self::Pong(u64::from_be_bytes(
                    bytes[1..9].try_into().expect("8 bytes"),
                )))
            }
            7 => Ok(Self::Bye),
            _ => bail!("unknown control packet tag"),
        }
    }
}

/// Bounded ring buffer of recent plaintext video fragments on the sender side
/// so lost packets can be freshly sealed and retransmitted on NACK.
#[derive(Default)]
pub struct FragmentHistory {
    order: VecDeque<(u32, u16)>,
    items: HashMap<(u32, u16), Vec<u8>>,
}

impl FragmentHistory {
    pub fn remember(&mut self, frame_id: u32, frag_idx: u16, plaintext: Vec<u8>) {
        let key = (frame_id, frag_idx);
        if self.items.insert(key, plaintext).is_none() {
            self.order.push_back(key);
            while self.order.len() > MAX_HISTORY_PACKETS {
                if let Some(oldest) = self.order.pop_front() {
                    self.items.remove(&oldest);
                }
            }
        }
    }

    pub fn get(&self, frame_id: u32, frag_idx: u16) -> Option<&[u8]> {
        self.items.get(&(frame_id, frag_idx)).map(Vec::as_slice)
    }
}

struct PendingFrame {
    codec: VideoCodec,
    keyframe: bool,
    orientation: VideoOrientation,
    timestamp: u32,
    frag_count: u16,
    received: usize,
    chunks: Vec<Option<Vec<u8>>>,
    first_seen: Instant,
    last_nack: Option<Instant>,
    nacks_sent: u8,
    highest_idx: u16,
}

/// Reassembles fragmented video frames, detects gaps for NACKs, and drops
/// incomplete frames until the next keyframe.
pub struct FrameReassembler {
    pending: BTreeMap<u32, PendingFrame>,
    last_delivered: Option<u32>,
    awaiting_keyframe: bool,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            last_delivered: None,
            awaiting_keyframe: true,
        }
    }
}

/// Result of pushing a fragment or polling timeouts in [`FrameReassembler`].
#[derive(Default)]
pub struct ReassemblyOutput {
    pub frames: Vec<EncodedFrame>,
    pub nacks: Vec<(u32, Vec<u16>)>,
    pub request_pli: bool,
}

impl FrameReassembler {
    pub fn mark_awaiting_keyframe(&mut self) {
        self.awaiting_keyframe = true;
        self.pending.clear();
    }

    pub fn push(&mut self, frag: VideoFragView<'_>, now: Instant) -> ReassemblyOutput {
        let mut out = ReassemblyOutput::default();
        if self
            .last_delivered
            .is_some_and(|delivered| frag.frame_id <= delivered)
        {
            return out;
        }
        if self.awaiting_keyframe && !frag.keyframe {
            return out;
        }

        let entry = self
            .pending
            .entry(frag.frame_id)
            .or_insert_with(|| PendingFrame {
                codec: frag.codec,
                keyframe: frag.keyframe,
                orientation: frag.orientation,
                timestamp: frag.timestamp,
                frag_count: frag.frag_count,
                received: 0,
                chunks: vec![None; usize::from(frag.frag_count)],
                first_seen: now,
                last_nack: None,
                nacks_sent: 0,
                highest_idx: 0,
            });

        if entry.frag_count != frag.frag_count {
            return out;
        }
        let idx = usize::from(frag.frag_idx);
        if entry.chunks[idx].is_none() {
            entry.chunks[idx] = Some(frag.data.to_vec());
            entry.received += 1;
            entry.highest_idx = entry.highest_idx.max(frag.frag_idx);
        }

        // Immediately NACK any earlier fragment skipped within the same frame.
        if entry.received < usize::from(entry.frag_count)
            && entry.nacks_sent == 0
            && entry.highest_idx > 0
        {
            let missing: Vec<u16> = (0..=entry.highest_idx)
                .filter(|&i| entry.chunks[usize::from(i)].is_none())
                .collect();
            if !missing.is_empty() {
                entry.last_nack = Some(now);
                entry.nacks_sent = 1;
                out.nacks.push((frag.frame_id, missing));
            }
        }

        // Complete frame?
        if entry.received == usize::from(entry.frag_count) {
            let finished = self.pending.remove(&frag.frame_id).expect("just inserted");
            // Drop any older incomplete frames if this is a keyframe or skip gap.
            let stale_keys: Vec<u32> = self
                .pending
                .keys()
                .copied()
                .filter(|&id| id < frag.frame_id)
                .collect();
            let dropped_older = !stale_keys.is_empty();
            for key in stale_keys {
                self.pending.remove(&key);
            }

            if finished.keyframe {
                self.awaiting_keyframe = false;
            } else if dropped_older {
                // Missing intermediate P-frame -> wait for next keyframe.
                self.awaiting_keyframe = true;
                out.request_pli = true;
                return out;
            }

            let total_len: usize = finished
                .chunks
                .iter()
                .map(|c| c.as_ref().map_or(0, Vec::len))
                .sum();
            let mut data = Vec::with_capacity(total_len);
            for chunk in finished.chunks.into_iter().flatten() {
                data.extend_from_slice(&chunk);
            }
            self.last_delivered = Some(frag.frame_id);
            out.frames.push(EncodedFrame {
                data,
                codec: finished.codec,
                timestamp: finished.timestamp,
                keyframe: finished.keyframe,
                orientation: finished.orientation,
            });
        }

        while self.pending.len() > MAX_PENDING_FRAMES {
            if let Some((&oldest_id, _)) = self.pending.first_key_value() {
                self.pending.remove(&oldest_id);
                self.awaiting_keyframe = true;
                out.request_pli = true;
            }
        }

        out
    }

    /// Checks pending frames for NACK retries or expiration.
    pub fn poll(&mut self, now: Instant) -> ReassemblyOutput {
        let mut out = ReassemblyOutput::default();
        let mut expired = Vec::new();
        for (&frame_id, frame) in &mut self.pending {
            if now.duration_since(frame.first_seen) >= FRAME_GAP_TIMEOUT {
                expired.push(frame_id);
                continue;
            }
            let due = frame
                .last_nack
                .is_none_or(|last| now.duration_since(last) >= Duration::from_millis(45));
            if due && frame.nacks_sent < 3 {
                let missing: Vec<u16> = (0..frame.frag_count)
                    .filter(|&i| frame.chunks[usize::from(i)].is_none())
                    .collect();
                if !missing.is_empty() {
                    frame.last_nack = Some(now);
                    frame.nacks_sent += 1;
                    out.nacks.push((frame_id, missing));
                }
            }
        }
        if !expired.is_empty() {
            for id in expired {
                self.pending.remove(&id);
            }
            self.awaiting_keyframe = true;
            out.request_pli = true;
        }
        // If we are still waiting for a keyframe and no keyframe is currently
        // being reassembled, keep asking (caller throttles PLI) so a single
        // dropped PLI or keyframe can never permanently freeze playback.
        if self.awaiting_keyframe && self.pending.is_empty() {
            out.request_pli = true;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_keeps_requesting_pli_while_awaiting_keyframe_with_no_pending_frames() {
        let mut reassembler = FrameReassembler::default();
        let now = Instant::now();
        assert!(reassembler.poll(now).request_pli);

        // Delta frames arriving while awaiting a keyframe are dropped, and poll
        // continues requesting PLI until a complete keyframe arrives.
        let delta = EncodedFrame {
            data: vec![1, 2, 3, 4],
            codec: VideoCodec::H264,
            timestamp: 100,
            keyframe: false,
            orientation: VideoOrientation::default(),
        };
        for (_, bytes) in fragment_video(1, &delta) {
            let view = decode_video_frag(&bytes).unwrap();
            assert!(reassembler.push(view, now).frames.is_empty());
        }
        assert!(
            reassembler
                .poll(now + Duration::from_millis(50))
                .request_pli
        );

        let key = EncodedFrame {
            data: vec![9, 8, 7, 6],
            codec: VideoCodec::H264,
            timestamp: 200,
            keyframe: true,
            orientation: VideoOrientation::default(),
        };
        let mut delivered = 0;
        for (_, bytes) in fragment_video(2, &key) {
            let view = decode_video_frag(&bytes).unwrap();
            delivered += reassembler
                .push(view, now + Duration::from_millis(60))
                .frames
                .len();
        }
        assert_eq!(delivered, 1);
        assert!(
            !reassembler
                .poll(now + Duration::from_millis(100))
                .request_pli
        );
    }

    #[test]
    fn fragments_and_reassembles_large_frame_with_nack_recovery() {
        let payload: Vec<u8> = (0..102_400u32).map(|i| (i % 251) as u8).collect();
        let original = EncodedFrame {
            data: payload.clone(),
            codec: VideoCodec::H264,
            timestamp: 90_000,
            keyframe: true,
            orientation: VideoOrientation {
                turns: 1,
                flip: true,
            },
        };

        let frags = fragment_video(1, &original);
        assert!(frags.len() > 80);

        let mut history = FragmentHistory::default();
        for (idx, bytes) in &frags {
            history.remember(1, *idx, bytes.clone());
        }

        let mut reassembler = FrameReassembler::default();
        let now = Instant::now();
        let mut nacked = Vec::new();

        // Drop fragment 5 and fragment 40 on first pass.
        for (idx, bytes) in &frags {
            if *idx == 5 || *idx == 40 {
                continue;
            }
            let view = decode_video_frag(bytes).unwrap();
            let res = reassembler.push(view, now);
            assert!(res.frames.is_empty());
            nacked.extend(res.nacks);
        }

        let poll_res = reassembler.poll(now + Duration::from_millis(50));
        nacked.extend(poll_res.nacks);
        assert!(!nacked.is_empty());

        // Retransmit the two missing fragments from history.
        let mut delivered = Vec::new();
        for missing in [5u16, 40u16] {
            let bytes = history.get(1, missing).expect("in history");
            let view = decode_video_frag(bytes).unwrap();
            let res = reassembler.push(view, now + Duration::from_millis(60));
            delivered.extend(res.frames);
        }

        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].data, payload);
        assert_eq!(delivered[0].codec, VideoCodec::H264);
        assert!(delivered[0].keyframe);
        assert_eq!(
            delivered[0].orientation,
            VideoOrientation {
                turns: 1,
                flip: true
            }
        );
    }
}
