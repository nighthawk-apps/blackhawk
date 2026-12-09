//! RFC 6184 H.264 RTP packetizer and depacketizer for Annex-B NAL units.
//!
//! Bridges `VideoFrameEncoded` (produced by MediaCodec / VideoToolbox) to
//! `str0m`'s `DirectApi` RTP packets: Single NAL Unit (<= MTU), STAP-A, and
//! FU-A fragmentation (> MTU).

use crate::media::{VideoCodec, VideoFrameEncoded};

const MAX_RTP_PAYLOAD_BYTES: usize = 1200;
const ANNEX_B_START_CODE: [u8; 4] = [0, 0, 0, 1];

/// One RTP packet payload produced by [`packetize_h264_annex_b`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct H264RtpChunk {
    pub(crate) marker: bool,
    pub(crate) payload: Vec<u8>,
}

/// Split an Annex-B H.264 access unit into individual NAL units (without start codes).
pub(crate) fn split_annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        if i + 4 <= data.len() && data[i..i + 4] == [0, 0, 0, 1] {
            starts.push((i, 4));
            i += 4;
        } else if data[i..i + 3] == [0, 0, 1] {
            starts.push((i, 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    if starts.is_empty() {
        if data.is_empty() {
            return Vec::new();
        }
        return vec![data];
    }
    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let (pos, sc_len) = starts[idx];
        let start = pos + sc_len;
        let end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            data.len()
        };
        if start < end {
            nals.push(&data[start..end]);
        }
    }
    nals
}

/// Packetize an Annex-B H.264 access unit into RFC 6184 RTP payloads.
pub(crate) fn packetize_h264_annex_b(annex_b: &[u8]) -> Vec<H264RtpChunk> {
    let nals = split_annex_b_nals(annex_b);
    let mut chunks = Vec::new();
    for (nal_idx, nal) in nals.iter().enumerate() {
        let is_last_nal = nal_idx + 1 == nals.len();
        if nal.is_empty() {
            continue;
        }
        if nal.len() <= MAX_RTP_PAYLOAD_BYTES {
            chunks.push(H264RtpChunk {
                marker: is_last_nal,
                payload: nal.to_vec(),
            });
            continue;
        }
        // FU-A fragmentation (RFC 6184 Section 5.8).
        let nal_hdr = nal[0];
        let fu_indicator = (nal_hdr & 0xE0) | 28;
        let nal_type = nal_hdr & 0x1F;
        let body = &nal[1..];
        let max_frag = MAX_RTP_PAYLOAD_BYTES - 2;
        let total_frags = body.len().div_ceil(max_frag);
        for (frag_idx, slice) in body.chunks(max_frag).enumerate() {
            let is_start = frag_idx == 0;
            let is_end = frag_idx + 1 == total_frags;
            let mut fu_header = nal_type;
            if is_start {
                fu_header |= 0x80;
            }
            if is_end {
                fu_header |= 0x40;
            }
            let mut payload = Vec::with_capacity(2 + slice.len());
            payload.push(fu_indicator);
            payload.push(fu_header);
            payload.extend_from_slice(slice);
            chunks.push(H264RtpChunk {
                marker: is_last_nal && is_end,
                payload,
            });
        }
    }
    chunks
}

/// Stateful RFC 6184 H.264 RTP depacketizer accumulating NAL units per RTP timestamp
/// and emitting complete Annex-B `VideoFrameEncoded` frames.
#[derive(Debug, Default)]
pub(crate) struct H264Depacketizer {
    current_ts: Option<u32>,
    au_buf: Vec<u8>,
    au_has_idr: bool,
    fu_buf: Vec<u8>,
    fu_active: bool,
}

impl H264Depacketizer {
    pub(crate) fn push_rtp(
        &mut self,
        timestamp_90khz: u32,
        marker: bool,
        payload: &[u8],
    ) -> Option<VideoFrameEncoded> {
        if payload.is_empty() {
            return None;
        }
        if let Some(prev_ts) = self.current_ts {
            if prev_ts != timestamp_90khz {
                self.reset_au();
            }
        }
        self.current_ts = Some(timestamp_90khz);

        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.fu_active = false;
                self.fu_buf.clear();
                self.append_nal(payload);
            }
            24 => {
                // STAP-A: 1-byte header + repeated [u16 len][NAL bytes]
                self.fu_active = false;
                self.fu_buf.clear();
                let mut rest = &payload[1..];
                while rest.len() >= 2 {
                    let nal_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                    rest = &rest[2..];
                    if nal_len == 0 || nal_len > rest.len() {
                        break;
                    }
                    self.append_nal(&rest[..nal_len]);
                    rest = &rest[nal_len..];
                }
            }
            28 if payload.len() >= 2 => {
                // FU-A
                let fu_indicator = payload[0];
                let fu_header = payload[1];
                let is_start = (fu_header & 0x80) != 0;
                let is_end = (fu_header & 0x40) != 0;
                let orig_nal_hdr = (fu_indicator & 0xE0) | (fu_header & 0x1F);
                let frag_body = &payload[2..];

                if is_start {
                    self.fu_buf.clear();
                    self.fu_buf.push(orig_nal_hdr);
                    self.fu_buf.extend_from_slice(frag_body);
                    self.fu_active = true;
                } else if self.fu_active {
                    self.fu_buf.extend_from_slice(frag_body);
                }

                if is_end && self.fu_active {
                    let nal = std::mem::take(&mut self.fu_buf);
                    self.fu_active = false;
                    self.append_nal(&nal);
                }
            }
            _ => {}
        }

        if marker && !self.au_buf.is_empty() {
            let payload = std::mem::take(&mut self.au_buf);
            let keyframe = self.au_has_idr;
            self.reset_au();
            return Some(VideoFrameEncoded {
                codec: VideoCodec::H264,
                keyframe,
                timestamp_90khz,
                payload,
            });
        }
        None
    }

    fn append_nal(&mut self, nal: &[u8]) {
        if nal.is_empty() {
            return;
        }
        let nalu_type = nal[0] & 0x1F;
        if nalu_type == 5 {
            self.au_has_idr = true;
        }
        self.au_buf.extend_from_slice(&ANNEX_B_START_CODE);
        self.au_buf.extend_from_slice(nal);
    }

    fn reset_au(&mut self) {
        self.current_ts = None;
        self.au_buf.clear();
        self.au_has_idr = false;
        self.fu_buf.clear();
        self.fu_active = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_multi_nal_roundtrip() {
        let mut annex_b = Vec::new();
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f]); // SPS
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80]); // PPS
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21]); // IDR

        let chunks = packetize_h264_annex_b(&annex_b);
        assert_eq!(chunks.len(), 3);
        assert!(!chunks[0].marker);
        assert!(!chunks[1].marker);
        assert!(chunks[2].marker);

        let mut depkt = H264Depacketizer::default();
        assert!(depkt
            .push_rtp(90_000, chunks[0].marker, &chunks[0].payload)
            .is_none());
        assert!(depkt
            .push_rtp(90_000, chunks[1].marker, &chunks[1].payload)
            .is_none());
        let frame = depkt
            .push_rtp(90_000, chunks[2].marker, &chunks[2].payload)
            .expect("reconstructed access unit");
        assert_eq!(frame.codec, VideoCodec::H264);
        assert!(frame.keyframe);
        assert_eq!(frame.timestamp_90khz, 90_000);
        assert_eq!(frame.payload, annex_b);
    }

    #[test]
    fn fu_a_fragmented_idr_roundtrip() {
        let mut annex_b = vec![0, 0, 0, 1, 0x65];
        for i in 0..3200u32 {
            annex_b.push((i & 0xFF) as u8);
        }
        let chunks = packetize_h264_annex_b(&annex_b);
        assert!(chunks.len() >= 3);
        assert!(chunks
            .iter()
            .all(|c| c.payload.len() <= MAX_RTP_PAYLOAD_BYTES));
        assert!(chunks.last().unwrap().marker);

        let mut depkt = H264Depacketizer::default();
        let mut out = None;
        for c in &chunks {
            out = depkt.push_rtp(180_000, c.marker, &c.payload);
        }
        let frame = out.expect("reassembled FU-A frame");
        assert!(frame.keyframe);
        assert_eq!(frame.payload, annex_b);
    }
}
