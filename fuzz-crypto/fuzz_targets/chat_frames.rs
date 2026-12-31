//! `NHCLUE1:` and `NHPAY1:` chat wallet frames. Pure Rust, no DarkFi types:
//! this checks framing, reassembly limits, canonical encoding, and frame sizes.
#![no_main]

use blackhawk_chat_frames::{
    frame_kind, ClueKeyAssembler, ClueKeyBundle, ClueKeyFrame, FrameKind, PaymentNotice,
    MAX_FRAME_LEN, MAX_TRANSFERS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(notice) = PaymentNotice::from_bytes(data) {
        assert_eq!(&notice.to_bytes()[..], data);
        let frame = notice.to_frame();
        assert!(frame.len() <= MAX_FRAME_LEN);
        assert_eq!(frame_kind(&frame), Some(FrameKind::PaymentNotice));
        assert_eq!(PaymentNotice::parse(&frame), Ok(notice));
    }

    if let Ok(bundle) = ClueKeyBundle::from_bytes(data) {
        assert_eq!(bundle.to_bytes().as_deref(), Ok(data));
        let frames = bundle.to_frames().expect("a valid bundle frames");
        for frame in &frames {
            assert!(frame.len() <= MAX_FRAME_LEN);
            assert_eq!(frame_kind(frame), Some(FrameKind::ClueKey));
            let parsed = ClueKeyFrame::parse(frame).expect("encoded frame parses");
            assert!(parsed.index < frames.len());
        }
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = frame_kind(text);
    if let Ok(notice) = PaymentNotice::parse(text) {
        let frame = notice.to_frame();
        assert_eq!(frame, text.trim());
        assert_eq!(PaymentNotice::parse(&frame), Ok(notice));
    }
    let _ = ClueKeyFrame::parse(text);

    // Feed newline-separated lines into the bounded reassembler across peers
    // and both advancing and rewinding timestamps.
    let mut assembler: ClueKeyAssembler<usize> = ClueKeyAssembler::default();
    for (step, line) in text.lines().enumerate() {
        let Ok(frame) = ClueKeyFrame::parse(line) else {
            continue;
        };
        let peer_tag = data.get(step % data.len().max(1)).copied().unwrap_or(0);
        let peer = [peer_tag; 32];
        let dt_byte = data
            .get((step.wrapping_mul(3).wrapping_add(1)) % data.len().max(1))
            .copied()
            .unwrap_or(0);
        let now = if step >= 12 && step % 16 == 15 && dt_byte & 1 == 1 {
            1_799_999_000
        } else {
            1_800_000_000u64.saturating_add((step as u64) * 10)
        };
        if let Some(done) = assembler.add(&peer, &frame, step, now) {
            if let Ok(bundle) = done.bundle {
                let raw = bundle.to_bytes().expect("reassembled bundle encodes");
                assert_eq!(ClueKeyBundle::from_bytes(&raw), Ok(bundle));
            }
        }
        assert!(assembler.len() <= MAX_TRANSFERS);
    }
});
