//! The frames as another client sees them: bytes, limits and refusals.

use blackhawk_chat_frames::*;
use blackhawk_unifomr::{DirectoryEntry, CLUE_PK_WIRE_LEN, OWNERSHIP_PROOF_LEN};
use proptest::prelude::*;

const PEER: [u8; 32] = [1; 32];
const NOW: u64 = 1_800_000_000;

fn bundle(seed: u8) -> ClueKeyBundle {
    ClueKeyBundle {
        network: NETWORK_TESTNET,
        entry: DirectoryEntry {
            payment_pubkey: [seed; 32],
            key_version: 7,
            clue_public_key: (0..CLUE_PK_WIRE_LEN)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
                .collect(),
            ownership_proof: vec![seed ^ 0xff; OWNERSHIP_PROOF_LEN],
        },
    }
}

fn notice() -> PaymentNotice {
    PaymentNotice {
        network: NETWORK_TESTNET,
        tx_hash: [2; 32],
        hint_height: 70_000,
        recipient: [3; 32],
        value: 150_000_000,
        token_id: [4; 32],
        coin_blind: [5; 32],
    }
}

fn add(
    assembler: &mut ClueKeyAssembler<usize>,
    frame: &str,
    tag: usize,
    now: u64,
) -> Option<Completed<usize>> {
    assembler.add(&PEER, &ClueKeyFrame::parse(frame).unwrap(), tag, now)
}

/// The bytes both clients must produce. A change here is a protocol change.
#[test]
fn the_encoding_is_fixed() {
    assert_eq!((CLUE_KEY_BUNDLE_LEN, NOTICE_LEN), (2702, 142));
    // Both computed from README.md with a separate program.
    assert_eq!(
        notice().to_frame(),
        "NHPAY1:AQECAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAnARAQADAwMDAwMDAwMDAwMDAwMDA\
         wMDAwMDAwMDAwMDAwMDA4DR8AgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEB\
         AQEBAQEBAQEBAQFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ"
    );
    let frames = bundle(9).to_frames().unwrap();
    assert_eq!(frames.len(), CLUE_KEY_FRAMES);
    let lengths: Vec<_> = frames.iter().map(String::len).collect();
    assert_eq!(lengths, [430, 430, 430, 430, 430, 430, 430, 430, 424]);
    assert!(frames[0].starts_with("NHCLUE1:c3e47963e6def157:0/9:"));
    let digest = blake3::hash(frames.concat().as_bytes()).to_hex();
    assert_eq!(&digest[..16], "4bdaf8a191caa27e");
}

#[test]
fn every_frame_fits_into_a_chat_message() {
    for frame in bundle(1).to_frames().unwrap() {
        assert!(frame.len() <= MAX_FRAME_LEN);
        assert_eq!(frame_kind(&frame), Some(FrameKind::ClueKey));
    }
    assert!(notice().to_frame().len() <= MAX_FRAME_LEN);
    assert_eq!(
        frame_kind(&notice().to_frame()),
        Some(FrameKind::PaymentNotice)
    );
    assert_eq!(frame_kind(" NHPAY1:x"), Some(FrameKind::PaymentNotice));
    assert_eq!(frame_kind("I sent NHPAY1: to you"), None);
}

#[test]
fn a_bundle_survives_reordering_and_repeats() {
    let sent = bundle(1);
    let frames = sent.to_frames().unwrap();
    let mut assembler = ClueKeyAssembler::default();
    for i in [8, 3, 3, 0, 7, 1, 2, 5, 4] {
        assert_eq!(add(&mut assembler, &frames[i], i, NOW), None);
    }
    let done = add(&mut assembler, &frames[6], 6, NOW).unwrap();
    assert_eq!(done.bundle, Ok(sent));
    let mut tags = done.tags;
    tags.sort_unstable();
    assert_eq!(tags, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(assembler.is_empty());
}

#[test]
fn a_changed_frame_never_gives_a_bundle() {
    let frames = bundle(1).to_frames().unwrap();
    let mut assembler = ClueKeyAssembler::default();
    let last = frames[4].chars().last().unwrap();
    let mut changed = frames[4].clone();
    changed.pop();
    changed.push(if last == 'A' { 'B' } else { 'A' });
    for (i, frame) in frames.iter().enumerate().take(8) {
        let frame = if i == 4 { &changed } else { frame };
        assert_eq!(add(&mut assembler, frame, i, NOW), None);
    }
    let done = add(&mut assembler, &frames[8], 8, NOW).unwrap();
    assert_eq!(done.bundle, Err(FrameError::Mismatch));

    // Two versions of one frame end the transfer.
    assert_eq!(add(&mut assembler, &frames[4], 0, NOW), None);
    let done = add(&mut assembler, &changed, 1, NOW).unwrap();
    assert_eq!(done.bundle, Err(FrameError::Mismatch));
    assert!(assembler.is_empty());
}

#[test]
fn unfinished_transfers_are_bounded_and_expire() {
    let mut assembler = ClueKeyAssembler::default();
    for seed in 0..=255u8 {
        let peer = [seed % 32; 32];
        let frames = bundle(seed).to_frames().unwrap();
        let frame = ClueKeyFrame::parse(&frames[0]).unwrap();
        assert!(assembler.add(&peer, &frame, 0usize, NOW).is_none());
        assert!(assembler.len() <= MAX_TRANSFERS);
    }
    let mut assembler = ClueKeyAssembler::default();
    for seed in 0..10 {
        let frames = bundle(seed).to_frames().unwrap();
        add(&mut assembler, &frames[0], 0, NOW);
        assert!(assembler.len() <= MAX_TRANSFERS_PER_PEER);
    }
    // The other frames come after the limit: the first one is gone.
    let frames = bundle(9).to_frames().unwrap();
    for frame in &frames[1..] {
        assert_eq!(add(&mut assembler, frame, 1, NOW + TRANSFER_TTL_SECS), None);
    }
    assert_eq!(assembler.len(), 1);
    // The same when the clock was set back.
    assert_eq!(add(&mut assembler, &frames[0], 2, NOW), None);
}

#[test]
fn frames_of_two_peers_do_not_mix() {
    let frames = bundle(1).to_frames().unwrap();
    let mut assembler = ClueKeyAssembler::default();
    for (i, frame) in frames.iter().enumerate() {
        let frame = ClueKeyFrame::parse(frame).unwrap();
        let peer = [if i == 0 { 2 } else { 1 }; 32];
        assert!(assembler.add(&peer, &frame, i, NOW).is_none());
    }
    assert_eq!(assembler.len(), 2);
}

#[test]
fn malformed_frames_are_refused() {
    let frames = bundle(1).to_frames().unwrap();
    let good = &frames[0];
    for bad in [
        good.replace("NHCLUE1:", "NHCLUE2:"),
        good.replace(":0/9:", ":9/9:"),
        good.replace(":0/9:", ":0/8:"),
        good.replace(":0/9:", ":00/9:"),
        good.replace(":0/9:", ":8/9:"),
        good.replacen(&good[8..9], "G", 1),
        good[..good.len() - 1].to_string(),
        format!("{good}A"),
        format!("{}+", &good[..good.len() - 1]),
        "NHCLUE1:".to_string(),
        "NHCLUE1:0123456789abcdef:0/9".to_string(),
    ] {
        assert!(ClueKeyFrame::parse(&bad).is_err(), "{bad}");
    }

    let raw = bundle(1).to_bytes().unwrap();
    for (at, error) in [(0, FrameError::Version), (1, FrameError::Network)] {
        let mut raw = raw.clone();
        raw[at] = 0x77;
        assert_eq!(ClueKeyBundle::from_bytes(&raw), Err(error));
    }
    assert!(ClueKeyBundle::from_bytes(&raw[1..]).is_err());
    let mut short = bundle(1);
    short.entry.ownership_proof.pop();
    assert!(short.to_frames().is_err());
}

#[test]
fn malformed_notices_are_refused() {
    let raw = notice().to_bytes();
    let with = |at: usize, value: u8| {
        let mut raw = raw;
        raw[at] = value;
        PaymentNotice::from_bytes(&raw)
    };
    assert_eq!(with(0, 2), Err(FrameError::Version));
    assert_eq!(with(1, 2), Err(FrameError::Network));
    assert!(PaymentNotice::from_bytes(&raw[1..]).is_err());
    let nothing = PaymentNotice {
        value: 0,
        ..notice()
    };
    assert!(PaymentNotice::from_bytes(&nothing.to_bytes()).is_err());

    let frame = notice().to_frame();
    for bad in [
        frame.replace("NHPAY1:", "NHPAY2:"),
        frame[..frame.len() - 1].to_string(),
        format!("{frame}="),
        format!("{}/", &frame[..frame.len() - 1]),
        "NHPAY1:".to_string() + &"A".repeat(100_000),
    ] {
        assert!(PaymentNotice::parse(&bad).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_notice_has_one_encoding(raw in proptest::collection::vec(any::<u8>(), NOTICE_LEN)) {
        let mut raw = raw;
        raw[0] = NOTICE_VERSION;
        raw[1] &= 1;
        raw[70] |= 1;
        let notice = PaymentNotice::from_bytes(&raw).unwrap();
        prop_assert_eq!(&notice.to_bytes()[..], &raw[..]);
        prop_assert_eq!(PaymentNotice::parse(&notice.to_frame()), Ok(notice));
    }

    #[test]
    fn text_never_panics(text in ".{0,600}") {
        let _ = PaymentNotice::parse(&text);
        let _ = ClueKeyFrame::parse(&text);
        let _ = frame_kind(&text);
    }

    #[test]
    fn clue_key_bundles_roundtrip_in_any_order_and_reject_single_char_flips(
        mainnet in any::<bool>(),
        payment_pubkey in any::<[u8; 32]>(),
        key_version in any::<u64>(),
        clue_public_key in proptest::collection::vec(any::<u8>(), CLUE_PK_WIRE_LEN),
        ownership_proof in proptest::collection::vec(any::<u8>(), OWNERSHIP_PROOF_LEN),
        order in Just((0..CLUE_KEY_FRAMES).collect::<Vec<_>>()).prop_shuffle(),
        flip_frame in 0..CLUE_KEY_FRAMES,
        flip_offset in 0..CLUE_KEY_FRAME_CHARS,
    ) {
        let sent = ClueKeyBundle {
            network: u8::from(!mainnet),
            entry: DirectoryEntry {
                payment_pubkey,
                key_version,
                clue_public_key,
                ownership_proof,
            },
        };
        let frames = sent.to_frames().unwrap();
        prop_assert_eq!(frames.len(), CLUE_KEY_FRAMES);
        for frame in &frames {
            prop_assert!(frame.len() <= MAX_FRAME_LEN);
        }

        let mut assembler = ClueKeyAssembler::default();
        let mut completed = None;
        for (step, &index) in order.iter().enumerate() {
            let result = add(&mut assembler, &frames[index], step, NOW);
            if step + 1 < CLUE_KEY_FRAMES {
                prop_assert_eq!(result, None);
            } else {
                completed = result;
            }
        }
        prop_assert_eq!(completed.unwrap().bundle, Ok(sent));
        prop_assert!(assembler.is_empty());

        // Flipping one payload character in any frame must never reconstruct a bundle.
        let mut damaged_frames = frames;
        let target = &mut damaged_frames[flip_frame];
        let header_end = target.rfind(':').unwrap() + 1;
        let payload_len = target.len() - header_end;
        let at = header_end + (flip_offset % payload_len);
        let mut bytes = target.clone().into_bytes();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        *target = String::from_utf8(bytes).unwrap();

        let mut damaged = ClueKeyAssembler::default();
        let mut damaged_result = None;
        for (step, &index) in order.iter().enumerate() {
            if let Some(done) = add(&mut damaged, &damaged_frames[index], step, NOW) {
                damaged_result = Some(done.bundle);
            }
        }
        prop_assert!(matches!(damaged_result, Some(Err(_))));
    }
}
