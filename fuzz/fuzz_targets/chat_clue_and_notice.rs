//! `NHCLUE1:` bundles, `NHPAY1:` notices, and local `nhTxEnv1` transaction
//! envelopes exercised against DarkFi coin commitments and Schnorr signatures.
#![no_main]

use blackhawk::fuzzing::{payment_notice_coin, tx_envelope_open, verify_clue_bundle};
use blackhawk_chat_frames::{
    ClueKeyAssembler, ClueKeyBundle, ClueKeyFrame, PaymentNotice, MAX_TRANSFERS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    tx_envelope_open(data);

    if let Ok(notice) = PaymentNotice::from_bytes(data) {
        let _ = payment_notice_coin(&notice);
    }
    if let Ok(bundle) = ClueKeyBundle::from_bytes(data) {
        verify_clue_bundle(&bundle);
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(notice) = PaymentNotice::parse(text) {
        let _ = payment_notice_coin(&notice);
    }

    let mut assembler: ClueKeyAssembler<usize> = ClueKeyAssembler::default();
    for (step, line) in text.lines().enumerate() {
        let Ok(frame) = ClueKeyFrame::parse(line) else {
            continue;
        };
        if let Some(done) = assembler.add(&[1; 32], &frame, step, 1_800_000_000) {
            if let Ok(bundle) = done.bundle {
                verify_clue_bundle(&bundle);
            }
        }
        assert!(assembler.len() <= MAX_TRANSFERS);
    }
});
