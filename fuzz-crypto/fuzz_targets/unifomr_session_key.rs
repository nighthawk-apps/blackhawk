//! The two session keys a wallet uploads to lightwalletd.
//!
//! Both have one valid length (30 MiB and 1.1 MiB), so the input changes a few
//! bytes of a full-size key. Expanding an accepted key takes too long to fuzz
//! and works on checked values only; the crate's tests cover it. Here each key
//! also has a flaw that must be found before that.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;
use std::sync::{Mutex, OnceLock};

/// Bytes of one entry of a detection key: a seed and a packed polynomial.
const DET_ENTRY_LEN: usize = (DETECTION_KEY_WIRE_LEN - 7) / CLUE_N;

/// Holds the last coefficient of the last entry.
const DET_TAIL_LEN: usize = 8;

/// A detection key whose very last coefficient is out of range, so the parser
/// goes through every entry before it can refuse the key.
fn detection_key() -> &'static Mutex<Vec<u8>> {
    static KEY: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = vec![DET_KEY_VERSION, 1, SCHEME_UNIFOMR_V4, 0, 4, 0, 16];
        key.resize(DETECTION_KEY_WIRE_LEN, 0);
        key[DETECTION_KEY_WIRE_LEN - DET_TAIL_LEN..].fill(0xFF);
        Mutex::new(key)
    })
}

/// An evaluation key whose last byte is wrong.
fn eval_key() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| {
        let client = CompactPirClient::from_seed(&[1; 32]).unwrap();
        let mut key = client.build_eval_key(1).unwrap();
        assert!(CompactPirEvalKey::from_bytes(&key).is_ok());
        *key.last_mut().unwrap() = 0;
        key
    })
}

fuzz_target!(|data: &[u8]| {
    let params = bfv_params().unwrap();
    assert!(parse_detection_key(data, &params).is_err());
    assert!(CompactPirEvalKey::from_bytes(data).is_err());

    let Some((at, patch)) = data.split_first_chunk::<4>() else {
        return;
    };
    let at = u32::from_le_bytes(*at) as usize;
    let xor = |key: &mut [u8], at: usize| {
        for (byte, x) in key[at..].iter_mut().zip(patch) {
            *byte ^= x;
        }
    };

    // From 32 bytes before the boundary of two entries to 32 bytes after it:
    // header, end of a polynomial, seed. The flaw at the very end stays.
    let mut key = detection_key().lock().unwrap();
    let end = DETECTION_KEY_WIRE_LEN - DET_TAIL_LEN;
    let boundary = 7 + at % (CLUE_N + 1) * DET_ENTRY_LEN;
    let start = (boundary + at / (CLUE_N + 1) % 64)
        .saturating_sub(32)
        .min(end);
    xor(&mut key[..end], start);
    assert!(parse_detection_key(&key, &params).is_err());
    xor(&mut key[..end], start);
    drop(key);

    // Near the fields between two entries: header, lengths, seed, exponent.
    let mut key = eval_key().to_vec();
    let entry = 111_692;
    xor(
        &mut key,
        (at % 11 * entry + at / 11 % 64).min(PIR_EVAL_KEY_WIRE_LEN - 1),
    );
    if key[PIR_EVAL_KEY_WIRE_LEN - 1] != 1 {
        assert!(CompactPirEvalKey::from_bytes(&key).is_err());
    }
});
