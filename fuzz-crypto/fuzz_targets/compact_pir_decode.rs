//! Round-2 responses and the messages in them are chosen by the server.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Wallet {
    client: CompactPirClient,
    layout: BucketLayout,
    heights: SlotHeights,
    request: CompactPirRequest,
}

fn wallet() -> &'static Wallet {
    static WALLET: OnceLock<Wallet> = OnceLock::new();
    WALLET.get_or_init(|| {
        let client = CompactPirClient::from_seed(&[1; 32]).unwrap();
        let heights = SlotHeights::from_counts(1, [40].into_iter()).unwrap();
        let layout = BucketLayout::new(40, &[1; 32]).unwrap();
        let schedule = Schedule::new(&layout, &heights, &[3, 20]).unwrap();
        let request = client.build_request(&layout, &schedule).unwrap();
        Wallet {
            client,
            layout,
            heights,
            request,
        }
    })
}

/// A well-formed ciphertext around the input, so that decryption is reached.
fn ciphertext(data: &[u8]) -> Vec<u8> {
    const COEFFICIENTS: usize = 4096 * 36 / 8;
    let mut out = Vec::with_capacity(PIR_RESPONSE_CIPHERTEXT_BYTES);
    for part in 0..2 {
        out.extend_from_slice(&[0x0A, 0x8B, 0x90, 0x01, 0x08, 0x02, 0x10, 0x80, 0x20, 0x1A]);
        out.extend_from_slice(&[0x80, 0x90, 0x01]);
        let bytes = data
            .iter()
            .skip(part)
            .step_by(2)
            .chain(std::iter::repeat(&0));
        out.extend(bytes.take(COEFFICIENTS));
        out.extend_from_slice(&[0x20, 0x01]);
    }
    out.extend_from_slice(&[0x18, 0x02]);
    assert_eq!(out.len(), PIR_RESPONSE_CIPHERTEXT_BYTES);
    out
}

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = PirMessage::decode(data) {
        assert_eq!(message.encode().as_deref(), Some(data));
    }
    if let Ok(message) = decode_fixed_slot(data) {
        assert_eq!(encode_fixed_slot(&message.encode().unwrap()).unwrap(), data);
    }
    let w = wallet();
    let raw = vec![data; PIR_BUCKETS];
    let _ = w
        .client
        .decode_response(&w.layout, &w.heights, &w.request, &raw);
    let shaped = vec![ciphertext(data); PIR_BUCKETS];
    let decoded = w
        .client
        .decode_response(&w.layout, &w.heights, &w.request, &shaped);
    assert!(
        decoded.is_err(),
        "one plaintext cannot satisfy every bucket"
    );
});
