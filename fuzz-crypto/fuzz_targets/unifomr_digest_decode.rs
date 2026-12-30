//! Round-1 answers come from the server: digest, slot counts and end hash.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static CLIENT: OnceLock<UnifOmrClient> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let client = CLIENT.get_or_init(|| UnifOmrClient::from_wallet(&[1; 32], 1).unwrap());
    let _ = client.decrypt_matching_slots(data, 4096);
    // The input as the coefficients of a one-chunk digest.
    let mut digest = vec![DIGEST_FORMAT_VERSION, 1, 0, 0, 0];
    digest.extend(data.iter().chain(std::iter::repeat(&0)).take(40_960));
    if let Ok(slots) = client.decrypt_matching_slots(&digest, 1000) {
        assert!(slots.iter().all(|&s| s < 1000));
    }

    let blocks = data.len().saturating_sub(4) / 2;
    if let Some(head) = data.first_chunk::<4>() {
        let start = u32::from_le_bytes(*head);
        let end = start.saturating_add((blocks as u32).saturating_sub(1));
        if let Ok(heights) = SlotHeights::from_bytes(data, start, end) {
            assert_eq!(heights.to_bytes(), data);
            assert!(heights.message_count() <= MAX_OMR_MESSAGES);
            if let Some(last) = heights.message_count().checked_sub(1) {
                assert!(heights.height(last).unwrap() <= end);
            }
        }
    }
});
