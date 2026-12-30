//! Contact cards and NHIDs are pasted or scanned from untrusted sources.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(card) = blackhawk::nhid::parse_contact_card(text.to_string()) {
        if card.signature_verified {
            assert!(card.nhid.is_some());
            assert!(card.dm_public_b58.is_some());
            assert!(card.pq_public_b64.is_some());
            assert!(card.wallet_address.is_none());
        } else {
            assert!(card.nhid.is_none());
            assert!(card.pq_public_b64.is_none());
            assert!(!card
                .capabilities
                .iter()
                .any(|cap| cap == "omr4" || cap == "pq"));
        }
    }
    let _ = blackhawk::nhid::decode_nhid(text);
});
