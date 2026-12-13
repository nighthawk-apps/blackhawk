//! Round-2 PIR entries are decrypted from lightwalletd responses, so the
//! server chooses every limb, including the length limb.
#![no_main]

use blackhawk_unifomr::{decode_length_prefixed_limbs, PirMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // An entry that decodes must re-encode to the same bytes.
    if let Ok(msg) = PirMessage::decode(data) {
        assert_eq!(msg.encode().as_deref(), Some(data));
    }
    // The same bytes as decrypted 16-bit limbs, the way `decode_messages`
    // reassembles an entry.
    let limbs: Vec<u64> = data
        .chunks(2)
        .map(|c| u64::from(u16::from_le_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .collect();
    let _ = PirMessage::decode(&decode_length_prefixed_limbs(&limbs));
});
