//! Clues and clue public keys come from anyone who publishes a transaction,
//! registers a key or sends one in chat.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(clue) = parse_and_validate_clue(data) {
        assert_eq!(serialize_clue(&clue), data);
    }
    if let Ok(pk) = deserialize_public_key(data) {
        assert_eq!(serialize_public_key(&pk), data);
    }
});
