//! UnifOMR clues come from transaction outputs anyone can publish.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = blackhawk_unifomr::clue::parse_and_validate_clue(data);
});
