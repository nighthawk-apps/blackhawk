//! Contact cards and NHIDs are pasted or scanned from untrusted sources.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = blackhawk::nhid::parse_contact_card(text.to_string());
    let _ = blackhawk::nhid::decode_nhid(text);
});
