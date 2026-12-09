//! `NHCALL1:` call-signaling frames arrive from any DarkIRC contact.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Fixed clock so expiry checks pass and the parser is reached.
    let now = 1_800_000_000;
    let _ = blackhawk_rtc::decode_call_any(text, now);
    let _ = blackhawk_rtc::decode_call_signal(text, now);
    let _ = blackhawk_rtc::decode_ice_candidate(text, now);
    let _ = blackhawk_rtc::is_call_frame(text);
});
