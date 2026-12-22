//! `NHCALL2:` call-signaling frames arrive from any DarkIRC contact.
#![no_main]

use blackhawk_rtc::signaling::CallFrame;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Fixed clock so expiry checks pass and the parser is reached.
    if let Ok(frame) = CallFrame::decode(text, 1_800_000_000) {
        let wire = frame.encode().expect("a decoded frame is valid");
        assert_eq!(CallFrame::decode(&wire, 1_800_000_000), Ok(frame));
    }
});
