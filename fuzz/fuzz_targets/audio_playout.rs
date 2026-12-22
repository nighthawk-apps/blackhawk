//! Opus packets come from the call peer, in any order and with any gaps.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    blackhawk_rtc::fuzzing::audio_playout(data);
});
