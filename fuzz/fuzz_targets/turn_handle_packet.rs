//! TURN responses and Data indications arrive from the relay server, or from
//! anyone who can spoof its address on the call's UDP socket.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    blackhawk_rtc::fuzzing::turn_handle_packets(data);
});
