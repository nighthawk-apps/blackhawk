//! H.264 RTP payloads (single NAL, STAP-A, FU-A) come from the call peer.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    blackhawk_rtc::fuzzing::h264_depacketize(data);
});
