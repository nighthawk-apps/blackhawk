//! Detection keys are uploaded by clients to lightwalletd's detector.
#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;

static PARAMS: OnceLock<Arc<fhe::bfv::BfvParameters>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let params = PARAMS.get_or_init(|| blackhawk_unifomr::params::bfv_params().unwrap());
    let _ = blackhawk_unifomr::detector::parse_detection_key(data, params);
});
