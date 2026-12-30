//! Build a UnifOMR v4 clue from a wallet seed and check that it opens.
//!
//! No DarkFi types. Run with `cargo run -p blackhawk-unifomr --example clue_roundtrip`.

use blackhawk_unifomr::{
    build_omr_clue_from_pk, clue_keypair_from_wallet, deserialize_clue, validate_unifomr_clue,
    CLUE_ERROR_BOUND, CLUE_VERSION, SCHEME_UNIFOMR_V4, UNIFOMR_SCHEME_NAME,
};

fn main() {
    let secret = [7u8; 32];
    let network = 0x01u8;
    let (sk, pk) = clue_keypair_from_wallet(&secret, network).expect("clue keypair");
    let clue = build_omr_clue_from_pk(&pk);
    validate_unifomr_clue(&clue).expect("clue must validate");
    assert_eq!(clue[0], CLUE_VERSION);
    assert_eq!(clue[1], SCHEME_UNIFOMR_V4);
    let ct = deserialize_clue(&clue).expect("clue bytes");
    let opened = sk.decrypt_error(&ct);
    assert!(
        opened.iter().all(|e| e.abs() <= CLUE_ERROR_BOUND),
        "opened clue noise exceeds Param2 bound {CLUE_ERROR_BOUND}: {opened:?}"
    );
    println!(
        "{UNIFOMR_SCHEME_NAME} clue {} bytes, {} plaintext slots",
        clue.len(),
        opened.len()
    );
}
