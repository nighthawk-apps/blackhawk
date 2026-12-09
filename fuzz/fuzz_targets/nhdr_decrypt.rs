//! `NHDR1:` post-quantum Double Ratchet frames. The outer saltbox limits this to
//! contacts, but a malicious contact still controls every header field, the
//! ML-KEM ciphertext and the body.
#![no_main]

use blackhawk::ratchet::RatchetSession;
use libfuzzer_sys::fuzz_target;

fn keys() -> ([u8; 32], [u8; 32], [u8; blackhawk_pq::dm::PUBLIC_KEY_LEN]) {
    let mine = crypto_box::SecretKey::from([7u8; 32]);
    let theirs = crypto_box::SecretKey::from([9u8; 32]);
    let their_pq = blackhawk_pq::dm::DmKem::from_dm_secret(&theirs.to_bytes()).public_key();
    (mine.to_bytes(), theirs.public_key().to_bytes(), their_pq)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (mine, theirs, their_pq) = keys();
    let Ok(mut session) = RatchetSession::init(&mine, &theirs, &their_pq) else {
        return;
    };
    // Raw input, and the same bytes behind the prefix so the header parser runs.
    let _ = session.decrypt(text);
    let wire = format!("NHDR1:{}", bs58::encode(data).into_string());
    let _ = session.decrypt(&wire);
});
