//! `NHDR1:` post-quantum Double Ratchet frames. The outer saltbox limits this to
//! contacts, but a malicious contact still controls every header field, the
//! ML-KEM ciphertext and the body.
#![no_main]

use std::sync::OnceLock;

use blackhawk::ratchet::RatchetSession;
use libfuzzer_sys::fuzz_target;

/// Built once: deriving the contact's ML-KEM key and encapsulating to it
/// would otherwise dominate every run. Each input decrypts with a clone.
static SESSION: OnceLock<RatchetSession> = OnceLock::new();

fn session() -> RatchetSession {
    SESSION
        .get_or_init(|| {
            let mine = crypto_box::SecretKey::from([7u8; 32]);
            let theirs = crypto_box::SecretKey::from([9u8; 32]);
            let their_pq = blackhawk_pq::dm::DmKem::from_dm_secret(&theirs.to_bytes()).public_key();
            RatchetSession::init(&mine.to_bytes(), &theirs.public_key().to_bytes(), &their_pq)
                .expect("fuzz ratchet session")
        })
        .clone()
}

fuzz_target!(|data: &[u8]| {
    // Any bytes behind the prefix, so the header parser sees binary input.
    let wire = format!("NHDR1:{}", bs58::encode(data).into_string());
    let _ = session().decrypt(&wire);
    // Text input also reaches the prefix and base58 checks.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = session().decrypt(text);
    }
});
