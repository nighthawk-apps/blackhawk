//! Post-quantum building blocks for Nighthawk, in pure Rust.
//!
//! - [`dm`]: ML-KEM-768 keys for Nighthawk DMs. The key pair is derived from a
//!   contact's X25519 DM secret, so it needs no new storage; its public half is
//!   published in the signed NHID contact card.
//! - [`tls`]: the `X25519MLKEM768` TLS 1.3 key exchange for rustls on `*ring*`,
//!   so lightwalletd and TURN connections are post-quantum without `aws-lc-rs`
//!   (whose CMake/C build breaks reproducible F-Droid builds).
//!
//! Both are hybrids with X25519: never weaker than X25519 alone. The ML-KEM
//! implementation is RustCrypto's `ml-kem`, which has not had an independent audit.

pub mod dm;
pub mod tls;
