/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * CompactPir: UnifOMR v4 Round 2.
 */

//! Round 2: fetch the matching messages of a window without showing which.
//!
//! The window's messages are packed seven to a BFV plaintext and stored in 24
//! buckets (see [`crate::pbc`]). A request encrypts one selected position per
//! bucket into a few seeded ciphertexts. The server expands them with the
//! wallet's evaluation key and returns one ciphertext per bucket: always 24 of
//! 36,896 bytes. Buckets without a match select a random position.
//!
//! The number of query ciphertexts depends on the public message count and end
//! hash only. A wallet sends one request per window, whether nothing, some or
//! too many messages matched.
//!
//! The wallet decrypts every bucket and checks the form of every message in it,
//! including the buckets it chose at random, so a malformed answer is rejected
//! in the same way whether or not the wallet needed that bucket. Two limits
//! remain:
//!
//! - A server that corrupts one plaintext on purpose and sees the wallet stop
//!   learns that the wallet selected it, which is more likely if it holds a
//!   match.
//! - The contents of a message are not authenticated here. A changed coin or
//!   note still decodes. Wallets compare coins with the block's published note
//!   commitments, and a changed note fails its own authenticated decryption.

mod client;
mod ring;
mod server;
#[cfg(test)]
mod tests;
mod wire;

pub use client::{CompactPirClient, CompactPirRequest};
pub use server::{CompactPirDatabase, CompactPirEvalKey, CompactPirQuery};

/// Exact length of an evaluation key: `version || network || scheme` and
/// `fhe`'s encoding of ten Galois keys.
pub const PIR_EVAL_KEY_WIRE_LEN: usize = 3 + 1_116_928;

/// Exact length of a query ciphertext: seeded, two moduli.
pub const PIR_QUERY_CIPHERTEXT_BYTES: usize = 36_915;

/// Exact length of a response ciphertext: two polynomials, one modulus.
pub const PIR_RESPONSE_CIPHERTEXT_BYTES: usize = 36_896;
