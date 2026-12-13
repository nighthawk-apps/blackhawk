/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR clue-key directory: ownership messages and private bucket lookup.
 */

//! Clue-key directory helpers.
//!
//! A recipient registers each payment address's clue public key with a
//! Schnorr signature by that address's payment key over
//! [`clue_pk_ownership_message`]. Lightwalletd stores the signature and
//! returns it with the key, so a sender checks the recipient's own signature
//! and the server cannot substitute a key it controls. There are no decoys:
//! an unregistered address is simply absent, and the sender sends without a
//! clue (the recipient finds it by trial decryption, the default).
//!
//! Lookups are private up to a bucket: the sender asks for every registration
//! whose payment key hashes to [`clue_key_bucket`], and picks its recipient
//! locally.

use crate::clue::CLUE_PK_WIRE_LEN;
use crate::params::{CLUE_BUCKET_BITS, UNIFOMR_CLUE_BUCKET_DOMAIN};

/// Domain-separated message prefix for clue-PK ownership proofs.
pub const CLUE_PK_OWNERSHIP_DOMAIN: &[u8] = b"DarkFi-UnifOMR-CluePK";

/// Clue-key version sent with every registration.
pub const CLUE_KEY_VERSION: u64 = 1;

/// Fixed wire length of a serialized UnifOMR clue public key.
pub fn clue_public_key_wire_len() -> usize {
    CLUE_PK_WIRE_LEN
}

/// Number of directory buckets.
pub const CLUE_BUCKET_COUNT: u32 = 1 << CLUE_BUCKET_BITS;

/// Most registrations lightwalletd returns for one bucket. Clients refuse a
/// larger bucket.
pub const MAX_CLUE_BUCKET_ENTRIES: usize = 1024;

/// Directory bucket of a 32-byte payment public key.
pub fn clue_key_bucket(payment_pubkey: &[u8; 32]) -> u32 {
    let mut h = blake3::Hasher::new();
    h.update(UNIFOMR_CLUE_BUCKET_DOMAIN);
    h.update(payment_pubkey);
    let digest = h.finalize();
    u32::from_be_bytes(digest.as_bytes()[..4].try_into().expect("4 bytes"))
        >> (32 - CLUE_BUCKET_BITS)
}

/// `domain || network || key_version (u64 LE) || payment_pubkey || clue_public_key`,
/// signed by the payment secret key at registration.
pub fn clue_pk_ownership_message(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8],
    clue_public_key: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        CLUE_PK_OWNERSHIP_DOMAIN.len() + 9 + payment_pubkey.len() + clue_public_key.len(),
    );
    msg.extend_from_slice(CLUE_PK_OWNERSHIP_DOMAIN);
    msg.push(network);
    msg.extend_from_slice(&key_version.to_le_bytes());
    msg.extend_from_slice(payment_pubkey);
    msg.extend_from_slice(clue_public_key);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_stable_and_in_range() {
        let a = clue_key_bucket(&[1u8; 32]);
        assert_eq!(a, clue_key_bucket(&[1u8; 32]));
        let mut seen = std::collections::HashSet::new();
        for i in 0..2048u32 {
            let mut pk = [0u8; 32];
            pk[..4].copy_from_slice(&i.to_le_bytes());
            let b = clue_key_bucket(&pk);
            assert!(b < CLUE_BUCKET_COUNT);
            seen.insert(b);
        }
        // 2048 keys over 256 buckets reach nearly all of them.
        assert!(seen.len() > 240, "{}", seen.len());
    }
}
