/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR clue-key directory: ownership messages, snapshots and update rules.
 */

//! The clue-key directory.
//!
//! A recipient registers each payment address's clue public key with a
//! Schnorr signature by that address's payment key over
//! [`clue_pk_ownership_message`]. Lightwalletd stores the signature and
//! returns it with the key, so a sender checks the recipient's own signature
//! and the server cannot substitute a key it controls. There are no decoys:
//! an unregistered address is simply absent, and the sender sends without a
//! clue (the recipient finds it by trial decryption, the default).
//!
//! A sender downloads the whole directory and looks its recipient up locally,
//! so the server does not learn who is looked up. That works while the
//! directory is small: it holds at most [`MAX_DIRECTORY_ENTRIES`] keys. The
//! limit is temporary, until a private lookup for larger directories exists.
//! When the directory is full, new keys are refused with
//! [`KeyUpdateError::DirectoryFull`] and wallets share clue keys in chat.

use crate::clue::{deserialize_public_key, CLUE_PK_WIRE_LEN};
use crate::params::{OmrError, UNIFOMR_DIRECTORY_DOMAIN};

/// Domain-separated message prefix for clue-key ownership proofs.
pub const CLUE_PK_OWNERSHIP_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-CluePK";

/// First clue-key version of an address.
pub const CLUE_KEY_VERSION: u64 = 1;

/// Most keys in the directory.
pub const MAX_DIRECTORY_ENTRIES: usize = 512;

/// Length of an ownership proof: a DarkFi Schnorr signature.
pub const OWNERSHIP_PROOF_LEN: usize = 64;

/// Fixed wire length of a serialized UnifOMR clue public key.
pub fn clue_public_key_wire_len() -> usize {
    CLUE_PK_WIRE_LEN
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

/// How a sender reads the directory. Published by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryMode {
    /// Download every entry.
    Snapshot,
}

impl DirectoryMode {
    pub fn to_wire(self) -> u32 {
        match self {
            Self::Snapshot => 1,
        }
    }

    /// Unknown modes, including an unset field, are an error.
    pub fn from_wire(mode: u32) -> Result<Self, OmrError> {
        match mode {
            1 => Ok(Self::Snapshot),
            _ => Err(format!("unknown clue-key directory mode {mode}; update the wallet").into()),
        }
    }
}

/// One registered key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub payment_pubkey: [u8; 32],
    pub key_version: u64,
    pub clue_public_key: Vec<u8>,
    pub ownership_proof: Vec<u8>,
}

/// Identifier of a directory's exact content: a hash of its entries.
///
/// Clients recompute it. A server therefore cannot mark a wallet with an
/// identifier of its own choice and recognize it when the wallet sends the
/// identifier back.
pub type DirectoryEpochId = [u8; 32];

/// The epoch id of `entries`, which must be in snapshot order.
pub fn directory_epoch_id(network: u8, entries: &[DirectoryEntry]) -> DirectoryEpochId {
    let mut h = blake3::Hasher::new();
    h.update(UNIFOMR_DIRECTORY_DOMAIN);
    h.update(&[network]);
    h.update(&(entries.len() as u64).to_le_bytes());
    for e in entries {
        h.update(&e.payment_pubkey);
        h.update(&e.key_version.to_le_bytes());
        for field in [&e.clue_public_key, &e.ownership_proof] {
            h.update(&(field.len() as u64).to_le_bytes());
            h.update(field);
        }
    }
    *h.finalize().as_bytes()
}

/// Check a downloaded snapshot against the published epoch id.
///
/// Entries are in strictly ascending order of payment key, so none is listed
/// twice. Each has a version of at least 1, a clue public key that parses and
/// a proof of the right length. The caller still verifies the ownership proof
/// of the entry it uses; that needs DarkFi's curve.
pub fn validate_directory_snapshot(
    network: u8,
    epoch_id: &DirectoryEpochId,
    entries: &[DirectoryEntry],
) -> Result<(), OmrError> {
    if entries.len() > MAX_DIRECTORY_ENTRIES {
        return Err(format!(
            "directory has {} entries (max {MAX_DIRECTORY_ENTRIES})",
            entries.len()
        )
        .into());
    }
    if entries
        .windows(2)
        .any(|w| w[0].payment_pubkey >= w[1].payment_pubkey)
    {
        return Err("directory entries are repeated or out of order".into());
    }
    for e in entries {
        if e.key_version == 0 {
            return Err("directory entry has key version 0".into());
        }
        if e.ownership_proof.len() != OWNERSHIP_PROOF_LEN {
            return Err("directory entry has a proof of the wrong length".into());
        }
        deserialize_public_key(&e.clue_public_key)
            .map_err(|err| format!("directory entry has a bad clue key: {err}"))?;
    }
    if directory_epoch_id(network, entries) != *epoch_id {
        return Err("directory entries do not match the epoch id".into());
    }
    Ok(())
}

/// Entry of `payment_pubkey` in a validated snapshot.
pub fn find_directory_entry<'a>(
    entries: &'a [DirectoryEntry],
    payment_pubkey: &[u8; 32],
) -> Option<&'a DirectoryEntry> {
    let at = entries.binary_search_by_key(payment_pubkey, |e| e.payment_pubkey);
    at.ok().map(|i| &entries[i])
}

/// Result of [`check_key_update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUpdate {
    /// First key of this address.
    New,
    /// Higher version than the known key.
    Replace,
    /// The known key again.
    Unchanged,
}

/// Why a clue key is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyUpdateError {
    #[error("clue key version must be at least 1")]
    ZeroVersion,
    #[error("clue key version {offered} is older than the known version {known}")]
    Rollback { known: u64, offered: u64 },
    #[error("a different clue key is already known at version {0}")]
    Conflict(u64),
    #[error(
        "the clue key directory is full ({MAX_DIRECTORY_ENTRIES} keys); share the key in chat"
    )]
    DirectoryFull,
}

/// Rule for accepting a clue key when `known` is the `(version, key)` already
/// held for the address. Versions never go back and a version never changes
/// its key.
///
/// Servers apply it to registrations, together with
/// [`check_directory_space`]. Wallets apply it to every key they receive.
pub fn check_key_update(
    known: Option<(u64, &[u8])>,
    offered_version: u64,
    offered_key: &[u8],
) -> Result<KeyUpdate, KeyUpdateError> {
    if offered_version == 0 {
        return Err(KeyUpdateError::ZeroVersion);
    }
    match known {
        None => Ok(KeyUpdate::New),
        Some((known, _)) if offered_version < known => Err(KeyUpdateError::Rollback {
            known,
            offered: offered_version,
        }),
        Some((known, _)) if offered_version > known => Ok(KeyUpdate::Replace),
        Some((_, key)) if key == offered_key => Ok(KeyUpdate::Unchanged),
        Some((known, _)) => Err(KeyUpdateError::Conflict(known)),
    }
}

/// Refuse a new address when the directory already has the most entries.
/// Updates of listed addresses are always possible.
pub fn check_directory_space(update: KeyUpdate, entries: usize) -> Result<(), KeyUpdateError> {
    if update == KeyUpdate::New && entries >= MAX_DIRECTORY_ENTRIES {
        return Err(KeyUpdateError::DirectoryFull);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clue::{clue_keypair_from_wallet, serialize_public_key};

    fn entries(n: u8) -> Vec<DirectoryEntry> {
        let (_, pk) = clue_keypair_from_wallet(&[3; 32], 1).unwrap();
        (0..n)
            .map(|i| DirectoryEntry {
                payment_pubkey: [i; 32],
                key_version: 1,
                clue_public_key: serialize_public_key(&pk),
                ownership_proof: vec![i; OWNERSHIP_PROOF_LEN],
            })
            .collect()
    }

    fn check(entries: &[DirectoryEntry]) -> Result<(), OmrError> {
        validate_directory_snapshot(1, &directory_epoch_id(1, entries), entries)
    }

    #[test]
    fn snapshot_validation() {
        let good = entries(4);
        check(&good).unwrap();
        check(&[]).unwrap();
        assert_eq!(find_directory_entry(&good, &[2; 32]), Some(&good[2]));
        assert_eq!(find_directory_entry(&good, &[9; 32]), None);
        // The id covers the network, the content and nothing else.
        assert!(validate_directory_snapshot(0, &directory_epoch_id(1, &good), &good).is_err());
        assert!(validate_directory_snapshot(1, &directory_epoch_id(1, &good), &good[1..]).is_err());

        let broken: [fn(&mut Vec<DirectoryEntry>); 6] = [
            |e| e.swap(0, 1),
            |e| e[1] = e[0].clone(),
            |e| e[0].key_version = 0,
            |e| e[0].clue_public_key[0] ^= 1,
            |e| e[0].clue_public_key.truncate(100),
            |e| e[0].ownership_proof.push(0),
        ];
        for (i, change) in broken.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(check(&bad).is_err(), "case {i}");
        }
        let many: Vec<_> = (0..=MAX_DIRECTORY_ENTRIES as u16)
            .map(|i| {
                let mut e = good[0].clone();
                e.payment_pubkey[..2].copy_from_slice(&i.to_be_bytes());
                e
            })
            .collect();
        check(&many[1..]).unwrap();
        assert!(check(&many).is_err());
    }

    #[test]
    fn unknown_modes_are_rejected() {
        let mode = DirectoryMode::Snapshot;
        assert_eq!(DirectoryMode::from_wire(mode.to_wire()), Ok(mode));
        for bad in [0, 2, u32::MAX] {
            assert!(DirectoryMode::from_wire(bad).is_err());
        }
    }

    #[test]
    fn key_updates_never_go_back() {
        let known = Some((3, &b"key"[..]));
        assert_eq!(check_key_update(None, 1, b"key"), Ok(KeyUpdate::New));
        assert_eq!(check_key_update(known, 3, b"key"), Ok(KeyUpdate::Unchanged));
        assert_eq!(check_key_update(known, 4, b"new"), Ok(KeyUpdate::Replace));
        assert_eq!(
            check_key_update(known, 3, b"new"),
            Err(KeyUpdateError::Conflict(3))
        );
        assert_eq!(
            check_key_update(known, 2, b"key"),
            Err(KeyUpdateError::Rollback {
                known: 3,
                offered: 2
            })
        );
        assert_eq!(
            check_key_update(None, 0, b"key"),
            Err(KeyUpdateError::ZeroVersion)
        );
    }

    #[test]
    fn full_directory_still_takes_updates() {
        let full = MAX_DIRECTORY_ENTRIES;
        assert_eq!(
            check_directory_space(KeyUpdate::New, full),
            Err(KeyUpdateError::DirectoryFull)
        );
        check_directory_space(KeyUpdate::New, full - 1).unwrap();
        check_directory_space(KeyUpdate::Replace, full).unwrap();
        check_directory_space(KeyUpdate::Unchanged, full).unwrap();
    }
}
