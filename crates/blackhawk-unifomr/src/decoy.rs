use crate::clue::{serialize_public_key, RlwePublicKey, RlweSecretKey};
use crate::params::{read_u16_le, CLUE_N, UNIFOMR_CLUE_DIR_DECOY};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

/// Domain-separated message prefix for clue-PK ownership proofs.
pub const CLUE_PK_OWNERSHIP_DOMAIN: &[u8] = b"DarkFi-UnifOMR-CluePK";

/// Domain-separated message prefix for lightwalletd directory attestations.
pub const DIRECTORY_ATTEST_DOMAIN: &[u8] = b"DarkFi-UnifOMR-DirAttest";

/// Fixed wire length for `CluePublicKey.ownership_proof` responses.
pub const OWNERSHIP_PROOF_WIRE_LEN: usize = 128;

/// Clue-key version sent with every registration.
pub const CLUE_KEY_VERSION: u64 = 1;

/// Fixed wire length of a serialized UnifOMR clue public key (`v2` = 4 B header + 32 B seed_a + 2560 B packed b).
pub fn clue_public_key_wire_len() -> usize {
    4 + 32 + (CLUE_N * 20).div_ceil(8)
}

/// Deterministic decoy clue PK for an unregistered payment pubkey.
pub fn decoy_clue_public_key(payment_pubkey: &[u8; 32], pepper: &[u8; 32]) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(pepper);
    h.update(UNIFOMR_CLUE_DIR_DECOY);
    h.update(payment_pubkey);
    let seed = *h.finalize().as_bytes();
    let sk = RlweSecretKey::from_seed(seed);
    let mut h2 = blake3::Hasher::new_keyed(pepper);
    h2.update(UNIFOMR_CLUE_DIR_DECOY);
    h2.update(b"-pk-rand");
    h2.update(payment_pubkey);
    let mut r = StdRng::from_seed(*h2.finalize().as_bytes());
    let pk = RlwePublicKey::from_secret(&sk, &mut r);
    serialize_public_key(&pk)
}

pub fn decoy_key_version() -> u64 {
    CLUE_KEY_VERSION
}

pub fn pad_ownership_proof(proof: &[u8]) -> Result<Vec<u8>, String> {
    if proof.len() > OWNERSHIP_PROOF_WIRE_LEN - 2 {
        return Err(format!(
            "ownership proof too large: {} (max {})",
            proof.len(),
            OWNERSHIP_PROOF_WIRE_LEN - 2
        ));
    }
    let mut out = vec![0u8; OWNERSHIP_PROOF_WIRE_LEN];
    out[..2].copy_from_slice(&(proof.len() as u16).to_le_bytes());
    out[2..2 + proof.len()].copy_from_slice(proof);
    Ok(out)
}

pub fn unpad_ownership_proof(wire: &[u8]) -> Result<&[u8], String> {
    if wire.len() < 2 {
        return Err("ownership proof wire too short".into());
    }
    let len = read_u16_le(wire, 0)? as usize;
    if len == 0 || 2 + len > wire.len() {
        return Err("ownership proof length invalid".into());
    }
    Ok(&wire[2..2 + len])
}

pub fn decoy_ownership_proof() -> Vec<u8> {
    let mut out = vec![0u8; OWNERSHIP_PROOF_WIRE_LEN];
    rand::rng().fill_bytes(&mut out);
    out
}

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

pub fn directory_attest_message(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8],
    clue_public_key: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        DIRECTORY_ATTEST_DOMAIN.len() + 9 + payment_pubkey.len() + clue_public_key.len(),
    );
    msg.extend_from_slice(DIRECTORY_ATTEST_DOMAIN);
    msg.push(network);
    msg.extend_from_slice(&key_version.to_le_bytes());
    msg.extend_from_slice(payment_pubkey);
    msg.extend_from_slice(clue_public_key);
    msg
}
