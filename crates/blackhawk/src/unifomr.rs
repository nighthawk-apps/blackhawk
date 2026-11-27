/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Re-exports pure-Rust UnifOMR Param2 primitives from `blackhawk-unifomr`
 * and adds DarkFi Schnorr clue-PK ownership & directory attestation helpers.
 */

pub use blackhawk_unifomr::*;

/// Sign `RegisterCluePublicKey` with the payment [`darkfi_sdk::crypto::SecretKey`].
pub fn sign_clue_pk_ownership(
    payment_sk: &darkfi_sdk::crypto::SecretKey,
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
) -> Vec<u8> {
    use darkfi_sdk::crypto::schnorr::SchnorrSecret;
    use darkfi_serial::serialize;
    let msg = clue_pk_ownership_message(network, key_version, payment_pubkey, clue_public_key);
    let sig = payment_sk.sign(&msg);
    serialize(&sig)
}

/// Verify a clue-PK ownership proof against a 32-byte payment public key.
pub fn verify_clue_pk_ownership(
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
    ownership_proof: &[u8],
) -> Result<(), String> {
    use darkfi_sdk::crypto::schnorr::SchnorrPublic;
    use darkfi_sdk::crypto::PublicKey;
    use darkfi_serial::deserialize;
    let pk = PublicKey::from_bytes(*payment_pubkey)
        .map_err(|e| format!("invalid payment pubkey: {e}"))?;
    let sig: darkfi_sdk::crypto::schnorr::Signature = deserialize(ownership_proof)
        .map_err(|e| format!("invalid ownership proof encoding: {e}"))?;
    let msg = clue_pk_ownership_message(network, key_version, payment_pubkey, clue_public_key);
    if !pk.verify(&msg, &sig) {
        return Err("clue public key ownership proof verification failed".into());
    }
    Ok(())
}

/// Verify a `GetCluePublicKey` directory attestation against the LWD public key.
pub fn verify_directory_attestation(
    server_pk: &[u8],
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
    attestation: &[u8],
) -> Result<(), String> {
    use darkfi_sdk::crypto::schnorr::SchnorrPublic;
    use darkfi_sdk::crypto::PublicKey;
    use darkfi_serial::deserialize;
    if server_pk.len() != 32 {
        return Err("directory attest pubkey must be 32 bytes".into());
    }
    if attestation.len() != OWNERSHIP_PROOF_WIRE_LEN {
        return Err("directory attestation must be the fixed-length wire proof".into());
    }
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(server_pk);
    let proof_bytes = unpad_ownership_proof(attestation)?;
    let pk = PublicKey::from_bytes(pk_bytes)
        .map_err(|e| format!("invalid directory attest pubkey: {e}"))?;
    let sig: darkfi_sdk::crypto::schnorr::Signature = deserialize(proof_bytes)
        .map_err(|e| format!("invalid directory attestation encoding: {e}"))?;
    let msg = directory_attest_message(network, key_version, payment_pubkey, clue_public_key);
    if !pk.verify(&msg, &sig) {
        return Err("directory attestation verification failed".into());
    }
    Ok(())
}
