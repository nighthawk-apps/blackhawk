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

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_sdk::crypto::{PublicKey, SecretKey};
    use rand::rngs::OsRng;

    const TESTNET: u8 = 0x01;
    const MAINNET: u8 = 0x00;

    struct Registration {
        sk: SecretKey,
        payment_pubkey: [u8; 32],
        clue_public_key: Vec<u8>,
    }

    fn registration(seed: u8) -> Registration {
        let sk = SecretKey::random(&mut OsRng);
        let payment_pubkey = PublicKey::from_secret(sk).to_bytes();
        let (_, clue_pk) = clue_keypair_for_address(&[seed; 32], TESTNET, &payment_pubkey).unwrap();
        Registration {
            sk,
            payment_pubkey,
            clue_public_key: serialize_public_key(&clue_pk),
        }
    }

    fn sign(r: &Registration, network: u8, key_version: u64) -> Vec<u8> {
        sign_clue_pk_ownership(
            &r.sk,
            network,
            key_version,
            &r.payment_pubkey,
            &r.clue_public_key,
        )
    }

    fn verify(r: &Registration, network: u8, key_version: u64, proof: &[u8]) -> Result<(), String> {
        verify_clue_pk_ownership(
            network,
            key_version,
            &r.payment_pubkey,
            &r.clue_public_key,
            proof,
        )
    }

    #[test]
    fn ownership_proof_roundtrip() {
        let r = registration(1);
        for (network, version) in [(TESTNET, CLUE_KEY_VERSION), (MAINNET, 7)] {
            let proof = sign(&r, network, version);
            verify(&r, network, version, &proof).unwrap();
        }
    }

    #[test]
    fn tampered_or_foreign_signature_is_rejected() {
        let r = registration(2);
        let proof = sign(&r, TESTNET, CLUE_KEY_VERSION);
        for i in [0, proof.len() / 2, proof.len() - 1] {
            let mut tampered = proof.clone();
            tampered[i] ^= 0x01;
            assert!(
                verify(&r, TESTNET, CLUE_KEY_VERSION, &tampered).is_err(),
                "byte {i}"
            );
        }
        assert!(verify(&r, TESTNET, CLUE_KEY_VERSION, &proof[..proof.len() - 1]).is_err());
        assert!(verify(&r, TESTNET, CLUE_KEY_VERSION, &[]).is_err());

        // A well-formed signature over the same message by another payment key.
        let other = registration(3);
        let foreign = sign_clue_pk_ownership(
            &other.sk,
            TESTNET,
            CLUE_KEY_VERSION,
            &r.payment_pubkey,
            &r.clue_public_key,
        );
        let err = verify(&r, TESTNET, CLUE_KEY_VERSION, &foreign).unwrap_err();
        assert!(err.contains("verification failed"), "{err}");
    }

    #[test]
    fn proof_is_bound_to_network_and_key_version() {
        let r = registration(4);
        let proof = sign(&r, TESTNET, CLUE_KEY_VERSION);
        let err = verify(&r, MAINNET, CLUE_KEY_VERSION, &proof).unwrap_err();
        assert!(err.contains("verification failed"), "{err}");
        for version in [0, CLUE_KEY_VERSION + 1, u64::MAX] {
            let err = verify(&r, TESTNET, version, &proof).unwrap_err();
            assert!(err.contains("verification failed"), "v{version}: {err}");
        }
    }

    #[test]
    fn proof_is_bound_to_both_keys() {
        let r = registration(5);
        let other = registration(6);
        let proof = sign(&r, TESTNET, CLUE_KEY_VERSION);

        // The server swaps in a clue key it controls.
        let err = verify_clue_pk_ownership(
            TESTNET,
            CLUE_KEY_VERSION,
            &r.payment_pubkey,
            &other.clue_public_key,
            &proof,
        )
        .unwrap_err();
        assert!(err.contains("verification failed"), "{err}");

        // The server files the registration under another payment key.
        let err = verify_clue_pk_ownership(
            TESTNET,
            CLUE_KEY_VERSION,
            &other.payment_pubkey,
            &r.clue_public_key,
            &proof,
        )
        .unwrap_err();
        assert!(err.contains("verification failed"), "{err}");

        // Not a point on the curve.
        let err = verify_clue_pk_ownership(
            TESTNET,
            CLUE_KEY_VERSION,
            &[0xFF; 32],
            &r.clue_public_key,
            &proof,
        )
        .unwrap_err();
        assert!(err.contains("invalid payment pubkey"), "{err}");
    }
}
