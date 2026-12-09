//! ML-KEM-768 for Nighthawk DMs.

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Key, KeyExport,
    MlKem768, Seed,
};
use zeroize::Zeroizing;

/// Bytes in an encoded ML-KEM-768 encapsulation (public) key.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Bytes in an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Bytes in the shared secret.
pub const SHARED_LEN: usize = 32;

const DOMAIN_DM_MLKEM: &str = "nighthawk-dm-mlkem768-v1";

/// This side's ML-KEM-768 key pair, derived from its X25519 DM secret.
pub struct DmKem {
    decapsulation: DecapsulationKey<MlKem768>,
}

impl DmKem {
    /// Deterministic: the same DM secret always gives the same key pair, so the
    /// card and the ratchet agree without storing anything new.
    pub fn from_dm_secret(dm_secret: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_DM_MLKEM);
        hasher.update(dm_secret);
        let mut seed_bytes = Zeroizing::new([0u8; 64]);
        hasher.finalize_xof().fill(&mut *seed_bytes);
        let seed = Seed::from(*seed_bytes);
        Self {
            decapsulation: DecapsulationKey::from_seed(seed),
        }
    }

    /// The encapsulation key to publish in the contact card.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let encoded = self.decapsulation.encapsulation_key().to_bytes();
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(encoded.as_slice());
        out
    }

    /// Recover the shared secret a contact encapsulated to us.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_LEN]>, String> {
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| format!("ML-KEM ciphertext must be {CIPHERTEXT_LEN} bytes"))?;
        let shared = self.decapsulation.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; SHARED_LEN]);
        out.copy_from_slice(shared.as_slice());
        Ok(out)
    }
}

/// Encapsulate a fresh shared secret to a contact's published key. Returns the
/// ciphertext to send and the secret to mix into the session.
pub fn encapsulate(
    public_key: &[u8],
) -> Result<([u8; CIPHERTEXT_LEN], Zeroizing<[u8; SHARED_LEN]>), String> {
    let key = Key::<EncapsulationKey<MlKem768>>::try_from(public_key)
        .map_err(|_| format!("ML-KEM public key must be {PUBLIC_KEY_LEN} bytes"))?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| "invalid ML-KEM public key")?;
    let (ct, shared) = ek.encapsulate();
    let mut ct_out = [0u8; CIPHERTEXT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut secret = Zeroizing::new([0u8; SHARED_LEN]);
    secret.copy_from_slice(shared.as_slice());
    Ok((ct_out, secret))
}

/// True when `public_key` parses as an ML-KEM-768 encapsulation key.
pub fn is_valid_public_key(public_key: &[u8]) -> bool {
    Key::<EncapsulationKey<MlKem768>>::try_from(public_key)
        .ok()
        .is_some_and(|k| EncapsulationKey::<MlKem768>::new(&k).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_round_trip_and_are_deterministic() {
        let alice = DmKem::from_dm_secret(&[1u8; 32]);
        assert_eq!(
            alice.public_key(),
            DmKem::from_dm_secret(&[1u8; 32]).public_key()
        );
        assert_ne!(
            alice.public_key(),
            DmKem::from_dm_secret(&[2u8; 32]).public_key()
        );
        assert!(is_valid_public_key(&alice.public_key()));

        let (ct, sent) = encapsulate(&alice.public_key()).unwrap();
        let got = alice.decapsulate(&ct).unwrap();
        assert_eq!(*sent, *got);

        // A different key pair does not recover the secret (implicit rejection).
        let mallory = DmKem::from_dm_secret(&[3u8; 32]);
        assert_ne!(*mallory.decapsulate(&ct).unwrap(), *sent);
    }

    #[test]
    fn wrong_lengths_are_errors() {
        assert!(encapsulate(&[0u8; 10]).is_err());
        assert!(DmKem::from_dm_secret(&[1u8; 32])
            .decapsulate(&[0u8; 10])
            .is_err());
        assert!(!is_valid_public_key(&[0u8; PUBLIC_KEY_LEN - 1]));
    }
}
