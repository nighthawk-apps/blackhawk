//! Batched note trial decrypt for a sync window.
//!
//! This is the production trial-decrypt path for Android, iOS and desktop,
//! which all link this crate. UnifOMR is not involved.
//!
//! Ephemeral keys are prepared once per window. For each wallet secret,
//! chunks of 48 notes share one batch key agreement (`blackhawk-scan`), then
//! key derivation and AEAD, on the Rayon pool. The caller writes SQLite.
//! Smaller windows stay on the caller.

use std::io::Cursor;

use blackhawk_scan::Ephemeral;
use darkfi_money_contract::client::MoneyNote;
use darkfi_money_contract::model::{Coin, CoinAttributes};
use darkfi_sdk::crypto::note::AeadEncryptedNote;
use darkfi_sdk::crypto::util::fp_mod_fv;
use darkfi_sdk::crypto::{PublicKey, SecretKey};
use darkfi_sdk::pasta::{
    group::{ff::Field, Group},
    pallas,
};
use darkfi_serial::Decodable;
use rayon::prelude::*;

/// Notes below this count stay on one thread. Larger windows split the
/// multiply. On a Volla Phone Quintus, 32 to 128 all run a 4096-note window
/// within noise of each other; 48 keeps small windows on several cores.
const BATCH_CHUNK: usize = 48;

/// `MoneyFunction::FeeV1`. Its one output is the change of the fee, so it
/// always belongs to the wallet that sent the transaction.
pub const MONEY_FUNC_FEE: u32 = 0x00;
/// `MoneyFunction::TokenMintV1`. They carry no clue, so UnifOMR asks for them by function.
pub const MONEY_FUNC_TOKEN_MINT: u32 = 0x06;
/// `MoneyFunction::AuthTokenMintV1`. History only; no coin.
pub const MONEY_FUNC_AUTH_TOKEN_MINT: u32 = 0x04;
/// `MoneyFunction::AuthTokenFreezeV1`. History only; no coin.
pub const MONEY_FUNC_AUTH_TOKEN_FREEZE: u32 = 0x05;

/// Trial-decrypt `(coin, encrypted_note)` pairs.
///
/// The result is aligned with `notes`. A hit is the first secret whose
/// plaintext is a `MoneyNote` and whose coin matches `coin`.
pub fn decrypt_money_notes(
    secrets: &[SecretKey],
    notes: &[(Vec<u8>, Vec<u8>)],
) -> Vec<Option<(MoneyNote, SecretKey)>> {
    // Decoding decompresses the ephemeral key (a square root per note), which
    // costs about a quarter of the batched multiply, so large windows split it too.
    let decode = |(_, encrypted): &(Vec<u8>, Vec<u8>)| {
        AeadEncryptedNote::decode(&mut Cursor::new(encrypted.as_slice())).ok()
    };
    let decoded: Vec<Option<AeadEncryptedNote>> = if notes.len() <= BATCH_CHUNK {
        notes.iter().map(decode).collect()
    } else {
        notes.par_iter().map(decode).collect()
    };
    let epks: Vec<pallas::Point> = decoded
        .iter()
        .map(|note| {
            note.as_ref()
                .map_or(pallas::Point::identity(), |n| n.ephem_public.inner())
        })
        .collect();
    let ephemerals = blackhawk_scan::prepare(&epks);

    let mut found = vec![None; notes.len()];
    for secret in secrets {
        let pending: Vec<usize> = (0..notes.len())
            .filter(|index| found[*index].is_none() && ephemerals[*index].is_some())
            .collect();
        if pending.is_empty() {
            break;
        }
        let key = fp_mod_fv(secret.inner());
        let open = |chunk: &[usize]| open_chunk(&key, secret, &decoded, &ephemerals, notes, chunk);
        let hits = if pending.len() <= BATCH_CHUNK {
            open(&pending)
        } else {
            pending
                .par_chunks(BATCH_CHUNK)
                .flat_map_iter(open)
                .collect::<Vec<_>>()
        };
        for (index, note) in hits {
            found[index] = Some((note, *secret));
        }
    }
    found
}

/// One Rayon task: batched key agreement, then key derivation, AEAD and the
/// coin check. `indexes` only names notes that decoded with a usable key.
fn open_chunk(
    key: &pallas::Scalar,
    secret: &SecretKey,
    decoded: &[Option<AeadEncryptedNote>],
    ephemerals: &[Option<Ephemeral>],
    notes: &[(Vec<u8>, Vec<u8>)],
    indexes: &[usize],
) -> Vec<(usize, MoneyNote)> {
    let batch: Vec<&Ephemeral> = indexes
        .iter()
        .filter_map(|i| ephemerals[*i].as_ref())
        .collect();
    if batch.len() != indexes.len() {
        return Vec::new();
    }
    let shared = blackhawk_scan::agree_batch(key, &batch);
    indexes
        .iter()
        .zip(batch)
        .zip(shared)
        .filter_map(|((index, epk), shared)| {
            let enc = decoded[*index].as_ref()?;
            let plaintext = blackhawk_scan::open_note(&shared?, epk, &enc.ciphertext)?;
            let note = MoneyNote::decode(&mut Cursor::new(plaintext.as_slice())).ok()?;
            if !note_matches_coin(&note, secret, &notes[*index].0) {
                return None;
            }
            Some((*index, note))
        })
        .collect()
}

/// Open the note of one output with the first secret that reads it and whose
/// coin it describes.
///
/// The sender writes the note and consensus does not compare it with the coin,
/// so a note that only decrypts can claim any amount.
pub fn open_own_note(
    secrets: &[SecretKey],
    note: &AeadEncryptedNote,
    coin: &Coin,
) -> Option<(MoneyNote, SecretKey)> {
    let coin = coin.to_bytes();
    secrets.iter().find_map(|secret| {
        let opened = note.decrypt::<MoneyNote>(secret).ok()?;
        note_matches_coin(&opened, secret, &coin).then_some((opened, *secret))
    })
}

fn note_matches_coin(note: &MoneyNote, secret: &SecretKey, coin: &[u8]) -> bool {
    // The public key of a zero secret has no coordinates, and `to_coin` needs them.
    if coin.len() != 32 || bool::from(secret.inner().is_zero()) {
        return false;
    }
    let attrs = CoinAttributes {
        public_key: PublicKey::from_secret(*secret),
        value: note.value,
        token_id: note.token_id,
        spend_hook: note.spend_hook,
        user_data: note.user_data,
        blind: note.coin_blind,
    };
    attrs.to_coin().to_bytes().as_slice() == coin
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_money_contract::model::TokenId;
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair};
    use darkfi_sdk::pasta::pallas;
    use rand::rngs::OsRng;

    fn sample_note(value: u64) -> MoneyNote {
        MoneyNote {
            value,
            token_id: TokenId::from(pallas::Base::from(1u64)),
            spend_hook: FuncId::from(pallas::Base::from(0u64)),
            user_data: pallas::Base::from(2u64),
            coin_blind: Blind(pallas::Base::from(3u64)),
            value_blind: Blind(pallas::Scalar::from(4u64)),
            token_blind: Blind(pallas::Base::from(5u64)),
            memo: b"batch".to_vec(),
        }
    }

    #[test]
    fn batch_matches_sequential_and_checks_the_coin() {
        let key = Keypair::random(&mut OsRng);
        let other = Keypair::random(&mut OsRng);
        let own = sample_note(9);
        let foreign = sample_note(8);
        let own_enc = AeadEncryptedNote::encrypt(&own, &key.public, &mut OsRng).unwrap();
        let foreign_enc = AeadEncryptedNote::encrypt(&foreign, &other.public, &mut OsRng).unwrap();
        let own_coin = CoinAttributes {
            public_key: key.public,
            value: own.value,
            token_id: own.token_id,
            spend_hook: own.spend_hook,
            user_data: own.user_data,
            blind: own.coin_blind,
        }
        .to_coin()
        .to_bytes()
        .to_vec();
        let notes = vec![
            (own_coin.clone(), {
                let mut bytes = Vec::new();
                darkfi_serial::Encodable::encode(&own_enc, &mut bytes).unwrap();
                bytes
            }),
            (own_coin.clone(), {
                let mut bytes = Vec::new();
                darkfi_serial::Encodable::encode(&foreign_enc, &mut bytes).unwrap();
                bytes
            }),
            (vec![0u8; 32], {
                let mut bytes = Vec::new();
                darkfi_serial::Encodable::encode(&own_enc, &mut bytes).unwrap();
                bytes
            }),
        ];
        let found = decrypt_money_notes(&[key.secret, other.secret], &notes);
        let (note, secret) = found[0].clone().expect("own note");
        assert_eq!(note, own);
        assert_eq!(secret, key.secret);
        assert!(found[1].is_none(), "other recipient");
        assert!(found[2].is_none(), "coin mismatch");
        let sequential = own_enc.decrypt::<MoneyNote>(&key.secret).unwrap();
        assert_eq!(sequential, own);
    }

    #[test]
    fn a_zero_secret_owns_no_coin() {
        let zero = SecretKey::from(pallas::Base::ZERO);
        assert!(!note_matches_coin(&sample_note(1), &zero, &[1; 32]));
    }
}
