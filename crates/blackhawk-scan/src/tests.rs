use std::io::Cursor;

use darkfi_sdk::crypto::diffie_hellman::{kdf_sapling, sapling_ka_agree};
use darkfi_sdk::crypto::note::AeadEncryptedNote;
use darkfi_sdk::crypto::util::fp_mod_fv;
use darkfi_sdk::crypto::{Keypair, PublicKey};
use darkfi_serial::{Decodable, Encodable};
use rand::rngs::OsRng;
use rand::RngCore;

use super::*;

fn wire_round_trip(note: &AeadEncryptedNote) -> AeadEncryptedNote {
    let mut bytes = Vec::new();
    note.encode(&mut bytes).unwrap();
    AeadEncryptedNote::decode(&mut Cursor::new(bytes.as_slice())).unwrap()
}

/// Notes for `me` at every third index, the rest for `other`.
fn notes(n: usize, me: &Keypair, other: &Keypair) -> (Vec<AeadEncryptedNote>, Vec<Vec<u8>>) {
    let mut payloads = Vec::new();
    let notes = (0..n)
        .map(|i| {
            let mut payload = vec![0u8; 40 + i % 200];
            OsRng.fill_bytes(&mut payload);
            payloads.push(payload.clone());
            let to = if i % 3 == 0 {
                &me.public
            } else {
                &other.public
            };
            wire_round_trip(&AeadEncryptedNote::encrypt(&payload, to, &mut OsRng).unwrap())
        })
        .collect();
    (notes, payloads)
}

fn prepared(notes: &[AeadEncryptedNote]) -> Vec<Ephemeral> {
    let epks: Vec<pallas::Point> = notes.iter().map(|n| n.ephem_public.inner()).collect();
    let prepared: Vec<Ephemeral> = prepare(&epks).into_iter().map(Option::unwrap).collect();
    assert_eq!(prepared.len(), notes.len());
    prepared
}

#[test]
fn constants_match_darkfi() {
    assert_eq!(
        KDF_SAPLING_PERSONALIZATION,
        darkfi_sdk::crypto::diffie_hellman::KDF_SAPLING_PERSONALIZATION
    );
    assert_eq!(AEAD_TAG_SIZE, darkfi_sdk::crypto::note::AEAD_TAG_SIZE);
}

#[test]
fn self_check_selects_zakura() {
    assert_eq!(backend(), Backend::Zakura);
}

#[test]
fn both_backends_match_darkfi_decrypt_at_every_batch_size() {
    let me = Keypair::random(&mut OsRng);
    let other = Keypair::random(&mut OsRng);
    let (all, payloads) = notes(130, &me, &other);
    let k = fp_mod_fv(me.secret.inner());
    for n in [0usize, 1, 2, 7, 31, 32, 33, 48, 64, 130] {
        let notes = &all[..n];
        let prepared = prepared(notes);
        let batch: Vec<&Ephemeral> = prepared.iter().collect();
        for backend in [Backend::Zakura, Backend::Glv] {
            let shared = agree_batch_with(backend, &k, &batch);
            assert_eq!(shared.len(), n);
            for (i, (note, shared)) in notes.iter().zip(shared).enumerate() {
                let shared = shared.expect("non-identity shared secret");
                let expected = sapling_ka_agree(&me.secret, &note.ephem_public).unwrap();
                assert_eq!(
                    shared,
                    expected.to_bytes(),
                    "{backend:?} n={n} i={i} shared secret"
                );
                let ours = open_note(&shared, &prepared[i], &note.ciphertext)
                    .map(|plain| Vec::<u8>::decode(&mut Cursor::new(plain.as_slice())).unwrap());
                let theirs = note.decrypt::<Vec<u8>>(&me.secret).ok();
                assert_eq!(ours, theirs, "{backend:?} n={n} i={i} opened note");
                assert_eq!(
                    ours.is_some(),
                    i % 3 == 0,
                    "{backend:?} n={n} i={i} recipient"
                );
                if let Some(plain) = ours {
                    assert_eq!(plain, payloads[i]);
                }
            }
        }
    }
}

#[test]
fn backends_agree_on_random_scalars() {
    let other = Keypair::random(&mut OsRng);
    let (notes, _) = notes(70, &other, &other);
    let prepared = prepared(&notes);
    let batch: Vec<&Ephemeral> = prepared.iter().collect();
    for _ in 0..24 {
        let k = pallas::Scalar::random(&mut OsRng);
        let expected: Vec<Option<[u8; 32]>> = notes
            .iter()
            .map(|n| Some((n.ephem_public.inner() * k).to_affine().to_bytes()))
            .collect();
        assert_eq!(agree_batch_with(Backend::Zakura, &k, &batch), expected);
        assert_eq!(agree_batch_with(Backend::Glv, &k, &batch), expected);
    }
}

#[test]
fn note_key_matches_darkfi_kdf() {
    let me = Keypair::random(&mut OsRng);
    let eph = Keypair::random(&mut OsRng);
    let shared = sapling_ka_agree(&me.secret, &eph.public).unwrap();
    let expected = kdf_sapling(&shared, &eph.public);
    assert_eq!(
        &note_key(&shared.to_bytes(), &eph.public.to_bytes()),
        expected.as_bytes()
    );
}

#[test]
fn identity_inputs_open_nothing() {
    assert!(prepare(&[pallas::Point::identity()])[0].is_none());
    let eph = Keypair::random(&mut OsRng);
    let prepared = prepare(&[eph.public.inner()]);
    let batch: Vec<&Ephemeral> = prepared.iter().flatten().collect();
    for backend in [Backend::Zakura, Backend::Glv] {
        assert_eq!(
            agree_batch_with(backend, &pallas::Scalar::ZERO, &batch),
            vec![None]
        );
    }
}

#[test]
fn open_rejects_short_and_tampered_ciphertexts() {
    let me = Keypair::random(&mut OsRng);
    let note = AeadEncryptedNote::encrypt(&b"memo".to_vec(), &me.public, &mut OsRng).unwrap();
    let k = fp_mod_fv(me.secret.inner());
    let prepared = prepared(std::slice::from_ref(&note));
    let shared = agree_batch(&k, &[&prepared[0]])[0].unwrap();
    assert!(open_note(&shared, &prepared[0], &note.ciphertext).is_some());
    assert!(open_note(&shared, &prepared[0], &note.ciphertext[..AEAD_TAG_SIZE - 1]).is_none());
    let mut tampered = note.ciphertext.clone();
    tampered[0] ^= 1;
    assert!(open_note(&shared, &prepared[0], &tampered).is_none());
    let _ = PublicKey::from_secret(me.secret);
}
