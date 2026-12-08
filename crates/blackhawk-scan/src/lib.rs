//! Batched trial decryption of DarkFi `AeadEncryptedNote`s.
//!
//! A wallet scans by multiplying one secret scalar `k` by the ephemeral key
//! `E` of every output, then hashing and opening each note. This crate does the
//! multiplication for a whole batch at once and reproduces DarkFi's note key
//! and AEAD exactly:
//!
//! - shared secret: `[k]E`, compressed (DarkFi `sapling_ka_agree`)
//! - key: BLAKE2b-256, personal `DarkFiSaplingKDF`, over `shared ‖ E` (`kdf_sapling`)
//! - ChaCha20-Poly1305 with a zero nonce and no associated data
//!
//! The ladder is Zakura's same-scalar batch multiplication (GLV with
//! Eisenstein digit recoding and batch-affine columns, `zakura-pasta-curves`).
//! A one-time self-check compares it with upstream `pasta_curves`; on any
//! mismatch the process falls back to the upstream GLV multiplication.
//!
//! Both ladders run in variable time in `k`, as does the windowed NAF that
//! DarkFi's own `sapling_ka_agree` uses. Nothing here is constant-time.

use std::sync::OnceLock;

use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit};
use pasta_curves::arithmetic::CurveAffine;
use pasta_curves::glv::{Decomposed, Table};
use pasta_curves::group::ff::{Field, PrimeField};
use pasta_curves::group::prime::PrimeCurveAffine;
use pasta_curves::group::{Curve, Group, GroupEncoding};
pub use pasta_curves::pallas;

/// DarkFi `diffie_hellman::KDF_SAPLING_PERSONALIZATION`.
pub const KDF_SAPLING_PERSONALIZATION: &[u8; 16] = b"DarkFiSaplingKDF";
/// DarkFi `note::AEAD_TAG_SIZE`.
pub const AEAD_TAG_SIZE: usize = 16;

/// Which multiplication computes the shared secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Zakura's Eisenstein batch-affine ladder.
    Zakura,
    /// Upstream `pasta_curves` GLV tables, one Straus ladder per point.
    Glv,
}

/// The backend this process uses: Zakura unless its self-check failed.
pub fn backend() -> Backend {
    static BACKEND: OnceLock<Backend> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        if zakura_self_check() {
            Backend::Zakura
        } else {
            Backend::Glv
        }
    })
}

/// One note's ephemeral key, prepared once per scan window and reused for
/// every wallet secret.
#[derive(Clone, Debug)]
pub struct Ephemeral {
    encoded: [u8; 32],
    affine: pallas::Affine,
    zakura: zpasta::pallas::Affine,
}

impl Ephemeral {
    /// The compressed ephemeral key, as hashed into the note key.
    pub fn encoded(&self) -> &[u8; 32] {
        &self.encoded
    }
}

/// Prepares ephemeral keys with one shared normalization. Identity points
/// give `None`; they cannot open a note.
pub fn prepare(epks: &[pallas::Point]) -> Vec<Option<Ephemeral>> {
    let mut affine = vec![pallas::Affine::identity(); epks.len()];
    pallas::Point::batch_normalize(epks, &mut affine);
    affine.into_iter().map(ephemeral_from_affine).collect()
}

fn ephemeral_from_affine(affine: pallas::Affine) -> Option<Ephemeral> {
    let coords = Option::<pasta_curves::arithmetic::Coordinates<pallas::Affine>>::from(
        affine.coordinates(),
    )?;
    let zakura = to_zakura_affine(coords.x(), coords.y())?;
    Some(Ephemeral {
        encoded: affine.to_bytes(),
        affine,
        zakura,
    })
}

fn to_zakura_affine(x: &pallas::Base, y: &pallas::Base) -> Option<zpasta::pallas::Affine> {
    use zpasta::arithmetic::CurveAffine as _;
    use zpasta::group::ff::PrimeField as _;
    let x = Option::<zpasta::pallas::Base>::from(zpasta::pallas::Base::from_repr(x.to_repr()))?;
    let y = Option::<zpasta::pallas::Base>::from(zpasta::pallas::Base::from_repr(y.to_repr()))?;
    Option::from(zpasta::pallas::Affine::from_xy(x, y))
}

/// Compressed shared secrets `[k]E` for one secret over a batch, in order.
/// `None` where the product is the identity, as DarkFi rejects it.
pub fn agree_batch(k: &pallas::Scalar, epks: &[&Ephemeral]) -> Vec<Option<[u8; 32]>> {
    agree_batch_with(backend(), k, epks)
}

/// [`agree_batch`] on a chosen backend, for tests and benchmarks.
pub fn agree_batch_with(
    backend: Backend,
    k: &pallas::Scalar,
    epks: &[&Ephemeral],
) -> Vec<Option<[u8; 32]>> {
    if epks.is_empty() {
        return Vec::new();
    }
    match backend {
        Backend::Zakura => agree_zakura(k, epks),
        Backend::Glv => agree_glv(k, epks),
    }
}

fn agree_zakura(k: &pallas::Scalar, epks: &[&Ephemeral]) -> Vec<Option<[u8; 32]>> {
    use zpasta::arithmetic::CurveExt as _;
    use zpasta::group::ff::PrimeField as _;
    use zpasta::group::{Curve as _, CurveAffine as _, GroupEncoding as _};
    let Some(k) =
        Option::<zpasta::pallas::Scalar>::from(zpasta::pallas::Scalar::from_repr(k.to_repr()))
    else {
        return vec![None; epks.len()];
    };
    let points: Vec<zpasta::pallas::Affine> = epks.iter().map(|e| e.zakura).collect();
    let mut products = vec![zpasta::pallas::Point::default(); points.len()];
    zpasta::pallas::Point::batch_mul_same_scalar_vartime(&points, &k, &mut products);
    let mut affine = vec![zpasta::pallas::Affine::default(); products.len()];
    zpasta::pallas::Point::batch_normalize(&products, &mut affine);
    affine
        .iter()
        .map(|p| (!bool::from(p.is_identity())).then(|| p.to_bytes()))
        .collect()
}

fn agree_glv(k: &pallas::Scalar, epks: &[&Ephemeral]) -> Vec<Option<[u8; 32]>> {
    let decomposed = Decomposed::<pallas::Point>::new(k);
    let points: Vec<pallas::Point> = epks.iter().map(|e| e.affine.to_curve()).collect();
    let products: Vec<pallas::Point> = Table::batch(&points)
        .iter()
        .map(|t| t.mul_decomposed(&decomposed))
        .collect();
    affine_bytes(&products)
}

fn affine_bytes(products: &[pallas::Point]) -> Vec<Option<[u8; 32]>> {
    let mut affine = vec![pallas::Affine::identity(); products.len()];
    pallas::Point::batch_normalize(products, &mut affine);
    affine
        .iter()
        .map(|p| (!bool::from(p.is_identity())).then(|| p.to_bytes()))
        .collect()
}

/// DarkFi's note key: BLAKE2b-256 over the shared secret and ephemeral key.
pub fn note_key(shared: &[u8; 32], epk: &[u8; 32]) -> [u8; 32] {
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(KDF_SAPLING_PERSONALIZATION)
        .to_state()
        .update(shared)
        .update(epk)
        .finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.as_bytes());
    key
}

/// Opens a note ciphertext (with its tag) under a note key. Returns the
/// plaintext, or `None` when the tag does not verify.
pub fn open(key: &[u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() < AEAD_TAG_SIZE {
        return None;
    }
    let mut buffer = ciphertext.to_vec();
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place([0u8; 12][..].into(), &[], &mut buffer)
        .ok()?;
    Some(buffer)
}

/// Opens one note with its shared secret: key derivation, then AEAD.
pub fn open_note(shared: &[u8; 32], epk: &Ephemeral, ciphertext: &[u8]) -> Option<Vec<u8>> {
    open(&note_key(shared, &epk.encoded), ciphertext)
}

/// Compares Zakura's batch ladder with upstream's constant-time
/// multiplication on fixed inputs. The batch sizes 1, 16 and 40 reach all
/// three of Zakura's paths: per-point tables (under 8 points), the batched
/// affine table builder (8 to 31) and the batch-affine ladder (32 and up).
fn zakura_self_check() -> bool {
    let scalars = [
        pallas::Scalar::from_raw([
            0x9e37_79b9_7f4a_7c15,
            0xbf58_476d_1ce4_e5b9,
            0x94d0_49bb_1331_11eb,
            0x2545_f491_4f6c_dd1d,
        ]),
        -pallas::Scalar::ONE,
        pallas::Scalar::from(3u64),
    ];
    let points: Vec<pallas::Point> = (0..40u64)
        .map(|i| pallas::Point::generator() * pallas::Scalar::from(i * 7 + 2))
        .collect();
    let prepared: Vec<Ephemeral> = prepare(&points).into_iter().flatten().collect();
    if prepared.len() != points.len() {
        return false;
    }
    for k in &scalars {
        for n in [1usize, 16, prepared.len()] {
            let batch: Vec<&Ephemeral> = prepared[..n].iter().collect();
            let expected = affine_bytes(&points[..n].iter().map(|p| p * k).collect::<Vec<_>>());
            if agree_zakura(k, &batch) != expected {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests;
