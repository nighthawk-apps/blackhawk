/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR v4 RLWE clue cryptography (ePrint 2026/910 Param2):
 *   - Sparse ternary secret & randomness (h = 80) with NTT polynomial mul
 *   - Truncated `b` (\ell = 2) -> 2,573-byte clues via 20-bit bit-packing
 *   - Seed-compressed public keys (`a_seed || b`) -> 2,596 bytes
 */

use crate::ntt::{ntt_1024, pack_20bit, unpack_20bit};
use crate::params::{
    read_u16_le, CLUE_ELL, CLUE_H, CLUE_N, CLUE_Q, CLUE_VERSION, SCHEME_UNIFOMR_V4,
    UNIFOMR_CLUE_DOMAIN, UNIFOMR_DET_DOMAIN, UNIFOMR_MAX_CLUE_SIZE,
};
use rand::rngs::StdRng;
use rand::{rng, CryptoRng, RngCore, SeedableRng};
use std::sync::OnceLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Exact wire byte length of a UnifOMR v4 clue: 4 header + 2560 `a` + 5 `b` + 4 checksum.
pub const CLUE_WIRE_LEN: usize = 4 + (CLUE_N * 20).div_ceil(8) + (CLUE_ELL * 20).div_ceil(8) + 4;

/// Exact wire byte length of a UnifOMR v4 clue public key: 4 header + 32 `a_seed` + 2560 `b`.
pub const CLUE_PK_WIRE_LEN: usize = 4 + 32 + (CLUE_N * 20).div_ceil(8);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RlweSecretKey {
    /// Sparse ternary coefficients in {-1, 0, +1} with Hamming weight CLUE_H.
    coeffs: Vec<i64>,
}

#[derive(Clone)]
pub struct RlwePublicKey {
    pub a_seed: [u8; 32],
    pub b: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct RlweCiphertext {
    pub a: Vec<u64>,
    pub b: Vec<u64>,
}

static GAUSS_SIGMA_HALF_CDT: OnceLock<[f64; 4]> = OnceLock::new();

fn gauss_sigma_half_cdt() -> &'static [f64; 4] {
    GAUSS_SIGMA_HALF_CDT.get_or_init(|| {
        let rho = |k: i32| (-2.0 * (k * k) as f64).exp();
        let z = rho(0) + 2.0 * (rho(1) + rho(2) + rho(3) + rho(4));
        let mut cdt = [0.0f64; 4];
        let mut acc = rho(0) / z;
        cdt[0] = acc;
        for k in 1..=3 {
            acc += 2.0 * rho(k) / z;
            cdt[k as usize] = acc;
        }
        cdt
    })
}

/// Sample discrete Gaussian, sigma = 0.5.
pub fn sample_gaussian_sigma_half<R: RngCore>(rng: &mut R) -> i64 {
    let cdt = gauss_sigma_half_cdt();
    let u = (rng.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64);
    let mag: i64 = if u < cdt[0] {
        0
    } else if u < cdt[1] {
        1
    } else if u < cdt[2] {
        2
    } else if u < cdt[3] {
        3
    } else {
        4
    };
    if mag == 0 {
        0
    } else if rng.next_u32() & 1 == 0 {
        mag
    } else {
        -mag
    }
}

#[inline]
pub(crate) fn mod_q(x: i64) -> u64 {
    x.rem_euclid(CLUE_Q as i64) as u64
}

#[inline]
pub(crate) fn center_lift(u: u64) -> i64 {
    let q = CLUE_Q as i64;
    let v = u as i64;
    if v > q / 2 {
        v - q
    } else {
        v
    }
}

pub(crate) fn sample_sparse_ternary<R: RngCore + CryptoRng>(
    dim: usize,
    weight: usize,
    rng: &mut R,
) -> Vec<i64> {
    let mut coeffs = vec![0i64; dim];
    let mut idxs: Vec<usize> = (0..dim).collect();
    for i in 0..weight.min(dim) {
        let j = i + (rng.next_u32() as usize) % (dim - i);
        idxs.swap(i, j);
        coeffs[idxs[i]] = if rng.next_u32().is_multiple_of(2) {
            1
        } else {
            -1
        };
    }
    coeffs
}

/// Deterministically expand uniform ring polynomial `a` in `[0, q)` from a 32-byte seed.
pub fn expand_a_from_seed(seed: &[u8; 32]) -> Vec<u64> {
    let mut h = blake3::Hasher::new();
    h.update(b"DarkFi-UnifOMR-v4-CluePK-A");
    h.update(seed);
    let mut reader = h.finalize_xof();
    let mut a = Vec::with_capacity(CLUE_N);
    let mut buf = [0u8; 4096];
    let limit = u32::MAX - (u32::MAX % (CLUE_Q as u32));
    while a.len() < CLUE_N {
        reader.fill(&mut buf);
        for chunk in buf.as_chunks::<4>().0 {
            let v = u32::from_le_bytes(*chunk);
            if v < limit {
                a.push((v as u64) % CLUE_Q);
                if a.len() == CLUE_N {
                    break;
                }
            }
        }
    }
    a
}

impl RlweSecretKey {
    pub fn coeffs(&self) -> &[i64] {
        &self.coeffs
    }

    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            coeffs: sample_sparse_ternary(CLUE_N, CLUE_H, rng),
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut r = StdRng::from_seed(seed);
        Self::random(&mut r)
    }

    pub fn decrypt_error(&self, ct: &RlweCiphertext) -> Vec<i64> {
        if ct.a.len() != CLUE_N || ct.b.is_empty() || ct.b.len() > CLUE_N {
            return Vec::new();
        }
        let as_ = ntt_1024().mul_mod_signed(&ct.a, &self.coeffs);
        (0..ct.b.len())
            .map(|i| center_lift(mod_q(center_lift(ct.b[i]) - center_lift(as_[i]))))
            .collect()
    }
}

impl RlwePublicKey {
    /// Expand public polynomial `a` on demand from `a_seed`.
    pub fn expand_a(&self) -> Vec<u64> {
        expand_a_from_seed(&self.a_seed)
    }

    pub fn from_secret<R: RngCore + CryptoRng>(sk: &RlweSecretKey, rng: &mut R) -> Self {
        let mut a_seed = [0u8; 32];
        rng.fill_bytes(&mut a_seed);
        let a = expand_a_from_seed(&a_seed);
        let e: Vec<i64> = (0..CLUE_N)
            .map(|_| sample_gaussian_sigma_half(rng))
            .collect();
        let as_ = ntt_1024().mul_mod_signed(&a, &sk.coeffs);
        let b: Vec<u64> = (0..CLUE_N)
            .map(|i| mod_q(center_lift(as_[i]) + e[i]))
            .collect();
        Self { a_seed, b }
    }

    /// Generate a UnifOMR v4 clue encrypting `0^{\ell}` with `h_tilde = CLUE_H = 80`.
    pub fn encrypt_zeros<R: RngCore + CryptoRng>(&self, rng: &mut R) -> RlweCiphertext {
        let u = sample_sparse_ternary(CLUE_N, CLUE_H, rng);
        let pk_a = self.expand_a();
        let bu = ntt_1024().mul_mod_signed(&self.b, &u);
        let au = ntt_1024().mul_mod_signed(&pk_a, &u);
        let a: Vec<u64> = (0..CLUE_N)
            .map(|i| {
                let e2 = sample_gaussian_sigma_half(rng);
                mod_q(center_lift(au[i]) + e2)
            })
            .collect();
        let b: Vec<u64> = (0..CLUE_ELL)
            .map(|i| {
                let e1 = sample_gaussian_sigma_half(rng);
                mod_q(center_lift(bu[i]) + e1)
            })
            .collect();
        RlweCiphertext { a, b }
    }
}

pub fn serialize_clue(ct: &RlweCiphertext) -> Vec<u8> {
    let n = ct.a.len();
    let ell = ct.b.len();
    let mut body = Vec::with_capacity(CLUE_WIRE_LEN);
    body.push(CLUE_VERSION);
    body.push(SCHEME_UNIFOMR_V4);
    body.extend_from_slice(&(n as u16).to_le_bytes());
    pack_20bit(&ct.a, &mut body);
    debug_assert_eq!(ell, CLUE_ELL);
    pack_20bit(&ct.b, &mut body);
    let hash = blake3::hash(&body);
    body.extend_from_slice(&hash.as_bytes()[..4]);
    body
}

pub fn deserialize_clue(bytes: &[u8]) -> Result<RlweCiphertext, String> {
    if bytes.len() < 8 {
        return Err("clue too short".into());
    }
    if bytes[0] != CLUE_VERSION {
        return Err(format!("bad clue version {:02x}", bytes[0]));
    }
    if bytes[1] != SCHEME_UNIFOMR_V4 {
        return Err(format!("not UnifOMR clue (scheme {:02x})", bytes[1]));
    }
    let n = read_u16_le(bytes, 2)? as usize;
    if n != CLUE_N {
        return Err(format!("invalid clue n={n} (expected {CLUE_N})"));
    }
    if bytes.len() != CLUE_WIRE_LEN {
        return Err(format!(
            "clue length {} != expected {CLUE_WIRE_LEN}",
            bytes.len()
        ));
    }
    let body = &bytes[..bytes.len() - 4];
    let expect = &bytes[bytes.len() - 4..];
    if &blake3::hash(body).as_bytes()[..4] != expect {
        return Err("clue checksum mismatch".into());
    }
    let a_bytes = (CLUE_N * 20).div_ceil(8);
    let b_bytes = (CLUE_ELL * 20).div_ceil(8);
    let a = unpack_20bit(&bytes[4..4 + a_bytes], CLUE_N)?;
    let b = unpack_20bit(&bytes[4 + a_bytes..4 + a_bytes + b_bytes], CLUE_ELL)?;
    Ok(RlweCiphertext { a, b })
}

/// Parse and LWEmongrass-validate a UnifOMR v4 RLWE clue in a single pass.
pub fn parse_and_validate_clue(clue: &[u8]) -> Result<RlweCiphertext, String> {
    if clue.is_empty() {
        return Err("Clue cannot be empty".into());
    }
    if clue.len() > UNIFOMR_MAX_CLUE_SIZE {
        return Err(format!(
            "Clue too large: {} bytes (max {UNIFOMR_MAX_CLUE_SIZE})",
            clue.len()
        ));
    }
    let ct = deserialize_clue(clue)?;
    if ct.a.len() != CLUE_N || ct.b.len() != CLUE_ELL {
        return Err(format!(
            "Unexpected clue dimensions ({}, {}) (expected ({CLUE_N}, {CLUE_ELL}))",
            ct.a.len(),
            ct.b.len()
        ));
    }
    for x in ct.a.iter().chain(ct.b.iter()) {
        if *x >= CLUE_Q {
            return Err("Clue coefficient out of range (possible poison)".into());
        }
    }
    Ok(ct)
}

/// LWEmongrass-compatible validation for UnifOMR RLWE clues.
pub fn validate_unifomr_clue(clue: &[u8]) -> Result<(), String> {
    parse_and_validate_clue(clue).map(|_| ())
}

pub fn derive_clue_seed(wallet_secret: &[u8], network: u8) -> Result<[u8; 32], String> {
    if wallet_secret.len() < 32 {
        return Err("wallet secret too short".into());
    }
    let master: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        wallet_secret[..32]
            .try_into()
            .map_err(|_| "bad wallet secret")?,
    );
    let mut h = blake3::Hasher::new_keyed(&master);
    h.update(UNIFOMR_CLUE_DOMAIN);
    h.update(b"-KeyGen");
    h.update(&[network]);
    h.update(&[SCHEME_UNIFOMR_V4]);
    Ok(*h.finalize().as_bytes())
}

pub fn derive_det_seed(wallet_secret: &[u8], network: u8) -> Result<[u8; 32], String> {
    if wallet_secret.len() < 32 {
        return Err("wallet secret too short".into());
    }
    let master: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        wallet_secret[..32]
            .try_into()
            .map_err(|_| "bad wallet secret")?,
    );
    let mut h = blake3::Hasher::new_keyed(&master);
    h.update(UNIFOMR_DET_DOMAIN);
    h.update(b"-KeyGen");
    h.update(&[network]);
    h.update(&[SCHEME_UNIFOMR_V4]);
    Ok(*h.finalize().as_bytes())
}

pub fn build_omr_clue_from_pk(pk: &RlwePublicKey) -> Vec<u8> {
    let mut r = rng();
    serialize_clue(&pk.encrypt_zeros(&mut r))
}

pub fn serialize_public_key(pk: &RlwePublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLUE_PK_WIRE_LEN);
    out.push(CLUE_VERSION);
    out.push(SCHEME_UNIFOMR_V4);
    out.extend_from_slice(&(CLUE_N as u16).to_le_bytes());
    out.extend_from_slice(&pk.a_seed);
    pack_20bit(&pk.b, &mut out);
    out
}

pub fn deserialize_public_key(bytes: &[u8]) -> Result<RlwePublicKey, String> {
    if bytes.len() < 4 {
        return Err("pk too short".into());
    }
    if bytes[0] != CLUE_VERSION || bytes[1] != SCHEME_UNIFOMR_V4 {
        return Err("bad pk header".into());
    }
    let n = read_u16_le(bytes, 2)? as usize;
    if n != CLUE_N {
        return Err(format!("pk n={n}, expected {CLUE_N}"));
    }
    if bytes.len() != CLUE_PK_WIRE_LEN {
        return Err(format!(
            "bad pk length {} (expected {CLUE_PK_WIRE_LEN})",
            bytes.len()
        ));
    }
    let mut a_seed = [0u8; 32];
    a_seed.copy_from_slice(&bytes[4..36]);
    let b = unpack_20bit(&bytes[36..], n)?;
    Ok(RlwePublicKey { a_seed, b })
}

pub fn clue_keypair_from_wallet(
    wallet_secret: &[u8],
    network: u8,
) -> Result<(RlweSecretKey, RlwePublicKey), String> {
    let seed = zeroize::Zeroizing::new(derive_clue_seed(wallet_secret, network)?);
    let sk = RlweSecretKey::from_seed(*seed);
    let mut h = blake3::Hasher::new();
    h.update(&*seed);
    h.update(b"-pk-rand");
    let pk_seed = *h.finalize().as_bytes();
    let mut r2 = StdRng::from_seed(pk_seed);
    let pk = RlwePublicKey::from_secret(&sk, &mut r2);
    Ok((sk, pk))
}

/// Derive a per-address UnifOMR clue keypair sharing the wallet's `clue_sk`.
///
/// Each payment pubkey gets an independent RLWE public key `(a_seed, b)` under
/// the same `clue_sk`, preventing directory correlation across a wallet's
/// sub-addresses while keeping a single wallet BFV detection key.
pub fn clue_keypair_for_address(
    wallet_secret: &[u8],
    network: u8,
    payment_pubkey: &[u8; 32],
) -> Result<(RlweSecretKey, RlwePublicKey), String> {
    let seed = zeroize::Zeroizing::new(derive_clue_seed(wallet_secret, network)?);
    let sk = RlweSecretKey::from_seed(*seed);
    let mut h = blake3::Hasher::new_keyed(&seed);
    h.update(b"DarkFi-UnifOMR-v4-CluePK-Addr");
    h.update(&[network]);
    h.update(payment_pubkey);
    let pk_seed = zeroize::Zeroizing::new(*h.finalize().as_bytes());
    let mut r2 = StdRng::from_seed(*pk_seed);
    let pk = RlwePublicKey::from_secret(&sk, &mut r2);
    Ok((sk, pk))
}
