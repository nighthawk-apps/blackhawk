use crate::params::{
    read_u16_le, read_u64_le, CLUE_H, CLUE_N, CLUE_Q, CLUE_VERSION, SCHEME_UNIFOMR,
    UNIFOMR_CLUE_DOMAIN, UNIFOMR_DET_DOMAIN, UNIFOMR_MAX_CLUE_SIZE,
};
use rand::rngs::StdRng;
use rand::{rng, CryptoRng, RngCore, SeedableRng};
use std::sync::OnceLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RlweSecretKey {
    /// Coefficients in (-q/2, q/2], sparse ternary-ish with weight <= CLUE_H.
    coeffs: Vec<i64>,
}

#[derive(Clone)]
pub struct RlwePublicKey {
    pub a: Vec<u64>,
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

/// Sample discrete Gaussian, σ = 0.5.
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

fn mod_q(x: i64) -> u64 {
    let q = CLUE_Q as i64;
    let mut r = x % q;
    if r < 0 {
        r += q;
    }
    r as u64
}

fn center_lift(u: u64) -> i64 {
    let q = CLUE_Q as i64;
    let v = u as i64;
    if v > q / 2 {
        v - q
    } else {
        v
    }
}

#[allow(clippy::needless_range_loop)]
fn poly_mul_mod(a: &[u64], s: &[i64]) -> Vec<u64> {
    let n = a.len();
    let mut out = vec![0i128; n];
    for i in 0..n {
        let ai = a[i] as i128;
        if ai == 0 {
            continue;
        }
        for j in 0..n {
            let sj = s[j];
            if sj == 0 {
                continue;
            }
            let exp = i + j;
            let term = ai * (sj as i128);
            if exp < n {
                out[exp] += term;
            } else {
                out[exp - n] -= term;
            }
        }
    }
    out.into_iter()
        .map(|x| mod_q(x.rem_euclid(CLUE_Q as i128) as i64))
        .collect()
}

impl RlweSecretKey {
    pub fn coeffs(&self) -> &[i64] {
        &self.coeffs
    }

    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut coeffs = vec![0i64; CLUE_N];
        let mut idxs: Vec<usize> = (0..CLUE_N).collect();
        for i in 0..CLUE_H {
            let j = i + (rng.next_u32() as usize) % (CLUE_N - i);
            idxs.swap(i, j);
            coeffs[idxs[i]] = if rng.next_u32().is_multiple_of(2) {
                1
            } else {
                -1
            };
        }
        Self { coeffs }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut r = StdRng::from_seed(seed);
        Self::random(&mut r)
    }

    pub fn decrypt_error(&self, ct: &RlweCiphertext) -> Vec<i64> {
        if ct.a.len() != CLUE_N || ct.b.len() != CLUE_N {
            return Vec::new();
        }
        let as_ = poly_mul_mod(&ct.a, &self.coeffs);
        (0..CLUE_N)
            .map(|i| center_lift(mod_q(center_lift(ct.b[i]) - center_lift(as_[i]))))
            .collect()
    }
}

impl RlwePublicKey {
    pub fn from_secret<R: RngCore + CryptoRng>(sk: &RlweSecretKey, rng: &mut R) -> Self {
        let a: Vec<u64> = (0..CLUE_N).map(|_| rng.next_u64() % CLUE_Q).collect();
        let e: Vec<i64> = (0..CLUE_N)
            .map(|_| sample_gaussian_sigma_half(rng))
            .collect();
        let as_ = poly_mul_mod(&a, &sk.coeffs);
        let b: Vec<u64> = (0..CLUE_N)
            .map(|i| mod_q(center_lift(as_[i]) + e[i]))
            .collect();
        Self { a, b }
    }

    pub fn encrypt_zeros<R: RngCore + CryptoRng>(&self, rng: &mut R) -> RlweCiphertext {
        let mut u = vec![0i64; CLUE_N];
        let h = CLUE_H / 2;
        let mut idxs: Vec<usize> = (0..CLUE_N).collect();
        for i in 0..h {
            let j = i + (rng.next_u32() as usize) % (CLUE_N - i);
            idxs.swap(i, j);
            u[idxs[i]] = if rng.next_u32().is_multiple_of(2) {
                1
            } else {
                -1
            };
        }
        let e1: Vec<i64> = (0..CLUE_N)
            .map(|_| sample_gaussian_sigma_half(rng))
            .collect();
        let e2: Vec<i64> = (0..CLUE_N)
            .map(|_| sample_gaussian_sigma_half(rng))
            .collect();
        let bu = poly_mul_mod(&self.b, &u);
        let au = poly_mul_mod(&self.a, &u);
        let b: Vec<u64> = (0..CLUE_N)
            .map(|i| mod_q(center_lift(bu[i]) + e1[i]))
            .collect();
        let a: Vec<u64> = (0..CLUE_N)
            .map(|i| mod_q(center_lift(au[i]) + e2[i]))
            .collect();
        RlweCiphertext { a, b }
    }
}

pub fn serialize_clue(ct: &RlweCiphertext) -> Vec<u8> {
    let n = ct.a.len();
    let mut body = Vec::with_capacity(3 + 2 + 16 * n);
    body.push(CLUE_VERSION);
    body.push(SCHEME_UNIFOMR);
    body.extend_from_slice(&(n as u16).to_le_bytes());
    for x in &ct.a {
        body.extend_from_slice(&x.to_le_bytes());
    }
    for x in &ct.b {
        body.extend_from_slice(&x.to_le_bytes());
    }
    let hash = blake3::hash(&body);
    body.extend_from_slice(&hash.as_bytes()[..4]);
    body
}

pub fn deserialize_clue(bytes: &[u8]) -> Result<RlweCiphertext, String> {
    if bytes.len() < 7 {
        return Err("clue too short".into());
    }
    if bytes[0] != CLUE_VERSION {
        return Err(format!("bad clue version {:02x}", bytes[0]));
    }
    if bytes[1] != SCHEME_UNIFOMR {
        return Err(format!("not UnifOMR clue (scheme {:02x})", bytes[1]));
    }
    let n = read_u16_le(bytes, 2)? as usize;
    if n == 0 || n > 4096 {
        return Err(format!("invalid clue n={n}"));
    }
    let expected = 4 + 16 * n + 4;
    if bytes.len() != expected {
        return Err(format!(
            "clue length {} != expected {expected}",
            bytes.len()
        ));
    }
    let body = &bytes[..bytes.len() - 4];
    let expect = &bytes[bytes.len() - 4..];
    if &blake3::hash(body).as_bytes()[..4] != expect {
        return Err("clue checksum mismatch".into());
    }
    let mut a = Vec::with_capacity(n);
    let mut b = Vec::with_capacity(n);
    let mut off = 4usize;
    for _ in 0..n {
        let v = read_u64_le(bytes, off)?;
        if v >= CLUE_Q {
            return Err("pk coeff out of range".into());
        }
        a.push(v);
        off += 8;
    }
    for _ in 0..n {
        let v = read_u64_le(bytes, off)?;
        if v >= CLUE_Q {
            return Err("pk coeff out of range".into());
        }
        b.push(v);
        off += 8;
    }
    Ok(RlweCiphertext { a, b })
}

/// Parse and LWEmongrass-validate a UnifOMR RLWE clue in a single pass.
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
    if ct.a.len() != CLUE_N || ct.b.len() != CLUE_N {
        return Err(format!(
            "Unexpected clue dimension {} (expected {CLUE_N})",
            ct.a.len()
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
    h.update(&[SCHEME_UNIFOMR]);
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
    h.update(&[SCHEME_UNIFOMR]);
    Ok(*h.finalize().as_bytes())
}

pub fn build_omr_clue_from_pk(pk: &RlwePublicKey) -> Vec<u8> {
    let mut r = rng();
    serialize_clue(&pk.encrypt_zeros(&mut r))
}

pub fn serialize_public_key(pk: &RlwePublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 * CLUE_N);
    out.push(CLUE_VERSION);
    out.push(SCHEME_UNIFOMR);
    out.extend_from_slice(&(CLUE_N as u16).to_le_bytes());
    for x in &pk.a {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for x in &pk.b {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

pub fn deserialize_public_key(bytes: &[u8]) -> Result<RlwePublicKey, String> {
    if bytes.len() < 4 {
        return Err("pk too short".into());
    }
    if bytes[0] != CLUE_VERSION || bytes[1] != SCHEME_UNIFOMR {
        return Err("bad pk header".into());
    }
    let n = read_u16_le(bytes, 2)? as usize;
    if n != CLUE_N {
        return Err(format!("pk n={n}, expected {CLUE_N}"));
    }
    if bytes.len() != 4 + 16 * n {
        return Err("bad pk length".into());
    }
    let mut a = Vec::with_capacity(n);
    let mut b = Vec::with_capacity(n);
    let mut off = 4usize;
    for _ in 0..n {
        let v = read_u64_le(bytes, off)?;
        if v >= CLUE_Q {
            return Err("pk coeff out of range".into());
        }
        a.push(v);
        off += 8;
    }
    for _ in 0..n {
        let v = read_u64_le(bytes, off)?;
        if v >= CLUE_Q {
            return Err("pk coeff out of range".into());
        }
        b.push(v);
        off += 8;
    }
    Ok(RlwePublicKey { a, b })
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
