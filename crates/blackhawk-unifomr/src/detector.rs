/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR v2 BFV Partial-Decryption Detector (ePrint 2026/910 Param2):
 *   - Sparse ternary BFV secret key (h_BFV = 128)
 *   - Seed-compressed raw-NTT detection key (30.03 MiB vs 120 MiB)
 *   - Amortized clue-window precomputation (PreparedClueWindow)
 *   - Single-modulus Q_0 ~= 2^60 dot_product + ModSW to q (40 KiB/chunk digest)
 *   - Fast NTT client decryption in Z_q[X]/(X^D + 1)
 */

use crate::clue::{
    clue_keypair_from_wallet, derive_det_seed, deserialize_clue, sample_sparse_ternary,
    validate_unifomr_clue, RlweCiphertext, RlweSecretKey,
};
use crate::ntt::{
    center_u64_to_i64, mod_inv, ntt_4096, pack_20bit, pack_60bit, packed_60bit_len, unpack_20bit,
    unpack_60bit,
};
use crate::params::{
    bfv_params, read_u16_le, read_u32_le, ClueNote, OmrError, BFV_DEGREE, BFV_SK_HAMMING_WEIGHT,
    CLUE_ELL, CLUE_N, CLUE_Q, DET_KEY_VERSION, DIGEST_FORMAT_VERSION, MAX_OMR_MESSAGES, R_PRIME,
    SCHEME_UNIFOMR, UNIFOMR_SCHEME_NAME,
};
use fhe::bfv::{BfvParameters, Ciphertext, Encoding, Plaintext, SecretKey};
use fhe_math::rq::traits::TryConvertFrom;
use fhe_math::rq::{dot_product, Context, Poly, Representation};
use fhe_traits::{DeserializeParametrized, FheEncoder};
use rand::rngs::StdRng;
use rand::{rng, RngCore, SeedableRng};
use rayon::prelude::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const MIN_RESPONSE_TIME: Duration = Duration::from_millis(100);
const DET_KEY_HEADER_LEN: usize = 7;

/// Encode sparse ternary BFV key into `SecretKeyProto { repeated sint64 coeffs = 1; }` bytes.
fn encode_bfv_secret_key_proto(coeffs: &[i64]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(coeffs.len() + 64);
    for &c in coeffs {
        let zz = ((c << 1) ^ (c >> 63)) as u64;
        let mut v = zz;
        while v >= 0x80 {
            payload.push((v as u8) | 0x80);
            v >>= 7;
        }
        payload.push(v as u8);
    }
    let mut out = Vec::with_capacity(1 + 5 + payload.len());
    out.push(0x0A); // field 1, wire type 2 (length-delimited packed sint64)
    let mut len = payload.len();
    while len >= 0x80 {
        out.push((len as u8) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(&payload);
    out
}

/// Client-side UnifOMR v2 state (holds `det_sk` and `clue_sk`).
#[derive(ZeroizeOnDrop)]
pub struct UnifOmrClient {
    #[zeroize(skip)]
    pub det_sk: SecretKey,
    det_sk_coeffs: Vec<i64>,
    pub clue_sk: RlweSecretKey,
    #[zeroize(skip)]
    pub params: Arc<BfvParameters>,
}

/// Server-ready parsed detection key (all 1024 ciphertexts directly in level-0 NTT form).
pub struct ParsedDetectionKey {
    pub network: u8,
    b_polys: Vec<Poly>,
    a_polys: Vec<Poly>,
}

impl ParsedDetectionKey {
    /// Approximate heap memory held by the expanded level-0 NTT polynomials (~64 MiB).
    pub fn approx_bytes(&self) -> usize {
        (self.b_polys.len() + self.a_polys.len()) * BFV_DEGREE * std::mem::size_of::<u64>()
    }
}

/// Precomputed BFV-NTT clue matrix for one chunk of up to `D = 4096` messages.
pub struct PreparedClueChunk {
    /// For each bit `k in 0..CLUE_ELL`, `a_polys_ntt[k][j]` is centered `X^{D}` poly in NTT.
    a_polys_ntt: Vec<Vec<Poly>>,
    /// For each bit `k in 0..CLUE_ELL`, `b_pts[k]` encodes `clue.b[k]` (or `q/2` for padding).
    b_pts: Vec<Plaintext>,
}

/// Amortized clue-window representation reused across all users evaluating the same block range.
pub struct PreparedClueWindow {
    chunks: Vec<PreparedClueChunk>,
    message_count: usize,
}

impl PreparedClueWindow {
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn message_count(&self) -> usize {
        self.message_count
    }

    /// Approximate heap bytes held by this prepared window.
    pub fn approx_bytes(&self) -> usize {
        let per_poly = BFV_DEGREE * std::mem::size_of::<u64>();
        self.chunks.len() * CLUE_ELL * CLUE_N * per_poly
    }
}

/// Derive `delta = (-t)^{-1} mod Q_0` and `q_mod_t = Q_0 % t` matching `fhe::bfv::Plaintext::to_poly`.
fn scalar_pt_factor(q0: u64, t: u64) -> Result<(u64, u64), String> {
    let q_mod_t = q0 % t;
    let neg_t = q0 - (t % q0);
    let delta =
        mod_inv(neg_t, q0).ok_or_else(|| "plaintext modulus not coprime to Q_0".to_string())?;
    Ok((q_mod_t, delta))
}

#[inline]
fn mod_switch_q0_to_q(coeffs: &[u64], q0: u64) -> Vec<u64> {
    let q = CLUE_Q as u128;
    let q0_u = q0 as u128;
    let half_q0 = q0_u >> 1;
    coeffs
        .iter()
        .map(|&c| (((c as u128 * q + half_q0) / q0_u) % q) as u64)
        .collect()
}

impl UnifOmrClient {
    pub fn from_wallet(wallet_secret: &[u8], network: u8) -> Result<Self, String> {
        let (clue_sk, _) = clue_keypair_from_wallet(wallet_secret, network)?;
        let det_seed = Zeroizing::new(derive_det_seed(wallet_secret, network)?);
        let mut r = StdRng::from_seed(*det_seed);
        let params = bfv_params()?;
        let det_sk_coeffs = sample_sparse_ternary(params.degree(), BFV_SK_HAMMING_WEIGHT, &mut r);
        let proto = Zeroizing::new(encode_bfv_secret_key_proto(&det_sk_coeffs));
        let det_sk = SecretKey::from_bytes(&proto, &params)
            .map_err(|e| format!("construct sparse BFV secret key: {e:?}"))?;
        Ok(Self {
            det_sk,
            det_sk_coeffs,
            clue_sk,
            params,
        })
    }

    /// Build seed-compressed raw-NTT v3 detection key (`30.03 MiB`).
    pub fn build_detection_key(&self, network: u8) -> Result<Vec<u8>, String> {
        let degree = self.params.degree();
        let t = self.params.plaintext();
        let q0 = self.params.moduli()[0];
        let ctx0 = self
            .params
            .context_at_level(0)
            .map_err(|e| format!("det key context: {e:?}"))?;
        let (q_mod_t, delta) = scalar_pt_factor(q0, t)?;

        let mut s_ntt = Zeroizing::new(
            Poly::try_convert_from(
                self.det_sk_coeffs.as_slice(),
                ctx0,
                false,
                Representation::PowerBasis,
            )
            .map_err(|e| format!("convert BFV sk: {e:?}"))?,
        );
        s_ntt.change_representation(Representation::Ntt);

        let entry_len = 32 + packed_60bit_len(degree);
        let entries: Vec<Result<Vec<u8>, String>> = self
            .clue_sk
            .coeffs()
            .par_iter()
            .map(|&coeff| {
                let mut local_rng = rng();
                let m_u64 = coeff.rem_euclid(t as i64) as u64;
                // Constant poly in NTT has all coefficients equal to scaled constant term.
                let pt_const =
                    (((m_u64 * q_mod_t) % t) as u128 * delta as u128 % q0 as u128) as u64;

                let mut seed = [0u8; 32];
                local_rng.fill_bytes(&mut seed);
                let a = Poly::random_from_seed(ctx0, Representation::Ntt, seed);
                let a_s = Zeroizing::new(&a * s_ntt.as_ref());
                let mut b = Poly::small(ctx0, Representation::Ntt, 10, &mut local_rng)
                    .map_err(|e| format!("sample BFV error: {e:?}"))?;
                b -= a_s.as_ref();
                let pt_poly = Poly::try_convert_from(
                    vec![pt_const; degree],
                    ctx0,
                    false,
                    Some(Representation::Ntt),
                )
                .map_err(|e| format!("const pt poly: {e:?}"))?;
                b += &pt_poly;

                let b_coeffs = b
                    .coefficients()
                    .row(0)
                    .to_slice()
                    .ok_or_else(|| "non-contiguous b polynomial".to_string())?
                    .to_vec();
                let mut entry = Vec::with_capacity(entry_len);
                entry.extend_from_slice(&seed);
                pack_60bit(&b_coeffs, &mut entry);
                Ok(entry)
            })
            .collect();

        let total_len = DET_KEY_HEADER_LEN + CLUE_N * entry_len;
        let mut out = Vec::with_capacity(total_len);
        out.push(DET_KEY_VERSION);
        out.push(network);
        out.push(SCHEME_UNIFOMR);
        out.extend_from_slice(&(CLUE_N as u16).to_le_bytes());
        out.extend_from_slice(&(degree as u16).to_le_bytes());
        for res in entries {
            out.extend_from_slice(&res?);
        }
        Ok(out)
    }

    /// Decrypt v2 compact ModSW digest directly over `Z_q[X]/(X^D + 1)` via NTT.
    pub fn decrypt_digest_slots(&self, digest: &[u8]) -> Result<Vec<u64>, String> {
        if digest.len() < 5 {
            return Err("empty digest".into());
        }
        if digest[0] != DIGEST_FORMAT_VERSION {
            return Err(format!(
                "unsupported UnifOMR digest version {:#04x} (expected {:#04x}); \
                 server and client must deploy from the same revision",
                digest[0], DIGEST_FORMAT_VERSION
            ));
        }
        let chunk_count = read_u32_le(digest, 1)? as usize;
        let degree = self.params.degree();
        let max_chunks = MAX_OMR_MESSAGES.div_ceil(degree);
        if chunk_count > max_chunks {
            return Err(format!(
                "digest chunk_count {chunk_count} exceeds max {max_chunks}"
            ));
        }

        let poly_bytes = (degree * 20).div_ceil(8);
        let chunk_bytes = CLUE_ELL * 2 * poly_bytes;
        let expected_len = 5usize
            .checked_add(
                chunk_count
                    .checked_mul(chunk_bytes)
                    .ok_or_else(|| "digest size overflow".to_string())?,
            )
            .ok_or_else(|| "digest size overflow".to_string())?;
        if digest.len() != expected_len {
            return Err(format!(
                "digest length {} != expected {expected_len}",
                digest.len()
            ));
        }

        let t = CLUE_Q;
        let plan = ntt_4096();
        let chunk_flags: Result<Vec<Vec<u64>>, String> = (0..chunk_count)
            .into_par_iter()
            .map(|c_idx| {
                let c_off = 5 + c_idx * chunk_bytes;
                let mut bit_errors = Vec::with_capacity(CLUE_ELL);
                for bit in 0..CLUE_ELL {
                    let b_off = c_off + bit * 2 * poly_bytes;
                    let c0 = unpack_20bit(&digest[b_off..b_off + poly_bytes], degree)?;
                    let c1 =
                        unpack_20bit(&digest[b_off + poly_bytes..b_off + 2 * poly_bytes], degree)?;
                    let prod = plan.mul_mod_signed(&c1, &self.det_sk_coeffs);
                    let mut dec = Vec::with_capacity(degree);
                    for i in 0..degree {
                        dec.push((c0[i] + prod[i]) % t);
                    }
                    bit_errors.push(dec);
                }
                let mut out = Vec::with_capacity(degree);
                for i in 0..degree {
                    let matched = bit_errors.iter().all(|errs| {
                        let raw = errs[i];
                        let centered = center_u64_to_i64(raw, t);
                        centered.unsigned_abs() <= R_PRIME
                    });
                    out.push(if matched { 0 } else { t / 2 });
                }
                Ok(out)
            })
            .collect();

        let mut flags = Vec::with_capacity(chunk_count * degree);
        for part in chunk_flags? {
            flags.extend_from_slice(&part);
        }
        Ok(flags)
    }

    /// Digest slots (message indices) whose partial decryption is in range.
    /// These index the window's messages for Round-2 PIR.
    pub fn range_check_slots(slots: &[u64], message_count: usize) -> Result<Vec<usize>, OmrError> {
        let params = bfv_params()?;
        let t = params.plaintext();
        let degree = params.degree();
        if message_count > 0 && slots.len() != message_count.div_ceil(degree) * degree {
            return Err(format!(
                "digest has {} slots; {message_count} messages need {} chunks",
                slots.len(),
                message_count.div_ceil(degree)
            )
            .into());
        }
        Ok(slots
            .iter()
            .take(message_count)
            .enumerate()
            .filter(|&(_, &raw)| center_u64_to_i64(raw, t).unsigned_abs() <= R_PRIME)
            .map(|(i, _)| i)
            .collect())
    }

    /// Heights of the matching slots (sorted, de-duplicated).
    pub fn range_check_matches(slots: &[u64], slot_heights: &[u32]) -> Result<Vec<u32>, OmrError> {
        let mut out: Vec<u32> = Self::range_check_slots(slots, slot_heights.len())?
            .into_iter()
            .map(|i| slot_heights[i])
            .collect();
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Decrypt a digest and return its matching message slots.
    pub fn decrypt_matching_slots(
        &self,
        digest: &[u8],
        message_count: usize,
    ) -> Result<Vec<usize>, OmrError> {
        let slots = self.decrypt_digest_slots(digest)?;
        Self::range_check_slots(&slots, message_count)
    }

    pub fn decrypt_matching_heights(
        &self,
        digest: &[u8],
        slot_heights: &[u32],
    ) -> Result<Vec<u32>, OmrError> {
        let slots = self.decrypt_digest_slots(digest)?;
        Self::range_check_matches(&slots, slot_heights)
    }
}

/// Reject client-supplied ciphertexts that are not fresh level-0 two-part ciphertexts.
pub fn check_fresh_ciphertext(ct: &Ciphertext, params: &BfvParameters) -> Result<(), String> {
    if ct.len() != 2 {
        return Err(format!("expected 2 polynomials, got {}", ct.len()));
    }
    let level = params
        .level_of_context(ct[0].ctx())
        .map_err(|e| format!("ciphertext context: {e:?}"))?;
    if level != 0 {
        return Err(format!("expected level 0, got {level}"));
    }
    Ok(())
}

/// Parse v3 seed-compressed detection key directly into level-0 NTT polynomials.
pub fn parse_detection_key(
    key: &[u8],
    params: &Arc<BfvParameters>,
) -> Result<(u8, ParsedDetectionKey), String> {
    if key.len() < DET_KEY_HEADER_LEN {
        return Err("detection key too short".into());
    }
    if key[0] != DET_KEY_VERSION {
        return Err(format!(
            "unsupported det key version {:02x} (expected {DET_KEY_VERSION:02x})",
            key[0]
        ));
    }
    let network = key[1];
    if key[2] != SCHEME_UNIFOMR {
        return Err(format!("expected UnifOMR scheme, got {:02x}", key[2]));
    }
    let n = read_u16_le(key, 3)? as usize;
    let d = read_u16_le(key, 5)? as usize;
    if n != CLUE_N || d != params.degree() {
        return Err(format!(
            "det key dims (n={n}, D={d}), expected ({CLUE_N}, {})",
            params.degree()
        ));
    }

    let b_packed_len = packed_60bit_len(d);
    let entry_len = 32 + b_packed_len;
    let expected = DET_KEY_HEADER_LEN + n * entry_len;
    if key.len() != expected {
        return Err(format!(
            "det key length {} != expected {expected}",
            key.len()
        ));
    }

    let q0 = params.moduli()[0];
    let ctx0 = params
        .context_at_level(0)
        .map_err(|e| format!("det key context: {e:?}"))?;

    let decoded: Result<Vec<(Poly, Poly)>, String> = (0..n)
        .into_par_iter()
        .map(|j| {
            let off = DET_KEY_HEADER_LEN + j * entry_len;
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&key[off..off + 32]);
            let mut a = Poly::random_from_seed(ctx0, Representation::Ntt, seed);
            unsafe { a.allow_variable_time_computations() };
            let b_coeffs = unpack_60bit(&key[off + 32..off + entry_len], d, q0)?;
            let b = Poly::try_convert_from(b_coeffs, ctx0, true, Some(Representation::Ntt))
                .map_err(|e| format!("det key b poly: {e:?}"))?;
            Ok((b, a))
        })
        .collect();

    let pairs = decoded?;
    let mut b_polys = Vec::with_capacity(n);
    let mut a_polys = Vec::with_capacity(n);
    for (b, a) in pairs {
        b_polys.push(b);
        a_polys.push(a);
    }
    Ok((
        network,
        ParsedDetectionKey {
            network,
            b_polys,
            a_polys,
        },
    ))
}

pub struct UnifOmrDetector {
    pub network: u8,
    pub params: Arc<BfvParameters>,
}

enum SlotClue<'a> {
    Clue(&'a RlweCiphertext),
    Impertinent,
}

impl UnifOmrDetector {
    pub fn new(network: u8) -> Result<Self, OmrError> {
        Ok(Self {
            network,
            params: bfv_params()?,
        })
    }

    pub fn scheme(&self) -> &'static str {
        UNIFOMR_SCHEME_NAME
    }

    /// Precompute BFV-NTT clue matrices once for a whole window (shared across detection keys).
    pub fn prepare_window(
        &self,
        messages: &[RlweCiphertext],
    ) -> Result<PreparedClueWindow, OmrError> {
        if messages.len() > MAX_OMR_MESSAGES {
            return Err(format!(
                "message count {} exceeds MAX_OMR_MESSAGES ({MAX_OMR_MESSAGES})",
                messages.len()
            )
            .into());
        }
        for (idx, ct) in messages.iter().enumerate() {
            if ct.a.len() != CLUE_N || ct.b.len() != CLUE_ELL {
                return Err(format!(
                    "message {idx} has invalid RLWE ciphertext dimensions (a={}, b={}), expected ({CLUE_N}, {CLUE_ELL})",
                    ct.a.len(),
                    ct.b.len()
                )
                .into());
            }
        }
        let degree = self.params.degree();
        let ctx0 = self
            .params
            .context_at_level(0)
            .map_err(|e| format!("prepare_window context: {e:?}"))?;
        let chunk_slices: Vec<&[RlweCiphertext]> = messages.chunks(degree).collect();
        let chunks: Result<Vec<PreparedClueChunk>, OmrError> = chunk_slices
            .par_iter()
            .map(|chunk| Self::prepare_chunk(&self.params, ctx0, chunk, degree))
            .collect();
        Ok(PreparedClueWindow {
            chunks: chunks?,
            message_count: messages.len(),
        })
    }

    fn prepare_chunk(
        params: &Arc<BfvParameters>,
        ctx0: &Arc<Context>,
        chunk: &[RlweCiphertext],
        degree: usize,
    ) -> Result<PreparedClueChunk, OmrError> {
        let slots: Vec<SlotClue<'_>> = (0..degree)
            .map(|i| match chunk.get(i) {
                Some(ct) => SlotClue::Clue(ct),
                None => SlotClue::Impertinent,
            })
            .collect();

        let mut a_polys_ntt = Vec::with_capacity(CLUE_ELL);
        let mut b_pts = Vec::with_capacity(CLUE_ELL);

        for bit in 0..CLUE_ELL {
            let polys_res: Result<Vec<Poly>, OmrError> = (0..CLUE_N)
                .into_par_iter()
                .map(|j| {
                    let mut coeffs_i64 = vec![0i64; degree];
                    for (i, clue) in slots.iter().enumerate() {
                        if let SlotClue::Clue(ct) = clue {
                            let raw = if j <= bit {
                                ct.a[bit - j] % CLUE_Q
                            } else {
                                let v = ct.a[CLUE_N + bit - j] % CLUE_Q;
                                (CLUE_Q - v) % CLUE_Q
                            };
                            // Center in [-q/2, q/2] so BFV scalar-product noise stays minimal.
                            coeffs_i64[i] = center_u64_to_i64(raw, CLUE_Q);
                        }
                    }
                    let mut p = Poly::try_convert_from(
                        coeffs_i64.as_slice(),
                        ctx0,
                        true,
                        Representation::PowerBasis,
                    )
                    .map_err(|e| format!("prepare clue poly: {e:?}"))?;
                    p.change_representation(Representation::Ntt);
                    Ok(p)
                })
                .collect();
            a_polys_ntt.push(polys_res?);

            let mut b_vals = vec![0u64; degree];
            for (i, clue) in slots.iter().enumerate() {
                b_vals[i] = match clue {
                    SlotClue::Clue(ct) => ct.b[bit] % CLUE_Q,
                    SlotClue::Impertinent => CLUE_Q / 2,
                };
            }
            let b_pt = Plaintext::try_encode(&b_vals, Encoding::poly(), params)
                .map_err(|e| format!("encode clue b poly: {e:?}"))?;
            b_pts.push(b_pt);
        }

        Ok(PreparedClueChunk { a_polys_ntt, b_pts })
    }

    /// Evaluate a parsed detection key over a cached prepared clue window.
    pub fn evaluate_prepared(
        &self,
        parsed_key: &ParsedDetectionKey,
        prepared: &PreparedClueWindow,
    ) -> Result<Vec<u8>, OmrError> {
        if parsed_key.network != self.network {
            return Err(format!(
                "detection key network {:#04x} does not match detector network {:#04x}",
                parsed_key.network, self.network
            )
            .into());
        }
        if parsed_key.b_polys.len() != CLUE_N || parsed_key.a_polys.len() != CLUE_N {
            return Err(format!("expected {CLUE_N} detection-key polynomials").into());
        }

        let degree = self.params.degree();
        let q0 = self.params.moduli()[0];
        let chunk_count = prepared.chunks.len();

        let encoded_chunks: Result<Vec<Vec<u8>>, OmrError> = prepared
            .chunks
            .par_iter()
            .map(|chunk| {
                let mut local_bytes = Vec::with_capacity(CLUE_ELL * 2 * (degree * 20).div_ceil(8));
                for bit in 0..CLUE_ELL {
                    let c0 = dot_product(parsed_key.b_polys.iter(), chunk.a_polys_ntt[bit].iter())
                        .map_err(|e| format!("BFV c0 dot_product: {e:?}"))?;
                    let c1 = dot_product(parsed_key.a_polys.iter(), chunk.a_polys_ntt[bit].iter())
                        .map_err(|e| format!("BFV c1 dot_product: {e:?}"))?;
                    let acc = Ciphertext::new(vec![c0, c1], &self.params)
                        .map_err(|e| format!("build acc ciphertext: {e:?}"))?;
                    let mut out_ct = &chunk.b_pts[bit] - &acc;

                    out_ct[0].change_representation(Representation::PowerBasis);
                    out_ct[1].change_representation(Representation::PowerBasis);

                    let c0_view = out_ct[0].coefficients();
                    let c0_row = c0_view.row(0);
                    let c0_slice = c0_row
                        .to_slice()
                        .ok_or_else(|| "non-contiguous out c0".to_string())?;
                    let c1_view = out_ct[1].coefficients();
                    let c1_row = c1_view.row(0);
                    let c1_slice = c1_row
                        .to_slice()
                        .ok_or_else(|| "non-contiguous out c1".to_string())?;

                    let c0_sw = mod_switch_q0_to_q(c0_slice, q0);
                    let c1_sw = mod_switch_q0_to_q(c1_slice, q0);
                    pack_20bit(&c0_sw, &mut local_bytes);
                    pack_20bit(&c1_sw, &mut local_bytes);
                }
                Ok(local_bytes)
            })
            .collect();

        let chunks_bytes = encoded_chunks?;
        let body_len: usize = chunks_bytes.iter().map(|c| c.len()).sum();
        let mut digest = Vec::with_capacity(5 + body_len);
        digest.push(DIGEST_FORMAT_VERSION);
        digest.extend_from_slice(&(chunk_count as u32).to_le_bytes());
        for c in chunks_bytes {
            digest.extend_from_slice(&c);
        }
        Ok(digest)
    }

    pub fn evaluate(
        &self,
        detection_key: &[u8],
        block_notes: &[(u32, Vec<ClueNote>)],
    ) -> Result<Vec<u8>, OmrError> {
        let (messages, _slot_heights) = flatten_messages(block_notes);
        self.encode_messages(detection_key, &messages)
    }

    pub fn encode_messages(
        &self,
        detection_key: &[u8],
        messages: &[RlweCiphertext],
    ) -> Result<Vec<u8>, OmrError> {
        let (_, parsed) = parse_detection_key(detection_key, &self.params)?;
        let prepared = self.prepare_window(messages)?;
        self.evaluate_prepared(&parsed, &prepared)
    }
}

pub fn evaluate_padded(
    detector: &UnifOmrDetector,
    detection_key: &[u8],
    block_notes: &[(u32, Vec<ClueNote>)],
) -> Result<Vec<u8>, String> {
    let start = Instant::now();
    let out = detector.evaluate(detection_key, block_notes)?;
    let elapsed = start.elapsed();
    if elapsed < MIN_RESPONSE_TIME {
        std::thread::sleep(MIN_RESPONSE_TIME - elapsed);
    }
    Ok(out)
}

pub fn encode_messages_padded(
    detector: &UnifOmrDetector,
    detection_key: &[u8],
    messages: &[RlweCiphertext],
) -> Result<Vec<u8>, String> {
    let start = Instant::now();
    let out = detector.encode_messages(detection_key, messages)?;
    let elapsed = start.elapsed();
    if elapsed < MIN_RESPONSE_TIME {
        std::thread::sleep(MIN_RESPONSE_TIME - elapsed);
    }
    Ok(out)
}

/// [`flatten_messages`] that also keeps each kept message's companion value
/// (e.g. its Round-2 PIR entry), in the same slot order.
pub fn flatten_messages_with<P: Clone>(
    block_notes: &[(u32, Vec<(ClueNote, P)>)],
) -> (Vec<RlweCiphertext>, Vec<u32>, Vec<P>) {
    let mut messages = Vec::new();
    let mut slot_heights = Vec::new();
    let mut extras = Vec::new();
    for (h, notes) in block_notes {
        for (note, extra) in notes {
            if note.omr_clue.is_empty() {
                continue;
            }
            if let Ok(ct) = crate::clue::parse_and_validate_clue(&note.omr_clue) {
                messages.push(ct);
                slot_heights.push(*h);
                extras.push(extra.clone());
            }
        }
    }
    (messages, slot_heights, extras)
}

pub fn flatten_messages(block_notes: &[(u32, Vec<ClueNote>)]) -> (Vec<RlweCiphertext>, Vec<u32>) {
    let mut messages = Vec::new();
    let mut slot_heights = Vec::new();
    for (h, notes) in block_notes {
        for note in notes {
            if note.omr_clue.is_empty() {
                continue;
            }
            if validate_unifomr_clue(&note.omr_clue).is_ok() {
                if let Ok(ct) = deserialize_clue(&note.omr_clue) {
                    messages.push(ct);
                    slot_heights.push(*h);
                }
            }
        }
    }
    (messages, slot_heights)
}

pub fn cap_messages_to_whole_heights(
    messages: &mut Vec<RlweCiphertext>,
    slot_heights: &mut Vec<u32>,
) -> Result<bool, OmrError> {
    if messages.len() != slot_heights.len() {
        return Err(format!(
            "messages length {} != slot_heights length {}",
            messages.len(),
            slot_heights.len()
        )
        .into());
    }
    if messages.len() <= MAX_OMR_MESSAGES {
        return Ok(false);
    }
    let boundary_h = slot_heights[MAX_OMR_MESSAGES - 1];
    let mut cut = MAX_OMR_MESSAGES;
    if slot_heights[MAX_OMR_MESSAGES] == boundary_h {
        while cut > 0 && slot_heights[cut - 1] == boundary_h {
            cut -= 1;
        }
        if cut == 0 {
            return Err(format!(
                "single height {boundary_h} exceeds MAX_OMR_MESSAGES ({MAX_OMR_MESSAGES})"
            )
            .into());
        }
    }
    debug_assert!(cut <= MAX_OMR_MESSAGES);
    messages.truncate(cut);
    slot_heights.truncate(cut);
    Ok(true)
}

pub fn pack_slot_heights(slot_heights: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(slot_heights.len() * 4);
    for h in slot_heights {
        out.extend_from_slice(&h.to_le_bytes());
    }
    out
}

pub fn unpack_slot_heights(bytes: &[u8]) -> Result<Vec<u32>, String> {
    if !bytes.len().is_multiple_of(4) {
        return Err(format!(
            "slot_heights length {} not a multiple of 4",
            bytes.len()
        ));
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect())
}

pub fn validate_slot_heights(
    slot_heights: &[u32],
    padded_start: u32,
    padded_end: u32,
) -> Result<(), String> {
    if slot_heights.len() > MAX_OMR_MESSAGES {
        return Err(format!(
            "slot_heights length {} exceeds DoS bound",
            slot_heights.len()
        ));
    }
    if slot_heights.windows(2).any(|w| w[1] < w[0]) {
        return Err("slot_heights not non-decreasing".into());
    }
    if let (Some(&lo), Some(&hi)) = (slot_heights.first(), slot_heights.last()) {
        if lo < padded_start || hi > padded_end {
            return Err(format!(
                "slot_heights [{lo}, {hi}] outside requested [{padded_start}, {padded_end}]"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clue::{
        clue_keypair_for_address, sample_gaussian_sigma_half, serialize_clue, serialize_public_key,
        RlwePublicKey,
    };
    use crate::params::{CLUE_H, CLUE_VERSION};
    use fhe::bfv::PublicKey;

    #[test]
    fn test_ntt_matches_schoolbook_mul() {
        let mut r = StdRng::seed_from_u64(12345);
        let a_1024: Vec<u64> = (0..CLUE_N).map(|_| r.next_u64() % CLUE_Q).collect();
        let s_1024 = sample_sparse_ternary(CLUE_N, CLUE_H, &mut r);
        let got = crate::ntt::ntt_1024().mul_mod_signed(&a_1024, &s_1024);

        let mut want = vec![0i128; CLUE_N];
        for i in 0..CLUE_N {
            for j in 0..CLUE_N {
                if s_1024[j] == 0 {
                    continue;
                }
                let t = (a_1024[i] as i128) * (s_1024[j] as i128);
                if i + j < CLUE_N {
                    want[i + j] += t;
                } else {
                    want[i + j - CLUE_N] -= t;
                }
            }
        }
        let want_u64: Vec<u64> = want
            .into_iter()
            .map(|x| x.rem_euclid(CLUE_Q as i128) as u64)
            .collect();
        assert_eq!(got, want_u64);
    }

    #[test]
    fn test_rlwe_encrypt_zeros_decrypts_small_error() {
        let mut r = StdRng::seed_from_u64(7);
        let sk = RlweSecretKey::random(&mut r);
        let pk = RlwePublicKey::from_secret(&sk, &mut r);
        let ct = pk.encrypt_zeros(&mut r);
        assert_eq!(ct.b.len(), CLUE_ELL);
        let err = sk.decrypt_error(&ct);
        assert_eq!(err.len(), CLUE_ELL);
        let max_abs = err.iter().map(|e| e.unsigned_abs()).max().unwrap();
        assert!(max_abs < R_PRIME, "max err {max_abs} >= {R_PRIME}");
    }

    #[test]
    fn test_clue_wire_roundtrip() {
        let mut r = StdRng::seed_from_u64(9);
        let sk = RlweSecretKey::random(&mut r);
        let pk = RlwePublicKey::from_secret(&sk, &mut r);
        let ct = pk.encrypt_zeros(&mut r);
        let bytes = serialize_clue(&ct);
        assert_eq!(bytes.len(), crate::clue::CLUE_WIRE_LEN);
        assert_eq!(bytes.len(), 2_573);
        validate_unifomr_clue(&bytes).unwrap();
        let ct2 = deserialize_clue(&bytes).unwrap();
        assert_eq!(ct.a, ct2.a);
        assert_eq!(ct.b, ct2.b);
    }

    #[test]
    fn test_poison_clue_rejected() {
        let mut bad = vec![0u8; 100];
        bad[0] = CLUE_VERSION;
        bad[1] = SCHEME_UNIFOMR;
        assert!(validate_unifomr_clue(&bad).is_err());
    }

    #[test]
    fn test_unifomr_e2e_partial_decrypt_match() {
        let wallet = [0x42u8; 32];
        let client = UnifOmrClient::from_wallet(&wallet, 0x01).unwrap();
        let (_, pk) = clue_keypair_from_wallet(&wallet, 0x01).unwrap();
        let mut r = rng();
        let clue = serialize_clue(&pk.encrypt_zeros(&mut r));
        let det_key = client.build_detection_key(0x01).unwrap();
        assert_eq!(det_key.len(), 31_490_055);
        let detector = UnifOmrDetector::new(0x01).unwrap();
        assert_eq!(detector.scheme(), "unifomr-v2");
        let notes = vec![(100u32, vec![ClueNote { omr_clue: clue }])];
        let digest = detector.evaluate(&det_key, &notes).unwrap();
        assert_eq!(
            digest.len(),
            5 + CLUE_ELL * 2 * (BFV_DEGREE * 20).div_ceil(8)
        );
        assert_eq!(digest.len(), 40_965);
        let (_, slot_heights) = flatten_messages(&notes);
        let slots = client.decrypt_digest_slots(&digest).unwrap();
        let matches = UnifOmrClient::range_check_matches(&slots, &slot_heights).unwrap();
        assert_eq!(matches, vec![100]);
    }

    #[test]
    fn test_unifomr_multi_clue_and_no_false_positives() {
        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        let alice_client = UnifOmrClient::from_wallet(&alice, 0x01).unwrap();
        let (_, alice_pk) = clue_keypair_from_wallet(&alice, 0x01).unwrap();
        let (_, bob_pk) = clue_keypair_from_wallet(&bob, 0x01).unwrap();
        let mut r = rng();
        let mut notes = Vec::new();
        for h in 1u32..=32 {
            let mut day_notes = Vec::new();
            for _ in 0..3 {
                day_notes.push(ClueNote {
                    omr_clue: serialize_clue(&bob_pk.encrypt_zeros(&mut r)),
                });
            }
            if h == 7 || h == 23 {
                day_notes.push(ClueNote {
                    omr_clue: serialize_clue(&alice_pk.encrypt_zeros(&mut r)),
                });
            }
            notes.push((h, day_notes));
        }
        let det_key = alice_client.build_detection_key(0x01).unwrap();
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let (messages, slot_heights) = flatten_messages(&notes);
        let (_, parsed) = parse_detection_key(&det_key, &detector.params).unwrap();
        let prepared = detector.prepare_window(&messages).unwrap();
        let digest = detector.evaluate_prepared(&parsed, &prepared).unwrap();
        let matches = alice_client
            .decrypt_matching_heights(&digest, &slot_heights)
            .unwrap();
        assert_eq!(matches, vec![7, 23]);
    }

    #[test]
    fn test_unifomr_multichunk_5000_clues() {
        let alice = [0x51u8; 32];
        let bob = [0x52u8; 32];
        let alice_client = UnifOmrClient::from_wallet(&alice, 0x01).unwrap();
        let (_, alice_pk) = clue_keypair_from_wallet(&alice, 0x01).unwrap();
        let (_, bob_pk) = clue_keypair_from_wallet(&bob, 0x01).unwrap();
        let mut r = StdRng::seed_from_u64(0x987654);
        let sample_bob = serialize_clue(&bob_pk.encrypt_zeros(&mut r));
        let target_slots = [0usize, 4095, 4096, 4999];
        let mut notes = Vec::with_capacity(5000);
        for idx in 0..5000usize {
            let clue = if target_slots.contains(&idx) {
                serialize_clue(&alice_pk.encrypt_zeros(&mut r))
            } else {
                sample_bob.clone()
            };
            notes.push((10_000 + idx as u32, vec![ClueNote { omr_clue: clue }]));
        }
        let det_key = alice_client.build_detection_key(0x01).unwrap();
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let (messages, slot_heights) = flatten_messages(&notes);
        let (_, parsed) = parse_detection_key(&det_key, &detector.params).unwrap();
        assert!(parsed.approx_bytes() > 60 * 1024 * 1024);
        let prepared = detector.prepare_window(&messages).unwrap();
        assert_eq!(prepared.chunk_count(), 2);
        let digest = detector.evaluate_prepared(&parsed, &prepared).unwrap();
        let matches = alice_client
            .decrypt_matching_heights(&digest, &slot_heights)
            .unwrap();
        assert_eq!(matches, vec![10_000, 14_095, 14_096, 14_999]);
    }

    #[test]
    fn test_gaussian_sampler_distribution() {
        let mut r = StdRng::seed_from_u64(0xC0FFEE);
        let n = 50_000usize;
        let mut zero_count = 0usize;
        for _ in 0..n {
            let v = sample_gaussian_sigma_half(&mut r);
            if v == 0 {
                zero_count += 1;
            }
            assert!(v.abs() <= 4);
        }
        let p0 = zero_count as f64 / n as f64;
        assert!((p0 - 0.7866).abs() < 0.01);
    }

    #[test]
    fn test_detection_key_rejects_bad_length_and_poison() {
        let params = bfv_params().unwrap();
        let mut bad = vec![DET_KEY_VERSION, 0x01, SCHEME_UNIFOMR];
        bad.extend_from_slice(&(CLUE_N as u16).to_le_bytes());
        bad.extend_from_slice(&(BFV_DEGREE as u16).to_le_bytes());
        bad.extend_from_slice(&[0xFFu8; 64]);
        assert!(parse_detection_key(&bad, &params).is_err());

        // Also test check_fresh_ciphertext rejects level-switched PIR ciphertexts.
        let pir_params = crate::params::pir_bfv_params().unwrap();
        let mut r = StdRng::seed_from_u64(5);
        let sk = SecretKey::random(&pir_params, &mut r);
        let pk = PublicKey::new(&sk, &mut r);
        let pt = Plaintext::try_encode(&[1u64], Encoding::simd(), &pir_params).unwrap();
        let mut switched: Ciphertext = <PublicKey as fhe_traits::FheEncrypter<
            Plaintext,
            Ciphertext,
        >>::try_encrypt(&pk, &pt, &mut r)
        .unwrap();
        switched.switch_to_level(1).unwrap();
        assert!(check_fresh_ciphertext(&switched, &pir_params)
            .unwrap_err()
            .contains("level"));
    }

    #[test]
    fn test_clue_pk_len_and_validate_slot_heights() {
        assert_eq!(crate::directory::clue_public_key_wire_len(), 2_596);
        assert!(validate_slot_heights(&[10, 10, 15, 20], 10, 20).is_ok());
        assert!(validate_slot_heights(&[12, 11], 10, 20).is_err());
        assert!(validate_slot_heights(&[9, 12], 10, 20).is_err());
        assert!(validate_slot_heights(&[12, 21], 10, 20).is_err());
    }

    #[test]
    fn test_cap_messages_to_whole_heights() {
        let n = MAX_OMR_MESSAGES + 10;
        let empty = RlweCiphertext {
            a: Vec::new(),
            b: Vec::new(),
        };
        let mut messages = vec![empty.clone(); n];
        let mut slot_heights = vec![1u32; MAX_OMR_MESSAGES - 5];
        slot_heights.extend(std::iter::repeat_n(2u32, 15));
        assert!(cap_messages_to_whole_heights(&mut messages, &mut slot_heights).unwrap());
        assert_eq!(slot_heights.len(), MAX_OMR_MESSAGES - 5);
        assert_eq!(messages.len(), MAX_OMR_MESSAGES - 5);

        // Exact boundary at MAX_OMR_MESSAGES keeps all of height 1 without dropping it.
        let mut exact_messages = vec![empty.clone(); MAX_OMR_MESSAGES + 3];
        let mut exact_heights = vec![1u32; MAX_OMR_MESSAGES];
        exact_heights.extend(std::iter::repeat_n(2u32, 3));
        assert!(cap_messages_to_whole_heights(&mut exact_messages, &mut exact_heights).unwrap());
        assert_eq!(exact_heights.len(), MAX_OMR_MESSAGES);
        assert_eq!(exact_messages.len(), MAX_OMR_MESSAGES);

        // Single height exceeding MAX_OMR_MESSAGES must return Err, never cut > cap.
        let mut single_messages = vec![empty.clone(); MAX_OMR_MESSAGES + 1];
        let mut single_heights = vec![7u32; MAX_OMR_MESSAGES + 1];
        let err =
            cap_messages_to_whole_heights(&mut single_messages, &mut single_heights).unwrap_err();
        assert!(err.0.contains("exceeds MAX_OMR_MESSAGES"), "{err}");

        // At or below cap returns Ok(false) untouched.
        let mut small_messages = vec![empty; 4];
        let mut small_heights = vec![1u32, 1, 2, 2];
        assert!(!cap_messages_to_whole_heights(&mut small_messages, &mut small_heights).unwrap());
        assert_eq!(small_messages.len(), 4);
    }

    #[test]
    fn test_prepare_window_rejects_oversize_and_bad_dimensions() {
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let valid_ct = RlweCiphertext {
            a: vec![0u64; CLUE_N],
            b: vec![0u64; CLUE_ELL],
        };

        // Oversize message count returns OmrError instead of panicking or OOMing.
        let oversize = vec![valid_ct.clone(); MAX_OMR_MESSAGES + 1];
        let err = detector.prepare_window(&oversize).err().unwrap();
        assert!(err.0.contains("MAX_OMR_MESSAGES"), "{err}");

        // Bad `a` dimension returns OmrError instead of index-out-of-bounds panic.
        let bad_a = vec![RlweCiphertext {
            a: vec![0u64; CLUE_N - 1],
            b: vec![0u64; CLUE_ELL],
        }];
        let err = detector.prepare_window(&bad_a).err().unwrap();
        assert!(err.0.contains("dimensions"), "{err}");

        // Bad `b` dimension returns OmrError instead of index-out-of-bounds panic.
        let bad_b = vec![RlweCiphertext {
            a: vec![0u64; CLUE_N],
            b: vec![0u64; CLUE_ELL - 1],
        }];
        let err = detector.prepare_window(&bad_b).err().unwrap();
        assert!(err.0.contains("dimensions"), "{err}");
    }

    #[test]
    fn test_per_address_clue_pk_distinct_and_detectable_by_single_client() {
        let wallet = [0x33u8; 32];
        let pay_a = [0x11u8; 32];
        let pay_b = [0x22u8; 32];
        let (sk_a, pk_a) = clue_keypair_for_address(&wallet, 0x01, &pay_a).unwrap();
        let (sk_b, pk_b) = clue_keypair_for_address(&wallet, 0x01, &pay_b).unwrap();
        let (_sk_main, pk_main) = clue_keypair_for_address(&wallet, 0x00, &pay_a).unwrap();

        assert_eq!(sk_a.coeffs(), sk_b.coeffs());
        assert_ne!(pk_a.a_seed, pk_b.a_seed);
        assert_ne!(pk_a.b, pk_b.b);
        assert_ne!(serialize_public_key(&pk_a), serialize_public_key(&pk_b));
        assert_ne!(serialize_public_key(&pk_a), serialize_public_key(&pk_main));

        let client = UnifOmrClient::from_wallet(&wallet, 0x01).unwrap();
        let det_key = client.build_detection_key(0x01).unwrap();
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let mut r = StdRng::seed_from_u64(0xCAFEBABE);
        let notes = vec![
            (
                10u32,
                vec![ClueNote {
                    omr_clue: serialize_clue(&pk_a.encrypt_zeros(&mut r)),
                }],
            ),
            (
                25u32,
                vec![ClueNote {
                    omr_clue: serialize_clue(&pk_b.encrypt_zeros(&mut r)),
                }],
            ),
        ];
        let (messages, slot_heights) = flatten_messages(&notes);
        let digest = detector.encode_messages(&det_key, &messages).unwrap();
        let matches = client
            .decrypt_matching_heights(&digest, &slot_heights)
            .unwrap();
        assert_eq!(matches, vec![10, 25]);
    }
}
