/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Batch PIR over BFV for UnifOMR Round 2 (ePrint 2026/910):
 *   - SealPIR-style striped SIMD selection (`D = 4096` slots/stripe)
 *   - Dedicated `[32, 28]` BFV parameters enabling level-1 ModSW responses (~32 KiB/stripe)
 *   - Seeded symmetric-key query encryption (~61 KiB/query)
 *   - Parse-once query reuse + Rayon-parallel limb evaluation
 */

use crate::detector::check_fresh_ciphertext;
use crate::params::{pir_bfv_params, SCHEME_UNIFOMR};
use fhe::bfv::{BfvParameters, Ciphertext, Encoding, Plaintext, PublicKey, SecretKey};
use fhe_traits::{
    DeserializeParametrized, FheDecoder, FheDecrypter, FheEncoder, FheEncrypter, Serialize,
};
use rand::rngs::StdRng;
use rand::{rng, SeedableRng};
use rayon::prelude::*;
use std::sync::Arc;

/// Domain separation for Round-2 PIR key material.
pub const UNIFOMR_PIR_DOMAIN: &[u8] = b"DarkFi-UnifOMR-PirKey-v1";

/// Hard cap on limbs fetched per height (65,534 byte max payload + 2B length limb).
pub const MAX_PIR_LIMBS: usize = 32_768;

/// Payload bytes per data limb; must stay below the BFV plaintext modulus.
pub const PIR_LIMB_BYTES: usize = 2;

/// Max stripes (must match server `MAX_PIR_STRIPES`).
pub const MAX_PIR_STRIPES: usize = 8;

/// Max compact-block bytes reassemblable via PIR (`MAX_PIR_LIMBS` includes length limb).
pub const MAX_PIR_PAYLOAD_BYTES: usize = (MAX_PIR_LIMBS - 1) * PIR_LIMB_BYTES;

/// Round a needed limb count up to the next power of two (min 8).
pub fn padded_limb_count(needed: usize) -> usize {
    let n = needed.clamp(8, MAX_PIR_LIMBS);
    n.next_power_of_two().min(MAX_PIR_LIMBS)
}

/// Derive PIR client seed from wallet secret (independent of detection key).
pub fn derive_pir_seed(wallet_secret: &[u8], network: u8) -> Result<[u8; 32], String> {
    if wallet_secret.len() < 32 {
        return Err("wallet secret too short".into());
    }
    let master: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        wallet_secret[..32]
            .try_into()
            .map_err(|_| "bad wallet secret")?,
    );
    let mut h = blake3::Hasher::new_keyed(&master);
    h.update(UNIFOMR_PIR_DOMAIN);
    h.update(b"-KeyGen");
    h.update(&[network]);
    h.update(&[SCHEME_UNIFOMR]);
    Ok(*h.finalize().as_bytes())
}

/// Number of SealPIR stripes for a height window.
pub fn sealpir_stripe_count(window_size: usize, degree: usize) -> usize {
    if window_size == 0 {
        return 1;
    }
    window_size.div_ceil(degree).max(1)
}

/// Total limb columns required for a length-prefixed payload (`length` = first limb).
pub fn pir_payload_limb_count(length_limb: u64) -> Option<usize> {
    let len = length_limb as usize;
    if len == 0 || len > MAX_PIR_PAYLOAD_BYTES {
        return None;
    }
    Some(1 + len.div_ceil(PIR_LIMB_BYTES))
}

/// Decode length-prefixed PIR limbs: `limbs[0] = byte_len`, then LE u16 data limbs.
pub fn decode_length_prefixed_limbs(limbs: &[u64]) -> Vec<u8> {
    let Some(need) = limbs.first().copied().and_then(pir_payload_limb_count) else {
        return Vec::new();
    };
    if limbs.len() < need {
        return Vec::new();
    }
    let len = limbs[0] as usize;
    limbs_to_bytes(&limbs[1..need], len)
}

/// Reconstruct per-index payloads from limb columns.
pub fn assemble_payloads(indices: &[usize], limb_cols: &[Vec<u64>]) -> Vec<Vec<u8>> {
    indices
        .iter()
        .map(|&idx| {
            let mut limbs = Vec::with_capacity(limb_cols.len());
            for col in limb_cols {
                limbs.push(col.get(idx).copied().unwrap_or(0));
            }
            decode_length_prefixed_limbs(&limbs)
        })
        .collect()
}

/// Pack compact-block bytes into length-prefixed limbs for PIR columns.
pub fn bytes_to_limbs(data: &[u8]) -> Vec<u64> {
    let mut out = Vec::with_capacity(1 + data.len().div_ceil(PIR_LIMB_BYTES));
    out.push(data.len() as u64);
    for chunk in data.chunks(PIR_LIMB_BYTES) {
        out.push(chunk_to_limb(chunk));
    }
    out
}

fn chunk_to_limb(chunk: &[u8]) -> u64 {
    let mut buf = [0u8; PIR_LIMB_BYTES];
    buf[..chunk.len()].copy_from_slice(chunk);
    u16::from_le_bytes(buf) as u64
}

pub fn limbs_to_bytes(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limbs.len() * PIR_LIMB_BYTES);
    for &limb in limbs {
        out.extend_from_slice(&(limb as u16).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Build one PIR db column: limb `limb_index` of each height's payload (0 if missing/short).
pub fn limb_column(payloads: &[Vec<u8>], limb_index: usize) -> Vec<u64> {
    payloads
        .iter()
        .map(|p| {
            let limbs = bytes_to_limbs(p);
            limbs.get(limb_index).copied().unwrap_or(0)
        })
        .collect()
}

/// Server-side batch / SealPIR evaluator.
pub struct BatchPirServer {
    params: Arc<BfvParameters>,
}

impl BatchPirServer {
    pub fn new(params: Arc<BfvParameters>) -> Self {
        Self { params }
    }

    pub fn with_unifomr_params() -> Result<Self, String> {
        Ok(Self::new(pir_bfv_params()?))
    }

    /// Deserialize and fresh-check stripe queries once so callers can reuse across all limbs.
    pub fn parse_queries(&self, queries: &[Vec<u8>]) -> Result<Vec<Ciphertext>, String> {
        if queries.is_empty() {
            return Err("empty PIR query set".into());
        }
        if queries.len() > MAX_PIR_STRIPES {
            return Err(format!(
                "PIR query has {} stripes (max {MAX_PIR_STRIPES})",
                queries.len()
            ));
        }
        queries
            .par_iter()
            .map(|q_bytes| {
                let query = Ciphertext::from_bytes(q_bytes, &self.params)
                    .map_err(|e| format!("PIR query deserialize: {e:?}"))?;
                check_fresh_ciphertext(&query, &self.params)
                    .map_err(|e| format!("PIR query: {e}"))?;
                Ok(query)
            })
            .collect()
    }

    /// Evaluate `Sum query_slots[i] * db[i]` and modulus-switch to level 1 (`[32]` bits).
    pub fn evaluate_limb(&self, query: &Ciphertext, db: &[u64]) -> Result<Ciphertext, String> {
        let degree = self.params.degree();
        let mut padded = db.to_vec();
        if padded.len() > degree {
            return Err(format!(
                "db length {} exceeds BFV degree {degree}",
                padded.len()
            ));
        }
        padded.resize(degree, 0);
        let pt = Plaintext::try_encode(&padded, Encoding::simd(), &self.params)
            .map_err(|e| format!("PIR db encode: {e:?}"))?;
        let mut ct = query * &pt;
        if ct.max_switchable_level() > 0 {
            ct.switch_to_level(ct.max_switchable_level())
                .map_err(|e| format!("PIR mod-switch: {e:?}"))?;
        }
        Ok(ct)
    }

    pub fn evaluate_limb_bytes(&self, query_bytes: &[u8], db: &[u64]) -> Result<Vec<u8>, String> {
        let query = Ciphertext::from_bytes(query_bytes, &self.params)
            .map_err(|e| format!("PIR query deserialize: {e:?}"))?;
        check_fresh_ciphertext(&query, &self.params).map_err(|e| format!("PIR query: {e}"))?;
        Ok(self.evaluate_limb(&query, db)?.to_bytes())
    }

    /// Evaluate all stripes for one limb from pre-parsed queries.
    pub fn evaluate_parsed_stripes(
        &self,
        parsed_queries: &[Ciphertext],
        db: &[u64],
        window_size: usize,
    ) -> Result<Vec<Vec<u8>>, String> {
        let degree = self.params.degree();
        let stripes = sealpir_stripe_count(window_size, degree);
        if stripes > MAX_PIR_STRIPES {
            return Err(format!(
                "window {window_size} needs {stripes} stripes (max {MAX_PIR_STRIPES})"
            ));
        }
        if parsed_queries.len() != stripes {
            return Err(format!(
                "expected {stripes} stripe queries, got {}",
                parsed_queries.len()
            ));
        }
        parsed_queries
            .iter()
            .enumerate()
            .map(|(s, q)| {
                let start = s * degree;
                if start >= window_size {
                    return Ok(self.evaluate_limb(q, &vec![0u64; degree])?.to_bytes());
                }
                let end = (start + degree).min(window_size).min(db.len());
                let mut stripe_db = db.get(start..end).unwrap_or(&[]).to_vec();
                stripe_db.resize(degree, 0);
                Ok(self.evaluate_limb(q, &stripe_db)?.to_bytes())
            })
            .collect()
    }

    /// Evaluate a batch of limbs in parallel against pre-parsed stripe queries.
    pub fn evaluate_parsed_limb_range(
        &self,
        parsed_queries: &[Ciphertext],
        limb_dbs: &[Vec<u64>],
        window_size: usize,
    ) -> Result<Vec<Vec<Vec<u8>>>, String> {
        if limb_dbs.len() > MAX_PIR_LIMBS {
            return Err(format!(
                "PIR limb count {} exceeds max {MAX_PIR_LIMBS}",
                limb_dbs.len()
            ));
        }
        let degree = self.params.degree();
        let stripes = sealpir_stripe_count(window_size, degree);
        if stripes > MAX_PIR_STRIPES {
            return Err(format!(
                "window {window_size} needs {stripes} stripes (max {MAX_PIR_STRIPES})"
            ));
        }
        if parsed_queries.len() != stripes {
            return Err(format!(
                "expected {stripes} stripe queries, got {}",
                parsed_queries.len()
            ));
        }
        limb_dbs
            .par_iter()
            .map(|db| self.evaluate_parsed_stripes(parsed_queries, db, window_size))
            .collect()
    }

    /// SealPIR-style striped evaluation: one query/response per stripe.
    pub fn evaluate_sealpir_stripes(
        &self,
        queries: &[Vec<u8>],
        db: &[u64],
        window_size: usize,
    ) -> Result<Vec<Vec<u8>>, String> {
        let parsed = self.parse_queries(queries)?;
        self.evaluate_parsed_stripes(&parsed, db, window_size)
    }
}

/// Client-side batch PIR helper (shared by blackhawk / moonshine / mobile FFI).
pub struct BatchPirClient {
    pub secret_key: SecretKey,
    pub public_key: PublicKey,
    pub params: Arc<BfvParameters>,
}

impl BatchPirClient {
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, String> {
        let mut r = StdRng::from_seed(seed);
        let params = pir_bfv_params()?;
        let secret_key = SecretKey::random(&params, &mut r);
        let public_key = PublicKey::new(&secret_key, &mut r);
        Ok(Self {
            secret_key,
            public_key,
            params,
        })
    }

    pub fn from_wallet(wallet_secret: &[u8], network: u8) -> Result<Self, String> {
        let seed = zeroize::Zeroizing::new(derive_pir_seed(wallet_secret, network)?);
        Self::from_seed(*seed)
    }

    fn encrypt_selection(&self, selection: &[u64]) -> Result<Vec<u8>, String> {
        let pt = Plaintext::try_encode(selection, Encoding::simd(), &self.params)
            .map_err(|e| format!("PIR query encode: {e:?}"))?;
        let mut r = rng();
        // Symmetric-key encryption embeds seed for c_1, halving uploaded query bytes.
        let ct: Ciphertext = self
            .secret_key
            .try_encrypt(&pt, &mut r)
            .map_err(|e| format!("PIR query encrypt: {e:?}"))?;
        Ok(ct.to_bytes())
    }

    /// SealPIR-style queries: one CT per stripe covering `window_size`.
    pub fn generate_sealpir_queries(
        &self,
        indices: &[usize],
        window_size: usize,
    ) -> Result<Vec<Vec<u8>>, String> {
        if indices.is_empty() {
            return Err("empty PIR index set".into());
        }
        let degree = self.params.degree();
        let stripes = sealpir_stripe_count(window_size, degree);
        if stripes > MAX_PIR_STRIPES {
            return Err(format!(
                "window {window_size} needs {stripes} stripes (max {MAX_PIR_STRIPES})"
            ));
        }
        for &idx in indices {
            if idx >= window_size {
                return Err(format!("index {idx} out of window {window_size}"));
            }
        }

        (0..stripes)
            .into_par_iter()
            .map(|s| {
                let mut selection = vec![0u64; degree];
                for &idx in indices {
                    if idx / degree == s {
                        selection[idx % degree] = 1;
                    }
                }
                self.encrypt_selection(&selection)
            })
            .collect()
    }

    /// Minimal all-zero SealPIR query covering `window_size` (strict OMR empty-match cover).
    ///
    /// Produces valid fresh level-0 BFV ciphertexts with identical stripe count and wire size
    /// to `generate_sealpir_queries`, allowing strict OMR clients to issue a Round-2 PIR RPC
    /// even when no heights matched in the window.
    pub fn generate_dummy_sealpir_queries(
        &self,
        window_size: usize,
    ) -> Result<Vec<Vec<u8>>, String> {
        let degree = self.params.degree();
        let stripes = sealpir_stripe_count(window_size, degree);
        if stripes > MAX_PIR_STRIPES {
            return Err(format!(
                "window {window_size} needs {stripes} stripes (max {MAX_PIR_STRIPES})"
            ));
        }
        (0..stripes)
            .into_par_iter()
            .map(|_| {
                let selection = vec![0u64; degree];
                self.encrypt_selection(&selection)
            })
            .collect()
    }

    /// Single-stripe one-hot query (window <= degree).
    pub fn generate_query(&self, index: usize, window_size: usize) -> Result<Vec<u8>, String> {
        Ok(self
            .generate_sealpir_queries(&[index], window_size)?
            .remove(0))
    }

    /// Multi-hot query within one stripe (window <= degree).
    pub fn generate_batch_query(
        &self,
        indices: &[usize],
        window_size: usize,
    ) -> Result<Vec<u8>, String> {
        let mut q = self.generate_sealpir_queries(indices, window_size)?;
        if q.len() != 1 {
            return Err(format!(
                "window {window_size} spans {} stripes; use generate_sealpir_queries",
                q.len()
            ));
        }
        Ok(q.remove(0))
    }

    pub fn decrypt_response(&self, response: &[u8]) -> Result<Vec<u64>, String> {
        let ct = Ciphertext::from_bytes(response, &self.params)
            .map_err(|e| format!("PIR response: {e:?}"))?;
        let pt = self
            .secret_key
            .try_decrypt(&ct)
            .map_err(|e| format!("PIR decrypt: {e:?}"))?;
        Vec::<u64>::try_decode(&pt, Encoding::simd()).map_err(|e| format!("PIR decode: {e:?}"))
    }

    /// Decrypt SealPIR stripe responses into a flat `window_size` limb vector.
    pub fn decrypt_sealpir_stripes(
        &self,
        responses: &[Vec<u8>],
        window_size: usize,
    ) -> Result<Vec<u64>, String> {
        let degree = self.params.degree();
        let stripes = sealpir_stripe_count(window_size, degree);
        if responses.len() != stripes {
            return Err(format!(
                "expected {stripes} stripe responses, got {}",
                responses.len()
            ));
        }
        let mut out = vec![0u64; window_size];
        for (s, resp) in responses.iter().enumerate() {
            let slots = self.decrypt_response(resp)?;
            let base = s * degree;
            for i in 0..degree {
                let g = base + i;
                if g >= window_size {
                    break;
                }
                out[g] = slots.get(i).copied().unwrap_or(0);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    #[test]
    fn test_batch_pir_single_select_and_modsw_sizes() {
        let client = BatchPirClient::from_seed([9u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let mut db = vec![0u64; 100];
        for (i, slot) in db.iter_mut().enumerate() {
            *slot = 1000 + i as u64;
        }
        let qs = client.generate_sealpir_queries(&[42], 100).unwrap();
        assert_eq!(qs.len(), 1);
        assert!(qs[0].len() < 75_000, "seeded query len {}", qs[0].len());
        let resp = server.evaluate_sealpir_stripes(&qs, &db, 100).unwrap();
        assert!(resp[0].len() < 40_000, "modsw resp len {}", resp[0].len());
        let slots = client.decrypt_sealpir_stripes(&resp, 100).unwrap();
        assert_eq!(slots[42], 1042);
        assert_eq!(slots[0], 0);
    }

    #[test]
    fn test_batch_pir_max_16bit_limbs_worst_case() {
        let client = BatchPirClient::from_seed([11u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let db = vec![0xFFFFu64; 4096];
        let qs = client.generate_sealpir_queries(&[7, 4095], 4096).unwrap();
        let resp = server.evaluate_sealpir_stripes(&qs, &db, 4096).unwrap();
        let slots = client.decrypt_sealpir_stripes(&resp, 4096).unwrap();
        assert_eq!(slots[7], 0xFFFF);
        assert_eq!(slots[4095], 0xFFFF);
        assert_eq!(slots[0], 0);
    }

    #[test]
    fn test_sealpir_cross_stripe() {
        let client = BatchPirClient::from_seed([3u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let degree = client.params.degree();
        let window = degree + 50;
        let mut db = vec![0u64; window];
        for (i, slot) in db.iter_mut().enumerate() {
            *slot = 7_000 + i as u64;
        }
        let target = degree + 17;
        let qs = client.generate_sealpir_queries(&[target], window).unwrap();
        assert_eq!(qs.len(), 2);
        let resp = server.evaluate_sealpir_stripes(&qs, &db, window).unwrap();
        let slots = client.decrypt_sealpir_stripes(&resp, window).unwrap();
        assert_eq!(slots[target], 7_000 + target as u64);
        assert_eq!(slots[0], 0);
    }

    #[test]
    fn test_limb_roundtrip() {
        let data = b"hello compact block payload";
        let limbs = bytes_to_limbs(data);
        assert_eq!(limbs[0], data.len() as u64);
        let back = decode_length_prefixed_limbs(&limbs);
        assert_eq!(back, data);
    }

    #[test]
    fn test_limb_roundtrip_trailing_zeros() {
        let mut data = b"compact".to_vec();
        data.extend_from_slice(&[0u8; 5]);
        let limbs = bytes_to_limbs(&data);
        let cols: Vec<Vec<u64>> = (0..limbs.len()).map(|i| vec![limbs[i]]).collect();
        let got = assemble_payloads(&[0], &cols);
        assert_eq!(got[0], data);
    }

    #[test]
    fn test_limbs_below_plaintext_modulus() {
        let mut data = vec![0u8; 8192];
        rng().fill_bytes(&mut data);
        data[..64].fill(0xFF);
        let limbs = bytes_to_limbs(&data);
        assert_eq!(limbs.len(), 1 + data.len().div_ceil(PIR_LIMB_BYTES));
        assert!(limbs.iter().all(|&l| l < crate::params::CLUE_Q));
        assert_eq!(limbs_to_bytes(&limbs[1..], data.len()), data);
    }

    #[test]
    fn test_payload_limit() {
        assert_eq!(MAX_PIR_PAYLOAD_BYTES, 65_534);
        assert_eq!(pir_payload_limb_count(0), None);
        assert_eq!(pir_payload_limb_count(1), Some(2));
        assert_eq!(pir_payload_limb_count(3), Some(3));
        assert_eq!(pir_payload_limb_count(65_534), Some(MAX_PIR_LIMBS));
        assert_eq!(pir_payload_limb_count(65_535), None);
    }

    #[test]
    fn test_bfv_payload_roundtrip_and_parsed_batch() {
        let client = BatchPirClient::from_seed([5u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let mut target = vec![0xFFu8; 10_001];
        for (i, b) in target.iter_mut().enumerate().skip(1000) {
            *b = (i * 131 % 256) as u8;
        }
        let payloads = vec![vec![0xAAu8; 500], target.clone(), b"x".to_vec()];
        let window = payloads.len();
        let n_limbs = bytes_to_limbs(&target).len();
        let qs = client.generate_sealpir_queries(&[1], window).unwrap();
        let parsed = server.parse_queries(&qs).unwrap();
        let limb_dbs: Vec<Vec<u64>> = (0..n_limbs).map(|i| limb_column(&payloads, i)).collect();
        let resps = server
            .evaluate_parsed_limb_range(&parsed, &limb_dbs, window)
            .unwrap();
        let limb_cols: Vec<Vec<u64>> = resps
            .iter()
            .map(|r| client.decrypt_sealpir_stripes(r, window).unwrap())
            .collect();
        let got = assemble_payloads(&[1], &limb_cols);
        assert_eq!(got[0], target);
    }

    #[test]
    fn test_server_enforces_max_stripes_and_limbs() {
        let client = BatchPirClient::from_seed([13u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();

        assert!(server.parse_queries(&[]).is_err());

        let too_many_queries = vec![vec![0u8; 4]; MAX_PIR_STRIPES + 1];
        let err = server.parse_queries(&too_many_queries).unwrap_err();
        assert!(
            err.contains("MAX_PIR_STRIPES") || err.contains("stripes"),
            "{err}"
        );

        let qs = client.generate_sealpir_queries(&[0], 10).unwrap();
        let parsed = server.parse_queries(&qs).unwrap();

        let oversize_window = client.params.degree() * (MAX_PIR_STRIPES + 1);
        let err = server
            .evaluate_parsed_stripes(&parsed, &[0u64; 10], oversize_window)
            .unwrap_err();
        assert!(err.contains("stripes"), "{err}");

        let too_many_limbs = vec![Vec::new(); MAX_PIR_LIMBS + 1];
        let err = server
            .evaluate_parsed_limb_range(&parsed, &too_many_limbs, 10)
            .unwrap_err();
        assert!(err.contains("limb count"), "{err}");
    }

    #[test]
    fn test_dummy_sealpir_queries_roundtrip_zeros() {
        let client = BatchPirClient::from_seed([17u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let db = vec![42u64; 64];
        let qs = client.generate_dummy_sealpir_queries(64).unwrap();
        assert_eq!(qs.len(), 1);
        let resp = server.evaluate_sealpir_stripes(&qs, &db, 64).unwrap();
        let slots = client.decrypt_sealpir_stripes(&resp, 64).unwrap();
        assert!(slots.iter().all(|&v| v == 0));
    }
}
