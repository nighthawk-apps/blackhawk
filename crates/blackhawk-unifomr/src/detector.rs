use crate::clue::{
    clue_keypair_from_wallet, derive_det_seed, deserialize_clue, validate_unifomr_clue,
    RlweCiphertext, RlweSecretKey,
};
use crate::params::{
    bfv_params, read_u16_le, read_u32_le, ClueNote, OmrError, CLUE_N, CLUE_PLAINTEXT_BITS,
    DIGEST_FORMAT_VERSION, MAX_OMR_MESSAGES, R_PRIME, SCHEME_UNIFOMR,
};
use fhe::bfv::{BfvParameters, Ciphertext, Encoding, Plaintext, PublicKey, SecretKey};
use fhe_traits::{
    DeserializeParametrized, FheDecoder, FheDecrypter, FheEncoder, FheEncrypter, Serialize,
};
use rand::rngs::StdRng;
use rand::{rng, SeedableRng};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIN_RESPONSE_TIME: Duration = Duration::from_millis(100);

pub struct UnifOmrClient {
    pub det_sk: SecretKey,
    pub det_pk: PublicKey,
    pub clue_sk: RlweSecretKey,
    pub params: Arc<BfvParameters>,
}

impl UnifOmrClient {
    pub fn from_wallet(wallet_secret: &[u8], network: u8) -> Result<Self, String> {
        let (clue_sk, _) = clue_keypair_from_wallet(wallet_secret, network)?;
        let det_seed = zeroize::Zeroizing::new(derive_det_seed(wallet_secret, network)?);
        let mut r = StdRng::from_seed(*det_seed);
        let params = bfv_params()?;
        let det_sk = SecretKey::random(&params, &mut r);
        let det_pk = PublicKey::new(&det_sk, &mut r);
        Ok(Self {
            det_sk,
            det_pk,
            clue_sk,
            params,
        })
    }

    pub fn build_detection_key(&self, network: u8) -> Result<Vec<u8>, String> {
        let mut r = rng();
        let t = self.params.plaintext();
        let degree = self.params.degree();
        let mut out = Vec::new();
        out.push(0x02);
        out.push(network);
        out.push(SCHEME_UNIFOMR);
        out.extend_from_slice(&(CLUE_N as u16).to_le_bytes());

        for &coeff in self.clue_sk.coeffs() {
            let v = if coeff < 0 {
                t - ((-coeff) as u64 % t)
            } else {
                coeff as u64 % t
            };
            let slots = vec![v; degree];
            let pt = Plaintext::try_encode(&slots, Encoding::simd(), &self.params)
                .map_err(|e| format!("encode sk coeff: {e:?}"))?;
            let ct = self
                .det_pk
                .try_encrypt(&pt, &mut r)
                .map_err(|e| format!("encrypt sk coeff: {e:?}"))?;
            let bytes = ct.to_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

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
        let mut off = 5usize;
        let degree = self.params.degree();
        let t = self.params.plaintext();
        let max_chunks = MAX_OMR_MESSAGES.div_ceil(degree);
        if chunk_count > max_chunks {
            return Err(format!(
                "digest chunk_count {chunk_count} exceeds max {max_chunks}"
            ));
        }
        let min_chunk_bytes = CLUE_PLAINTEXT_BITS * 4;
        if chunk_count.saturating_mul(min_chunk_bytes) > digest.len() - off {
            return Err(format!(
                "digest chunk_count {chunk_count} exceeds remaining {} bytes",
                digest.len() - off
            ));
        }

        let in_range = |raw: u64| -> bool {
            let centered = if raw > t / 2 {
                (t as i64) - (raw as i64)
            } else {
                raw as i64
            };
            centered.unsigned_abs() <= R_PRIME
        };

        let mut flags = Vec::with_capacity(chunk_count.saturating_mul(degree));
        for _ in 0..chunk_count {
            let mut bits: Vec<Vec<u64>> = Vec::with_capacity(CLUE_PLAINTEXT_BITS);
            for _ in 0..CLUE_PLAINTEXT_BITS {
                if off.checked_add(4).is_none_or(|e| e > digest.len()) {
                    return Err("truncated digest ct len".into());
                }
                let len = read_u32_le(digest, off)? as usize;
                off += 4;
                let Some(end) = off.checked_add(len) else {
                    return Err("digest ct len overflow".into());
                };
                if end > digest.len() {
                    return Err("truncated digest ct".into());
                }
                let ct = Ciphertext::from_bytes(&digest[off..end], &self.params)
                    .map_err(|e| format!("digest ct: {e:?}"))?;
                off = end;
                let pt = self
                    .det_sk
                    .try_decrypt(&ct)
                    .map_err(|e| format!("digest decrypt: {e:?}"))?;
                let slots = Vec::<u64>::try_decode(&pt, Encoding::simd())
                    .map_err(|e| format!("digest decode: {e:?}"))?;
                if slots.len() < degree {
                    return Err("digest slot count < BFV degree".into());
                }
                bits.push(slots);
            }
            for i in 0..degree {
                let matched = bits.iter().all(|slots| in_range(slots[i]));
                flags.push(if matched { 0 } else { t / 2 });
            }
        }
        if off != digest.len() {
            return Err("trailing digest bytes".into());
        }
        Ok(flags)
    }

    pub fn range_check_matches(slots: &[u64], slot_heights: &[u32]) -> Result<Vec<u32>, OmrError> {
        let params = bfv_params()?;
        let t = params.plaintext();
        let degree = params.degree();
        if !slot_heights.is_empty()
            && slots.len() != slot_heights.len().div_ceil(degree).saturating_mul(degree)
        {
            return Err(format!(
                "digest has {} slots; slot_heights ({}) needs {} chunks",
                slots.len(),
                slot_heights.len(),
                slot_heights.len().div_ceil(degree)
            ));
        }
        let pairs: Vec<(u64, u32)> = slot_heights
            .iter()
            .enumerate()
            .filter_map(|(i, &height)| slots.get(i).map(|&raw| (raw, height)))
            .collect();
        let parts: Vec<Vec<u32>> = {
            use rayon::prelude::*;
            pairs
                .par_chunks(256)
                .map(|chunk| {
                    let mut local = Vec::new();
                    for &(raw, height) in chunk {
                        let centered = if raw > t / 2 {
                            (t as i64) - (raw as i64)
                        } else {
                            raw as i64
                        };
                        if centered.unsigned_abs() <= R_PRIME {
                            local.push(height);
                        }
                    }
                    local
                })
                .collect()
        };
        let mut out = Vec::new();
        for part in parts {
            out.extend(part);
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }
}

/// Reject client-supplied ciphertexts that are not fresh encryptions.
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

/// Parse detection key into per-coefficient broadcast ciphertexts.
pub fn parse_detection_key(
    key: &[u8],
    params: &Arc<BfvParameters>,
) -> Result<(u8, Vec<Ciphertext>), String> {
    if key.len() < 5 {
        return Err("detection key too short".into());
    }
    if key[0] != 0x02 {
        return Err(format!("unsupported det key version {:02x}", key[0]));
    }
    let network = key[1];
    if key[2] != SCHEME_UNIFOMR {
        return Err(format!("expected UnifOMR scheme, got {:02x}", key[2]));
    }
    let n = read_u16_le(key, 3)? as usize;
    if n != CLUE_N {
        return Err(format!("det key n={n}, expected {CLUE_N}"));
    }
    let mut cts = Vec::with_capacity(n);
    let mut off = 5usize;
    for _ in 0..n {
        if off.checked_add(4).is_none_or(|e| e > key.len()) {
            return Err("truncated det key".into());
        }
        let len = read_u32_le(key, off)? as usize;
        off += 4;
        let Some(end) = off.checked_add(len) else {
            return Err("det key ct len overflow".into());
        };
        if end > key.len() {
            return Err("truncated det key ct".into());
        }
        let ct = Ciphertext::from_bytes(&key[off..end], params)
            .map_err(|e| format!("det key ct: {e:?}"))?;
        check_fresh_ciphertext(&ct, params).map_err(|e| format!("det key ct: {e}"))?;
        off = end;
        cts.push(ct);
    }
    if off != key.len() {
        return Err("trailing det key bytes".into());
    }
    Ok((network, cts))
}

pub struct UnifOmrDetector {
    pub network: u8,
    pub params: Arc<BfvParameters>,
}

enum SlotClue {
    Clue(RlweCiphertext),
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
        "unifomr"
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
        let (key_net, sk_cts) = parse_detection_key(detection_key, &self.params)?;
        if key_net != self.network {
            return Err(format!(
                "detection key network {key_net:#04x} does not match detector network {:#04x}",
                self.network
            ));
        }
        if sk_cts.len() != CLUE_N {
            return Err(format!("expected {CLUE_N} sk ciphertexts"));
        }

        let degree = self.params.degree();
        let t = self.params.plaintext();
        let chunk_count = messages.len().div_ceil(degree);

        let mut digest = Vec::new();
        digest.push(DIGEST_FORMAT_VERSION);
        digest.extend_from_slice(&(chunk_count as u32).to_le_bytes());

        for chunk in messages.chunks(degree) {
            let mut slot_clues: Vec<SlotClue> = Vec::with_capacity(degree);
            for ct in chunk {
                slot_clues.push(SlotClue::Clue(ct.clone()));
            }
            while slot_clues.len() < degree {
                slot_clues.push(SlotClue::Impertinent);
            }
            for bit in 0..CLUE_PLAINTEXT_BITS {
                let mut ct = Self::partial_decrypt_simd(
                    &self.params,
                    &sk_cts,
                    &slot_clues,
                    degree,
                    t,
                    bit,
                )?;
                ct.switch_to_level(ct.max_switchable_level())
                    .map_err(|e| format!("mod-switch: {e:?}"))?;
                let bytes = ct.to_bytes();
                digest.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                digest.extend_from_slice(&bytes);
            }
        }

        Ok(digest)
    }

    fn partial_decrypt_simd(
        params: &Arc<BfvParameters>,
        sk_cts: &[Ciphertext],
        clues: &[SlotClue],
        degree: usize,
        t: u64,
        bit: usize,
    ) -> Result<Ciphertext, OmrError> {
        let mut acc: Option<Ciphertext> = None;
        #[allow(clippy::needless_range_loop)]
        for j in 0..CLUE_N {
            let mut a_slots = vec![0u64; degree];
            for (i, clue) in clues.iter().enumerate().take(degree) {
                if let SlotClue::Clue(ct) = clue {
                    let raw = if j <= bit {
                        ct.a[bit - j] % t
                    } else {
                        let v = ct.a[CLUE_N + bit - j] % t;
                        (t - v) % t
                    };
                    a_slots[i] = raw;
                }
            }
            let pt = Plaintext::try_encode(&a_slots, Encoding::simd(), params)
                .map_err(|e| format!("{e:?}"))?;
            let term = &sk_cts[j] * &pt;
            acc = Some(match acc {
                None => term,
                Some(prev) => &prev + &term,
            });
        }
        let acc = acc.ok_or_else(|| "empty acc".to_string())?;

        let mut b_slots = vec![0u64; degree];
        for (i, clue) in clues.iter().enumerate().take(degree) {
            match clue {
                SlotClue::Clue(ct) => b_slots[i] = ct.b[bit] % t,
                SlotClue::Impertinent => b_slots[i] = (t / 2) % t,
            }
        }
        let pt_b = Plaintext::try_encode(&b_slots, Encoding::simd(), params)
            .map_err(|e| format!("{e:?}"))?;

        let diff = &acc - &pt_b;
        let neg = Plaintext::try_encode(&vec![t - 1; degree], Encoding::simd(), params)
            .map_err(|e| format!("{e:?}"))?;
        Ok(&diff * &neg)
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
) -> bool {
    debug_assert_eq!(messages.len(), slot_heights.len());
    if messages.len() <= MAX_OMR_MESSAGES {
        return false;
    }
    let boundary_h = slot_heights[MAX_OMR_MESSAGES - 1];
    let mut cut = MAX_OMR_MESSAGES;
    while cut > 0 && slot_heights[cut - 1] == boundary_h {
        cut -= 1;
    }
    if cut == 0 {
        cut = slot_heights
            .iter()
            .take_while(|&&h| h == boundary_h)
            .count();
    }
    messages.truncate(cut);
    slot_heights.truncate(cut);
    true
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
        clue_keypair_from_wallet, sample_gaussian_sigma_half, serialize_clue, RlwePublicKey,
    };
    use crate::decoy::{decoy_clue_public_key, decoy_key_version};
    use crate::params::CLUE_VERSION;

    #[test]
    fn test_rlwe_encrypt_zeros_decrypts_small_error() {
        let mut r = StdRng::seed_from_u64(7);
        let sk = RlweSecretKey::random(&mut r);
        let pk = RlwePublicKey::from_secret(&sk, &mut r);
        let ct = pk.encrypt_zeros(&mut r);
        let err = sk.decrypt_error(&ct);
        let max_abs = err.iter().map(|e| e.unsigned_abs()).max().unwrap();
        assert!(max_abs < R_PRIME);
    }

    #[test]
    fn test_clue_wire_roundtrip() {
        let mut r = StdRng::seed_from_u64(9);
        let sk = RlweSecretKey::random(&mut r);
        let pk = RlwePublicKey::from_secret(&sk, &mut r);
        let ct = pk.encrypt_zeros(&mut r);
        let bytes = serialize_clue(&ct);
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
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let notes = vec![(100u32, vec![ClueNote { omr_clue: clue }])];
        let digest = detector.evaluate(&det_key, &notes).unwrap();
        let (_, slot_heights) = flatten_messages(&notes);
        let slots = client.decrypt_digest_slots(&digest).unwrap();
        let matches = UnifOmrClient::range_check_matches(&slots, &slot_heights).unwrap();
        assert!(matches.contains(&100));
    }

    #[test]
    fn test_unifomr_multi_clue_second_matches() {
        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        let alice_client = UnifOmrClient::from_wallet(&alice, 0x01).unwrap();
        let (_, alice_pk) = clue_keypair_from_wallet(&alice, 0x01).unwrap();
        let (_, bob_pk) = clue_keypair_from_wallet(&bob, 0x01).unwrap();
        let mut r = rng();
        let bob_clue = serialize_clue(&bob_pk.encrypt_zeros(&mut r));
        let alice_clue = serialize_clue(&alice_pk.encrypt_zeros(&mut r));
        let det_key = alice_client.build_detection_key(0x01).unwrap();
        let detector = UnifOmrDetector::new(0x01).unwrap();
        let notes = vec![(
            77u32,
            vec![
                ClueNote { omr_clue: bob_clue },
                ClueNote { omr_clue: alice_clue },
            ],
        )];
        let digest = detector.evaluate(&det_key, &notes).unwrap();
        let (_, slot_heights) = flatten_messages(&notes);
        let slots = alice_client.decrypt_digest_slots(&digest).unwrap();
        let matches = UnifOmrClient::range_check_matches(&slots, &slot_heights).unwrap();
        assert_eq!(matches, vec![77]);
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
    fn test_detection_key_rejects_non_fresh_ciphertext() {
        let params = bfv_params().unwrap();
        let mut r = StdRng::seed_from_u64(5);
        let sk = SecretKey::random(&params, &mut r);
        let pt = Plaintext::try_encode(&[1u64], Encoding::simd(), &params).unwrap();
        let fresh: Ciphertext = sk.try_encrypt(&pt, &mut r).unwrap();
        let mut key = vec![0x02, 0x01, SCHEME_UNIFOMR];
        key.extend_from_slice(&(CLUE_N as u16).to_le_bytes());
        let mut switched = fresh.clone();
        switched.switch_to_level(1).unwrap();
        let b = switched.to_bytes();
        key.extend_from_slice(&(b.len() as u32).to_le_bytes());
        key.extend_from_slice(&b);
        assert!(parse_detection_key(&key, &params).unwrap_err().contains("level"));
    }

    #[test]
    fn test_decoy_helpers_and_validate_slot_heights() {
        let d = decoy_clue_public_key(&[0x11u8; 32], &[0x22u8; 32]);
        assert_eq!(d.len(), crate::decoy::clue_public_key_wire_len());
        assert_eq!(decoy_key_version(), 1);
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
        let mut messages = vec![empty; n];
        let mut slot_heights = vec![1u32; MAX_OMR_MESSAGES - 5];
        slot_heights.extend(std::iter::repeat_n(2u32, 15));
        assert!(cap_messages_to_whole_heights(&mut messages, &mut slot_heights));
        assert_eq!(slot_heights.len(), MAX_OMR_MESSAGES - 5);
    }
}
