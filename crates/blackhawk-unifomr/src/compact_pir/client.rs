//! Wallet side: key, request and response.

use super::ring::ring;
use super::wire::{Label, Reader};
use super::{PIR_EVAL_KEY_WIRE_LEN, PIR_QUERY_CIPHERTEXT_BYTES, PIR_RESPONSE_CIPHERTEXT_BYTES};
use crate::detector::encode_bfv_secret_key_proto;
use crate::params::{
    OmrError, PIR_BUCKETS, PIR_DEGREE, PIR_EVAL_KEY_VERSION, PIR_EXPANSION_LEVEL,
    PIR_POSITIONS_PER_QUERY, PIR_SLOTS_PER_PLAINTEXT, PIR_SLOT_BYTES, SCHEME_UNIFOMR_V4,
    UNIFOMR_PIR_DOMAIN,
};
use crate::pbc::{BucketLayout, Schedule};
use crate::pir_message::{decode_fixed_slot, PirMessage};
use crate::slot_heights::SlotHeights;
use fhe::bfv::{BfvParameters, Ciphertext, Encoding, EvaluationKeyBuilder, Plaintext, SecretKey};
use fhe_traits::{
    DeserializeParametrized, FheDecoder, FheDecrypter, FheEncoder, FheEncrypter, Serialize,
};
use rand::{rng, Rng};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// `1024^-1 mod 65_537`. Expansion multiplies the selected coefficient by 1,024.
const EXPANSION_INVERSE: u64 = 65_473;

/// The wallet's Round-2 secret.
pub struct CompactPirClient {
    sk: SecretKey,
    params: Arc<BfvParameters>,
}

impl Drop for CompactPirClient {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

/// One Round-2 request, with the private record of what it selects.
pub struct CompactPirRequest {
    ciphertexts: Vec<Vec<u8>>,
    window_end_hash: [u8; 32],
    message_count: usize,
    /// Selected plaintext of every bucket.
    selected: [usize; PIR_BUCKETS],
    slots: Vec<u32>,
}

impl CompactPirRequest {
    /// Ciphertexts to send, in order.
    pub fn ciphertexts(&self) -> &[Vec<u8>] {
        &self.ciphertexts
    }
}

/// Uniform values in `{-1, 0, 1}` from a BLAKE3 output stream: two bits each,
/// `3` rejected. The stream is ours, so the secret for a seed never changes
/// with a dependency.
fn ternary_secret(seed: &[u8; 32]) -> Zeroizing<Vec<i64>> {
    let mut hasher = blake3::Hasher::new_keyed(seed);
    hasher.update(UNIFOMR_PIR_DOMAIN);
    hasher.update(b"-Ternary");
    let mut stream = hasher.finalize_xof();
    let mut out = Zeroizing::new(Vec::with_capacity(PIR_DEGREE));
    let mut buf = Zeroizing::new([0u8; 64]);
    while out.len() < PIR_DEGREE {
        stream.fill(&mut *buf);
        let values = buf
            .iter()
            .flat_map(|&b| [b & 3, b >> 2 & 3, b >> 4 & 3, b >> 6])
            .filter(|&v| v < 3)
            .map(|v| i64::from(v) - 1);
        let left = PIR_DEGREE - out.len();
        out.extend(values.take(left));
    }
    out
}

impl CompactPirClient {
    #[cfg(test)]
    pub(super) fn secret(&self) -> &SecretKey {
        &self.sk
    }

    #[cfg(test)]
    pub(super) fn secret_coefficients(&self) -> Vec<i64> {
        // fhe's encoding of a ternary secret: a header, then one byte each.
        let bytes = self.sk.to_bytes();
        let coefficients = &bytes[bytes.len() - PIR_DEGREE..];
        coefficients
            .iter()
            .map(|&b| i64::from(b >> 1) ^ -i64::from(b & 1))
            .collect()
    }

    /// Client for one server session.
    ///
    /// `session_salt` is 32 random bytes made when the wallet registers its
    /// session keys. The wallet stores it next to the session handle, so that
    /// it can go on using the handle after a restart. It is not secret. A new
    /// session needs a new salt.
    pub fn from_wallet(
        wallet_secret: &[u8],
        network: u8,
        session_salt: &[u8; 32],
    ) -> Result<Self, OmrError> {
        let master = wallet_secret
            .first_chunk::<32>()
            .ok_or("wallet secret too short")?;
        let mut hasher = blake3::Hasher::new_keyed(master);
        hasher.update(UNIFOMR_PIR_DOMAIN);
        hasher.update(b"-KeyGen");
        hasher.update(&[network, SCHEME_UNIFOMR_V4]);
        hasher.update(session_salt);
        let seed = Zeroizing::new(*hasher.finalize().as_bytes());
        Self::from_seed(&seed)
    }

    /// Client whose secret is derived from a secret 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, OmrError> {
        let params = Arc::clone(&ring()?.params);
        let proto = Zeroizing::new(encode_bfv_secret_key_proto(&ternary_secret(seed)));
        let sk = SecretKey::from_bytes(&proto, &params)
            .map_err(|e| format!("Round-2 secret key: {e}"))?;
        Ok(Self { sk, params })
    }

    /// The evaluation key to upload once per session, freshly randomized:
    /// [`PIR_EVAL_KEY_WIRE_LEN`] bytes.
    pub fn build_eval_key(&self, network: u8) -> Result<Vec<u8>, OmrError> {
        let key = EvaluationKeyBuilder::new_leveled(&self.sk, 1, 0)
            .and_then(|mut b| b.enable_expansion(PIR_EXPANSION_LEVEL)?.build(&mut rng()))
            .map_err(|e| format!("evaluation key: {e}"))?;
        let mut out = Vec::with_capacity(PIR_EVAL_KEY_WIRE_LEN);
        out.extend_from_slice(&[PIR_EVAL_KEY_VERSION, network, SCHEME_UNIFOMR_V4]);
        out.extend_from_slice(&key.to_bytes());
        if out.len() != PIR_EVAL_KEY_WIRE_LEN {
            return Err(format!("evaluation key is {} bytes", out.len()).into());
        }
        Ok(out)
    }

    /// The single Round-2 request of a window.
    pub fn build_request(
        &self,
        layout: &BucketLayout,
        schedule: &Schedule,
    ) -> Result<CompactPirRequest, OmrError> {
        let m = layout.bucket_plaintexts();
        let mut selected = [0usize; PIR_BUCKETS];
        for (bucket, (target, slot)) in selected.iter_mut().zip(schedule.buckets()).enumerate() {
            *target = match *slot {
                Some(slot) => layout
                    .plaintext_of(bucket, slot)
                    .ok_or("schedule belongs to another window")?,
                None => rng().random_range(0..m),
            };
        }
        let mut vectors: Vec<Zeroizing<Vec<u64>>> = (0..layout.query_ciphertexts())
            .map(|_| Zeroizing::new(vec![0; PIR_POSITIONS_PER_QUERY]))
            .collect();
        for (bucket, target) in selected.iter().enumerate() {
            let position = bucket * m + target;
            let index = (position % PIR_POSITIONS_PER_QUERY).reverse_bits()
                >> (usize::BITS as usize - PIR_EXPANSION_LEVEL);
            vectors[position / PIR_POSITIONS_PER_QUERY][index] = EXPANSION_INVERSE;
        }
        let ciphertexts = vectors
            .iter()
            .map(|vector| self.encrypt(vector))
            .collect::<Result<_, _>>()?;
        Ok(CompactPirRequest {
            ciphertexts,
            window_end_hash: *layout.window_end_hash(),
            message_count: layout.message_count(),
            selected,
            slots: schedule.slots().to_vec(),
        })
    }

    fn encrypt(&self, vector: &[u64]) -> Result<Vec<u8>, OmrError> {
        let pt = Plaintext::try_encode(vector, Encoding::poly_at_level(1), &self.params)
            .map_err(|e| format!("query plaintext: {e}"))?;
        let ct: Ciphertext = self
            .sk
            .try_encrypt(&pt, &mut rng())
            .map_err(|e| format!("query encryption: {e}"))?;
        let bytes = ct.to_bytes();
        if bytes.len() != PIR_QUERY_CIPHERTEXT_BYTES {
            return Err(format!("query ciphertext is {} bytes", bytes.len()).into());
        }
        Ok(bytes)
    }

    /// Decrypt and check a response. Returns the scheduled messages as
    /// `(slot, message)`, ascending by slot.
    ///
    /// Any error rejects the whole window; nothing from it may be credited.
    /// See the module documentation for what is checked.
    pub fn decode_response<C: AsRef<[u8]>>(
        &self,
        layout: &BucketLayout,
        heights: &SlotHeights,
        request: &CompactPirRequest,
        response: &[C],
    ) -> Result<Vec<(u32, PirMessage)>, OmrError> {
        if request.window_end_hash != *layout.window_end_hash()
            || request.message_count != layout.message_count()
            || heights.message_count() != layout.message_count()
        {
            return Err("response is decoded against another window".into());
        }
        if response.len() != PIR_BUCKETS {
            return Err(format!(
                "response has {} ciphertexts (expected {PIR_BUCKETS})",
                response.len()
            )
            .into());
        }
        let mut found = BTreeMap::new();
        for (bucket, (ct, &target)) in response.iter().zip(&request.selected).enumerate() {
            let plaintext = self
                .decrypt(ct.as_ref())
                .map_err(|e| format!("response bucket {bucket}: {e}"))?;
            let slots = layout.plaintext_slots(bucket, target);
            for (slot, message) in unpack(&plaintext, slots)? {
                match found.entry(slot) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        v.insert(message);
                    }
                    std::collections::btree_map::Entry::Occupied(o) if *o.get() != message => {
                        return Err(format!("two copies of slot {slot} differ").into());
                    }
                    _ => {}
                }
            }
        }
        check_window(&found, heights, layout.window_end_hash())?;
        request
            .slots
            .iter()
            .map(|slot| {
                let message = found
                    .remove(slot)
                    .ok_or_else(|| format!("slot {slot} was not fetched"))?;
                Ok((*slot, message))
            })
            .collect()
    }

    /// The 16-bit coefficients of one response ciphertext, as bytes.
    fn decrypt(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, OmrError> {
        if bytes.len() != PIR_RESPONSE_CIPHERTEXT_BYTES {
            return Err(format!(
                "ciphertext is {} bytes (expected {PIR_RESPONSE_CIPHERTEXT_BYTES})",
                bytes.len()
            )
            .into());
        }
        let q = &ring()?.q[..1];
        let mut r = Reader::new(bytes);
        r.poly(0x0A, Label::Ciphertext, q)?;
        r.poly(0x0A, Label::Ciphertext, q)?;
        r.expect(&[0x18, 0x02])?;
        r.end()?;
        let ct = Ciphertext::from_bytes(bytes, &self.params).map_err(|e| e.to_string())?;
        let pt = self.sk.try_decrypt(&ct).map_err(|e| e.to_string())?;
        let values = Zeroizing::new(
            Vec::<u64>::try_decode(&pt, Encoding::poly_at_level(2)).map_err(|e| e.to_string())?,
        );
        let mut out = Zeroizing::new(Vec::with_capacity(2 * PIR_DEGREE));
        for &v in values.iter() {
            // 65,536 is a valid residue but not 16 bits.
            let v = u16::try_from(v).map_err(|_| "decrypted value is out of range")?;
            out.extend_from_slice(&v.to_le_bytes());
        }
        Ok(out)
    }
}

/// Decode every slot of a plaintext. `slots` are the messages it must hold;
/// everything else must be zero.
fn unpack(plaintext: &[u8], slots: &[u32]) -> Result<Vec<(u32, PirMessage)>, OmrError> {
    let (used, rest) = plaintext
        .split_at_checked(slots.len().min(PIR_SLOTS_PER_PLAINTEXT) * PIR_SLOT_BYTES)
        .ok_or("plaintext is too short")?;
    if rest.iter().any(|&b| b != 0) {
        return Err("plaintext has data after its last message".into());
    }
    slots
        .iter()
        .zip(used.as_chunks::<PIR_SLOT_BYTES>().0)
        .map(|(&slot, bytes)| Ok((slot, decode_fixed_slot(bytes)?)))
        .collect()
}

/// Check decoded messages against the window and against each other.
fn check_window(
    messages: &BTreeMap<u32, PirMessage>,
    heights: &SlotHeights,
    window_end_hash: &[u8; 32],
) -> Result<(), OmrError> {
    let mut coins = HashMap::new();
    let mut previous: Option<&PirMessage> = None;
    for (&slot, m) in messages {
        if heights.height(slot as usize) != Some(m.height) {
            return Err(format!("message in slot {slot} has the wrong height").into());
        }
        if m.height == heights.end_height() && m.block_hash != *window_end_hash {
            return Err("message is not from the window's last block".into());
        }
        if coins.insert(m.coin, slot).is_some() {
            return Err("two messages have the same coin".into());
        }
        if let Some(p) = previous {
            let same_block = p.height == m.height;
            let consistent = if same_block {
                p.block_hash == m.block_hash && p.prev_hash == m.prev_hash
            } else {
                p.height.checked_add(1) != Some(m.height) || m.prev_hash == p.block_hash
            };
            if !consistent {
                return Err(format!("messages disagree about block {}", m.height).into());
            }
        }
        previous = Some(m);
    }
    Ok(())
}
