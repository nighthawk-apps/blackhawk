/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Fixed-shape UnifOMR Round 2: batch PIR over the digest's messages.
 */

//! Round-2 retrieval whose traffic does not depend on the detection result.
//!
//! The PIR database is the digest window's messages: one entry per
//! clue-carrying output, in digest slot order (height ascending, then output
//! order). Each entry is a [`PirMessage`] of bounded size, so every request
//! fetches exactly [`PIR_MESSAGE_LIMBS`] limbs: the same number whether the
//! recipient matched nothing, one output, or many. With no match the client
//! sends an all-zero selection, which looks the same on the wire.
//!
//! This follows the OMR paper's goal of a digest sized by a fixed bound rather
//! than by the match set (ePrint 2021/1256), realised as a second round of
//! multi-hot SealPIR because the payload must stay retrievable in one request.

use crate::batch_pir::{bytes_to_limbs, decode_length_prefixed_limbs, sealpir_stripe_count};
use crate::batch_pir::{BatchPirClient, BatchPirServer};
use crate::params::{OmrError, BFV_DEGREE, MAX_PIR_STRIPES};
use fhe::bfv::Ciphertext;

/// Largest `encrypted_note` carried in a PIR entry: a `MoneyNote` with a
/// 255-byte memo serializes to 525 bytes.
pub const MAX_PIR_NOTE_BYTES: usize = 544;

/// Largest `omr_metadata_enc` carried in a PIR entry (and accepted by
/// lightwalletd). A 255-byte memo encrypts to 361 bytes from Moonshine and
/// 399 from the Nighthawk apps (which append `|CLUE|` and a 32-byte hash).
pub const MAX_PIR_METADATA_BYTES: usize = 448;

/// Fixed fields: height, block hash, prev hash, tx hash, output index,
/// func code, coin, and the two u16 length prefixes.
const FIXED_BYTES: usize = 4 + 32 + 32 + 32 + 4 + 1 + 32 + 2 + 2;

/// Largest encoded [`PirMessage`].
pub const PIR_MESSAGE_MAX_BYTES: usize = FIXED_BYTES + MAX_PIR_NOTE_BYTES + MAX_PIR_METADATA_BYTES;

/// Limbs fetched by every Round-2 request: the length limb plus enough
/// 2-byte limbs for the largest entry.
pub const PIR_MESSAGE_LIMBS: usize =
    1 + PIR_MESSAGE_MAX_BYTES.div_ceil(crate::batch_pir::PIR_LIMB_BYTES);

/// One clue-carrying output, as retrieved by Round-2 PIR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PirMessage {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub prev_hash: [u8; 32],
    pub tx_hash: [u8; 32],
    /// Position of this output in its transaction's output list.
    pub output_index: u32,
    pub func_code: u8,
    pub coin: [u8; 32],
    pub encrypted_note: Vec<u8>,
    pub omr_metadata_enc: Vec<u8>,
}

impl PirMessage {
    /// Encode for the PIR database. `None` when a field exceeds its bound:
    /// the server then stores an empty entry, which a client that selected it
    /// reports as oversized instead of misreading.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.encrypted_note.len() > MAX_PIR_NOTE_BYTES
            || self.omr_metadata_enc.len() > MAX_PIR_METADATA_BYTES
        {
            return None;
        }
        let mut out = Vec::with_capacity(
            FIXED_BYTES + self.encrypted_note.len() + self.omr_metadata_enc.len(),
        );
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.tx_hash);
        out.extend_from_slice(&self.output_index.to_le_bytes());
        out.push(self.func_code);
        out.extend_from_slice(&self.coin);
        out.extend_from_slice(&(self.encrypted_note.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.encrypted_note);
        out.extend_from_slice(&(self.omr_metadata_enc.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.omr_metadata_enc);
        Some(out)
    }

    /// Decode an entry produced by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, OmrError> {
        let mut r = Reader { bytes, off: 0 };
        let height = u32::from_le_bytes(r.array()?);
        let block_hash = r.array()?;
        let prev_hash = r.array()?;
        let tx_hash = r.array()?;
        let output_index = u32::from_le_bytes(r.array()?);
        let [func_code] = r.array()?;
        let coin = r.array()?;
        let note_len = u16::from_le_bytes(r.array()?) as usize;
        if note_len > MAX_PIR_NOTE_BYTES {
            return Err("PIR entry note exceeds bound".into());
        }
        let encrypted_note = r.take(note_len)?.to_vec();
        let meta_len = u16::from_le_bytes(r.array()?) as usize;
        if meta_len > MAX_PIR_METADATA_BYTES {
            return Err("PIR entry metadata exceeds bound".into());
        }
        let omr_metadata_enc = r.take(meta_len)?.to_vec();
        if r.off != bytes.len() {
            return Err("PIR entry has trailing bytes".into());
        }
        Ok(Self {
            height,
            block_hash,
            prev_hash,
            tx_hash,
            output_index,
            func_code,
            coin,
            encrypted_note,
            omr_metadata_enc,
        })
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    off: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], OmrError> {
        let end = self.off.checked_add(n).ok_or("PIR entry offset overflow")?;
        let out = self.bytes.get(self.off..end).ok_or("truncated PIR entry")?;
        self.off = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], OmrError> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }
}

/// Server: the [`PIR_MESSAGE_LIMBS`] limb columns for a window's encoded
/// entries (an oversized entry is stored empty, i.e. length 0).
pub fn message_limb_columns(payloads: &[Vec<u8>]) -> Vec<Vec<u64>> {
    let mut columns = vec![vec![0u64; payloads.len()]; PIR_MESSAGE_LIMBS];
    for (slot, payload) in payloads.iter().enumerate() {
        if payload.len() > PIR_MESSAGE_MAX_BYTES {
            continue; // stays length 0: reported as oversized if selected
        }
        for (limb, value) in bytes_to_limbs(payload).into_iter().enumerate() {
            columns[limb][slot] = value;
        }
    }
    columns
}

/// Stripes for a window of `message_count` messages; errors past
/// [`MAX_PIR_STRIPES`].
pub fn message_stripes(message_count: usize) -> Result<usize, OmrError> {
    let stripes = sealpir_stripe_count(message_count, BFV_DEGREE);
    if stripes > MAX_PIR_STRIPES {
        return Err(format!(
            "{message_count} messages need {stripes} PIR stripes (max {MAX_PIR_STRIPES})"
        )
        .into());
    }
    Ok(stripes)
}

impl BatchPirServer {
    /// Evaluate every limb of a message window against parsed stripe queries.
    /// Always returns exactly [`PIR_MESSAGE_LIMBS`] limbs.
    pub fn evaluate_messages(
        &self,
        parsed_queries: &[Ciphertext],
        columns: &[Vec<u64>],
        message_count: usize,
    ) -> Result<Vec<Vec<Vec<u8>>>, OmrError> {
        if columns.len() != PIR_MESSAGE_LIMBS {
            return Err(format!(
                "message window has {} limb columns (expected {PIR_MESSAGE_LIMBS})",
                columns.len()
            )
            .into());
        }
        if parsed_queries.len() != message_stripes(message_count)? {
            return Err(format!(
                "expected {} stripe queries for {message_count} messages, got {}",
                message_stripes(message_count)?,
                parsed_queries.len()
            )
            .into());
        }
        Ok(self.evaluate_parsed_limb_range(parsed_queries, columns, message_count)?)
    }
}

impl BatchPirClient {
    /// Round-2 queries selecting `selected` message slots. An empty selection
    /// yields an all-zero query of the same size, so the request does not
    /// reveal whether anything matched.
    pub fn message_queries(
        &self,
        selected: &[usize],
        message_count: usize,
    ) -> Result<Vec<Vec<u8>>, OmrError> {
        message_stripes(message_count)?;
        if selected.is_empty() {
            return Ok(self.generate_dummy_sealpir_queries(message_count)?);
        }
        Ok(self.generate_sealpir_queries(selected, message_count)?)
    }

    /// Decode the selected entries from the [`PIR_MESSAGE_LIMBS`] limb
    /// responses (`responses[limb][stripe]`). An oversized entry is an error.
    pub fn decode_messages(
        &self,
        responses: &[Vec<Vec<u8>>],
        selected: &[usize],
        message_count: usize,
    ) -> Result<Vec<PirMessage>, OmrError> {
        if responses.len() != PIR_MESSAGE_LIMBS {
            return Err(format!(
                "PIR returned {} limbs (expected {PIR_MESSAGE_LIMBS})",
                responses.len()
            )
            .into());
        }
        let mut columns = Vec::with_capacity(PIR_MESSAGE_LIMBS);
        for stripes in responses {
            let slots = self.decrypt_sealpir_stripes(stripes, message_count)?;
            columns.push(selected.iter().map(|&i| slots[i]).collect::<Vec<u64>>());
        }
        (0..selected.len())
            .map(|k| {
                let limbs: Vec<u64> = columns.iter().map(|col| col[k]).collect();
                if limbs[0] == 0 {
                    return Err(OmrError::from(
                        "a pertinent output is larger than the PIR entry bound; \
                         receive it with trial decryption",
                    ));
                }
                PirMessage::decode(&decode_length_prefixed_limbs(&limbs))
            })
            .collect()
    }
}

/// Encode a window's entries (helper for tests and servers).
pub fn encode_payloads(messages: &[PirMessage]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .map(|m| m.encode().unwrap_or_default())
        .collect()
}

#[doc(hidden)]
pub fn entry_limbs(payload: &[u8]) -> Vec<u64> {
    bytes_to_limbs(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(height: u32, out: u32, note: usize) -> PirMessage {
        PirMessage {
            height,
            block_hash: [height as u8; 32],
            prev_hash: [height.wrapping_sub(1) as u8; 32],
            tx_hash: [0xAB; 32],
            output_index: out,
            func_code: 3,
            coin: [out as u8; 32],
            encrypted_note: vec![0x5A; note],
            omr_metadata_enc: vec![0xC3; 40],
        }
    }

    #[test]
    fn entry_roundtrip_and_bounds() {
        let m = message(10, 1, MAX_PIR_NOTE_BYTES);
        let bytes = m.encode().unwrap();
        assert!(bytes.len() <= PIR_MESSAGE_MAX_BYTES);
        assert_eq!(PirMessage::decode(&bytes).unwrap(), m);
        assert!(entry_limbs(&bytes).len() <= PIR_MESSAGE_LIMBS);
        assert!(message(10, 1, MAX_PIR_NOTE_BYTES + 1).encode().is_none());
        assert!(PirMessage::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// The request and the response have the same shape for no match, one
    /// match and several matches; only the selected entries decode.
    #[test]
    fn fixed_shape_retrieval() {
        let client = BatchPirClient::from_seed([21u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let window: Vec<PirMessage> = (0..20).map(|i| message(100 + i / 3, i % 3, 300)).collect();
        let columns = message_limb_columns(&encode_payloads(&window));
        let mut shapes = Vec::new();
        for selected in [vec![], vec![4usize], vec![0, 7, 19]] {
            let queries = client.message_queries(&selected, window.len()).unwrap();
            let parsed = server.parse_queries(&queries).unwrap();
            let responses = server
                .evaluate_messages(&parsed, &columns, window.len())
                .unwrap();
            shapes.push((
                queries.iter().map(Vec::len).collect::<Vec<_>>(),
                responses.len(),
                responses[0].iter().map(Vec::len).collect::<Vec<_>>(),
            ));
            let got = client
                .decode_messages(&responses, &selected, window.len())
                .unwrap();
            let want: Vec<PirMessage> = selected.iter().map(|&i| window[i].clone()).collect();
            assert_eq!(got, want);
        }
        assert!(shapes.windows(2).all(|w| w[0] == w[1]), "{shapes:?}");
    }

    #[test]
    fn oversized_selected_entry_is_reported() {
        let client = BatchPirClient::from_seed([22u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let window = vec![message(1, 0, 10), message(1, 1, MAX_PIR_NOTE_BYTES + 1)];
        let columns = message_limb_columns(&encode_payloads(&window));
        let queries = client.message_queries(&[1], 2).unwrap();
        let parsed = server.parse_queries(&queries).unwrap();
        let responses = server.evaluate_messages(&parsed, &columns, 2).unwrap();
        let err = client.decode_messages(&responses, &[1], 2).unwrap_err();
        assert!(err.0.contains("trial decryption"), "{err}");
    }

    #[test]
    fn stripe_bound() {
        assert_eq!(message_stripes(1).unwrap(), 1);
        assert_eq!(message_stripes(BFV_DEGREE + 1).unwrap(), 2);
        assert!(message_stripes(MAX_PIR_STRIPES * BFV_DEGREE).is_ok());
        assert!(message_stripes(MAX_PIR_STRIPES * BFV_DEGREE + 1).is_err());
    }
}
