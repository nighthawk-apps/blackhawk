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
/// 255-byte memo serializes to 507 bytes.
pub const MAX_PIR_NOTE_BYTES: usize = 544;

/// Largest `omr_metadata_enc` carried in a PIR entry (and accepted by
/// lightwalletd). A 255-byte memo encrypts to 361 bytes from Moonshine and
/// 399 from the Nighthawk apps (which append `|CLUE|` and a 32-byte hash).
pub const MAX_PIR_METADATA_BYTES: usize = 448;

/// Largest `output_index` carried in a PIR entry. The index is the output's
/// position among its transaction's Money outputs, which block gas keeps far
/// below this; a larger value is a malformed entry.
pub const MAX_PIR_OUTPUT_INDEX: u32 = 4096;

/// Largest serialized BFV ciphertext accepted in a Round-2 response, per
/// stripe and limb. A mod-switched response under the PIR parameters is about
/// 33 KiB; anything far larger is refused before it is decrypted.
pub const MAX_PIR_RESPONSE_CIPHERTEXT_BYTES: usize = 48 * 1024;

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
    /// Encode for the PIR database. `None` when a field exceeds its bound: the
    /// server then gives the output no slot. A server up to 0.3.26 stored an empty
    /// entry, which a client that selected it reports as oversized.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.encrypted_note.len() > MAX_PIR_NOTE_BYTES
            || self.omr_metadata_enc.len() > MAX_PIR_METADATA_BYTES
            || self.output_index > MAX_PIR_OUTPUT_INDEX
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

    /// Decode an entry produced by [`Self::encode`]. Rejects truncated input,
    /// trailing bytes, and any field past its bound.
    pub fn decode(bytes: &[u8]) -> Result<Self, OmrError> {
        if bytes.len() > PIR_MESSAGE_MAX_BYTES {
            return Err("PIR entry exceeds PIR_MESSAGE_MAX_BYTES".into());
        }
        let mut r = Reader { bytes, off: 0 };
        let height = u32::from_le_bytes(r.array()?);
        let block_hash = r.array()?;
        let prev_hash = r.array()?;
        let tx_hash = r.array()?;
        let output_index = u32::from_le_bytes(r.array()?);
        if output_index > MAX_PIR_OUTPUT_INDEX {
            return Err("PIR entry output_index exceeds MAX_PIR_OUTPUT_INDEX".into());
        }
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
    /// responses (`responses[limb][stripe]`), in `selected` order. An
    /// oversized entry or a slot outside the window is an error.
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
            if let Some(big) = stripes
                .iter()
                .find(|ct| ct.len() > MAX_PIR_RESPONSE_CIPHERTEXT_BYTES)
            {
                return Err(format!(
                    "PIR response ciphertext is {} bytes (max {MAX_PIR_RESPONSE_CIPHERTEXT_BYTES})",
                    big.len()
                )
                .into());
            }
            let slots = self.decrypt_sealpir_stripes(stripes, message_count)?;
            let column = selected
                .iter()
                .map(|&i| {
                    slots.get(i).copied().ok_or_else(|| {
                        OmrError::from(format!(
                            "selected PIR slot {i} is outside the {message_count}-message window"
                        ))
                    })
                })
                .collect::<Result<Vec<u64>, OmrError>>()?;
            columns.push(column);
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

    /// Byte offsets of the fixed fields in an encoded entry.
    const OUTPUT_INDEX_AT: usize = 4 + 32 + 32 + 32;
    const NOTE_LEN_AT: usize = OUTPUT_INDEX_AT + 4 + 1 + 32;

    fn patch_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn output_index_bound() {
        let at_max = message(10, MAX_PIR_OUTPUT_INDEX, 60);
        let bytes = at_max.encode().unwrap();
        assert_eq!(PirMessage::decode(&bytes).unwrap(), at_max);

        assert!(message(10, MAX_PIR_OUTPUT_INDEX + 1, 60).encode().is_none());
        for bad in [MAX_PIR_OUTPUT_INDEX + 1, u32::MAX] {
            let mut forged = bytes.clone();
            forged[OUTPUT_INDEX_AT..OUTPUT_INDEX_AT + 4].copy_from_slice(&bad.to_le_bytes());
            let err = PirMessage::decode(&forged).unwrap_err();
            assert!(err.0.contains("output_index"), "{err}");
        }
    }

    #[test]
    fn decode_rejects_every_truncation_and_trailing_bytes() {
        let bytes = message(7, 2, 60).encode().unwrap();
        for len in 0..bytes.len() {
            assert!(PirMessage::decode(&bytes[..len]).is_err(), "prefix {len}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        let err = PirMessage::decode(&trailing).unwrap_err();
        assert!(err.0.contains("trailing"), "{err}");
        let huge = vec![0u8; PIR_MESSAGE_MAX_BYTES + 1];
        assert!(PirMessage::decode(&huge).is_err());
    }

    #[test]
    fn decode_rejects_oversized_or_lying_lengths() {
        let note = 60usize;
        let bytes = message(7, 2, note).encode().unwrap();
        let meta_len_at = NOTE_LEN_AT + 2 + note;

        let mut big_note = bytes.clone();
        patch_u16(&mut big_note, NOTE_LEN_AT, MAX_PIR_NOTE_BYTES as u16 + 1);
        let err = PirMessage::decode(&big_note).unwrap_err();
        assert!(err.0.contains("note exceeds"), "{err}");

        let mut max_note = bytes.clone();
        patch_u16(&mut max_note, NOTE_LEN_AT, u16::MAX);
        assert!(PirMessage::decode(&max_note).is_err());

        // Within the bound but longer than the bytes that follow.
        let mut long_note = bytes.clone();
        patch_u16(&mut long_note, NOTE_LEN_AT, MAX_PIR_NOTE_BYTES as u16);
        let err = PirMessage::decode(&long_note).unwrap_err();
        assert!(err.0.contains("truncated"), "{err}");

        let mut big_meta = bytes.clone();
        patch_u16(
            &mut big_meta,
            meta_len_at,
            MAX_PIR_METADATA_BYTES as u16 + 1,
        );
        let err = PirMessage::decode(&big_meta).unwrap_err();
        assert!(err.0.contains("metadata exceeds"), "{err}");

        let mut long_meta = bytes.clone();
        patch_u16(&mut long_meta, meta_len_at, 41);
        let err = PirMessage::decode(&long_meta).unwrap_err();
        assert!(err.0.contains("truncated"), "{err}");

        // A shorter claimed length leaves trailing bytes behind.
        let mut short_meta = bytes;
        patch_u16(&mut short_meta, meta_len_at, 39);
        let err = PirMessage::decode(&short_meta).unwrap_err();
        assert!(err.0.contains("trailing"), "{err}");
    }

    fn window_responses(
        client: &BatchPirClient,
        window: &[PirMessage],
        selected: &[usize],
    ) -> Vec<Vec<Vec<u8>>> {
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let columns = message_limb_columns(&encode_payloads(window));
        let queries = client.message_queries(selected, window.len()).unwrap();
        let parsed = server.parse_queries(&queries).unwrap();
        server
            .evaluate_messages(&parsed, &columns, window.len())
            .unwrap()
    }

    #[test]
    fn out_of_window_selection_is_an_error_not_a_panic() {
        let client = BatchPirClient::from_seed([23u8; 32]).unwrap();
        let window: Vec<PirMessage> = (0..3).map(|i| message(50, i, 60)).collect();
        let responses = window_responses(&client, &window, &[1]);
        for bad in [vec![3usize], vec![0, 3], vec![usize::MAX]] {
            let err = client.decode_messages(&responses, &bad, 3).unwrap_err();
            assert!(err.0.contains("outside"), "{bad:?}: {err}");
        }
        assert_eq!(
            client.decode_messages(&responses, &[1], 3).unwrap(),
            vec![window[1].clone()]
        );
    }

    #[test]
    fn response_ciphertext_size_is_bounded() {
        let client = BatchPirClient::from_seed([24u8; 32]).unwrap();
        let window: Vec<PirMessage> = (0..4).map(|i| message(60, i, 60)).collect();
        let mut responses = window_responses(&client, &window, &[2]);
        let largest = responses.iter().flatten().map(Vec::len).max().unwrap();
        assert!(
            largest <= MAX_PIR_RESPONSE_CIPHERTEXT_BYTES,
            "real response ciphertext is {largest} bytes"
        );
        responses[3][0] = vec![0u8; MAX_PIR_RESPONSE_CIPHERTEXT_BYTES + 1];
        let err = client.decode_messages(&responses, &[2], 4).unwrap_err();
        assert!(err.0.contains("ciphertext"), "{err}");
    }

    #[test]
    fn stripe_bound() {
        assert_eq!(message_stripes(1).unwrap(), 1);
        assert_eq!(message_stripes(BFV_DEGREE + 1).unwrap(), 2);
        assert!(message_stripes(MAX_PIR_STRIPES * BFV_DEGREE).is_ok());
        assert!(message_stripes(MAX_PIR_STRIPES * BFV_DEGREE + 1).is_err());
    }
}
