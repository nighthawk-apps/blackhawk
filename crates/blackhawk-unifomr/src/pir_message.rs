/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * The message a wallet retrieves for one clue output.
 */

//! One message per clue output, in Round-1 slot order (height ascending, then
//! output order). Every message has a fixed size bound, so all of them fit the
//! same slot.

use crate::params::{OmrError, PIR_SLOT_BYTES};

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

/// Fixed fields: height, block hash, prev hash, tx hash, output index,
/// func code, coin, and the two u16 length prefixes.
const FIXED_BYTES: usize = 4 + 32 + 32 + 32 + 4 + 1 + 32 + 2 + 2;

/// Largest encoded [`PirMessage`].
pub const PIR_MESSAGE_MAX_BYTES: usize = FIXED_BYTES + MAX_PIR_NOTE_BYTES + MAX_PIR_METADATA_BYTES;

const _: () = assert!(PIR_MESSAGE_MAX_BYTES + 2 <= PIR_SLOT_BYTES);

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
    /// server then gives the output no slot in either round, does not count it,
    /// and the recipient finds it with trial decryption.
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

/// Pack an encoded message into its slot:
/// `length u16 LE || message || zero padding`.
pub fn encode_fixed_slot(message: &[u8]) -> Result<[u8; PIR_SLOT_BYTES], OmrError> {
    if message.len() > PIR_MESSAGE_MAX_BYTES {
        return Err("PIR entry exceeds PIR_MESSAGE_MAX_BYTES".into());
    }
    let mut slot = [0u8; PIR_SLOT_BYTES];
    slot[..2].copy_from_slice(&(message.len() as u16).to_le_bytes());
    slot[2..2 + message.len()].copy_from_slice(message);
    Ok(slot)
}

/// Unpack a slot. Rejects a wrong size, a length past the bound and padding
/// that is not zero.
pub fn decode_fixed_slot(slot: &[u8]) -> Result<PirMessage, OmrError> {
    if slot.len() != PIR_SLOT_BYTES {
        return Err(format!(
            "PIR slot is {} bytes (expected {PIR_SLOT_BYTES})",
            slot.len()
        )
        .into());
    }
    let len = usize::from(u16::from_le_bytes([slot[0], slot[1]]));
    if len > PIR_MESSAGE_MAX_BYTES {
        return Err("PIR slot length exceeds PIR_MESSAGE_MAX_BYTES".into());
    }
    let (message, padding) = slot[2..].split_at(len);
    if padding.iter().any(|&b| b != 0) {
        return Err("PIR slot padding is not zero".into());
    }
    PirMessage::decode(message)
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
        assert!(message(10, 1, MAX_PIR_NOTE_BYTES + 1).encode().is_none());
        assert!(PirMessage::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn fixed_slot_roundtrip_and_bounds() {
        for note in [0, 1, 60, MAX_PIR_NOTE_BYTES] {
            let m = message(10, 1, note);
            let mut slot = encode_fixed_slot(&m.encode().unwrap()).unwrap();
            assert_eq!(decode_fixed_slot(&slot).unwrap(), m);
            slot[PIR_SLOT_BYTES - 1] = 1;
            let err = decode_fixed_slot(&slot).unwrap_err();
            assert!(err.0.contains("padding"), "{err}");
        }
        assert!(encode_fixed_slot(&[0; PIR_MESSAGE_MAX_BYTES + 1]).is_err());
        let mut long = [0u8; PIR_SLOT_BYTES];
        patch_u16(&mut long, 0, PIR_MESSAGE_MAX_BYTES as u16 + 1);
        assert!(decode_fixed_slot(&long).unwrap_err().0.contains("length"));
        assert!(decode_fixed_slot(&long[1..]).is_err());
        assert!(decode_fixed_slot(&[0; PIR_SLOT_BYTES]).is_err());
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
}
