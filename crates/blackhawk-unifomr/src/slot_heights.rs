/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Block heights of a window's message slots, as one count per block.
 */

//! Which block each message slot of a window belongs to.
//!
//! Slots are ordered by height, so a window is described by its first height
//! and the number of slots in each block:
//! `start_height u32 LE || count u16 LE` for every block of the window. That
//! is 8,196 bytes for 4,096 blocks, whatever the number of messages.

use crate::params::{OmrError, MAX_OMR_MESSAGES};
use crate::window::MAX_WINDOW_BLOCKS;
use std::ops::Range;

/// Slot counts of a contiguous block range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotHeights {
    start: u32,
    /// `ends[i]` is the number of slots in blocks `start..=start + i`.
    ends: Vec<u32>,
}

/// Blocks in `start..=end`, bounded by [`MAX_WINDOW_BLOCKS`].
fn block_count(start: u32, end: u32) -> Result<usize, OmrError> {
    match end.checked_sub(start) {
        Some(d) if d < MAX_WINDOW_BLOCKS => Ok(d as usize + 1),
        _ => Err(format!("window {start}..={end} is not 1 to {MAX_WINDOW_BLOCKS} blocks").into()),
    }
}

impl SlotHeights {
    /// Encoded length of a window of `blocks` blocks.
    pub const fn encoded_len(blocks: usize) -> usize {
        4 + 2 * blocks
    }

    /// From the number of slots in each block, starting at `start`.
    pub fn from_counts(
        start: u32,
        counts: impl ExactSizeIterator<Item = u32>,
    ) -> Result<Self, OmrError> {
        let blocks = counts.len();
        let end = u32::try_from(blocks)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| start.checked_add(n))
            .ok_or("window has no blocks or ends past the last height")?;
        block_count(start, end)?;
        let mut total = 0u32;
        let mut ends = Vec::with_capacity(blocks);
        for count in counts {
            total = total
                .checked_add(count)
                .filter(|&t| t as usize <= MAX_OMR_MESSAGES)
                .ok_or_else(|| format!("window has more than {MAX_OMR_MESSAGES} messages"))?;
            ends.push(total);
        }
        Ok(Self { start, ends })
    }

    /// From the height of every slot of the window `start..=end`. Heights must
    /// be in non-decreasing order.
    pub fn from_slots(start: u32, end: u32, heights: &[u32]) -> Result<Self, OmrError> {
        let mut counts = vec![0u32; block_count(start, end)?];
        if heights.windows(2).any(|w| w[1] < w[0]) {
            return Err("slot heights are not in order".into());
        }
        for &h in heights {
            if !(start..=end).contains(&h) {
                return Err(format!("slot height {h} is outside {start}..={end}").into());
            }
            counts[(h - start) as usize] += 1;
        }
        Self::from_counts(start, counts.into_iter())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.ends.len()));
        out.extend_from_slice(&self.start.to_le_bytes());
        let mut before = 0;
        for &end in &self.ends {
            // At most MAX_OMR_MESSAGES = 32,768, so this fits.
            out.extend_from_slice(&((end - before) as u16).to_le_bytes());
            before = end;
        }
        out
    }

    /// Decode the slot counts of the window `start..=end` that was asked for.
    /// The encoding must cover exactly that window.
    pub fn from_bytes(bytes: &[u8], start: u32, end: u32) -> Result<Self, OmrError> {
        let blocks = block_count(start, end)?;
        if bytes.len() != Self::encoded_len(blocks) {
            return Err(format!(
                "slot heights are {} bytes, expected {} for {blocks} blocks",
                bytes.len(),
                Self::encoded_len(blocks)
            )
            .into());
        }
        let (head, counts) = bytes.split_at(4);
        if head != start.to_le_bytes() {
            return Err("slot heights start at another height".into());
        }
        let (counts, _) = counts.as_chunks::<2>();
        Self::from_counts(
            start,
            counts.iter().map(|c| u32::from(u16::from_le_bytes(*c))),
        )
    }

    pub fn start_height(&self) -> u32 {
        self.start
    }

    pub fn end_height(&self) -> u32 {
        self.start + (self.ends.len() - 1) as u32
    }

    pub fn message_count(&self) -> usize {
        self.ends.last().map_or(0, |&n| n as usize)
    }

    /// Height of a slot, or `None` outside the window's messages.
    pub fn height(&self, slot: usize) -> Option<u32> {
        if slot >= self.message_count() {
            return None;
        }
        let block = self.ends.partition_point(|&end| end as usize <= slot);
        Some(self.start + block as u32)
    }

    /// Slots of the block at `height`; empty outside the window.
    pub fn slots(&self, height: u32) -> Range<usize> {
        let Some(&end) = height
            .checked_sub(self.start)
            .and_then(|i| self.ends.get(i as usize))
        else {
            return 0..0;
        };
        let first = match height - self.start {
            0 => 0,
            i => self.ends[i as usize - 1],
        };
        first as usize..end as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heights_and_slots_agree() {
        let heights = [10, 10, 12, 15, 15, 15];
        let s = SlotHeights::from_slots(9, 16, &heights).unwrap();
        assert_eq!((s.start_height(), s.end_height()), (9, 16));
        assert_eq!(s.message_count(), 6);
        for (slot, &h) in heights.iter().enumerate() {
            assert_eq!(s.height(slot), Some(h));
            assert!(s.slots(h).contains(&slot));
        }
        assert_eq!(s.height(6), None);
        assert_eq!(s.slots(11), 2..2);
        assert!(s.slots(8).is_empty() && s.slots(17).is_empty());
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), SlotHeights::encoded_len(8));
        assert_eq!(SlotHeights::from_bytes(&bytes, 9, 16).unwrap(), s);
    }

    #[test]
    fn rejects_bad_windows() {
        assert!(SlotHeights::from_slots(10, 12, &[11, 10]).is_err());
        assert!(SlotHeights::from_slots(10, 12, &[9]).is_err());
        assert!(SlotHeights::from_slots(10, 12, &[13]).is_err());
        assert!(SlotHeights::from_slots(10, 9, &[]).is_err());
        assert!(SlotHeights::from_slots(0, MAX_WINDOW_BLOCKS, &[]).is_err());
        assert!(SlotHeights::from_counts(0, [].into_iter()).is_err());
        assert!(SlotHeights::from_counts(u32::MAX, [1, 1].into_iter()).is_err());
        assert!(SlotHeights::from_counts(0, [32_768].into_iter()).is_ok());
        assert!(SlotHeights::from_counts(0, [32_768, 1].into_iter()).is_err());
    }

    #[test]
    fn decoding_checks_the_requested_window() {
        let s = SlotHeights::from_slots(1024, 2047, &[1024, 2047]).unwrap();
        let bytes = s.to_bytes();
        assert!(SlotHeights::from_bytes(&bytes, 1024, 2046).is_err());
        assert!(SlotHeights::from_bytes(&bytes, 1025, 2048).is_err());
        assert!(SlotHeights::from_bytes(&bytes[..bytes.len() - 1], 1024, 2047).is_err());
        assert!(SlotHeights::from_bytes(&[], 1024, 2047).is_err());
        // 1,024 blocks of 65,535 messages each.
        let mut full = 1024u32.to_le_bytes().to_vec();
        full.resize(bytes.len(), 0xFF);
        assert!(SlotHeights::from_bytes(&full, 1024, 2047).is_err());
    }
}
