/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Probabilistic batch code: which bucket holds which message, and which
 * matches one request can fetch.
 */

//! The public bucket layout of a window and the private choice of what to
//! fetch from it.
//!
//! Every message is stored in [`PIR_HASH_COUNT`] of [`PIR_BUCKETS`] buckets,
//! chosen by a hash of the window's end hash and the slot number. A request
//! fetches one plaintext from every bucket, so up to [`PIR_MATCH_CAP`] matches
//! are fetched together by giving each its own bucket. The layout depends on
//! public data only and is the same on the server and in every wallet.
//!
//! When the matches do not all fit, [`Schedule`] keeps the longest run of
//! complete blocks that does and names the first block that is missing. The
//! request looks the same either way.

use crate::params::{
    OmrError, MAX_OMR_MESSAGES, PIR_BUCKETS, PIR_HASH_COUNT, PIR_MATCH_CAP,
    PIR_POSITIONS_PER_QUERY, PIR_SLOTS_PER_PLAINTEXT, UNIFOMR_PBC_DOMAIN,
};
use crate::slot_heights::SlotHeights;

/// Public layout of one window: the messages in each bucket.
pub struct BucketLayout {
    window_end_hash: [u8; 32],
    choices: Vec<[u8; PIR_HASH_COUNT]>,
    /// Slots of each bucket, in ascending order.
    members: Vec<Vec<u32>>,
    bucket_plaintexts: usize,
}

/// The distinct buckets of one slot: a partial Fisher-Yates shuffle of
/// `0..PIR_BUCKETS` driven by `u64 LE` words of the BLAKE3 output stream.
fn bucket_choices(window_end_hash: &[u8; 32], slot: u32) -> [u8; PIR_HASH_COUNT] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(UNIFOMR_PBC_DOMAIN);
    hasher.update(window_end_hash);
    hasher.update(&slot.to_le_bytes());
    let mut stream = hasher.finalize_xof();
    let mut order: [u8; PIR_BUCKETS] = std::array::from_fn(|b| b as u8);
    std::array::from_fn(|j| {
        let mut word = [0u8; 8];
        stream.fill(&mut word);
        let left = (PIR_BUCKETS - j) as u64;
        order.swap(j, j + (u64::from_le_bytes(word) % left) as usize);
        order[j]
    })
}

impl BucketLayout {
    /// Layout of a window of `message_count` messages whose last block has
    /// hash `window_end_hash`.
    pub fn new(message_count: usize, window_end_hash: &[u8; 32]) -> Result<Self, OmrError> {
        if !(1..=MAX_OMR_MESSAGES).contains(&message_count) {
            return Err(format!(
                "window has {message_count} messages (expected 1 to {MAX_OMR_MESSAGES})"
            )
            .into());
        }
        let choices: Vec<_> = (0..message_count as u32)
            .map(|slot| bucket_choices(window_end_hash, slot))
            .collect();
        let mut members = vec![Vec::new(); PIR_BUCKETS];
        for (slot, buckets) in choices.iter().enumerate() {
            for &b in buckets {
                members[usize::from(b)].push(slot as u32);
            }
        }
        let largest = members.iter().map(Vec::len).max().unwrap_or(0);
        let bucket_plaintexts = largest.div_ceil(PIR_SLOTS_PER_PLAINTEXT);
        // Not reachable by chance: the mean is 781 plaintexts at the message limit.
        if bucket_plaintexts > PIR_POSITIONS_PER_QUERY {
            return Err("window has a bucket that is too large".into());
        }
        Ok(Self {
            window_end_hash: *window_end_hash,
            choices,
            members,
            bucket_plaintexts,
        })
    }

    pub fn window_end_hash(&self) -> &[u8; 32] {
        &self.window_end_hash
    }

    pub fn message_count(&self) -> usize {
        self.choices.len()
    }

    /// Plaintexts reserved for every bucket (`M`): those of the largest one.
    pub fn bucket_plaintexts(&self) -> usize {
        self.bucket_plaintexts
    }

    /// Ciphertexts in a request for this window.
    pub fn query_ciphertexts(&self) -> usize {
        (PIR_BUCKETS * self.bucket_plaintexts).div_ceil(PIR_POSITIONS_PER_QUERY)
    }

    /// Approximate heap bytes of the layout.
    pub fn approx_bytes(&self) -> usize {
        self.choices.len() * PIR_HASH_COUNT * (1 + size_of::<u32>())
    }

    /// Slots of a bucket, in the order they are packed into plaintexts.
    pub(crate) fn members(&self, bucket: usize) -> &[u32] {
        &self.members[bucket]
    }

    /// Slots packed into one plaintext of a bucket. Empty past the bucket's end.
    pub(crate) fn plaintext_slots(&self, bucket: usize, plaintext: usize) -> &[u32] {
        self.members[bucket]
            .chunks(PIR_SLOTS_PER_PLAINTEXT)
            .nth(plaintext)
            .unwrap_or(&[])
    }

    /// Plaintext of `bucket` that holds `slot`.
    pub(crate) fn plaintext_of(&self, bucket: usize, slot: u32) -> Option<usize> {
        let at = self.members[bucket].binary_search(&slot).ok()?;
        Some(at / PIR_SLOTS_PER_PLAINTEXT)
    }
}

/// Slot fetched from each bucket.
type Buckets = [Option<u32>; PIR_BUCKETS];

/// Give `slot` a bucket, moving others along an augmenting path if needed.
fn place(layout: &BucketLayout, slot: u32, buckets: &mut Buckets, seen: &mut u32) -> bool {
    for &b in &layout.choices[slot as usize] {
        if *seen & (1 << b) != 0 {
            continue;
        }
        *seen |= 1 << b;
        let b = usize::from(b);
        let free = match buckets[b] {
            None => true,
            Some(other) => place(layout, other, buckets, seen),
        };
        if free {
            buckets[b] = Some(slot);
            return true;
        }
    }
    false
}

/// What one Round-2 request fetches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    buckets: Buckets,
    slots: Vec<u32>,
    overflow_height: Option<u32>,
}

impl Schedule {
    /// Assign the matching `slots` of a window to buckets.
    ///
    /// Blocks are added in height order, each one completely or not at all,
    /// until the next block would exceed [`PIR_MATCH_CAP`] matches or cannot be
    /// placed. That block is [`Self::overflow_height`]. Slots may be in any
    /// order. The caller can leave out slots of blocks it has already read;
    /// the request has the same shape.
    pub fn new(
        layout: &BucketLayout,
        heights: &SlotHeights,
        slots: &[usize],
    ) -> Result<Self, OmrError> {
        if heights.message_count() != layout.message_count() {
            return Err("slot heights and bucket layout describe different windows".into());
        }
        let mut wanted = Vec::with_capacity(slots.len());
        for &slot in slots {
            let height = heights
                .height(slot)
                .ok_or_else(|| format!("matching slot {slot} is outside the window"))?;
            wanted.push((height, slot as u32));
        }
        wanted.sort_unstable();
        wanted.dedup();

        let mut schedule = Self {
            buckets: [None; PIR_BUCKETS],
            slots: Vec::with_capacity(PIR_MATCH_CAP),
            overflow_height: None,
        };
        for block in wanted.chunk_by(|a, b| a.0 == b.0) {
            let mut buckets = schedule.buckets;
            let fits = schedule.slots.len() + block.len() <= PIR_MATCH_CAP
                && block
                    .iter()
                    .all(|&(_, slot)| place(layout, slot, &mut buckets, &mut 0));
            if !fits {
                schedule.overflow_height = Some(block[0].0);
                break;
            }
            schedule.buckets = buckets;
            schedule.slots.extend(block.iter().map(|&(_, slot)| slot));
        }
        Ok(schedule)
    }

    /// Slots this request retrieves, ascending.
    pub fn slots(&self) -> &[u32] {
        &self.slots
    }

    /// First height with a match that this request does not retrieve.
    ///
    /// `None` means the window is complete. Otherwise the wallet may credit
    /// and mark as read only blocks below this height. It must not move past
    /// it until those blocks are read another way.
    pub fn overflow_height(&self) -> Option<u32> {
        self.overflow_height
    }

    /// Slot assigned to each bucket.
    pub(crate) fn buckets(&self) -> &Buckets {
        &self.buckets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(counts: &[u32]) -> (BucketLayout, SlotHeights) {
        let heights = SlotHeights::from_counts(100, counts.iter().copied()).unwrap();
        let layout = BucketLayout::new(heights.message_count(), &[7; 32]).unwrap();
        (layout, heights)
    }

    #[test]
    fn layout_is_frozen() {
        // Part of the wire format. The values were computed with a separate
        // Python implementation of WIRE.md.
        assert_eq!(bucket_choices(&[0; 32], 0), [11, 5, 13, 21]);
        assert_eq!(bucket_choices(&[0xAB; 32], 32_767), [17, 1, 13, 21]);
    }

    #[test]
    fn layout_bounds() {
        assert!(BucketLayout::new(0, &[0; 32]).is_err());
        assert!(BucketLayout::new(MAX_OMR_MESSAGES + 1, &[0; 32]).is_err());
        let one = BucketLayout::new(1, &[0; 32]).unwrap();
        assert_eq!((one.bucket_plaintexts(), one.query_ciphertexts()), (1, 1));
        let full = BucketLayout::new(MAX_OMR_MESSAGES, &[0; 32]).unwrap();
        assert!((781..=850).contains(&full.bucket_plaintexts()));
        assert!((19..=20).contains(&full.query_ciphertexts()));
    }

    #[test]
    fn a_block_is_fetched_completely_or_not_at_all() {
        // Matches: 18 in block 100, 3 in block 101, 1 in block 102.
        let (layout, heights) = window(&[1000, 1000, 1000]);
        let mut slots: Vec<usize> = (0..18).map(|i| i * 50).collect();
        slots.extend([1000, 1500, 1999, 2500]);
        let s = Schedule::new(&layout, &heights, &slots).unwrap();
        assert_eq!(s.overflow_height(), Some(101));
        assert_eq!(s.slots().len(), 18);
        // Block 102 alone would fit, but it comes after the overflow.
        assert!(s.slots().iter().all(|&slot| slot < 1000));
    }

    #[test]
    fn overflow_in_the_first_block_fetches_nothing() {
        let (layout, heights) = window(&[100, 100]);
        let slots: Vec<usize> = (0..=PIR_MATCH_CAP).collect();
        let s = Schedule::new(&layout, &heights, &slots).unwrap();
        assert_eq!((s.slots().len(), s.overflow_height()), (0, Some(100)));
        assert!(s.buckets().iter().all(Option::is_none));
    }

    #[test]
    fn rejects_foreign_slots_and_heights() {
        let (layout, heights) = window(&[5, 5]);
        assert!(Schedule::new(&layout, &heights, &[10]).is_err());
        assert!(Schedule::new(&layout, &heights, &[usize::MAX]).is_err());
        let (_, other) = window(&[5, 6]);
        assert!(Schedule::new(&layout, &other, &[1]).is_err());
        let s = Schedule::new(&layout, &heights, &[3, 1, 3]).unwrap();
        assert_eq!(s.slots(), [1, 3]);
    }
}
