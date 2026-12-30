/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * Which blocks are read with UnifOMR and which are downloaded in full.
 */

//! Window selection from public data.
//!
//! The server publishes the number of messages (clue outputs that get a slot)
//! in every closed range of 1,024 blocks. [`plan_sync`] turns those counts into
//! the requests a wallet makes. It is a function of the counts, the tip and the
//! wallet's position only, so every wallet at the same position makes the same
//! requests and no request depends on what the wallet received.
//!
//! Inside each aligned group of 4,096 blocks, smallest windows first:
//!
//! 1. a closed range of 1,024 blocks with at least [`MIN_WINDOW_MESSAGES`]
//!    messages is a UnifOMR window;
//! 2. then an aligned pair of closed ranges, both still unassigned, that
//!    reaches the minimum together;
//! 3. then the whole group, if none of it is assigned yet;
//! 4. everything else, including the open range at the tip, is downloaded in
//!    full and trial-decrypted.
//!
//! A range with more than [`MAX_OMR_MESSAGES`] messages is cut at block
//! boundaries into the longest runs that fit. Each run follows the same
//! minimum. A single block above the limit is always downloaded in full.
//!
//! A server that lies about a count can waste bandwidth or cause a full
//! download. It learns nothing about matches. Clients compare
//! [`Segment::messages`] with the slot counts of Round 1.

use crate::params::{OmrError, MAX_OMR_MESSAGES};

/// Blocks in one range with a published message count.
pub const RANGE_BLOCKS: u32 = 1024;

/// Ranges in one group. Windows never cross a group boundary.
pub const GROUP_RANGES: u32 = 4;

/// Most blocks in one UnifOMR window.
pub const MAX_WINDOW_BLOCKS: u32 = RANGE_BLOCKS * GROUP_RANGES;

/// Fewest messages for which a window is read with UnifOMR. Below about 2,000
/// messages a full download is smaller.
pub const MIN_WINDOW_MESSAGES: u32 = 2_560;

/// Published message count of one closed range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeCount {
    /// Messages in the whole range.
    pub total: u32,
    /// Messages per block. Needed only when [`needs_block_counts`] says so,
    /// and ignored otherwise.
    pub blocks: Option<Vec<u32>>,
}

impl From<u32> for RangeCount {
    fn from(total: u32) -> Self {
        Self {
            total,
            blocks: None,
        }
    }
}

/// How a segment is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retrieval {
    /// One UnifOMR window: one Round-1 digest and one Round-2 fetch.
    Unifomr,
    /// Download every output and trial-decrypt.
    Full,
}

/// A contiguous run of blocks read in one way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub start_height: u32,
    pub end_height: u32,
    /// Published message count; `None` for blocks without one (the tip).
    pub messages: Option<u32>,
    pub retrieval: Retrieval,
}

impl Segment {
    pub fn contains(&self, height: u32) -> bool {
        (self.start_height..=self.end_height).contains(&height)
    }
}

/// Whether a range must be split, so its per-block counts are needed too.
pub fn needs_block_counts(total: u32) -> bool {
    total as usize > MAX_OMR_MESSAGES
}

/// Index of the first range of the group that contains `height`. Counts passed
/// to [`plan_sync`] start here.
pub fn group_first_range(height: u32) -> u32 {
    height / MAX_WINDOW_BLOCKS * GROUP_RANGES
}

/// Number of ranges that end at or below `tip`.
pub fn closed_range_count(tip: u32) -> u32 {
    let blocks = u64::from(tip) + 1;
    (blocks / u64::from(RANGE_BLOCKS)) as u32
}

/// First height of a range. Callers keep `range <= closed_range_count(tip)`,
/// and only the range after the last closed one can overflow.
fn range_start(range: u32) -> Result<u32, OmrError> {
    range
        .checked_mul(RANGE_BLOCKS)
        .ok_or_else(|| "range is past the last height".into())
}

/// Every segment a wallet reads to get from `from_height` to `tip`, in order.
///
/// `counts` are the published counts of consecutive closed ranges, starting at
/// [`group_first_range`]`(from_height)`. Ranges the server left out are read in
/// full. The first segment can begin below `from_height`: a window is always
/// requested whole, and the wallet skips heights it has already read.
pub fn plan_sync(
    from_height: u32,
    tip: u32,
    counts: &[RangeCount],
) -> Result<Vec<Segment>, OmrError> {
    if from_height > tip {
        return Ok(Vec::new());
    }
    let first = group_first_range(from_height);
    let closed = closed_range_count(tip).saturating_sub(first) as usize;
    if counts.len() > closed {
        return Err(format!(
            "{} range counts, but only {closed} ranges are closed at height {tip}",
            counts.len()
        )
        .into());
    }
    let mut segments = Vec::new();
    for (g, group) in counts.chunks(GROUP_RANGES as usize).enumerate() {
        plan_group(first + g as u32 * GROUP_RANGES, group, &mut segments)?;
    }
    let after = first + counts.len() as u32;
    // The last closed range can end at u32::MAX; nothing follows it then.
    if let Ok(start_height) = range_start(after) {
        if start_height <= tip {
            segments.push(Segment {
                start_height,
                end_height: tip,
                messages: None,
                retrieval: Retrieval::Full,
            });
        }
    }
    segments.retain(|s| s.end_height >= from_height);
    Ok(segments)
}

/// Segments of one group, given the counts of its closed ranges.
fn plan_group(
    first_range: u32,
    counts: &[RangeCount],
    out: &mut Vec<Segment>,
) -> Result<(), OmrError> {
    // Ranges in the window that starts at each position; 0 while unassigned.
    let mut window = [0usize; GROUP_RANGES as usize];
    let mut taken = [false; GROUP_RANGES as usize];
    for size in [1, 2, GROUP_RANGES as usize] {
        for at in (0..counts.len()).step_by(size) {
            let Some(part) = counts.get(at..at + size) else {
                continue;
            };
            if taken[at..at + size].contains(&true) {
                continue;
            }
            let total: u64 = part.iter().map(|c| u64::from(c.total)).sum();
            // Ranges left for a pair or a group are below the minimum each, so
            // only a single range can exceed the limit. It is split below.
            if total >= u64::from(MIN_WINDOW_MESSAGES) {
                window[at] = size;
                taken[at..at + size].fill(true);
            }
        }
    }
    let mut at = 0;
    while at < counts.len() {
        let size = window[at].max(1);
        let start_height = range_start(first_range + at as u32)?;
        if needs_block_counts(counts[at].total) {
            split_range(start_height, &counts[at], out)?;
        } else {
            let total = counts[at..at + size].iter().map(|c| c.total).sum();
            out.push(Segment {
                start_height,
                end_height: start_height + (size as u32 * RANGE_BLOCKS - 1),
                messages: Some(total),
                retrieval: if window[at] == 0 {
                    Retrieval::Full
                } else {
                    Retrieval::Unifomr
                },
            });
        }
        at += size;
    }
    Ok(())
}

/// Cut a range above [`MAX_OMR_MESSAGES`] into runs of whole blocks.
fn split_range(start: u32, range: &RangeCount, out: &mut Vec<Segment>) -> Result<(), OmrError> {
    let blocks = range
        .blocks
        .as_deref()
        .ok_or_else(|| format!("range at height {start} needs per-block message counts"))?;
    let sum: u64 = blocks.iter().map(|&n| u64::from(n)).sum();
    if blocks.len() != RANGE_BLOCKS as usize || sum != u64::from(range.total) {
        return Err(format!("per-block counts of the range at height {start} are wrong").into());
    }
    let max = MAX_OMR_MESSAGES as u32;
    let mut push = |from: usize, to: usize, messages: u32| {
        if from < to {
            out.push(Segment {
                start_height: start + from as u32,
                end_height: start + (to as u32 - 1),
                messages: Some(messages),
                retrieval: if (MIN_WINDOW_MESSAGES..=max).contains(&messages) {
                    Retrieval::Unifomr
                } else {
                    Retrieval::Full
                },
            });
        }
    };
    let (mut from, mut total) = (0, 0u32);
    for (i, &n) in blocks.iter().enumerate() {
        if n > max {
            push(from, i, total);
            push(i, i + 1, n);
            (from, total) = (i + 1, 0);
        } else if total + n > max {
            push(from, i, total);
            (from, total) = (i, n);
        } else {
            total += n;
        }
    }
    push(from, blocks.len(), total);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Retrieval::{Full, Unifomr};
    use super::*;

    fn counts(totals: &[u32]) -> Vec<RangeCount> {
        totals.iter().map(|&t| t.into()).collect()
    }

    /// `(first range, ranges, retrieval)` of each segment of one closed group.
    fn group(totals: &[u32]) -> Vec<(u32, u32, Retrieval)> {
        let tip = totals.len() as u32 * RANGE_BLOCKS - 1;
        plan_sync(0, tip, &counts(totals))
            .unwrap()
            .iter()
            .map(|s| {
                let blocks = s.end_height - s.start_height + 1;
                (
                    s.start_height / RANGE_BLOCKS,
                    blocks / RANGE_BLOCKS,
                    s.retrieval,
                )
            })
            .collect()
    }

    #[test]
    fn smallest_window_first() {
        assert_eq!(group(&[2560]), [(0, 1, Unifomr)]);
        assert_eq!(group(&[2559]), [(0, 1, Full)]);
        assert_eq!(group(&[1280, 1280]), [(0, 2, Unifomr)]);
        assert_eq!(group(&[640, 640, 640, 640]), [(0, 4, Unifomr)]);
        assert_eq!(
            group(&[2000, 2000, 10, 10]),
            [(0, 2, Unifomr), (2, 1, Full), (3, 1, Full)]
        );
        // The quiet ranges next to a busy one are cheap to download.
        assert_eq!(
            group(&[100, 3000, 0, 0]),
            [(0, 1, Full), (1, 1, Unifomr), (2, 1, Full), (3, 1, Full)]
        );
        // Ranges 1 and 2 are not an aligned pair, and the group is not closed.
        assert_eq!(
            group(&[0, 2000, 2000]),
            [(0, 1, Full), (1, 1, Full), (2, 1, Full)]
        );
        assert_eq!(group(&[0, 2000, 2000, 0]), [(0, 4, Unifomr)]);
    }

    #[test]
    fn tip_and_missing_counts_are_read_in_full() {
        let plan = plan_sync(0, 2047 + 500, &counts(&[4000, 4000])).unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(
            plan[2],
            Segment {
                start_height: 2048,
                end_height: 2547,
                messages: None,
                retrieval: Full,
            }
        );
        let none = plan_sync(0, 5000, &[]).unwrap();
        assert_eq!((none.len(), none[0].end_height), (1, 5000));
        assert!(plan_sync(0, 1022, &counts(&[1])).is_err());
        assert!(plan_sync(9, 8, &[]).unwrap().is_empty());
    }

    #[test]
    fn position_only_drops_finished_segments() {
        let c = counts(&[4000, 100, 4000, 4000, 700, 700, 700, 700]);
        let all = plan_sync(0, 8191, &c).unwrap();
        let later = plan_sync(3000, 8191, &c).unwrap();
        assert!(all.ends_with(&later));
        assert!(later[0].contains(3000));
        // In the second group the counts start at its first range.
        let second = plan_sync(6000, 8191, &c[4..]).unwrap();
        assert_eq!(second, all[4..]);
        assert_eq!(second[0].start_height, 4096);
    }

    #[test]
    fn busy_ranges_split_at_blocks() {
        let mut blocks = vec![40u32; RANGE_BLOCKS as usize];
        blocks[100] = 32_769;
        blocks[200] = 32_768;
        let total = blocks.iter().sum();
        assert!(needs_block_counts(total));
        assert!(plan_sync(0, 1023, &counts(&[total])).is_err());
        let range = RangeCount {
            total,
            blocks: Some(blocks.clone()),
        };
        let plan = plan_sync(0, 1023, std::slice::from_ref(&range)).unwrap();
        let shape: Vec<_> = plan
            .iter()
            .map(|s| (s.start_height, s.end_height, s.retrieval))
            .collect();
        assert_eq!(
            shape,
            [
                (0, 99, Unifomr),
                (100, 100, Full), // one block above the limit
                (101, 199, Unifomr),
                (200, 200, Unifomr), // exactly at the limit
                (201, 1019, Unifomr),
                (1020, 1023, Full), // too few messages left
            ]
        );
        let mut wrong = range;
        wrong.total += 1;
        assert!(plan_sync(0, 1023, &[wrong]).is_err());
    }

    #[test]
    fn last_heights_do_not_overflow() {
        let from = u32::MAX - 10;
        let c = counts(&[3000, 3000, 3000, 3000]);
        let plan = plan_sync(from, u32::MAX, &c).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].end_height, u32::MAX);
        assert_eq!(plan_sync(from, u32::MAX, &c[..3]).unwrap().len(), 1);
        // The last range of all, split at blocks.
        let mut split = c;
        split[3] = RangeCount {
            total: 40 * RANGE_BLOCKS,
            blocks: Some(vec![40; RANGE_BLOCKS as usize]),
        };
        let plan = plan_sync(from, u32::MAX, &split).unwrap();
        assert_eq!(plan.last().unwrap().end_height, u32::MAX);
    }
}
