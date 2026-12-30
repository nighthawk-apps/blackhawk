//! Properties of the public rules, 256 random cases each, and of whole
//! Round-2 fetches, 8 cases.

mod common;

use blackhawk_unifomr::*;
use common::{fetch, session, window, Session};
use proptest::collection::vec;
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Block counts of a window with 1 to about 3,000 messages.
fn block_counts() -> impl Strategy<Value = Vec<u32>> {
    vec(prop_oneof![3 => 0..4u32, 1 => 0..60u32], 1..200)
        .prop_filter("empty window", |c| c.iter().sum::<u32>() > 0)
}

fn public(start: u32, counts: &[u32], hash: [u8; 32]) -> (SlotHeights, BucketLayout) {
    let heights = SlotHeights::from_counts(start, counts.iter().copied()).unwrap();
    let layout = BucketLayout::new(heights.message_count(), &hash).unwrap();
    (heights, layout)
}

/// Size of the largest assignment of slots to distinct buckets.
fn largest_matching(edges: &[Vec<usize>], used: &mut [Option<usize>]) -> usize {
    fn go(i: usize, e: &[Vec<usize>], used: &mut [Option<usize>], seen: &mut Vec<usize>) -> bool {
        for &b in &e[i] {
            if seen.contains(&b) {
                continue;
            }
            seen.push(b);
            if used[b].is_none_or(|other| go(other, e, used, seen)) {
                used[b] = Some(i);
                return true;
            }
        }
        false
    }
    (0..edges.len())
        .filter(|&i| go(i, edges, used, &mut Vec::new()))
        .count()
}

/// Buckets of a slot, from the wire description.
fn buckets(hash: &[u8; 32], slot: u32) -> Vec<usize> {
    let mut h = blake3::Hasher::new();
    h.update(UNIFOMR_PBC_DOMAIN)
        .update(hash)
        .update(&slot.to_le_bytes());
    let mut stream = h.finalize_xof();
    let mut order: Vec<usize> = (0..PIR_BUCKETS).collect();
    for j in 0..PIR_HASH_COUNT {
        let mut word = [0; 8];
        stream.fill(&mut word);
        order.swap(
            j,
            j + (u64::from_le_bytes(word) % (PIR_BUCKETS - j) as u64) as usize,
        );
    }
    order.truncate(PIR_HASH_COUNT);
    order
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn slot_heights_roundtrip(start in 0..u32::MAX - 4096, counts in block_counts()) {
        let heights = SlotHeights::from_counts(start, counts.iter().copied()).unwrap();
        let end = heights.end_height();
        let bytes = heights.to_bytes();
        prop_assert_eq!(bytes.len(), SlotHeights::encoded_len(counts.len()));
        prop_assert_eq!(&SlotHeights::from_bytes(&bytes, start, end).unwrap(), &heights);
        let slots: Vec<u32> = (0..heights.message_count())
            .map(|s| heights.height(s).unwrap())
            .collect();
        prop_assert_eq!(&SlotHeights::from_slots(start, end, &slots).unwrap(), &heights);
        for (i, &n) in counts.iter().enumerate() {
            let range = heights.slots(start + i as u32);
            prop_assert_eq!(range.len(), n as usize);
            prop_assert!(range.clone().all(|s| slots[s] == start + i as u32));
        }
    }

    /// Whatever matches, the request covers whole blocks up to the first one
    /// that does not fit, and stops there only if it really does not fit.
    #[test]
    fn schedules_never_skip_a_match(
        start in 0..u32::MAX - 4096,
        counts in block_counts(),
        hash in any::<[u8; 32]>(),
        picks in vec(any::<prop::sample::Index>(), 0..60),
    ) {
        let (heights, layout) = public(start, &counts, hash);
        let n = heights.message_count();
        let matches: BTreeSet<usize> = picks.iter().map(|p| p.index(n)).collect();
        let shuffled: Vec<usize> = matches.iter().rev().copied().collect();
        let schedule = Schedule::new(&layout, &heights, &shuffled).unwrap();
        let limit = schedule.overflow_height();

        let below = |h: Option<u32>| -> Vec<u32> {
            matches
                .iter()
                .filter(|&&s| h.is_none_or(|h| heights.height(s).unwrap() < h))
                .map(|&s| s as u32)
                .collect()
        };
        prop_assert_eq!(schedule.slots(), below(limit));
        prop_assert!(schedule.slots().len() <= PIR_MATCH_CAP);
        if matches.is_empty() {
            prop_assert_eq!(limit, None);
        }

        let fits = |slots: &[u32]| {
            let edges: Vec<_> = slots.iter().map(|&s| buckets(&hash, s)).collect();
            slots.len() <= PIR_MATCH_CAP
                && largest_matching(&edges, &mut vec![None; PIR_BUCKETS]) == slots.len()
        };
        prop_assert!(fits(schedule.slots()));
        if let Some(h) = limit {
            prop_assert!(matches.iter().any(|&s| heights.height(s) == Some(h)));
            prop_assert!(!fits(&below(h.checked_add(1))));
        }
    }

    /// Segments cover every block from the wallet's position to the tip once,
    /// and every UnifOMR window is one the server can serve.
    #[test]
    fn plans_cover_every_block_once(
        first_group in 0..1000u32,
        totals in vec(prop_oneof![0..5_000u32, 20_000..80_000u32], 0..12),
        known in 0..12usize,
        open_blocks in 0..RANGE_BLOCKS,
        from in any::<prop::sample::Index>(),
        seed in any::<u64>(),
    ) {
        let base = first_group * MAX_WINDOW_BLOCKS;
        let blocks = totals.len() as u32 * RANGE_BLOCKS + open_blocks;
        prop_assume!(blocks > 0);
        let tip = base + blocks - 1;
        let counts: Vec<RangeCount> = totals.iter().map(|&t| range_count(t, seed)).collect();
        let counts = &counts[..known.min(counts.len())];
        let all = plan_sync(base, tip, counts).unwrap();

        let mut next = base;
        for s in &all {
            prop_assert_eq!(s.start_height, next);
            prop_assert!(s.start_height <= s.end_height);
            next = s.end_height + 1;
            if s.retrieval == Retrieval::Unifomr {
                let messages = s.messages.unwrap();
                prop_assert!(messages >= MIN_WINDOW_MESSAGES);
                prop_assert!(messages as usize <= MAX_OMR_MESSAGES);
                prop_assert_eq!(
                    s.start_height / MAX_WINDOW_BLOCKS,
                    s.end_height / MAX_WINDOW_BLOCKS
                );
            }
        }
        prop_assert_eq!(next, tip + 1);
        let counted: u64 = all.iter().filter_map(|s| s.messages).map(u64::from).sum();
        prop_assert_eq!(counted, counts.iter().map(|c| u64::from(c.total)).sum::<u64>());

        // Another wallet, further along, makes the same requests from there on.
        let from = base + from.index(blocks as usize) as u32;
        let skipped = (group_first_range(from) - base / RANGE_BLOCKS) as usize;
        let rest = plan_sync(from, tip, counts.get(skipped..).unwrap_or(&[])).unwrap();
        if skipped <= counts.len() {
            prop_assert!(all.ends_with(&rest));
            prop_assert!(rest[0].contains(from));
        }
    }

    #[test]
    fn key_versions_only_grow(offers in vec((0..5u64, 0..3u8), 1..20)) {
        let mut known: Option<(u64, Vec<u8>)> = None;
        for (version, key) in offers {
            let before = known.clone();
            let held = known.as_ref().map(|(v, k)| (*v, k.as_slice()));
            if check_key_update(held, version, &[key]).is_ok() {
                known = Some((version, vec![key]));
            }
            if let (Some(b), Some(a)) = (before, &known) {
                prop_assert!(a.0 > b.0 || *a == b);
            }
        }
    }

    #[test]
    fn messages_survive_their_slot(
        height: u32,
        hash: [u8; 32],
        index in 0..=MAX_PIR_OUTPUT_INDEX,
        note in vec(any::<u8>(), 0..=MAX_PIR_NOTE_BYTES),
        meta in vec(any::<u8>(), 0..=MAX_PIR_METADATA_BYTES),
    ) {
        let message = PirMessage {
            height,
            block_hash: hash,
            prev_hash: hash,
            tx_hash: hash,
            output_index: index,
            func_code: 3,
            coin: hash,
            encrypted_note: note,
            omr_metadata_enc: meta,
        };
        let slot = encode_fixed_slot(&message.encode().unwrap()).unwrap();
        prop_assert_eq!(decode_fixed_slot(&slot).unwrap(), message);
    }
}

/// A range with `total` messages spread unevenly over its blocks.
fn range_count(total: u32, seed: u64) -> RangeCount {
    if !needs_block_counts(total) {
        return total.into();
    }
    let mut blocks = vec![0u32; RANGE_BLOCKS as usize];
    let mut left = total;
    let mut x = seed | 1;
    while left > 0 {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let n = ((x >> 40) as u32 % 40_000).min(left);
        blocks[(x >> 20) as usize % RANGE_BLOCKS as usize] += n;
        left -= n;
    }
    RangeCount {
        total,
        blocks: Some(blocks),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    /// The server sees the same sizes for no match, some and too many, and
    /// the wallet gets exactly the scheduled messages.
    #[test]
    fn round_two_has_one_shape(
        n in 25..300usize,
        per_block in 1..12usize,
        some in 1..=PIR_MATCH_CAP,
        many in PIR_MATCH_CAP + 1..25,
        seed: u64,
    ) {
        static SESSION: OnceLock<Session> = OnceLock::new();
        let s = SESSION.get_or_init(|| session(77));
        let w = window(n, per_block);
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(seed);
        let mut shapes = Vec::new();
        for k in [0, some, many] {
            let picked = rand::seq::index::sample(&mut rng, n, k).into_vec();
            let got = fetch(s, &w, &picked);
            let messages = got.messages.unwrap();
            let slots: Vec<u32> = messages.iter().map(|(slot, _)| *slot).collect();
            prop_assert_eq!(&slots, got.schedule.slots());
            prop_assert!(messages.iter().all(|(i, m)| *m == w.messages[*i as usize]));
            prop_assert_eq!(k > PIR_MATCH_CAP, got.schedule.overflow_height().is_some());
            let sizes = |v: &[Vec<u8>]| v.iter().map(Vec::len).collect::<Vec<_>>();
            shapes.push((sizes(got.request.ciphertexts()), sizes(&got.response)));
        }
        prop_assert_eq!(&shapes[0], &shapes[1]);
        prop_assert_eq!(&shapes[0], &shapes[2]);
    }
}
