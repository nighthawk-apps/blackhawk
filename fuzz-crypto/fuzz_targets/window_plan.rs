//! Message counts per range are published by the server and decide which
//! requests a wallet makes.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<8>() else {
        return;
    };
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let from = word(&head[..4]);
    let tip = from.saturating_add(word(&head[4..]) % 20_000);
    let counts: Vec<RangeCount> = rest
        .as_chunks::<4>()
        .0
        .iter()
        .take(64)
        .map(|c| {
            let total = word(c);
            // Put the whole count in two blocks, sometimes without detail.
            let blocks = (c[0] & 7 != 0).then(|| {
                let mut blocks = vec![0; RANGE_BLOCKS as usize];
                blocks[usize::from(c[1])] = total / 2;
                blocks[512 + usize::from(c[2])] = total - total / 2;
                blocks
            });
            RangeCount { total, blocks }
        })
        .collect();
    let Ok(plan) = plan_sync(from, tip, &counts) else {
        return;
    };
    assert!(plan.first().is_some_and(|s| s.contains(from)));
    assert!(plan.last().is_some_and(|s| s.end_height == tip));
    for pair in plan.windows(2) {
        assert_eq!(pair[0].end_height + 1, pair[1].start_height);
    }
    for s in plan.iter().filter(|s| s.retrieval == Retrieval::Unifomr) {
        let messages = s.messages.unwrap() as usize;
        assert!((MIN_WINDOW_MESSAGES as usize..=MAX_OMR_MESSAGES).contains(&messages));
        assert!(s.end_height - s.start_height < MAX_WINDOW_BLOCKS);
    }
});
