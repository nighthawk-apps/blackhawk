//! Ephemeral keys of notes, published by anyone. The fast backend must agree
//! with the reference curve on every batch.
#![no_main]

use blackhawk_scan::{agree_batch_with, prepare, Backend};
use libfuzzer_sys::fuzz_target;
use pasta_curves::group::ff::FromUniformBytes;
use pasta_curves::group::{Group, GroupEncoding};
use pasta_curves::pallas;

fuzz_target!(|data: &[u8]| {
    let Some((seed, rest)) = data.split_first_chunk::<64>() else {
        return;
    };
    let k = pallas::Scalar::from_uniform_bytes(seed);
    let points: Vec<pallas::Point> = rest
        .as_chunks::<32>()
        .0
        .iter()
        .take(16)
        .filter_map(|c| Option::from(pallas::Point::from_bytes(c)))
        .collect();
    let prepared = prepare(&points);
    assert_eq!(prepared.len(), points.len());
    for (point, e) in points.iter().zip(&prepared) {
        assert_eq!(e.is_none(), bool::from(point.is_identity()));
        assert!(e.as_ref().is_none_or(|e| *e.encoded() == point.to_bytes()));
    }
    let keys: Vec<_> = prepared.iter().flatten().collect();
    let expected: Vec<Option<[u8; 32]>> = points
        .iter()
        .filter(|p| !bool::from(p.is_identity()))
        .map(|p| {
            let shared = p * k;
            (!bool::from(shared.is_identity())).then(|| shared.to_bytes())
        })
        .collect();
    for backend in [Backend::Zakura, Backend::Glv] {
        assert_eq!(agree_batch_with(backend, &k, &keys), expected);
    }
});
