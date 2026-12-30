//! Time one UnifOMR v4 Round 2 on this machine.
//!
//! `cargo run --release -p blackhawk-unifomr --example compact_pir_timing -- [messages] [runs]`
//!
//! Prints medians. The defaults are 4,096 messages and 15 runs.

use blackhawk_unifomr::*;
use std::sync::Arc;
use std::time::Instant;

fn message(slot: u32) -> Vec<u8> {
    let id = *blake3::hash(&slot.to_le_bytes()).as_bytes();
    PirMessage {
        height: 1000,
        block_hash: [1; 32],
        prev_hash: [0; 32],
        tx_hash: id,
        output_index: 0,
        func_code: 3,
        coin: id,
        encrypted_note: vec![id[0]; 330],
        omr_metadata_enc: vec![id[1]; 120],
    }
    .encode()
    .expect("message fits")
}

fn median(runs: usize, mut f: impl FnMut()) -> f64 {
    let mut ms: Vec<f64> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    ms.sort_by(f64::total_cmp);
    ms[runs / 2]
}

fn main() -> Result<(), OmrError> {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<usize>());
    let mut arg = |default| args.next().and_then(Result::ok).unwrap_or(default);
    let (n, runs) = (arg(4096), arg(15).max(1));

    let hash = [1; 32];
    let messages = Arc::new((0..n as u32).map(message).collect::<Vec<_>>());
    let heights = SlotHeights::from_counts(1000, [n as u32].into_iter())?;
    let matches: Vec<usize> = (0..n.min(12)).collect();

    let client = CompactPirClient::from_seed(&[7; 32])?;
    let key_bytes = client.build_eval_key(1)?;
    let key = CompactPirEvalKey::from_bytes(&key_bytes)?;
    let db = CompactPirDatabase::new(Arc::clone(&messages), &hash)?;
    let layout = BucketLayout::new(n, &hash)?;
    let schedule = Schedule::new(&layout, &heights, &matches)?;
    let request = client.build_request(&layout, &schedule)?;
    let query = CompactPirQuery::parse(request.ciphertexts())?;
    let response = db.answer(&key, &query)?;
    let fetched = client.decode_response(&layout, &heights, &request, &response)?;
    assert_eq!(fetched.len(), matches.len());

    let up: usize = request.ciphertexts().iter().map(Vec::len).sum();
    let down: usize = response.iter().map(Vec::len).sum();
    println!(
        "messages {n}, bucket plaintexts {}, threads {}, runs {runs}",
        layout.bucket_plaintexts(),
        rayon::current_num_threads()
    );
    println!(
        "evaluation key {} bytes, request {up} bytes, response {down} bytes",
        key_bytes.len()
    );
    let row = |name: &str, ms: f64| println!("{name:<28}{ms:>9.1} ms");
    row(
        "server: parse key",
        median(runs, || drop(CompactPirEvalKey::from_bytes(&key_bytes))),
    );
    row(
        "server: lay out window",
        median(runs, || {
            drop(CompactPirDatabase::new(Arc::clone(&messages), &hash))
        }),
    );
    row(
        "server: parse request",
        median(runs, || drop(CompactPirQuery::parse(request.ciphertexts()))),
    );
    row(
        "server: answer",
        median(runs, || drop(db.answer(&key, &query))),
    );
    row(
        "wallet: evaluation key",
        median(runs, || drop(client.build_eval_key(1))),
    );
    row(
        "wallet: layout and request",
        median(runs, || {
            let layout = BucketLayout::new(n, &hash);
            drop(layout.and_then(|l| client.build_request(&l, &schedule)));
        }),
    );
    row(
        "wallet: decode response",
        median(runs, || {
            drop(client.decode_response(&layout, &heights, &request, &response));
        }),
    );
    Ok(())
}
