//! The optimized code against slow, independent versions of the same thing.

mod common;

use blackhawk_unifomr::*;
use common::*;
use fhe::bfv::{dot_product_scalar, Ciphertext, Encoding, EvaluationKey, Plaintext};
use fhe_traits::{DeserializeParametrized, FheEncoder, Serialize};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Round 2 with `fhe`'s own expansion and dot product.
fn stock_answer(key: &[u8], w: &Window, query: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let params = pir_bfv_params().unwrap();
    let key = EvaluationKey::from_bytes(&key[3..], &params).unwrap();
    let layout = w.db.layout();
    let m = layout.bucket_plaintexts();
    assert_eq!(query.len(), layout.query_ciphertexts());

    let mut buckets = vec![Vec::new(); PIR_BUCKETS];
    for slot in 0..w.messages.len() as u32 {
        for b in choices(&w.end_hash, slot) {
            buckets[b].push(w.messages[slot as usize].encode().unwrap());
        }
    }
    let mut sums: Vec<Option<Ciphertext>> = vec![None; PIR_BUCKETS];
    for (i, ct) in query.iter().enumerate() {
        let ct = Ciphertext::from_bytes(ct, &params).unwrap();
        let expanded = key.expands(&ct, PIR_POSITIONS_PER_QUERY).unwrap();
        for (b, messages) in buckets.iter().enumerate() {
            let (mut cts, mut pts) = (Vec::new(), Vec::new());
            for (p, chunk) in messages.chunks(PIR_SLOTS_PER_PLAINTEXT).enumerate() {
                let position = b * m + p;
                if position / PIR_POSITIONS_PER_QUERY != i {
                    continue;
                }
                let bits = format!("{:010b}", position % PIR_POSITIONS_PER_QUERY);
                let bits: String = bits.chars().rev().collect();
                cts.push(expanded[usize::from_str_radix(&bits, 2).unwrap()].clone());
                let bytes: Vec<u8> = chunk
                    .iter()
                    .flat_map(|m| encode_fixed_slot(m).unwrap())
                    .collect();
                let values: Vec<u64> = bytes
                    .chunks(2)
                    .map(|c| u64::from(u16::from_le_bytes([c[0], c[1]])))
                    .collect();
                pts.push(
                    Plaintext::try_encode(&values, Encoding::poly_at_level(1), &params).unwrap(),
                );
            }
            if cts.is_empty() {
                continue;
            }
            let part = dot_product_scalar(cts.iter(), pts.iter()).unwrap();
            match &mut sums[b] {
                Some(sum) => *sum += &part,
                empty => *empty = Some(part),
            }
        }
    }
    let used = sums.iter().flatten().next().unwrap().clone();
    let mut zero = used.clone();
    zero -= &used;
    sums.into_iter()
        .map(|sum| {
            let mut ct = sum.unwrap_or_else(|| zero.clone());
            ct.switch_to_level(2).unwrap();
            ct.to_bytes()
        })
        .collect()
}

/// Bucket choice, written from `WIRE.md`.
fn choices(end_hash: &[u8; 32], slot: u32) -> Vec<usize> {
    let mut input = b"DarkFi-UnifOMR-v4-PBC\0".to_vec();
    input.extend_from_slice(end_hash);
    input.extend_from_slice(&slot.to_le_bytes());
    let mut stream = [0u8; 32];
    blake3::Hasher::new()
        .update(&input)
        .finalize_xof()
        .fill(&mut stream);
    let mut left: Vec<usize> = (0..24).collect();
    (0..4)
        .map(|j| {
            let word = u64::from_le_bytes(stream[8 * j..8 * j + 8].try_into().unwrap());
            let k = (word % (24 - j) as u64) as usize;
            // Fisher-Yates: the first remaining entry takes the chosen one's place.
            let first = left[0];
            let chosen = std::mem::replace(&mut left[k], first);
            left.remove(0);
            chosen
        })
        .collect()
}

fn compare_with_stock(s: &Session, n: usize) {
    let w = window(n, 10);
    let matches: Vec<usize> = (0..n.min(12)).map(|i| i * n / n.min(12)).collect();
    let got = fetch(s, &w, &matches);
    assert!(got.messages.is_ok(), "{:?}", got.messages);
    let stock = stock_answer(&s.key_bytes, &w, got.request.ciphertexts());
    assert!(
        got.response == stock,
        "response differs from fhe at N = {n}"
    );
}

#[test]
fn answer_is_byte_identical_to_fhe() {
    let s = session(1);
    // One message leaves 20 buckets empty.
    for n in [1, 40] {
        compare_with_stock(&s, n);
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow without optimization")]
fn answer_is_byte_identical_to_fhe_with_several_queries() {
    let s = session(2);
    // 3 query ciphertexts; buckets cross from one into the next.
    compare_with_stock(&s, 4096);
}

#[test]
#[ignore = "fhe's expansion needs about 6 GiB here; run by hand"]
fn answer_is_byte_identical_to_fhe_at_the_message_limit() {
    compare_with_stock(&session(3), MAX_OMR_MESSAGES);
}

/// Fetching through Round 2 gives what indexing the list gives.
fn compare_with_lookup(s: &Session, w: &Window, matches: &[usize]) -> Fetched {
    let got = fetch(s, w, matches);
    let mut wanted = matches.to_vec();
    wanted.sort_unstable();
    if let Some(h) = got.schedule.overflow_height() {
        wanted.retain(|&i| w.messages[i].height < h);
    } else {
        assert!(wanted.len() <= PIR_MATCH_CAP);
    }
    let plain: Vec<_> = wanted
        .iter()
        .map(|&i| (i as u32, w.messages[i].clone()))
        .collect();
    assert_eq!(got.messages.as_ref().unwrap(), &plain);
    got
}

fn shape(f: &Fetched) -> (Vec<usize>, Vec<usize>) {
    let len = |v: &[Vec<u8>]| v.iter().map(Vec::len).collect::<Vec<_>>();
    (len(f.request.ciphertexts()), len(&f.response))
}

fn compare_window(s: &Session, w: &Window, counts: &[usize]) {
    let mut rng = StdRng::seed_from_u64(w.messages.len() as u64);
    let shapes: Vec<_> = counts
        .iter()
        .map(|&k| {
            let picked = rand::seq::index::sample(&mut rng, w.messages.len(), k).into_vec();
            shape(&compare_with_lookup(s, w, &picked))
        })
        .collect();
    let queries = w.db.layout().query_ciphertexts();
    assert_eq!(shapes[0].0, vec![PIR_QUERY_CIPHERTEXT_BYTES; queries]);
    assert_eq!(
        shapes[0].1,
        vec![PIR_RESPONSE_CIPHERTEXT_BYTES; PIR_BUCKETS]
    );
    assert!(shapes.windows(2).all(|p| p[0] == p[1]), "{shapes:?}");
}

#[test]
fn small_windows_match_lookup() {
    let s = session(4);
    compare_window(&s, &window(1, 1), &[0, 1]);
    compare_window(&s, &window(17, 4), &[0, 1, 17]);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow without optimization")]
fn large_windows_match_lookup() {
    let s = session(5);
    compare_window(&s, &window(500, 3), &[0, 20, 21]);
    compare_window(&s, &window(4096, 7), &[0, 1, 19, 20, 21, 64, 1000]);
    compare_window(&s, &window(MAX_OMR_MESSAGES, 9), &[0, 20, 64]);
}

/// Round 1 finds the messages whose clue decrypts to a small error under the
/// wallet's clue key.
#[test]
fn detection_matches_direct_decryption() {
    let secret = [0x61; 32];
    let client = UnifOmrClient::from_wallet(&secret, 1).unwrap();
    let (clue_sk, pk) = clue_keypair_from_wallet(&secret, 1).unwrap();
    let mut rng = StdRng::seed_from_u64(6);
    let clues: Vec<RlweCiphertext> = (0..300)
        .map(|i| {
            if i % 37 == 5 {
                return pk.encrypt_zeros(&mut rng);
            }
            let mut poly = |n| (0..n).map(|_| rng.random_range(0..CLUE_Q)).collect();
            RlweCiphertext {
                a: poly(CLUE_N),
                b: poly(CLUE_ELL),
            }
        })
        .collect();
    let direct: Vec<usize> = (0..clues.len())
        .filter(|&i| {
            let errors = clue_sk.decrypt_error(&clues[i]);
            errors.iter().all(|e| e.unsigned_abs() <= R_PRIME)
        })
        .collect();
    assert_eq!(direct.len(), 8);
    let detector = UnifOmrDetector::new(1).unwrap();
    let key = client.build_detection_key(1).unwrap();
    let digest = detector.encode_messages(&key, &clues).unwrap();
    assert_eq!(
        client.decrypt_matching_slots(&digest, clues.len()).unwrap(),
        direct
    );
}
