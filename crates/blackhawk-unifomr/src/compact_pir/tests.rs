use super::ring::ring;
use super::*;
use crate::params::*;
use crate::pbc::{BucketLayout, Schedule};
use crate::pir_message::{PirMessage, MAX_PIR_METADATA_BYTES, MAX_PIR_NOTE_BYTES};
use crate::slot_heights::SlotHeights;
use std::sync::{Arc, OnceLock};

#[test]
fn moduli_are_the_ones_fhe_generates() {
    let generated = fhe::bfv::BfvParametersBuilder::new()
        .set_degree(PIR_DEGREE)
        .set_plaintext_modulus(PIR_PLAINTEXT_MODULUS)
        .set_moduli_sizes(&[36, 36, 37])
        .build()
        .unwrap();
    assert_eq!(generated.moduli(), PIR_MODULI);
    assert_eq!(*ring().unwrap().params, generated);
}

fn message(slot: u32) -> PirMessage {
    PirMessage {
        height: 7,
        block_hash: [7; 32],
        prev_hash: [6; 32],
        tx_hash: [0xFF; 32],
        output_index: slot,
        func_code: 0xFF,
        coin: *blake3::hash(&slot.to_le_bytes()).as_bytes(),
        encrypted_note: vec![0xFF; MAX_PIR_NOTE_BYTES],
        omr_metadata_enc: vec![0xFF; MAX_PIR_METADATA_BYTES],
    }
}

struct Fixture {
    client: CompactPirClient,
    key_bytes: Vec<u8>,
    layout: BucketLayout,
    heights: SlotHeights,
    request: CompactPirRequest,
    response: Vec<Vec<u8>>,
}

const COUNT: usize = 60;

fn database(messages: &[PirMessage]) -> CompactPirDatabase {
    let encoded = messages.iter().map(|m| m.encode().unwrap()).collect();
    CompactPirDatabase::new(Arc::new(encoded), &[7; 32]).unwrap()
}

fn messages() -> Vec<PirMessage> {
    (0..COUNT as u32).map(message).collect()
}

/// One valid Round 2 with no match, so that every bucket is a random one.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let client = CompactPirClient::from_seed(&[5; 32]).unwrap();
        let key_bytes = client.build_eval_key(1).unwrap();
        let heights = SlotHeights::from_counts(7, [COUNT as u32].into_iter()).unwrap();
        let layout = BucketLayout::new(COUNT, &[7; 32]).unwrap();
        let schedule = Schedule::new(&layout, &heights, &[]).unwrap();
        let request = client.build_request(&layout, &schedule).unwrap();
        let response = answer(&key_bytes, &request, &messages());
        Fixture {
            client,
            key_bytes,
            layout,
            heights,
            request,
            response,
        }
    })
}

fn answer(key: &[u8], request: &CompactPirRequest, messages: &[PirMessage]) -> Vec<Vec<u8>> {
    let key = CompactPirEvalKey::from_bytes(key).unwrap();
    let query = CompactPirQuery::parse(request.ciphertexts()).unwrap();
    database(messages).answer(&key, &query).unwrap()
}

fn decode(f: &Fixture, response: &[Vec<u8>]) -> Result<usize, OmrError> {
    f.client
        .decode_response(&f.layout, &f.heights, &f.request, response)
        .map(|m| m.len())
}

/// Set the first 36-bit coefficient, found by its fixed offset, to `2^36 - 1`.
fn overflow_coefficient(bytes: &mut [u8], at: usize) {
    bytes[at..at + 4].fill(0xFF);
    bytes[at + 4] |= 0x0F;
}

#[test]
fn noise_budget_with_the_largest_messages() {
    let f = fixture();
    let params = pir_bfv_params().unwrap();
    // Wrong decryption needs noise of q0 / 2t, 19 bits.
    for ct in &f.response {
        let ct = fhe_traits::DeserializeParametrized::from_bytes(ct, &params).unwrap();
        // SAFETY: marked unsafe only because its timing depends on the secret.
        let noise = unsafe { f.client.secret().measure_noise(&ct) }.unwrap();
        assert!(noise <= 9, "noise is {noise} bits");
    }
}

#[test]
fn eval_key_parser_is_strict() {
    let good = &fixture().key_bytes;
    let key = CompactPirEvalKey::from_bytes(good).unwrap();
    assert_eq!(key.network(), 1);
    assert_eq!(key.approx_bytes(), 7_864_320);
    let reject = |what: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut bad = good.clone();
        change(&mut bad);
        assert!(CompactPirEvalKey::from_bytes(&bad).is_err(), "{what}");
    };
    reject("empty", &|b| b.clear());
    reject("truncated", &|b| b.truncate(PIR_EVAL_KEY_WIRE_LEN - 1));
    reject("trailing byte", &|b| b.push(0));
    reject("version", &|b| b[0] = 0x03);
    reject("scheme", &|b| b[2] = 0x05);
    reject("first field", &|b| b[3] ^= 1);
    reject("ciphertext level", &|b| b[PIR_EVAL_KEY_WIRE_LEN - 1] = 2);
    // Header, then key, length and nested key, length for two levels, then
    // the polynomial's own 4 bytes, label, degree and coefficient header.
    let coefficients = 3 + 4 + 4 + 4 + 2 + 3 + 4;
    reject("coefficient", &|b| overflow_coefficient(b, coefficients));
    reject("polynomial label", &|b| b[3 + 4 + 4 + 4 + 1] = 2);

    // The same Galois key twice: two entries of equal length can be swapped in.
    let entry = |i: usize| {
        let mut at = 3;
        for _ in 0..i {
            at += 4 + entry_len(&good[at..]);
        }
        at..at + 4 + entry_len(&good[at..])
    };
    let (a, b) = (0..PIR_EXPANSION_LEVEL)
        .flat_map(|i| (0..i).map(move |j| (j, i)))
        .map(|(j, i)| (entry(j), entry(i)))
        .find(|(a, b)| a.len() == b.len())
        .unwrap();
    reject("repeated exponent", &|bytes| {
        bytes.copy_within(a.clone(), b.start)
    });
}

/// Length in the three-byte varint after a field key.
fn entry_len(field: &[u8]) -> usize {
    field[1..4]
        .iter()
        .rev()
        .fold(0, |n, &b| n << 7 | usize::from(b & 0x7F))
}

#[test]
fn query_parser_is_strict() {
    let good = fixture().request.ciphertexts();
    assert_eq!(CompactPirQuery::parse(good).unwrap().len(), 1);
    let reject = |what: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut bad = good[0].clone();
        change(&mut bad);
        assert!(CompactPirQuery::parse(&[bad]).is_err(), "{what}");
    };
    reject("empty", &|b| b.clear());
    reject("trailing byte", &|b| b.push(0));
    reject("level", &|b| b[PIR_QUERY_CIPHERTEXT_BYTES - 1] = 0);
    reject("coefficient", &|b| overflow_coefficient(b, 4 + 2 + 3 + 4));
    reject("response instead of query", &|b| {
        b.clone_from(&fixture().response[0])
    });
    assert!(CompactPirQuery::parse::<Vec<u8>>(&[]).is_err());
    let many = vec![good[0].clone(); PIR_BUCKETS + 1];
    assert!(CompactPirQuery::parse(&many).is_err());
}

#[test]
fn answer_checks_the_query_count() {
    let f = fixture();
    let key = CompactPirEvalKey::from_bytes(&f.key_bytes).unwrap();
    let two = vec![f.request.ciphertexts()[0].clone(); 2];
    let query = CompactPirQuery::parse(&two).unwrap();
    let err = database(&messages()).answer(&key, &query).unwrap_err();
    assert!(err.0.contains("expected 1"), "{err}");
}

#[test]
fn database_rejects_entries_that_do_not_decode() {
    for bad in [vec![], vec![0; 10], vec![0; 4000]] {
        assert!(CompactPirDatabase::new(Arc::new(vec![bad]), &[0; 32]).is_err());
    }
    assert!(CompactPirDatabase::new(Arc::default(), &[0; 32]).is_err());
}

/// The fixture has no match, yet every bucket is checked. The wallet reacts to
/// a bad answer in the same way whatever it was looking for.
#[test]
fn every_bucket_of_a_response_is_checked() {
    let f = fixture();
    assert_eq!(decode(f, &f.response), Ok(0));
    assert!(decode(f, &f.response[1..]).is_err());
    for bucket in [0, 11, PIR_BUCKETS - 1] {
        // The first field, the degree, a coefficient of the second polynomial
        // (which spreads over the whole plaintext) and the level.
        for at in [0, 8, 30_000, PIR_RESPONSE_CIPHERTEXT_BYTES - 1] {
            let mut bad = f.response.clone();
            for byte in bad[bucket].iter_mut().skip(at).take(5) {
                *byte ^= 0x55;
            }
            assert!(decode(f, &bad).is_err(), "bucket {bucket} byte {at}");
        }
        let mut long = f.response.clone();
        long[bucket].push(0);
        assert!(decode(f, &long).is_err());
    }
}

/// Buckets are bound to their place: the wallet knows which slots each holds.
#[test]
fn swapped_buckets_are_rejected() {
    let f = fixture();
    let schedule = Schedule::new(&f.layout, &f.heights, &[0]).unwrap();
    let request = f.client.build_request(&f.layout, &schedule).unwrap();
    let response = answer(&f.key_bytes, &request, &messages());
    let decode = |r: &[Vec<u8>]| f.client.decode_response(&f.layout, &f.heights, &request, r);
    assert_eq!(decode(&response).unwrap(), [(0, message(0))]);
    let real = schedule.buckets().iter().position(Option::is_some).unwrap();
    // No other bucket holds the same seven slots.
    for other in (0..PIR_BUCKETS).filter(|&b| b != real) {
        let mut swapped = response.clone();
        swapped.swap(real, other);
        assert!(decode(&swapped).is_err(), "buckets {real} and {other}");
    }
}

type Change = fn(&mut PirMessage);

#[test]
fn inconsistent_messages_are_rejected() {
    let f = fixture();
    let changes: [(&str, Change); 4] = [
        ("height", |m| m.height = 8),
        ("block hash", |m| m.block_hash = [8; 32]),
        ("previous hash", |m| {
            m.prev_hash[0] ^= m.output_index as u8 & 1
        }),
        ("coin", |m| m.coin = [1; 32]),
    ];
    for (what, change) in changes {
        let mut messages = messages();
        messages.iter_mut().for_each(change);
        let response = answer(&f.key_bytes, &f.request, &messages);
        assert!(decode(f, &response).is_err(), "{what}");
    }
}

#[test]
fn window_mismatch_is_rejected() {
    let f = fixture();
    let other = BucketLayout::new(COUNT, &[8; 32]).unwrap();
    let decoded = f
        .client
        .decode_response(&other, &f.heights, &f.request, &f.response);
    assert!(decoded.is_err());

    // Two windows can end at the same block and start at different heights.
    let other = BucketLayout::new(COUNT - 1, f.layout.window_end_hash()).unwrap();
    let heights = SlotHeights::from_counts(1, [COUNT as u32 - 1].into_iter()).unwrap();
    let error = f
        .client
        .decode_response(&other, &heights, &f.request, &f.response)
        .unwrap_err();
    assert!(error.0.contains("another window"), "{error}");
}

#[test]
fn session_secret_depends_on_every_input() {
    let secret = |wallet: u8, network, salt: u8| {
        CompactPirClient::from_wallet(&[wallet; 40], network, &[salt; 32])
            .unwrap()
            .secret_coefficients()
    };
    let base = secret(1, 1, 1);
    assert_eq!(base, secret(1, 1, 1));
    assert_ne!(base, secret(2, 1, 1));
    assert_ne!(base, secret(1, 0, 1));
    assert_ne!(base, secret(1, 1, 2));
    assert!(CompactPirClient::from_wallet(&[1; 31], 1, &[1; 32]).is_err());
    // Uniform in {-1, 0, 1}: 1,365 of each, standard deviation 30.
    for value in -1..=1 {
        let n = base.iter().filter(|&&c| c == value).count();
        assert!((1_200..1_530).contains(&n), "{value} appears {n} times");
    }
}
