//! Round-2 requests come from any client of a lightwalletd. An accepted
//! request is also answered, for one input in eight because it is slow.
#![no_main]

use blackhawk_unifomr::*;
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, OnceLock};

struct Server {
    key: CompactPirEvalKey,
    db: CompactPirDatabase,
    request: Vec<Vec<u8>>,
}

fn server() -> &'static Server {
    static SERVER: OnceLock<Server> = OnceLock::new();
    SERVER.get_or_init(|| {
        let message = PirMessage {
            height: 1,
            block_hash: [1; 32],
            prev_hash: [0; 32],
            tx_hash: [2; 32],
            output_index: 0,
            func_code: 3,
            coin: [3; 32],
            encrypted_note: vec![4; 100],
            omr_metadata_enc: vec![],
        };
        let client = CompactPirClient::from_seed(&[1; 32]).unwrap();
        let messages = Arc::new(vec![message.encode().unwrap()]);
        let db = CompactPirDatabase::new(messages, &[1; 32]).unwrap();
        let heights = SlotHeights::from_counts(1, [1].into_iter()).unwrap();
        let schedule = Schedule::new(db.layout(), &heights, &[0]).unwrap();
        let request = client.build_request(db.layout(), &schedule).unwrap();
        Server {
            key: CompactPirEvalKey::from_bytes(&client.build_eval_key(1).unwrap()).unwrap(),
            db,
            request: request.ciphertexts().to_vec(),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = CompactPirQuery::parse(&[data]);
    let s = server();
    let Some((at, patch)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut ct = s.request[0].clone();
    let at = usize::from(u16::from_le_bytes(*at)) % ct.len();
    for (byte, x) in ct[at..].iter_mut().zip(patch) {
        *byte ^= x;
    }
    let parsed = CompactPirQuery::parse(&[ct]);
    if patch.iter().fold(0, |a, b| a ^ b) % 8 != 0 {
        return;
    }
    if let Ok(query) = parsed {
        let response = s.db.answer(&s.key, &query).unwrap();
        assert_eq!(response.len(), PIR_BUCKETS);
        assert!(response
            .iter()
            .all(|r| r.len() == PIR_RESPONSE_CIPHERTEXT_BYTES));
    }
});
