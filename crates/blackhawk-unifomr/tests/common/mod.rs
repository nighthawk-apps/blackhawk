//! Windows of made-up messages.
#![allow(dead_code)]

use blackhawk_unifomr::*;
use std::sync::Arc;

pub const START: u32 = 50_000;

pub fn block_hash(height: u32) -> [u8; 32] {
    *blake3::hash(&height.to_le_bytes()).as_bytes()
}

/// A message for `slot`. Every third one has the largest size and all-0xFF
/// fields, the worst case for noise.
pub fn message(slot: usize, height: u32) -> PirMessage {
    let id = *blake3::hash(&(slot as u64).to_le_bytes()).as_bytes();
    let (note, meta) = match slot % 3 {
        0 => (
            vec![0xFF; MAX_PIR_NOTE_BYTES],
            vec![0xFF; MAX_PIR_METADATA_BYTES],
        ),
        1 => (id.repeat(9)[..250 + slot % 30].to_vec(), id.to_vec()),
        _ => (Vec::new(), vec![id[0]]),
    };
    PirMessage {
        height,
        block_hash: block_hash(height),
        prev_hash: block_hash(height.wrapping_sub(1)),
        tx_hash: id,
        output_index: slot as u32 % 5,
        func_code: 3,
        coin: id,
        encrypted_note: note,
        omr_metadata_enc: meta,
    }
}

pub struct Window {
    pub messages: Vec<PirMessage>,
    pub heights: SlotHeights,
    pub end_hash: [u8; 32],
    pub db: CompactPirDatabase,
}

/// `n` messages, `per_block` in each block from [`START`].
pub fn window(n: usize, per_block: usize) -> Window {
    let slots: Vec<u32> = (0..n).map(|i| START + (i / per_block) as u32).collect();
    let end = *slots.last().unwrap();
    let messages: Vec<_> = slots
        .iter()
        .enumerate()
        .map(|(i, &h)| message(i, h))
        .collect();
    let encoded = messages.iter().map(|m| m.encode().unwrap()).collect();
    let end_hash = block_hash(end);
    Window {
        messages,
        heights: SlotHeights::from_slots(START, end, &slots).unwrap(),
        end_hash,
        db: CompactPirDatabase::new(Arc::new(encoded), &end_hash).unwrap(),
    }
}

pub struct Session {
    pub client: CompactPirClient,
    pub key_bytes: Vec<u8>,
    pub key: CompactPirEvalKey,
}

pub fn session(seed: u8) -> Session {
    let client = CompactPirClient::from_wallet(&[seed; 32], 1, &[9; 32]).unwrap();
    let key_bytes = client.build_eval_key(1).unwrap();
    let key = CompactPirEvalKey::from_bytes(&key_bytes).unwrap();
    Session {
        client,
        key_bytes,
        key,
    }
}

pub struct Fetched {
    pub schedule: Schedule,
    pub request: CompactPirRequest,
    pub response: Vec<Vec<u8>>,
    pub messages: Result<Vec<(u32, PirMessage)>, OmrError>,
}

/// One whole Round 2. The wallet builds its own layout, as it does in practice.
pub fn fetch(s: &Session, w: &Window, matches: &[usize]) -> Fetched {
    let layout = BucketLayout::new(w.messages.len(), &w.end_hash).unwrap();
    let schedule = Schedule::new(&layout, &w.heights, matches).unwrap();
    let request = s.client.build_request(&layout, &schedule).unwrap();
    let query = CompactPirQuery::parse(request.ciphertexts()).unwrap();
    let response = w.db.answer(&s.key, &query).unwrap();
    let messages = s
        .client
        .decode_response(&layout, &w.heights, &request, &response);
    Fetched {
        schedule,
        request,
        response,
        messages,
    }
}
