//! UnifOMR Round 2: fixed-shape PIR over the digest window's messages.
//!
//! Every window makes exactly one `FetchPirMessages` request of
//! `PIR_MESSAGE_LIMBS` limbs, selecting the matched message slots, or none
//! when nothing matched, so lightwalletd cannot tell from the traffic
//! whether, or how much, the wallet matched. A window with no clue-carrying
//! outputs is public knowledge and skips the round.

use std::collections::{HashMap, HashSet};

use super::omr::PirSelection;
use crate::lightwallet_client::{LightCompactBlock, LightCompactOutput, LightCompactTx};

/// Fetch the selected messages of the digest window and rebuild them as
/// partial compact blocks.
pub(super) async fn fetch_blocks_via_pir(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    selection: &PirSelection,
) -> Result<Vec<LightCompactBlock>, String> {
    fetch_pir_round(client, wallet_secret, network, selection, &selection.slots).await
}

/// The same fixed-shape round with an empty selection (nothing matched).
pub(super) async fn fetch_dummy_pir_batch(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    selection: &PirSelection,
) -> Result<(), String> {
    fetch_pir_round(client, wallet_secret, network, selection, &[])
        .await
        .map(|_| ())
}

async fn fetch_pir_round(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    selection: &PirSelection,
    slots: &[usize],
) -> Result<Vec<LightCompactBlock>, String> {
    let message_count = selection.slot_heights.len();
    if message_count == 0 {
        return Ok(Vec::new());
    }
    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let queries = pir
        .message_queries(slots, message_count)
        .map_err(|e| e.to_string())?;
    let (window_start, window_end) = selection.window;
    let responses = client
        .fetch_pir_messages(queries, window_start, window_end, selection.window_end_hash)
        .await?;
    let messages = pir
        .decode_messages(&responses, slots, message_count)
        .map_err(|e| e.to_string())?;
    blocks_from_pir_messages(
        &messages,
        slots,
        &selection.slot_heights,
        selection.window_end_hash.map(|hash| (window_end, hash)),
    )
}

/// Partial compact blocks holding only the PIR-retrieved outputs.
///
/// `messages[k]` is the entry for digest slot `slots[k]`, and its height must
/// be `slot_heights[slots[k]]`. A transaction lists only its retrieved
/// outputs, in slot order: sync keys outputs by coin, never by position, so
/// there are no placeholders for the outputs that were not retrieved.
/// Blocks and transactions keep first-seen order.
///
/// Fails closed on a repeated `(height, tx_hash, output_index)` or coin, on
/// two different block or parent hashes for one height, on an
/// `output_index` past [`blackhawk_unifomr::MAX_PIR_OUTPUT_INDEX`], and, when
/// `window_end` is `Some((height, hash))`, on an entry at that height whose
/// block hash is not the Round-1 hash.
pub(super) fn blocks_from_pir_messages(
    messages: &[blackhawk_unifomr::PirMessage],
    slots: &[usize],
    slot_heights: &[u32],
    window_end: Option<(u32, [u8; 32])>,
) -> Result<Vec<LightCompactBlock>, String> {
    if messages.len() != slots.len() {
        return Err(format!(
            "PIR returned {} messages for {} selected slots",
            messages.len(),
            slots.len()
        ));
    }
    let mut blocks: Vec<LightCompactBlock> = Vec::new();
    let mut block_at: HashMap<u32, usize> = HashMap::new();
    let mut tx_at: HashMap<(u32, [u8; 32]), usize> = HashMap::new();
    let mut outputs_seen: HashSet<(u32, [u8; 32], u32)> = HashSet::new();
    let mut coins_seen: HashSet<[u8; 32]> = HashSet::new();
    for (m, &slot) in messages.iter().zip(slots) {
        let expected = *slot_heights.get(slot).ok_or_else(|| {
            format!(
                "PIR slot {slot} is outside the {}-message window",
                slot_heights.len()
            )
        })?;
        if m.height != expected {
            return Err(format!(
                "PIR message for slot {slot} is at height {} (digest says {expected})",
                m.height
            ));
        }
        if m.output_index > blackhawk_unifomr::MAX_PIR_OUTPUT_INDEX {
            return Err(format!(
                "PIR message at height {} has output_index {} (max {})",
                m.height,
                m.output_index,
                blackhawk_unifomr::MAX_PIR_OUTPUT_INDEX
            ));
        }
        if let Some((end_height, end_hash)) = window_end {
            if m.height == end_height && m.block_hash != end_hash {
                return Err(format!(
                    "PIR message at height {end_height} is not on the Round-1 chain"
                ));
            }
        }
        if !outputs_seen.insert((m.height, m.tx_hash, m.output_index)) {
            return Err(format!(
                "PIR returned output {} of one transaction twice at height {}",
                m.output_index, m.height
            ));
        }
        if !coins_seen.insert(m.coin) {
            return Err(format!("PIR returned one coin twice (height {})", m.height));
        }
        let block_idx = match block_at.get(&m.height) {
            Some(&i) => {
                let block = &blocks[i];
                if block.hash.as_slice() != m.block_hash.as_slice()
                    || block.prev_hash.as_slice() != m.prev_hash.as_slice()
                {
                    return Err(format!(
                        "PIR messages disagree on the block at height {}",
                        m.height
                    ));
                }
                i
            }
            None => {
                blocks.push(LightCompactBlock {
                    height: m.height,
                    hash: m.block_hash.to_vec(),
                    prev_hash: m.prev_hash.to_vec(),
                    timestamp: 0,
                    txs: Vec::new(),
                });
                block_at.insert(m.height, blocks.len() - 1);
                blocks.len() - 1
            }
        };
        let block = &mut blocks[block_idx];
        let tx_idx = *tx_at.entry((m.height, m.tx_hash)).or_insert_with(|| {
            block.txs.push(LightCompactTx {
                tx_hash: m.tx_hash.to_vec(),
                outputs: Vec::new(),
                nullifiers: Vec::new(),
                fee: 0,
            });
            block.txs.len() - 1
        });
        block.txs[tx_idx].outputs.push(LightCompactOutput {
            coin: m.coin.to_vec(),
            encrypted_note: m.encrypted_note.clone(),
            value_commit: Vec::new(),
            token_commit: Vec::new(),
            omr_clue: Vec::new(),
            omr_metadata_enc: m.omr_metadata_enc.clone(),
            func_code: u32::from(m.func_code),
        });
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lightwallet_client::{validate_compact_block, validate_compact_block_batch};
    use blackhawk_unifomr::{PirMessage, MAX_PIR_OUTPUT_INDEX};

    fn entry(height: u32, tx: u8, output_index: u32) -> PirMessage {
        PirMessage {
            height,
            block_hash: [height as u8; 32],
            prev_hash: [height as u8 - 1; 32],
            tx_hash: [tx; 32],
            output_index,
            func_code: 3,
            coin: [tx
                .wrapping_mul(16)
                .wrapping_add(output_index as u8)
                .wrapping_add(1); 32],
            encrypted_note: vec![0xAA; 80],
            omr_metadata_enc: vec![0xBB; 40],
        }
    }

    /// Digest slot heights where `messages[k]` sits in slot `k`.
    fn rebuild(messages: &[PirMessage]) -> Result<Vec<LightCompactBlock>, String> {
        let slots: Vec<usize> = (0..messages.len()).collect();
        let heights: Vec<u32> = messages.iter().map(|m| m.height).collect();
        blocks_from_pir_messages(messages, &slots, &heights, None)
    }

    #[test]
    fn later_outputs_alone_pass_block_validation() {
        // Output 2 of a transaction with outputs 0 and 1 not retrieved, and
        // output 5 of another block's transaction.
        let blocks = rebuild(&[entry(10, 1, 2), entry(12, 7, 5)]).unwrap();
        assert_eq!(blocks.len(), 2);
        for block in &blocks {
            validate_compact_block(block).unwrap();
        }
        validate_compact_block_batch(&blocks).unwrap();
        let outputs = &blocks[0].txs[0].outputs;
        assert_eq!(outputs.len(), 1, "no placeholders for outputs 0 and 1");
        assert_eq!(outputs[0].coin, entry(10, 1, 2).coin.to_vec());
        assert_eq!(outputs[0].encrypted_note, vec![0xAA; 80]);
        assert_eq!(outputs[0].omr_metadata_enc, vec![0xBB; 40]);
        assert_eq!(outputs[0].func_code, 3);
        assert_eq!(blocks[1].txs[0].outputs.len(), 1);
    }

    #[test]
    fn outputs_group_by_block_and_transaction_in_slot_order() {
        let blocks = rebuild(&[
            entry(10, 1, 0),
            entry(10, 1, 3),
            entry(10, 2, 1),
            entry(11, 9, MAX_PIR_OUTPUT_INDEX),
        ])
        .unwrap();
        validate_compact_block_batch(&blocks).unwrap();
        assert_eq!(
            blocks.iter().map(|b| b.height).collect::<Vec<_>>(),
            [10, 11]
        );
        assert_eq!(blocks[0].hash, vec![10u8; 32]);
        assert_eq!(blocks[0].txs.len(), 2);
        let coins: Vec<Vec<u8>> = blocks[0].txs[0]
            .outputs
            .iter()
            .map(|o| o.coin.clone())
            .collect();
        assert_eq!(
            coins,
            vec![entry(10, 1, 0).coin.to_vec(), entry(10, 1, 3).coin.to_vec()]
        );
        assert_eq!(blocks[0].txs[1].outputs.len(), 1);
    }

    #[test]
    fn rejects_output_index_past_bound() {
        let err = rebuild(&[entry(10, 1, MAX_PIR_OUTPUT_INDEX + 1)]).unwrap_err();
        assert!(err.contains("output_index"), "{err}");
        let err = rebuild(&[entry(10, 1, u32::MAX)]).unwrap_err();
        assert!(err.contains("output_index"), "{err}");
    }

    #[test]
    fn rejects_duplicate_output() {
        let mut again = entry(10, 1, 2);
        again.coin = [0xEE; 32];
        let err = rebuild(&[entry(10, 1, 2), again]).unwrap_err();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn rejects_duplicate_coin() {
        let mut other = entry(10, 1, 3);
        other.coin = entry(10, 1, 2).coin;
        let err = rebuild(&[entry(10, 1, 2), other]).unwrap_err();
        assert!(err.contains("coin twice"), "{err}");
    }

    #[test]
    fn rejects_conflicting_block_or_parent_hash() {
        let mut fork = entry(10, 2, 0);
        fork.block_hash = [0xF0; 32];
        let err = rebuild(&[entry(10, 1, 0), fork]).unwrap_err();
        assert!(err.contains("disagree"), "{err}");

        let mut fork = entry(10, 2, 0);
        fork.prev_hash = [0xF1; 32];
        let err = rebuild(&[entry(10, 1, 0), fork]).unwrap_err();
        assert!(err.contains("disagree"), "{err}");
    }

    #[test]
    fn heights_must_match_digest_slots() {
        let messages = [entry(10, 1, 0), entry(12, 2, 0)];
        // Digest slots: 0 → 10, 1 → 11, 2 → 12. Slot 1 claims height 11.
        let slot_heights = [10u32, 11, 12];
        let err = blocks_from_pir_messages(&messages, &[0, 1], &slot_heights, None).unwrap_err();
        assert!(err.contains("digest says 11"), "{err}");
        assert!(blocks_from_pir_messages(&messages, &[0, 2], &slot_heights, None).is_ok());

        let err = blocks_from_pir_messages(&messages, &[0, 3], &slot_heights, None).unwrap_err();
        assert!(err.contains("outside"), "{err}");
        let err = blocks_from_pir_messages(&messages, &[0], &slot_heights, None).unwrap_err();
        assert!(err.contains("selected slots"), "{err}");
    }

    #[test]
    fn window_end_block_must_match_round_one_hash() {
        let messages = [entry(10, 1, 0), entry(12, 2, 0)];
        let slots = [0usize, 1];
        let heights = [10u32, 12];
        assert!(
            blocks_from_pir_messages(&messages, &slots, &heights, Some((12, [12u8; 32]))).is_ok()
        );
        assert!(
            blocks_from_pir_messages(&messages, &slots, &heights, Some((13, [0u8; 32]))).is_ok()
        );
        let err = blocks_from_pir_messages(&messages, &slots, &heights, Some((12, [0u8; 32])))
            .unwrap_err();
        assert!(err.contains("Round-1 chain"), "{err}");
    }

    /// A real Round-2 round: the server's window holds outputs 0, 1 and 2 of
    /// one transaction, the wallet selects only output 2, and the decoded
    /// entry becomes a block that passes validation.
    #[test]
    fn pir_round_for_a_later_output_yields_a_valid_block() {
        use crate::batch_pir::{BatchPirClient, BatchPirServer};
        use blackhawk_unifomr::pir_message::{encode_payloads, message_limb_columns};

        let window = [
            entry(20, 4, 0),
            entry(20, 4, 1),
            entry(20, 4, 2),
            entry(21, 5, 0),
        ];
        let slot_heights: Vec<u32> = window.iter().map(|m| m.height).collect();
        let client = BatchPirClient::from_seed([31u8; 32]).unwrap();
        let server = BatchPirServer::with_unifomr_params().unwrap();
        let columns = message_limb_columns(&encode_payloads(&window));
        let selected = [2usize];
        let queries = client.message_queries(&selected, window.len()).unwrap();
        let parsed = server.parse_queries(&queries).unwrap();
        let responses = server
            .evaluate_messages(&parsed, &columns, window.len())
            .unwrap();
        let messages = client
            .decode_messages(&responses, &selected, window.len())
            .unwrap();

        let blocks = blocks_from_pir_messages(
            &messages,
            &selected,
            &slot_heights,
            Some((21, window[3].block_hash)),
        )
        .unwrap();
        assert_eq!(blocks.len(), 1);
        validate_compact_block(&blocks[0]).unwrap();
        assert_eq!(blocks[0].txs[0].outputs.len(), 1);
        assert_eq!(blocks[0].txs[0].outputs[0].coin, window[2].coin.to_vec());
    }
}
