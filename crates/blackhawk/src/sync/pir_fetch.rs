//! UnifOMR Round 2: fixed-shape PIR over the digest window's messages.
//!
//! Every window makes exactly one `FetchPirMessages` request of
//! `PIR_MESSAGE_LIMBS` limbs, selecting the matched message slots, or none
//! when nothing matched, so lightwalletd cannot tell from the traffic
//! whether, or how much, the wallet matched. A window with no clue-carrying
//! outputs is public knowledge and skips the round.

use crate::lightwallet_client::{LightCompactBlock, LightCompactOutput, LightCompactTx};

/// Fetch the selected messages of the digest window `[window_start,
/// window_end]` and rebuild them as partial compact blocks.
pub(super) async fn fetch_blocks_via_pir(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
    slots: &[usize],
    message_count: usize,
) -> Result<Vec<LightCompactBlock>, String> {
    if message_count == 0 {
        return Ok(Vec::new());
    }
    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let queries = pir
        .message_queries(slots, message_count)
        .map_err(|e| e.to_string())?;
    let responses = client
        .fetch_pir_messages(queries, window_start, window_end)
        .await?;
    let messages = pir
        .decode_messages(&responses, slots, message_count)
        .map_err(|e| e.to_string())?;
    Ok(blocks_from_pir_messages(&messages))
}

/// The same fixed-shape round with an empty selection (nothing matched).
pub(super) async fn fetch_dummy_pir_batch(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
    message_count: usize,
) -> Result<(), String> {
    fetch_blocks_via_pir(
        client,
        wallet_secret,
        network,
        window_start,
        window_end,
        &[],
        message_count,
    )
    .await
    .map(|_| ())
}

/// Partial compact blocks holding only the PIR-retrieved outputs, each at its
/// position in its transaction (earlier positions are empty placeholders that
/// trial decryption skips). Blocks and transactions keep first-seen order.
pub(super) fn blocks_from_pir_messages(
    messages: &[blackhawk_unifomr::PirMessage],
) -> Vec<LightCompactBlock> {
    let empty = LightCompactOutput {
        coin: Vec::new(),
        encrypted_note: Vec::new(),
        value_commit: Vec::new(),
        token_commit: Vec::new(),
        omr_clue: Vec::new(),
        omr_metadata_enc: Vec::new(),
        func_code: 0,
    };
    let mut blocks: Vec<LightCompactBlock> = Vec::new();
    for m in messages {
        let block_idx = match blocks.iter().position(|b| b.height == m.height) {
            Some(i) => i,
            None => {
                blocks.push(LightCompactBlock {
                    height: m.height,
                    hash: m.block_hash.to_vec(),
                    prev_hash: m.prev_hash.to_vec(),
                    timestamp: 0,
                    txs: Vec::new(),
                });
                blocks.len() - 1
            }
        };
        let block = &mut blocks[block_idx];
        let tx_idx = match block
            .txs
            .iter()
            .position(|t| t.tx_hash.as_slice() == m.tx_hash.as_slice())
        {
            Some(i) => i,
            None => {
                block.txs.push(LightCompactTx {
                    tx_hash: m.tx_hash.to_vec(),
                    outputs: Vec::new(),
                    nullifiers: Vec::new(),
                    fee: 0,
                });
                block.txs.len() - 1
            }
        };
        let outputs = &mut block.txs[tx_idx].outputs;
        let at = m.output_index as usize;
        if outputs.len() <= at {
            outputs.resize(at + 1, empty.clone());
        }
        outputs[at] = LightCompactOutput {
            coin: m.coin.to_vec(),
            encrypted_note: m.encrypted_note.clone(),
            omr_metadata_enc: m.omr_metadata_enc.clone(),
            func_code: u32::from(m.func_code),
            ..empty.clone()
        };
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pir_messages_rebuild_partial_blocks() {
        let entry = |height: u32, tx: u8, output_index: u32| blackhawk_unifomr::PirMessage {
            height,
            block_hash: [height as u8; 32],
            prev_hash: [height as u8 - 1; 32],
            tx_hash: [tx; 32],
            output_index,
            func_code: 3,
            coin: [output_index as u8 + 1; 32],
            encrypted_note: vec![0xAA; 8],
            omr_metadata_enc: Vec::new(),
        };
        let blocks = blocks_from_pir_messages(&[entry(10, 1, 2), entry(10, 1, 0), entry(12, 7, 1)]);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].hash, vec![10u8; 32]);
        let outputs = &blocks[0].txs[0].outputs;
        assert_eq!(outputs.len(), 3);
        assert_eq!(outputs[0].coin, vec![1u8; 32]);
        assert!(outputs[1].encrypted_note.is_empty(), "placeholder");
        assert_eq!(outputs[2].coin, vec![3u8; 32]);
        assert_eq!(blocks[1].txs[0].outputs.len(), 2);
    }
}
