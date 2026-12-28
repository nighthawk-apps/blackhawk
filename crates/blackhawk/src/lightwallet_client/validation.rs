use super::*;

/// Convert a protobuf CompactBlock to the local LightCompactBlock type.
pub(crate) fn proto_compact_to_light(pb: lightwallet_proto::CompactBlock) -> LightCompactBlock {
    LightCompactBlock {
        height: pb.height,
        hash: pb.hash,
        prev_hash: pb.prev_hash,
        timestamp: pb.timestamp,
        txs: pb
            .txs
            .into_iter()
            .map(|tx| LightCompactTx {
                tx_hash: tx.tx_hash,
                outputs: tx
                    .outputs
                    .into_iter()
                    .map(|o| LightCompactOutput {
                        coin: o.coin,
                        encrypted_note: o.encrypted_note,
                        value_commit: o.value_commit,
                        token_commit: o.token_commit,
                        omr_clue: o.omr_clue,
                        omr_metadata_enc: o.omr_metadata_enc,
                        func_code: o.func_code,
                    })
                    .collect(),
                nullifiers: tx.nullifiers,
                fee: tx.fee,
            })
            .collect(),
    }
}

// =============================================================================
// Block & Range Validation (Findings 5.1, 5.4)
// =============================================================================

/// Minimum expected byte length for an AeadEncryptedNote.
///
/// An encrypted note contains at least:
/// - 32 bytes ephemeral public key
/// - 16 bytes Poly1305 tag
///
/// = 48 bytes minimum. Actual notes are longer (contain ciphertext).
pub(super) const MIN_ENCRYPTED_NOTE_LEN: usize = 48;

/// Validate a compact block's structural integrity (finding 5.1).
///
/// Deserialize and validate blocks at ingest time instead of discovering
/// corruption when a wallet requests them.
///
/// Returns `Ok(())` if the block passes all checks, `Err(description)` if
/// any field has an invalid length or value.
pub fn validate_compact_block(block: &LightCompactBlock) -> Result<(), String> {
    // DarkFi lightwalletd stores genesis and returns it for ranges that start
    // at 0. Localnet scans pad to a 1024-block bucket, so that range includes
    // height 0. Genesis is checked like any other block below.
    if block.hash.len() != 32 {
        return Err(format!(
            "Block {}: hash is {} bytes (expected 32)",
            block.height,
            block.hash.len()
        ));
    }
    if block.prev_hash.len() != 32 {
        return Err(format!(
            "Block {}: prev_hash is {} bytes (expected 32)",
            block.height,
            block.prev_hash.len()
        ));
    }

    for (tx_idx, tx) in block.txs.iter().enumerate() {
        if tx.tx_hash.len() != 32 {
            return Err(format!(
                "Block {} tx[{}]: tx_hash is {} bytes (expected 32)",
                block.height,
                tx_idx,
                tx.tx_hash.len()
            ));
        }
        for (out_idx, output) in tx.outputs.iter().enumerate() {
            if output.coin.len() != 32 {
                return Err(format!(
                    "Block {} tx[{}] output[{}]: coin is {} bytes (expected 32)",
                    block.height,
                    tx_idx,
                    out_idx,
                    output.coin.len()
                ));
            }
            if !output.encrypted_note.is_empty()
                && output.encrypted_note.len() < MIN_ENCRYPTED_NOTE_LEN
            {
                return Err(format!(
                    "Block {} tx[{}] output[{}]: encrypted_note is {} bytes (minimum {})",
                    block.height,
                    tx_idx,
                    out_idx,
                    output.encrypted_note.len(),
                    MIN_ENCRYPTED_NOTE_LEN,
                ));
            }
        }
        for (nf_idx, nf) in tx.nullifiers.iter().enumerate() {
            if nf.len() != 32 {
                return Err(format!(
                    "Block {} tx[{}] nullifier[{}]: is {} bytes (expected 32)",
                    block.height,
                    tx_idx,
                    nf_idx,
                    nf.len()
                ));
            }
        }
    }
    Ok(())
}

/// Security audit R2: if two compact blocks are adjacent heights, the child's
/// `prev_hash` must equal the parent's `hash`. Non-adjacent heights (sparse
/// UnifOMR match sets) are not chained here.
pub fn validate_adjacent_compact_blocks(
    parent: &LightCompactBlock,
    child: &LightCompactBlock,
) -> Result<(), String> {
    validate_compact_block(parent)?;
    validate_compact_block(child)?;
    if child.height != parent.height.saturating_add(1) {
        return Ok(());
    }
    if child.prev_hash != parent.hash {
        return Err(format!(
            "Block {} prev_hash does not match block {} hash (parent-hash chaining)",
            child.height, parent.height
        ));
    }
    Ok(())
}

/// Require `block.prev_hash == parent_hash` when `block.height == parent_height + 1`.
pub fn validate_block_follows_parent(
    block: &LightCompactBlock,
    parent_height: u32,
    parent_hash: &[u8],
) -> Result<(), String> {
    validate_compact_block(block)?;
    if parent_hash.len() != 32 {
        return Err("parent hash is not 32 bytes".into());
    }
    if block.height == parent_height.saturating_add(1) && block.prev_hash.as_slice() != parent_hash
    {
        return Err(format!(
            "Block {} prev_hash does not match accepted parent at height {parent_height}",
            block.height
        ));
    }
    Ok(())
}

/// Structural checks plus parent-hash chaining for every adjacent pair in
/// `blocks`. No coin may appear twice: the second copy could name another
/// transaction and take over the payment in the history.
pub fn validate_compact_block_batch(blocks: &[LightCompactBlock]) -> Result<(), String> {
    let mut by_h: BTreeMap<u32, &LightCompactBlock> = BTreeMap::new();
    let mut coins = std::collections::HashSet::new();
    for b in blocks {
        validate_compact_block(b)?;
        if let Some(prev) = by_h.insert(b.height, b) {
            if prev != b {
                return Err(format!("Conflicting compact blocks at height {}", b.height));
            }
            continue;
        }
        let mut outputs = b.txs.iter().flat_map(|tx| &tx.outputs);
        if outputs.any(|output| !coins.insert(output.coin.as_slice())) {
            return Err(format!(
                "Duplicate coin in compact block at height {}",
                b.height
            ));
        }
    }
    for (&h, child) in &by_h {
        if h == 0 {
            continue;
        }
        if let Some(parent) = by_h.get(&(h - 1)) {
            validate_adjacent_compact_blocks(parent, child)?;
        }
    }
    Ok(())
}

/// Validate a block range request before sending to the server (finding 5.4).
///
/// Check inputs on the client side before sending a range request.
pub fn validate_block_range(start: u32, end: u32) -> Result<(), String> {
    if start > end {
        return Err(format!(
            "Invalid block range: start ({start}) > end ({end})"
        ));
    }
    if start == 0 && end == 0 {
        return Err("Block range start and end are both 0".into());
    }
    Ok(())
}

// =============================================================================
// Stream Budgets & TreeState Validation
// =============================================================================

/// Upper bound on streamed block/height frames per range RPC.
pub(crate) const MAX_STREAM_BLOCK_ITEMS: usize = 65_536;

/// Upper bound on streamed `CompactOutputBody` rows per range RPC.
pub(crate) const MAX_STREAM_OUTPUT_BODY_ITEMS: usize = 262_144;

/// Upper bound on streamed `CompactDaoCall` rows per range RPC.
pub(crate) const MAX_STREAM_DAO_CALL_ITEMS: usize = 65_536;

/// Upper bound on streamed `GetCheckpointSnapshot` chunks (1 MiB each).
pub(crate) const MAX_CHECKPOINT_STREAM_CHUNKS: usize = 128;

/// Cumulative decoded protobuf byte budget across a single range stream (128 MiB).
pub(crate) const MAX_STREAM_CUMULATIVE_BYTES: usize = 128 * 1024 * 1024;

/// Cumulative decoded protobuf byte budget across a checkpoint snapshot stream (128 MiB).
pub(crate) const MAX_CHECKPOINT_STREAM_BYTES: usize = 128 * 1024 * 1024;

/// Upper bound on consecutive unchanged `SubscribeBlocks` notices before aborting.
pub(crate) const MAX_SUBSCRIBE_UNCHANGED_FRAMES: usize = 1_024;

/// Tracks streamed item count and cumulative protobuf byte size for one gRPC
/// server-streaming call, aborting before unbounded memory accumulation.
#[derive(Debug, Clone)]
pub(crate) struct StreamBudget {
    label: &'static str,
    max_items: usize,
    max_bytes: usize,
    items: usize,
    bytes: usize,
}

impl StreamBudget {
    pub(crate) fn new(label: &'static str, max_items: usize, max_bytes: usize) -> Self {
        Self {
            label,
            max_items,
            max_bytes,
            items: 0,
            bytes: 0,
        }
    }

    pub(crate) fn record(&mut self, msg_bytes: usize) -> Result<(), String> {
        let next_items = self.items.saturating_add(1);
        if next_items > self.max_items {
            return Err(format!(
                "{} stream exceeded item cap ({} > {})",
                self.label, next_items, self.max_items
            ));
        }
        let next_bytes = self.bytes.saturating_add(msg_bytes);
        if next_bytes > self.max_bytes {
            return Err(format!(
                "{} stream exceeded cumulative byte cap ({} > {} bytes)",
                self.label, next_bytes, self.max_bytes
            ));
        }
        self.items = next_items;
        self.bytes = next_bytes;
        Ok(())
    }
}

/// Verify `GetTreeState` response consistency: height matches the request,
/// `block_hash` is 32 bytes, `tree_data` is non-empty, and
/// `blake3(tree_data) == state_root`.
pub(crate) fn validate_tree_state(
    requested_height: u32,
    ts: lightwallet_proto::TreeState,
) -> Result<AuthenticatedTreeState, String> {
    if ts.height != requested_height {
        return Err(format!(
            "TreeState height mismatch: requested {requested_height}, got {}",
            ts.height
        ));
    }
    if ts.block_hash.len() != 32 {
        return Err(format!(
            "TreeState block_hash is {} bytes at height {requested_height} (expected 32)",
            ts.block_hash.len()
        ));
    }
    if ts.tree_data.is_empty() || ts.state_root.len() != 32 {
        return Err(format!(
            "TreeState missing valid 32-byte state_root at height {requested_height}"
        ));
    }
    let computed_hash = blake3::hash(&ts.tree_data);
    if computed_hash.as_bytes() != ts.state_root.as_slice() {
        return Err(format!(
            "TreeState state_root mismatch at height {requested_height}"
        ));
    }
    Ok(AuthenticatedTreeState {
        height: ts.height,
        tree_data: ts.tree_data,
        block_hash: ts.block_hash,
        state_root: ts.state_root,
        is_checkpoint: ts.is_checkpoint,
    })
}

/// Reject conflicting `(hash, prev_hash)` metadata across `CompactOutputBodyDto`
/// entries that claim the same block height before grouping them into blocks.
pub fn validate_compact_output_bodies_headers(
    bodies: &[CompactOutputBodyDto],
) -> Result<(), String> {
    let mut by_height: HashMap<u32, (&[u8], &[u8])> = HashMap::new();
    for body in bodies {
        if let Some(&(hash, prev_hash)) = by_height.get(&body.height) {
            if hash != body.hash.as_slice() || prev_hash != body.prev_hash.as_slice() {
                return Err(format!(
                    "Conflicting block header metadata in CompactOutputBody stream at height {}",
                    body.height
                ));
            }
        } else {
            by_height.insert(
                body.height,
                (body.hash.as_slice(), body.prev_hash.as_slice()),
            );
        }
    }
    Ok(())
}

// =============================================================================
// UnifOMR response bounds
// =============================================================================

/// Most bytes one serialized clue-key entry may take on the wire: the fixed
/// clue public key, a 32-byte payment key, a 64-byte Schnorr signature, the
/// version, and protobuf framing, rounded up.
pub(crate) const MAX_CLUE_KEY_ENTRY_WIRE_BYTES: usize = 4 * 1024;

/// gRPC decode cap for `GetClueKeyBucket` (a full bucket is about 2.8 MB).
pub(crate) const MAX_CLUE_BUCKET_BYTES: usize =
    blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES * MAX_CLUE_KEY_ENTRY_WIRE_BYTES;

/// A 32-byte block hash, or `None` for an empty field. Any other length is an error.
pub(crate) fn optional_block_hash(bytes: &[u8]) -> Result<Option<[u8; 32]>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    <[u8; 32]>::try_from(bytes)
        .map(Some)
        .map_err(|_| format!("block hash is {} bytes (expected 32)", bytes.len()))
}

/// Check a `GetClueKeyBucket` response before a sender picks its recipient:
/// at most [`blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES`] entries, each a
/// 32-byte payment key that hashes to `bucket`, a clue public key of the
/// fixed wire length, `key_version >= 1`, and no payment key twice (a
/// duplicate would let the server pick which registration the sender uses).
pub(crate) fn validate_clue_key_bucket(
    bucket: u32,
    entries: &[lightwallet_proto::ClueKeyEntry],
) -> Result<(), String> {
    use std::collections::HashSet;

    if entries.len() > blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES {
        return Err(format!(
            "GetClueKeyBucket returned {} entries (max {})",
            entries.len(),
            blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES
        ));
    }
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let pk = <[u8; 32]>::try_from(entry.payment_pubkey.as_slice()).map_err(|_| {
            format!(
                "GetClueKeyBucket entry {i}: payment_pubkey is {} bytes (expected 32)",
                entry.payment_pubkey.len()
            )
        })?;
        if entry.key_version == 0 {
            return Err(format!("GetClueKeyBucket entry {i}: key_version is 0"));
        }
        if entry.clue_public_key.len() != blackhawk_unifomr::CLUE_PK_WIRE_LEN {
            return Err(format!(
                "GetClueKeyBucket entry {i}: clue_public_key is {} bytes (expected {})",
                entry.clue_public_key.len(),
                blackhawk_unifomr::CLUE_PK_WIRE_LEN
            ));
        }
        if blackhawk_unifomr::clue_key_bucket(&pk) != bucket {
            return Err(format!(
                "GetClueKeyBucket entry {i} belongs to another bucket"
            ));
        }
        if !seen.insert(pk) {
            return Err(format!(
                "GetClueKeyBucket entry {i} repeats a payment_pubkey"
            ));
        }
    }
    Ok(())
}

/// The entry for `payment_pubkey` in a bucket already checked by
/// [`validate_clue_key_bucket`].
pub(crate) fn find_clue_key_entry(
    entries: Vec<lightwallet_proto::ClueKeyEntry>,
    payment_pubkey: &[u8; 32],
) -> Option<lightwallet_proto::ClueKeyEntry> {
    entries
        .into_iter()
        .find(|e| e.payment_pubkey.as_slice() == payment_pubkey.as_slice())
}

/// gRPC decode cap for one `PirMessagesChunk` of `stripes` ciphertexts.
pub(crate) fn pir_chunk_max_bytes(stripes: usize) -> usize {
    // Per ciphertext: field tag plus a length varint; then the limb index.
    stripes.saturating_mul(blackhawk_unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES + 8) + 16
}

/// Check one streamed `FetchPirMessages` chunk before it is kept: it is the
/// next limb (`have` limbs already received, at most `PIR_MESSAGE_LIMBS`),
/// it carries exactly one ciphertext per query stripe, and no ciphertext is
/// empty or over [`blackhawk_unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES`].
pub(crate) fn validate_pir_chunk(
    chunk: &lightwallet_proto::PirMessagesChunk,
    have: usize,
    stripes: usize,
) -> Result<(), String> {
    let limbs = blackhawk_unifomr::PIR_MESSAGE_LIMBS;
    if have >= limbs {
        return Err(format!("FetchPirMessages sent more than {limbs} limbs"));
    }
    if chunk.limb_index as usize != have {
        return Err(format!(
            "FetchPirMessages sent limb {} out of order (expected {have})",
            chunk.limb_index
        ));
    }
    if chunk.payload_ciphertexts.len() != stripes {
        return Err(format!(
            "FetchPirMessages limb {have} has {} ciphertexts (expected {stripes})",
            chunk.payload_ciphertexts.len()
        ));
    }
    let max = blackhawk_unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
    if let Some(ct) = chunk
        .payload_ciphertexts
        .iter()
        .find(|ct| ct.is_empty() || ct.len() > max)
    {
        return Err(format!(
            "FetchPirMessages limb {have} ciphertext is {} bytes (1..={max})",
            ct.len()
        ));
    }
    Ok(())
}

// =============================================================================
// Block Range Padding (Privacy Leak #4)
// =============================================================================

/// Minimum padding bucket size (blocks).
pub(super) const MIN_BUCKET_SIZE: u32 = 1024;

/// Pad a block range to a power-of-2 bucket boundary.
///
/// PRIVACY: Without padding, the exact block range requested reveals:
/// - The wallet's birthday height (start of first request)
/// - How long the wallet has been offline (gap between scanned and tip)
/// - Whether the wallet is a new or old wallet
///
/// This function rounds the range to the next power-of-2 bucket size
/// (minimum 1024 blocks) and aligns the start to a bucket boundary.
///
/// ## Examples
///
/// ```text
/// pad_block_range(42000, 42500, u32::MAX) → (41984, 43007)  // 1024-block bucket
/// pad_block_range(0, 50000, u32::MAX)     → (0, 65535)       // 65536-block bucket
/// pad_block_range(100, 100, u32::MAX)     → (0, 1023)        // minimum 1024 bucket
/// pad_block_range(42000, 42500, 42500)    → (41984, 42500)   // tip clamp
/// ```
///
/// The server sees only the padded range. The client silently discards
/// blocks outside the originally requested range. `tip` is public via
/// GetChainTip / GetLightInfo, so clamping `aligned_end.min(tip)` does
/// not distinguish clients.
pub fn pad_block_range(start: u32, end: u32, tip: u32) -> (u32, u32) {
    let range_size = end.saturating_sub(start).saturating_add(1);

    // Round up to next power of 2, with minimum bucket size
    let bucket = range_size.max(MIN_BUCKET_SIZE).next_power_of_two();

    // Align start down to bucket boundary
    let aligned_start = (start / bucket) * bucket;
    let mut aligned_end = aligned_start.saturating_add(bucket).saturating_sub(1);

    // If the aligned range doesn't cover the original end, extend by one more bucket.
    // This can happen when `end` crosses a bucket boundary relative to `aligned_start`.
    while aligned_end < end {
        aligned_end = aligned_end.saturating_add(bucket);
    }

    aligned_end = aligned_end.min(tip);
    (aligned_start, aligned_end)
}

pub(super) fn chain_tip_notice(tip: lightwallet_proto::ChainTip) -> ChainTipNotice {
    ChainTipNotice {
        height: tip.height,
        hash: tip.hash,
        prev_hash: tip.prev_hash,
        timestamp: tip.timestamp,
    }
}

/// Group compact output bodies into blocks the trial-decrypt path already understands.
pub fn compact_bodies_to_blocks(bodies: Vec<CompactOutputBodyDto>) -> Vec<LightCompactBlock> {
    struct Block {
        hash: Vec<u8>,
        prev_hash: Vec<u8>,
        timestamp: u64,
        txs: BTreeMap<Vec<u8>, Vec<LightCompactOutput>>,
    }
    let mut by_height: BTreeMap<u32, Block> = BTreeMap::new();
    for body in bodies {
        let block = by_height.entry(body.height).or_insert_with(|| Block {
            hash: body.hash,
            prev_hash: body.prev_hash,
            timestamp: body.timestamp,
            txs: BTreeMap::new(),
        });
        block
            .txs
            .entry(body.tx_hash)
            .or_default()
            .push(LightCompactOutput {
                coin: body.coin,
                encrypted_note: body.encrypted_note,
                value_commit: Vec::new(),
                token_commit: Vec::new(),
                omr_clue: body.omr_clue,
                omr_metadata_enc: body.omr_metadata_enc,
                func_code: body.func_code,
            });
    }
    by_height
        .into_iter()
        .map(|(height, block)| LightCompactBlock {
            height,
            hash: block.hash,
            prev_hash: block.prev_hash,
            timestamp: block.timestamp,
            txs: block
                .txs
                .into_iter()
                .map(|(tx_hash, outputs)| LightCompactTx {
                    tx_hash,
                    outputs,
                    nullifiers: Vec::new(),
                    fee: 0,
                })
                .collect(),
        })
        .collect()
}

/// Wallet clues for every non-payment Money output. The recipient clue is
/// not copied onto change or fee outputs.
pub async fn self_change_omr_clues(
    tx_data: &[u8],
    wallet_secret: &[u8],
    network: u8,
    payment_index: u32,
    payment_clue: &[u8],
) -> Result<Vec<lightwallet_proto::OutputOmrClue>, String> {
    if payment_clue.is_empty() {
        return Ok(Vec::new());
    }
    let indexes = money_compact_output_indexes(tx_data).await?;
    let (_sk, pk) = crate::unifomr::clue_keypair_from_wallet(wallet_secret, network)?;
    Ok(fresh_clues_for_indexes(
        &non_payment_output_indexes(indexes.len() as u32, payment_index),
        &pk,
    ))
}

/// Compact-block output indexes for non-`tx_local` Money outputs, in the
/// same call order lightwalletd uses when it builds `CompactTx.outputs`.
pub(super) async fn money_compact_output_indexes(tx_data: &[u8]) -> Result<Vec<u32>, String> {
    use darkfi_serial::deserialize_async;
    let tx: darkfi::tx::Transaction = deserialize_async(tx_data)
        .await
        .map_err(|e| format!("decode tx for change clues: {e}"))?;
    Ok(visible_money_outputs(&tx)
        .await?
        .into_iter()
        .map(|output| output.index)
        .collect())
}

/// One Money output as lightwalletd lists it in a compact block.
#[derive(Debug, Clone)]
pub struct VisibleMoneyOutput {
    /// Position among the transaction's compact outputs.
    pub index: u32,
    /// `MoneyFunction` code of the call that created the output.
    pub func_code: u8,
    pub coin: darkfi_money_contract::model::Coin,
    pub note: darkfi_sdk::crypto::note::AeadEncryptedNote,
}

/// Non-`tx_local` Money outputs in compact-block order. lightwalletd walks
/// calls the same way, so `index` matches the server's output index.
pub async fn visible_money_outputs(
    tx: &darkfi::tx::Transaction,
) -> Result<Vec<VisibleMoneyOutput>, String> {
    use darkfi_money_contract::{
        model::{
            MoneyFeeParamsV1, MoneyGenesisMintParamsV1, MoneyPoWRewardParamsV1,
            MoneyTokenMintParamsV1, MoneyTransferParamsV1,
        },
        MoneyFunction,
    };
    use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
    use darkfi_serial::{deserialize_async, deserialize_async_partial};

    let mut outputs = Vec::new();
    let mut next = 0u32;
    for call in &tx.calls {
        if call.data.contract_id != *MONEY_CONTRACT_ID {
            continue;
        }
        let data = &call.data.data;
        if data.is_empty() {
            continue;
        }
        let func_code = data[0];
        let found = match MoneyFunction::try_from(func_code) {
            Ok(MoneyFunction::TransferV1) => {
                let params = deserialize_async::<MoneyTransferParamsV1>(&data[1..])
                    .await
                    .map_err(|e| format!("transfer params: {e}"))?;
                params
                    .outputs
                    .into_iter()
                    .filter(|o| !o.tx_local)
                    .map(|o| (o.coin, o.note))
                    .collect()
            }
            Ok(MoneyFunction::FeeV1) => {
                if data.len() < 9 {
                    return Err(format!(
                        "fee params too short: {} bytes (need at least 9)",
                        data.len()
                    ));
                }
                let params = deserialize_async::<MoneyFeeParamsV1>(&data[9..])
                    .await
                    .map_err(|e| format!("fee params: {e}"))?;
                if params.output.tx_local {
                    Vec::new()
                } else {
                    vec![(params.output.coin, params.output.note)]
                }
            }
            Ok(MoneyFunction::GenesisMintV1) => {
                let params = deserialize_async::<MoneyGenesisMintParamsV1>(&data[1..])
                    .await
                    .map_err(|e| format!("genesis mint params: {e}"))?;
                params
                    .outputs
                    .into_iter()
                    .filter(|o| !o.tx_local)
                    .map(|o| (o.coin, o.note))
                    .collect()
            }
            Ok(MoneyFunction::PoWRewardV1) => {
                let (params, _): (MoneyPoWRewardParamsV1, _) =
                    deserialize_async_partial(&data[1..])
                        .await
                        .map_err(|e| format!("pow reward params: {e}"))?;
                if params.output.tx_local {
                    Vec::new()
                } else {
                    vec![(params.output.coin, params.output.note)]
                }
            }
            Ok(MoneyFunction::TokenMintV1) => {
                let params = deserialize_async::<MoneyTokenMintParamsV1>(&data[1..])
                    .await
                    .map_err(|e| format!("token mint params: {e}"))?;
                vec![(params.coin, params.enc_note)]
            }
            _ => Vec::new(),
        };
        for (coin, note) in found {
            outputs.push(VisibleMoneyOutput {
                index: next,
                func_code,
                coin,
                note,
            });
            next = next.saturating_add(1);
        }
    }
    Ok(outputs)
}

// =============================================================================
// URL Normalization / SOCKS5
// =============================================================================

/// Parsed lightwallet endpoint after scheme normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLightwalletEndpoint {
    /// gRPC URL (`http://` / `https://`) for tonic.
    pub grpc_url: String,
    /// Optional SOCKS5 proxy when the input was `socks5://proxy/dest`.
    pub socks5_proxy: Option<(String, u16)>,
}

/// True when the URL authority contains `@` userinfo (which can spoof host checks).
pub(crate) fn url_has_userinfo(url: &str) -> bool {
    let trimmed = url.trim();
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

/// Extract host (unbracketed for IPv6 literals like `[::1]:9067`) from a URL.
pub(crate) fn extract_host_from_url(url: &str) -> &str {
    let trimmed = url.trim();
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    }
}

pub(super) fn split_host_port(authority: &str) -> Option<(&str, u16)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_s = after.strip_prefix(':')?;
        let port: u16 = port_s.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host, port))
    } else {
        let (host, port_s) = authority.rsplit_once(':')?;
        let port: u16 = port_s.parse().ok()?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

/// Parse `socks5://proxy_host:proxy_port/dest_host:dest_port`,
/// `socks5+tls://proxy_host:proxy_port/dest_host:dest_port`, or
/// `socks5://proxy_host:proxy_port/https://dest_host:dest_port` (preserving TLS on non-443 ports).
///
/// Returns `None` if the URL is not a socks5 DarkFi transport URI.
pub fn parse_socks5_lightwallet_url(url: &str) -> Option<ParsedLightwalletEndpoint> {
    let url = url.trim();
    let (explicit_tls, rest) = if let Some(r) = url.strip_prefix("socks5+tls://") {
        (true, r)
    } else {
        let r = url.strip_prefix("socks5://")?;
        (false, r)
    };
    let (authority, dest_raw) = rest.split_once('/')?;
    if dest_raw.is_empty() {
        return None;
    }
    let (proxy_host, proxy_port) = split_host_port(authority)?;
    let dest = dest_raw.trim_start_matches('/');
    let (dest_tls, dest_addr) = if let Some(r) = dest.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = dest.strip_prefix("tcp+tls://") {
        (true, r)
    } else if let Some(r) = dest.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = dest.strip_prefix("tcp://") {
        (false, r)
    } else {
        (false, dest)
    };
    let dest_addr = dest_addr.split('/').next().unwrap_or(dest_addr);
    let (dest_host, dest_port) = split_host_port(dest_addr)?;
    // Preserve HTTPS whenever TLS was requested (`socks5+tls://`, `https://`,
    // `tcp+tls://`) or port 443 is used, even on non-443 TLS ports (e.g. :9067).
    let use_tls = explicit_tls || dest_tls || dest_port == 443;
    let scheme = if use_tls { "https" } else { "http" };
    let formatted_host = if dest_host.contains(':') && !dest_host.starts_with('[') {
        format!("[{dest_host}]")
    } else {
        dest_host.to_string()
    };
    Some(ParsedLightwalletEndpoint {
        grpc_url: format!("{scheme}://{formatted_host}:{dest_port}"),
        socks5_proxy: Some((proxy_host.to_string(), proxy_port)),
    })
}

/// Parse any supported lightwallet endpoint into a gRPC URL + optional SOCKS5 proxy.
pub fn parse_lightwallet_endpoint(url: &str) -> ParsedLightwalletEndpoint {
    if let Some(parsed) = parse_socks5_lightwallet_url(url) {
        return parsed;
    }
    ParsedLightwalletEndpoint {
        grpc_url: normalize_lightwallet_url(url),
        socks5_proxy: None,
    }
}

/// Convert a `tcp://host:port` / `tcp+tls://host:port` endpoint URL to a form
/// usable by the lightwallet gRPC client.
///
/// DarkFi configs use `tcp://` for JSON-RPC and `http://` / `https://` /
/// `tcp+tls://` for gRPC. This helper normalizes all of them.
/// SOCKS5 URLs should be handled via [`parse_socks5_lightwallet_url`] /
/// [`parse_lightwallet_endpoint`] so the proxy is retained.
pub fn normalize_lightwallet_url(url: &str) -> String {
    let url = url.trim();
    if let Some(parsed) = parse_socks5_lightwallet_url(url) {
        return parsed.grpc_url;
    }
    if let Some(rest) = url.strip_prefix("tcp+tls://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("tcp://") {
        format!("http://{rest}")
    } else if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else {
        format!("http://{}", url)
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    #[cfg(any(test, debug_assertions, feature = "localnet"))]
    if host == "10.0.2.2" {
        return true;
    }
    matches!(host, "127.0.0.1" | "::1" | "[::1]") || host.eq_ignore_ascii_case("localhost")
}

/// Retries `probe` across `delays_ms` until it returns `Ok(true)`.
pub(super) async fn confirm_with_probe<F, Fut>(
    delays_ms: &[u64],
    mut probe: F,
) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    let mut last_err = String::from("transaction not present in lightwalletd mempool");
    for (attempt, &delay_ms) in delays_ms.iter().enumerate() {
        if attempt > 0 && delay_ms > 0 {
            // smol executor — tokio::time::sleep panics outside Compat.
            smol::Timer::after(Duration::from_millis(delay_ms)).await;
        }
        match probe().await {
            Ok(true) => return Ok(()),
            Ok(false) => {
                last_err = "transaction not found in lightwalletd mempool".to_string();
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}
