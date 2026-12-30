//! What every scan shares: applying a window of blocks to the wallet.

use super::*;

/// The parts of a merged output, other than its coin, that must agree between
/// the PIR copy and the `GetCompactOutputsByFunc` copy.
#[derive(PartialEq, Eq)]
struct SeenOutput {
    tx_hash: Vec<u8>,
    encrypted_note: Vec<u8>,
    func_code: u32,
}

impl SeenOutput {
    fn new(tx_hash: &[u8], output: &crate::lightwallet_client::LightCompactOutput) -> Self {
        Self {
            tx_hash: tx_hash.to_vec(),
            encrypted_note: output.encrypted_note.clone(),
            func_code: output.func_code,
        }
    }
}

pub(super) fn merge_compact_blocks(
    blocks: &mut Vec<crate::lightwallet_client::LightCompactBlock>,
    extra: Vec<crate::lightwallet_client::LightCompactBlock>,
    window_end: Option<(u32, [u8; 32])>,
) -> Result<(), String> {
    use std::collections::{HashMap, HashSet};

    crate::lightwallet_client::validate_compact_block_batch(&extra)?;
    if let Some((end_height, expected_hash)) = window_end {
        for block in blocks.iter().chain(extra.iter()) {
            if block.height == end_height && block.hash.as_slice() != expected_hash.as_slice() {
                return Err(format!(
                    "Compact block at window end height {end_height} hash does not match Round-1 window_end_hash"
                ));
            }
        }
    }

    let mut index: HashMap<u32, usize> = HashMap::new();
    // Track PIR outputs per height by coin.
    // Intra-source duplicates in either PIR or `extra` are always rejected, while
    // a legitimate clued token mint present in both PIR and `GetCompactOutputsByFunc`
    // is deduplicated iff `(height, tx_hash, coin, encrypted_note, func_code)` match
    // identically.
    let mut pir_coins_by_height: HashMap<u32, HashMap<Vec<u8>, SeenOutput>> = HashMap::new();
    for (i, block) in blocks.iter().enumerate() {
        index.insert(block.height, i);
        let seen = pir_coins_by_height.entry(block.height).or_default();
        for tx in &block.txs {
            for output in &tx.outputs {
                if seen
                    .insert(output.coin.clone(), SeenOutput::new(&tx.tx_hash, output))
                    .is_some()
                {
                    return Err(format!(
                        "Duplicate coin in compact block at height {}",
                        block.height
                    ));
                }
            }
        }
    }

    let mut extra_coins_by_height: HashMap<u32, HashSet<Vec<u8>>> = HashMap::new();
    for block in extra {
        let extra_seen = extra_coins_by_height.entry(block.height).or_default();
        if let Some(&slot) = index.get(&block.height) {
            let dest = &mut blocks[slot];
            if dest.hash != block.hash {
                return Err(format!(
                    "Conflicting block hash while merging compact block at height {}",
                    block.height
                ));
            }
            if dest.prev_hash != block.prev_hash {
                return Err(format!(
                    "Conflicting block prev_hash while merging compact block at height {}",
                    block.height
                ));
            }
            // PIR messages carry no block time.
            if dest.timestamp == 0 {
                dest.timestamp = block.timestamp;
            }
            let pir_seen = pir_coins_by_height.get(&block.height);
            for mut tx in block.txs {
                let mut kept_outputs = Vec::with_capacity(tx.outputs.len());
                for output in tx.outputs {
                    if !extra_seen.insert(output.coin.clone()) {
                        return Err(format!(
                            "Duplicate coin in extra compact block at height {}",
                            block.height
                        ));
                    }
                    if let Some(pir_copy) = pir_seen.and_then(|map| map.get(&output.coin)) {
                        if *pir_copy == SeenOutput::new(&tx.tx_hash, &output) {
                            // Identical clued output already fetched via PIR; skip duplicate copy.
                            continue;
                        }
                        return Err(format!(
                            "Duplicate coin with conflicting transaction or payload while merging compact block at height {}",
                            block.height
                        ));
                    }
                    kept_outputs.push(output);
                }
                if kept_outputs.is_empty() {
                    continue;
                }
                tx.outputs = kept_outputs;
                if let Some(existing) = dest.txs.iter_mut().find(|row| row.tx_hash == tx.tx_hash) {
                    existing.outputs.extend(tx.outputs);
                } else {
                    dest.txs.push(tx);
                }
            }
        } else {
            for tx in &block.txs {
                for output in &tx.outputs {
                    if !extra_seen.insert(output.coin.clone()) {
                        return Err(format!(
                            "Duplicate coin in extra compact block at height {}",
                            block.height
                        ));
                    }
                }
            }
            index.insert(block.height, blocks.len());
            blocks.push(block);
        }
    }

    crate::lightwallet_client::validate_compact_block_batch(blocks)?;
    Ok(())
}

/// Wallet money secrets merged with all imported DAOs' `notes_secret_key`s
/// (matching upstream `Drk::scan_cache`) so `dao_fund` deposits are discovered.
pub(crate) async fn all_money_note_secrets(
    drk: &drk::Drk,
) -> Result<Vec<darkfi_sdk::crypto::SecretKey>, String> {
    let mut secrets = drk.get_money_secrets().await.map_err(|e| e.to_string())?;
    // Without them the scan would pass deposits to a treasury for good.
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    for dao in daos {
        if let Some(sk) = dao.params.notes_secret_key {
            if !secrets.contains(&sk) {
                secrets.push(sk);
            }
        }
    }
    Ok(secrets)
}

/// One window of blocks whose downloads have finished.
pub(super) struct PreparedWindow {
    pub(super) scan_start: u32,
    pub(super) scan_end: u32,
    pub(super) commitment_updates: Vec<(u32, Vec<Vec<u8>>)>,
    pub(super) nullifier_updates: Vec<(u32, Vec<Vec<u8>>)>,
    /// Blocks with the outputs to decrypt: all of them, or those that UnifOMR
    /// found for this wallet and the token mints.
    pub(super) blocks: Vec<crate::lightwallet_client::LightCompactBlock>,
    /// Whether `commitment_updates` go into the Money tree. Trial decryption
    /// leaves the tree to a rebuild before the next spend.
    pub(super) append_tree: bool,
    pub(super) dao_calls: Vec<crate::dao_compact::CompactDaoCall>,
    pub(super) func_events: Vec<crate::dao_compact::CompactFuncEvent>,
    pub(super) hits: DecryptedHitMap,
    /// Blocks to remember, to notice later that the chain was replaced. After
    /// a rollback the wallet asks for them by height, so blocks that UnifOMR
    /// found payments in do not belong here.
    pub(super) anchors: Vec<BlockAnchor>,
}

/// Hashes of the blocks that a full download returned.
pub(super) fn block_hashes(
    blocks: &[crate::lightwallet_client::LightCompactBlock],
) -> Vec<(u32, [u8; 32])> {
    let hash = |block: &crate::lightwallet_client::LightCompactBlock| {
        Some((block.height, block.hash.as_slice().try_into().ok()?))
    };
    let mut hashes: Vec<_> = blocks.iter().filter_map(hash).collect();
    hashes.sort_unstable();
    hashes
}

/// Outputs of `blocks` in the window that one of `secrets` opens, by coin.
pub(super) fn window_note_hits(
    secrets: &[darkfi_sdk::crypto::SecretKey],
    blocks: &[crate::lightwallet_client::LightCompactBlock],
    scan_start: u32,
    scan_end: u32,
) -> DecryptedHitMap {
    let jobs: Vec<_> = blocks
        .iter()
        .filter(|block| crate::sync_pipeline::in_scan_window(block.height, scan_start, scan_end))
        .flat_map(|block| &block.txs)
        .flat_map(|tx| &tx.outputs)
        .filter(|output| output.encrypted_note.len() >= 48)
        .map(|output| (output.coin.clone(), output.encrypted_note.clone()))
        .collect();
    let decrypted = crate::note_batch::decrypt_money_notes(secrets, &jobs);
    let mut hits = DecryptedHitMap::new();
    for ((coin, _), hit) in jobs.into_iter().zip(decrypted) {
        if let Some(hit) = hit {
            hits.entry(coin).or_insert(hit);
        }
    }
    hits
}

pub(super) const COIN_INSERT_BATCH: usize = 256;
pub(super) const TREE_FLUSH_HEIGHTS: u32 = 256;

pub(super) fn open_money_smt(drk: &drk::Drk) -> Result<drk::cache::CacheSmt, String> {
    use darkfi_sdk::crypto::smt::{PoseidonFp, EMPTY_NODES_FP};
    use drk::cache::{CacheOverlay, CacheSmt, CacheSmtStorage, KVDB_MONEY_SMT_TREE};
    let overlay = CacheOverlay::new(&drk.cache)
        .map_err(|e| format!("Failed to open cache overlay for Money SMT: {e}"))?;
    let store = CacheSmtStorage::new(overlay, KVDB_MONEY_SMT_TREE);
    Ok(CacheSmt::new(store, PoseidonFp::new(), &EMPTY_NODES_FP))
}

pub(super) fn commit_money_smt(money_smt: &mut drk::cache::CacheSmt) -> Result<(), String> {
    let diff = money_smt
        .store
        .overlay
        .0
        .diff(&[])
        .map_err(|e| format!("Failed to diff Money SMT: {e}"))?;
    money_smt
        .store
        .overlay
        .0
        .apply_diff(&diff)
        .map_err(|e| format!("Failed to persist Money SMT: {e}"))?;
    Ok(())
}

pub(super) fn tx_hash_hex(bytes: &[u8]) -> Option<String> {
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(darkfi_sdk::tx::TransactionHash(arr).to_string())
}

pub(super) fn build_compact_history_tx(
    outputs: &[(darkfi_money_contract::model::Coin, Vec<u8>, u32)],
) -> darkfi::tx::Transaction {
    use std::io::Cursor;

    use darkfi::tx::Transaction;
    use darkfi::zk::halo2::Field;
    use darkfi_money_contract::{
        model::{MoneyTokenMintParamsV1, MoneyTransferParamsV1, Output},
        MoneyFunction,
    };
    use darkfi_sdk::{
        crypto::{contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote},
        dark_tree::DarkLeaf,
        pasta::pallas,
        ContractCall,
    };
    use darkfi_serial::{serialize, Decodable};

    let mut transfer_outputs = Vec::new();
    let mut calls = Vec::new();
    for (coin, enc_bytes, func_code) in outputs {
        let mut cursor = Cursor::new(enc_bytes.as_slice());
        let Ok(note) = AeadEncryptedNote::decode(&mut cursor) else {
            continue;
        };
        if *func_code == crate::note_batch::MONEY_FUNC_TOKEN_MINT {
            let params = MoneyTokenMintParamsV1 {
                coin: *coin,
                enc_note: note,
            };
            let mut data = vec![MoneyFunction::TokenMintV1 as u8];
            data.extend_from_slice(&serialize(&params));
            calls.push(DarkLeaf {
                data: ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data,
                },
                parent_index: None,
                children_indexes: Vec::new(),
            });
        } else {
            transfer_outputs.push(Output {
                value_commit: pallas::Point::default(),
                token_commit: pallas::Base::ZERO,
                coin: *coin,
                note,
                tx_local: false,
            });
        }
    }
    if !transfer_outputs.is_empty() || calls.is_empty() {
        let params = MoneyTransferParamsV1 {
            inputs: Vec::new(),
            outputs: transfer_outputs,
        };
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        data.extend_from_slice(&serialize(&params));
        calls.push(DarkLeaf {
            data: ContractCall {
                contract_id: *MONEY_CONTRACT_ID,
                data,
            },
            parent_index: None,
            children_indexes: Vec::new(),
        });
    }
    Transaction {
        calls,
        proofs: Vec::new(),
        signatures: Vec::new(),
    }
}

/// Outputs this wallet can open at one height, by transaction hash.
type OwnOutputs =
    std::collections::BTreeMap<String, Vec<(darkfi_money_contract::model::Coin, Vec<u8>, u32)>>;

/// The transaction of this wallet at one height: the one whose fee change it can
/// open. `None` when there is none, or more than one and the answer is a guess.
pub(super) fn own_fee_transaction(own_outputs: &OwnOutputs) -> Option<String> {
    let mut sent = own_outputs.iter().filter(|(_, outputs)| {
        outputs
            .iter()
            .any(|(_, _, func_code)| *func_code == crate::note_batch::MONEY_FUNC_FEE)
    });
    let (tx_hash, _) = sent.next()?;
    sent.next().is_none().then(|| tx_hash.clone())
}

pub(super) async fn confirm_tx_history_row(drk: &drk::Drk, tx_hash: &str, height: u32) {
    let query = "UPDATE transactions_history SET status = 'Confirmed', block_height = ?1 \
                 WHERE transaction_hash = ?2 \
                 AND status IN ('Broadcasted', 'PendingBroadcast', 'Reverted', 'Failed');";
    if let Err(e) = drk
        .wallet
        .exec_sql(
            query,
            vec![
                drk::walletdb::Value::from(i64::from(height)),
                drk::walletdb::Value::from(tx_hash.to_string()),
            ],
        )
        .await
    {
        tracing::warn!(
            target: "wallet-sync",
            "confirm_tx_history_row at height {height} failed: {e}"
        );
    }
}

pub(super) async fn insert_compact_tx_history_row(
    drk: &drk::Drk,
    tx_hash: &str,
    height: u32,
    outputs: &[(darkfi_money_contract::model::Coin, Vec<u8>, u32)],
) {
    let synthetic = build_compact_history_tx(outputs);
    let tx_bytes = darkfi_serial::serialize(&synthetic);
    let query = "INSERT OR IGNORE INTO transactions_history \
                 (transaction_hash, status, block_height, tx) VALUES (?1, 'Confirmed', ?2, ?3);";
    if let Err(e) = drk
        .wallet
        .exec_sql(
            query,
            vec![
                drk::walletdb::Value::from(tx_hash.to_string()),
                drk::walletdb::Value::from(i64::from(height)),
                drk::walletdb::Value::from(tx_bytes),
            ],
        )
        .await
    {
        tracing::warn!(
            target: "wallet-sync",
            "insert_compact_tx_history_row at height {height} failed: {e}"
        );
    }
}

/// Take a window into the wallet: tree, coins, spends, history and DAO records.
/// Callers finish the downloads before they take the wallet write lock.
pub(super) async fn apply_window(drk: &drk::Drk, window: &PreparedWindow) -> Result<(), String> {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    use darkfi_money_contract::model::Coin;
    use darkfi_sdk::{
        crypto::MerkleNode,
        pasta::{group::ff::PrimeField, pallas},
    };
    use darkfi_serial::serialize;
    use drk::money::{
        KVDB_MERKLE_TREES_MONEY, MONEY_COINS_COL_COIN, MONEY_COINS_COL_COIN_BLIND,
        MONEY_COINS_COL_CREATION_HEIGHT, MONEY_COINS_COL_IS_SPENT, MONEY_COINS_COL_LEAF_POSITION,
        MONEY_COINS_COL_MEMO, MONEY_COINS_COL_SECRET, MONEY_COINS_COL_SPEND_HOOK,
        MONEY_COINS_COL_SPENT_HEIGHT, MONEY_COINS_COL_SPENT_TX_HASH, MONEY_COINS_COL_TOKEN_BLIND,
        MONEY_COINS_COL_TOKEN_ID, MONEY_COINS_COL_USER_DATA, MONEY_COINS_COL_VALUE,
        MONEY_COINS_COL_VALUE_BLIND, MONEY_COINS_TABLE,
    };

    let scan_start = window.scan_start;
    let tip = window.scan_end;
    let append_tree = window.append_tree;
    let hits = &window.hits;
    // Leaves at or below this height are already in the installed tree
    // (checkpoint snapshot or a previous flush). Do not append them again.
    let append_after = merkle_tree_height(drk);
    let mut needs_rebuild = false;

    let mut coins_by_height: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    for (height, coins) in &window.commitment_updates {
        if crate::sync_pipeline::in_scan_window(*height, scan_start, tip) {
            coins_by_height
                .entry(*height)
                .or_default()
                .extend(coins.clone());
        }
    }

    let mut nfs_by_height: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    for (height, nullifiers) in &window.nullifier_updates {
        if crate::sync_pipeline::in_scan_window(*height, scan_start, tip) {
            nfs_by_height
                .entry(*height)
                .or_default()
                .extend(nullifiers.clone());
        }
    }

    let mut dao_calls_by_height: BTreeMap<u32, Vec<crate::dao_compact::CompactDaoCall>> =
        BTreeMap::new();
    for call in &window.dao_calls {
        if crate::sync_pipeline::in_scan_window(call.height, scan_start, tip) {
            dao_calls_by_height
                .entry(call.height)
                .or_default()
                .push(call.clone());
        }
    }

    let mut blocks_by_height: HashMap<u32, crate::lightwallet_client::LightCompactBlock> =
        HashMap::new();
    for block in &window.blocks {
        if !crate::sync_pipeline::in_scan_window(block.height, scan_start, tip) {
            continue;
        }
        if let Err(e) = crate::lightwallet_client::validate_compact_block(block) {
            return Err(format!(
                "Malformed compact block at height {}: {e}",
                block.height
            ));
        }
        blocks_by_height.insert(block.height, block.clone());
        crate::block_times::note_block_time(block.height, block.timestamp);
    }
    crate::block_times::flush();
    crate::lightwallet_client::validate_compact_block_batch(
        &blocks_by_height.values().cloned().collect::<Vec<_>>(),
    )?;

    let mut tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("Failed to load Money Merkle tree: {e}"))?;
    let mut money_smt = open_money_smt(drk)?;

    let history = drk
        .get_txs_history()
        .await
        .map_err(|e| format!("Failed to read transaction history: {e}"))?;
    let mut pending_tx_hashes: HashSet<String> = history
        .iter()
        // "Reverted" too: after a reorg, another block can hold the transaction.
        // A lost send can still land as well.
        .filter(|(_, status, _)| {
            matches!(
                status.as_str(),
                "Broadcasted" | "PendingBroadcast" | "Reverted" | LOST_SEND
            )
        })
        .map(|(h, _, _)| h.clone())
        .collect();

    // Coins recorded at broadcast (own change / fee) have a placeholder leaf.
    // A UnifOMR window may not return them again, and INSERT OR IGNORE does not
    // repair the placeholder. Update the leaf whenever this walk
    // appends a commitment the wallet already holds.
    // Also include reserved coins (`is_spent = 1, spent_height IS NULL`) in
    // `unspent_by_nf` so confirmation sets `spent_height` and preserves `spent_tx_hash`.
    let mut known_own: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    let mut unspent_by_nf = HashMap::new();
    let wallet_coins = drk
        .get_coins(true)
        .await
        .map_err(|e| format!("Failed to read wallet coins: {e}"))?;
    for (oc, _, is_spent, spent_height, spent_tx_hash) in wallet_coins {
        known_own.insert(
            oc.coin.inner().to_repr().to_vec(),
            oc.coin.to_bytes().to_vec(),
        );
        if !is_spent || spent_height.is_none() {
            let nf = oc.nullifier();
            unspent_by_nf.insert(
                nf.to_bytes().to_vec(),
                (
                    oc.coin.to_bytes(),
                    oc.leaf_position,
                    nf.to_bytes(),
                    spent_tx_hash,
                ),
            );
        }
    }

    // Payments that a contact announced in a chat, for the outputs that UnifOMR
    // did not return or whose note does not open.
    let mut announced = crate::payment_notice::expected_coins(drk, &known_own).await?;
    let mut confirmed_notices = Vec::new();
    let held_inputs = if hits.is_empty() && announced.is_empty() {
        HashMap::new()
    } else {
        reservations::inputs_of_pending_sends(drk, &history).await?
    };

    let mut found = 0u32;
    let insert_sql = format!(
        "INSERT OR IGNORE INTO {} ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);",
        *MONEY_COINS_TABLE,
        MONEY_COINS_COL_COIN,
        MONEY_COINS_COL_VALUE,
        MONEY_COINS_COL_TOKEN_ID,
        MONEY_COINS_COL_SPEND_HOOK,
        MONEY_COINS_COL_USER_DATA,
        MONEY_COINS_COL_COIN_BLIND,
        MONEY_COINS_COL_VALUE_BLIND,
        MONEY_COINS_COL_TOKEN_BLIND,
        MONEY_COINS_COL_SECRET,
        MONEY_COINS_COL_LEAF_POSITION,
        MONEY_COINS_COL_MEMO,
        MONEY_COINS_COL_CREATION_HEIGHT,
        MONEY_COINS_COL_IS_SPENT,
        MONEY_COINS_COL_SPENT_HEIGHT,
        MONEY_COINS_COL_SPENT_TX_HASH,
    );
    let mut pending_inserts: Vec<Vec<drk::walletdb::Value>> = Vec::new();
    let mut heights_since_flush = 0u32;

    // Walk heights in order: append commitments, decrypt matches, apply nullifiers.
    let mut prev_compact: Option<(u32, Vec<u8>)> = None;
    let mut appended: HashSet<[u8; 32]> = HashSet::new();
    for height in scan_start..=tip {
        let coins = coins_by_height.get(&height).cloned().unwrap_or_default();
        let match_block = blocks_by_height.get(&height);
        if let Some(block) = match_block {
            if let Some((ph, phash)) = &prev_compact {
                crate::lightwallet_client::validate_block_follows_parent(block, *ph, phash)?;
            }
            prev_compact = Some((block.height, block.hash.clone()));
        }
        // Map coin bytes → (tx_hash_bytes, compact output) and nullifiers → tx_hash hex.
        let mut out_by_coin: HashMap<
            &[u8],
            (&[u8], &crate::lightwallet_client::LightCompactOutput),
        > = HashMap::new();
        let mut nf_to_tx_hash: HashMap<&[u8], String> = HashMap::new();
        let mut height_confirmed_tx_hashes: BTreeSet<String> = BTreeSet::new();
        let mut height_matched_outputs = OwnOutputs::new();
        if let Some(block) = match_block {
            for tx in &block.txs {
                let tx_hex = tx_hash_hex(&tx.tx_hash);
                if let Some(ref hex) = tx_hex {
                    if pending_tx_hashes.contains(hex) {
                        height_confirmed_tx_hashes.insert(hex.clone());
                    }
                    for nf in &tx.nullifiers {
                        nf_to_tx_hash.insert(nf.as_slice(), hex.clone());
                    }
                }
                for o in &tx.outputs {
                    out_by_coin.insert(o.coin.as_slice(), (tx.tx_hash.as_slice(), o));
                }
            }
        }

        let append_height = append_tree
            && match append_after {
                Some(floor) => height > floor,
                None => true,
            };
        for coin_bytes in &coins {
            // Skipping a coin would move every later leaf.
            let repr = <[u8; 32]>::try_from(coin_bytes.as_slice()).map_err(|_| {
                format!(
                    "Invalid note commitment at height {height}: expected 32 bytes, got {}",
                    coin_bytes.len()
                )
            })?;
            let Some(base) = Option::<pallas::Base>::from(pallas::Base::from_repr(repr)) else {
                return Err(format!(
                    "Invalid note commitment at height {height}: not a canonical pallas::Base"
                ));
            };
            let coin = Coin::from(base);

            let mut marked_leaf = None;
            if append_height {
                if !appended.insert(repr) {
                    return Err(format!("Duplicate note commitment at height {height}"));
                }
                if !tree.append(MerkleNode::from(coin.inner())) {
                    return Err("Money Merkle tree append failed (capacity reached)".into());
                }
                if let Some(sql_key) = known_own.get(coin_bytes.as_slice()) {
                    if let Some(pos) = tree.mark() {
                        marked_leaf = Some(pos);
                        let query = format!(
                            "UPDATE {} SET {} = ?1, {} = ?2 WHERE {} = ?3;",
                            *MONEY_COINS_TABLE,
                            MONEY_COINS_COL_LEAF_POSITION,
                            MONEY_COINS_COL_CREATION_HEIGHT,
                            MONEY_COINS_COL_COIN,
                        );
                        if let Err(e) = drk
                            .wallet
                            .exec_sql(
                                &query,
                                vec![
                                    drk::walletdb::Value::from(serialize(&pos)),
                                    drk::walletdb::Value::from(i64::from(height)),
                                    drk::walletdb::Value::from(sql_key.clone()),
                                ],
                            )
                            .await
                        {
                            tracing::warn!(
                                target: "wallet-sync",
                                "leaf_position update for known coin at height {height}: {e}"
                            );
                        }
                    }
                }
            }

            let output = out_by_coin.get(coin_bytes.as_slice()).copied();
            let hit = hits.get(coin_bytes.as_slice()).cloned();
            let notice = announced.remove(&repr);
            if notice.is_some() {
                confirmed_notices.push(repr);
            }
            let (output, note, secret) = match (output, hit, notice) {
                (Some(output), Some((note, secret)), _) => (Some(output), note, secret),
                (_, _, Some((note, secret))) => (None, note, secret),
                _ => continue,
            };

            let leaf_position = if append_height {
                marked_leaf
                    .or_else(|| tree.mark())
                    .ok_or_else(|| format!("Money Merkle tree mark failed at height {height}"))?
            } else {
                needs_rebuild = true;
                placeholder_leaf_position()?
            };
            found += 1;

            let mut memo_bytes = Vec::new();
            if let Some((tx_hash_raw, output)) = output {
                memo_bytes = crate::memo::recover_user_memo(
                    &note.memo,
                    &output.omr_metadata_enc,
                    &secret,
                    &output.omr_clue,
                );
                if !memo_bytes.is_empty() {
                    persist_received_memo_from_tx_hash(drk, tx_hash_raw, &memo_bytes);
                }
                if let Some(tx_hex) = tx_hash_hex(tx_hash_raw) {
                    height_confirmed_tx_hashes.insert(tx_hex.clone());
                    height_matched_outputs.entry(tx_hex).or_default().push((
                        coin,
                        output.encrypted_note.clone(),
                        output.func_code,
                    ));
                }
            }

            let owned = darkfi_money_contract::client::OwnCoin {
                coin,
                note: note.clone(),
                secret,
                leaf_position,
            };
            let nf = owned.nullifier();
            let held_by = held_inputs.get(nf.to_bytes().as_slice());
            let spent_tx_hash = held_by.map_or("-", String::as_str);
            let spent_height: Option<i64> = None;
            let coin_bytes_arr = coin.to_bytes();
            let params = vec![
                drk::walletdb::Value::from(coin_bytes_arr.to_vec()),
                drk::walletdb::Value::from(serialize(&note.value)),
                drk::walletdb::Value::from(serialize(&note.token_id)),
                drk::walletdb::Value::from(serialize(&note.spend_hook)),
                drk::walletdb::Value::from(serialize(&note.user_data)),
                drk::walletdb::Value::from(serialize(&note.coin_blind)),
                drk::walletdb::Value::from(serialize(&note.value_blind)),
                drk::walletdb::Value::from(serialize(&note.token_blind)),
                drk::walletdb::Value::from(serialize(&secret)),
                drk::walletdb::Value::from(serialize(&leaf_position)),
                drk::walletdb::Value::from(serialize(&memo_bytes)),
                drk::walletdb::Value::from(i64::from(height)),
                drk::walletdb::Value::from(i64::from(held_by.is_some())),
                drk::walletdb::Value::from(spent_height),
                drk::walletdb::Value::from(spent_tx_hash.to_string()),
            ];
            unspent_by_nf.insert(
                nf.to_bytes().to_vec(),
                (
                    owned.coin.to_bytes(),
                    owned.leaf_position,
                    nf.to_bytes(),
                    spent_tx_hash.to_string(),
                ),
            );
            pending_inserts.push(params);
            if pending_inserts.len() >= COIN_INSERT_BATCH {
                commit_coin_inserts(drk, &insert_sql, &mut pending_inserts).await?;
            }
        }

        // Apply on-chain nullifiers into the Money SMT and mark our spent/reserved coins.
        type SpentCoinGroup = (
            BTreeMap<[u8; 32], ([u8; 32], darkfi_sdk::bridgetree::Position)>,
            Vec<darkfi_money_contract::model::Nullifier>,
        );
        let mut spend_only_tx_hashes: BTreeSet<String> = BTreeSet::new();
        // Trial decryption learns which coins are spent, not by which transaction.
        let sent_here = own_fee_transaction(&height_matched_outputs);
        if let Some(nullifiers) = nfs_by_height.get(&height) {
            if !nullifiers.is_empty() {
                let mut all_block_nullifiers = Vec::with_capacity(nullifiers.len());
                let mut grouped_matches: BTreeMap<String, SpentCoinGroup> = BTreeMap::new();
                let mut spent_keys = Vec::new();
                for nf_bytes in nullifiers {
                    let repr = <[u8; 32]>::try_from(nf_bytes.as_slice()).map_err(|_| {
                        format!(
                            "Invalid nullifier at height {height}: expected 32 bytes, got {}",
                            nf_bytes.len()
                        )
                    })?;
                    let nullifier = darkfi_money_contract::model::Nullifier::from_bytes(repr)
                        .map_err(|_| {
                            format!(
                                "Invalid nullifier at height {height}: not a canonical pallas::Base"
                            )
                        })?;
                    all_block_nullifiers.push(nullifier);
                    if let Some((coin_bytes, leaf, nf_key, reserved_tx_hash)) =
                        nullifier_map_lookup(&unspent_by_nf, nf_bytes)
                    {
                        let matched_nullifier =
                            darkfi_money_contract::model::Nullifier::from_bytes(*nf_key).map_err(
                                |_| format!("Invalid wallet nullifier at height {height}"),
                            )?;
                        let resolved_tx_hash =
                            if !reserved_tx_hash.is_empty() && reserved_tx_hash != "-" {
                                reserved_tx_hash.clone()
                            } else if let Some(tx_hex) = nf_to_tx_hash.get(nf_bytes.as_slice()) {
                                tx_hex.clone()
                            } else {
                                sent_here.clone().unwrap_or_else(|| String::from("-"))
                            };
                        if resolved_tx_hash != "-" {
                            height_confirmed_tx_hashes.insert(resolved_tx_hash.clone());
                            spend_only_tx_hashes.insert(resolved_tx_hash.clone());
                        }
                        let entry = grouped_matches.entry(resolved_tx_hash).or_default();
                        entry.0.insert(*nf_key, (*coin_bytes, *leaf));
                        entry.1.push(matched_nullifier);
                        spent_keys.push(nf_bytes.clone());
                    }
                }
                if !all_block_nullifiers.is_empty() {
                    drk.smt_insert(&mut money_smt, &all_block_nullifiers)
                        .map_err(|e| format!("smt_insert at height {height} failed: {e}"))?;
                }
                if !grouped_matches.is_empty() {
                    commit_coin_inserts(drk, &insert_sql, &mut pending_inserts).await?;
                    for (tx_hash, (owncoins_nullifiers, matched_nullifiers)) in grouped_matches {
                        drk.mark_spent_coins(
                            append_tree.then_some(&mut tree),
                            &owncoins_nullifiers,
                            &matched_nullifiers,
                            &Some(height),
                            &tx_hash,
                        )
                        .await
                        .map_err(|e| format!("mark_spent_coins at height {height} failed: {e}"))?;
                    }
                    for key in spent_keys {
                        unspent_by_nf.remove(&key);
                    }
                }
            }
        }

        // Confirm any outgoing Broadcasted/PendingBroadcast rows and record incoming txs.
        if !height_confirmed_tx_hashes.is_empty()
            || !height_matched_outputs.is_empty()
            || !spend_only_tx_hashes.is_empty()
        {
            commit_coin_inserts(drk, &insert_sql, &mut pending_inserts).await?;
            for tx_hash in &height_confirmed_tx_hashes {
                confirm_tx_history_row(drk, tx_hash, height).await;
                pending_tx_hashes.remove(tx_hash);
            }
            for (tx_hash, outputs) in &height_matched_outputs {
                insert_compact_tx_history_row(drk, tx_hash, height, outputs).await;
            }
            for tx_hash in &spend_only_tx_hashes {
                if !height_matched_outputs.contains_key(tx_hash) {
                    insert_compact_tx_history_row(drk, tx_hash, height, &[]).await;
                }
            }
        }

        // Apply compact DAO calls at this exact height so proposal snapshots capture
        // the Money Merkle tree and Money nullifiers SMT as of `height`.
        if let Some(calls) = dao_calls_by_height.get(&height) {
            let smt_snapshot = money_smt
                .store
                .snapshot()
                .map_err(|e| format!("Failed to snapshot Money SMT at height {height}: {e}"))?;
            crate::dao_compact::apply_dao_calls_with_state(
                drk,
                calls,
                &tree,
                &smt_snapshot,
                append_height,
            )
            .await?;
        }

        heights_since_flush = heights_since_flush.saturating_add(1);
        if heights_since_flush >= TREE_FLUSH_HEIGHTS {
            commit_coin_inserts(drk, &insert_sql, &mut pending_inserts).await?;
            commit_money_smt(&mut money_smt)?;
            money_smt = open_money_smt(drk)?;
            // Trial decryption appends only the scan window. Advancing
            // merkle_tree_height through a gap makes the tree look caught up
            // and the spend root is not on chain (Money Custom(5)).
            if append_tree {
                flush_tree_and_cursor(drk, &tree, height)?;
            } else {
                persist_scanned_height(drk, height)?;
                set_trial_scan_height(drk, height)?;
            }
            heights_since_flush = 0;
        }
    }
    commit_coin_inserts(drk, &insert_sql, &mut pending_inserts).await?;
    commit_money_smt(&mut money_smt)?;
    crate::payment_notice::mark_confirmed(drk, &confirmed_notices)?;

    if append_tree {
        drk.cache
            .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
            .map_err(|e| format!("Failed to persist Money Merkle tree: {e}"))?;
    }
    // Persist the scan cursor in the same flush so a later supplemental
    // failure cannot leave the tree ahead of the cursor.
    persist_scanned_height(drk, tip)?;
    if append_tree {
        set_merkle_tree_height(drk, append_after.map_or(tip, |floor| floor.max(tip)))?;
        if scan_start == 0 {
            set_merkle_from_genesis(drk, true)?;
        }
    } else {
        set_trial_scan_height(drk, tip)?;
    }
    if needs_rebuild {
        // A coin turned up in a height the tree already held, or during trial
        // decryption, so its leaf is a placeholder. Clear spendable flags so
        // the next spend rebuilds and rewrites it.
        set_merkle_from_genesis(drk, false)?;
        clear_merkle_rebuild_height(drk)?;
    }

    if found > 0 {
        tracing::debug!(
            target: "wallet-sync",
            "blocks {scan_start}..={tip}: {found} own coin(s)",
        );
    }

    let func_events: Vec<_> = window
        .func_events
        .iter()
        .filter(|event| crate::sync_pipeline::in_scan_window(event.height, scan_start, tip))
        .cloned()
        .collect();
    crate::dao_compact::record_func_events(drk, &func_events)?;

    Ok(())
}

/// Set the status after a cycle that went through.
pub(super) fn publish_scan_status(sync_engine: &SyncEngine) {
    let tip = sync_engine.chain_tip();
    let scanned = sync_engine.scanned_height();
    if sync_engine.unifomr_halted() {
        sync_engine.set_status(LightSyncStatus::Error);
        return;
    }
    if scanned < tip || sync_engine.server_is_behind_wallet() {
        sync_engine.set_status(LightSyncStatus::Scanning);
    } else {
        sync_engine.set_status(LightSyncStatus::Synced);
    }
}

/// Redact potentially sensitive information from sync error messages.
///
/// PRIVACY: Error messages may contain server addresses, port numbers,
/// IP addresses, or internal state that could be used to fingerprint
/// wallets if logged or included in crash reports.
pub fn redact_sync_error(error: &str) -> String {
    use regex_lite::Regex;
    use std::sync::OnceLock;

    static RE_IPV4: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_IPV6: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_ONION: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_URL: OnceLock<Option<Regex>> = OnceLock::new();

    let mut redacted = error.to_string();
    if let Some(ipv4) =
        RE_IPV4.get_or_init(|| Regex::new(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?").ok())
    {
        redacted = ipv4.replace_all(&redacted, "[redacted-addr]").into_owned();
    }
    if let Some(ipv6) = RE_IPV6.get_or_init(|| {
        Regex::new(
            r"\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\](?::\d+)?|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}",
        )
        .ok()
    }) {
        redacted = ipv6.replace_all(&redacted, "[redacted-addr]").into_owned();
    }
    if let Some(onion) =
        RE_ONION.get_or_init(|| Regex::new(r"[a-zA-Z2-7]{16,56}\.onion(?::\d+)?").ok())
    {
        redacted = onion.replace_all(&redacted, "[redacted-addr]").into_owned();
    }
    if let Some(url) = RE_URL.get_or_init(|| {
        Regex::new(r"(https?://|tcp://|tcp\+tls://|socks5(?:\+tls)?://|grpc://|wss?://)[^\s]+").ok()
    }) {
        redacted = url.replace_all(&redacted, "[redacted-url]").into_owned();
    }
    redacted
}

/// Append unique commitments once. Used to lock the M1 two-pass invariant.
#[cfg(test)]
pub(crate) fn append_commitment_leaves(
    tree: &mut darkfi_sdk::crypto::MerkleTree,
    coins: &[[u8; 32]],
) -> Result<usize, String> {
    let mut n = 0usize;
    for coin in coins {
        let node =
            merkle_node_from_coin_bytes(coin).ok_or_else(|| "invalid commitment".to_string())?;
        if !tree.append(node) {
            return Err("Money Merkle tree append failed (capacity reached)".into());
        }
        n += 1;
    }
    Ok(n)
}
