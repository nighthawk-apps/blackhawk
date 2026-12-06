use super::*;

/// Single-block path. The window apply is the sync path; this remains for a
/// one-block repair and is covered by the same batch decrypt.
#[allow(dead_code)]
/// Trial-decrypt a compact block and persist discovered OwnCoins (S3).
///
/// For each output: deserialize `AeadEncryptedNote`, try every wallet secret,
/// and on success insert the coin + update the Money Merkle tree. Nullifiers
/// in the compact tx mark matching wallet coins as spent.
pub(super) async fn trial_decrypt_compact_block(
    drk: &drk::Drk,
    block: &crate::lightwallet_client::LightCompactBlock,
) -> Result<(), String> {
    process_compact_block(drk, block, true, true).await
}

#[allow(dead_code)]
pub(super) async fn process_compact_block(
    drk: &drk::Drk,
    block: &crate::lightwallet_client::LightCompactBlock,
    trial_decrypt: bool,
    append_commitments: bool,
) -> Result<(), String> {
    // Finding 5.1: validate block structure before processing
    if let Err(e) = crate::lightwallet_client::validate_compact_block(block) {
        tracing::warn!(
            target: "wallet-sync",
            "Skipping malformed compact block at height {}: {}",
            block.height,
            e,
        );
        return Err(e);
    }
    crate::block_times::note_block_time(block.height, block.timestamp);

    use std::io::Cursor;

    use darkfi_money_contract::{client::MoneyNote, model::Coin};
    use darkfi_sdk::pasta::group::ff::PrimeField;
    use darkfi_sdk::{
        crypto::{note::AeadEncryptedNote, MerkleNode, SecretKey},
        pasta::pallas,
    };
    use darkfi_serial::{serialize, Decodable};
    use drk::money::{
        KVDB_MERKLE_TREES_MONEY, MONEY_COINS_COL_COIN, MONEY_COINS_COL_COIN_BLIND,
        MONEY_COINS_COL_CREATION_HEIGHT, MONEY_COINS_COL_IS_SPENT, MONEY_COINS_COL_LEAF_POSITION,
        MONEY_COINS_COL_MEMO, MONEY_COINS_COL_SECRET, MONEY_COINS_COL_SPEND_HOOK,
        MONEY_COINS_COL_SPENT_HEIGHT, MONEY_COINS_COL_TOKEN_BLIND, MONEY_COINS_COL_TOKEN_ID,
        MONEY_COINS_COL_USER_DATA, MONEY_COINS_COL_VALUE, MONEY_COINS_COL_VALUE_BLIND,
        MONEY_COINS_TABLE,
    };

    let secrets = if trial_decrypt {
        all_money_note_secrets(drk)
            .await
            .map_err(|e| format!("Failed to load wallet secrets: {e}"))?
    } else {
        Vec::new()
    };
    if trial_decrypt && secrets.is_empty() {
        return Err("No wallet secrets available for trial decryption".into());
    }

    let mut tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("Failed to load Money Merkle tree: {e}"))?;

    // A genesis rebuild already contains this height. Appending the compact
    // block again shifts every later leaf and the spend root no longer matches
    // the contract (Money Custom(5)).
    let append_this_block = append_commitments
        && merkle_tree_height(drk)
            .map(|applied| block.height > applied)
            .unwrap_or(true);
    let mut needs_rebuild = false;

    let mut found = 0u32;

    for tx in &block.txs {
        let tx_hash = if tx.tx_hash.len() == 32 {
            bs58::encode(&tx.tx_hash).into_string()
        } else {
            String::from("-")
        };

        for output in &tx.outputs {
            let coin = if output.coin.len() == 32 {
                let mut repr = [0u8; 32];
                repr.copy_from_slice(&output.coin);
                let Some(base) = Option::<pallas::Base>::from(pallas::Base::from_repr(repr)) else {
                    return Err(format!(
                        "Invalid note commitment at height {}: not a canonical pallas::Base",
                        block.height
                    ));
                };
                Coin::from(base)
            } else {
                continue;
            };

            if append_this_block {
                tree.append(MerkleNode::from(coin.inner()));
            }

            if !trial_decrypt || output.encrypted_note.len() < 48 {
                continue;
            }

            let mut cursor = Cursor::new(output.encrypted_note.as_slice());
            let enc_note = match AeadEncryptedNote::decode(&mut cursor) {
                Ok(n) => n,
                Err(_) => continue,
            };

            let mut matched: Option<(MoneyNote, SecretKey)> = None;
            for secret in &secrets {
                if let Ok(note) = enc_note.decrypt::<MoneyNote>(secret) {
                    matched = Some((note, *secret));
                    break;
                }
            }

            let Some((note, secret)) = matched else {
                continue;
            };

            let leaf_position = if append_this_block {
                tree.mark().ok_or_else(|| {
                    format!("Money Merkle tree mark failed at height {}", block.height)
                })?
            } else if append_commitments {
                // The tree already holds this height. Keep the coin with a
                // placeholder leaf and rebuild the tree on the next cycle.
                needs_rebuild = true;
                placeholder_leaf_position()?
            } else {
                continue;
            };
            found += 1;

            let memo_bytes = crate::memo::recover_user_memo(
                &note.memo,
                &output.omr_metadata_enc,
                &secret,
                &output.omr_clue,
            );
            persist_received_memo_from_tx_hash(drk, &tx.tx_hash, &memo_bytes);

            let query = format!(
                "INSERT OR IGNORE INTO {} ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);",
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
            );

            let spent_height: Option<i64> = None;
            let params = vec![
                drk::walletdb::Value::from(coin.to_bytes().to_vec()),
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
                drk::walletdb::Value::from(i64::from(block.height)),
                drk::walletdb::Value::from(0i64),
                drk::walletdb::Value::from(spent_height),
            ];

            if let Err(e) = drk.wallet.exec_sql(&query, params).await {
                return Err(format!(
                    "Inserting trial-decrypted coin at height {} failed: {e}",
                    block.height
                ));
            }
            if append_this_block {
                // INSERT OR IGNORE keeps the placeholder of a coin recorded at
                // broadcast. This walk knows the real leaf.
                update_coin_leaf(drk, &coin, &leaf_position, block.height).await?;
            }

            tracing::debug!(
                target: "wallet-sync",
                "Trial-decrypted OwnCoin in block {} (tx {})",
                block.height,
                tx_hash,
            );
        }

        // Mark spends for nullifiers on every block (including OMR non-match).
        // Coin AEAD decrypt stays gated on trial_decrypt above.
        if !tx.nullifiers.is_empty() {
            if let Ok(coins) = drk.get_coins(true).await {
                use darkfi_sdk::pasta::group::ff::PrimeField;

                let mut owncoins_nullifiers = std::collections::BTreeMap::new();
                let mut matched_nullifiers = Vec::new();

                for (own, _, is_spent, spent_height, _) in &coins {
                    if *is_spent && spent_height.is_some() {
                        continue;
                    }
                    let nullifier = own.nullifier();
                    let nf_repr = nullifier.inner().to_repr();
                    for nf_bytes in &tx.nullifiers {
                        if nf_bytes.as_slice() == nf_repr.as_ref() {
                            owncoins_nullifiers.insert(
                                nullifier.to_bytes(),
                                (own.coin.to_bytes(), own.leaf_position),
                            );
                            matched_nullifiers.push(nullifier);
                            break;
                        }
                    }
                }

                if !matched_nullifiers.is_empty() {
                    if let Err(e) = drk
                        .mark_spent_coins(
                            Some(&mut tree),
                            &owncoins_nullifiers,
                            &matched_nullifiers,
                            &Some(block.height),
                            &tx_hash,
                        )
                        .await
                    {
                        tracing::warn!(
                            target: "wallet-sync",
                            "mark_spent_coins at height {} failed: {e}",
                            block.height
                        );
                    }
                }
            }
        }
    }

    drk.cache
        .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
        .map_err(|e| format!("Failed to persist Money Merkle tree: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    if append_this_block {
        set_merkle_tree_height(drk, block.height)?;
    }
    if needs_rebuild {
        set_merkle_from_genesis(drk, false)?;
        clear_merkle_rebuild_height(drk)?;
    }

    if found > 0 {
        tracing::debug!(
            target: "wallet-sync",
            "Compact-block trial decrypt at height {}: {} OwnCoin(s)",
            block.height,
            found,
        );
    }

    Ok(())
}

pub(super) async fn fetch_blocks_via_pir(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
    matching_heights: &[u32],
) -> Result<Vec<crate::lightwallet_client::LightCompactBlock>, String> {
    use prost::Message;

    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let window_size = (window_end - window_start + 1) as usize;
    let indices: Vec<usize> = matching_heights
        .iter()
        .map(|h| (*h - window_start) as usize)
        .collect();
    for &idx in &indices {
        if idx >= window_size {
            return Err(format!("PIR index {idx} outside window {window_size}"));
        }
    }
    let queries = pir.generate_sealpir_queries(&indices, window_size)?;
    let len_resp = client
        .fetch_pir_batch(queries.clone(), window_start, window_end, 0)
        .await?;
    let len_slots = pir.decrypt_sealpir_stripes(&len_resp, window_size)?;
    let mut len_col = vec![0u64; window_size];
    for &idx in &indices {
        len_col[idx] = len_slots.get(idx).copied().unwrap_or(0);
    }

    let mut max_need = 0usize;
    for &idx in &indices {
        if let Some(n) = crate::batch_pir::pir_payload_limb_count(len_col[idx]) {
            max_need = max_need.max(n);
        }
    }
    if max_need == 0 {
        return Err("PIR returned empty payloads for all matching heights".into());
    }
    let total_limbs = crate::batch_pir::padded_limb_count(max_need);
    let mut limb_cols = Vec::with_capacity(total_limbs);
    limb_cols.push(len_col);

    if total_limbs > 1 {
        let body_count = (total_limbs - 1) as u32;
        match client
            .fetch_pir_batch_stream(queries.clone(), window_start, window_end, 1, body_count)
            .await
        {
            Ok(chunks) => {
                if chunks.len() != body_count as usize {
                    return Err(format!(
                        "FetchPirBatchStream returned {} limbs (expected {body_count})",
                        chunks.len()
                    ));
                }
                for (expected_off, (limb_idx, payload_cts)) in chunks.into_iter().enumerate() {
                    if limb_idx != (expected_off + 1) as u32 {
                        return Err(format!(
                            "FetchPirBatchStream out-of-order limb {limb_idx} (expected {})",
                            expected_off + 1
                        ));
                    }
                    let slots = pir.decrypt_sealpir_stripes(&payload_cts, window_size)?;
                    let mut col = vec![0u64; window_size];
                    for &idx in &indices {
                        col[idx] = slots.get(idx).copied().unwrap_or(0);
                    }
                    limb_cols.push(col);
                }
            }
            Err(e) if e.contains("UNIMPLEMENTED") => {
                for limb_index in 1..total_limbs {
                    let resp = client
                        .fetch_pir_batch(
                            queries.clone(),
                            window_start,
                            window_end,
                            limb_index as u32,
                        )
                        .await?;
                    let slots = pir.decrypt_sealpir_stripes(&resp, window_size)?;
                    let mut col = vec![0u64; window_size];
                    for &idx in &indices {
                        col[idx] = slots.get(idx).copied().unwrap_or(0);
                    }
                    limb_cols.push(col);
                }
            }
            Err(e) => return Err(e),
        }
    }

    let payloads = crate::batch_pir::assemble_payloads(&indices, &limb_cols);
    let mut out = Vec::with_capacity(payloads.len());
    for (payload, &height) in payloads.iter().zip(matching_heights.iter()) {
        if payload.is_empty() {
            return Err(format!("PIR returned empty payload for height {height}"));
        }
        let pb =
            crate::lightwallet_client::lightwallet_proto::CompactBlock::decode(payload.as_slice())
                .map_err(|e| format!("PIR protobuf decode at {height}: {e}"))?;
        let block = crate::lightwallet_client::proto_compact_to_light(pb);
        if block.height != height {
            return Err(format!(
                "PIR height mismatch: expected {height}, got {}",
                block.height
            ));
        }
        out.push(block);
    }
    Ok(out)
}

/// Issue a minimal all-zero Round-2 PIR query in strict OMR mode when a window
/// has no matching heights, so lightwalletd cannot distinguish empty vs non-empty
/// match sets by RPC absence alone (best-effort within `unifomr-v2`).
pub(super) async fn fetch_dummy_pir_batch(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
) -> Result<(), String> {
    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let window_size = window_end
        .checked_sub(window_start)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| format!("invalid PIR window [{window_start}, {window_end}]"))?
        as usize;
    let queries = pir.generate_dummy_sealpir_queries(window_size)?;
    let resp = client
        .fetch_pir_batch(queries, window_start, window_end, 0)
        .await?;
    let _ = pir.decrypt_sealpir_stripes(&resp, window_size)?;
    Ok(())
}
