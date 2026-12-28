use super::*;

pub(super) struct TrialBatch {
    /// Last height covered from the start of this batch. `None` is a hole.
    reached: Option<u32>,
    /// Block hashes the download named, also below the start of this batch.
    named: std::collections::BTreeMap<u32, [u8; 32]>,
    window: PreparedOmrWindow,
}

/// Validate `CompactOutputBody` header consistency, group rows into blocks,
/// filter to `[start, end]`, sort by height, and validate each compact block.
pub(super) fn trial_blocks_from_bodies(
    rows: Vec<crate::lightwallet_client::CompactOutputBodyDto>,
    start: u32,
    end: u32,
) -> Result<Vec<crate::lightwallet_client::LightCompactBlock>, String> {
    crate::lightwallet_client::validate_compact_output_bodies_headers(&rows)?;
    let mut blocks = crate::lightwallet_client::compact_bodies_to_blocks(rows);
    blocks.retain(|block| block.height >= start && block.height <= end);
    blocks.sort_by_key(|block| block.height);
    if let Some(block) = blocks
        .iter()
        .find(|block| crate::lightwallet_client::validate_compact_block(block).is_err())
    {
        return Err(format!(
            "GetCompactOutputBodies returned a malformed block at height {}",
            block.height
        ));
    }
    Ok(blocks)
}

/// A finished `GetCompactOutputBodies` stream means every height in the padded
/// range exists. Heights with no Money output are absent from the stream; that
/// is not a hole.
pub(super) async fn prepare_trial_batch(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secrets: &[darkfi_sdk::crypto::SecretKey],
    start: u32,
    end: u32,
    tip: u32,
) -> Result<TrialBatch, String> {
    let (padded_start, padded_end) = crate::lightwallet_client::pad_block_range(start, end, tip);
    let bodies_fut = client.get_compact_output_bodies(padded_start, padded_end);
    let nullifiers_fut = client.get_nullifiers(padded_start, padded_end);
    let (bodies, nullifiers) = futures::future::join(bodies_fut, nullifiers_fut).await;

    let rows = bodies?;
    let nullifier_updates: Vec<(u32, Vec<Vec<u8>>)> = nullifiers?
        .into_iter()
        .filter(|(height, _)| *height >= start && *height <= end)
        .collect();
    let named = hashes_named_by(&rows);
    let blocks = trial_blocks_from_bodies(rows, start, end)?;
    let reached = Some(end);
    let scan_end = end;
    let blocks_for_window: Vec<_> = blocks
        .into_iter()
        .filter(|block| reached.is_some_and(|end_h| block.height <= end_h))
        .collect();
    let commitment_updates = blocks_for_window
        .iter()
        .map(|block| {
            let coins = block
                .txs
                .iter()
                .flat_map(|tx| tx.outputs.iter().map(|output| output.coin.clone()))
                .filter(|coin| coin.len() == 32)
                .collect();
            (block.height, coins)
        })
        .collect();
    let (dao_calls, func_events) =
        contract_records_for_range(client, padded_start, padded_end).await?;
    let precomputed_hits = if !wallet_secrets.is_empty() {
        Some(precompute_window_note_hits(
            wallet_secrets,
            &blocks_for_window,
            start,
            scan_end,
            0,
            true,
            &std::collections::HashSet::new(),
        ))
    } else {
        None
    };
    Ok(TrialBatch {
        reached,
        named,
        window: PreparedOmrWindow {
            scan_start: start,
            scan_end,
            matching_heights: Vec::new(),
            commitment_updates,
            nullifier_updates: nullifier_updates
                .into_iter()
                .filter(|(height, _)| reached.is_some_and(|end_h| *height <= end_h))
                .collect(),
            blocks: blocks_for_window,
            birthday: 0,
            trial_decrypt_all: true,
            dao_calls,
            func_events,
            precomputed_hits,
        },
    })
}

pub(super) async fn contract_records_for_range(
    client: &crate::lightwallet_client::LightwalletClient,
    start: u32,
    end: u32,
) -> Result<
    (
        Vec<crate::dao_compact::CompactDaoCall>,
        Vec<crate::dao_compact::CompactFuncEvent>,
    ),
    String,
> {
    let dao_calls = client.get_compact_dao_calls(start, end).await?;
    let mut func_events = Vec::new();
    for code in [
        crate::note_batch::MONEY_FUNC_AUTH_TOKEN_MINT,
        crate::note_batch::MONEY_FUNC_AUTH_TOKEN_FREEZE,
    ] {
        for body in client.get_compact_outputs_by_func(start, end, code).await? {
            if body.encrypted_note.is_empty() {
                func_events.push(crate::dao_compact::CompactFuncEvent {
                    height: body.height,
                    tx_hash: body.tx_hash,
                    func_code: body.func_code,
                });
            }
        }
    }
    Ok((dao_calls, func_events))
}

pub(super) async fn trial_decrypt_range(
    drk: &DrkPtr,
    sync_engine: &SyncEngine,
    client: &crate::lightwallet_client::LightwalletClient,
    start: u32,
    end: u32,
    tip: u32,
) -> Result<Option<u32>, String> {
    if start > end {
        return Ok(None);
    }
    tracing::debug!(
        target: "wallet-sync",
        "Trial decrypt fallback: scanning blocks {}..={} ({} blocks)",
        start, end, end - start + 1
    );

    let mut wallet_secrets = {
        let wallet = drk.read().await;
        trial_secrets(&wallet).await?
    };

    // One secret load and one tree load per 1024-block bucket so trial-decrypt
    // fetches align 1:1 with server padded-range buckets.
    const BATCH_SIZE: u32 = 1024;
    let mut batch_start = start;
    let mut pending: Option<TrialBatch> = None;
    let mut cursor = start;
    while batch_start <= end {
        let batch_end = (batch_start + BATCH_SIZE - 1).min(end);
        let mut prepared = if let Some(prepared) = pending.take() {
            prepared
        } else {
            prepare_trial_batch(client, &wallet_secrets, batch_start, batch_end, tip).await?
        };
        let Some(reached) = prepared.reached else {
            return Ok(if cursor == start {
                None
            } else {
                Some(cursor - 1)
            });
        };
        // The padded download also names the blocks before this batch. Another
        // hash there means the blocks scanned so far are not on the chain: stop
        // before adding to them, and let the next cycle roll back.
        if chain_was_replaced(
            &sync_engine.recent_accepted_blocks(),
            &prepared.named,
            batch_start,
        ) {
            tracing::warn!(target: "wallet-sync", "the chain below the scanned height was replaced");
            sync_engine.flag_reorg();
            sync_engine.request_sync();
            return Ok(cursor.checked_sub(1).filter(|_| cursor > start));
        }
        // Before the next batch is prepared, which needs the new keys too.
        {
            let wallet = drk.write().await;
            adopt_paid_addresses(&wallet, &mut prepared.window, &mut wallet_secrets).await?;
        }
        let next_start = batch_end.saturating_add(1);
        let apply_fut = async {
            let wallet = drk.write().await;
            apply_omr_sparse_window(&wallet, &prepared.window).await?;
            accept_window(&wallet, sync_engine, &prepared.window)?;
            Ok::<(), String>(())
        };
        if reached == batch_end && next_start <= end {
            let next_end = (next_start + BATCH_SIZE - 1).min(end);
            let (applied, next) = futures::future::join(
                apply_fut,
                prepare_trial_batch(client, &wallet_secrets, next_start, next_end, tip),
            )
            .await;
            applied?;
            pending = Some(next?);
        } else {
            apply_fut.await?;
            if reached < batch_end {
                return Ok(Some(reached));
            }
        }
        cursor = reached.saturating_add(1);
        batch_start = next_start;
    }
    Ok(if cursor == start {
        None
    } else {
        Some(cursor - 1)
    })
}

/// The keys trial decryption tries: those of the wallet, and those of the addresses it may have had
/// before it was restored.
pub(super) async fn trial_secrets(
    drk: &drk::Drk,
) -> Result<Vec<darkfi_sdk::crypto::SecretKey>, String> {
    let mut secrets = all_money_note_secrets(drk).await?;
    let ahead = crate::bootstrap::hd_secrets_ahead(drk).await?;
    secrets.extend(ahead.into_iter().map(|(_, secret)| secret));
    Ok(secrets)
}

/// A payment to an address the wallet does not know yet: take in the addresses up to that one, and
/// read the window again, because it may pay one further on as well.
pub(super) async fn adopt_paid_addresses(
    drk: &drk::Drk,
    window: &mut PreparedOmrWindow,
    secrets: &mut Vec<darkfi_sdk::crypto::SecretKey>,
) -> Result<(), String> {
    while let Some(hits) = window
        .precomputed_hits
        .as_ref()
        .filter(|hits| !hits.is_empty())
    {
        let ahead = crate::bootstrap::hd_secrets_ahead(drk).await?;
        let paid = ahead
            .iter()
            .rev()
            .find(|(_, secret)| hits.values().any(|(_, hit)| hit == secret));
        let Some((index, _)) = paid else {
            break;
        };
        tracing::info!(target: "wallet-sync", "found a payment to an address made before the restore");
        crate::bootstrap::adopt_hd_keys_through(drk, *index).await?;
        *secrets = trial_secrets(drk).await?;
        window.precomputed_hits = Some(precompute_window_note_hits(
            secrets,
            &window.blocks,
            window.scan_start,
            window.scan_end,
            0,
            true,
            &std::collections::HashSet::new(),
        ));
    }
    Ok(())
}

pub(super) type DecryptedHitMap = std::collections::HashMap<
    Vec<u8>,
    (
        darkfi_money_contract::client::MoneyNote,
        darkfi_sdk::crypto::SecretKey,
    ),
>;

pub(crate) fn trial_decrypt_window_bounds(
    scanned: u32,
    birthday: u32,
    tip: u32,
    max_window: u32,
) -> (u32, u32) {
    let td_start = crate::birthday::clamp_scan_start(scanned, birthday);
    let window_end = tip.min(td_start.saturating_add(max_window));
    (td_start, window_end)
}

/// Trial decrypt a range of compact blocks from the lightwalletd.
///
/// This is the fallback path for when:
/// - The OMR digest is empty but we suspect non-OMR transactions exist
/// - The OMR detection failed and we need to scan the range manually
/// - The user's seed is shared with a non-OMR wallet (e.g. `drk` CLI)
///
/// Downloads compact blocks in batches, caches them locally, and runs
/// trial decryption over each block's encrypted notes.
pub(super) async fn try_trial_decryption_sync(
    drk: &DrkPtr,
    sync_engine: &SyncEngine,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<(), String> {
    if sync_engine.strict_omr_only() {
        return Err("strict_omr_only refuses trial decryption".into());
    }
    let ((scanned, went_back), birthday) = {
        let wallet = drk.write().await;
        let resumed = resume_trial_scan(&wallet)?;
        let birthday = usable_birthday(&wallet, sync_engine, resumed.0)?;
        (resumed, first_payment_height(&wallet, birthday).await?)
    };
    if went_back {
        tracing::info!(
            target: "wallet-sync",
            "scanning again from {scanned} for payments the wallet could not see before"
        );
        if scanned == 0 {
            sync_engine.clear_last_accepted_block();
        } else {
            sync_engine.forget_accepted_blocks_above(scanned);
        }
    }
    sync_engine.set_scanned_height(scanned);

    let tip = sync_engine.chain_tip();

    if scanned >= tip {
        ensure_merkle_caught_up(drk, client, scanned, tip.saturating_add(1), tip).await?;
        return Ok(());
    }

    // Align trial-decrypt scan windows with 1024-block padded server buckets.
    const MAX_TRIAL_WINDOW: u32 = 1024;
    let (td_start, window_end) =
        trial_decrypt_window_bounds(scanned, birthday, tip, MAX_TRIAL_WINDOW);
    ensure_merkle_caught_up(drk, client, scanned, td_start, tip).await?;
    sync_engine.set_status_message(&format!(
        "Trial decrypt {}–{} / tip {}",
        td_start, window_end, tip
    ));

    if td_start <= window_end {
        // Advance only through heights the server actually returned. Persisting
        // `window_end` when the stream has a hole skips the block that holds
        // our own change and never trial-decrypts it.
        let reached =
            trial_decrypt_range(drk, sync_engine, client, td_start, window_end, tip).await?;
        let wallet = drk.write().await;
        if let Some(last) = reached {
            persist_scanned_height(&wallet, last)?;
            // Do not stamp merkle_tree_height from the trial cursor. Trial
            // decryption does not append other people's note commitments.
            // Marking the tree as caught up makes ensure_spendable_money_tree
            // skip the rebuild, and darkfid then rejects the spend with
            // tx.calculate_fee -32111 (Money root not on chain).
            sync_engine.set_scanned_height(last);
            if last < tip {
                sync_engine.set_status(LightSyncStatus::Syncing);
            }
        } else {
            sync_engine.set_status(LightSyncStatus::Syncing);
        }
    } else {
        let wallet = drk.write().await;
        persist_scanned_height(&wallet, window_end)?;
        set_trial_scan_height(&wallet, window_end)?;
        sync_engine.set_scanned_height(window_end);
    }

    Ok(())
}

/// Verify fetched compact blocks cover every height in `[start, end]` (S24).
///
/// If any height is missing, return Err and do **not** advance the scan tip.
#[cfg(test)]
pub(crate) fn assert_contiguous_heights(
    blocks: &[crate::lightwallet_client::LightCompactBlock],
    start: u32,
    end: u32,
) -> Result<(), String> {
    if start > end {
        return Ok(());
    }
    let mut seen = std::collections::BTreeSet::new();
    for b in blocks {
        seen.insert(b.height);
    }
    for h in start..=end {
        if !seen.contains(&h) {
            return Err(format!(
                "Missing compact block at height {h} in [{start},{end}]"
            ));
        }
    }
    Ok(())
}
