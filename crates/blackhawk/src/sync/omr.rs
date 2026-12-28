use super::*;

/// Power-of-two window inside the server max range. The wire range is padded
/// again inside the commitment and block fetches.
pub(super) fn size_omr_window(scan_start: u32, tip: u32, max_range: u32) -> (u32, u32, u32) {
    const MAX_OMR_WINDOW: u32 = 4096;
    let mut window = MAX_OMR_WINDOW;
    loop {
        let scan_end = tip.min(scan_start.saturating_add(window.saturating_sub(1)));
        let (padded_start, padded_end) =
            crate::lightwallet_client::pad_block_range(scan_start, scan_end, tip);
        if padded_end.saturating_sub(padded_start).saturating_add(1) <= max_range || window <= 1 {
            return (scan_end, padded_start, padded_end);
        }
        window /= 2;
    }
}

/// Pool digest when a live handle exists. A miss or expiry builds one fresh
/// detection key, registers it, and reads the pool again.
pub(super) async fn fetch_detection_digest(
    client: &crate::lightwallet_client::LightwalletClient,
    crypto: &crate::unifomr::UnifOmrClient,
    network: u8,
    secret_tag: [u8; 32],
    padded_start: u32,
    padded_end: u32,
) -> Result<crate::lightwallet_client::OmrDigest, String> {
    use crate::lightwallet_client::{
        clear_detection_key_pool_entry, fresh_detection_handle, pool_digest_needs_reregister,
        store_detection_handle, unix_now,
    };
    let endpoint = client.grpc_endpoint();
    if let Some(handle) = fresh_detection_handle(&endpoint, network, secret_tag, unix_now()) {
        match client
            .get_unif_omr_digest_from_pool(&handle, padded_start, padded_end)
            .await
        {
            Ok(resp) => return Ok(resp),
            Err(e) if pool_digest_needs_reregister(&e) => {
                clear_detection_key_pool_entry(&endpoint, network, secret_tag)
            }
            Err(e) => return Err(e),
        }
    }
    let key = cached_or_build_detection_key(crypto, &[0u8; 32], network)?;
    match client.register_detection_key(key).await {
        Ok((handle, expires)) => {
            store_detection_handle(&endpoint, network, secret_tag, handle.clone(), expires);
            match client
                .get_unif_omr_digest_from_pool(&handle, padded_start, padded_end)
                .await
            {
                Ok(resp) => Ok(resp),
                Err(e) if pool_digest_needs_reregister(&e) => {
                    // Handle just registered but pool missed — clear and
                    // let the next cycle rebuild (fresh BFV randomness).
                    clear_detection_key_pool_entry(&endpoint, network, secret_tag);
                    Err(format!("detection-key pool miss after register: {e}"))
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

pub(super) async fn load_window_blocks_with<FP, FutP, FD, FutD, FB, FutB>(
    matching_heights: &[u32],
    use_pir: bool,
    trial_decrypt_all: bool,
    fetch_pir: FP,
    fetch_dummy_pir: FD,
    fetch_bodies: FB,
) -> Result<Vec<crate::lightwallet_client::LightCompactBlock>, String>
where
    FP: FnOnce() -> FutP,
    FutP: std::future::Future<
        Output = Result<Vec<crate::lightwallet_client::LightCompactBlock>, String>,
    >,
    FD: FnOnce() -> FutD,
    FutD: std::future::Future<Output = Result<(), String>>,
    FB: FnOnce() -> FutB,
    FutB: std::future::Future<
        Output = Result<Vec<crate::lightwallet_client::CompactOutputBodyDto>, String>,
    >,
{
    if !trial_decrypt_all {
        if !use_pir {
            return Err(
                "strict OMR-only mode requires PIR (refusing compact output bodies fallback)"
                    .into(),
            );
        }
        if matching_heights.is_empty() {
            // Still send the fixed-shape request with an all-zero selection so
            // lightwalletd cannot tell an empty match set by the RPC's absence.
            fetch_dummy_pir().await?;
            return Ok(Vec::new());
        }
        return fetch_pir().await.inspect_err(|e| {
            tracing::warn!(
                target: "wallet-sync",
                "PIR batch failed in strict OMR-only mode; refusing compact output bodies fallback: {}",
                redact_sync_error(e)
            );
        });
    }
    let bodies = fetch_bodies().await?;
    crate::lightwallet_client::validate_compact_output_bodies_headers(&bodies)?;
    let blocks = crate::lightwallet_client::compact_bodies_to_blocks(bodies);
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

/// Strict OMR-only (`!trial_decrypt_all`) fetches exclusively via Batch PIR
/// (including a minimal dummy query when `matching_heights` is empty) and never
/// falls back to `GetCompactOutputBodies`. Trial-decrypt mode fetches compact
/// output bodies for the padded window.
#[allow(clippy::too_many_arguments)]
pub(super) async fn load_window_blocks(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    padded_start: u32,
    padded_end: u32,
    matching_heights: &[u32],
    selection: &PirSelection,
    trial_decrypt_all: bool,
) -> Result<Vec<crate::lightwallet_client::LightCompactBlock>, String> {
    load_window_blocks_with(
        matching_heights,
        true,
        trial_decrypt_all,
        || fetch_blocks_via_pir(client, wallet_secret, network, selection),
        || fetch_dummy_pir_batch(client, wallet_secret, network, selection),
        || client.get_compact_output_bodies(padded_start, padded_end),
    )
    .await
}

/// The Round-2 PIR selection for one digest window.
pub(super) struct PirSelection {
    /// The digest's padded window `[start, end]`.
    pub window: (u32, u32),
    /// Round-1 hash of the block at `window.1`, echoed to lightwalletd so
    /// Round 2 reads the same chain.
    pub window_end_hash: Option<[u8; 32]>,
    /// Matched message slots, all detection keys combined, ascending.
    pub slots: Vec<usize>,
    /// The digest's slot → height map. Its length is the message count.
    pub slot_heights: Vec<u32>,
}

/// The Round-1 window every detection key's digest must share: the slot →
/// height map, the truncation flag and the end-block hash. The matched slots
/// of all keys index one PIR database, so a key whose digest disagrees fails
/// the window instead of being merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DigestWindow {
    pub slot_heights: Vec<u32>,
    pub complete: bool,
    pub end_hash: Option<[u8; 32]>,
}

impl DigestWindow {
    pub(super) fn from_digest(
        digest: &crate::lightwallet_client::OmrDigest,
        padded_start: u32,
        padded_end: u32,
    ) -> Result<Self, String> {
        let slot_heights = crate::unifomr::unpack_slot_heights(&digest.slot_heights)?;
        crate::unifomr::validate_slot_heights(&slot_heights, padded_start, padded_end)?;
        // lightwalletd sends the 32-byte end hash for every window that has messages. Without
        // it Round 2 would send an empty `expected_end_hash`, which the server reads as "skip
        // the reorg check", so a stripped hash is refused. An empty window binds nothing.
        if !slot_heights.is_empty() && digest.window_end_hash.is_none() {
            return Err(format!(
                "UnifOMR digest lists {} messages but has no window_end_hash; \
                 refusing an unbound Round 2",
                slot_heights.len()
            ));
        }
        Ok(Self {
            slot_heights,
            complete: digest.complete,
            end_hash: digest.window_end_hash,
        })
    }
}

/// Record detection key `key_index`'s window, or fail if it differs from the
/// window of the keys before it.
pub(super) fn merge_digest_window(
    seen: &mut Option<DigestWindow>,
    next: DigestWindow,
    key_index: usize,
) -> Result<(), String> {
    let Some(first) = seen else {
        *seen = Some(next);
        return Ok(());
    };
    let field = if first.slot_heights != next.slot_heights {
        "slot_heights"
    } else if first.complete != next.complete {
        "complete"
    } else if first.end_hash != next.end_hash {
        "window_end_hash"
    } else {
        return Ok(());
    };
    Err(format!(
        "UnifOMR digest for detection key {key_index} disagrees with key 0 on {field}; \
         refusing the window"
    ))
}

/// Matched slots and heights inside the scan range of one digest window.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct WindowMatches {
    /// Last height the digest covers, at most the requested scan end.
    pub scan_end: u32,
    /// Matched slots whose heights fall in `[scan_start, scan_end]`.
    pub slots: Vec<usize>,
    /// Their heights, sorted and de-duplicated.
    pub heights: Vec<u32>,
}

/// Clamp the scan end to what the digest covered and keep the matched slots
/// whose heights fall in `[scan_start, scan_end]`. `Ok(None)` when a
/// truncated digest covered no heights: the cursor must not move.
pub(super) fn select_window_matches(
    window: &DigestWindow,
    matched_slots: &std::collections::BTreeSet<usize>,
    scan_start: u32,
    scan_end: u32,
) -> Result<Option<WindowMatches>, String> {
    let scan_end = if window.complete {
        scan_end
    } else {
        match clamp_omr_truncated_tip(scan_start, scan_end, window.slot_heights.last().copied())? {
            Some(covered) => covered,
            None => return Ok(None),
        }
    };
    let mut slots = Vec::new();
    let mut heights = Vec::new();
    for &slot in matched_slots {
        let height = *window.slot_heights.get(slot).ok_or_else(|| {
            format!(
                "UnifOMR digest matched slot {slot} of {} messages",
                window.slot_heights.len()
            )
        })?;
        if height >= scan_start && height <= scan_end {
            slots.push(slot);
            heights.push(height);
        }
    }
    heights.dedup();
    Ok(Some(WindowMatches {
        scan_end,
        slots,
        heights,
    }))
}

/// Digest, then padded commitments, nullifiers, and blocks for one window.
///
/// Returns `Ok(None)` when the server truncated the digest before any height
/// in this window. The caller must not start the next window in that case.
#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare_omr_window(
    client: &crate::lightwallet_client::LightwalletClient,
    sync_engine: &SyncEngine,
    scan_start: u32,
    tip: u32,
    birthday: u32,
    max_range: u32,
    omr_secrets: &[zeroize::Zeroizing<[u8; 32]>],
    wallet_secrets: &[darkfi_sdk::crypto::SecretKey],
    network: u8,
    trial_decrypt_all: bool,
) -> Result<Option<PreparedOmrWindow>, String> {
    let primary_secret = omr_secrets
        .first()
        .ok_or_else(|| "No OMR secrets available for detection".to_string())?;
    let (scan_end, padded_start, padded_end) = size_omr_window(scan_start, tip, max_range);
    sync_engine.set_status_message("UnifOMR scanning 1/2…");
    let mut window: Option<DigestWindow> = None;
    let mut matched_slots = std::collections::BTreeSet::new();
    for (key_index, secret) in omr_secrets.iter().enumerate() {
        let client_crypto = crate::unifomr::UnifOmrClient::from_wallet(&secret[..], network)?;
        let secret_tag = crate::lightwallet_client::omr_secret_pool_tag(&secret[..], network);
        let digest = fetch_detection_digest(
            client,
            &client_crypto,
            network,
            secret_tag,
            padded_start,
            padded_end,
        )
        .await?;
        let key_window = DigestWindow::from_digest(&digest, padded_start, padded_end)?;
        let message_count = key_window.slot_heights.len();
        merge_digest_window(&mut window, key_window, key_index)?;
        matched_slots.extend(decrypt_unif_omr_slots(
            std::slice::from_ref(&client_crypto),
            &digest.encrypted_digest,
            message_count,
        )?);
    }
    let window = window.ok_or_else(|| "No OMR secrets available for detection".to_string())?;
    let Some(matches) = select_window_matches(&window, &matched_slots, scan_start, scan_end)?
    else {
        tracing::warn!(
            target: "wallet-sync",
            "UnifOMR digest incomplete with no covered heights; \
             retrying window [{scan_start}, {scan_end}] next cycle"
        );
        sync_engine.set_status_message("UnifOMR server busy; retrying…");
        return Ok(None);
    };
    let scan_end = matches.scan_end;
    let matching_heights = matches.heights;

    sync_engine.set_status_message("UnifOMR fetching 2/2…");
    let (commit_start, commit_end) =
        crate::lightwallet_client::pad_block_range(scan_start, scan_end, tip);
    let prefetched = crate::sync_pipeline::prefetch_omr_window(
        client,
        scan_start,
        scan_end,
        &matching_heights,
        birthday,
        tip,
    )
    .await?;
    let selection = PirSelection {
        window: (padded_start, padded_end),
        window_end_hash: window.end_hash,
        slots: matches.slots,
        slot_heights: window.slot_heights,
    };
    let mut blocks = load_window_blocks(
        client,
        primary_secret,
        network,
        commit_start,
        commit_end,
        &matching_heights,
        &selection,
        trial_decrypt_all,
    )
    .await?;
    let mut extra_heights = Vec::new();
    if !trial_decrypt_all {
        let bodies = client
            .get_compact_outputs_by_func(
                commit_start,
                commit_end,
                crate::note_batch::MONEY_FUNC_TOKEN_MINT,
            )
            .await?;
        if let Some(bad) = bodies
            .iter()
            .find(|b| b.func_code != crate::note_batch::MONEY_FUNC_TOKEN_MINT)
        {
            return Err(format!(
                "GetCompactOutputsByFunc returned unexpected func_code {} at height {} (expected {})",
                bad.func_code,
                bad.height,
                crate::note_batch::MONEY_FUNC_TOKEN_MINT
            ));
        }
        crate::lightwallet_client::validate_compact_output_bodies_headers(&bodies)?;
        let extra = crate::lightwallet_client::compact_bodies_to_blocks(bodies);
        extra_heights.extend(extra.iter().map(|b| b.height));
        let window_end = window.end_hash.map(|hash| (padded_end, hash));
        merge_compact_blocks(&mut blocks, extra, window_end)?;
    }
    let (dao_calls, func_events) =
        contract_records_for_range(client, commit_start, commit_end).await?;
    let precomputed_hits = precompute_omr_window_hits(
        wallet_secrets,
        &blocks,
        scan_start,
        scan_end,
        birthday,
        trial_decrypt_all,
        &matching_heights,
        &extra_heights,
    );
    Ok(Some(PreparedOmrWindow {
        scan_start,
        scan_end,
        matching_heights,
        commitment_updates: prefetched.commitment_updates,
        nullifier_updates: prefetched.nullifier_updates,
        blocks,
        birthday,
        trial_decrypt_all,
        dao_calls,
        func_events,
        precomputed_hits,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn precompute_omr_window_hits(
    wallet_secrets: &[darkfi_sdk::crypto::SecretKey],
    blocks: &[crate::lightwallet_client::LightCompactBlock],
    scan_start: u32,
    scan_end: u32,
    birthday: u32,
    trial_decrypt_all: bool,
    matching_heights: &[u32],
    extra_heights: &[u32],
) -> Option<DecryptedHitMap> {
    if wallet_secrets.is_empty() {
        return None;
    }
    if !trial_decrypt_all && matching_heights.is_empty() && extra_heights.is_empty() {
        return None;
    }
    let mut decrypt_heights: std::collections::HashSet<u32> =
        matching_heights.iter().copied().collect();
    decrypt_heights.extend(extra_heights.iter().copied());
    Some(precompute_window_note_hits(
        wallet_secrets,
        blocks,
        scan_start,
        scan_end,
        birthday,
        trial_decrypt_all,
        &decrypt_heights,
    ))
}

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

/// Advance `key_version` when the server already holds a registration for this
/// address (for example after a clue key rotation), without bumping fresh
/// registrations past `CLUE_KEY_VERSION` (1).
pub(super) fn next_clue_registration_version(current_version: u64, err: &str) -> Option<u64> {
    let lower = err.to_ascii_lowercase();
    if lower.contains("already registered at this key_version") {
        return current_version.checked_add(1);
    }
    if lower.contains("stale clue registration") {
        if let Some((_, rest)) = lower.rsplit_once("registered ") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(registered) = digits.parse::<u64>() {
                if registered > current_version {
                    return Some(registered);
                }
                return current_version.checked_add(1);
            }
        }
    }
    None
}

async fn register_address_clue_pk(
    client: &crate::lightwallet_client::LightwalletClient,
    server_url: &str,
    network_byte: u8,
    pay_pk: &[u8; 32],
    pay_sk: &darkfi_sdk::crypto::SecretKey,
    clue_secret: &[u8],
) -> Result<(), String> {
    let (_sk, pk) = crate::unifomr::clue_keypair_for_address(clue_secret, network_byte, pay_pk)?;
    let clue_pk = crate::unifomr::serialize_public_key(&pk);
    let reg_id = clue_registration_id(server_url, network_byte, pay_pk, &clue_pk);
    if clue_already_registered(&reg_id) {
        return Ok(());
    }
    let mut key_version = crate::unifomr::CLUE_KEY_VERSION;
    for attempt in 0..3 {
        let proof = crate::unifomr::sign_clue_pk_ownership(
            pay_sk,
            network_byte,
            key_version,
            pay_pk,
            &clue_pk,
        );
        match client
            .register_clue_public_key(pay_pk.to_vec(), clue_pk.clone(), proof, key_version)
            .await
        {
            Ok(()) => {
                mark_clue_registered(reg_id);
                return Ok(());
            }
            Err(e) => {
                if attempt < 2 {
                    if let Some(next_ver) = next_clue_registration_version(key_version, &e) {
                        key_version = next_ver;
                        continue;
                    }
                }
                return Err(redact_sync_error(&e));
            }
        }
    }
    Err("RegisterCluePublicKey exceeded version retry attempts".into())
}

/// Select the deduplicated OMR detection secrets for this wallet.
///
/// HD sub-addresses share `default_secret`'s `clue_sk` (with distinct per-address
/// `clue_pk`s), so an HD wallet only needs a single 30 MiB detection key. Imported
/// external money keys and DAO `notes_secret_key`s get their own OMR client slot,
/// capped at [`crate::omr::MAX_OMR_DETECT_PUBKEYS`].
pub(super) fn select_omr_client_secrets(
    default_secret: &darkfi_sdk::crypto::SecretKey,
    wallet_secrets: &[darkfi_sdk::crypto::SecretKey],
    hd_secrets: &[darkfi_sdk::crypto::SecretKey],
) -> Vec<zeroize::Zeroizing<[u8; 32]>> {
    let mut out = vec![zeroize::Zeroizing::new(default_secret.inner().to_repr())];
    for sk in wallet_secrets {
        if out.len() >= crate::omr::MAX_OMR_DETECT_PUBKEYS {
            break;
        }
        if sk == default_secret || hd_secrets.contains(sk) {
            continue;
        }
        let repr = zeroize::Zeroizing::new(sk.inner().to_repr());
        if !out.iter().any(|existing| **existing == *repr) {
            out.push(repr);
        }
    }
    out
}

/// Choose the root secret used to derive `clue_pk` for `pay_sk`:
/// default + HD sub-addresses share `default_secret`'s `clue_sk`, while
/// imported external keys use `pay_sk`.
pub(super) fn clue_secret_for_address(
    default_secret: &darkfi_sdk::crypto::SecretKey,
    pay_sk: &darkfi_sdk::crypto::SecretKey,
    hd_secrets: &[darkfi_sdk::crypto::SecretKey],
) -> zeroize::Zeroizing<[u8; 32]> {
    if pay_sk == default_secret || hd_secrets.contains(pay_sk) {
        zeroize::Zeroizing::new(default_secret.inner().to_repr())
    } else {
        zeroize::Zeroizing::new(pay_sk.inner().to_repr())
    }
}

/// One `Drk::addresses()` row: (id, payment public key, secret key, is_default).
type AddressRow = (
    u64,
    darkfi_sdk::crypto::PublicKey,
    darkfi_sdk::crypto::SecretKey,
    u64,
);

/// Register a distinct per-address UnifOMR clue PK for every wallet payment
/// address (sharing sk_clue for wallet-level addresses). Each registration is
/// Schnorr-signed under the payment key. Registered keys are cached per
/// server, so calling this on every strict sync sends no repeat request.
async fn register_strict_clue_keys(
    client: &crate::lightwallet_client::LightwalletClient,
    sync_engine: &SyncEngine,
    network_byte: u8,
    recipient_pubkeys: &[[u8; 32]],
    addr_rows: &[AddressRow],
    default_secret: &darkfi_sdk::crypto::SecretKey,
    hd_secrets: &[darkfi_sdk::crypto::SecretKey],
) -> Result<(), String> {
    let mut registered = 0usize;
    let mut last_err: Option<String> = None;
    for pay_pk in recipient_pubkeys {
        let Some((_, _, pay_sk, _)) = addr_rows
            .iter()
            .find(|(_, pubkey, _, _)| &pubkey.to_bytes() == pay_pk)
        else {
            last_err = Some("missing SecretKey for payment pubkey".into());
            continue;
        };
        let clue_secret = clue_secret_for_address(default_secret, pay_sk, hd_secrets);
        match register_address_clue_pk(
            client,
            &sync_engine.server_url(),
            network_byte,
            pay_pk,
            pay_sk,
            &clue_secret[..],
        )
        .await
        {
            Ok(()) => registered += 1,
            Err(e) => last_err = Some(e),
        }
    }
    // Fail on any miss, like Moonshine: a sender paying an unregistered
    // address gets a decoy clue key and strict sync never sees the payment.
    // Addresses that did register stay cached, so a retry only re-sends the rest.
    if let Some(detail) = last_err {
        return Err(format!(
            "RegisterCluePublicKey failed for {} of {} payment addresses ({detail}). \
             Sender GetCluePublicKey would return a decoy PK for them — ensure \
             lightwalletd supports UnifOMR and retry sync.",
            recipient_pubkeys.len() - registered,
            recipient_pubkeys.len()
        ));
    }
    if registered > 0 {
        sync_engine.set_status_message(&format!(
            "UnifOMR clue public key registered ({registered} addresses)"
        ));
        tracing::debug!(
            target: "wallet-sync",
            "Registered UnifOMR clue public key for {registered} payment pubkeys"
        );
    }
    Ok(())
}

/// A server that reports UnifOMR disabled, or a scheme other than
/// [`blackhawk_unifomr::UNIFOMR_SCHEME_NAME`], is an error.
pub(super) fn validate_omr_capabilities(
    caps: &crate::lightwallet_client::OmrServerCapabilities,
) -> Result<(), String> {
    if !caps.enabled {
        return Err("OMR reported as disabled by server".to_string());
    }
    if caps.scheme != blackhawk_unifomr::UNIFOMR_SCHEME_NAME {
        return Err(format!(
            "Unsupported OMR scheme from server: {} (expected {})",
            caps.scheme,
            blackhawk_unifomr::UNIFOMR_SCHEME_NAME
        ));
    }
    Ok(())
}

/// Fail closed when the server does not advertise the expected UnifOMR scheme,
/// even if `scan_start > tip` (e.g. wallet birthday past tip).
pub(super) fn check_omr_capabilities_for_sync(
    caps: &crate::lightwallet_client::OmrServerCapabilities,
    scan_start: u32,
    tip: u32,
) -> Result<bool, String> {
    validate_omr_capabilities(caps)?;
    Ok(scan_start <= tip)
}

fn limit_omr_addresses(recipient_pubkeys: &mut Vec<[u8; 32]>) {
    let max = crate::omr::MAX_OMR_DETECT_PUBKEYS;
    if recipient_pubkeys.len() > max {
        tracing::warn!(
            target: "wallet-sync",
            "Wallet has {} addresses; OMR queries only the first {max} (default-first)",
            recipient_pubkeys.len(),
        );
        recipient_pubkeys.truncate(max);
    }
}

/// UnifOMR sparse sync, one window at a time:
///
/// 1. Round 1: `GetUnifOmrDigestFromPool` with each detection secret's pooled
///    key; every digest must share one window (slot heights, truncation flag,
///    end-block hash). Decrypt the matched slots and range-check them.
/// 2. Fetch every note commitment and nullifier in the scan window, so the
///    Merkle tree stays complete.
/// 3. Round 2: one fixed-shape `FetchPirMessages` request for the matched
///    slots (all-zero when nothing matched), bound to the Round-1 end hash.
/// 4. Trial-decrypt only the retrieved outputs, then advance the scan cursor
///    to the last height the digest covered.
///
/// Never calls the full-range `GetBlockRange` on this path. The cursor moves
/// only after commitments, nullifiers and Round 2 succeed. Returns Err when
/// the server lacks UnifOMR or an RPC fails.
pub(super) async fn try_omr_sync(
    drk: &DrkPtr,
    sync_engine: &SyncEngine,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<(), String> {
    // Copy wallet secrets before any gRPC. The read guard must not span the
    // digest, commitment, or PIR calls.
    let (
        mut scanned,
        default_secret,
        wallet_secrets,
        hd_secrets,
        mut recipient_pubkeys,
        addr_rows,
        omr_network,
        birthday,
    ) = {
        let wallet = drk.write().await;
        note_unifomr_scan(&wallet, sync_engine.birthday_height())?;
        let (scanned, went_back) = resume_unifomr_scan(&wallet)?;
        if went_back {
            tracing::info!(
                target: "wallet-sync",
                "scanning again from {scanned} for payments to a key the wallet got later"
            );
            if scanned == 0 {
                sync_engine.clear_last_accepted_block();
            } else {
                sync_engine.forget_accepted_blocks_above(scanned);
            }
        }
        let birthday = usable_birthday(&wallet, sync_engine, scanned)?;
        let birthday = first_payment_height(&wallet, birthday).await?;
        let default_secret = wallet
            .default_secret()
            .await
            .map_err(|e| format!("Failed to get wallet secret: {e}"))?;
        let wallet_secrets = all_money_note_secrets(&wallet).await?;
        let hd_secrets = crate::bootstrap::hd_derived_secrets(&wallet).await;
        let mut recipient_pubkeys: Vec<[u8; 32]> = Vec::new();
        let default_pk = wallet
            .default_address()
            .await
            .map_err(|e| format!("Failed to get wallet address: {e}"))?
            .to_bytes();
        recipient_pubkeys.push(default_pk);
        let addr_rows = wallet
            .addresses()
            .await
            .map_err(|e| format!("Failed to list wallet addresses: {e}"))?;
        for (_, pubkey, _, _) in &addr_rows {
            let pk = pubkey.to_bytes();
            if !recipient_pubkeys.iter().any(|existing| existing == &pk) {
                recipient_pubkeys.push(pk);
            }
        }
        let omr_network = match wallet.network {
            darkfi_sdk::crypto::keypair::Network::Mainnet => crate::omr::OmrNetwork::Mainnet,
            darkfi_sdk::crypto::keypair::Network::Testnet => crate::omr::OmrNetwork::Testnet,
        };
        (
            scanned,
            default_secret,
            wallet_secrets,
            hd_secrets,
            recipient_pubkeys,
            addr_rows,
            omr_network,
            birthday,
        )
    };
    let omr_secrets = select_omr_client_secrets(&default_secret, &wallet_secrets, &hd_secrets);
    sync_engine.set_scanned_height(scanned);

    let tip = sync_engine.chain_tip();

    if scanned >= tip {
        if sync_engine.strict_omr_only() {
            // Fail closed exactly like the scanning path below: strict mode
            // with no usable UnifOMR server is an error, not "caught up".
            let caps = client.get_omr_capabilities().await?;
            validate_omr_capabilities(&caps)?;
            limit_omr_addresses(&mut recipient_pubkeys);
            register_strict_clue_keys(
                client,
                sync_engine,
                omr_network.to_byte(),
                &recipient_pubkeys,
                &addr_rows,
                &default_secret,
                &hd_secrets,
            )
            .await?;
        }
        ensure_merkle_caught_up(drk, client, scanned, tip.saturating_add(1), tip).await?;
        {
            let wallet = drk.read().await;
            let (now, _) = wallet.get_last_scanned_block().map_err(|e| e.to_string())?;
            scanned = now;
        }
        sync_engine.set_scanned_height(scanned);
        return Ok(());
    }

    let caps = client.get_omr_capabilities().await?;
    let scheme = caps.scheme.clone();

    tracing::debug!(
        target: "wallet-sync",
        "Server OMR scheme: {}, enabled: {}",
        scheme, caps.enabled,
    );

    validate_omr_capabilities(&caps)?;

    limit_omr_addresses(&mut recipient_pubkeys);

    // Register before any "already caught up" return, so a wallet that is at
    // the tip still publishes its clue key.
    if sync_engine.strict_omr_only() {
        register_strict_clue_keys(
            client,
            sync_engine,
            omr_network.to_byte(),
            &recipient_pubkeys,
            &addr_rows,
            &default_secret,
            &hd_secrets,
        )
        .await?;
    }

    // PRIVACY: Pad the block range for OMR request to hide exact birthday / scan position.
    // Cap each cycle's window so power-of-2 padding stays within LWD max_range (10_000).
    let max_range = if caps.max_range_per_request == 0 {
        10_000
    } else {
        caps.max_range_per_request
    };
    let scan_start = crate::birthday::clamp_scan_start(scanned, birthday);
    ensure_merkle_caught_up(drk, client, scanned, scan_start, tip).await?;
    {
        let wallet = drk.read().await;
        let (now, _) = wallet.get_last_scanned_block().map_err(|e| e.to_string())?;
        scanned = now;
    }
    sync_engine.set_scanned_height(scanned);
    let scan_start = crate::birthday::clamp_scan_start(scanned, birthday);
    if !check_omr_capabilities_for_sync(&caps, scan_start, tip)? {
        tracing::debug!(
            target: "wallet-sync",
            "scan_start {scan_start} > tip {tip}; already caught up to tip"
        );
        return Ok(());
    }
    let trial_decrypt_all = !sync_engine.strict_omr_only();
    if trial_decrypt_all {
        tracing::warn!(
            target: "wallet-sync",
            "Supplemental trial decrypt inside UnifOMR windows starting at {scan_start} \
             (single Merkle append; does not reveal the match set)"
        );
        sync_engine.set_status(LightSyncStatus::Degraded);
        sync_engine.set_status_message(
            "Trial-decrypting the UnifOMR window for wallets that do not attach clues. \
             Enable strict OMR-only to keep the sparse PIR fetch.",
        );
    }

    let mut reorder = crate::sync_pipeline::PipelineReorderBuffer::new(scan_start);
    let mut next_window: Option<PreparedOmrWindow> = None;
    let mut cursor = scan_start;
    loop {
        if cursor > tip {
            break;
        }
        sync_engine.set_pipeline_progress(cursor, tip);
        let window = if let Some(window) = next_window.take() {
            window
        } else {
            match prepare_omr_window(
                client,
                sync_engine,
                cursor,
                tip,
                birthday,
                max_range,
                &omr_secrets,
                &wallet_secrets,
                omr_network.to_byte(),
                trial_decrypt_all,
            )
            .await?
            {
                None => return Ok(()),
                Some(window) => window,
            }
        };
        let stub = crate::sync_pipeline::OmrWindowResult {
            scan_start: window.scan_start,
            scan_end: window.scan_end,
            matching_heights: window.matching_heights.clone(),
            commitment_updates: Vec::new(),
            nullifier_updates: Vec::new(),
            sparse_blocks: Vec::new(),
            omr_used: !window.matching_heights.is_empty(),
        };
        let ready = reorder.insert(stub);
        if ready.is_empty() {
            return Err(format!(
                "OMR window {} is ahead of pipeline cursor {}",
                window.scan_start,
                reorder.next_expected()
            ));
        }
        let next_cursor = window.scan_end.saturating_add(1);
        if next_cursor <= tip {
            let apply_fut = async {
                let wallet = drk.write().await;
                apply_omr_sparse_window(&wallet, &window).await?;
                sync_engine.set_scanned_height(window.scan_end);
                accept_window(&wallet, sync_engine, &window)?;
                Ok::<(), String>(())
            };
            let prefetch_fut = prepare_omr_window(
                client,
                sync_engine,
                next_cursor,
                tip,
                birthday,
                max_range,
                &omr_secrets,
                &wallet_secrets,
                omr_network.to_byte(),
                trial_decrypt_all,
            );
            let (applied, prefetched) = futures::future::join(apply_fut, prefetch_fut).await;
            applied?;
            match prefetched? {
                None => return Ok(()),
                Some(window) => next_window = Some(window),
            }
        } else {
            let wallet = drk.write().await;
            apply_omr_sparse_window(&wallet, &window).await?;
            sync_engine.set_scanned_height(window.scan_end);
            accept_window(&wallet, sync_engine, &window)?;
        }
        cursor = next_cursor;
    }

    let reached = sync_engine.scanned_height();
    if let Err(e) = anchor_passed_snapshot(drk, sync_engine, client, scanned, reached).await {
        tracing::debug!(
            target: "wallet-sync",
            "snapshot height not anchored: {}",
            redact_sync_error(&e)
        );
    }
    Ok(())
}

/// One OMR window after the network reads have finished.
pub(super) struct PreparedOmrWindow {
    pub(super) scan_start: u32,
    pub(super) scan_end: u32,
    pub(super) matching_heights: Vec<u32>,
    pub(super) commitment_updates: Vec<(u32, Vec<Vec<u8>>)>,
    pub(super) nullifier_updates: Vec<(u32, Vec<Vec<u8>>)>,
    pub(super) blocks: Vec<crate::lightwallet_client::LightCompactBlock>,
    pub(super) birthday: u32,
    pub(super) trial_decrypt_all: bool,
    pub(super) dao_calls: Vec<crate::dao_compact::CompactDaoCall>,
    pub(super) func_events: Vec<crate::dao_compact::CompactFuncEvent>,
    pub(super) precomputed_hits: Option<DecryptedHitMap>,
}

pub(super) fn record_window_accepted_block(
    sync_engine: &SyncEngine,
    blocks: &[crate::lightwallet_client::LightCompactBlock],
) {
    let mut valid: Vec<&crate::lightwallet_client::LightCompactBlock> =
        blocks.iter().filter(|b| b.hash.len() == 32).collect();
    valid.sort_by_key(|b| b.height);
    for b in valid {
        sync_engine.record_accepted_block(b.height, &b.hash);
    }
}

pub(super) fn precompute_window_note_hits(
    secrets: &[darkfi_sdk::crypto::SecretKey],
    blocks: &[crate::lightwallet_client::LightCompactBlock],
    scan_start: u32,
    scan_end: u32,
    birthday: u32,
    trial_decrypt_all: bool,
    matching: &std::collections::HashSet<u32>,
) -> DecryptedHitMap {
    let mut blocks_by_height = std::collections::HashMap::new();
    for block in blocks {
        if crate::sync_pipeline::in_scan_window(block.height, scan_start, scan_end) {
            blocks_by_height.insert(block.height, block.clone());
        }
    }
    window_note_hits(
        secrets,
        &blocks_by_height,
        birthday,
        trial_decrypt_all,
        matching,
    )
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

/// Sparse OMR window apply. Callers fetch commitments, nullifiers, and blocks
/// before taking the wallet write lock.
pub(super) async fn apply_omr_sparse_window(
    drk: &drk::Drk,
    window: &PreparedOmrWindow,
) -> Result<(), String> {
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
    let matching_heights = &window.matching_heights;
    let birthday = window.birthday;
    let trial_decrypt_all = window.trial_decrypt_all;
    let matching_set: HashSet<u32> = matching_heights.iter().copied().collect();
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
    if !trial_decrypt_all {
        for h in matching_heights {
            let has_coins = coins_by_height
                .get(h)
                .map(|coins| !coins.is_empty())
                .unwrap_or(false);
            if has_coins && !blocks_by_height.contains_key(h) {
                return Err(format!(
                    "Missing compact block at matching height {h}; tip not advanced"
                ));
            }
        }
    }
    crate::lightwallet_client::validate_compact_block_batch(
        &blocks_by_height.values().cloned().collect::<Vec<_>>(),
    )?;

    let owned_hits;
    let hits = if let Some(precomputed) = &window.precomputed_hits {
        precomputed
    } else {
        let secrets = all_money_note_secrets(drk)
            .await
            .map_err(|e| format!("Failed to load wallet secrets: {e}"))?;
        if (trial_decrypt_all || !matching_heights.is_empty() || !blocks_by_height.is_empty())
            && secrets.is_empty()
        {
            return Err("No wallet secrets available for trial decryption".into());
        }
        owned_hits = window_note_hits(
            &secrets,
            &blocks_by_height,
            birthday,
            trial_decrypt_all,
            &matching_set,
        );
        &owned_hits
    };

    let mut tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("Failed to load Money Merkle tree: {e}"))?;
    let mut money_smt = open_money_smt(drk)?;

    let history = drk
        .get_txs_history()
        .await
        .map_err(|e| format!("Failed to read transaction history: {e}"))?;
    let held_inputs = if hits.is_empty() {
        HashMap::new()
    } else {
        reservations::inputs_of_pending_sends(drk, &history).await?
    };
    let mut pending_tx_hashes: HashSet<String> = history
        .into_iter()
        // "Reverted" too: after a reorg, another block can hold the transaction.
        // A lost send can still land as well.
        .filter(|(_, status, _)| {
            matches!(
                status.as_str(),
                "Broadcasted" | "PendingBroadcast" | "Reverted" | LOST_SEND
            )
        })
        .map(|(h, _, _)| h)
        .collect();

    // Coins recorded at broadcast (own change / fee) have a placeholder leaf.
    // Strict UnifOMR does not trial-decrypt those heights, and INSERT OR IGNORE
    // will not repair the placeholder. Update the leaf whenever this walk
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

        let append_height = !trial_decrypt_all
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

            // Birthday enforcement: never trial-decrypt notes below birthday height.
            // Supplemental path decrypts every height in the window (single append).
            // Token mints have no UnifOMR clue, so strict mode still opens them.
            let is_mint = out_by_coin
                .get(coin_bytes.as_slice())
                .map(|(_, output)| output.func_code == crate::note_batch::MONEY_FUNC_TOKEN_MINT)
                .unwrap_or(false);
            let decrypt_height = height >= birthday
                && (trial_decrypt_all || matching_set.contains(&height) || is_mint);
            if !decrypt_height {
                continue;
            }
            let Some(&(tx_hash_raw, output)) = out_by_coin.get(coin_bytes.as_slice()) else {
                continue;
            };
            let Some((note, secret)) = hits.get(coin_bytes.as_slice()).cloned() else {
                continue;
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

            let memo_bytes = crate::memo::recover_user_memo(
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
                            if trial_decrypt_all {
                                None
                            } else {
                                Some(&mut tree)
                            },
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
            if !trial_decrypt_all {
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

    if !trial_decrypt_all {
        drk.cache
            .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
            .map_err(|e| format!("Failed to persist Money Merkle tree: {e}"))?;
    }
    // Persist the scan cursor in the same flush so a later supplemental
    // failure cannot leave the tree ahead of the cursor.
    persist_scanned_height(drk, tip)?;
    if !trial_decrypt_all {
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
            "OMR sparse sync {}..={}: {} OwnCoin(s) from {} matching block(s)",
            scan_start,
            tip,
            found,
            matching_heights.len(),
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

pub(super) fn window_note_hits(
    secrets: &[darkfi_sdk::crypto::SecretKey],
    blocks: &std::collections::HashMap<u32, crate::lightwallet_client::LightCompactBlock>,
    birthday: u32,
    trial_decrypt_all: bool,
    matching: &std::collections::HashSet<u32>,
) -> std::collections::HashMap<
    Vec<u8>,
    (
        darkfi_money_contract::client::MoneyNote,
        darkfi_sdk::crypto::SecretKey,
    ),
> {
    let mut jobs = Vec::new();
    for block in blocks.values() {
        if block.height < birthday {
            continue;
        }
        let height_selected = trial_decrypt_all || matching.contains(&block.height);
        for tx in &block.txs {
            for output in &tx.outputs {
                let mint = output.func_code == crate::note_batch::MONEY_FUNC_TOKEN_MINT;
                if !height_selected && !mint {
                    continue;
                }
                if output.encrypted_note.len() < 48 {
                    continue;
                }
                jobs.push((output.coin.clone(), output.encrypted_note.clone()));
            }
        }
    }
    let decrypted = crate::note_batch::decrypt_money_notes(secrets, &jobs);
    let mut hits = std::collections::HashMap::new();
    for ((coin, _), hit) in jobs.into_iter().zip(decrypted) {
        if let Some(hit) = hit {
            hits.entry(coin).or_insert(hit);
        }
    }
    hits
}

/// Trial decryption sync — fetch all compact blocks from the lightwalletd
/// server and try to decrypt each encrypted note with our secret keys.
///
/// This is the guaranteed-working **full-range** fallback path (after OMR
/// failure threshold). It goes through lightwalletd (not direct darkfid) to
/// preserve the privacy model: the server sees block range requests but
/// cannot tell which notes successfully decrypt.
///
/// ## Privacy considerations for trial decryption via lightwalletd:
///
/// - The block range requested reveals wallet "age" (birthday height).
///   Mitigation: pad ranges to fixed bucket sizes (implemented in client).
/// - Request frequency reveals wallet activity level.
///   Mitigation: jittered polling intervals (implemented above).
/// - The server cannot see trial decryption results (client-side only).
pub(super) fn publish_scan_status(sync_engine: &SyncEngine, _drk: &drk::Drk) {
    let tip = sync_engine.chain_tip();
    let scanned = sync_engine.scanned_height();
    let current = sync_engine.status();
    if current == LightSyncStatus::Error {
        return;
    }
    if scanned < tip || sync_engine.server_is_behind_wallet() {
        sync_engine.set_status(LightSyncStatus::Scanning);
    } else if current != LightSyncStatus::Degraded {
        sync_engine.set_status(LightSyncStatus::Synced);
    }
}

/// Decrypt UnifOMR Round-1 digest(s) and collect the matching message slots
/// (sorted, de-duplicated). Single-key responses are unframed; multi-key
/// responses are length-prefixed frames (one digest per detection key),
/// matching lightwalletd.
pub(super) fn decrypt_unif_omr_slots(
    clients: &[crate::unifomr::UnifOmrClient],
    encrypted_digest: &[u8],
    message_count: usize,
) -> Result<Vec<usize>, String> {
    use std::collections::BTreeSet;

    if clients.is_empty() {
        return Err("No UnifOMR clients for digest decrypt".into());
    }
    if clients.len() == 1 {
        return clients[0]
            .decrypt_matching_slots(encrypted_digest, message_count)
            .map_err(|e| format!("UnifOMR digest decrypt failed: {e}"));
    }
    let mut slots = BTreeSet::new();
    let mut off = 0usize;
    for (i, client_crypto) in clients.iter().enumerate() {
        let len_bytes = encrypted_digest
            .get(off..off.saturating_add(4))
            .filter(|b| b.len() == 4)
            .ok_or_else(|| format!("truncated multi-key UnifOMR digest at key[{i}]"))?;
        let len =
            u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        off += 4;
        let end = off
            .checked_add(len)
            .ok_or_else(|| format!("UnifOMR digest length overflow for key[{i}]"))?;
        let frame = encrypted_digest
            .get(off..end)
            .ok_or_else(|| format!("truncated UnifOMR digest frame for key[{i}]"))?;
        off = end;
        slots.extend(
            client_crypto
                .decrypt_matching_slots(frame, message_count)
                .map_err(|e| format!("UnifOMR digest decrypt failed for key[{i}]: {e}"))?,
        );
    }
    Ok(slots.into_iter().collect())
}

/// Matching heights (sorted, de-duplicated) for the digest's slots.
#[cfg(test)]
pub(super) fn decrypt_unif_omr_heights(
    clients: &[crate::unifomr::UnifOmrClient],
    encrypted_digest: &[u8],
    slot_heights: &[u32],
) -> Result<Vec<u32>, String> {
    let mut heights: Vec<u32> =
        decrypt_unif_omr_slots(clients, encrypted_digest, slot_heights.len())?
            .into_iter()
            .map(|i| slot_heights[i])
            .collect();
    heights.sort_unstable();
    heights.dedup();
    Ok(heights)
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

/// Clamp a truncated UnifOMR digest so the scan cursor never rewinds.
///
/// `Ok(None)` ⇒ nothing was covered (empty `slot_heights`): no progress this
/// cycle, leave the cursor where it is.
pub(crate) fn clamp_omr_truncated_tip(
    scan_start: u32,
    window_tip: u32,
    covered_end: Option<u32>,
) -> Result<Option<u32>, String> {
    let Some(covered_end) = covered_end else {
        return Ok(None);
    };
    if covered_end < scan_start {
        return Err("UnifOMR digest truncated below scan cursor; scan cursor not advanced".into());
    }
    if covered_end < window_tip {
        tracing::warn!(
            target: "wallet-sync",
            "UnifOMR digest truncated at DoS cap: covered up to \
             height {covered_end} (< window_tip {window_tip}); \
             clamping scan cursor"
        );
        Ok(Some(covered_end))
    } else {
        Ok(Some(window_tip))
    }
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
