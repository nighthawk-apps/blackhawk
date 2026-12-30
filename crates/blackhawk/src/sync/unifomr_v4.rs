//! Sync with UnifOMR v4.
//!
//! The published message counts decide which blocks are read as UnifOMR windows
//! and which are downloaded in full ([`plan_sync`]). Nothing else does: not
//! what matched, not an error, and not an overflow. A window takes one Round 1
//! and exactly one Round 2, also when nothing or too much matched, and every
//! request covers a whole segment, so none of them says where in it the wallet
//! stopped.
//!
//! A window returns at most 20 messages. When more match, the wallet credits
//! the blocks before the first one that does not fit and stops there, until the
//! user switches to trial decryption ([`super::omr_state::save_overflow`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use blackhawk_unifomr::{
    closed_range_count, group_first_range, plan_sync, window::GROUP_RANGES, BucketLayout,
    CompactPirClient, PirMessage, RangeCount, Retrieval, Schedule, Segment, SlotHeights,
    UnifOmrClient, RANGE_BLOCKS, UNIFOMR_SCHEME_NAME,
};
use darkfi_sdk::crypto::SecretKey;

use super::omr_state::*;
use super::*;
use crate::lightwallet_client::{
    unix_now, LightCompactBlock, LightCompactOutput, LightCompactTx, LightwalletClient,
    OmrErrorKind, OmrRpcError, OmrServerCapabilities, OmrSessionHandle,
};

/// A cycle starts no further segment after this time, so that a long catch-up
/// ends before the stall guard ([`MAX_SYNC_CYCLE_SECS`]) cuts it off.
const CYCLE_BUDGET: Duration = Duration::from_secs(20 * 60);

/// Most closed ranges fetched in one sync cycle (512 ranges = 128 groups = 524,288 blocks).
const MAX_RANGES_PER_CYCLE: u32 = crate::lightwallet_client::MAX_RANGE_COUNTS as u32;
const _: () = assert!(
    MAX_RANGES_PER_CYCLE >= GROUP_RANGES && MAX_RANGES_PER_CYCLE.is_multiple_of(GROUP_RANGES)
);

/// How often one window is read when its blocks change in between.
const WINDOW_ATTEMPTS: u32 = 2;

/// Whether an error counts toward the limit after which sync stops. Waiting for
/// a busy server or a settled chain does not.
pub(super) fn counts_as_failure(error: &OmrRpcError) -> bool {
    !matches!(
        error.kind,
        OmrErrorKind::Unavailable | OmrErrorKind::WindowChanged
    )
}

/// Last height to apply in a segment, or `None` when an overflow occurred at or
/// before `from` (including height 0).
pub(super) fn apply_end(from: u32, end: u32, overflow: Option<u32>) -> Option<u32> {
    let last = match overflow {
        None => end,
        Some(height) => height.checked_sub(1)?,
    };
    (from <= last).then_some(last)
}

/// Only a server that offers this very scheme is used.
pub(super) fn validate_omr_capabilities(caps: &OmrServerCapabilities) -> Result<(), String> {
    if !caps.enabled {
        return Err("this server does not offer UnifOMR".into());
    }
    if caps.scheme != UNIFOMR_SCHEME_NAME {
        return Err(format!(
            "this server offers UnifOMR scheme {:?}, but the wallet needs {UNIFOMR_SCHEME_NAME}",
            caps.scheme
        ));
    }
    Ok(())
}

/// A session with the secrets that read its answers.
struct OpenSession {
    handle: OmrSessionHandle,
    detector: UnifOmrClient,
    pir: CompactPirClient,
}

/// What the requests of one sync cycle have in common.
struct Cycle<'a> {
    drk: &'a DrkPtr,
    engine: &'a SyncEngine,
    client: &'a LightwalletClient,
    network: u8,
    wallet_secret: zeroize::Zeroizing<[u8; 32]>,
    owner: [u8; 32],
    tip: u32,
}

/// The session of a cycle. It is opened by the first window, so that a wallet
/// on a quiet chain never uploads keys.
#[derive(Default)]
struct SessionSlot {
    open: Option<OpenSession>,
    /// The server already lost a session in this cycle.
    renewed: bool,
}

/// One segment whose downloads have finished.
struct PreparedSegment {
    window: Option<PreparedWindow>,
    /// Hashes that a full download names, also of the block before it.
    named: BTreeMap<u32, [u8; 32]>,
    /// Block with the first payment that did not fit.
    overflow: Option<u32>,
}

/// The messages of one window that belong to the wallet.
struct WindowMessages {
    blocks: Vec<LightCompactBlock>,
    end_hash: [u8; 32],
    overflow: Option<u32>,
}

/// Catch up to the tip with UnifOMR.
pub(super) async fn sync_unifomr_v4(
    drk: &DrkPtr,
    engine: &SyncEngine,
    client: &LightwalletClient,
) -> Result<(), OmrRpcError> {
    let (cycle, scanned, birthday, mut secrets, overflow) = {
        let wallet = drk.write().await;
        note_unifomr_scan(&wallet, engine.birthday_height())?;
        let (scanned, went_back) = resume_unifomr_scan(&wallet)?;
        if went_back {
            tracing::info!(
                target: "wallet-sync",
                "scanning again from {scanned} for payments to a key the wallet got later"
            );
            if scanned == 0 {
                engine.clear_last_accepted_block();
            } else {
                engine.forget_accepted_blocks_above(scanned);
            }
        }
        let birthday = usable_birthday(&wallet, engine, scanned)?;
        let birthday = first_payment_height(&wallet, birthday).await?;
        let wallet_secret = crate::clue_keys::detection_secret(&wallet).await?;
        let network = crate::transactions::network_byte(&wallet);
        let cycle = Cycle {
            drk,
            engine,
            client,
            network,
            owner: state_owner(client.endpoint(), network, &wallet_secret),
            wallet_secret,
            tip: engine.chain_tip(),
        };
        let overflow = load_overflow(&wallet, &cycle.owner)?;
        let secrets = trial_secrets(&wallet).await?;
        (cycle, scanned, birthday, secrets, overflow)
    };
    engine.set_scanned_height(scanned);
    engine.set_omr_overflow(overflow);
    if overflow.is_some() {
        return Ok(());
    }
    engine.set_status(LightSyncStatus::Syncing);

    validate_omr_capabilities(&client.get_omr_capabilities().await?)?;
    let registered = crate::clue_keys::register_own_clue_keys(drk, client).await;
    engine.set_clue_key_status(registered);

    let scan_start = crate::birthday::clamp_scan_start(scanned, birthday);
    ensure_merkle_caught_up(
        drk,
        client,
        scanned,
        scan_start.min(cycle.tip.saturating_add(1)),
        cycle.tip,
    )
    .await?;
    let (scanned, _) = drk
        .read()
        .await
        .get_last_scanned_block()
        .map_err(|e| e.to_string())?;
    engine.set_scanned_height(scanned);
    let scan_start = crate::birthday::clamp_scan_start(scanned, birthday);
    if scan_start > cycle.tip {
        return Ok(());
    }

    let (tip, counts, more) = closed_range_counts(client, scan_start, cycle.tip).await?;
    let plan = plan_sync(scan_start, tip, &counts)
        .map_err(|e| format!("published UnifOMR message counts: {e}"))?;
    cycle.run(&plan, scan_start, birthday, &mut secrets).await?;
    if more && engine.unifomr_v4_enabled() && !engine.unifomr_halted() {
        engine.request_sync();
    }

    let reached = engine.scanned_height();
    if let Err(e) = anchor_passed_snapshot(drk, engine, client, scanned, reached).await {
        tracing::debug!(
            target: "wallet-sync",
            "snapshot height not anchored: {}",
            redact_sync_error(&e)
        );
    }
    Ok(())
}

/// Published counts of closed ranges from the group of `from` on, capped to
/// [`MAX_RANGES_PER_CYCLE`] aligned ranges per cycle, and the tip to plan with:
/// the lower one of the wallet's, the server's, and the batch cap.
///
/// The returned `bool` is `true` when the chain tip is still ahead of the cap.
/// A server that leaves out closed ranges would turn windows into full
/// downloads, so that is an error.
pub(super) async fn closed_range_counts(
    client: &LightwalletClient,
    from: u32,
    tip: u32,
) -> Result<(u32, Vec<RangeCount>, bool), OmrRpcError> {
    let first = group_first_range(from);
    let max_tip = u64::from(first)
        .saturating_add(u64::from(MAX_RANGES_PER_CYCLE))
        .saturating_mul(u64::from(RANGE_BLOCKS))
        .saturating_sub(1)
        .min(u64::from(u32::MAX)) as u32;
    let mut more = tip > max_tip;
    let mut tip = tip.min(max_tip);
    let mut counts: Vec<RangeCount> = Vec::new();
    loop {
        let next = first + counts.len() as u32;
        if next >= closed_range_count(tip) {
            break;
        }
        let (server_tip, answer) = client.get_omr_range_counts(next).await?;
        if server_tip <= max_tip {
            more = false;
        }
        tip = tip.min(server_tip);
        let missing = closed_range_count(tip).saturating_sub(next) as usize;
        if missing > 0 && answer.is_empty() {
            return Err(format!("the server has no message count for range {next}").into());
        }
        counts.extend(answer.into_iter().take(missing));
    }
    let closed = closed_range_count(tip).saturating_sub(first) as usize;
    counts.truncate(closed);
    Ok((tip, counts, more))
}

impl Cycle<'_> {
    /// Read `plan` in order. The next segment downloads while the current one
    /// goes into the wallet.
    async fn run(
        &self,
        plan: &[Segment],
        scan_start: u32,
        birthday: u32,
        secrets: &mut Vec<SecretKey>,
    ) -> Result<(), OmrRpcError> {
        let started = Instant::now();
        let mut session = SessionSlot::default();
        let mut segments = plan.iter().peekable();
        let mut prefetched = None;
        while let Some(segment) = segments.next() {
            let from = segment.start_height.max(scan_start);
            self.engine.set_pipeline_progress(from, self.tip);
            let mut current = match prefetched.take() {
                Some(prepared) => prepared,
                None => self.prepare(&mut session, segment, from, secrets).await?,
            };
            if chain_was_replaced(&self.engine.recent_accepted_blocks(), &current.named, from) {
                tracing::warn!(target: "wallet-sync", "the chain below the scanned height was replaced");
                self.engine.flag_reorg();
                self.engine.request_sync();
                return Ok(());
            }
            if let Some(window) = current.window.as_mut() {
                let wallet = self.drk.write().await;
                adopt_paid_addresses(&wallet, window, secrets).await?;
            }
            let go_on = current.overflow.is_none()
                && self.engine.unifomr_v4_enabled()
                && started.elapsed() < CYCLE_BUDGET;
            let apply = self.apply(&current, segment, birthday);
            match segments.peek().filter(|_| go_on) {
                Some(next) => {
                    let prepare = self.prepare(&mut session, next, next.start_height, secrets);
                    let (applied, prepared) = futures::future::join(apply, prepare).await;
                    applied?;
                    prefetched = Some(prepared?);
                }
                None => {
                    apply.await?;
                    if current.overflow.is_none() && segments.peek().is_some() {
                        self.engine.request_sync();
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Take one segment into the wallet, up to the block that overflowed.
    async fn apply(
        &self,
        prepared: &PreparedSegment,
        segment: &Segment,
        birthday: u32,
    ) -> Result<(), String> {
        let wallet = self.drk.write().await;
        if let Some(window) = &prepared.window {
            apply_window(&wallet, window).await?;
            self.engine.set_scanned_height(window.scan_end);
            accept_window(&wallet, self.engine, window)?;
            // Every output of these blocks was tried, so trial decryption does
            // not have to read them again.
            let tried = trial_scan_height(&wallet)
                .unwrap_or(0)
                .max(birthday.saturating_sub(1));
            if segment.retrieval == Retrieval::Full && tried.saturating_add(1) >= window.scan_start
            {
                set_trial_scan_height(&wallet, window.scan_end.max(tried))?;
            }
        }
        if let Some(height) = prepared.overflow {
            save_overflow(&wallet, &self.owner, height)?;
            self.engine.set_omr_overflow(Some(height));
            tracing::warn!(
                target: "wallet-sync",
                "more payments in one UnifOMR window than it can return; stopped before block {height}"
            );
        }
        Ok(())
    }

    /// Download one segment. Blocks below `from` were read before.
    async fn prepare(
        &self,
        session: &mut SessionSlot,
        segment: &Segment,
        from: u32,
        secrets: &[SecretKey],
    ) -> Result<PreparedSegment, OmrRpcError> {
        let (start, end) = (segment.start_height, segment.end_height);
        let tip = self.tip.max(end);
        let (padded_start, padded_end) =
            crate::lightwallet_client::pad_block_range(start, end, tip);
        let mut named = BTreeMap::new();
        let (blocks, anchors, overflow) = match segment.retrieval {
            Retrieval::Full => {
                let rows = self.client.get_compact_output_bodies(start, end).await?;
                named = hashes_named_by(&rows);
                let blocks = trial_blocks_from_bodies(rows, start, end)?;
                let anchors = block_hashes(&blocks);
                (blocks, anchors, None)
            }
            Retrieval::Unifomr => {
                let messages = self.read_window(session, segment, from).await?;
                let mints = self.token_mints(padded_start, padded_end, segment).await?;
                let mut blocks = messages.blocks;
                merge_compact_blocks(&mut blocks, mints, Some((end, messages.end_hash)))?;
                (blocks, vec![(end, messages.end_hash)], messages.overflow)
            }
        };
        let (commitment_updates, nullifier_updates) =
            crate::sync_pipeline::fetch_commitments_and_nullifiers(self.client, start, end, tip)
                .await?;
        check_outputs_are_committed(&blocks, &commitment_updates, segment.retrieval)?;
        let (dao_calls, func_events) =
            contract_records_for_range(self.client, padded_start, padded_end).await?;
        let window = apply_end(from, end, overflow).map(|scan_end| {
            let hits = window_note_hits(secrets, &blocks, from, scan_end);
            PreparedWindow {
                scan_start: from,
                scan_end,
                commitment_updates,
                nullifier_updates,
                blocks,
                append_tree: true,
                dao_calls,
                func_events,
                hits,
                anchors,
            }
        });
        Ok(PreparedSegment {
            window,
            named,
            overflow,
        })
    }

    /// Token mints carry no clue, so they are asked for by function.
    async fn token_mints(
        &self,
        padded_start: u32,
        padded_end: u32,
        segment: &Segment,
    ) -> Result<Vec<LightCompactBlock>, String> {
        let mint = crate::note_batch::MONEY_FUNC_TOKEN_MINT;
        let mut rows = self
            .client
            .get_compact_outputs_by_func(padded_start, padded_end, mint)
            .await?;
        if let Some(other) = rows.iter().find(|row| row.func_code != mint) {
            return Err(format!(
                "GetCompactOutputsByFunc returned function {} at height {} (expected {mint})",
                other.func_code, other.height
            ));
        }
        rows.retain(|row| segment.contains(row.height));
        crate::lightwallet_client::validate_compact_output_bodies_headers(&rows)?;
        Ok(crate::lightwallet_client::compact_bodies_to_blocks(rows))
    }

    /// Both rounds of one window. A session the server lost is replaced once in
    /// a cycle, and a window whose blocks changed is read again from Round 1.
    async fn read_window(
        &self,
        slot: &mut SessionSlot,
        window: &Segment,
        from: u32,
    ) -> Result<WindowMessages, OmrRpcError> {
        let mut attempt = 1;
        loop {
            if slot.open.is_none() {
                slot.open = Some(self.open_session().await?);
            }
            let Some(session) = &slot.open else {
                return Err(String::from("no UnifOMR session").into());
            };
            let error = match self.window_rounds(session, window, from).await {
                Ok(messages) => return Ok(messages),
                Err(error) => error,
            };
            match error.kind {
                OmrErrorKind::SessionLost => {
                    slot.open = None;
                    forget_session(&*self.drk.read().await)?;
                    if std::mem::replace(&mut slot.renewed, true) {
                        return Err(error);
                    }
                    tracing::info!(target: "wallet-sync", "the server dropped the UnifOMR session");
                }
                OmrErrorKind::WindowChanged if attempt < WINDOW_ATTEMPTS => attempt += 1,
                _ => return Err(error),
            }
        }
    }

    async fn window_rounds(
        &self,
        session: &OpenSession,
        window: &Segment,
        from: u32,
    ) -> Result<WindowMessages, OmrRpcError> {
        self.engine.set_status_message("UnifOMR: finding payments…");
        let handle = &session.handle.handle;
        let digest = self.client.get_omr_digest(handle, window).await?;
        let heights =
            SlotHeights::from_bytes(&digest.slot_heights, window.start_height, window.end_height)?;
        let count = heights.message_count();
        if window.messages != Some(count as u32) {
            return Err(format!(
                "UnifOMR window at height {} has {count} messages, but {:?} were published",
                window.start_height, window.messages
            )
            .into());
        }
        let mut wanted = session
            .detector
            .decrypt_matching_slots(&digest.encrypted_digest, count)?;
        wanted.retain(|&slot| heights.height(slot).is_some_and(|height| height >= from));

        let layout = BucketLayout::new(count, &digest.window_end_hash)?;
        let schedule = Schedule::new(&layout, &heights, &wanted)?;
        let request = session.pir.build_request(&layout, &schedule)?;
        self.engine
            .set_status_message("UnifOMR: fetching payments…");
        let response = self
            .client
            .fetch_compact_pir(handle, window, &digest.window_end_hash, &request)
            .await?;
        let messages = session
            .pir
            .decode_response(&layout, &heights, &request, &response)?;
        Ok(WindowMessages {
            blocks: blocks_from_messages(
                messages.iter().map(|(_, message)| message),
                (window.end_height, digest.window_end_hash),
            )?,
            end_hash: digest.window_end_hash,
            overflow: schedule.overflow_height(),
        })
    }

    /// The saved session, or a new one with freshly encrypted keys.
    async fn open_session(&self) -> Result<OpenSession, OmrRpcError> {
        let detector = UnifOmrClient::from_wallet(&self.wallet_secret[..], self.network)?;
        let saved = load_session(&*self.drk.read().await, &self.owner, unix_now());
        if let Some(saved) = saved {
            return Ok(OpenSession {
                pir: saved.pir_client(&self.wallet_secret, self.network)?,
                handle: saved.handle,
                detector,
            });
        }
        // Fail before the upload if the session could not be kept.
        wrap_payment_meta(&[])?;
        self.engine.set_status_message("UnifOMR: uploading keys…");
        let mut salt = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
        let pir = CompactPirClient::from_wallet(&self.wallet_secret[..], self.network, &salt)?;
        let mut keys = detector.build_detection_key(self.network)?;
        keys.extend_from_slice(&pir.build_eval_key(self.network)?);
        let handle = self.client.register_omr_session(keys).await?;
        let mut session = StoredSession { handle, salt };
        save_session(
            &*self.drk.read().await,
            &self.owner,
            &mut session,
            unix_now(),
        )?;
        Ok(OpenSession {
            handle: session.handle,
            detector,
            pir,
        })
    }
}

/// Every output must be among the note commitments of its block, which are what
/// the spend proofs build on. A full download must hold all of them: an output
/// that is left out would be passed for good.
pub(super) fn check_outputs_are_committed(
    blocks: &[LightCompactBlock],
    commitments: &[(u32, Vec<Vec<u8>>)],
    retrieval: Retrieval,
) -> Result<(), String> {
    let mut committed: HashMap<u32, HashSet<&[u8]>> = HashMap::new();
    for (height, coins) in commitments {
        let coins = coins.iter().map(Vec::as_slice);
        committed.entry(*height).or_default().extend(coins);
    }
    for block in blocks {
        let outputs = block.txs.iter().flat_map(|tx| &tx.outputs);
        for output in outputs {
            let known = committed
                .get_mut(&block.height)
                .is_some_and(|coins| coins.remove(output.coin.as_slice()));
            if !known {
                return Err(format!(
                    "the server returned an output at height {} that is not a note commitment \
                     of that block",
                    block.height
                ));
            }
        }
    }
    if retrieval == Retrieval::Full {
        if let Some((height, coins)) = committed.iter().find(|(_, coins)| !coins.is_empty()) {
            return Err(format!(
                "the server left out {} output(s) of block {height}",
                coins.len()
            ));
        }
    }
    Ok(())
}

/// Partial compact blocks that hold only the retrieved messages.
///
/// Outputs are keyed by coin later, never by position, so there are no
/// placeholders for the others. `CompactPirClient::decode_response` has checked
/// heights, hashes and repeated outputs. `window_end` ties the last block to
/// Round 1.
pub(super) fn blocks_from_messages<'m>(
    messages: impl Iterator<Item = &'m PirMessage>,
    window_end: (u32, [u8; 32]),
) -> Result<Vec<LightCompactBlock>, String> {
    let mut blocks: BTreeMap<u32, LightCompactBlock> = BTreeMap::new();
    for message in messages {
        if message.height == window_end.0 && message.block_hash != window_end.1 {
            return Err(format!(
                "a UnifOMR message at height {} is not on the Round-1 chain",
                message.height
            ));
        }
        let block = blocks
            .entry(message.height)
            .or_insert_with(|| LightCompactBlock {
                height: message.height,
                hash: message.block_hash.to_vec(),
                prev_hash: message.prev_hash.to_vec(),
                timestamp: 0,
                txs: Vec::new(),
            });
        if block.hash != message.block_hash || block.prev_hash != message.prev_hash {
            return Err(format!(
                "UnifOMR messages disagree on the block at height {}",
                message.height
            ));
        }
        let output = LightCompactOutput {
            coin: message.coin.to_vec(),
            encrypted_note: message.encrypted_note.clone(),
            value_commit: Vec::new(),
            token_commit: Vec::new(),
            omr_clue: Vec::new(),
            omr_metadata_enc: message.omr_metadata_enc.clone(),
            func_code: u32::from(message.func_code),
        };
        match block
            .txs
            .iter_mut()
            .find(|tx| tx.tx_hash == message.tx_hash)
        {
            Some(tx) => tx.outputs.push(output),
            None => block.txs.push(LightCompactTx {
                tx_hash: message.tx_hash.to_vec(),
                outputs: vec![output],
                nullifiers: Vec::new(),
                fee: 0,
            }),
        }
    }
    Ok(blocks.into_values().collect())
}
