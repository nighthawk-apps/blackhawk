//! Background wallet sync loop.
//!
//! **Privacy model**: all sync traffic goes through a `darkfi-lightwalletd`
//! gRPC server. The wallet NEVER connects directly to a `darkfid` full node
//! in production, because doing so reveals block interest, wallet identity,
//! and transaction graph information to the full node operator.
//!
//! ## Sync modes
//!
//! 1. **Trial decryption via lightwalletd** — production default. Client
//!    downloads padded compact-output ranges and decrypts locally. The server
//!    sees which ranges were requested, not which notes matched.
//!
//! 2. **UnifOMR v4** — experimental opt-in (`unifomr_v4_enabled`). Published
//!    message counts decide which blocks are read with UnifOMR and which are
//!    downloaded in full. A server without `unifomr-v4`, an error or an overflow
//!    stops the sync; none of them leads to trial decryption, which is the
//!    user's own choice.
//!
//! 3. **Direct darkfid** — DISABLED in production. Only available behind
//!    `#[cfg(feature = "direct-darkfid")]` for development/debugging.
//!
//! ## Privacy invariants
//!
//! - NEVER connect directly to darkfid in production sync paths.
//! - NEVER log server endpoints, detection keys, or block ranges at INFO+.
//! - Add jitter to all polling intervals to prevent timing fingerprinting.
//! - Pad block range requests to fixed bucket sizes where possible.
//! - Encrypt the UnifOMR keys anew for every session.

use std::sync::{Arc, LazyLock, RwLock};

use darkfi::blockchain::BlockInfo;
use darkfi::system::sleep;
use darkfi_sdk::pasta::group::ff::PrimeField;
use smol::Executor;

use crate::lightwallet_sync::{LightSyncStatus, LightSyncType, SyncEngine};
use crate::DrkPtr;

mod apply;
mod continuity;
#[cfg(test)]
mod cycle_tests;
mod merkle;
mod omr_state;
mod reservations;
#[cfg(test)]
pub(crate) mod tests;
mod trial;
mod unifomr_v4;
#[cfg(test)]
pub(crate) mod unifomr_v4_tests;

#[cfg(feature = "localnet")]
pub use crate::note_batch::open_own_note;
pub use apply::*;
use continuity::*;
pub use merkle::*;
pub(crate) use reservations::LOST_SEND;
pub(crate) use trial::*;

/// Serialize tests that install, clear, or read the process-wide wrap key.
#[cfg(test)]
pub(crate) fn lock_payment_meta_key_for_test() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: LazyLock<std::sync::Mutex<()>> = LazyLock::new(|| std::sync::Mutex::new(()));
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Apply a full darkfid [`BlockInfo`] through official `Drk::scan_block`.
///
/// UnifOMR and trial decryption cannot use this — they only have
/// stripped `LightCompactBlock`s. Call this only when a full block is already
/// in memory. Do not fetch full blocks from darkfid just to scan them (S9).
pub async fn apply_full_block(drk: &drk::Drk, block: &BlockInfo) -> Result<(), String> {
    let mut scan_cache = drk
        .scan_cache(false)
        .await
        .map_err(|e| format!("scan_cache: {e}"))?;
    drk.scan_block(&mut scan_cache, block)
        .await
        .map_err(|e| format!("scan_block height {}: {e}", block.header.height))
}

/// Base poll interval during active sync (seconds).
pub(super) const LIGHTWALLET_POLL_BASE_SECS: u64 = 5;

/// Base poll interval when fully synced (seconds).
pub(super) const LIGHTWALLET_IDLE_BASE_SECS: u64 = 15;

/// Base retry interval after connection failure (seconds). The first retry is
/// `2 * base`; a large base made one dropped circuit cost the user 40s+.
pub(super) const RETRY_BASE_SECS: u64 = 5;

/// Maximum retry backoff (seconds).
pub(super) const RETRY_MAX_SECS: u64 = 300;

/// Maximum consecutive failures before resetting the gRPC channel.
/// Prevents an infinite retry loop by tearing down the channel and
/// reconnecting after too many consecutive errors.
pub(super) const MAX_CONSECUTIVE_FAILURES: u32 = 15;

/// Maximum time (seconds) for a single sync cycle before it's considered stalled.
/// If a `try_lightwallet_sync` call takes longer than this, we abort and retry.
/// UnifOMR ends a long catch-up on its own before that.
pub(super) const MAX_SYNC_CYCLE_SECS: u64 = 2100;

/// Number of startup health probes before entering the sync loop.
/// The wallet retries server connectivity up to this many times before
/// giving up and entering Disconnected state.
pub(super) const HEALTH_PROBE_MAX_RETRIES: u32 = 5;

/// First wait between health probes (seconds). Doubles per probe, capped at 30s.
pub(super) const HEALTH_PROBE_INTERVAL_SECS: u64 = 5;

/// Jitter fraction: ±30% of base interval.
/// This prevents the server from fingerprinting wallets by polling cadence.
pub(super) const JITTER_FRACTION: f64 = 0.30;

/// Add ±JITTER_FRACTION randomized jitter to a base interval.
///
/// PRIVACY: Fixed polling intervals are fingerprintable. Adding jitter
/// makes it harder for the server to correlate requests to the same wallet
/// across connections.
pub(super) fn jittered_sleep_secs(base_secs: u64) -> u64 {
    let base = base_secs as f64;
    let jitter_range = base * JITTER_FRACTION;
    // Use a simple PRNG from thread_rng — this is timing jitter, not crypto
    let offset = (rand::random::<f64>() * 2.0 - 1.0) * jitter_range;
    (base + offset).max(1.0) as u64
}

/// Start the background sync loop.
///
/// Trial decryption, or UnifOMR when the user turned it on. An unreachable
/// server is asked again with exponential backoff.
///
/// PRIVACY: This function NEVER falls back to direct darkfid connection.
/// All sync traffic goes through the lightwalletd server.
pub async fn sync_once_via_lightwallet(drk: DrkPtr, url: &str) -> Result<(), String> {
    let engine = Arc::new(crate::lightwallet_sync::SyncEngine::new(url.to_string()));
    let force_trial = std::env::var("E2E_FORCE_TRIAL").ok().as_deref() == Some("1");
    let strict = std::env::var("E2E_STRICT").ok().as_deref() == Some("1");
    if force_trial {
        // Without recording that the server withdrew UnifOMR.
        engine.force_local_trial();
    } else if strict {
        // Headless E2E: bootstrap_drk has no SyncEngine, so honor E2E_STRICT here.
        engine.set_unifomr_v4_enabled(true);
    }
    if let Ok(info) = engine
        .lightwallet_client()
        .probe_health(1, std::time::Duration::from_secs(1))
        .await
    {
        if !force_trial {
            engine.set_omr_available(info.omr_supported);
        }
        if info.chain_tip_height > 0 {
            engine.set_chain_tip(info.chain_tip_height);
        }
    }
    run_sync_cycle_fenced(&drk, &engine)
        .await
        .map(|_| ())
        .map_err(|e| redact_sync_error(&e))
}

/// Localnet E2E: DAOs this wallet observed in compact calls but does not own.
pub fn e2e_print_discovered_daos(drk: &drk::Drk) {
    for dao in crate::dao_compact::discovered_daos(drk) {
        println!(
            "DAO_SEEN height={} bulla={}",
            dao.height,
            bs58::encode(dao.bulla).into_string()
        );
    }
}

/// Anonymity route the lightwalletd client dials through.
///
/// The SOCKS route is installed before the wallet opens, but the tunnel behind it
/// may still be bootstrapping. The sync thread waits on this gate instead of
/// dialing into an idle listener, so the local wallet opens without blocking on
/// the mixnet and no request ever goes out direct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteGate {
    Direct,
    Nym,
    Tor,
}

impl RouteGate {
    pub(crate) fn ready(self) -> bool {
        if crate::transport_manager::session_direct() {
            return true;
        }
        match self {
            RouteGate::Direct => true,
            RouteGate::Nym => crate::is_nym_running(),
            RouteGate::Tor => crate::tor::is_arti_running(),
        }
    }

    /// Bootstrap gave up or the proxy was stopped; only a proxy restart helps.
    pub(crate) fn failed(self) -> bool {
        if crate::transport_manager::session_direct() {
            return false;
        }
        match self {
            RouteGate::Nym => matches!(crate::nym_status().as_str(), "failed" | "stopped"),
            RouteGate::Tor => crate::tor::arti_failed(),
            RouteGate::Direct => false,
        }
    }

    pub(crate) fn waiting_message(self) -> &'static str {
        match self {
            RouteGate::Direct => "Connecting to lightwalletd…",
            RouteGate::Nym => "Waiting for Nym mixnet…",
            RouteGate::Tor => "Waiting for Tor circuit…",
        }
    }

    pub(crate) fn failed_message(self) -> &'static str {
        match self {
            RouteGate::Nym => "Nym mixnet unavailable — waiting for it to restart",
            _ => "Tor unavailable — waiting for it to restart",
        }
    }
}

/// Block until the route is usable. Returns `false` if sync was stopped first.
pub(super) async fn wait_for_route(engine: &SyncEngine, route: RouteGate) -> bool {
    let mut shown_failed = None;
    while !engine.is_stopped() {
        if route.ready() {
            return true;
        }
        let failed = route.failed();
        if shown_failed != Some(failed) {
            shown_failed = Some(failed);
            if failed {
                engine.set_status(LightSyncStatus::Disconnected);
                engine.set_status_message(route.failed_message());
            } else {
                engine.set_status(LightSyncStatus::Connecting);
                engine.set_status_message(route.waiting_message());
            }
        }
        smol::Timer::after(std::time::Duration::from_millis(250)).await;
    }
    false
}

pub fn start_background_sync(
    drk: DrkPtr,
    _ex: Arc<Executor<'static>>,
    sync_engine: Arc<SyncEngine>,
    route: RouteGate,
    deferred_seed: Option<crate::bootstrap::LwdSeedPlan>,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("darkfi-wallet-sync".into())
        .spawn(move || {
            smol::block_on(async move {
                // ========================================================
                // Startup health probe (finding 1.1/1.3)
                // ========================================================
                // Verify the server is reachable and darkfid has synced past
                // genesis before entering the main sync loop.
                // The stop side lets handle close abort a long probe and
                // drop `drk` so the Fjall cache can be reopened.
                if !wait_for_route(&sync_engine, route).await {
                    checkpoint_wallet(&drk).await;
                    return;
                }
                sync_engine.set_status(LightSyncStatus::Connecting);
                if let Some(plan) = deferred_seed {
                    let seed_fut = async {
                        let guard = drk.write().await;
                        crate::bootstrap::seed_from_lightwalletd(&guard, &plan).await;
                    };
                    smol::future::or(seed_fut, wait_until_stopped(&sync_engine)).await;
                    if sync_engine.is_stopped() {
                        checkpoint_wallet(&drk).await;
                        return;
                    }
                }
                let client = sync_engine.lightwallet_client();
                let probe_result = smol::future::or(
                    async {
                        client
                            .probe_health(
                                HEALTH_PROBE_MAX_RETRIES,
                                std::time::Duration::from_secs(HEALTH_PROBE_INTERVAL_SECS),
                            )
                            .await
                    },
                    async {
                        wait_until_stopped(&sync_engine).await;
                        Err("sync stopped".to_string())
                    },
                )
                .await;
                if sync_engine.is_stopped() {
                    checkpoint_wallet(&drk).await;
                    return;
                }
                match probe_result {
                    Ok(info) => {
                        tracing::info!(
                            target: "wallet-sync",
                            "Startup health probe OK: server={}, tip={}, omr={}",
                            info.server_version,
                            info.chain_tip_height,
                            info.omr_supported,
                        );
                        sync_engine.set_omr_available(info.omr_supported);
                        if info.chain_tip_height > 0 {
                            sync_engine.set_chain_tip(info.chain_tip_height);
                        }
                    }
                    Err(e) => {
                        sync_engine.set_status(LightSyncStatus::Disconnected);
                        tracing::error!(
                            target: "wallet-sync",
                            "Startup health probe failed: {e}. \
                             Entering sync loop anyway (will retry on each cycle)."
                        );
                    }
                }

                // ========================================================
                // Main sync loop
                // ========================================================
                let mut consecutive_failures: u32 = 0;

                while !sync_engine.is_stopped() {
                    if !wait_for_route(&sync_engine, route).await {
                        break;
                    }
                    // Keep a live connection showing as live between polls; only a
                    // fresh or failed session reads as connecting.
                    if !sync_engine.unifomr_halted()
                        && !matches!(
                            sync_engine.status(),
                            LightSyncStatus::Synced | LightSyncStatus::Syncing
                        )
                    {
                        sync_engine.set_status(LightSyncStatus::Connecting);
                    }

                    // Per-cycle timeout guard (finding 1.2): abort stalled
                    // sync cycles so we don't hang forever on a slow server.
                    // The same race observes `request_stop` so close() can
                    // join this thread and release the wallet database.
                    let cycle_result =
                        smol::future::or(run_sync_cycle_fenced(&drk, &sync_engine), async {
                            let mut waited = 0u64;
                            loop {
                                if sync_engine.is_stopped() {
                                    return Err("sync stopped".to_string());
                                }
                                if waited >= MAX_SYNC_CYCLE_SECS {
                                    return Err("sync cycle timed out (stall guard)".to_string());
                                }
                                sleep(1).await;
                                waited += 1;
                            }
                        })
                        .await;

                    if sync_engine.is_stopped() {
                        break;
                    }

                    match cycle_result {
                        Ok(()) if sync_engine.unifomr_halted() => {
                            let next_secs = jittered_sleep_secs(LIGHTWALLET_IDLE_BASE_SECS);
                            idle_for_tip_or_timeout(&sync_engine, next_secs).await;
                        }
                        Ok(()) => {
                            consecutive_failures = 0;
                            let base = if sync_engine.is_behind_tip() {
                                LIGHTWALLET_POLL_BASE_SECS
                            } else {
                                LIGHTWALLET_IDLE_BASE_SECS
                            };
                            let next_secs = jittered_sleep_secs(base);
                            idle_for_tip_or_timeout(&sync_engine, next_secs).await;
                        }
                        Err(e) => {
                            consecutive_failures = consecutive_failures.saturating_add(1);

                            // Finding 1.2: hard cap on consecutive failures.
                            // After MAX_CONSECUTIVE_FAILURES, reset the gRPC
                            // channel to force a fresh TCP connection.
                            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                                tracing::error!(
                                    target: "wallet-sync",
                                    "Sync failed {} consecutive times. \
                                     Resetting gRPC channel and backing off.",
                                    consecutive_failures,
                                );
                                crate::lightwallet_client::invalidate_lightwallet_client_pool();
                                // Reset counter to avoid permanent Error state;
                                // the backoff will be maxed out regardless.
                                consecutive_failures = MAX_CONSECUTIVE_FAILURES / 2;
                            }

                            tracing::warn!(
                                target: "wallet-sync",
                                "Lightwallet sync failed (attempt {}): {}",
                                consecutive_failures,
                                redact_sync_error(&e),
                            );

                            sync_engine.set_status(if sync_engine.unifomr_halted() {
                                LightSyncStatus::Error
                            } else {
                                LightSyncStatus::Retrying
                            });

                            let backoff_base = std::cmp::min(
                                RETRY_BASE_SECS * (1u64 << consecutive_failures.min(5)),
                                RETRY_MAX_SECS,
                            );
                            let retry_secs = jittered_sleep_secs(backoff_base);
                            idle_for_tip_or_timeout(&sync_engine, retry_secs).await;
                        }
                    }
                }
                checkpoint_wallet(&drk).await;
            })
        })
        .map_err(|e| format!("spawn darkfi-wallet-sync: {e}"))
}

pub(super) async fn checkpoint_wallet(drk: &DrkPtr) {
    let guard = drk.read().await;
    ensure_no_dangling_coin_tx(&guard).await;
    // The pragma answers with a row, which `exec_sql` reports as a failure.
    if let Err(e) = guard
        .wallet
        .query_custom("PRAGMA wal_checkpoint(TRUNCATE)", Vec::new())
        .await
    {
        tracing::warn!(target: "wallet-sync", "wal checkpoint failed: {e}");
    }
}

pub(super) async fn wait_until_stopped(engine: &SyncEngine) {
    while !engine.is_stopped() {
        sleep(1).await;
    }
}

/// Wait until someone asks for a sync now, for example with a Refresh button.
async fn wait_until_requested(engine: &SyncEngine) {
    while !engine.take_sync_request() {
        smol::Timer::after(std::time::Duration::from_millis(250)).await;
    }
}

/// Wait for a new `SubscribeBlocks` tip, for the jittered poll to elapse, or
/// for [`SyncEngine::request_sync`].
///
/// A dead stream falls back to one `GetChainTip` and the jittered sleep.
/// Sync stays correct when the subscription is absent.
pub(super) async fn idle_for_tip_or_timeout(engine: &SyncEngine, secs: u64) {
    smol::future::or(wait_until_requested(engine), idle_for_tip(engine, secs)).await;
}

async fn idle_for_tip(engine: &SyncEngine, secs: u64) {
    enum IdleWake {
        Stopped,
        Timeout,
        Tip(crate::lightwallet_client::ChainTipNotice),
        Dead(String),
    }

    let client = engine.lightwallet_client();
    let snap = engine.snapshot();
    let last_height = snap.chain_tip;
    let last_hash = snap.chain_tip_hash;
    let wait = std::time::Duration::from_secs(secs.max(1));
    let wake = smol::future::or(
        async {
            wait_until_stopped(engine).await;
            IdleWake::Stopped
        },
        async {
            match client.await_tip_change(wait, last_height, &last_hash).await {
                Ok(Some(notice)) => IdleWake::Tip(notice),
                Ok(None) => IdleWake::Timeout,
                Err(e) => IdleWake::Dead(e),
            }
        },
    )
    .await;
    match wake {
        IdleWake::Tip(notice) => {
            let _ = engine.update_chain_tip_hash(notice.height, &notice.hash);
        }
        IdleWake::Dead(e) => {
            tracing::debug!(
                target: "wallet-sync",
                "SubscribeBlocks ended ({}); falling back to GetChainTip",
                redact_sync_error(&e)
            );
            let tip_res = smol::future::or(
                async {
                    wait_until_stopped(engine).await;
                    None
                },
                async { Some(client.get_chain_tip().await) },
            )
            .await;
            match tip_res {
                None => {}
                Some(Ok(tip)) => {
                    let changed =
                        tip.height != last_height || tip.hash.as_slice() != last_hash.as_slice();
                    let _ = engine.update_chain_tip_hash(tip.height, &tip.hash);
                    if !changed {
                        sleep_or_stop(engine, secs).await;
                    }
                }
                Some(Err(_)) => sleep_or_stop(engine, secs).await,
            }
        }
        IdleWake::Stopped | IdleWake::Timeout => {}
    }
}

pub(super) async fn sleep_or_stop(engine: &SyncEngine, secs: u64) {
    let mut left = secs;
    while left > 0 && !engine.is_stopped() {
        let step = left.min(1);
        sleep(step).await;
        left -= step;
    }
}

/// Ensure lightwalletd `GetLightInfo.chain_name` matches the wallet network so
/// Android / iOS / Moonshine do not cross-talk mainnet vs testnet clue directories.
pub(super) fn ensure_chain_matches_wallet(
    chain_name: &str,
    network: darkfi_sdk::crypto::keypair::Network,
) -> Result<(), String> {
    let c = chain_name.to_ascii_lowercase();
    let ok = match network {
        darkfi_sdk::crypto::keypair::Network::Mainnet => {
            c.contains("mainnet") && !c.contains("testnet") && !c.contains("localnet")
        }
        darkfi_sdk::crypto::keypair::Network::Testnet => {
            c.contains("testnet") || c.contains("localnet")
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "lightwalletd chain_name '{chain_name}' does not match wallet network {network:?}. \
             Use the same standalone darkfi-lightwalletd network for all clients."
        ))
    }
}

/// Attempt a sync cycle through the lightwallet server.
///
/// Steps:
/// 1. Connect to lightwallet server via gRPC, get server info
/// 2. Determine sync type (OMR or trial decryption)
/// 3. Get local scan height from wallet
/// 4. If behind: fetch compact blocks and trial-decrypt
/// 5. Update sync engine state throughout
///
/// Returns Ok(()) on successful sync cycle, Err on server/connection failure.
/// Run one sync cycle, converting a panic into a cycle error so the
/// background sync thread keeps running.
pub(super) async fn run_sync_cycle_fenced(
    drk: &DrkPtr,
    sync_engine: &SyncEngine,
) -> Result<(), String> {
    use futures::FutureExt;
    match std::panic::AssertUnwindSafe(try_lightwallet_sync(drk, sync_engine))
        .catch_unwind()
        .await
    {
        Ok(result) => result,
        Err(_) => {
            tracing::error!(target: "wallet-sync", "isolated panic in sync cycle");
            Err("sync cycle panicked".to_string())
        }
    }
}

pub(super) async fn discover_reorg_rollback_height(
    client: &crate::lightwallet_client::LightwalletClient,
    sync_engine: &SyncEngine,
    current_scanned: u32,
    confirmation_threshold: u32,
) -> Result<u32, String> {
    newest_anchor_on_chain(
        &sync_engine.recent_accepted_blocks(),
        current_scanned,
        sync_engine.chain_tip(),
        current_scanned.saturating_sub(confirmation_threshold),
        async |height| client.get_block(height).await.map(|block| block.hash),
    )
    .await
}

pub(super) async fn try_lightwallet_sync(
    drk: &DrkPtr,
    sync_engine: &SyncEngine,
) -> Result<(), String> {
    {
        let guard = drk.read().await;
        ensure_no_dangling_coin_tx(&guard).await;
    }
    let client = sync_engine.lightwallet_client();

    // Network I/O without the wallet write lock so spends are not blocked for
    // the entire GetLightInfo round-trip.
    let server_info = client.get_light_info().await?;

    tracing::debug!(
        target: "wallet-sync",
        "Lightwallet server: version={}, chain={}, tip={}, omr={}, backend={}",
        server_info.server_version,
        server_info.chain_name,
        server_info.chain_tip_height,
        server_info.omr_supported,
        if server_info.backend_version.is_empty() {
            "(unknown)"
        } else {
            &server_info.backend_version
        },
    );

    let network = drk.read().await.network;
    ensure_chain_matches_wallet(&server_info.chain_name, network)?;
    sync_engine.ensure_server_chain_identity(&server_info.chain_name)?;

    if std::env::var("E2E_FORCE_TRIAL").ok().as_deref() == Some("1") {
        sync_engine.force_local_trial();
    } else {
        sync_engine.set_omr_available(server_info.omr_supported);
    }
    if server_info.proto_version_mismatch {
        sync_engine.set_proto_version_mismatch(true);
        return Err(format!(
            "lightwalletd proto {} does not match this wallet ({}); \
             update the server or the app before syncing",
            server_info.proto_version,
            crate::lightwallet_client::CLIENT_PROTO_VERSION
        ));
    }
    sync_engine.set_proto_version_mismatch(false);
    crate::dao_compact::ensure_dao_vote_commitments_supported(&server_info)?;

    // The hashes the wallet saved, so a reorg from before this start is seen.
    {
        let wallet = drk.read().await;
        let (scanned, _) = wallet.get_last_scanned_block().map_err(|e| e.to_string())?;
        sync_engine.restore_accepted_blocks(load_block_anchors(&wallet, scanned));
        sync_engine.set_scanned_height(scanned);
    }

    // Hash check must see the previous tip height. set_chain_tip() first makes
    // every new block look like a same-height hash change.
    if !server_info.best_block_hash.is_empty() {
        let reorg = sync_engine
            .update_chain_tip_hash(server_info.chain_tip_height, &server_info.best_block_hash);
        if reorg {
            tracing::warn!(
                target: "wallet-sync",
                "Potential chain reorg detected at height {}. \
                 Will re-scan from last confirmed height.",
                server_info.chain_tip_height,
            );
        }
    } else if server_info.chain_tip_height > 0 {
        sync_engine.set_chain_tip(server_info.chain_tip_height);
    }

    sync_engine.note_server_tip_age(server_info.tip_fetched_unix);
    let backend_syncing = sync_engine.is_backend_catching_up(server_info.chain_tip_height);
    if backend_syncing {
        tracing::info!(
            target: "wallet-sync",
            "Backend (darkfid) appears to be catching up (rapid tip advance). \
             UnifOMR failures during catch-up do not count.",
        );
    }

    if sync_engine.unifomr_v4_enabled() && !sync_engine.needs_reorg_recovery() {
        let anchors = sync_engine.recent_accepted_blocks();
        if unifomr_chain_was_replaced(&client, &anchors, sync_engine.chain_tip()).await? {
            tracing::warn!(target: "wallet-sync", "the chain below the scanned height was replaced");
            sync_engine.flag_reorg();
        }
    }

    // A chain that was restarted while the app was closed is shorter than what
    // the wallet has read, so no window is ever fetched that could show it.
    if sync_engine.server_is_behind_wallet()
        && !sync_engine.unifomr_v4_enabled()
        && !sync_engine.needs_reorg_recovery()
    {
        let anchors = sync_engine.recent_accepted_blocks();
        if newest_shared_anchor_differs(&anchors, sync_engine.chain_tip(), async |height| {
            client.get_block(height).await.map(|block| block.hash)
        })
        .await?
        {
            tracing::warn!(target: "wallet-sync", "the chain below the scanned height was replaced");
            sync_engine.flag_reorg();
        }
    }

    // Discover exact fork height outside drk.write().await so RPCs never stall readers.
    let mut reorg_plan: Option<(u32, u32)> = None;
    let rescan = sync_engine.rescan_requested() || rescan_pending(&*drk.read().await)?;
    if rescan {
        let (scanned, _) = drk
            .read()
            .await
            .get_last_scanned_block()
            .map_err(|e| e.to_string())?;
        reorg_plan = Some((scanned, 0));
    } else if sync_engine.needs_reorg_recovery() {
        let (current_scanned, network) = {
            let drk_guard = drk.read().await;
            let (scanned, _) = drk_guard
                .get_last_scanned_block()
                .map_err(|e| e.to_string())?;
            (scanned, drk_guard.network)
        };
        let confirmation_threshold: u32 = match network {
            darkfi_sdk::crypto::keypair::Network::Mainnet => 11,
            darkfi_sdk::crypto::keypair::Network::Testnet => 6,
        };
        let rollback_height = discover_reorg_rollback_height(
            &client,
            sync_engine,
            current_scanned,
            confirmation_threshold,
        )
        .await?;
        reorg_plan = Some((current_scanned, rollback_height));
    }

    // Write lock covers reorg SQL only. Sync fetches run without it and
    // take the lock again for Merkle appends, coin inserts, and cursor flushes.
    let mut pending_reorg: Option<crate::ReorgEvent> = None;
    if let Some((current_scanned, rollback_height)) = reorg_plan {
        let drk_guard = drk.write().await;

        tracing::warn!(
            target: "wallet-sync",
            "Executing {}: rolling back from {} to {}",
            if rescan { "rescan" } else { "reorg recovery" }, current_scanned, rollback_height,
        );

        let blocks_invalidated = current_scanned.saturating_sub(rollback_height);

        // Rewind wallet DB/Merkle/history FIRST; only clear reorg_detected and
        // update SyncEngine cursor after DB rewind succeeds.
        // A chain that was replaced as well does not hold the sends of the old one.
        let txs_affected = if rescan && !sync_engine.needs_reorg_recovery() {
            reset_for_rescan(&drk_guard, &client).await?
        } else {
            rewind_wallet_after_reorg(&drk_guard, Some(&client), rollback_height).await?
        };
        sync_engine.rewind_to_height(rollback_height);
        omr_state::clear_overflow(&drk_guard)?;
        if rescan {
            set_rescan_pending(&drk_guard, false)?;
            sync_engine.finish_rescan_request();
        }

        tracing::info!(
            target: "wallet-sync",
            "Rollback complete. Wallet will re-scan from height {} ({} txs affected).",
            rollback_height,
            txs_affected,
        );

        // Collect the event; fire the callback after dropping `drk_guard`
        // so Kotlin `onReorg` can re-enter `confirmed_balance` / `list_transactions`.
        // A rescan was asked for, so there is no reorg to report.
        pending_reorg = (!rescan).then(|| crate::ReorgEvent {
            detected_at_height: current_scanned,
            rewound_to: rollback_height,
            blocks_invalidated,
            txs_affected,
            summary_message: if txs_affected > 0 {
                format!(
                "Chain reorganization detected at height {}. Rewound to {} — {} blocks and {} transactions affected.",
                current_scanned, rollback_height, blocks_invalidated, txs_affected
            )
            } else {
                format!(
                "Chain reorganization detected at height {}. Rewound to {} — {} blocks invalidated.",
                current_scanned, rollback_height, blocks_invalidated
            )
            },
        });
    }

    // Step 2: Determine best sync type
    let sync_type = sync_engine.choose_sync_type();
    tracing::info!(
        target: "wallet-sync",
        "Selected sync path: {sync_type:?}"
    );

    // One-time upgrade migration: purge pre-0.4.13 unverified DAO votes before
    // a scan so nullifier dedup cannot mask tampered or unverified rows.
    // Idle cycles never scan, so a halted UnifOMR wallet must not purge votes
    // or mark the migration done until a later non-Idle cycle.
    if sync_type != LightSyncType::Idle {
        let wallet = drk.write().await;
        crate::dao_compact::migrate_unverified_dao_votes(&wallet).await?;
    }

    let sync_result = match sync_type {
        LightSyncType::Omr => match unifomr_v4::sync_unifomr_v4(drk, sync_engine, &client).await {
            Ok(()) => {
                sync_engine.record_omr_success();
                Ok(())
            }
            Err(e) => {
                tracing::warn!(
                    target: "wallet-sync",
                    "UnifOMR sync failed ({:?}): {}",
                    e.kind,
                    redact_sync_error(&e.message),
                );
                // A backend that is catching up answers with errors of its own.
                if unifomr_v4::counts_as_failure(&e) && !backend_syncing {
                    sync_engine.record_omr_failure(&redact_sync_error(&e.message));
                }
                Err(e.message)
            }
        },
        LightSyncType::TrialDecryption => {
            sync_engine.set_status(LightSyncStatus::Syncing);
            try_trial_decryption_sync(drk, sync_engine, &client).await
        }
        LightSyncType::Idle => Ok(()),
    };

    if sync_result.is_ok() {
        publish_scan_status(sync_engine);
    }

    let tip = sync_engine.chain_tip();
    if sync_result.is_ok()
        && sync_type != LightSyncType::Idle
        && !backend_syncing
        && !sync_engine.needs_reorg_recovery()
        // Against a server that is behind the wallet, old blocks would count as the wait.
        && sync_engine.scanned_height() == tip
    {
        let on_server = async |hash: [u8; 32]| Ok(client.get_transaction(&hash).await?.is_some());
        if let Err(e) = reservations::release_lost_sends(drk, tip, on_server).await {
            tracing::warn!(
                target: "wallet-sync",
                "coins of lost sends not released: {}",
                redact_sync_error(&e)
            );
        }
    }

    // If sync succeeded and the tree and cursor are at the tip, warm ZkAS proving keys.
    if sync_result.is_ok() && sync_engine.status() == LightSyncStatus::Synced {
        let money_id = darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string();
        let _ = crate::zkas_cache::warm_zkas_cache(&client, &[&money_id]).await;
    }

    if let Some(event) = pending_reorg {
        let callback = sync_engine
            .reorg_callback
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(callback) = callback {
            callback.on_reorg(event);
        }
    }

    sync_result
}
