//! Lightwallet sync engine for mobile clients.
//!
//! This module provides the client-side sync logic that talks to a
//! `darkfi-lightwalletd` gRPC server instead of connecting directly
//! to a `darkfid` full node.
//!
//! ## Sync modes
//!
//! 1. **Trial decryption** — production default. Padded compact-output ranges
//!    are decrypted locally. The server does not learn which notes matched.
//!
//! 2. **UnifOMR v4** — experimental opt-in. The server finds the payments
//!    whose clue matches, without learning which ones. It needs a lightwalletd
//!    with `unifomr-v4`. When that fails, sync stops with a reason
//!    ([`OmrHalt`]); it never continues with trial decryption on its own.
//!
//! The sync engine uses trial decryption unless `unifomr_v4_enabled` is set.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::clue_keys::ClueKeyStatus;

static UNIFOMR_V4: AtomicBool = AtomicBool::new(false);

/// True only while the open wallet has UnifOMR v4 turned on.
pub fn unifomr_v4_enabled() -> bool {
    UNIFOMR_V4.load(Ordering::Relaxed)
}

/// The current sync status, exposed to the mobile UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LightSyncStatus {
    /// Not connected to lightwallet server
    Disconnected,
    /// Establishing connection
    Connecting,
    /// Actively downloading and processing blocks
    Syncing,
    /// Notes may update while the Money tree or scan cursor is still behind
    /// the tip. Send stays disabled until [`Self::Synced`].
    Scanning,
    /// Tree includes genesis (snapshot or replay) and the scan cursor is at the tip.
    /// Not set when only the UnifOMR match set has been decrypted.
    Synced,
    /// Retrying after a transient failure
    Retrying,
    /// Sync stopped and waits for the user, see [`LightSyncState::omr_halt`]
    Error,
}

impl fmt::Display for LightSyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnected => write!(f, "Disconnected"),
            Self::Connecting => write!(f, "Connecting"),
            Self::Syncing => write!(f, "Syncing"),
            Self::Scanning => write!(f, "Scanning"),
            Self::Synced => write!(f, "Synced"),
            Self::Retrying => write!(f, "Retrying"),
            Self::Error => write!(f, "Error"),
        }
    }
}

/// The method being used for note discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LightSyncType {
    /// OMR-based filtering (server-side FHE detection)
    Omr,
    /// Standard trial decryption of all compact blocks
    TrialDecryption,
    /// Not actively syncing
    Idle,
}

impl fmt::Display for LightSyncType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Omr => write!(f, "OMR"),
            Self::TrialDecryption => write!(f, "Trial decryption"),
            Self::Idle => write!(f, "Idle"),
        }
    }
}

/// Why UnifOMR sync stopped. The user decides what happens next: switch to
/// trial decryption, or choose another server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmrHalt {
    /// The server does not offer UnifOMR v4.
    ServerUnsupported,
    /// Too many failures in a row, with the last one.
    Failures(String),
    /// One window holds more payments than a request returns. The wallet has
    /// everything below this block.
    Overflow(u32),
}

impl OmrHalt {
    pub fn message(&self) -> String {
        match self {
            Self::ServerUnsupported => "This server does not offer UnifOMR v4. Choose another \
                 server, or turn UnifOMR off to sync with trial decryption."
                .to_string(),
            Self::Failures(last) => format!(
                "UnifOMR sync stopped after repeated failures ({last}). Choose another server, \
                 or turn UnifOMR off to sync with trial decryption."
            ),
            Self::Overflow(height) => format!(
                "UnifOMR sync stopped before block {height}: more payments arrived there than one \
                 request can return. Turn UnifOMR off to read them with trial decryption."
            ),
        }
    }
}

/// Full sync state snapshot exposed to mobile UIs.
#[derive(Debug, Clone)]
pub struct LightSyncState {
    pub status: LightSyncStatus,
    pub sync_type: LightSyncType,
    pub scanned_height: u32,
    pub chain_tip: u32,
    /// Human-readable status message for the UI
    pub status_message: String,
    /// Human-readable sync type label for the UI
    pub sync_type_message: String,
    /// Whether OMR is available on the server
    pub omr_available: bool,
    /// Number of consecutive OMR failures (resets on success)
    pub omr_failure_count: u32,
    /// Best-known chain tip hash from the last GetLightInfo response (finding 5.3).
    /// Used to detect silent reorgs where the tip height stays the same
    /// but the hash changes.
    pub chain_tip_hash: Vec<u8>,
    /// True when an OMR downgrade was detected this session (security audit R-S2).
    /// UI should surface a warning banner when this is set.
    pub omr_downgrade_warning: bool,
    /// Count of OMR→non-OMR transitions this session (security audit R-S2).
    /// If >3, the server may be adversarially toggling OMR.
    pub omr_downgrade_count: u32,
    /// True when a chain reorg was detected and the wallet needs a re-scan
    /// (security audit R1). The UI should prompt the user or auto-trigger rescan.
    pub reorg_detected: bool,
    /// Set while UnifOMR sync has stopped.
    pub omr_halt: Option<OmrHalt>,
    /// Whether senders can find this wallet's clue keys on the server.
    pub clue_key_status: ClueKeyStatus,
    /// Whether server proto version is incompatible with client.
    pub proto_version_mismatch: bool,
    /// Height that pipeline has prefetched ahead to.
    pub pipeline_ahead: u32,
    /// Height that pipeline is currently applying.
    pub pipeline_applying: u32,
    /// Served tip was last refreshed from darkfid more than two minutes ago.
    pub server_tip_stale: bool,
    /// Whether the user turned UnifOMR v4 on.
    pub unifomr_v4_enabled: bool,
}

impl Default for LightSyncState {
    fn default() -> Self {
        Self {
            status: LightSyncStatus::Disconnected,
            sync_type: LightSyncType::Idle,
            scanned_height: 0,
            chain_tip: 0,
            // These must match what refresh_messages() would produce
            // for the default status/sync_type values above.
            status_message: "Server unreachable".to_string(),
            sync_type_message: "Idle".to_string(),
            omr_available: false,
            omr_failure_count: 0,
            chain_tip_hash: Vec::new(),
            omr_downgrade_warning: false,
            omr_downgrade_count: 0,
            reorg_detected: false,
            omr_halt: None,
            clue_key_status: ClueKeyStatus::Unknown,
            proto_version_mismatch: false,
            pipeline_ahead: 0,
            pipeline_applying: 0,
            server_tip_stale: false,
            unifomr_v4_enabled: false,
        }
    }
}

impl LightSyncState {
    /// Update the human-readable messages from the current state.
    pub fn refresh_messages(&mut self) {
        self.status_message = match &self.status {
            LightSyncStatus::Disconnected => "Server unreachable".to_string(),
            LightSyncStatus::Connecting => "Connecting to lightwallet server…".to_string(),
            LightSyncStatus::Syncing => {
                if self.chain_tip > 0 {
                    format!(
                        "Syncing block {} of {}",
                        self.scanned_height, self.chain_tip
                    )
                } else {
                    "Syncing…".to_string()
                }
            }
            LightSyncStatus::Scanning => {
                if self.chain_tip > 0 && self.scanned_height > self.chain_tip {
                    format!(
                        "This server is at block {}, but your wallet is at block {}. The server \
                         may be catching up, or its chain was restarted. Wait, choose another \
                         server, or use Rescan.",
                        self.chain_tip, self.scanned_height
                    )
                } else if self.chain_tip > 0 {
                    format!(
                        "Scanning block {} of {} — send disabled until synced",
                        self.scanned_height, self.chain_tip
                    )
                } else {
                    "Scanning — send disabled until synced".to_string()
                }
            }
            LightSyncStatus::Synced => {
                if self.server_tip_stale {
                    format!(
                        "Synced · Block {} — lightwalletd has not reached darkfid recently",
                        self.chain_tip
                    )
                } else {
                    format!("Synced · Block {}", self.chain_tip)
                }
            }
            LightSyncStatus::Retrying => "Connection lost, retrying…".to_string(),
            LightSyncStatus::Error => match &self.omr_halt {
                Some(halt) => halt.message(),
                None => "Sync error".to_string(),
            },
        };

        self.sync_type_message = match &self.sync_type {
            LightSyncType::Omr => "OMR".to_string(),
            LightSyncType::TrialDecryption => "Trial decryption".to_string(),
            LightSyncType::Idle => "Idle".to_string(),
        };
    }
}

/// Thread-safe sync state container.
pub struct SyncEngine {
    state: Arc<Mutex<LightSyncState>>,
    /// Lightwallet server endpoint (e.g. "https://lightwalletd.dark.fi:9067")
    server_endpoint: String,
    /// Accepted lightwalletd leaf-cert SHA-256 pins (current + rotation).
    tls_pins: Vec<[u8; 32]>,
    /// The user turned UnifOMR v4 on. Off by default, like in the mobile apps.
    unifomr_v4: AtomicBool,
    /// Previous chain tip seen by the sync loop (finding 5.6).
    /// Used together with `last_tip_update` to detect rapid tip advancement.
    prev_chain_tip: std::sync::atomic::AtomicU32,
    /// Epoch-seconds of the last chain tip update (finding 5.6).
    last_tip_update: std::sync::atomic::AtomicU64,
    /// Optional callback for chain reorg events — fires to notify mobile UI.
    pub reorg_callback: std::sync::Mutex<Option<std::sync::Arc<dyn crate::ReorgEventCallback>>>,
    /// Wallet birthday height (never trial-decrypt below this).
    birthday_height: std::sync::atomic::AtomicU32,
    /// Blocks accepted by sync (height, 32-byte hash), ascending, for reorg
    /// detection and exact fork discovery. See [`retain_block_anchors`].
    accepted_blocks: std::sync::Mutex<Vec<(u32, [u8; 32])>>,
    /// Last verified lightwalletd `chain_name` (S3). Survives in-process until reset.
    verified_chain_name: std::sync::Mutex<Option<String>>,
    /// App cache dir for persisting `lwd_chain_identity`.
    data_dir: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// Set when the owning wallet handle is closing. The background sync
    /// thread must observe this and drop `Drk` before a new session opens
    /// the same Fjall cache.
    stop: std::sync::atomic::AtomicBool,
    /// Set by [`Self::request_sync`] to end the pause between two cycles.
    sync_requested: std::sync::atomic::AtomicBool,
    /// Set by [`Self::request_rescan`]. The sync loop does the rewind itself:
    /// done from another thread, a scan that is still running would write its
    /// old position back and the rescan would silently not happen.
    rescan_requested: std::sync::atomic::AtomicBool,
}

/// Threshold: a tip advance of >100 blocks between two GetLightInfo calls
/// indicates the backend (darkfid) is still catching up.
const BACKEND_CATCHUP_THRESHOLD: u32 = 100;

/// Blocks a server may be behind the wallet before it is worth telling.
const SERVER_LAG_TOLERANCE: u32 = 20;

/// UnifOMR sync stops after this many failures. Each failed answer could tell
/// a dishonest server a little about the wallet, so it does not go on forever.
const MAX_OMR_FAILURES: u32 = 5;

/// Accepted blocks kept without gaps, so a short reorg is rolled back exactly.
const RECENT_BLOCK_ANCHORS: usize = 32;

/// Heights kept for longer, so a deep reorg does not have to go back to the
/// start. lightwalletd keeps a Merkle snapshot at the same heights.
pub(crate) const BLOCK_ANCHOR_STRIDE: u32 = 1024;

/// Cap on all kept anchors.
const MAX_BLOCK_ANCHORS: usize = 128;

/// Drop the anchors that are neither recent nor on [`BLOCK_ANCHOR_STRIDE`].
/// `blocks` is ascending by height.
fn retain_block_anchors(blocks: &mut Vec<(u32, [u8; 32])>) {
    let recent = blocks.len().saturating_sub(RECENT_BLOCK_ANCHORS);
    let mut index = 0;
    blocks.retain(|(height, _)| {
        let keep = index >= recent || height % BLOCK_ANCHOR_STRIDE == 0;
        index += 1;
        keep
    });
    let excess = blocks.len().saturating_sub(MAX_BLOCK_ANCHORS);
    blocks.drain(..excess);
}

impl SyncEngine {
    /// Create a new sync engine targeting the given lightwallet server.
    pub fn new(server_endpoint: String) -> Self {
        Self::with_tls_pin(server_endpoint, None)
    }

    /// Create a sync engine with an optional TLS certificate pin (S8).
    pub fn with_tls_pin(server_endpoint: String, tls_pin_sha256: Option<[u8; 32]>) -> Self {
        Self::with_tls_pins(server_endpoint, tls_pin_sha256.into_iter().collect())
    }

    pub fn with_tls_pins(server_endpoint: String, tls_pins: Vec<[u8; 32]>) -> Self {
        Self {
            state: Arc::new(Mutex::new(LightSyncState::default())),
            server_endpoint,
            tls_pins,
            unifomr_v4: AtomicBool::new(false),
            prev_chain_tip: std::sync::atomic::AtomicU32::new(0),
            last_tip_update: std::sync::atomic::AtomicU64::new(0),
            reorg_callback: std::sync::Mutex::new(None),
            birthday_height: std::sync::atomic::AtomicU32::new(0),
            accepted_blocks: std::sync::Mutex::new(Vec::new()),
            verified_chain_name: std::sync::Mutex::new(None),
            data_dir: std::sync::Mutex::new(None),
            stop: std::sync::atomic::AtomicBool::new(false),
            sync_requested: std::sync::atomic::AtomicBool::new(false),
            rescan_requested: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Ask the background sync thread to exit and drop its `Drk` clone.
    pub fn request_stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Start the next sync cycle now instead of after the poll or retry pause.
    /// During a running cycle, one more follows it.
    pub fn request_sync(&self) {
        self.sync_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Scan the chain again from the wallet birthday, starting with the next cycle.
    pub fn request_rescan(&self) {
        self.rescan_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.request_sync();
    }

    pub(crate) fn rescan_requested(&self) -> bool {
        self.rescan_requested
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn finish_rescan_request(&self) {
        self.rescan_requested
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the wallet has read further than this server's chain goes. The
    /// server is still catching up, or its chain was restarted. A few blocks
    /// are the normal difference between two servers.
    pub fn server_is_behind_wallet(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.chain_tip > 0
            && state.scanned_height > state.chain_tip.saturating_add(SERVER_LAG_TOLERANCE)
    }

    pub(crate) fn take_sync_request(&self) -> bool {
        self.sync_requested
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Get the wallet birthday height.
    pub fn birthday_height(&self) -> u32 {
        self.birthday_height
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set the wallet birthday height.
    pub fn set_birthday_height(&self, height: u32) {
        self.birthday_height
            .store(height, std::sync::atomic::Ordering::Relaxed);
    }

    /// Persist chain identity next to compact-block cache.
    pub fn set_data_dir(&self, dir: std::path::PathBuf) {
        *self.data_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir);
        self.load_chain_identity_from_disk();
    }

    fn identity_path(dir: &std::path::Path) -> std::path::PathBuf {
        dir.join("lwd_chain_identity")
    }

    fn load_chain_identity_from_disk(&self) {
        let dir = self
            .data_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(dir) = dir else {
            return;
        };
        let path = Self::identity_path(&dir);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let name = raw.trim().to_ascii_lowercase();
            if !name.is_empty() {
                *self
                    .verified_chain_name
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(name);
            }
        }
    }

    fn persist_chain_identity(&self, name: &str) {
        let dir = self
            .data_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(dir) = dir else {
            return;
        };
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(Self::identity_path(&dir), name.as_bytes());
    }

    fn clear_chain_identity_file(&self) {
        let dir = self
            .data_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(dir) = dir else {
            return;
        };
        let _ = std::fs::remove_file(Self::identity_path(&dir));
    }

    /// S3: first successful GetLightInfo stores `chain_name`; later calls must match.
    /// `reset_for_server_switch` clears the stored identity so a new server can be adopted.
    pub fn ensure_server_chain_identity(&self, chain_name: &str) -> Result<(), String> {
        let normalized = chain_name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err("lightwalletd chain_name is empty".into());
        }
        let mut guard = self
            .verified_chain_name
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            None => {
                *guard = Some(normalized.clone());
                drop(guard);
                self.persist_chain_identity(&normalized);
                Ok(())
            }
            Some(prev) if prev == &normalized => Ok(()),
            Some(prev) => Err(format!(
                "lightwalletd chain_name '{chain_name}' does not match previously verified \
                 chain '{prev}'. Reset sync before switching servers."
            )),
        }
    }

    pub fn last_accepted_block(&self) -> Option<(u32, [u8; 32])> {
        self.recent_accepted_blocks().last().copied()
    }

    pub fn recent_accepted_blocks(&self) -> Vec<(u32, [u8; 32])> {
        self.accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replace the accepted blocks with the ones the wallet saved, so a reorg
    /// that happened while the app was closed is still found.
    pub(crate) fn restore_accepted_blocks(&self, mut blocks: Vec<(u32, [u8; 32])>) {
        blocks.sort_by_key(|(height, _)| *height);
        blocks.dedup_by_key(|(height, _)| *height);
        *self
            .accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = blocks;
    }

    pub fn record_accepted_block(&self, height: u32, hash: &[u8]) {
        let Ok(hash) = <[u8; 32]>::try_from(hash) else {
            return;
        };
        let mut blocks = self
            .accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        blocks.retain(|(existing, _)| *existing < height);
        blocks.push((height, hash));
        retain_block_anchors(&mut blocks);
    }

    /// Add a block that lies below the newest accepted one.
    pub(crate) fn insert_accepted_block(&self, height: u32, hash: &[u8]) {
        let Ok(hash) = <[u8; 32]>::try_from(hash) else {
            return;
        };
        let mut blocks = self
            .accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Err(index) = blocks.binary_search_by_key(&height, |(existing, _)| *existing) {
            blocks.insert(index, (height, hash));
            retain_block_anchors(&mut blocks);
        }
    }

    /// Forget accepted blocks above `height`. The ones below stay: they are
    /// what a later check compares the chain with.
    pub fn forget_accepted_blocks_above(&self, height: u32) {
        self.accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(existing, _)| *existing <= height);
    }

    /// Have the next sync cycle roll back to the last block still on the chain.
    pub(crate) fn flag_reorg(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reorg_detected = true;
    }

    pub fn clear_last_accepted_block(&self) {
        self.accepted_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Record pipeline prefetch / apply heights for UI / tracing.
    pub fn set_pipeline_progress(&self, applying: u32, ahead: u32) {
        if let Ok(mut state) = self.state.lock() {
            state.pipeline_applying = applying;
            state.pipeline_ahead = ahead;
        }
    }

    /// Whether the user turned UnifOMR v4 on. Sync then never falls back to
    /// trial decryption.
    pub fn unifomr_v4_enabled(&self) -> bool {
        self.unifomr_v4.load(Ordering::Relaxed)
    }

    /// UnifOMR sync has stopped until the user, or a change on the server,
    /// gives it a new start.
    pub fn unifomr_halted(&self) -> bool {
        self.unifomr_v4_enabled() && self.lock_state().omr_halt.is_some()
    }

    /// Choose UnifOMR v4 or trial decryption. A change starts with a clean
    /// failure count, right away.
    pub fn set_unifomr_v4_enabled(&self, enabled: bool) {
        UNIFOMR_V4.store(enabled, Ordering::Relaxed);
        if self.unifomr_v4.swap(enabled, Ordering::Relaxed) == enabled {
            return;
        }
        let mut state = self.lock_state();
        state.omr_failure_count = 0;
        state.omr_halt = None;
        state.clue_key_status = ClueKeyStatus::Unknown;
        state.sync_type = LightSyncType::Idle;
        if state.status == LightSyncStatus::Error {
            state.status = LightSyncStatus::Connecting;
        }
        state.refresh_messages();
        drop(state);
        self.request_sync();
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, LightSyncState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stop before the block that overflowed, or go on after it was read.
    pub(crate) fn set_omr_overflow(&self, height: Option<u32>) {
        let mut state = self.lock_state();
        match height {
            Some(height) => {
                state.omr_halt = Some(OmrHalt::Overflow(height));
                state.status = LightSyncStatus::Error;
            }
            None if matches!(state.omr_halt, Some(OmrHalt::Overflow(_))) => state.omr_halt = None,
            None => return,
        }
        state.refresh_messages();
    }

    pub(crate) fn set_clue_key_status(&self, status: ClueKeyStatus) {
        self.lock_state().clue_key_status = status;
    }

    /// Local override used by `E2E_FORCE_TRIAL`. This is not a server
    /// advertisement, so it must not increment the downgrade counter.
    pub fn force_local_trial(&self) {
        self.set_unifomr_v4_enabled(false);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.omr_available = false;
        if state.sync_type == LightSyncType::Omr || state.sync_type == LightSyncType::Idle {
            state.sync_type = LightSyncType::TrialDecryption;
        }
        state.refresh_messages();
    }

    /// Get a snapshot of the current sync state.
    pub fn snapshot(&self) -> LightSyncState {
        let mut snap = self.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        snap.unifomr_v4_enabled = self.unifomr_v4_enabled();
        snap
    }

    /// Update sync status.
    pub fn set_status(&self, status: LightSyncStatus) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.status = status;
        state.refresh_messages();
    }

    /// Update sync type.
    pub fn set_sync_type(&self, sync_type: LightSyncType) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.sync_type = sync_type;
        state.refresh_messages();
    }

    /// Say in more detail what the sync is doing, until the next status change.
    pub fn set_status_message(&self, msg: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.status_message = msg.to_string();
    }

    /// Get current sync status.
    pub fn status(&self) -> LightSyncStatus {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    /// Update scanned height.
    pub fn set_scanned_height(&self, height: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.scanned_height = height;
        state.refresh_messages();
    }

    /// Update chain tip.
    pub fn set_chain_tip(&self, tip: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.chain_tip = tip;
        state.refresh_messages();
    }

    /// Record how old the server's last successful darkfid tip poll is.
    ///
    /// `0` means the server did not report a time. A gap over two minutes
    /// marks the served tip stale so a Synced status is not shown as current.
    pub fn note_server_tip_age(&self, fetched_unix: u64) {
        const STALE_AFTER_SECS: u64 = 120;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let age = now.saturating_sub(fetched_unix);
        let stale = fetched_unix != 0 && age > STALE_AFTER_SECS;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.server_tip_stale == stale {
            return;
        }
        state.server_tip_stale = stale;
        state.refresh_messages();
        drop(state);
        if stale {
            tracing::warn!(
                target: "wallet-sync",
                "lightwalletd tip last reached darkfid {age}s ago; served tip may be frozen"
            );
        }
    }

    /// Update whether there is a protocol version mismatch with the server.
    pub fn set_proto_version_mismatch(&self, mismatch: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.proto_version_mismatch = mismatch;
        }
    }

    /// Get current chain tip height.
    pub fn chain_tip(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chain_tip
    }

    /// Get the last locally scanned height.
    pub fn scanned_height(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scanned_height
    }

    /// Whether the wallet is still behind the chain tip (more blocks to scan).
    pub fn is_behind_tip(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.chain_tip > 0 && state.scanned_height < state.chain_tip
    }

    /// Update the chain tip hash from the latest GetLightInfo response (finding 5.3).
    ///
    /// Returns `true` if a potential reorg is detected. Detection triggers:
    /// 1. Same height, different hash (silent reorg)
    /// 2. Tip regression: new height < previous height (chain rolled back)
    ///
    /// Security audit R1: on reorg detection, sets `reorg_detected` flag
    /// so the sync loop can call `rewind_to_height()` to roll back state.
    pub fn update_chain_tip_hash(&self, height: u32, hash: &[u8]) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        let prev_height = state.chain_tip;

        // Detect reorg case 1: same height, different hash
        let same_height_reorg = !state.chain_tip_hash.is_empty()
            && prev_height == height
            && state.chain_tip_hash != hash;

        // Detect reorg case 2: tip regression (new tip < previous tip)
        // This catches reorgs where the chain temporarily shortens.
        let tip_regression =
            prev_height > 0 && height < prev_height && !state.chain_tip_hash.is_empty();

        // Detect reorg case 3: server tip matches a previously accepted height
        // with a different block hash.
        let accepted_mismatch = !hash.is_empty()
            && self
                .recent_accepted_blocks()
                .iter()
                .any(|(ah, ahash)| *ah == height && ahash.as_slice() != hash);

        let reorg_detected = same_height_reorg || tip_regression || accepted_mismatch;

        if reorg_detected {
            if tip_regression {
                tracing::warn!(
                    target: "sync-engine",
                    "Chain tip regressed from {} to {} — reorg detected",
                    prev_height, height,
                );
            } else {
                tracing::warn!(
                    target: "sync-engine",
                    "Tip hash changed at height {} — possible reorg or chain reorganization",
                    height,
                );
            }
            state.reorg_detected = true;
        }

        state.chain_tip = height;
        state.chain_tip_hash = hash.to_vec();
        state.refresh_messages();
        reorg_detected
    }

    /// Detect if the backend (darkfid) is still catching up (finding 5.6).
    ///
    /// When the backend is syncing after a restart, the tip advances rapidly.
    /// This should NOT trigger OMR failure counting — it's
    /// normal catch-up behavior, not an error.
    ///
    /// Returns `true` if the tip advanced by more than `BACKEND_CATCHUP_THRESHOLD`
    /// blocks since the last call.
    pub fn is_backend_catching_up(&self, new_tip: u32) -> bool {
        use std::sync::atomic::Ordering;

        let prev = self.prev_chain_tip.swap(new_tip, Ordering::Relaxed);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev_time = self.last_tip_update.swap(now_secs, Ordering::Relaxed);

        if prev == 0 {
            return false;
        }

        let delta = new_tip.saturating_sub(prev);
        let elapsed = now_secs.saturating_sub(prev_time);

        // Rapid advance: >100 blocks in <5 minutes
        delta > BACKEND_CATCHUP_THRESHOLD && elapsed < 300
    }

    /// Count a UnifOMR failure, and stop after [`MAX_OMR_FAILURES`] of them.
    /// `error` is shown to the user, so it must be redacted.
    pub fn record_omr_failure(&self, error: &str) {
        let mut state = self.lock_state();
        state.omr_failure_count += 1;
        if state.omr_failure_count >= MAX_OMR_FAILURES {
            state.omr_halt = Some(OmrHalt::Failures(error.to_string()));
            state.status = LightSyncStatus::Error;
            state.sync_type = LightSyncType::Idle;
        }
        state.refresh_messages();
    }

    /// Record an OMR success.
    ///
    /// Security audit fix: uses windowed failure rate instead of full reset.
    /// Halves the failure count on success instead of zeroing it, so that
    /// intermittent successes from a malicious server can't prevent the
    /// counter from ever reaching the threshold.
    pub fn record_omr_success(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Windowed decay: halve instead of zero to prevent gaming.
        // A consistently healthy server will still converge to 0 quickly
        // (e.g., 4 → 2 → 1 → 0 over 3 successes).
        state.omr_failure_count /= 2;
        state.omr_available = true;
        state.refresh_messages();
    }

    /// Set OMR availability based on server info response.
    ///
    /// Security audit R-S2: tracks downgrade events per session and sets
    /// `omr_downgrade_warning` for UI surfacing.
    pub fn set_omr_available(&self, available: bool) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.omr_available && !available {
            state.omr_downgrade_count += 1;
            state.omr_downgrade_warning = true;
            tracing::warn!(
                target: "sync-engine",
                "SECURITY WARNING: Server suddenly reported OMR is not available! \
                 Potential downgrade attack detected (session count: {})",
                state.omr_downgrade_count,
            );
            if state.omr_downgrade_count > 3 {
                tracing::error!(
                    target: "sync-engine",
                    "CRITICAL: OMR toggled off {} times this session — \
                     server may be adversarially toggling OMR availability",
                    state.omr_downgrade_count,
                );
            }
        }
        state.omr_available = available;
        if self.unifomr_v4_enabled() {
            let failed = matches!(state.omr_halt, Some(OmrHalt::Failures(_)));
            if !available && !failed {
                state.omr_halt = Some(OmrHalt::ServerUnsupported);
                state.status = LightSyncStatus::Error;
                state.sync_type = LightSyncType::Idle;
            } else if state.omr_halt == Some(OmrHalt::ServerUnsupported) {
                state.omr_halt = None;
            }
        }
        state.refresh_messages();
    }

    /// The way to sync in this cycle: the one the user chose, or none at all
    /// while UnifOMR has stopped. An overflow does not end it here, because the
    /// driver finds out itself whether the wallet has moved past that block.
    pub fn choose_sync_type(&self) -> LightSyncType {
        let mut state = self.lock_state();
        state.sync_type = if !self.unifomr_v4_enabled() {
            LightSyncType::TrialDecryption
        } else {
            match state.omr_halt {
                None | Some(OmrHalt::Overflow(_)) if state.omr_available => LightSyncType::Omr,
                _ => LightSyncType::Idle,
            }
        };
        state.refresh_messages();
        state.sync_type.clone()
    }

    /// Get the server endpoint as a string reference.
    pub fn endpoint(&self) -> &str {
        &self.server_endpoint
    }

    /// Get the server URL (owned) for client construction.
    pub fn server_url(&self) -> String {
        self.server_endpoint.clone()
    }

    /// Optional TLS pin for lightwalletd connections (S8).
    pub fn tls_pin(&self) -> Option<[u8; 32]> {
        self.tls_pins.first().copied()
    }

    pub fn tls_pins(&self) -> Vec<[u8; 32]> {
        self.tls_pins.clone()
    }

    /// Build a lightwallet client using this engine's endpoint + pin policy.
    pub fn lightwallet_client(&self) -> crate::lightwallet_client::LightwalletClient {
        crate::lightwallet_client::LightwalletClient::from_endpoint_and_pins(
            &self.server_url(),
            &self.tls_pins,
        )
    }

    /// Rewind sync state after a chain reorg is detected (security audit R1).
    ///
    /// Rolls back `scanned_height` to `target_height`, clears the chain tip
    /// hash (so the next cycle re-establishes it), and marks `reorg_detected`
    /// as handled. The caller is responsible for:
    /// - Rolling back the Merkle tree to the target height
    /// - Deleting coins with `creation_height > target_height`
    /// - Un-spending coins with `spent_height > target_height`
    /// - Invalidating the block cache for heights above target
    ///
    /// Returns the previous scanned height (before rewind) for logging.
    pub fn rewind_to_height(&self, target_height: u32) -> u32 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev = state.scanned_height;
        state.scanned_height = target_height;
        state.chain_tip_hash.clear();
        state.reorg_detected = false;
        state.status = LightSyncStatus::Syncing;
        state.refresh_messages();
        drop(state);
        if target_height == 0 {
            self.clear_last_accepted_block();
        } else {
            self.forget_accepted_blocks_above(target_height);
        }

        tracing::info!(
            target: "sync-engine",
            "Rewound scan cursor from {} to {} for reorg recovery",
            prev, target_height,
        );

        prev
    }

    /// Whether a reorg has been detected and needs handling.
    pub fn needs_reorg_recovery(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reorg_detected
    }

    /// Clear the reorg flag without rewinding (e.g. after manual rescan).
    pub fn clear_reorg_flag(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reorg_detected = false;
    }

    /// Reset all server-dependent state when switching lightwalletd servers
    /// (security audit R-S3/S4).
    ///
    /// This must be called when the user changes the lightwalletd endpoint.
    /// Without it, stale state from the previous server (tip hash, OMR
    /// availability, failure counters) can cause false reorg detection,
    /// wrong OMR mode selection, or stale backend catch-up signals.
    pub fn reset_for_server_switch(&self) {
        use std::sync::atomic::Ordering;

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.chain_tip_hash.clear();
        state.chain_tip = 0;
        state.omr_available = false;
        state.omr_failure_count = 0;
        state.omr_halt = None;
        state.clue_key_status = ClueKeyStatus::Unknown;
        state.omr_downgrade_warning = false;
        // Don't reset omr_downgrade_count — it tracks across the session
        state.reorg_detected = false;
        state.status = LightSyncStatus::Disconnected;
        state.sync_type = LightSyncType::Idle;
        state.refresh_messages();

        // Reset atomic counters for backend catch-up detection
        self.prev_chain_tip.store(0, Ordering::Relaxed);
        self.last_tip_update.store(0, Ordering::Relaxed);
        *self
            .verified_chain_name
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.clear_last_accepted_block();
        self.clear_chain_identity_file();

        tracing::info!(
            target: "sync-engine",
            "Sync engine state reset for server switch",
        );
    }

    /// Whether the OMR downgrade warning should be shown in the UI.
    pub fn has_omr_downgrade_warning(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .omr_downgrade_warning
    }

    /// Acknowledge the OMR downgrade warning (user dismissed the banner).
    pub fn acknowledge_omr_downgrade(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .omr_downgrade_warning = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_engine_default_state() {
        let engine = SyncEngine::new("https://localhost:9067".to_string());
        let snap = engine.snapshot();
        assert_eq!(snap.status, LightSyncStatus::Disconnected);
        assert_eq!(snap.sync_type, LightSyncType::Idle);
        assert_eq!(snap.scanned_height, 0);
        assert_eq!(snap.chain_tip, 0);
        assert!(!snap.omr_available);
        assert_eq!(snap.omr_failure_count, 0);
        assert_eq!(snap.status_message, "Server unreachable");
        assert_eq!(snap.sync_type_message, "Idle");
        assert!(!engine.unifomr_v4_enabled());
        assert!(!snap.server_tip_stale);
    }

    #[test]
    fn stale_tip_changes_synced_status() {
        let engine = SyncEngine::new("https://localhost:9067".to_string());
        engine.set_chain_tip(10);
        engine.set_status(LightSyncStatus::Synced);
        engine.note_server_tip_age(0);
        assert_eq!(engine.snapshot().status_message, "Synced · Block 10");
        engine.note_server_tip_age(1);
        let snap = engine.snapshot();
        assert!(snap.server_tip_stale);
        assert!(snap
            .status_message
            .contains("has not reached darkfid recently"));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        engine.note_server_tip_age(now);
        assert!(!engine.snapshot().server_tip_stale);
        assert_eq!(engine.snapshot().status_message, "Synced · Block 10");
    }

    #[test]
    fn test_server_url_and_endpoint() {
        let engine = SyncEngine::new("tcp://127.0.0.1:9067".to_string());
        assert_eq!(engine.server_url(), "tcp://127.0.0.1:9067");
        assert_eq!(engine.endpoint(), "tcp://127.0.0.1:9067");
    }

    #[test]
    fn test_status_connecting_message() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_status(LightSyncStatus::Connecting);
        assert!(engine.snapshot().status_message.contains("Connecting"));
    }

    #[test]
    fn test_status_syncing_with_progress() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_status(LightSyncStatus::Syncing);
        engine.set_chain_tip(1000);
        engine.set_scanned_height(500);
        assert_eq!(
            engine.snapshot().status_message,
            "Syncing block 500 of 1000"
        );
    }

    #[test]
    fn test_status_syncing_no_tip() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_status(LightSyncStatus::Syncing);
        assert_eq!(engine.snapshot().status_message, "Syncing…");
    }

    #[test]
    fn test_status_synced_message() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_chain_tip(42000);
        engine.set_status(LightSyncStatus::Synced);
        assert!(engine.snapshot().status_message.contains("42000"));
    }

    #[test]
    fn test_status_retrying_message() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_status(LightSyncStatus::Retrying);
        assert!(engine.snapshot().status_message.contains("retrying"));
    }

    #[test]
    fn test_status_error_message() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_status(LightSyncStatus::Error);
        assert_eq!(engine.snapshot().status_message, "Sync error");
    }

    #[test]
    fn test_display_impls() {
        assert_eq!(LightSyncStatus::Disconnected.to_string(), "Disconnected");
        assert_eq!(LightSyncStatus::Connecting.to_string(), "Connecting");
        assert_eq!(LightSyncStatus::Syncing.to_string(), "Syncing");
        assert_eq!(LightSyncStatus::Scanning.to_string(), "Scanning");
        assert_eq!(LightSyncStatus::Synced.to_string(), "Synced");
        assert_eq!(LightSyncStatus::Retrying.to_string(), "Retrying");
        assert_eq!(LightSyncStatus::Error.to_string(), "Error");
        assert_eq!(LightSyncType::Omr.to_string(), "OMR");
        assert_eq!(
            LightSyncType::TrialDecryption.to_string(),
            "Trial decryption"
        );
        assert_eq!(LightSyncType::Idle.to_string(), "Idle");
    }

    fn unifomr_engine() -> SyncEngine {
        let engine = SyncEngine::new("x".to_string());
        engine.unifomr_v4.store(true, Ordering::Relaxed);
        engine
    }

    #[test]
    fn a_server_without_unifomr_stops_sync_until_it_offers_it() {
        let engine = unifomr_engine();
        assert_eq!(engine.choose_sync_type(), LightSyncType::Idle);
        engine.set_omr_available(true);
        assert_eq!(engine.choose_sync_type(), LightSyncType::Omr);

        engine.set_omr_available(false);
        let snap = engine.snapshot();
        assert_eq!(snap.status, LightSyncStatus::Error);
        assert_eq!(snap.omr_halt, Some(OmrHalt::ServerUnsupported));
        assert!(snap.omr_downgrade_warning);
        assert!(snap.status_message.contains("trial decryption"));
        assert!(engine.unifomr_halted());
        assert_eq!(engine.choose_sync_type(), LightSyncType::Idle);

        engine.set_omr_available(true);
        assert!(!engine.unifomr_halted());
        assert_eq!(engine.choose_sync_type(), LightSyncType::Omr);
    }

    #[test]
    fn without_the_opt_in_the_server_offer_does_not_matter() {
        let engine = SyncEngine::new("x".to_string());
        for available in [true, false] {
            engine.set_omr_available(available);
            assert_eq!(engine.choose_sync_type(), LightSyncType::TrialDecryption);
            assert!(!engine.unifomr_halted());
        }
    }

    #[test]
    fn repeated_failures_stop_sync_and_never_choose_trial_decryption() {
        let engine = unifomr_engine();
        engine.set_omr_available(true);
        for _ in 1..MAX_OMR_FAILURES {
            engine.record_omr_failure("bad digest");
            assert!(!engine.unifomr_halted());
            assert_eq!(engine.choose_sync_type(), LightSyncType::Omr);
        }
        engine.record_omr_failure("bad digest");
        assert!(engine.unifomr_halted());
        assert!(engine.snapshot().status_message.contains("bad digest"));
        assert_eq!(engine.choose_sync_type(), LightSyncType::Idle);
        // A server cannot restart it by withdrawing its offer for a moment.
        engine.set_omr_available(false);
        engine.set_omr_available(true);
        assert_eq!(engine.choose_sync_type(), LightSyncType::Idle);
    }

    #[test]
    fn a_success_halves_the_failure_count() {
        let engine = unifomr_engine();
        engine.set_omr_available(true);
        for _ in 0..3 {
            engine.record_omr_failure("x");
        }
        engine.record_omr_success();
        assert_eq!(engine.snapshot().omr_failure_count, 1);
    }

    #[test]
    fn an_overflow_is_shown_until_the_wallet_passed_it() {
        let engine = unifomr_engine();
        engine.set_omr_available(true);
        engine.set_omr_overflow(Some(77));
        assert!(engine.unifomr_halted());
        assert_eq!(engine.snapshot().status, LightSyncStatus::Error);
        assert!(engine.snapshot().status_message.contains("block 77"));
        // The driver has to look whether the wallet moved on.
        assert_eq!(engine.choose_sync_type(), LightSyncType::Omr);
        engine.set_omr_overflow(None);
        assert!(!engine.unifomr_halted());
    }

    #[test]
    fn switching_the_sync_mode_clears_the_halt_and_starts_a_cycle() {
        let engine = unifomr_engine();
        engine.set_omr_available(true);
        for _ in 0..MAX_OMR_FAILURES {
            engine.record_omr_failure("x");
        }
        engine.set_unifomr_v4_enabled(false);
        assert!(engine.take_sync_request());
        let snap = engine.snapshot();
        assert_eq!(snap.omr_halt, None);
        assert_eq!(snap.omr_failure_count, 0);
        assert_eq!(snap.status, LightSyncStatus::Connecting);
        assert_eq!(engine.choose_sync_type(), LightSyncType::TrialDecryption);
        engine.set_unifomr_v4_enabled(false);
        assert!(!engine.take_sync_request(), "nothing changed");
    }

    #[test]
    fn test_default_is_trial_decrypt() {
        let engine = SyncEngine::new("x".to_string());
        assert!(!engine.unifomr_v4_enabled());
        assert_eq!(engine.choose_sync_type(), LightSyncType::TrialDecryption);
    }

    #[test]
    fn test_concurrent_access() {
        use std::thread;
        let engine = Arc::new(SyncEngine::new("x".to_string()));
        let mut handles = vec![];
        for i in 0u32..10 {
            let e = Arc::clone(&engine);
            handles.push(thread::spawn(move || {
                e.set_scanned_height(i * 100);
                e.set_chain_tip(10_000);
                e.set_status(LightSyncStatus::Syncing);
                let _ = e.snapshot();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(engine.snapshot().chain_tip, 10_000);
    }

    #[test]
    fn test_full_sync_lifecycle() {
        let engine = SyncEngine::new("tcp://127.0.0.1:9067".to_string());
        assert_eq!(engine.snapshot().status, LightSyncStatus::Disconnected);
        assert_eq!(engine.choose_sync_type(), LightSyncType::TrialDecryption);

        engine.set_status(LightSyncStatus::Connecting);
        engine.set_status(LightSyncStatus::Syncing);
        engine.set_chain_tip(50_000);
        engine.set_scanned_height(25_000);
        engine.set_scanned_height(50_000);
        engine.set_status(LightSyncStatus::Synced);
        let snap = engine.snapshot();
        assert!(snap.status_message.contains("Synced"));
        assert!(snap.status_message.contains("50000"));
    }

    // =========================================================================
    // Chain tip hash tracking (finding 5.3)
    // =========================================================================

    #[test]
    fn test_chain_tip_hash_default_empty() {
        let engine = SyncEngine::new("x".to_string());
        assert!(engine.snapshot().chain_tip_hash.is_empty());
    }

    #[test]
    fn test_update_chain_tip_hash_first_time_no_reorg() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_chain_tip(100);
        let reorg = engine.update_chain_tip_hash(100, &[0xABu8; 32]);
        assert!(!reorg, "First hash update should not detect reorg");
        assert_eq!(engine.snapshot().chain_tip_hash.len(), 32);
    }

    #[test]
    fn test_update_chain_tip_hash_same_hash_no_reorg() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_chain_tip(100);
        engine.update_chain_tip_hash(100, &[0xAB; 32]);
        let reorg = engine.update_chain_tip_hash(100, &[0xAB; 32]);
        assert!(!reorg, "Same hash at same height should not be a reorg");
    }

    #[test]
    fn test_update_chain_tip_hash_different_hash_same_height_reorg() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_chain_tip(100);
        engine.update_chain_tip_hash(100, &[0xAA; 32]);
        let reorg = engine.update_chain_tip_hash(100, &[0xBB; 32]);
        assert!(reorg, "Different hash at same height should detect reorg");
    }

    #[test]
    fn test_update_chain_tip_hash_different_height_no_reorg() {
        let engine = SyncEngine::new("x".to_string());
        // First call sets height=100 and hash=0xAA
        engine.update_chain_tip_hash(100, &[0xAA; 32]);
        // Second call advances to height=101 with hash=0xBB
        let reorg = engine.update_chain_tip_hash(101, &[0xBB; 32]);
        assert!(
            !reorg,
            "Different hash at different height is normal progression"
        );
    }

    // =========================================================================
    // Backend catching up detection (finding 5.6)
    // =========================================================================

    #[test]
    fn test_backend_catching_up_first_call_false() {
        let engine = SyncEngine::new("x".to_string());
        assert!(
            !engine.is_backend_catching_up(1000),
            "First call should return false (no previous tip)"
        );
    }

    #[test]
    fn test_backend_catching_up_small_advance_false() {
        let engine = SyncEngine::new("x".to_string());
        engine.is_backend_catching_up(1000);
        assert!(
            !engine.is_backend_catching_up(1010),
            "Small advance (10 blocks) should not trigger catch-up"
        );
    }

    #[test]
    fn test_backend_catching_up_large_advance_true() {
        let engine = SyncEngine::new("x".to_string());
        engine.is_backend_catching_up(1000);
        assert!(
            engine.is_backend_catching_up(1200),
            "200 blocks in rapid succession should trigger catch-up"
        );
    }

    #[test]
    fn test_backend_catchup_threshold_reasonable() {
        const {
            assert!(
                BACKEND_CATCHUP_THRESHOLD >= 50,
                "Threshold too low — normal sync advances 50+ blocks per cycle"
            );
            assert!(
                BACKEND_CATCHUP_THRESHOLD <= 1000,
                "Threshold too high — would miss real catch-up behavior"
            );
        }
    }

    #[test]
    fn test_rewind_to_height_resets_scan_cursor() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_scanned_height(500);
        engine.set_chain_tip(500);

        let prev = engine.rewind_to_height(200);
        assert_eq!(prev, 500);

        let snap = engine.snapshot();
        assert_eq!(snap.scanned_height, 200);
        // chain_tip_hash should be cleared after rewind
        assert!(!engine.needs_reorg_recovery());
    }

    #[test]
    fn test_needs_reorg_recovery_after_hash_change() {
        let engine = SyncEngine::new("x".to_string());
        // First update — no reorg (first time)
        let reorg1 = engine.update_chain_tip_hash(100, &[0xAA; 32]);
        assert!(!reorg1, "First tip hash should not trigger reorg");
        assert!(!engine.needs_reorg_recovery());

        // Same height, different hash — reorg
        let reorg2 = engine.update_chain_tip_hash(100, &[0xBB; 32]);
        assert!(reorg2, "Same height + different hash = reorg");
        assert!(engine.needs_reorg_recovery());
    }

    #[test]
    fn test_reorg_recovery_clears_flag() {
        let engine = SyncEngine::new("x".to_string());
        engine.update_chain_tip_hash(100, &[0xAA; 32]);
        engine.update_chain_tip_hash(100, &[0xBB; 32]);
        assert!(engine.needs_reorg_recovery());

        // Rewind clears the flag
        engine.rewind_to_height(50);
        assert!(
            !engine.needs_reorg_recovery(),
            "rewind should clear reorg flag"
        );

        // Re-detect and test clear_reorg_flag
        engine.update_chain_tip_hash(100, &[0xCC; 32]);
        engine.update_chain_tip_hash(100, &[0xDD; 32]);
        assert!(engine.needs_reorg_recovery());
        engine.clear_reorg_flag();
        assert!(
            !engine.needs_reorg_recovery(),
            "clear_reorg_flag should reset"
        );
    }

    #[test]
    fn birthday_height_defaults_to_zero() {
        let engine = SyncEngine::new("x".to_string());
        assert_eq!(engine.birthday_height(), 0);
        engine.set_birthday_height(46990);
        assert_eq!(engine.birthday_height(), 46990);
    }

    #[test]
    fn pipeline_progress_updates_snapshot() {
        let engine = SyncEngine::new("x".to_string());
        engine.set_pipeline_progress(100, 200);
        let snap = engine.snapshot();
        assert_eq!(snap.pipeline_applying, 100);
        assert_eq!(snap.pipeline_ahead, 200);
    }

    #[test]
    fn chain_identity_pins_then_rejects_mismatch() {
        let engine = SyncEngine::new("x".to_string());
        engine
            .ensure_server_chain_identity("mainnet")
            .expect("first pin");
        engine
            .ensure_server_chain_identity("MainNet")
            .expect("same chain");
        let err = engine
            .ensure_server_chain_identity("testnet")
            .expect_err("mismatch");
        assert!(err.contains("previously verified"), "{err}");
        engine.reset_for_server_switch();
        engine
            .ensure_server_chain_identity("testnet")
            .expect("after reset");
    }
}
