#![allow(clippy::large_const_arrays)]
//! Blackhawk: Nighthawk's UniFFI and C-ABI core to DarkFi (`libblackhawk`).
//!
//! Links vendored `third_party/darkfi` (`5d4ee050f`).

#[cfg(all(feature = "nym-android", target_os = "android"))]
mod android_tls;
mod birthday;
pub use birthday::checkpoint_birthday;
pub use clue_keys::ClueKeyStatus;
pub use payment_notice::{PaymentNotice, PaymentNoticeStatus};
pub mod block_cache;
mod block_times;
pub mod bootstrap;
mod clue_keys;
mod dao;
mod dao_compact;
mod dao_tally;
#[cfg(feature = "darkirc")]
mod darkirc_daemon;
mod memo;
pub mod mnemonic;
pub mod nhid;
mod note_batch;
#[cfg(feature = "nym")]
mod nym;
mod panic_fence;
mod payment_notice;
pub mod ratchet;
pub mod sync;
pub use sync::{apply_full_block, redact_sync_error};
mod tokens;
mod tor;
pub mod transactions;
mod transfer;
pub mod transport_manager;
mod tx_envelope;
mod tx_inspect;

pub mod checkpoint;
pub mod lightwallet_client;
pub mod lightwallet_sync;
pub mod mesh;
pub mod sync_pipeline;
pub mod unifomr;
pub mod zkas_cache;

/// Internal parser and verification entrypoints exposed only to `fuzz/`.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    use darkfi_sdk::crypto::FuncId;
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;

    /// Derive the coin commitment for a parsed payment notice and assert the
    /// plain-output invariants required before any credit can occur.
    pub fn payment_notice_coin(notice: &blackhawk_chat_frames::PaymentNotice) -> Option<[u8; 32]> {
        let attrs = crate::payment_notice::coin_of(notice).ok()?;
        assert_eq!(attrs.spend_hook, FuncId::none());
        assert_eq!(attrs.user_data, pallas::Base::ZERO);
        assert!(attrs.value > 0);
        Some(attrs.to_coin().to_bytes())
    }

    /// Parse a local `nhTxEnv1` transaction envelope and assert round-trip
    /// fidelity for any sealed envelope.
    pub fn tx_envelope_open(bytes: &[u8]) {
        if let Ok(env) = crate::tx_envelope::open(bytes) {
            if let Some(payment) = env.payment.as_ref() {
                let resealed = crate::tx_envelope::seal(payment, env.omr, env.tx)
                    .expect("an opened envelope reseals");
                assert_eq!(resealed, bytes);
            }
        }
    }

    /// Verify a clue-key bundle's Schnorr ownership proof and RLWE key bytes.
    pub fn verify_clue_bundle(bundle: &blackhawk_chat_frames::ClueKeyBundle) {
        let _ = crate::unifomr::verify_clue_pk_ownership(
            bundle.network,
            bundle.entry.key_version,
            &bundle.entry.payment_pubkey,
            &bundle.entry.clue_public_key,
            &bundle.entry.ownership_proof,
        );
        let _ = crate::unifomr::deserialize_public_key(&bundle.entry.clue_public_key);
    }
}

fn install_panic_hook_once() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // Log location only — never dump panic payload that may contain secrets.
            let loc = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".into());
            eprintln!("blackhawk panic at {loc}");
            tracing::error!(target: "blackhawk", "panic at {loc}");
        }));
    });
}

pub trait DarkircEventCallback: Send + Sync {
    fn on_message(
        &self,
        event_id: String,
        channel: String,
        nick: String,
        message: String,
        timestamp: u64,
        is_outgoing: bool,
    );

    /// `channel` acknowledged the message `send_chat_message` returned
    /// `message_id` for; drop it from the outgoing queue.
    fn on_delivered(&self, channel: String, message_id: String);
}

/// P2P transport for the DarkIRC daemon; follows the app's network choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarkircTransport {
    Direct,
    Tor,
    Nym,
}

#[cfg(feature = "darkirc")]
pub use darkirc_daemon::{
    clear_dm_contacts, configure_darkirc, darkirc_connection_phase, darkirc_nudge_peers,
    darkirc_outbound_slots, darkirc_status, dm_retry_delay_secs, register_dm_contact,
    resend_chat_message, send_chat_message, start_darkirc, stop_darkirc, unregister_dm_contact,
};

// Fail-closed stubs when the `darkirc` feature is not compiled (default wallet-only build).
// The UDL unconditionally declares these functions, so throwing entry points return
// `FeatureDisabled("darkirc")`.
#[cfg(not(feature = "darkirc"))]
pub fn register_dm_contact(
    _nick: String,
    _my_secret: Vec<u8>,
    _their_public: Vec<u8>,
    _their_pq_public: Option<Vec<u8>>,
) -> Result<(), DarkfiWalletNativeError> {
    Err(DarkfiWalletNativeError::FeatureDisabled(
        "darkirc".to_string(),
    ))
}

#[cfg(not(feature = "darkirc"))]
pub fn unregister_dm_contact(_nick: String) {}

#[cfg(not(feature = "darkirc"))]
pub fn clear_dm_contacts() {}

#[cfg(not(feature = "darkirc"))]
pub fn configure_darkirc(_dags_count: u32, _fast_mode: bool) {}
#[cfg(not(feature = "darkirc"))]
pub fn darkirc_status() -> String {
    "disabled".to_string()
}

#[cfg(not(feature = "darkirc"))]
pub fn darkirc_connection_phase() -> String {
    "stopped".to_string()
}

#[cfg(not(feature = "darkirc"))]
pub fn darkirc_outbound_slots() -> String {
    "[]".to_string()
}

#[cfg(not(feature = "darkirc"))]
pub fn darkirc_nudge_peers() {}

#[cfg(not(feature = "darkirc"))]
pub fn start_darkirc(
    _datastore_path: String,
    _transport: DarkircTransport,
    _socks_port: u16,
    _callback: Option<Box<dyn DarkircEventCallback>>,
) -> Result<(), DarkfiWalletNativeError> {
    Err(DarkfiWalletNativeError::FeatureDisabled(
        "darkirc".to_string(),
    ))
}

#[cfg(not(feature = "darkirc"))]
pub fn stop_darkirc() -> Result<(), DarkfiWalletNativeError> {
    Ok(())
}

#[cfg(not(feature = "darkirc"))]
pub fn send_chat_message(
    _channel: String,
    _nick: String,
    _message: String,
) -> Result<String, DarkfiWalletNativeError> {
    Err(DarkfiWalletNativeError::FeatureDisabled(
        "darkirc".to_string(),
    ))
}

#[cfg(not(feature = "darkirc"))]
pub fn resend_chat_message(
    _channel: String,
    _nick: String,
    _message: String,
    _message_id: String,
) -> Result<(), DarkfiWalletNativeError> {
    Err(DarkfiWalletNativeError::FeatureDisabled(
        "darkirc".to_string(),
    ))
}

#[cfg(not(feature = "darkirc"))]
pub fn dm_retry_delay_secs(_attempt: u32) -> Option<u64> {
    None
}

use std::sync::Arc;

/// Event emitted when a chain reorganization is detected.
/// Exposed to mobile UI via UniFFI for user notification.
#[derive(Debug, Clone)]
pub struct ReorgEvent {
    /// Height at which the reorg was first detected
    pub detected_at_height: u32,
    /// Height the wallet rewound to
    pub rewound_to: u32,
    /// Number of blocks invalidated
    pub blocks_invalidated: u32,
    /// Number of transactions affected (re-scanned / status changed)
    pub txs_affected: u32,
    /// Human-readable summary for UI display
    pub summary_message: String,
}

/// Callback trait for chain reorganization events.
/// Mobile apps implement this to show reorg notifications on the main screen.
pub trait ReorgEventCallback: Send + Sync {
    fn on_reorg(&self, event: ReorgEvent);
}

use crypto_box::aead::Aead;
use darkfi_sdk::crypto::keypair::{Address, StandardAddress};
use drk::Drk;
use smol::{lock::RwLock, Executor};

type DrkPtr = Arc<RwLock<Drk>>;
pub type DrkWalletPtr = DrkPtr;

#[derive(Debug, thiserror::Error)]
pub enum DarkfiWalletNativeError {
    #[error("wallet not initialized")]
    WalletNotInitialized,
    #[error("invalid bootstrap config")]
    InvalidBootstrapConfig,
    // `native()` wraps every message of the wallet code, and the apps show it as it is.
    #[error("{0}")]
    NativeDrkUnavailable(String),
    #[error("connection failed: {0}")]
    ConnectionFailed(String),
    #[error("sync failed: {0}")]
    SyncFailed(String),
    #[error("crypto error: {0}")]
    CryptoError(String),
    #[error("network timeout")]
    NetworkTimeout(String),
    #[error("server unavailable")]
    ServerUnavailable(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("insufficient funds")]
    InsufficientFunds(String),
    #[error("transaction build failed: {0}")]
    TransactionBuildFailed(String),
    #[error("OMR detection failed: {0}")]
    OmrDetectionFailed(String),
    #[error("trial decrypt failed: {0}")]
    TrialDecryptFailed(String),
    #[error("feature not compiled: {0}")]
    FeatureDisabled(String),
}

type ResultWallet<T> = Result<T, DarkfiWalletNativeError>;

impl DarkfiWalletNativeError {
    pub fn native(e: impl ToString) -> Self {
        Self::NativeDrkUnavailable(crate::sync::redact_sync_error(&e.to_string()))
    }
}

/// Bootstrap fields mirroring upstream **`DrkPlugin::new`** / `Drk::new` inputs on Android.
#[derive(Clone)]
pub struct DrkBootstrapConfig {
    pub network: String,
    pub mnemonic: Vec<String>,
    pub wallet_db_path: String,
    pub cache_path: String,
    pub wallet_pass: String,
    pub lightwallet_server_url: String,
    /// Birthday / create height for scan seeding:
    /// - `0`: fresh create → seed scan cursor at lightwalletd tip (no history)
    /// - `> 0`: restore birthday → seed at `birthday - 1`
    /// - `-1`: unknown birthday (Kotlin `null`) → full history scan
    pub birthday_height: i64,
    /// SHA-256 of lightwalletd leaf certificate DER (32 bytes). Required for remote HTTPS (S8).
    pub lightwallet_tls_pin_sha256: Option<Vec<u8>>,
    /// If true, start an in-process arti SOCKS proxy at bootstrap and route
    /// ALL remote lightwalletd traffic through Tor. Fail-closed: while Tor is
    /// bootstrapping (or if it fails), remote connections error out and the
    /// sync engine retries — traffic is never silently sent directly.
    pub use_tor: bool,
    /// SOCKS5 port for the arti proxy (default: 9050). Ignored when `use_tor` is false.
    pub tor_socks_port: u16,
    /// If true, start the in-process Nym mixnet SOCKS proxy and route all
    /// remote lightwalletd traffic through it. Takes precedence over
    /// `use_tor`, and fails closed the same way.
    pub use_nym: bool,
    /// SOCKS5 port for the Nym proxy (default: 1080). Ignored when `use_nym` is false.
    pub nym_socks_port: u16,
    /// Optional darkfid JSON-RPC for broadcast fallback only. Empty/`None` = LWD-only.
    pub darkfid_rpc_url: Option<String>,
    /// Sync with UnifOMR v4 (experimental). It never falls back to trial decryption.
    /// Default is `false`: padded compact-block ranges and trial decryption.
    pub unifomr_v4_enabled: bool,
}

impl std::fmt::Debug for DrkBootstrapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrkBootstrapConfig")
            .field("network", &self.network)
            .field("mnemonic", &"[REDACTED]")
            .field("wallet_db_path", &self.wallet_db_path)
            .field("cache_path", &self.cache_path)
            .field("wallet_pass", &"[REDACTED]")
            .field("lightwallet_server_url", &"[redacted-url]")
            .field("birthday_height", &self.birthday_height)
            .field(
                "lightwallet_tls_pin_sha256",
                &self.lightwallet_tls_pin_sha256.as_ref().map(|_| "[PIN]"),
            )
            .field("use_tor", &self.use_tor)
            .field("tor_socks_port", &self.tor_socks_port)
            .field("use_nym", &self.use_nym)
            .field("nym_socks_port", &self.nym_socks_port)
            .field(
                "darkfid_rpc_url",
                &self.darkfid_rpc_url.as_ref().map(|_| "[redacted-url]"),
            )
            .field("unifomr_v4_enabled", &self.unifomr_v4_enabled)
            .finish()
    }
}

impl DrkBootstrapConfig {
    /// Zeroize secrets after bootstrap has copied them. UniFFI Records cannot
    /// implement `Drop` (scaffolding moves fields), so callers must scrub
    /// explicitly once the wallet is constructed.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        self.wallet_pass.zeroize();
        for w in &mut self.mnemonic {
            w.zeroize();
        }
    }
}

/// Canonical retrieval / encryption path used for note discovery + sync.
///
/// Shared source-of-truth model exported to Kotlin (and mirrored 1:1 in the
/// iOS FFI) via UniFFI, so both platforms map from the *same* enum instead of
/// duplicating ad-hoc, stringly-typed values.
///
/// - `TrialDecrypt`: padded trial decryption. This is the default sync path.
/// - `UnifOmr`: UnifOMR v4, only when `unifomr_v4_enabled` is set. The server
///   finds the payments with the wallet's detection key and does not learn which.
/// - `Unknown`: idle or not-yet-determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMethod {
    UnifOmr,
    TrialDecrypt,
    Unknown,
}

impl SyncMethod {
    /// Derive the retrieval/encryption path from the live sync engine state.
    pub fn from_light_sync_type(t: &crate::lightwallet_sync::LightSyncType) -> Self {
        use crate::lightwallet_sync::LightSyncType::*;
        match t {
            Omr => SyncMethod::UnifOmr,
            TrialDecryption => SyncMethod::TrialDecrypt,
            Idle => SyncMethod::Unknown,
        }
    }

    /// Map an OMR scheme byte (as embedded in a transaction's OMR memo) to the
    /// canonical method.
    ///
    /// Uses the canonical `memo::SCHEME_*` wire constants as the single source
    /// of truth so this mapping cannot silently drift from the memo encoder
    /// or the other platform.
    pub fn from_scheme_byte(scheme: u8) -> Self {
        use crate::memo::SCHEME_UNIFOMR;
        match scheme {
            SCHEME_UNIFOMR => SyncMethod::UnifOmr,
            _ => SyncMethod::Unknown,
        }
    }
}

/// Why UnifOMR sync has stopped.
///
/// The wallet never switches to trial decryption by itself. The app shows the
/// reason and lets the user turn UnifOMR off or choose another server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncFallbackReason {
    /// UnifOMR works, or is turned off.
    None,
    /// The lightwalletd server does not offer `unifomr-v4`.
    ServerOmrUnsupported,
    /// Repeated failures, such as answers the wallet could not verify.
    OmrDetectionFailed,
    /// One window holds more payments than a request returns (20). Everything
    /// below `omr_overflow_height` is in the wallet; trial decryption reads the rest.
    OmrWindowOverflow,
}

/// Detailed sync state returned from [`DarkfiWalletHandle::light_sync_snapshot`].
#[derive(Debug, Clone)]
pub struct DrkLightSyncState {
    pub status: String,
    pub sync_type: String,
    pub status_message: String,
    pub sync_type_message: String,
    pub scanned_height: i64,
    pub chain_tip: i64,
    pub omr_available: bool,
    /// Canonical retrieval/encryption path currently in use.
    pub sync_method: SyncMethod,
    /// Why UnifOMR sync has stopped.
    pub fallback_reason: SyncFallbackReason,
    /// User-facing message for `fallback_reason`. Empty when there is none.
    pub fallback_user_message: String,
    /// First block that UnifOMR could not read, with `OmrWindowOverflow`.
    pub omr_overflow_height: Option<u32>,
    /// Whether senders can find this wallet's clue keys on the server.
    pub clue_key_status: ClueKeyStatus,
    /// Whether server proto version is incompatible with client.
    pub proto_version_mismatch: bool,
}

impl From<crate::lightwallet_sync::LightSyncState> for DrkLightSyncState {
    fn from(s: crate::lightwallet_sync::LightSyncState) -> Self {
        use crate::lightwallet_sync::OmrHalt;

        let sync_method = SyncMethod::from_light_sync_type(&s.sync_type);

        let (fallback_reason, omr_overflow_height) = match &s.omr_halt {
            None => (SyncFallbackReason::None, None),
            Some(OmrHalt::ServerUnsupported) => (SyncFallbackReason::ServerOmrUnsupported, None),
            Some(OmrHalt::Failures(_)) => (SyncFallbackReason::OmrDetectionFailed, None),
            Some(OmrHalt::Overflow(height)) => {
                (SyncFallbackReason::OmrWindowOverflow, Some(*height))
            }
        };
        let fallback_user_message = s
            .omr_halt
            .as_ref()
            .map(OmrHalt::message)
            .unwrap_or_default();

        Self {
            status: s.status.to_string(),
            sync_type: s.sync_type.to_string(),
            status_message: s.status_message,
            sync_type_message: s.sync_type_message,
            scanned_height: i64::from(s.scanned_height),
            chain_tip: i64::from(s.chain_tip),
            omr_available: s.omr_available,
            sync_method,
            fallback_reason,
            fallback_user_message,
            omr_overflow_height,
            clue_key_status: s.clue_key_status,
            proto_version_mismatch: s.proto_version_mismatch,
        }
    }
}

/// Block scan progress returned from [`DarkfiWalletHandle::sync_snapshot`].
#[derive(Debug, Clone)]
pub struct DrkSyncSnapshot {
    pub scanned_blocks: i64,
    pub chain_tip: i64,
}

/// Wallet transaction history row mapped to Kotlin [`DarkfiTransactionOverview`].
#[derive(Debug, Clone)]
pub struct DrkTransactionRecord {
    pub tx_hash: String,
    pub status: String,
    /// `-1` when the transaction is not yet mined.
    pub block_height: i64,
    /// Unix time of the block in seconds. `None` when the transaction is not
    /// yet mined, or when the block time is not known on this device.
    pub timestamp_unix: Option<u64>,
    pub fee_atomic: i64,
    pub is_sent: bool,
    pub net_value_atomic: i64,
    pub contract_summary: String,
    pub recipient_address: Option<String>,
    /// How this transaction was discovered/built. Sent transactions carry the
    /// OMR scheme embedded in their clue (UnifOMR by default); received
    /// transactions default to `Unknown`.
    pub sync_method: SyncMethod,
}

/// Per-token balance for portfolio / send picker.
#[derive(Debug, Clone)]
pub struct DrkTokenBalance {
    pub token_id: String,
    pub display_label: Option<String>,
    pub balance_atomic: i64,
}

/// Mint key held by this wallet.
#[derive(Debug, Clone)]
pub struct DrkMintAuthority {
    pub token_id: String,
    pub alias: Option<String>,
    pub frozen: bool,
}

/// Imported DAO summary (`drk dao list`).
#[derive(Debug, Clone)]
pub struct DrkDaoSummary {
    pub name: String,
    pub bulla_b58: String,
    pub gov_token_id: String,
    pub quorum_display: String,
    pub proposer_limit_display: String,
    pub approval_ratio_percent: f64,
    pub mint_height: i64,
    pub can_propose: bool,
    pub can_vote: bool,
    pub can_exec: bool,
}

/// The votes on a proposal so far. Amounts are governance tokens.
#[derive(Debug, Clone, PartialEq)]
pub struct DrkDaoTally {
    pub yes_display: String,
    pub no_display: String,
    /// Votes that must be cast for the result to count.
    pub quorum_display: String,
    /// Votes still missing to reach the quorum; "0" once it is reached.
    pub missing_display: String,
    /// Share of yes votes. 0 while nobody has voted.
    pub yes_percent: f64,
    /// Share of yes votes the DAO asks for.
    pub needed_percent: f64,
    /// Votes cast as a share of the quorum, at most 100.
    pub turnout_percent: f64,
    /// Enough votes and enough of them yes: the network accepts a payout once voting ends.
    pub passing: bool,
    /// The early quorum is reached as well: a payout is accepted while voting is open.
    pub passing_early: bool,
    /// How this wallet voted.
    pub own_vote: Option<bool>,
    /// This wallet's vote was sent and is not in a block yet.
    pub own_vote_pending: bool,
}

/// DAO proposal row for list UIs.
#[derive(Debug, Clone)]
pub struct DrkDaoProposalSummary {
    pub proposal_bulla_b58: String,
    pub dao_name: String,
    pub dao_bulla_b58: String,
    pub auth_call_count: u32,
    pub duration_blockwindows: u64,
    pub creation_blockwindow: u64,
    pub mint_height: i64,
    pub exec_height: i64,
    pub is_executed: bool,
    pub summary_line: String,
    /// `None` when the wallet does not hold the key that reads votes.
    pub tally: Option<DrkDaoTally>,
}

/// Full proposal detail (`drk dao proposal <bulla>`).
#[derive(Debug, Clone)]
pub struct DrkDaoProposalDetail {
    pub proposal_bulla_b58: String,
    pub dao_name: String,
    pub dao_bulla_b58: String,
    pub auth_call_count: u32,
    pub duration_blockwindows: u64,
    pub creation_blockwindow: u64,
    pub mint_height: i64,
    pub exec_height: i64,
    pub is_executed: bool,
    pub summary_line: String,
    /// `None` when the wallet does not hold the key that reads votes.
    pub tally: Option<DrkDaoTally>,
    pub propose_tx_hash: Option<String>,
    pub exec_tx_hash: Option<String>,
    pub has_plaintext_data: bool,
}

static EXECUTOR: std::sync::Mutex<Option<Arc<Executor<'static>>>> = std::sync::Mutex::new(None);

pub fn try_shared_executor() -> Result<Arc<Executor<'static>>, String> {
    let mut guard = EXECUTOR
        .lock()
        .map_err(|_| "shared executor mutex poisoned".to_string())?;
    if let Some(ex) = guard.as_ref() {
        return Ok(ex.clone());
    }
    let ex = Arc::new(Executor::new());
    let run_ex = ex.clone();
    std::thread::Builder::new()
        .name("blackhawk-smol".into())
        .spawn(move || {
            smol::block_on(run_ex.run(futures::future::pending::<()>()));
        })
        .map_err(|e| format!("spawn smol executor thread: {e}"))?;
    *guard = Some(ex.clone());
    Ok(ex)
}

pub fn set_network_storage_dir(path: String) {
    crate::tor::set_arti_storage_dir(std::path::PathBuf::from(path));
}

pub fn start_arti_proxy(socks_listen: String) -> Result<bool, DarkfiWalletNativeError> {
    crate::panic_fence::catch_wallet("start_arti_proxy", || {
        let port = parse_socks_listen_port(&socks_listen).map_err(|e| {
            DarkfiWalletNativeError::NativeDrkUnavailable(format!("invalid socks_listen: {e}"))
        })?;
        let started = crate::tor::start_arti_proxy(port)?;
        crate::transport_manager::note_proxy_started(
            crate::transport_manager::TransportKind::Tor,
            port,
        );
        Ok(started)
    })
}

fn parse_socks_listen_port(s: &str) -> Result<u16, String> {
    let s = s.trim();
    if let Ok(p) = s.parse::<u16>() {
        return Ok(p);
    }
    if let Some((_, port_s)) = s.rsplit_once(':') {
        return port_s
            .parse::<u16>()
            .map_err(|e| format!("bad port in socks_listen: {e}"));
    }
    Err("could not parse port from socks_listen".to_string())
}

pub fn stop_arti_proxy() {
    crate::tor::stop_arti_proxy();
    crate::transport_manager::note_proxy_stopped(crate::transport_manager::TransportKind::Tor);
}

pub fn is_arti_running() -> bool {
    crate::tor::is_arti_running()
}

#[cfg(feature = "nym")]
pub fn start_nym_proxy(socks_listen: String) -> Result<bool, DarkfiWalletNativeError> {
    crate::panic_fence::catch_wallet("start_nym_proxy", || {
        let port = parse_socks_listen_port(&socks_listen).map_err(|e| {
            DarkfiWalletNativeError::NativeDrkUnavailable(format!("invalid socks_listen: {e}"))
        })?;
        let started = crate::nym::start_nym_proxy(port)?;
        crate::transport_manager::note_proxy_started(
            crate::transport_manager::TransportKind::Nym,
            port,
        );
        Ok(started)
    })
}

#[cfg(feature = "nym")]
pub fn stop_nym_proxy() {
    crate::nym::stop_nym_proxy();
    crate::transport_manager::note_proxy_stopped(crate::transport_manager::TransportKind::Nym);
}

#[cfg(feature = "nym")]
pub fn is_nym_running() -> bool {
    crate::nym::is_nym_running()
}

#[cfg(feature = "nym")]
pub fn nym_status() -> String {
    crate::nym::nym_status()
}

#[cfg(not(feature = "nym"))]
pub fn start_nym_proxy(_socks_listen: String) -> Result<bool, DarkfiWalletNativeError> {
    Err(DarkfiWalletNativeError::FeatureDisabled("nym".to_string()))
}

#[cfg(not(feature = "nym"))]
pub fn stop_nym_proxy() {}

#[cfg(not(feature = "nym"))]
pub fn is_nym_running() -> bool {
    false
}

#[cfg(not(feature = "nym"))]
pub fn nym_status() -> String {
    "stopped".to_string()
}

pub fn transport_snapshot_json() -> String {
    crate::transport_manager::snapshot_json()
}

pub fn transport_socks_auth_json() -> String {
    crate::transport_manager::socks_auth_json()
}

pub fn transport_on_network_changed() {
    crate::transport_manager::on_network_changed();
}

pub fn transport_on_background() {
    crate::transport_manager::on_background();
}

pub fn transport_on_foreground() {
    crate::transport_manager::on_foreground();
}

pub fn transport_set_mesh_enabled(on: bool) {
    crate::transport_manager::set_mesh_enabled(on);
}

pub fn transport_continue_without_nym() {
    crate::transport_manager::continue_without_nym();
}

pub fn transport_clear_session_override() {
    crate::transport_manager::clear_session_override();
}

pub fn transport_set_direct_disabled(disabled: bool) {
    crate::transport_manager::set_direct_disabled(disabled);
}

pub fn transport_is_direct_disabled() -> bool {
    crate::transport_manager::direct_disabled()
}

pub fn mesh_pin_peer_key(static_public: Vec<u8>) -> bool {
    crate::mesh::mesh_pin_peer_key(&static_public)
}

pub fn mesh_unpin_peer_key(static_public: Vec<u8>) -> bool {
    crate::mesh::mesh_unpin_peer_key(&static_public)
}

pub fn mesh_clear_pinned_peers() {
    crate::mesh::mesh_clear_pinned_peers();
}

pub fn mesh_set_require_pinned_control(required: bool) {
    crate::mesh::mesh_set_require_pinned_control(required);
}

/// Start the Nym proxy and return the SOCKS port to route through. Mixnet
/// bootstrap can take over a minute on mobile networks; the sync thread waits on
/// [`sync::RouteGate::Nym`] so the local wallet does not block on it.
#[cfg(feature = "nym")]
fn start_nym_route(requested_port: u16) -> ResultWallet<u16> {
    let port = if requested_port == 0 {
        crate::nym::DEFAULT_NYM_SOCKS_PORT
    } else {
        requested_port
    };
    crate::nym::start_nym_proxy(port)?;
    Ok(port)
}

#[cfg(not(feature = "nym"))]
fn start_nym_route(_requested_port: u16) -> ResultWallet<u16> {
    Err(DarkfiWalletNativeError::FeatureDisabled("nym".to_string()))
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    smol::block_on(future)
}

fn bridge_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn bridge_ping() -> String {
    "pong".to_owned()
}

/// Pin shape, userinfo smuggling (S8), and the pin requirement for remote
/// HTTPS. Shared by wallet bootstrap and [`lightwallet_chain_tip`].
fn validate_lightwallet_endpoint(url: &str, tls_pin: Option<&[u8]>) -> ResultWallet<()> {
    if url.trim().is_empty() {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    if let Some(pin) = tls_pin {
        if pin.is_empty() || !pin.len().is_multiple_of(32) || pin.len() > 128 {
            return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
        }
    }
    if crate::lightwallet_client::url_has_userinfo(url) {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    let parsed = crate::lightwallet_client::parse_lightwallet_endpoint(url);
    let grpc = &parsed.grpc_url;
    if grpc.starts_with("https://") {
        let host = crate::lightwallet_client::extract_host_from_url(grpc);
        let has_pin = tls_pin
            .map(|p| !p.is_empty() && p.len().is_multiple_of(32))
            .unwrap_or(false);
        if !crate::lightwallet_client::is_loopback_host(host) && !has_pin {
            return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
        }
    }
    Ok(())
}

fn validate_bootstrap(config: &DrkBootstrapConfig) -> ResultWallet<()> {
    let network = config.network.trim();
    if network != "mainnet" && network != "testnet" && network != "localnet" {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    let words = config.mnemonic.len();
    // Wallet money keys use DarkFi's 22-word mnemonic; 12-word BIP-39 is chat-only.
    if words != 22 {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    if config.wallet_db_path.trim().is_empty() || config.cache_path.trim().is_empty() {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    if config.wallet_pass.is_empty() || config.lightwallet_server_url.trim().is_empty() {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }

    validate_lightwallet_endpoint(
        &config.lightwallet_server_url,
        config.lightwallet_tls_pin_sha256.as_deref(),
    )?;
    if let Some(rpc_url) = config
        .darkfid_rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if crate::lightwallet_client::url_has_userinfo(rpc_url) {
            return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
        }
        let host = crate::lightwallet_client::extract_host_from_url(rpc_url);
        if !crate::lightwallet_client::is_loopback_host(host)
            && (config.use_tor || config.use_nym || crate::transport_manager::direct_disabled())
        {
            return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
        }
    }
    Ok(())
}

/// Parse optional leaf-cert SHA-256 pin(s) from bootstrap / sync engine config.
/// Accepts 32-byte multiples (current pin + previous pins for rotation).
pub(crate) fn parse_tls_pins(bytes: Option<&[u8]>) -> Result<Vec<[u8; 32]>, String> {
    match bytes {
        None | Some([]) => Ok(Vec::new()),
        Some(b) if !b.is_empty() && b.len().is_multiple_of(32) && b.len() <= 128 => {
            Ok(b.as_chunks::<32>().0.to_vec())
        }
        Some(b) => Err(format!(
            "lightwallet_tls_pin_sha256 must be 32–128 bytes in 32-byte pins, got {}",
            b.len()
        )),
    }
}

/// Prefer SyncEngine heights (lightwalletd) over darkfid RPC tip.
fn sync_snapshot_from_engine(
    scanned_wallet: u32,
    engine: &crate::lightwallet_sync::SyncEngine,
) -> DrkSyncSnapshot {
    let snap = engine.snapshot();
    let scanned = scanned_wallet.max(snap.scanned_height);
    let tip = if snap.chain_tip > 0 {
        snap.chain_tip
    } else {
        scanned
    };
    DrkSyncSnapshot {
        scanned_blocks: i64::from(scanned),
        chain_tip: i64::from(tip),
    }
}

fn encode_address(
    network: darkfi_sdk::crypto::keypair::Network,
    pubkey: darkfi_sdk::crypto::PublicKey,
) -> String {
    let address: Address = StandardAddress::from_public(network, pubkey).into();
    address.to_string()
}

/// Opaque handle for an on-device `Drk` session (upstream `bin/drk/src/lib.rs`).
pub struct DarkfiWalletHandle {
    drk: DrkPtr,
    /// Joined from `Drop` after `request_stop`, so the sync thread releases
    /// the Fjall cache before another `Drk::new` runs in this process.
    sync_thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    sync_engine: Arc<crate::lightwallet_sync::SyncEngine>,
    cache_path: String,
    cache_key: [u8; 32],
    /// Generation returned by [`crate::sync::set_payment_meta_key`]. Drop
    /// clears the wrap key only while this handle still owns that slot.
    payment_meta_owner: u64,
}

impl std::fmt::Debug for DarkfiWalletHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DarkfiWalletHandle").finish_non_exhaustive()
    }
}

/// True when the lightwalletd URL host is loopback. Those dials stay direct.
fn lightwallet_url_is_loopback(url: &str) -> bool {
    let parsed = crate::lightwallet_client::parse_lightwallet_endpoint(url);
    let host = crate::lightwallet_client::extract_host_from_url(&parsed.grpc_url);
    crate::lightwallet_client::is_loopback_host(host)
}

/// Ensures bootstrap secrets are scrubbed on every exit path (Ok, Err, or panic).
struct ZeroizeConfigGuard(DrkBootstrapConfig);

impl Drop for ZeroizeConfigGuard {
    fn drop(&mut self) {
        self.0.zeroize_secrets();
    }
}

/// Select and start the lightwalletd route: Nym, then Tor, then direct.
///
/// Remote endpoints only; loopback stays direct. Fails closed when direct is
/// disabled and neither proxy was requested. Sets the process-wide SOCKS
/// default that every [`crate::lightwallet_client::LightwalletClient`] dials
/// through, so callers must not open their own clearnet client.
fn configure_lightwallet_route(
    lightwallet_server_url: &str,
    use_nym: bool,
    nym_socks_port: u16,
    use_tor: bool,
    tor_socks_port: u16,
) -> ResultWallet<sync::RouteGate> {
    let remote_lwd = !lightwallet_url_is_loopback(lightwallet_server_url);
    if remote_lwd && !use_nym && !use_tor && crate::transport_manager::direct_disabled() {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "direct connection is permanently disabled in settings; enable Nym or Tor".to_string(),
        ));
    }
    let route = if remote_lwd && use_nym {
        let port = start_nym_route(nym_socks_port)?;
        crate::transport_manager::note_wallet_route(sync::RouteGate::Nym, port, tor_socks_port);
        crate::lightwallet_client::set_default_socks5_proxy(Some(("127.0.0.1".to_string(), port)));
        tracing::info!(
            "Nym routing enabled: remote lightwalletd traffic via mixnet SOCKS5 on 127.0.0.1:{port}"
        );
        sync::RouteGate::Nym
    } else if remote_lwd && use_tor {
        stop_nym_proxy();
        let port = if tor_socks_port == 0 {
            9050
        } else {
            tor_socks_port
        };
        crate::tor::start_arti_proxy(port)?;
        crate::transport_manager::note_wallet_route(sync::RouteGate::Tor, nym_socks_port, port);
        // Circuit bootstrap can take ~2 minutes on first launch. The sync
        // thread waits on `RouteGate::Tor` before its first dial.
        crate::lightwallet_client::set_default_socks5_proxy(Some(("127.0.0.1".to_string(), port)));
        tracing::info!(
            "Tor routing enabled: remote lightwalletd traffic via arti SOCKS5 on 127.0.0.1:{port}"
        );
        sync::RouteGate::Tor
    } else {
        crate::transport_manager::note_wallet_route(
            sync::RouteGate::Direct,
            nym_socks_port,
            tor_socks_port,
        );
        crate::lightwallet_client::set_default_socks5_proxy(None);
        sync::RouteGate::Direct
    };
    Ok(route)
}

/// How long [`lightwallet_chain_tip`] waits for a Nym or Tor route. Arti's
/// first bootstrap can take about two minutes.
const CHAIN_TIP_ROUTE_WAIT: std::time::Duration = std::time::Duration::from_secs(180);
/// One [`lightwallet_chain_tip`] attempt, dial included. A connection opened
/// right after the mixnet tunnel comes up can stall without an error, and the
/// proxy dial and RPC deadlines add up to two minutes. The user is looking at
/// "create wallet" meanwhile, so give up early and dial again.
const CHAIN_TIP_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const CHAIN_TIP_ATTEMPTS: u32 = 6;

/// Read the chain tip, replacing the connection after each failed or stalled
/// attempt.
async fn read_chain_tip(
    client: &crate::lightwallet_client::LightwalletClient,
    attempts: u32,
    attempt_timeout: std::time::Duration,
) -> Result<u32, String> {
    let mut last_err = String::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            smol::Timer::after(std::time::Duration::from_secs(1)).await;
        }
        let answer = smol::future::or(async { client.get_light_info().await }, async {
            smol::Timer::after(attempt_timeout).await;
            Err("GetLightInfo timed out".to_string())
        });
        match answer.await {
            Ok(info) => return Ok(info.chain_tip_height),
            Err(e) => last_err = e,
        }
        // The wallet shares this pooled channel, so never leave a dead one.
        client.evict_channel().await;
    }
    Err(last_err)
}

/// Current lightwalletd chain tip, read before a new wallet exists so the app
/// can store a checkpoint birthday ([`checkpoint_birthday`]) and show it with
/// the seed backup.
///
/// Uses the wallet's route (Nym, Tor, or direct, with the same fail-closed
/// rules) and TLS pin, and `LightwalletClient::get_light_info`. It never
/// opens a separate clearnet client. Blocks until the route is up, so call it
/// off the UI thread.
pub fn lightwallet_chain_tip(
    lightwallet_server_url: String,
    lightwallet_tls_pin_sha256: Option<Vec<u8>>,
    use_tor: bool,
    tor_socks_port: u16,
    use_nym: bool,
    nym_socks_port: u16,
    cache_path: String,
) -> ResultWallet<u32> {
    install_panic_hook_once();
    validate_lightwallet_endpoint(
        &lightwallet_server_url,
        lightwallet_tls_pin_sha256.as_deref(),
    )?;
    if cache_path.trim().is_empty() {
        return Err(DarkfiWalletNativeError::InvalidBootstrapConfig);
    }
    let tls_pins = parse_tls_pins(lightwallet_tls_pin_sha256.as_deref())
        .map_err(|_| DarkfiWalletNativeError::InvalidBootstrapConfig)?;
    // Arti refuses to start until this directory exists.
    crate::tor::set_arti_storage_dir(std::path::PathBuf::from(&cache_path));
    crate::lightwallet_client::remember_tls_pins(&lightwallet_server_url, &tls_pins);
    let route = configure_lightwallet_route(
        &lightwallet_server_url,
        use_nym,
        nym_socks_port,
        use_tor,
        tor_socks_port,
    )?;

    block_on(async {
        let deadline = std::time::Instant::now() + CHAIN_TIP_ROUTE_WAIT;
        while !route.ready() {
            if route.failed() {
                return Err(DarkfiWalletNativeError::ConnectionFailed(
                    route.failed_message().to_string(),
                ));
            }
            if std::time::Instant::now() >= deadline {
                return Err(DarkfiWalletNativeError::NetworkTimeout(
                    route.waiting_message().to_string(),
                ));
            }
            smol::Timer::after(std::time::Duration::from_millis(250)).await;
        }
        let client = crate::lightwallet_client::LightwalletClient::from_endpoint_and_pins(
            &lightwallet_server_url,
            &tls_pins,
        );
        read_chain_tip(&client, CHAIN_TIP_ATTEMPTS, CHAIN_TIP_ATTEMPT_TIMEOUT)
            .await
            .map_err(|e| {
                DarkfiWalletNativeError::ConnectionFailed(crate::sync::redact_sync_error(&e))
            })
    })
}

impl DarkfiWalletHandle {
    pub fn new(config: DrkBootstrapConfig) -> ResultWallet<Self> {
        let guard = ZeroizeConfigGuard(config);
        let config = &guard.0;
        install_panic_hook_once();
        crate::transactions::clear_sent_session_cache();
        validate_bootstrap(config)?;

        // Arti refuses to start until this directory exists. Set it before the proxy.
        crate::tor::set_arti_storage_dir(std::path::PathBuf::from(&config.cache_path));
        crate::block_times::set_store_directory(&config.cache_path);
        let tls_pins = crate::parse_tls_pins(config.lightwallet_tls_pin_sha256.as_deref())
            .map_err(|_| DarkfiWalletNativeError::InvalidBootstrapConfig)?;
        crate::lightwallet_client::remember_tls_pins(&config.lightwallet_server_url, &tls_pins);

        // Nym or Tor routing (fail-closed) for remote lightwalletd only. Loopback
        // stays direct, so a local server must not block wallet open on bootstrap.
        // Nym wins when both are requested.
        let route = configure_lightwallet_route(
            &config.lightwallet_server_url,
            config.use_nym,
            config.nym_socks_port,
            config.use_tor,
            config.tor_socks_port,
        )?;

        // The chat must not write to an earlier wallet with the key of this one.
        #[cfg(feature = "darkirc")]
        darkirc_daemon::wallet_frames::link_wallet(None);
        let ex = try_shared_executor().map_err(DarkfiWalletNativeError::native)?;
        // Seeding dials lightwalletd. Before the tunnel is up it would only time
        // out and leave a fresh wallet scanning from genesis, so the sync thread
        // runs it after its route wait instead.
        let (drk, deferred_seed, payment_meta_owner) = block_on(async {
            let (drk, plan, payment_meta_owner) = bootstrap::open_local_drk(config, &ex).await?;
            if route.ready() {
                bootstrap::seed_from_lightwalletd(&drk, &plan).await;
                Ok::<_, String>((drk.into_ptr(), None, payment_meta_owner))
            } else {
                Ok((drk.into_ptr(), Some(plan), payment_meta_owner))
            }
        })
        .map_err(DarkfiWalletNativeError::native)?;
        let sync_engine = Arc::new(crate::lightwallet_sync::SyncEngine::with_tls_pins(
            config.lightwallet_server_url.clone(),
            tls_pins,
        ));
        sync_engine.set_unifomr_v4_enabled(config.unifomr_v4_enabled);
        sync_engine.set_data_dir(std::path::PathBuf::from(&config.cache_path));
        let cache_key = bootstrap::cache_key(&config.wallet_pass);
        if config.birthday_height > 0 {
            if let Ok(height) = u32::try_from(config.birthday_height) {
                sync_engine.set_birthday_height(height);
            }
        }
        crate::zkas_cache::set_disk_cache_dir(std::path::PathBuf::from(&config.cache_path));
        let sync_thread =
            sync::start_background_sync(drk.clone(), ex, sync_engine.clone(), route, deferred_seed)
                .map_err(DarkfiWalletNativeError::native)?;
        crate::mesh::set_lwd_splice(Some(std::sync::Arc::new({
            let sync_engine = sync_engine.clone();
            move |method: &str, body: &[u8]| {
                let client = sync_engine.lightwallet_client();
                smol::block_on(client.relay_mesh_ctrl(method, body))
            }
        })));
        let cache_path = config.cache_path.clone();
        drop(guard);
        #[cfg(feature = "darkirc")]
        darkirc_daemon::wallet_frames::link_wallet(Some(drk.clone()));
        Ok(Self {
            drk,
            sync_thread: std::sync::Mutex::new(Some(sync_thread)),
            sync_engine,
            cache_path,
            cache_key,
            payment_meta_owner,
        })
    }

    pub fn light_sync_snapshot(&self) -> DrkLightSyncState {
        self.sync_engine.snapshot().into()
    }

    /// Sync now. After failed attempts the wallet pauses for up to five
    /// minutes; a person who presses Refresh should not have to wait for that.
    pub fn sync_now(&self) {
        self.sync_engine.request_sync();
    }

    /// Send the clue key of a wallet address to a chat contact, so that payments
    /// from them can be found with UnifOMR. `false` when they have it already.
    ///
    /// This tells the contact which payment address belongs to this chat
    /// identity. Call it only when the user asks for a payment in that chat, or
    /// asks to share the key.
    pub fn share_clue_key(&self, contact: String, payment_address: String) -> ResultWallet<bool> {
        #[cfg(feature = "darkirc")]
        return block_on(async {
            let drk = self.drk.read().await;
            darkirc_daemon::wallet_frames::share_clue_key(&drk, &contact, &payment_address).await
        });
        #[cfg(not(feature = "darkirc"))]
        {
            let _ = (contact, payment_address);
            Err(DarkfiWalletNativeError::FeatureDisabled("darkirc".into()))
        }
    }

    /// Tell a chat contact about a payment to them that `broadcast_transfer` sent.
    pub fn send_payment_notice(&self, contact: String, tx_hash: String) -> ResultWallet<()> {
        #[cfg(feature = "darkirc")]
        return block_on(async {
            let drk = self.drk.read().await;
            darkirc_daemon::wallet_frames::send_payment_notice(&drk, &contact, &tx_hash).await
        });
        #[cfg(not(feature = "darkirc"))]
        {
            let _ = (contact, tx_hash);
            Err(DarkfiWalletNativeError::FeatureDisabled("darkirc".into()))
        }
    }

    /// The payment that a chat message starting with `NHPAY1:` tells of, and
    /// whether this wallet found it in a block. Makes no request.
    pub fn payment_notice(&self, message: String) -> ResultWallet<PaymentNotice> {
        self.with_drk(async |drk| payment_notice::describe_frame(drk, &message).await)
    }

    /// Read the chain again from the wallet birthday and rebuild balances and
    /// history from it. The sync thread starts on it right after the window it
    /// is scanning now.
    pub fn rescan(&self) {
        self.sync_engine.request_rescan();
    }

    /// Choose how to sync: UnifOMR v4, or trial decryption. Turning UnifOMR off
    /// is also how the user reads on after it stopped.
    pub fn set_unifomr_v4_enabled(&self, enabled: bool) {
        self.sync_engine.set_unifomr_v4_enabled(enabled);
    }

    /// Whether UnifOMR v4 is turned on.
    pub fn unifomr_v4_enabled(&self) -> bool {
        self.sync_engine.unifomr_v4_enabled()
    }

    /// Run `f` under the wallet's shared read lock.
    fn with_drk<T>(&self, f: impl AsyncFnOnce(&Drk) -> Result<T, String>) -> ResultWallet<T> {
        block_on(async {
            let drk = self.drk.read().await;
            f(&drk).await
        })
        .map_err(DarkfiWalletNativeError::native)
    }

    /// Run `f` under the wallet's exclusive lock. Coin selection, spend
    /// marking and key generation must not race background sync inserts.
    fn with_drk_mut<T>(&self, f: impl AsyncFnOnce(&Drk) -> Result<T, String>) -> ResultWallet<T> {
        block_on(async {
            let drk = self.drk.write().await;
            f(&drk).await
        })
        .map_err(DarkfiWalletNativeError::native)
    }

    /// Pooled lightwalletd client on the wallet's route and TLS pins.
    fn lwd(&self) -> crate::lightwallet_client::LightwalletClient {
        self.sync_engine.lightwallet_client()
    }

    pub fn confirmed_balance_atomic(&self) -> ResultWallet<i64> {
        let balances =
            self.with_drk(async |drk| drk.money_balance().await.map_err(|e| e.to_string()))?;
        let dark_id = darkfi_money_contract::model::DARK_TOKEN_ID.to_string();
        let total = balances.get(&dark_id).copied().unwrap_or(0);
        Ok(i64::try_from(total).unwrap_or(i64::MAX))
    }

    pub fn primary_deposit_address(&self) -> ResultWallet<String> {
        self.with_drk(async |drk| {
            let pubkey = drk.default_address().await.map_err(|e| e.to_string())?;
            Ok(encode_address(drk.network, pubkey))
        })
    }

    /// Block scan progress from the sync engine.
    ///
    /// Never touches Drk/Fjall: the sync thread already runs inside a
    /// long-lived `block_on`, and a UI poller reading Fjall concurrently
    /// crashed (SIGSEGV, null deref at 0x18). Never calls darkfid
    /// `scan_blocks` either (S9: that reveals block interest to the node).
    pub fn sync_snapshot(&self) -> ResultWallet<DrkSyncSnapshot> {
        Ok(sync_snapshot_from_engine(0, &self.sync_engine))
    }

    pub fn build_transfer(
        &self,
        recipient_address: String,
        amount: String,
        token_id: Option<String>,
        payment_memo: Option<String>,
    ) -> ResultWallet<Vec<u8>> {
        let lwd = self.lwd();
        let unifomr_v4 = self.sync_engine.unifomr_v4_enabled();
        self.with_drk_mut(async |drk| {
            transactions::build_transfer(
                drk,
                &recipient_address,
                &amount,
                token_id.as_deref(),
                payment_memo.as_deref(),
                &lwd,
                unifomr_v4,
            )
            .await
        })
    }

    pub fn estimate_transfer_fee(
        &self,
        recipient_address: String,
        amount: String,
        token_id: Option<String>,
        payment_memo: Option<String>,
    ) -> ResultWallet<i64> {
        self.with_drk(async |drk| {
            transactions::estimate_transfer_fee(
                drk,
                &recipient_address,
                &amount,
                token_id.as_deref(),
                payment_memo.as_deref(),
            )
            .await
        })
    }

    pub fn broadcast_transfer(
        &self,
        tx_bytes: Vec<u8>,
        payment_memo: Option<String>,
        recipient_address: Option<String>,
    ) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            transactions::broadcast_transfer(
                drk,
                &tx_bytes,
                payment_memo.as_deref(),
                recipient_address.as_deref(),
                &lwd,
            )
            .await
        })
    }

    pub fn transaction_payment_memo(&self, tx_hash: String) -> ResultWallet<Option<String>> {
        self.with_drk(async |drk| transactions::get_transaction_memo(drk, &tx_hash).await)
    }

    pub fn list_transactions(&self) -> ResultWallet<Vec<DrkTransactionRecord>> {
        self.with_drk(async |drk| transactions::list_transaction_history(drk).await)
    }

    pub fn list_token_balances(&self) -> ResultWallet<Vec<DrkTokenBalance>> {
        self.with_drk(async |drk| tokens::list_token_balances(drk).await)
    }

    pub fn transaction_recipient(&self, tx_hash: String) -> ResultWallet<Option<String>> {
        self.with_drk(async |drk| transactions::get_transaction_recipient(drk, &tx_hash).await)
    }

    pub fn generate_new_address(&self) -> ResultWallet<String> {
        self.with_drk_mut(async |drk| crate::bootstrap::generate_hd_address(drk).await)
    }

    pub fn list_addresses(&self) -> ResultWallet<Vec<String>> {
        self.with_drk(async |drk| {
            let addrs = drk.addresses().await.map_err(|e| e.to_string())?;
            Ok(addrs
                .into_iter()
                .map(|(_, pubkey, _, _)| encode_address(drk.network, pubkey))
                .collect())
        })
    }

    pub fn list_daos(&self) -> ResultWallet<Vec<DrkDaoSummary>> {
        self.with_drk(async |drk| dao::list_daos(drk).await)
    }

    pub fn list_proposals(
        &self,
        dao_name: Option<String>,
    ) -> ResultWallet<Vec<DrkDaoProposalSummary>> {
        self.with_drk(async |drk| dao::list_proposals(drk, dao_name).await)
    }

    pub fn get_proposal(&self, proposal_bulla_b58: String) -> ResultWallet<DrkDaoProposalDetail> {
        self.with_drk(async |drk| dao::get_proposal(drk, &proposal_bulla_b58).await)
    }

    pub fn dao_propose_transfer(
        &self,
        dao_name: String,
        duration_blockwindows: u64,
        amount: String,
        token_id: Option<String>,
        recipient_address: String,
    ) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            dao::propose_transfer(
                drk,
                &dao_name,
                duration_blockwindows,
                &amount,
                token_id.as_deref(),
                &recipient_address,
                &lwd,
            )
            .await
        })
    }

    pub fn dao_vote(&self, proposal_bulla_b58: String, vote_yes: bool) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            dao::vote_on_proposal(drk, &proposal_bulla_b58, vote_yes, &lwd).await
        })
    }

    pub fn dao_exec(&self, proposal_bulla_b58: String) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| dao::exec_proposal(drk, &proposal_bulla_b58, &lwd).await)
    }

    pub fn dao_treasury(&self, dao_name: String) -> ResultWallet<String> {
        self.with_drk(async |drk| dao::treasury_lines(drk, &dao_name).await)
    }

    pub fn dao_create(
        &self,
        name: String,
        proposer_limit: String,
        quorum: String,
        early_exec_quorum: String,
        approval_ratio: f64,
        gov_token_id: String,
    ) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            dao::create_dao(
                drk,
                &name,
                &proposer_limit,
                &quorum,
                &early_exec_quorum,
                approval_ratio,
                &gov_token_id,
                &lwd,
            )
            .await
        })
    }

    pub fn dao_fund(
        &self,
        dao_name: String,
        amount: String,
        token_id: Option<String>,
    ) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            dao::fund_dao(drk, &dao_name, &amount, token_id.as_deref(), &lwd).await
        })
    }

    pub fn dao_export_role(&self, dao_name: String, role: String) -> ResultWallet<String> {
        self.with_drk(async |drk| dao::export_role(drk, &dao_name, &role).await)
    }

    pub fn dao_import(&self, name: String, toml: String) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| dao::import_dao_toml(drk, &name, &toml, &lwd).await)
    }

    pub fn token_generate(&self, alias: Option<String>) -> ResultWallet<String> {
        self.with_drk_mut(async |drk| dao::generate_token(drk, alias.as_deref()).await)
    }

    pub fn token_mint(
        &self,
        token_id: String,
        amount: String,
        recipient_address: String,
    ) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| {
            dao::mint_token(drk, &token_id, &amount, &recipient_address, &lwd).await
        })
    }

    pub fn token_freeze(&self, token_id: String) -> ResultWallet<String> {
        let lwd = self.lwd();
        self.with_drk_mut(async |drk| dao::freeze_token(drk, &token_id, &lwd).await)
    }

    pub fn list_mint_authorities(&self) -> ResultWallet<Vec<DrkMintAuthority>> {
        self.with_drk(async |drk| dao::list_mint_authorities(drk).await)
    }

    /// Register a callback for chain reorganization events.
    /// The callback fires when reorg is detected during sync, allowing
    /// mobile apps to show a notification on the main screen.
    pub fn set_reorg_callback(&self, callback: Option<Box<dyn ReorgEventCallback>>) {
        if let Ok(mut cb) = self.sync_engine.reorg_callback.lock() {
            *cb = callback.map(std::sync::Arc::from);
        }
    }

    /// Handle a detected chain reorganization:
    /// 1. Rewinds sync state to `rewind_to_height`
    /// 2. Invalidates block cache above fork point
    /// 3. Marks transactions above fork point as unconfirmed
    /// 4. Re-scans affected blocks to re-derive confirmed status
    /// 5. Fires the reorg callback for UI notification
    ///
    /// Returns a `ReorgEvent` describing what changed.
    pub fn handle_reorg_recovery(&self, rewind_to_height: u32) -> ResultWallet<ReorgEvent> {
        let drk = self.drk.clone();
        let sync_engine = self.sync_engine.clone();

        // Step 1: Get current state before rewind
        let state_before = self.light_sync_snapshot();
        let detected_at = state_before.scanned_height.max(0) as u32;

        // Step 2: Rewind the sync engine state
        let prev_height = sync_engine.rewind_to_height(rewind_to_height);
        let blocks_invalidated = prev_height.saturating_sub(rewind_to_height);

        // Step 3: Invalidate block cache above fork point.
        // The block cache DB sits alongside the wallet DB. We try the
        // sync engine's data directory (derived from the cache_path)
        // or silently skip if the cache is unavailable.
        let cache_path = self.cache_path.clone();
        block_on(async {
            let cache_db = std::path::Path::new(&cache_path).join("compact_blocks.db");
            if cache_db.exists() {
                if let Ok(cache) = block_cache::MobileBlockCache::open(
                    cache_db.to_str().unwrap_or("compact_blocks.db"),
                    self.cache_key,
                ) {
                    let _ = cache.prune_above(rewind_to_height);
                }
            }
        });

        // Step 4: Rewind coins, Money Merkle tree, and tx history
        let client = self.sync_engine.lightwallet_client();
        let txs_affected = block_on(async {
            let drk_guard = drk.write().await;
            sync::rewind_wallet_after_reorg(&drk_guard, Some(&client), rewind_to_height).await
        })
        .map_err(DarkfiWalletNativeError::SyncFailed)?;

        // Step 5: Build the event
        let event = ReorgEvent {
            detected_at_height: detected_at,
            rewound_to: rewind_to_height,
            blocks_invalidated,
            txs_affected,
            summary_message: if txs_affected > 0 {
                format!(
                    "Chain reorganization detected at height {}. Rewound to {} — {} blocks and {} transactions affected.",
                    detected_at, rewind_to_height, blocks_invalidated, txs_affected
                )
            } else {
                format!(
                    "Chain reorganization detected at height {}. Rewound to {} — {} blocks invalidated.",
                    detected_at, rewind_to_height, blocks_invalidated
                )
            },
        };

        // Step 6: Fire callback for UI notification (lock dropped before call)
        let callback = self
            .sync_engine
            .reorg_callback
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(callback) = callback {
            callback.on_reorg(event.clone());
        }

        tracing::warn!(
            target: "reorg",
            "{}", event.summary_message
        );

        Ok(event)
    }

    /// Explicitly close the wallet handle, releasing all resources.
    ///
    /// This is preferred over relying on Swift's ARC deinit or Kotlin's
    /// garbage collection for deterministic cleanup. It stops background
    /// sync tasks and flushes any pending database writes.
    pub fn close(&self) -> ResultWallet<()> {
        // Signal first. `Drop` joins the thread so the Fjall lock is gone
        // before UniFFI returns the destroyed handle to Kotlin.
        tracing::info!("DarkfiWalletHandle::close() called — stopping background sync");
        self.sync_engine.request_stop();
        crate::mesh::set_lwd_splice(None);
        // Keep the wrap key until Drop joins the sync thread. The handle can
        // still serve HD address calls after close(), and an in-flight scan
        // still needs HD lookahead.
        crate::transactions::clear_sent_session_cache();
        Ok(())
    }
}

impl Drop for DarkfiWalletHandle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.sync_engine.request_stop();
        crate::mesh::set_lwd_splice(None);
        let handle = self
            .sync_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        #[cfg(feature = "darkirc")]
        darkirc_daemon::wallet_frames::unlink_wallet(&self.drk);
        // A newer handle may already own the process-wide wrap key. Clearing
        // unconditionally would make that wallet unable to unwrap its HD seed.
        crate::sync::clear_payment_meta_key_if_owner(self.payment_meta_owner);
        crate::transactions::clear_sent_session_cache();
        self.cache_key.zeroize();
    }
}

/// Generates a new 22-word DarkFi mnemonic phrase (English).
pub fn generate_darkfi_mnemonic() -> Vec<String> {
    let mnemonic_engine = mnemonic::DarkfiMnemonic::default();
    match mnemonic_engine.make_seed(None, None) {
        Ok(phrase) => phrase.split_whitespace().map(|s| s.to_string()).collect(),
        Err(e) => {
            tracing::error!("generate_darkfi_mnemonic failed: {e}");
            Vec::new()
        }
    }
}

/// Generates a new 12-word BIP-39 mnemonic for Chat Identity.
pub fn generate_bip39_chat_mnemonic() -> Vec<String> {
    use bip39::Mnemonic;
    let mut entropy = zeroize::Zeroizing::new([0u8; 16]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *entropy);
    let mnemonic = Mnemonic::from_entropy(&*entropy).expect("entropy is 16 bytes");
    mnemonic.words().map(|s| s.to_string()).collect()
}

/// Validates a DarkFi mnemonic phrase without taking ownership of the words.
///
/// Intermediate phrase buffers are wrapped in `Zeroizing` for best-effort
/// scrubbing before return (transient `String` reallocations during joining
/// and normalization cannot be guaranteed wiped).
pub fn validate_darkfi_mnemonic_words(phrase: &[String]) -> bool {
    if phrase.len() != 22 {
        return false;
    }
    let phrase_str = zeroize::Zeroizing::new(phrase.join(" "));
    mnemonic::is_valid_darkfi_seed(&phrase_str)
}

/// Validates a DarkFi mnemonic phrase (UniFFI entrypoint; scrubs `phrase` before returning).
pub fn validate_darkfi_mnemonic(mut phrase: Vec<String>) -> bool {
    use zeroize::Zeroize;
    let valid = validate_darkfi_mnemonic_words(&phrase);
    for w in &mut phrase {
        w.zeroize();
    }
    valid
}

/// Decodes 12-word phrase to entropy bytes if valid.
pub fn decode_chat_entropy(mut phrase: Vec<String>) -> Option<Vec<u8>> {
    use bip39::Mnemonic;
    use zeroize::Zeroize;
    if phrase.len() != 12 {
        for w in &mut phrase {
            w.zeroize();
        }
        return None;
    }
    let mut phrase_str = zeroize::Zeroizing::new(phrase.join(" "));
    for w in &mut phrase {
        w.zeroize();
    }
    let out = Mnemonic::parse(&*phrase_str)
        .ok()
        .map(|mnemonic| mnemonic.to_entropy().to_vec());
    phrase_str.zeroize();
    out
}

/// ChaChaBox DM keypair (base58-encoded secret + public keys).
#[derive(Clone)]
pub struct DmKeypair {
    pub secret_b58: String,
    pub public_b58: String,
}

impl std::fmt::Debug for DmKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmKeypair")
            .field("secret_b58", &"[REDACTED]")
            .field("public_b58", &self.public_b58)
            .finish()
    }
}

/// Generates a new ChaChaBox DM keypair for E2E encrypted chat.
pub fn generate_dm_keypair() -> DmKeypair {
    let secret_key = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
    let public_key = secret_key.public_key();
    let secret_bytes = zeroize::Zeroizing::new(secret_key.to_bytes());
    DmKeypair {
        secret_b58: bs58::encode(&*secret_bytes).into_string(),
        public_b58: bs58::encode(public_key.to_bytes()).into_string(),
    }
}

/// All canonical and non-canonical (< 2^255) Curve25519 X25519 u-coordinate
/// encodings of small-order points (the 8 curve torsion points of order
/// dividing 8 plus the 4 quadratic-twist torsion points of order dividing 4),
/// with bit 255 masked off.
///
/// Because X25519 ignores bit 255, masking `pk[31] &= 0x7f` reduces all 14
/// small-order encodings (canonical and non-canonical, bit 255 clear or set)
/// to these 7 entries. We compare against this explicit list instead of probing
/// `crypto_box::ChaChaBox`, because `crypto_box 0.9.1` reduces the clamped
/// scalar modulo the prime subgroup order before scalar multiplication, which
/// causes order-8 points to yield non-zero shared secrets.
pub(crate) const X25519_SMALL_ORDER_ENCODINGS: [[u8; 32]; 7] = [
    // 0 (order 2 on curve / identity encoding)
    [0x00; 32],
    // 1 (order 4 on curve)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 = 2^255 - 20 (order 4 on quadratic twist)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p = 2^255 - 19 (non-canonical encoding of 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 = 2^255 - 18 (non-canonical encoding of 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// True when `pk` encodes a Curve25519 small-order X25519 point (canonical or
/// non-canonical, with bit 255 either clear or set).
pub(crate) fn x25519_public_key_is_small_order(pk: &[u8; 32]) -> bool {
    let mut masked = *pk;
    masked[31] &= 0x7f;
    let mut matched = 0u8;
    for bad in &X25519_SMALL_ORDER_ENCODINGS {
        let mut diff = 0u8;
        for (a, b) in masked.iter().zip(bad.iter()) {
            diff |= a ^ b;
        }
        let is_zero = (((diff as u16).wrapping_sub(1)) >> 8) as u8 & 1;
        matched |= is_zero;
    }
    matched != 0
}

/// Reject a DM peer public key that encodes a small-order X25519 point.
fn reject_weak_dm_peer_key(their_pk: &crypto_box::PublicKey) -> ResultWallet<()> {
    if x25519_public_key_is_small_order(their_pk.as_bytes()) {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "low-order X25519 public key".into(),
        ));
    }
    Ok(())
}

pub fn chacha_encrypt_dm(
    my_secret: Vec<u8>,
    their_public: Vec<u8>,
    plaintext: String,
) -> ResultWallet<String> {
    let my_secret = zeroize::Zeroizing::new(my_secret);
    let my_sk = crypto_box::SecretKey::from_slice(&my_secret)
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid secret".into()))?;
    let their_pk = crypto_box::PublicKey::from_slice(&their_public)
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid public".into()))?;
    reject_weak_dm_peer_key(&their_pk)?;

    let box_algo = crypto_box::ChaChaBox::new(&their_pk, &my_sk);
    let mut nonce_bytes = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce_bytes);

    let ciphertext = box_algo
        .encrypt(&nonce_bytes.into(), plaintext.as_bytes())
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Encrypt failed".into()))?;

    let mut concat = nonce_bytes.to_vec();
    concat.extend(ciphertext);
    Ok(bs58::encode(concat).into_string())
}

pub fn chacha_decrypt_dm(
    my_secret: Vec<u8>,
    their_public: Vec<u8>,
    ciphertext_b58: String,
) -> ResultWallet<String> {
    let my_secret = zeroize::Zeroizing::new(my_secret);
    let my_sk = crypto_box::SecretKey::from_slice(&my_secret)
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid secret".into()))?;
    let their_pk = crypto_box::PublicKey::from_slice(&their_public)
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid public".into()))?;
    reject_weak_dm_peer_key(&their_pk)?;

    let cipher_bytes = bs58::decode(&ciphertext_b58)
        .into_vec()
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid b58".into()))?;
    if cipher_bytes.len() < 24 {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "Too short".into(),
        ));
    }

    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&cipher_bytes[..24]);
    let box_algo = crypto_box::ChaChaBox::new(&their_pk, &my_sk);

    let decrypted = box_algo
        .decrypt(&nonce_bytes.into(), &cipher_bytes[24..])
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Decrypt failed".into()))?;

    String::from_utf8(decrypted)
        .map_err(|_| DarkfiWalletNativeError::NativeDrkUnavailable("Invalid UTF8".into()))
}

pub use nhid::{
    derive_nh_identity, format_contact_card, nhid_root_from_wallet_mnemonic, parse_contact_card,
    safety_number_for_nhids, ContactCardExport, NhIdentity, ParsedContactCard,
};

uniffi::include_scaffolding!("blackhawk");

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> DrkBootstrapConfig {
        DrkBootstrapConfig {
            network: "testnet".into(),
            mnemonic: (1..=22).map(|i| format!("word{i:04}")).collect(),
            wallet_db_path: "/tmp/wallet.db".into(),
            cache_path: "/tmp/cache".into(),
            wallet_pass: "pass".into(),
            lightwallet_server_url: "tcp://127.0.0.1:9067".into(),
            birthday_height: -1,
            lightwallet_tls_pin_sha256: None,
            use_tor: false,
            tor_socks_port: 9050,
            use_nym: false,
            nym_socks_port: 1080,
            darkfid_rpc_url: None,
            unifomr_v4_enabled: false,
        }
    }

    #[test]
    fn the_apps_can_show_an_error_as_it_is() {
        let error = DarkfiWalletNativeError::native("Invalid DAO file");
        assert_eq!(error.to_string(), "Invalid DAO file");
    }

    #[test]
    fn validate_bootstrap_rejects_bad_network() {
        let mut cfg = sample_config();
        cfg.network = "invalid".into();
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
    }

    #[test]
    fn validate_bootstrap_accepts_testnet_22_words() {
        assert!(validate_bootstrap(&sample_config()).is_ok());
    }

    #[test]
    fn validate_bootstrap_accepts_optional_darkfid_url_unset() {
        let cfg = sample_config();
        assert!(cfg.darkfid_rpc_url.is_none());
        assert!(validate_bootstrap(&cfg).is_ok());
    }

    #[test]
    fn generate_dm_keypair_returns_base58_pair() {
        let kp = generate_dm_keypair();
        assert!(!kp.secret_b58.is_empty());
        assert!(!kp.public_b58.is_empty());
        assert_ne!(kp.secret_b58, kp.public_b58);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&kp.secret_b58));
    }

    /// Decode a generated DM keypair into raw 32-byte secret and public keys.
    fn dm_keypair_bytes(kp: &DmKeypair) -> (Vec<u8>, Vec<u8>) {
        let secret = bs58::decode(&kp.secret_b58)
            .into_vec()
            .expect("generated DM secret is base58");
        let public = bs58::decode(&kp.public_b58)
            .into_vec()
            .expect("generated DM public is base58");
        (secret, public)
    }

    /// Seal `plaintext` with ChaChaBox the same way unfixed `chacha_encrypt_dm` did.
    fn seal_dm_without_peer_check(
        my_secret: &[u8],
        their_public: &[u8],
        plaintext: &str,
    ) -> String {
        let my_sk = crypto_box::SecretKey::from_slice(my_secret).expect("secret");
        let their_pk = crypto_box::PublicKey::from_slice(their_public).expect("public");
        let box_algo = crypto_box::ChaChaBox::new(&their_pk, &my_sk);
        let nonce_bytes = [0x11u8; 24];
        let ciphertext = box_algo
            .encrypt(&nonce_bytes.into(), plaintext.as_bytes())
            .expect("unfixed ChaChaBox accepts a low-order peer key");
        let mut concat = nonce_bytes.to_vec();
        concat.extend(ciphertext);
        bs58::encode(concat).into_string()
    }

    /// All 14 canonical and non-canonical X25519 small-order encodings (bit 255
    /// both clear and set for each of the 7 masked encodings).
    fn all_x25519_small_order_encodings() -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(X25519_SMALL_ORDER_ENCODINGS.len() * 2);
        for base in X25519_SMALL_ORDER_ENCODINGS {
            out.push(base);
            let mut hi = base;
            hi[31] |= 0x80;
            out.push(hi);
        }
        out
    }

    /// Every canonical and non-canonical small-order X25519 encoding must be
    /// classified as small-order regardless of bit 255.
    #[test]
    fn x25519_small_order_helper_rejects_all_encodings() {
        let encodings = all_x25519_small_order_encodings();
        assert_eq!(encodings.len(), 14);
        for weak in encodings {
            assert!(
                x25519_public_key_is_small_order(&weak),
                "expected small-order rejection for {weak:02x?}"
            );
        }
        let kp = generate_dm_keypair();
        let (_, valid_pk) = dm_keypair_bytes(&kp);
        let valid_arr: [u8; 32] = valid_pk.try_into().expect("32-byte key");
        assert!(!x25519_public_key_is_small_order(&valid_arr));
    }

    /// All canonical and non-canonical small-order X25519 peer keys must not encrypt DMs.
    #[test]
    fn chacha_encrypt_dm_rejects_small_order_peer_keys() {
        let me = generate_dm_keypair();
        let (my_secret, _) = dm_keypair_bytes(&me);
        for weak in all_x25519_small_order_encodings() {
            let err = chacha_encrypt_dm(my_secret.clone(), weak.to_vec(), "hello".into())
                .expect_err("small-order peer key must be rejected");
            assert!(
                err.to_string().contains("low-order X25519 public key"),
                "{err}"
            );
        }
    }

    /// Ciphertext sealed under any small-order X25519 peer key must not decrypt.
    #[test]
    fn chacha_decrypt_dm_rejects_small_order_peer_keys() {
        let me = generate_dm_keypair();
        let (my_secret, _) = dm_keypair_bytes(&me);
        for weak in all_x25519_small_order_encodings() {
            let ciphertext = seal_dm_without_peer_check(&my_secret, &weak, "hello");
            let err = chacha_decrypt_dm(my_secret.clone(), weak.to_vec(), ciphertext)
                .expect_err("small-order peer key must be rejected");
            assert!(
                err.to_string().contains("low-order X25519 public key"),
                "{err}"
            );
        }
    }

    /// Property test across 64 random victim secret keys: every small-order
    /// encoding must fail DM encrypt/decrypt and Double Ratchet DH regardless
    /// of how the victim's secret key reduces modulo 8 or modulo L.
    #[test]
    fn x25519_small_order_rejected_for_random_victims() {
        let encodings = all_x25519_small_order_encodings();
        for _ in 0..64 {
            let victim = generate_dm_keypair();
            let (victim_sk, _) = dm_keypair_bytes(&victim);
            let victim_sk_arr: [u8; 32] = victim_sk.clone().try_into().expect("32-byte secret");
            for weak in &encodings {
                assert!(
                    chacha_encrypt_dm(victim_sk.clone(), weak.to_vec(), "dm".into()).is_err(),
                    "encrypt accepted small-order key {weak:02x?}"
                );
                let ct = seal_dm_without_peer_check(&victim_sk, weak, "dm");
                assert!(
                    chacha_decrypt_dm(victim_sk.clone(), weak.to_vec(), ct).is_err(),
                    "decrypt accepted small-order key {weak:02x?}"
                );
                assert!(
                    crate::ratchet::dh_shared(&victim_sk_arr, weak).is_err(),
                    "ratchet::dh_shared accepted small-order key {weak:02x?}"
                );
            }
        }
    }

    /// Valid random DM keypairs still round-trip through ChaChaBox.
    #[test]
    fn chacha_dm_accepts_valid_random_keys() {
        let alice = generate_dm_keypair();
        let bob = generate_dm_keypair();
        let (alice_sk, alice_pk) = dm_keypair_bytes(&alice);
        let (bob_sk, bob_pk) = dm_keypair_bytes(&bob);
        let ciphertext =
            chacha_encrypt_dm(alice_sk, bob_pk, "hello random dm".into()).expect("encrypt");
        let plaintext = chacha_decrypt_dm(bob_sk, alice_pk, ciphertext).expect("decrypt");
        assert_eq!(plaintext, "hello random dm");
    }

    #[test]
    fn bootstrap_config_debug_redacts_darkfid_rpc_url_and_accepts_ipv6_loopback() {
        let mut cfg = sample_config();
        cfg.darkfid_rpc_url = Some("http://user:pass@10.0.0.5:18345".into());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("10.0.0.5"));
        assert!(!dbg.contains("user:pass"));
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
        cfg.darkfid_rpc_url = None;
        cfg.lightwallet_server_url = "https://[::1]:9067".into();
        cfg.lightwallet_tls_pin_sha256 = None;
        assert!(validate_bootstrap(&cfg).is_ok());
    }

    #[test]
    fn validate_bootstrap_accepts_localnet_22_words() {
        let mut cfg = sample_config();
        cfg.network = "localnet".into();
        assert!(validate_bootstrap(&cfg).is_ok());
    }

    #[test]
    fn validate_bootstrap_rejects_12_word_wallet_mnemonic() {
        let mut cfg = sample_config();
        cfg.mnemonic = (1..=12).map(|i| format!("word{i:04}")).collect();
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
    }

    #[test]
    fn validate_bootstrap_rejects_bad_mnemonic_length() {
        let mut cfg = sample_config();
        cfg.mnemonic = vec!["only".into(), "three".into(), "words".into()];
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
    }

    #[test]
    fn validate_bootstrap_rejects_empty_wallet_pass() {
        let mut cfg = sample_config();
        cfg.wallet_pass.clear();
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
    }

    #[test]
    fn validate_bootstrap_rejects_remote_https_without_pin() {
        let mut cfg = sample_config();
        // tcp+tls normalizes to https:// — remote requires a pin (S8).
        cfg.lightwallet_server_url = "tcp+tls://lw.darkfi.xyz:9067".into();
        cfg.lightwallet_tls_pin_sha256 = None;
        assert!(matches!(
            validate_bootstrap(&cfg),
            Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
        ));
    }

    #[test]
    fn lightwallet_chain_tip_rejects_bad_endpoint_before_dialing() {
        let reject = |url: &str, pin: Option<Vec<u8>>, cache: &str| {
            matches!(
                lightwallet_chain_tip(url.into(), pin, false, 0, false, 0, cache.into()),
                Err(DarkfiWalletNativeError::InvalidBootstrapConfig)
            )
        };
        assert!(reject("tcp+tls://lw.darkfi.xyz:9067", None, "/tmp/bh-tip"));
        assert!(reject(
            "https://user:pw@lw.darkfi.xyz:9067",
            Some(vec![0xAB; 32]),
            "/tmp/bh-tip"
        ));
        assert!(reject(
            "https://lw.darkfi.xyz:9067",
            Some(vec![0xAB; 31]),
            "/tmp/bh-tip"
        ));
        assert!(reject(
            "https://lw.darkfi.xyz:9067",
            Some(vec![0xAB; 32]),
            " "
        ));
        assert!(reject("", None, "/tmp/bh-tip"));
    }

    #[test]
    fn validate_bootstrap_accepts_remote_https_with_pin() {
        let mut cfg = sample_config();
        cfg.lightwallet_server_url = "tcp+tls://lw.darkfi.xyz:9067".into();
        cfg.lightwallet_tls_pin_sha256 = Some(vec![0xABu8; 32]);
        assert!(validate_bootstrap(&cfg).is_ok());
    }

    #[test]
    fn parse_tls_pins_accepts_rotation_window() {
        let mut bytes = vec![0xAAu8; 32];
        bytes.extend_from_slice(&[0xBBu8; 32]);
        let pins = parse_tls_pins(Some(&bytes)).expect("two pins");
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0], [0xAA; 32]);
        assert_eq!(pins[1], [0xBB; 32]);
    }

    /// `close()` must leave HD unwrap working while the handle is still usable
    /// and the sync thread may still be running.
    #[test]
    fn close_keeps_hd_seed_unwrapable() {
        let _meta_guard = crate::sync::lock_payment_meta_key_for_test();
        let dir = std::env::temp_dir().join(format!(
            "nh-bh05-close-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = sample_config();
        cfg.wallet_db_path = dir.join("wallet.db").to_string_lossy().into_owned();
        cfg.cache_path = dir.join("cache").to_string_lossy().into_owned();
        cfg.wallet_pass = "close-pass".into();
        cfg.birthday_height = -1;

        let handle = DarkfiWalletHandle::new(cfg).expect("wallet opens");
        let before = handle
            .generate_new_address()
            .expect("HD address before close");
        handle.close().expect("close");
        handle
            .primary_deposit_address()
            .expect("handle stays usable after close");
        let after = handle
            .generate_new_address()
            .expect("HD address after close");
        assert_ne!(before, after);

        smol::block_on(async {
            let drk = handle.drk.read().await;
            let ahead = crate::bootstrap::hd_secrets_ahead(&drk)
                .await
                .expect("in-flight sync HD lookahead after close");
            assert!(!ahead.is_empty());
        });

        drop(handle);
        crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Open a wallet handle in `dir` with `pass`.
    fn open_handle_in(dir: &std::path::Path, pass: &str) -> DarkfiWalletHandle {
        let mut cfg = sample_config();
        cfg.wallet_db_path = dir.join("wallet.db").to_string_lossy().into_owned();
        cfg.cache_path = dir.join("cache").to_string_lossy().into_owned();
        cfg.wallet_pass = pass.into();
        cfg.birthday_height = -1;
        DarkfiWalletHandle::new(cfg).expect("wallet opens")
    }

    /// Assert `handle` can still unwrap its HD seed after an older handle drops.
    fn assert_live_wallet_keeps_wrap_key(handle: &DarkfiWalletHandle, pass: &str) {
        assert_eq!(
            crate::sync::payment_meta_key(),
            Some(crate::bootstrap::cache_key(pass)),
            "live wallet wrap key must survive drop of an older handle"
        );
        handle
            .generate_new_address()
            .expect("live wallet HD address after older handle drop");
        smol::block_on(async {
            let drk = handle.drk.read().await;
            let ahead = crate::bootstrap::hd_secrets_ahead(&drk)
                .await
                .expect("live wallet HD lookahead after older handle drop");
            assert!(!ahead.is_empty());
        });
    }

    /// Dropping wallet A after wallet B is open must leave B's wrap key intact.
    ///
    /// UniFFI clients call `close()` and then drop the Rust object later, often
    /// after the next wallet is already open. That drop must not clear B's key.
    #[test]
    fn drop_of_older_handle_keeps_newer_wrap_key() {
        let _meta_guard = crate::sync::lock_payment_meta_key_for_test();
        let dir_a = std::env::temp_dir().join(format!(
            "nh-bh05-drop-a-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let dir_b = std::env::temp_dir().join(format!(
            "nh-bh05-drop-b-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let handle_a = open_handle_in(&dir_a, "pass-a");
        handle_a
            .generate_new_address()
            .expect("wallet A HD address");
        let handle_b = open_handle_in(&dir_b, "pass-b");
        drop(handle_a);
        assert_live_wallet_keeps_wrap_key(&handle_b, "pass-b");
        drop(handle_b);

        let handle_a = open_handle_in(&dir_a, "pass-a");
        handle_a.close().expect("close A");
        let handle_b = open_handle_in(&dir_b, "pass-b");
        drop(handle_a);
        assert_live_wallet_keeps_wrap_key(&handle_b, "pass-b");
        drop(handle_b);

        crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// Clearing the wrap key when B drops must not reset the owner counter so
    /// that C reuses A's token: open A, open B, drop B, open C, drop A, then C
    /// must still be able to generate a new HD address.
    #[test]
    fn drop_of_older_handle_after_clear_does_not_reuse_owner_token() {
        let _meta_guard = crate::sync::lock_payment_meta_key_for_test();
        let pid = std::process::id();
        let nonce = rand::random::<u32>();
        let dir_a = std::env::temp_dir().join(format!("nh-bh05-reuse-a-{pid}-{nonce}"));
        let dir_b = std::env::temp_dir().join(format!("nh-bh05-reuse-b-{pid}-{nonce}"));
        let dir_c = std::env::temp_dir().join(format!("nh-bh05-reuse-c-{pid}-{nonce}"));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_c).unwrap();

        let handle_a = open_handle_in(&dir_a, "pass-a");
        let handle_b = open_handle_in(&dir_b, "pass-b");
        drop(handle_b);
        let handle_c = open_handle_in(&dir_c, "pass-c");
        assert_ne!(
            handle_a.payment_meta_owner, handle_c.payment_meta_owner,
            "owner tokens must be monotonic across clears"
        );
        drop(handle_a);
        assert_live_wallet_keeps_wrap_key(&handle_c, "pass-c");
        drop(handle_c);

        crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_c);
    }

    /// A pin whose length is not a 32-byte multiple must fail bootstrap closed.
    #[test]
    fn bootstrap_rejects_malformed_tls_pin() {
        let mut cfg = sample_config();
        cfg.lightwallet_tls_pin_sha256 = Some(vec![0xABu8; 31]);
        let err = DarkfiWalletHandle::new(cfg).expect_err("malformed pin must fail");
        assert!(matches!(
            err,
            DarkfiWalletNativeError::InvalidBootstrapConfig
        ));
    }

    #[test]
    fn validate_bootstrap_accepts_current_and_previous_pin() {
        let mut cfg = sample_config();
        cfg.lightwallet_server_url = "tcp+tls://lw.darkfi.xyz:9067".into();
        let mut pins = vec![0xABu8; 32];
        pins.extend_from_slice(&[0xCDu8; 32]);
        cfg.lightwallet_tls_pin_sha256 = Some(pins);
        assert!(validate_bootstrap(&cfg).is_ok());
    }

    // ========================================================================
    // Mnemonic tests — ensure cross-wallet compatibility
    // ========================================================================

    #[test]
    fn mnemonic_generates_22_words() {
        let words = generate_darkfi_mnemonic();
        assert_eq!(
            words.len(),
            22,
            "DarkFi mnemonic should be 22 words, got {}",
            words.len()
        );
    }

    #[test]
    fn mnemonic_roundtrip_encode_decode() {
        let engine = mnemonic::DarkfiMnemonic::default();
        let phrase = engine.make_seed(None, None).unwrap();
        let decoded = engine.mnemonic_decode(&phrase).unwrap();
        let re_encoded = engine.mnemonic_encode(&decoded);
        assert_eq!(phrase, re_encoded, "Mnemonic must round-trip");
    }

    #[test]
    fn mnemonic_validation_accepts_valid() {
        let words = generate_darkfi_mnemonic();
        assert!(validate_darkfi_mnemonic_words(&words));
        assert!(validate_darkfi_mnemonic(words));
    }

    #[test]
    fn mnemonic_validation_rejects_garbage() {
        let garbage: Vec<String> = vec!["this".into(), "is".into(), "not".into(), "valid".into()];
        assert!(!validate_darkfi_mnemonic_words(&garbage));
        assert!(!validate_darkfi_mnemonic(garbage));
    }

    #[test]
    fn mnemonic_validation_rejects_wrong_length_or_invalid_seed_prefix() {
        // Valid dictionary words, but 22 arbitrary words that lack the DarkFi standard version prefix
        let arbitrary_words: Vec<String> = vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect();
        assert!(
            !validate_darkfi_mnemonic(arbitrary_words),
            "Arbitrary 22 dictionary words without 0x01 version prefix must be rejected"
        );

        // Wrong word count
        let mut truncated = generate_darkfi_mnemonic();
        truncated.pop();
        assert!(!validate_darkfi_mnemonic(truncated));
    }

    #[test]
    fn mnemonic_deterministic_key_derivation() {
        let words: Vec<String> = vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect();

        let key1 = mnemonic::secret_key_from_mnemonic(&words).unwrap();
        let key2 = mnemonic::secret_key_from_mnemonic(&words).unwrap();
        let seed = mnemonic::derivation_seed_from_mnemonic(&words);
        let hd0 = mnemonic::secret_key_from_seed_index(&seed, 0).unwrap();
        let hd1 = mnemonic::secret_key_from_seed_index(&seed, 1).unwrap();
        assert_eq!(mnemonic::secret_key_from_seed_index(&seed, 1).unwrap(), hd1);
        assert_ne!(hd0, hd1);
        assert_eq!(key1, key2, "Same mnemonic must produce same key");
    }

    #[test]
    fn mnemonic_different_words_different_keys() {
        let words1: Vec<String> = vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect();
        let words2: Vec<String> = vec![
            "zoo", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
            "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic",
            "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect();

        let key1 = mnemonic::secret_key_from_mnemonic(&words1).unwrap();
        let key2 = mnemonic::secret_key_from_mnemonic(&words2).unwrap();
        assert_ne!(key1, key2);
    }

    #[test]
    fn mnemonic_pbkdf2_seed_is_deterministic() {
        let seed1 = mnemonic::DarkfiMnemonic::mnemonic_to_seed("abandon ability", None);
        let seed2 = mnemonic::DarkfiMnemonic::mnemonic_to_seed("abandon ability", None);
        assert_eq!(seed1.len(), 64);
        assert_eq!(seed1, seed2);
    }

    #[test]
    fn mnemonic_pbkdf2_with_passphrase_differs() {
        let seed1 = mnemonic::DarkfiMnemonic::mnemonic_to_seed("abandon ability", None);
        let seed2 =
            mnemonic::DarkfiMnemonic::mnemonic_to_seed("abandon ability", Some("passphrase"));
        assert_ne!(seed1, seed2, "Passphrase must alter derived seed");
    }

    // ========================================================================
    // Error enum tests — verify all 14 variants
    // ========================================================================

    #[test]
    fn error_wallet_not_initialized_display() {
        let e = DarkfiWalletNativeError::WalletNotInitialized;
        assert_eq!(e.to_string(), "wallet not initialized");
    }

    #[test]
    fn error_connection_failed_display() {
        let e = DarkfiWalletNativeError::ConnectionFailed("timeout".into());
        assert!(e.to_string().contains("timeout"));
    }

    #[test]
    fn error_sync_failed_display() {
        let e = DarkfiWalletNativeError::SyncFailed("block 12345".into());
        assert!(e.to_string().contains("block 12345"));
    }

    #[test]
    fn error_crypto_error_display() {
        let e = DarkfiWalletNativeError::CryptoError("bad key".into());
        assert!(e.to_string().contains("bad key"));
    }

    #[test]
    fn error_network_timeout_display() {
        let e = DarkfiWalletNativeError::NetworkTimeout("30s".into());
        assert!(e.to_string().contains("network timeout"));
    }

    #[test]
    fn error_server_unavailable_display() {
        let e = DarkfiWalletNativeError::ServerUnavailable("503".into());
        assert!(e.to_string().contains("server unavailable"));
    }

    #[test]
    fn error_invalid_address_display() {
        let e = DarkfiWalletNativeError::InvalidAddress("not_base58".into());
        assert!(e.to_string().contains("not_base58"));
    }

    #[test]
    fn error_insufficient_funds_display() {
        let e = DarkfiWalletNativeError::InsufficientFunds("need 100".into());
        assert!(e.to_string().contains("insufficient funds"));
    }

    #[test]
    fn error_tx_build_failed_display() {
        let e = DarkfiWalletNativeError::TransactionBuildFailed("proof gen".into());
        assert!(e.to_string().contains("proof gen"));
    }

    #[test]
    fn error_omr_detection_failed_display() {
        let e = DarkfiWalletNativeError::OmrDetectionFailed("scheme unsupported".into());
        assert!(e.to_string().contains("scheme unsupported"));
    }

    #[test]
    fn error_trial_decrypt_failed_display() {
        let e = DarkfiWalletNativeError::TrialDecryptFailed("AEAD failure".into());
        assert!(e.to_string().contains("AEAD failure"));
    }

    #[test]
    fn all_error_variants_are_error_trait() {
        // Compile-time check that all variants implement std::error::Error
        fn assert_error<E: std::error::Error>(_e: E) {}
        assert_error(DarkfiWalletNativeError::WalletNotInitialized);
        assert_error(DarkfiWalletNativeError::InvalidBootstrapConfig);
        assert_error(DarkfiWalletNativeError::NativeDrkUnavailable("x".into()));
        assert_error(DarkfiWalletNativeError::ConnectionFailed("x".into()));
        assert_error(DarkfiWalletNativeError::SyncFailed("x".into()));
        assert_error(DarkfiWalletNativeError::CryptoError("x".into()));
        assert_error(DarkfiWalletNativeError::NetworkTimeout("x".into()));
        assert_error(DarkfiWalletNativeError::ServerUnavailable("x".into()));
        assert_error(DarkfiWalletNativeError::InvalidAddress("x".into()));
        assert_error(DarkfiWalletNativeError::InsufficientFunds("x".into()));
        assert_error(DarkfiWalletNativeError::TransactionBuildFailed("x".into()));
        assert_error(DarkfiWalletNativeError::OmrDetectionFailed("x".into()));
        assert_error(DarkfiWalletNativeError::TrialDecryptFailed("x".into()));
        assert_error(DarkfiWalletNativeError::FeatureDisabled("x".into()));
    }

    #[test]
    fn error_feature_disabled_display() {
        let e = DarkfiWalletNativeError::FeatureDisabled("darkirc".into());
        assert!(e.to_string().contains("darkirc"));
    }

    #[cfg(not(feature = "darkirc"))]
    #[test]
    fn darkirc_disabled_fails_closed() {
        assert!(matches!(
            start_darkirc(String::new(), DarkircTransport::Direct, 0, None),
            Err(DarkfiWalletNativeError::FeatureDisabled(ref f)) if f == "darkirc"
        ));
        assert!(matches!(
            register_dm_contact("alice".into(), vec![], vec![], None),
            Err(DarkfiWalletNativeError::FeatureDisabled(ref f)) if f == "darkirc"
        ));
        assert!(matches!(
            send_chat_message("#test".into(), "alice".into(), "hi".into()),
            Err(DarkfiWalletNativeError::FeatureDisabled(ref f)) if f == "darkirc"
        ));
        assert_eq!(darkirc_status(), "disabled");
    }

    #[cfg(not(feature = "nym"))]
    #[test]
    fn nym_disabled_fails_closed_without_mutating_transport() {
        assert!(matches!(
            start_nym_proxy("127.0.0.1:1080".into()),
            Err(DarkfiWalletNativeError::FeatureDisabled(ref f)) if f == "nym"
        ));
        let before = transport_snapshot_json();
        assert!(
            transport_manager::apply(transport_manager::TransportKind::Nym, 1080, 9050).is_err()
        );
        assert_eq!(transport_snapshot_json(), before);
    }

    #[test]
    fn direct_disabled_refuses_clearnet_wallet_open() {
        transport_set_direct_disabled(true);
        let mut cfg = sample_config();
        cfg.lightwallet_server_url = "https://lw.darkfi.xyz:9067".into();
        cfg.lightwallet_tls_pin_sha256 = Some(vec![0u8; 32]);
        cfg.use_tor = false;
        cfg.use_nym = false;
        let res = DarkfiWalletHandle::new(cfg);
        transport_set_direct_disabled(false);
        assert!(matches!(
            res,
            Err(DarkfiWalletNativeError::NativeDrkUnavailable(_))
        ));
    }

    #[test]
    fn light_sync_state_names_the_reason_unifomr_stopped() {
        let engine = crate::lightwallet_sync::SyncEngine::new("http://127.0.0.1:9067".into());
        engine.set_omr_available(true);
        engine.choose_sync_type();
        let dto: DrkLightSyncState = engine.snapshot().into();
        assert_eq!(dto.sync_method, SyncMethod::TrialDecrypt);
        assert_eq!(dto.fallback_reason, SyncFallbackReason::None);
        assert!(dto.fallback_user_message.is_empty());

        engine.set_omr_overflow(Some(41));
        let dto: DrkLightSyncState = engine.snapshot().into();
        assert_eq!(dto.fallback_reason, SyncFallbackReason::OmrWindowOverflow);
        assert_eq!(dto.omr_overflow_height, Some(41));
        assert_eq!(dto.status, "Error");
        assert_eq!(dto.fallback_user_message, dto.status_message);
    }
}
