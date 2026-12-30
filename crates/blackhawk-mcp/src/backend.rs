//! Runtime backend trait and live `blackhawk` implementation for `blackhawk-mcp`.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use blackhawk::lightwallet_client::{
    proto_major_mismatch, set_default_socks5_proxy, validate_compact_block, LightCompactBlock,
    LightServerInfo, LightwalletClient, CLIENT_PROTO_VERSION,
};
use blackhawk::transactions::SCHEDULE_TRANSFER_FEE_ATOMIC;
use blackhawk::{stop_arti_proxy, DarkfiWalletHandle, DrkBootstrapConfig};
use serde::{Deserialize, Serialize};

use crate::config::{validate_chain_name_for_network, validate_endpoint_and_pins, McpConfig};
use crate::policy::{
    check_fee_covered, check_spend_allowed, check_spend_capability, check_synced_for_onchain_op,
    decode_tx_hash_hex, format_atomic_drk, format_u64_atomic_drk, normalize_token, SpendSyncCheck,
    MAX_TX_LIST_LIMIT,
};

/// Non-secret summary of the active `blackhawk-mcp` runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeConfigSummaryDto {
    /// Configured network (`testnet`, `mainnet`, or `localnet`).
    pub network: String,
    /// Lightwalletd endpoint URL.
    pub lightwallet_url: String,
    /// Number of configured TLS leaf pins.
    pub tls_pin_count: usize,
    /// Whether embedded Arti Tor routing is enabled.
    pub use_tor: bool,
    /// Whether an active local wallet is opened.
    pub wallet_configured: bool,
    /// How the wallet finds its notes: `trial-decryption` (standard) or the
    /// experimental `unifomr`.
    pub sync_method: String,
    /// Whether the wallet syncs with UnifOMR v4 instead of trial decryption.
    pub unifomr_v4_enabled: bool,
    /// Whether spending (`darkfi_send_transfer` / `darkfi_dao_fund`) is permitted.
    pub allow_spend: bool,
    /// Maximum single-transaction spend amount in atomic units.
    pub max_send_atomic: i64,
    /// Whether custom non-DRK token transfers are permitted.
    pub allow_token_spend: bool,
    /// Whether custom token generate/mint/freeze tools are permitted.
    pub allow_token_admin: bool,
    /// Whether DAO write/governance tools are permitted.
    pub allow_dao_write: bool,
    /// Whether `darkfi_dao_export_role` secret TOML export is permitted.
    pub allow_dao_key_export: bool,
    /// Compiled `blackhawk` lightwallet gRPC protocol version.
    pub client_proto_version: String,
}

/// Summary returned by `darkfi_network_info` (`GetLightInfo`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkInfoDto {
    /// Lightwalletd server version string.
    pub server_version: String,
    /// Server protocol version string.
    pub proto_version: String,
    /// Client compiled protocol version string.
    pub client_proto_version: String,
    /// Whether protocol major version differs from client.
    pub proto_version_mismatch: bool,
    /// Server chain identifier (e.g. `darkfi-testnet`).
    pub chain_name: String,
    /// Current best block height.
    pub chain_tip_height: u32,
    /// Target block interval in seconds.
    pub block_target: u32,
    /// Best block hash (hex).
    pub best_block_hash: String,
    /// Backing `darkfid` version string.
    pub backend_version: String,
    /// Whether server advertises UnifOMR support.
    pub omr_supported: bool,
    /// Unix timestamp of server's last successful `darkfid` tip poll.
    pub tip_fetched_unix: u64,
}

/// Summary returned by `darkfi_chain_tip` (`GetChainTip`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainTipDto {
    /// Block height at chain tip.
    pub height: u32,
    /// Tip block header hash (hex).
    pub hash: String,
    /// Previous block header hash (hex).
    pub prev_hash: String,
    /// Block timestamp (Unix seconds).
    pub timestamp: u64,
}

/// Summary returned by `darkfi_omr_capabilities` (`GetOmrCapabilities`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OmrCapabilitiesDto {
    /// Whether server-side UnifOMR detection is enabled.
    pub enabled: bool,
    /// Advertised scheme (`"unifomr-v4"` when enabled).
    pub scheme: String,
}

/// Compact transaction summary inside [`CompactBlockSummaryDto`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactTxSummaryDto {
    /// Transaction hash (hex).
    pub tx_hash: String,
    /// Number of Money outputs in the compact transaction.
    pub output_count: usize,
    /// Number of revealed nullifiers in the compact transaction.
    pub nullifier_count: usize,
    /// Fee in atomic units.
    pub fee_atomic: u64,
    /// Exact decimal DRK fee string.
    pub fee_drk: String,
}

/// Validated compact block summary returned by `darkfi_get_block`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactBlockSummaryDto {
    /// Block height.
    pub height: u32,
    /// Header hash (hex).
    pub hash: String,
    /// Previous header hash (hex).
    pub prev_hash: String,
    /// Block timestamp (Unix seconds).
    pub timestamp: u64,
    /// Compact transaction count.
    pub tx_count: usize,
    /// Total Money outputs across all compact transactions in the block.
    pub total_outputs: usize,
    /// Total nullifiers across all compact transactions in the block.
    pub total_nullifiers: usize,
    /// Per-transaction summaries.
    pub txs: Vec<CompactTxSummaryDto>,
}

/// Summary returned by `darkfi_check_transaction` (`GetTransaction`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionCheckDto {
    /// Normalized 64-char hex transaction hash.
    pub tx_hash: String,
    /// Whether the transaction exists in lightwalletd mempool or mined blocks.
    pub found: bool,
    /// Serialized transaction byte length when present.
    pub byte_len: Option<usize>,
}

/// Authenticated Merkle tree state summary returned by `darkfi_get_tree_state`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeStateSummaryDto {
    /// Block height of the tree state.
    pub height: u32,
    /// Block header hash (hex).
    pub block_hash: String,
    /// Authenticated state root (hex).
    pub state_root: String,
    /// Whether this height is a retained snapshot checkpoint.
    pub is_checkpoint: bool,
    /// Serialized Money Merkle tree byte length.
    pub tree_data_bytes: usize,
}

/// Circuit metadata summary entry returned by `darkfi_lookup_zkas`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZkasSummaryDto {
    /// Circuit namespace within the contract.
    pub namespace: String,
    /// Compiled `.zk.bin` byte length.
    pub bincode_bytes: usize,
}

/// Wallet sync status returned by `darkfi_wallet_sync_status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatusDto {
    /// High-level sync status (`"Synced"`, `"Syncing"`, `"Connecting"`, etc.).
    pub status: String,
    /// Human-readable status details.
    pub status_message: String,
    /// Active sync mode (`Trial decryption`, `OMR`, etc.).
    pub sync_type: String,
    /// Total blocks scanned so far.
    pub scanned_blocks: i64,
    /// Highest scanned block height.
    pub scanned_height: i64,
    /// Chain tip reported by lightwalletd.
    pub chain_tip: i64,
    /// True when status is `"Synced"` and `scanned_blocks >= chain_tip > 0`.
    pub synced: bool,
    /// Whether the connected server advertises UnifOMR.
    pub omr_available: bool,
    /// Block at which UnifOMR stopped because one window holds more payments
    /// than a request returns. Balances miss everything from there on until the
    /// wallet runs without `--unifomr-v4`.
    pub omr_overflow_height: Option<u32>,
    /// Whether the connected server failed protocol major-version negotiation.
    pub proto_version_mismatch: bool,
}

/// Per-token balance entry inside [`BalanceDto`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenBalanceDto {
    /// Token ID string.
    pub token_id: String,
    /// Optional token display alias/label.
    pub display_label: Option<String>,
    /// Balance in atomic units.
    pub balance_atomic: i64,
}

/// Confirmed DRK and token balances returned by `darkfi_wallet_balance`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceDto {
    /// Confirmed native DRK balance in atomic units.
    pub confirmed_drk_atomic: i64,
    /// Exact decimal confirmed DRK string.
    pub confirmed_drk: String,
    /// Token balances known to the wallet.
    pub tokens: Vec<TokenBalanceDto>,
}

/// Wallet receiving addresses returned by `darkfi_wallet_addresses`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletAddressesDto {
    /// Default primary deposit address.
    pub primary_deposit_address: String,
    /// All derived wallet addresses.
    pub addresses: Vec<String>,
}

/// Wallet transaction history row returned by `darkfi_wallet_transactions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionRecordDto {
    /// Transaction hash (hex).
    pub tx_hash: String,
    /// Status string (`Confirmed`, `PendingBroadcast`, etc.).
    pub status: String,
    /// Mined block height, or `-1` while unmined.
    pub block_height: i64,
    /// Unix time of the block in seconds, when known.
    #[serde(default)]
    pub timestamp_unix: Option<u64>,
    /// Transaction fee in atomic units.
    pub fee_atomic: i64,
    /// Exact decimal DRK fee string.
    pub fee_drk: String,
    /// Whether this wallet initiated the transaction.
    pub is_sent: bool,
    /// Signed net value in atomic units.
    pub net_value_atomic: i64,
    /// Exact decimal signed DRK net value string.
    pub net_value_drk: String,
    /// Human-readable contract call summary.
    pub contract_summary: String,
    /// Recipient address when recorded on outgoing transfer.
    pub recipient_address: Option<String>,
}

/// Fee estimation result returned by `darkfi_estimate_fee`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeEstimateDto {
    /// Validated transfer fee in atomic units.
    pub fee_atomic: i64,
    /// Exact decimal DRK fee string.
    pub fee_drk: String,
    /// Schedule constant used for lightwalletd transactions.
    pub schedule_fee_atomic: i64,
}

/// Transfer submission result returned by `darkfi_send_transfer`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferResultDto {
    /// Broadcast transaction hash (hex).
    pub tx_hash: String,
    /// Recipient address.
    pub recipient: String,
    /// Sent amount in atomic units.
    pub amount_atomic: i64,
    /// Exact decimal sent amount string.
    pub amount_drk: String,
    /// Token ID (`"DRK"` when `token_id` was omitted).
    pub token_id: String,
    /// Fee paid in atomic units.
    pub fee_atomic: i64,
    /// Exact decimal fee string.
    pub fee_drk: String,
    /// Whether `broadcast_transfer` confirmed mempool presence before returning.
    pub mempool_confirmed: bool,
}

/// Imported DAO summary returned by `darkfi_dao_list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaoSummaryDto {
    /// DAO alias/name.
    pub name: String,
    /// DAO bulla (Base58).
    pub bulla_b58: String,
    /// Governance token ID.
    pub gov_token_id: String,
    /// Human-readable quorum display string.
    pub quorum_display: String,
    /// Human-readable proposer limit display string.
    pub proposer_limit_display: String,
    /// Required approval percentage.
    pub approval_ratio_percent: f64,
    /// Block height at which DAO was minted.
    pub mint_height: i64,
    /// Whether this wallet holds proposer authority.
    pub can_propose: bool,
    /// Whether this wallet holds voting tokens.
    pub can_vote: bool,
    /// Whether this wallet holds exec authority.
    pub can_exec: bool,
}

/// DAO proposal summary entry returned by `darkfi_dao_proposals`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaoProposalSummaryDto {
    /// Proposal bulla (Base58).
    pub proposal_bulla_b58: String,
    /// Parent DAO name.
    pub dao_name: String,
    /// Parent DAO bulla (Base58).
    pub dao_bulla_b58: String,
    /// Number of early-exec auth calls.
    pub auth_call_count: u32,
    /// Voting duration in block windows.
    pub duration_blockwindows: u64,
    /// Creation block window.
    pub creation_blockwindow: u64,
    /// Proposal mint height.
    pub mint_height: i64,
    /// Proposal execution height (`-1` if unexecuted).
    pub exec_height: i64,
    /// Whether proposal has been executed.
    pub is_executed: bool,
    /// One-line proposal summary.
    pub summary_line: String,
    /// Votes so far; absent when the wallet cannot read them.
    pub tally: Option<DaoTallyDto>,
}

/// Votes on a DAO proposal, in governance tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaoTallyDto {
    /// Yes votes.
    pub yes: String,
    /// No votes.
    pub no: String,
    /// Votes that must be cast for the result to count.
    pub quorum: String,
    /// Votes still missing to reach the quorum.
    pub missing: String,
    /// Share of yes votes in percent.
    pub yes_percent: f64,
    /// Share of yes votes the DAO asks for.
    pub needed_percent: f64,
    /// Whether a payout is accepted once voting ends.
    pub passing: bool,
    /// Whether a payout is accepted while voting is open.
    pub passing_early: bool,
    /// How this wallet voted, if it did.
    pub own_vote: Option<bool>,
    /// This wallet's vote was sent and is not in a block yet.
    pub own_vote_pending: bool,
}

impl From<blackhawk::DrkDaoTally> for DaoTallyDto {
    fn from(tally: blackhawk::DrkDaoTally) -> Self {
        Self {
            yes: tally.yes_display,
            no: tally.no_display,
            quorum: tally.quorum_display,
            missing: tally.missing_display,
            yes_percent: tally.yes_percent,
            needed_percent: tally.needed_percent,
            passing: tally.passing,
            passing_early: tally.passing_early,
            own_vote: tally.own_vote,
            own_vote_pending: tally.own_vote_pending,
        }
    }
}

/// Mint authority summary returned by `darkfi_token_list_authorities`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintAuthorityDto {
    /// Token ID string.
    pub token_id: String,
    /// Optional local alias assigned to the token.
    pub alias: Option<String>,
    /// Whether minting for this token has been permanently frozen.
    pub frozen: bool,
}

/// Full DAO proposal detail returned when `proposal_bulla_b58` is queried.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DaoProposalDetailDto {
    /// Proposal bulla (Base58).
    pub proposal_bulla_b58: String,
    /// Parent DAO name.
    pub dao_name: String,
    /// Parent DAO bulla (Base58).
    pub dao_bulla_b58: String,
    /// Number of early-exec auth calls.
    pub auth_call_count: u32,
    /// Voting duration in block windows.
    pub duration_blockwindows: u64,
    /// Creation block window.
    pub creation_blockwindow: u64,
    /// Proposal mint height.
    pub mint_height: i64,
    /// Proposal execution height (`-1` if unexecuted).
    pub exec_height: i64,
    /// Whether proposal has been executed.
    pub is_executed: bool,
    /// One-line proposal summary.
    pub summary_line: String,
    /// Votes so far; absent when the wallet cannot read them.
    pub tally: Option<DaoTallyDto>,
    /// Transaction hash that created the proposal, if known.
    pub propose_tx_hash: Option<String>,
    /// Transaction hash that executed the proposal, if known.
    pub exec_tx_hash: Option<String>,
    /// Whether plaintext call metadata is available locally.
    pub has_plaintext_data: bool,
}

/// Abstraction over network and wallet operations used by [`crate::mcp::McpServer`].
pub trait DarkfiBackend {
    /// Return a non-secret summary of the active runtime configuration.
    fn runtime_config(&self) -> RuntimeConfigSummaryDto;

    /// Query `GetLightInfo` and enforce protocol major-version & chain-name checks.
    fn network_info(&self) -> Result<NetworkInfoDto, String>;

    /// Query `GetChainTip`.
    fn chain_tip(&self) -> Result<ChainTipDto, String>;

    /// Query `GetOmrCapabilities`.
    fn omr_capabilities(&self) -> Result<OmrCapabilitiesDto, String>;

    /// Query `GetBlock(height)` and run client compact-block validation.
    fn get_block(&self, height: u32) -> Result<CompactBlockSummaryDto, String>;

    /// Query `GetTransaction(tx_hash)` in mempool or mined chain.
    fn check_transaction(&self, tx_hash_hex: &str) -> Result<TransactionCheckDto, String>;

    /// Query `GetTreeState(height)` and authenticate `state_root`.
    fn get_tree_state(&self, height: u32) -> Result<TreeStateSummaryDto, String>;

    /// Query `LookupZkas(contract_id)`.
    fn lookup_zkas(&self, contract_id: &str) -> Result<Vec<ZkasSummaryDto>, String>;

    /// Read wallet sync snapshot (`SyncStatusDto`).
    fn wallet_sync_status(&self) -> Result<SyncStatusDto, String>;

    /// Read wallet confirmed DRK and token balances.
    fn wallet_balance(&self) -> Result<BalanceDto, String>;

    /// Read primary deposit address and derived HD address list.
    fn wallet_addresses(&self) -> Result<WalletAddressesDto, String>;

    /// Derive and return a new HD receiving address.
    fn wallet_new_address(&self) -> Result<String, String>;

    /// List up to `limit` wallet transactions.
    fn wallet_transactions(&self, limit: usize) -> Result<Vec<TransactionRecordDto>, String>;

    /// Validate transfer parameters and estimate fee using schedule constants.
    fn wallet_estimate_fee(
        &self,
        recipient: &str,
        amount: &str,
        token_id: Option<&str>,
        payment_memo: Option<&str>,
    ) -> Result<FeeEstimateDto, String>;

    /// Build, prove, and broadcast a transfer when permitted by startup spend policy.
    fn wallet_send_transfer(
        &self,
        recipient: &str,
        amount: &str,
        token_id: Option<&str>,
        payment_memo: Option<&str>,
    ) -> Result<TransferResultDto, String>;

    /// List imported DAOs in the local wallet.
    fn wallet_list_daos(&self) -> Result<Vec<DaoSummaryDto>, String>;

    /// List known DAO proposals, optionally filtered by `dao_name`.
    fn wallet_list_proposals(
        &self,
        dao_name: Option<&str>,
    ) -> Result<Vec<DaoProposalSummaryDto>, String>;

    /// Fetch full details of a DAO proposal by Base58 bulla.
    fn wallet_get_proposal(&self, proposal_bulla_b58: &str)
        -> Result<DaoProposalDetailDto, String>;

    /// Look up locally persisted payment memo for a transaction hash.
    fn wallet_tx_memo(&self, tx_hash: &str) -> Result<Option<String>, String>;

    /// Look up locally persisted outgoing recipient address for a transaction hash.
    fn wallet_tx_recipient(&self, tx_hash: &str) -> Result<Option<String>, String>;

    /// List token mint authorities held by the local wallet.
    fn wallet_list_mint_authorities(&self) -> Result<Vec<MintAuthorityDto>, String>;

    /// Generate a new local token mint authority with an optional alias.
    fn wallet_token_generate(&self, alias: Option<&str>) -> Result<String, String>;

    /// Mint custom token units to `recipient` when permitted by `--allow-token-admin`.
    fn wallet_token_mint(
        &self,
        token_id: &str,
        amount: &str,
        recipient: &str,
    ) -> Result<String, String>;

    /// Permanently freeze minting for `token_id` when permitted by `--allow-token-admin`.
    fn wallet_token_freeze(&self, token_id: &str) -> Result<String, String>;

    /// Return formatted treasury lines for an imported DAO.
    fn wallet_dao_treasury(&self, dao_name: &str) -> Result<String, String>;

    /// Create and mint a new DAO on-chain when permitted by `--allow-dao-write`.
    fn wallet_dao_create(
        &self,
        name: &str,
        proposer_limit: &str,
        quorum: &str,
        early_exec_quorum: Option<&str>,
        approval_ratio: f64,
        gov_token_id: &str,
    ) -> Result<String, String>;

    /// Fund an imported DAO treasury when permitted by `--allow-dao-write` and spend limits.
    fn wallet_dao_fund(
        &self,
        dao_name: &str,
        amount: &str,
        token_id: Option<&str>,
    ) -> Result<String, String>;

    /// Create an on-chain DAO transfer proposal when permitted by `--allow-dao-write`.
    fn wallet_dao_propose_transfer(
        &self,
        dao_name: &str,
        duration_blockwindows: u64,
        amount: &str,
        token_id: Option<&str>,
        recipient: &str,
    ) -> Result<String, String>;

    /// Cast a vote on a DAO proposal when permitted by `--allow-dao-write`.
    fn wallet_dao_vote(&self, proposal_bulla_b58: &str, vote_yes: bool) -> Result<String, String>;

    /// Execute an approved DAO proposal when permitted by `--allow-dao-write`.
    fn wallet_dao_exec(&self, proposal_bulla_b58: &str) -> Result<String, String>;

    /// Import a DAO configuration TOML into the local wallet when permitted by `--allow-dao-write`.
    fn wallet_dao_import(&self, name: &str, toml: &str) -> Result<String, String>;

    /// Export sensitive DAO role secret TOML (`proposer`, `voter`, `executor`, `all`) when
    /// permitted by `--allow-dao-key-export`.
    fn wallet_dao_export_role(&self, dao_name: &str, role: &str) -> Result<String, String>;

    /// Shut down background sync/proxy tasks cleanly.
    fn shutdown(&self) {}
}

#[cfg(unix)]
fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` has no preconditions and returns the caller's effective UID.
    unsafe { geteuid() }
}

#[cfg(unix)]
pub(crate) fn validate_private_dir_metadata(
    path: &Path,
    is_symlink: bool,
    is_dir: bool,
    uid: u32,
    expected_uid: u32,
    mode: u32,
) -> Result<(), String> {
    if is_symlink {
        return Err(format!(
            "refusing symlink as private Tor cache directory: {}",
            path.display()
        ));
    }
    if !is_dir {
        return Err(format!(
            "Tor cache path is not a directory: {}",
            path.display()
        ));
    }
    if uid != expected_uid {
        return Err(format!(
            "refusing Tor cache directory {} owned by uid {uid} (expected {expected_uid})",
            path.display()
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "refusing group/other-writable Tor cache directory {} (mode {:04o})",
            path.display(),
            mode & 0o7777
        ));
    }
    Ok(())
}

/// What to do with an owned Tor cache directory other users can read or enter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LooseMode {
    /// A path the operator named: refuse it, never change its permissions.
    Refuse,
    /// A directory this program manages: tighten it to `0o700`.
    Tighten,
}

fn verify_private_tor_dir(path: &Path, loose: LooseMode) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        format!(
            "failed to inspect Tor cache directory {}: {e}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.mode();
        validate_private_dir_metadata(
            path,
            meta.file_type().is_symlink(),
            meta.is_dir(),
            meta.uid(),
            current_euid(),
            mode,
        )?;
        if mode & 0o077 != 0 {
            if loose == LooseMode::Refuse {
                return Err(format!(
                    "refusing Tor cache directory {} with mode {:04o}: other users can access it. \
                     Run `chmod 700` on it, or choose a directory used only for this cache",
                    path.display(),
                    mode & 0o7777
                ));
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    format!(
                        "failed to tighten Tor cache directory {} permissions to 0700: {e}",
                        path.display()
                    )
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = loose;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink as private Tor cache directory: {}",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "Tor cache path is not a directory: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn ensure_private_dir(path: &Path, loose: LooseMode) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => verify_private_tor_dir(path, loose),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(path) {
                Ok(()) => verify_private_tor_dir(path, loose),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    verify_private_tor_dir(path, loose)
                }
                Err(e) => Err(format!(
                    "failed to create private Tor cache directory {}: {e}",
                    path.display()
                )),
            }
        }
        Err(err) => Err(format!(
            "failed to inspect Tor cache directory {}: {err}",
            path.display()
        )),
    }
}

fn create_unique_ephemeral_tor_dir(base: &Path) -> Result<PathBuf, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u32(pid);
        h1.write_u64(seq);
        let a = h1.finish();
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(a);
        let b = h2.finish();
        let candidate = base.join(format!("blackhawk-mcp-tor-{pid}-{a:016x}{b:016x}"));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                // Bind a private lock sentinel using `create_new` inside the freshly
                // created 0o700 directory so the directory cannot have been pre-planted.
                let sentinel = candidate.join(".owner");
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(&sentinel).map_err(|e| {
                    format!(
                        "failed to initialize private Tor cache sentinel {}: {e}",
                        sentinel.display()
                    )
                })?;
                verify_private_tor_dir(&candidate, LooseMode::Tighten)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create unique private Tor cache directory in {}: {e}",
                    base.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted attempts to create a unique private Tor cache directory in {}",
        base.display()
    ))
}

/// Resolve and prepare the walletless Tor cache directory.
///
/// Order of precedence:
/// 1. Explicit `--tor-cache-dir` / `DARKFI_TOR_CACHE_DIR`
/// 2. `$XDG_STATE_HOME/blackhawk-mcp/tor`
/// 3. `$HOME/.local/state/blackhawk-mcp/tor`
/// 4. Unique private `0o700` directory under `fallback_base` (never shared `/tmp/blackhawk-mcp-tor-cache`)
///
/// Returns `(dir_path, is_ephemeral_fallback)`.
pub(crate) fn resolve_tor_cache_dir_with_env(
    configured: Option<&Path>,
    env_get: impl Fn(&str) -> Option<String>,
    fallback_base: &Path,
) -> Result<(PathBuf, bool), String> {
    if let Some(dir) = configured {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create Tor cache parent directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
        }
        ensure_private_dir(dir, LooseMode::Refuse)?;
        return Ok((dir.to_path_buf(), false));
    }

    let state_root = env_get("XDG_STATE_HOME")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env_get("HOME")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|home| PathBuf::from(home).join(".local").join("state"))
        });

    if let Some(root) = state_root {
        std::fs::create_dir_all(&root).map_err(|e| {
            format!(
                "failed to create user state directory {}: {e}",
                root.display()
            )
        })?;
        let app_dir = root.join("blackhawk-mcp");
        ensure_private_dir(&app_dir, LooseMode::Tighten)?;
        let tor_dir = app_dir.join("tor");
        ensure_private_dir(&tor_dir, LooseMode::Tighten)?;
        return Ok((tor_dir, false));
    }

    let unique = create_unique_ephemeral_tor_dir(fallback_base)?;
    Ok((unique, true))
}

/// Run `start`, removing `ephemeral_dir` when it fails so a failed Tor start
/// leaves nothing behind in the shared temporary directory.
fn start_or_remove_dir<E: std::fmt::Display>(
    ephemeral_dir: Option<&Path>,
    start: impl FnOnce() -> Result<(), E>,
) -> Result<(), String> {
    start().map_err(|e| {
        if let Some(dir) = ephemeral_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        format!("failed to start Arti Tor proxy: {e}")
    })
}

/// Validate a compact block fetched for `requested_height` and summarize it for MCP output.
pub fn summarize_compact_block(
    requested_height: u32,
    block: &LightCompactBlock,
) -> Result<CompactBlockSummaryDto, String> {
    validate_compact_block(block)?;
    if block.height != requested_height {
        return Err(format!(
            "GetBlock height mismatch: requested {requested_height}, got {}",
            block.height
        ));
    }
    let mut total_outputs = 0usize;
    let mut total_nullifiers = 0usize;
    let mut txs = Vec::with_capacity(block.txs.len());
    for tx in &block.txs {
        total_outputs = total_outputs.saturating_add(tx.outputs.len());
        total_nullifiers = total_nullifiers.saturating_add(tx.nullifiers.len());
        txs.push(CompactTxSummaryDto {
            tx_hash: hex::encode(&tx.tx_hash),
            output_count: tx.outputs.len(),
            nullifier_count: tx.nullifiers.len(),
            fee_atomic: tx.fee,
            fee_drk: format_u64_atomic_drk(tx.fee),
        });
    }
    Ok(CompactBlockSummaryDto {
        height: block.height,
        hash: hex::encode(&block.hash),
        prev_hash: hex::encode(&block.prev_hash),
        timestamp: block.timestamp,
        tx_count: txs.len(),
        total_outputs,
        total_nullifiers,
        txs,
    })
}

/// A failed broadcast may still have reached the network, and an agent that
/// simply retries would pay twice.
fn broadcast_error(err: &str) -> String {
    format!(
        "{err} The payment may still have been sent: check darkfi_wallet_transactions before \
         sending again."
    )
}

/// Live backend backed by `blackhawk::lightwallet_client::LightwalletClient`
/// and optional `blackhawk::DarkfiWalletHandle`.
pub struct LiveDarkfiBackend {
    summary: RuntimeConfigSummaryDto,
    network: String,
    spend_policy: crate::policy::SpendPolicy,
    client: LightwalletClient,
    wallet: Mutex<Option<DarkfiWalletHandle>>,
    walletless_tor_started: AtomicBool,
    ephemeral_tor_cache_dir: Mutex<Option<PathBuf>>,
    server_verified: AtomicBool,
}

impl LiveDarkfiBackend {
    /// Construct and validate a live backend from [`McpConfig`].
    pub fn new(mut config: McpConfig) -> Result<Self, String> {
        let validated_url = validate_endpoint_and_pins(&config.lightwallet_url, &config.tls_pins)?;
        config.lightwallet_url = validated_url;
        config.spend_policy.validate()?;

        blackhawk::lightwallet_client::remember_tls_pins(&config.lightwallet_url, &config.tls_pins);

        let mut walletless_tor_started = false;
        let mut ephemeral_tor_cache_dir = None;
        let unifomr_v4_enabled = config
            .wallet
            .as_ref()
            .map(|w| w.unifomr_v4_enabled)
            .unwrap_or(false);

        let handle = if let Some(mut w) = config.wallet.take() {
            std::fs::create_dir_all(&w.cache_path).map_err(|e| {
                format!(
                    "failed to create wallet cache directory {}: {e}",
                    w.cache_path.display()
                )
            })?;
            if let Some(parent) = w.wallet_db_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create wallet DB parent directory {}: {e}",
                        parent.display()
                    )
                })?;
            }

            let tls_pin_bytes = if config.tls_pins.is_empty() {
                None
            } else {
                Some(
                    config
                        .tls_pins
                        .iter()
                        .flat_map(|p| p.iter().copied())
                        .collect(),
                )
            };
            let wallet_db_path = w.wallet_db_path.to_string_lossy().into_owned();
            let cache_path = w.cache_path.to_string_lossy().into_owned();
            let birthday_height = w.birthday_height;
            let unifomr_v4 = w.unifomr_v4_enabled;
            // Move secret buffers out of `WalletConfig` directly into `DrkBootstrapConfig`
            // (which `DarkfiWalletHandle::new` wraps in `ZeroizeConfigGuard`) so no extra
            // heap copies of the mnemonic or passphrase are created.
            let mnemonic = std::mem::take(&mut *w.mnemonic);
            let wallet_pass = std::mem::take(&mut *w.wallet_pass);
            drop(w);

            let bootstrap = DrkBootstrapConfig {
                network: config.network.clone(),
                mnemonic,
                wallet_db_path,
                cache_path,
                wallet_pass,
                lightwallet_server_url: config.lightwallet_url.clone(),
                birthday_height,
                lightwallet_tls_pin_sha256: tls_pin_bytes,
                use_tor: config.use_tor,
                tor_socks_port: config.tor_socks_port,
                use_nym: false,
                nym_socks_port: 1080,
                darkfid_rpc_url: None,
                unifomr_v4_enabled: unifomr_v4,
            };

            let opened = DarkfiWalletHandle::new(bootstrap)
                .map_err(|e| format!("failed to open DarkFi wallet: {e}"))?;
            Some(opened)
        } else {
            if config.use_tor {
                let parsed = url::Url::parse(&config.lightwallet_url)
                    .map_err(|e| format!("invalid lightwallet URL: {e}"))?;
                let host = parsed.host_str().unwrap_or_default();
                if !blackhawk::lightwallet_client::is_loopback_host(host) {
                    let (tor_dir, is_ephemeral) = resolve_tor_cache_dir_with_env(
                        config.tor_cache_dir.as_deref(),
                        |k| std::env::var(k).ok(),
                        &std::env::temp_dir(),
                    )?;
                    if is_ephemeral {
                        ephemeral_tor_cache_dir = Some(tor_dir.clone());
                    }
                    blackhawk::set_network_storage_dir(tor_dir.to_string_lossy().into_owned());
                    let socks_listen = format!("127.0.0.1:{}", config.tor_socks_port);
                    start_or_remove_dir(ephemeral_tor_cache_dir.as_deref(), || {
                        blackhawk::start_arti_proxy(socks_listen).map(|_newly_started| ())
                    })?;
                    set_default_socks5_proxy(Some((
                        "127.0.0.1".to_string(),
                        config.tor_socks_port,
                    )));
                    walletless_tor_started = true;
                }
            }
            None
        };

        let summary = RuntimeConfigSummaryDto {
            network: config.network.clone(),
            lightwallet_url: config.lightwallet_url.clone(),
            tls_pin_count: config.tls_pins.len(),
            use_tor: config.use_tor,
            wallet_configured: handle.is_some(),
            sync_method: if unifomr_v4_enabled {
                "unifomr"
            } else {
                "trial-decryption"
            }
            .to_string(),
            unifomr_v4_enabled,
            allow_spend: config.spend_policy.allow_spend,
            max_send_atomic: config.spend_policy.max_send_atomic,
            allow_token_spend: config.spend_policy.allow_token_spend,
            allow_token_admin: config.spend_policy.allow_token_admin,
            allow_dao_write: config.spend_policy.allow_dao_write,
            allow_dao_key_export: config.spend_policy.allow_dao_key_export,
            client_proto_version: CLIENT_PROTO_VERSION.to_string(),
        };

        let client =
            LightwalletClient::from_endpoint_and_pins(&config.lightwallet_url, &config.tls_pins);

        Ok(Self {
            summary,
            network: config.network,
            spend_policy: config.spend_policy,
            client,
            wallet: Mutex::new(handle),
            walletless_tor_started: AtomicBool::new(walletless_tor_started),
            ephemeral_tor_cache_dir: Mutex::new(ephemeral_tor_cache_dir),
            server_verified: AtomicBool::new(false),
        })
    }

    fn verify_light_info(&self, info: &LightServerInfo) -> Result<(), String> {
        if info.proto_version_mismatch
            || proto_major_mismatch(&info.proto_version, CLIENT_PROTO_VERSION)
        {
            return Err(format!(
                "lightwalletd proto_version `{}` is incompatible with client `{CLIENT_PROTO_VERSION}` (hard stop)",
                info.proto_version
            ));
        }
        validate_chain_name_for_network(&self.network, &info.chain_name)?;
        self.server_verified.store(true, Ordering::Release);
        Ok(())
    }

    /// Check the server's `proto_version` and `chain_name` once per process,
    /// with or without a wallet. Wallet sync also accepts a localnet server for
    /// a testnet wallet, so it does not replace this check.
    pub(crate) fn ensure_server_verified_with(
        &self,
        fetch_info: impl FnOnce() -> Result<LightServerInfo, String>,
    ) -> Result<(), String> {
        if self.server_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        let info = fetch_info()?;
        self.verify_light_info(&info)
    }

    /// Tor needs up to two minutes on first start. Say so instead of letting
    /// every call run into its timeout.
    fn check_tor_ready(&self) -> Result<(), String> {
        if self.walletless_tor_started.load(Ordering::SeqCst) && !blackhawk::is_arti_running() {
            return Err(
                "Tor is still starting or could not start; try again in 30 seconds".to_string(),
            );
        }
        Ok(())
    }

    fn ensure_server_verified(&self) -> Result<(), String> {
        self.check_tor_ready()?;
        self.ensure_server_verified_with(|| smol::block_on(self.client.get_light_info()))
    }

    fn with_wallet<T>(
        &self,
        f: impl FnOnce(&DarkfiWalletHandle) -> Result<T, String>,
    ) -> Result<T, String> {
        let guard = self
            .wallet
            .lock()
            .map_err(|_| "wallet handle lock poisoned".to_string())?;
        let handle = guard.as_ref().ok_or_else(|| {
            "wallet is not configured; restart blackhawk-mcp with --wallet-dir, DARKFI_WALLET_MNEMONIC(_FILE), and DARKFI_WALLET_PASS(_FILE)"
                .to_string()
        })?;
        f(handle)
    }

    fn check_wallet_ready_and_fee(&self, handle: &DarkfiWalletHandle) -> Result<(), String> {
        self.ensure_server_verified()?;
        let light = handle.light_sync_snapshot();
        let snap = handle.sync_snapshot().map_err(|e| e.to_string())?;
        let sync_check = SpendSyncCheck {
            status: light.status,
            scanned_blocks: snap.scanned_blocks,
            chain_tip: snap.chain_tip,
            proto_version_mismatch: light.proto_version_mismatch,
        };
        check_synced_for_onchain_op(&sync_check)?;
        let confirmed_drk_atomic = handle
            .confirmed_balance_atomic()
            .map_err(|e| e.to_string())?;
        check_fee_covered(confirmed_drk_atomic, SCHEDULE_TRANSFER_FEE_ATOMIC)
    }
}

impl Drop for LiveDarkfiBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl DarkfiBackend for LiveDarkfiBackend {
    fn runtime_config(&self) -> RuntimeConfigSummaryDto {
        self.summary.clone()
    }

    fn network_info(&self) -> Result<NetworkInfoDto, String> {
        self.check_tor_ready()?;
        let info = smol::block_on(self.client.get_light_info())?;
        self.verify_light_info(&info)?;
        Ok(NetworkInfoDto {
            server_version: info.server_version,
            proto_version: info.proto_version,
            client_proto_version: CLIENT_PROTO_VERSION.to_string(),
            proto_version_mismatch: info.proto_version_mismatch,
            chain_name: info.chain_name,
            chain_tip_height: info.chain_tip_height,
            block_target: info.block_target,
            best_block_hash: hex::encode(&info.best_block_hash),
            backend_version: info.backend_version,
            omr_supported: info.omr_supported,
            tip_fetched_unix: info.tip_fetched_unix,
        })
    }

    fn chain_tip(&self) -> Result<ChainTipDto, String> {
        self.ensure_server_verified()?;
        let tip = smol::block_on(self.client.get_chain_tip())?;
        Ok(ChainTipDto {
            height: tip.height,
            hash: hex::encode(&tip.hash),
            prev_hash: hex::encode(&tip.prev_hash),
            timestamp: tip.timestamp,
        })
    }

    fn omr_capabilities(&self) -> Result<OmrCapabilitiesDto, String> {
        self.ensure_server_verified()?;
        let caps = smol::block_on(self.client.get_omr_capabilities()).map_err(|e| e.message)?;
        Ok(OmrCapabilitiesDto {
            enabled: caps.enabled,
            scheme: caps.scheme,
        })
    }

    fn get_block(&self, height: u32) -> Result<CompactBlockSummaryDto, String> {
        self.ensure_server_verified()?;
        let block = smol::block_on(self.client.get_block(height))?;
        summarize_compact_block(height, &block)
    }

    fn check_transaction(&self, tx_hash_hex: &str) -> Result<TransactionCheckDto, String> {
        let hash_bytes = decode_tx_hash_hex(tx_hash_hex)?;
        self.ensure_server_verified()?;
        let found = smol::block_on(self.client.get_transaction(&hash_bytes))?;
        Ok(TransactionCheckDto {
            tx_hash: hex::encode(hash_bytes),
            found: found.is_some(),
            byte_len: found.map(|b| b.len()),
        })
    }

    fn get_tree_state(&self, height: u32) -> Result<TreeStateSummaryDto, String> {
        self.ensure_server_verified()?;
        let ts = smol::block_on(self.client.get_authenticated_tree_state(height))?;
        Ok(TreeStateSummaryDto {
            height: ts.height,
            block_hash: hex::encode(&ts.block_hash),
            state_root: hex::encode(&ts.state_root),
            is_checkpoint: ts.is_checkpoint,
            tree_data_bytes: ts.tree_data.len(),
        })
    }

    fn lookup_zkas(&self, contract_id: &str) -> Result<Vec<ZkasSummaryDto>, String> {
        let trimmed = contract_id.trim();
        if trimmed.is_empty() {
            return Err("contract_id must not be empty".to_string());
        }
        self.ensure_server_verified()?;
        let entries = smol::block_on(self.client.lookup_zkas(trimmed))?;
        Ok(entries
            .into_iter()
            .map(|(namespace, bin)| ZkasSummaryDto {
                namespace,
                bincode_bytes: bin.len(),
            })
            .collect())
    }

    fn wallet_sync_status(&self) -> Result<SyncStatusDto, String> {
        self.with_wallet(|handle| {
            let light = handle.light_sync_snapshot();
            let snap = handle.sync_snapshot().map_err(|e| e.to_string())?;
            let synced = light.status == "Synced"
                && snap.chain_tip > 0
                && snap.scanned_blocks >= snap.chain_tip;
            Ok(SyncStatusDto {
                status: light.status,
                status_message: light.status_message,
                sync_type: light.sync_type,
                scanned_blocks: snap.scanned_blocks,
                scanned_height: light.scanned_height,
                chain_tip: snap.chain_tip,
                synced,
                omr_available: light.omr_available,
                omr_overflow_height: light.omr_overflow_height,
                proto_version_mismatch: light.proto_version_mismatch,
            })
        })
    }

    fn wallet_balance(&self) -> Result<BalanceDto, String> {
        self.with_wallet(|handle| {
            let confirmed = handle
                .confirmed_balance_atomic()
                .map_err(|e| e.to_string())?;
            let raw_tokens = handle.list_token_balances().map_err(|e| e.to_string())?;
            let tokens = raw_tokens
                .into_iter()
                .map(|t| TokenBalanceDto {
                    token_id: t.token_id,
                    display_label: t.display_label,
                    balance_atomic: t.balance_atomic,
                })
                .collect();
            Ok(BalanceDto {
                confirmed_drk_atomic: confirmed,
                confirmed_drk: format_atomic_drk(confirmed),
                tokens,
            })
        })
    }

    fn wallet_addresses(&self) -> Result<WalletAddressesDto, String> {
        self.with_wallet(|handle| {
            let primary_deposit_address = handle
                .primary_deposit_address()
                .map_err(|e| e.to_string())?;
            let addresses = handle.list_addresses().map_err(|e| e.to_string())?;
            Ok(WalletAddressesDto {
                primary_deposit_address,
                addresses,
            })
        })
    }

    fn wallet_new_address(&self) -> Result<String, String> {
        self.with_wallet(|handle| handle.generate_new_address().map_err(|e| e.to_string()))
    }

    fn wallet_transactions(&self, limit: usize) -> Result<Vec<TransactionRecordDto>, String> {
        let capped = limit.clamp(1, MAX_TX_LIST_LIMIT);
        self.with_wallet(|handle| {
            let records = handle.list_transactions().map_err(|e| e.to_string())?;
            Ok(records
                .into_iter()
                .take(capped)
                .map(|r| TransactionRecordDto {
                    tx_hash: r.tx_hash,
                    status: r.status,
                    block_height: r.block_height,
                    timestamp_unix: r.timestamp_unix,
                    fee_atomic: r.fee_atomic,
                    fee_drk: format_atomic_drk(r.fee_atomic),
                    is_sent: r.is_sent,
                    net_value_atomic: r.net_value_atomic,
                    net_value_drk: format_atomic_drk(r.net_value_atomic),
                    contract_summary: r.contract_summary,
                    recipient_address: r.recipient_address,
                })
                .collect())
        })
    }

    fn wallet_estimate_fee(
        &self,
        recipient: &str,
        amount: &str,
        token_id: Option<&str>,
        payment_memo: Option<&str>,
    ) -> Result<FeeEstimateDto, String> {
        self.with_wallet(|handle| {
            let normalized_token = normalize_token(token_id).map(str::to_string);
            let normalized_memo = payment_memo
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let fee_atomic = handle
                .estimate_transfer_fee(
                    recipient.trim().to_string(),
                    amount.trim().to_string(),
                    normalized_token,
                    normalized_memo,
                )
                .map_err(|e| e.to_string())?;
            Ok(FeeEstimateDto {
                fee_atomic,
                fee_drk: format_atomic_drk(fee_atomic),
                schedule_fee_atomic: SCHEDULE_TRANSFER_FEE_ATOMIC,
            })
        })
    }

    fn wallet_send_transfer(
        &self,
        recipient: &str,
        amount: &str,
        token_id: Option<&str>,
        payment_memo: Option<&str>,
    ) -> Result<TransferResultDto, String> {
        let normalized_token = normalize_token(token_id).map(str::to_string);
        check_spend_capability(&self.spend_policy, normalized_token.as_deref())?;
        self.with_wallet(|handle| {
            self.ensure_server_verified()?;
            let recipient_trimmed = recipient.trim();
            let amount_trimmed = amount.trim();
            let normalized_memo = payment_memo
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let light = handle.light_sync_snapshot();
            let snap = handle.sync_snapshot().map_err(|e| e.to_string())?;
            let sync_check = SpendSyncCheck {
                status: light.status,
                scanned_blocks: snap.scanned_blocks,
                chain_tip: snap.chain_tip,
                proto_version_mismatch: light.proto_version_mismatch,
            };

            let confirmed_drk_atomic = handle
                .confirmed_balance_atomic()
                .map_err(|e| e.to_string())?;

            let fee_atomic = handle
                .estimate_transfer_fee(
                    recipient_trimmed.to_string(),
                    amount_trimmed.to_string(),
                    normalized_token.clone(),
                    normalized_memo.clone(),
                )
                .map_err(|e| e.to_string())?;

            let amount_atomic = check_spend_allowed(
                &self.spend_policy,
                amount_trimmed,
                normalized_token.as_deref(),
                &sync_check,
                confirmed_drk_atomic,
                fee_atomic,
            )?;

            let tx_bytes = handle
                .build_transfer(
                    recipient_trimmed.to_string(),
                    amount_trimmed.to_string(),
                    normalized_token.clone(),
                    normalized_memo.clone(),
                )
                .map_err(|e| e.to_string())?;

            let tx_hash = handle
                .broadcast_transfer(
                    tx_bytes,
                    normalized_memo,
                    Some(recipient_trimmed.to_string()),
                )
                .map_err(|e| broadcast_error(&e.to_string()))?;

            Ok(TransferResultDto {
                tx_hash,
                recipient: recipient_trimmed.to_string(),
                amount_atomic,
                amount_drk: format_atomic_drk(amount_atomic),
                token_id: normalized_token.unwrap_or_else(|| "DRK".to_string()),
                fee_atomic,
                fee_drk: format_atomic_drk(fee_atomic),
                mempool_confirmed: true,
            })
        })
    }

    fn wallet_list_daos(&self) -> Result<Vec<DaoSummaryDto>, String> {
        self.with_wallet(|handle| {
            let daos = handle.list_daos().map_err(|e| e.to_string())?;
            Ok(daos
                .into_iter()
                .map(|d| DaoSummaryDto {
                    name: d.name,
                    bulla_b58: d.bulla_b58,
                    gov_token_id: d.gov_token_id,
                    quorum_display: d.quorum_display,
                    proposer_limit_display: d.proposer_limit_display,
                    approval_ratio_percent: d.approval_ratio_percent,
                    mint_height: d.mint_height,
                    can_propose: d.can_propose,
                    can_vote: d.can_vote,
                    can_exec: d.can_exec,
                })
                .collect())
        })
    }

    fn wallet_list_proposals(
        &self,
        dao_name: Option<&str>,
    ) -> Result<Vec<DaoProposalSummaryDto>, String> {
        self.with_wallet(|handle| {
            let name = dao_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let list = handle.list_proposals(name).map_err(|e| e.to_string())?;
            Ok(list
                .into_iter()
                .map(|p| DaoProposalSummaryDto {
                    proposal_bulla_b58: p.proposal_bulla_b58,
                    dao_name: p.dao_name,
                    dao_bulla_b58: p.dao_bulla_b58,
                    auth_call_count: p.auth_call_count,
                    duration_blockwindows: p.duration_blockwindows,
                    creation_blockwindow: p.creation_blockwindow,
                    mint_height: p.mint_height,
                    exec_height: p.exec_height,
                    is_executed: p.is_executed,
                    summary_line: p.summary_line,
                    tally: p.tally.map(Into::into),
                })
                .collect())
        })
    }

    fn wallet_get_proposal(
        &self,
        proposal_bulla_b58: &str,
    ) -> Result<DaoProposalDetailDto, String> {
        let trimmed = proposal_bulla_b58.trim();
        if trimmed.is_empty() {
            return Err("proposal_bulla_b58 must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            let p = handle
                .get_proposal(trimmed.to_string())
                .map_err(|e| e.to_string())?;
            Ok(DaoProposalDetailDto {
                proposal_bulla_b58: p.proposal_bulla_b58,
                dao_name: p.dao_name,
                dao_bulla_b58: p.dao_bulla_b58,
                auth_call_count: p.auth_call_count,
                duration_blockwindows: p.duration_blockwindows,
                creation_blockwindow: p.creation_blockwindow,
                mint_height: p.mint_height,
                exec_height: p.exec_height,
                is_executed: p.is_executed,
                summary_line: p.summary_line,
                tally: p.tally.map(Into::into),
                propose_tx_hash: p.propose_tx_hash,
                exec_tx_hash: p.exec_tx_hash,
                has_plaintext_data: p.has_plaintext_data,
            })
        })
    }

    fn wallet_tx_memo(&self, tx_hash: &str) -> Result<Option<String>, String> {
        let normalized = hex::encode(decode_tx_hash_hex(tx_hash)?);
        self.with_wallet(|handle| {
            handle
                .transaction_payment_memo(normalized)
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_tx_recipient(&self, tx_hash: &str) -> Result<Option<String>, String> {
        let normalized = hex::encode(decode_tx_hash_hex(tx_hash)?);
        self.with_wallet(|handle| {
            handle
                .transaction_recipient(normalized)
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_list_mint_authorities(&self) -> Result<Vec<MintAuthorityDto>, String> {
        self.with_wallet(|handle| {
            let list = handle.list_mint_authorities().map_err(|e| e.to_string())?;
            Ok(list
                .into_iter()
                .map(|m| MintAuthorityDto {
                    token_id: m.token_id,
                    alias: m.alias,
                    frozen: m.frozen,
                })
                .collect())
        })
    }

    fn wallet_token_generate(&self, alias: Option<&str>) -> Result<String, String> {
        if !self.spend_policy.allow_token_admin {
            return Err(
                "custom token admin operations are disabled (restart with --allow-token-admin to enable)"
                    .to_string(),
            );
        }
        let cleaned_alias = alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.with_wallet(|handle| {
            handle
                .token_generate(cleaned_alias)
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_token_mint(
        &self,
        token_id: &str,
        amount: &str,
        recipient: &str,
    ) -> Result<String, String> {
        if !self.spend_policy.allow_token_admin {
            return Err(
                "custom token admin operations are disabled (restart with --allow-token-admin to enable)"
                    .to_string(),
            );
        }
        let token_trimmed = token_id.trim();
        let amount_trimmed = amount.trim();
        let recipient_trimmed = recipient.trim();
        if token_trimmed.is_empty() || recipient_trimmed.is_empty() {
            return Err("token_id and recipient must not be empty".to_string());
        }
        crate::policy::parse_drk_amount_atomic(amount_trimmed)?;
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .token_mint(
                    token_trimmed.to_string(),
                    amount_trimmed.to_string(),
                    recipient_trimmed.to_string(),
                )
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_token_freeze(&self, token_id: &str) -> Result<String, String> {
        if !self.spend_policy.allow_token_admin {
            return Err(
                "custom token admin operations are disabled (restart with --allow-token-admin to enable)"
                    .to_string(),
            );
        }
        let token_trimmed = token_id.trim();
        if token_trimmed.is_empty() {
            return Err("token_id must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .token_freeze(token_trimmed.to_string())
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_treasury(&self, dao_name: &str) -> Result<String, String> {
        let trimmed = dao_name.trim();
        if trimmed.is_empty() {
            return Err("dao_name must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            handle
                .dao_treasury(trimmed.to_string())
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_create(
        &self,
        name: &str,
        proposer_limit: &str,
        quorum: &str,
        early_exec_quorum: Option<&str>,
        approval_ratio: f64,
        gov_token_id: &str,
    ) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        if name.trim().is_empty() || gov_token_id.trim().is_empty() {
            return Err("name and gov_token_id must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .dao_create(
                    name.trim().to_string(),
                    proposer_limit.trim().to_string(),
                    quorum.trim().to_string(),
                    early_exec_quorum.unwrap_or("").trim().to_string(),
                    approval_ratio,
                    gov_token_id.trim().to_string(),
                )
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_fund(
        &self,
        dao_name: &str,
        amount: &str,
        token_id: Option<&str>,
    ) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        let normalized_token = normalize_token(token_id).map(str::to_string);
        check_spend_capability(&self.spend_policy, normalized_token.as_deref())?;
        let dao_trimmed = dao_name.trim();
        let amount_trimmed = amount.trim();
        if dao_trimmed.is_empty() {
            return Err("dao_name must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            self.ensure_server_verified()?;
            let light = handle.light_sync_snapshot();
            let snap = handle.sync_snapshot().map_err(|e| e.to_string())?;
            let sync_check = SpendSyncCheck {
                status: light.status,
                scanned_blocks: snap.scanned_blocks,
                chain_tip: snap.chain_tip,
                proto_version_mismatch: light.proto_version_mismatch,
            };
            let confirmed_drk_atomic = handle
                .confirmed_balance_atomic()
                .map_err(|e| e.to_string())?;
            let fee_atomic = handle
                .estimate_transfer_fee(
                    handle
                        .primary_deposit_address()
                        .map_err(|e| e.to_string())?,
                    amount_trimmed.to_string(),
                    normalized_token.clone(),
                    None,
                )
                .unwrap_or(SCHEDULE_TRANSFER_FEE_ATOMIC);
            check_spend_allowed(
                &self.spend_policy,
                amount_trimmed,
                normalized_token.as_deref(),
                &sync_check,
                confirmed_drk_atomic,
                fee_atomic,
            )?;
            handle
                .dao_fund(
                    dao_trimmed.to_string(),
                    amount_trimmed.to_string(),
                    normalized_token,
                )
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_propose_transfer(
        &self,
        dao_name: &str,
        duration_blockwindows: u64,
        amount: &str,
        token_id: Option<&str>,
        recipient: &str,
    ) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        let dao_trimmed = dao_name.trim();
        let recipient_trimmed = recipient.trim();
        if dao_trimmed.is_empty() || recipient_trimmed.is_empty() {
            return Err("dao_name and recipient must not be empty".to_string());
        }
        crate::policy::check_proposed_payment(&self.spend_policy, amount, token_id)?;
        let normalized_token = normalize_token(token_id).map(str::to_string);
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .dao_propose_transfer(
                    dao_trimmed.to_string(),
                    duration_blockwindows,
                    amount.trim().to_string(),
                    normalized_token,
                    recipient_trimmed.to_string(),
                )
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_vote(&self, proposal_bulla_b58: &str, vote_yes: bool) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        let bulla = proposal_bulla_b58.trim();
        if bulla.is_empty() {
            return Err("proposal_bulla_b58 must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .dao_vote(bulla.to_string(), vote_yes)
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_exec(&self, proposal_bulla_b58: &str) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        let bulla = proposal_bulla_b58.trim();
        if bulla.is_empty() {
            return Err("proposal_bulla_b58 must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            self.check_wallet_ready_and_fee(handle)?;
            handle
                .dao_exec(bulla.to_string())
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_import(&self, name: &str, toml: &str) -> Result<String, String> {
        if !self.spend_policy.allow_dao_write {
            return Err(
                "DAO write operations are disabled (restart with --allow-dao-write to enable)"
                    .to_string(),
            );
        }
        let name_trimmed = name.trim();
        if name_trimmed.is_empty() || toml.trim().is_empty() {
            return Err("name and toml must not be empty".to_string());
        }
        self.with_wallet(|handle| {
            handle
                .dao_import(name_trimmed.to_string(), toml.to_string())
                .map_err(|e| e.to_string())
        })
    }

    fn wallet_dao_export_role(&self, dao_name: &str, role: &str) -> Result<String, String> {
        if !self.spend_policy.allow_dao_key_export {
            return Err(
                "DAO secret role key export is disabled (restart with --allow-dao-key-export to enable)"
                    .to_string(),
            );
        }
        let name_trimmed = dao_name.trim();
        let role_trimmed = role.trim();
        if name_trimmed.is_empty() {
            return Err("dao_name must not be empty".to_string());
        }
        if !matches!(role_trimmed, "proposer" | "voter" | "executor" | "all") {
            return Err("role must be one of: proposer, voter, executor, all".to_string());
        }
        self.with_wallet(|handle| {
            handle
                .dao_export_role(name_trimmed.to_string(), role_trimmed.to_string())
                .map_err(|e| e.to_string())
        })
    }

    fn shutdown(&self) {
        if let Ok(mut guard) = self.wallet.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.close();
                drop(handle);
            }
        }
        if self.walletless_tor_started.swap(false, Ordering::SeqCst) {
            set_default_socks5_proxy(None);
            stop_arti_proxy();
        }
        if let Ok(mut guard) = self.ephemeral_tor_cache_dir.lock() {
            if let Some(dir) = guard.take() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use blackhawk::lightwallet_client::{
        LightCompactBlock, LightCompactTx, LightServerInfo, CLIENT_PROTO_VERSION,
    };

    use super::*;
    use crate::config::{McpConfig, DEFAULT_LOCALNET_URL};
    use crate::policy::SpendPolicy;

    #[test]
    fn tor_cache_dir_defaults_to_private_per_user_or_unique_ephemeral() {
        let xdg_root = tempfile::tempdir().unwrap();
        let fallback_root = tempfile::tempdir().unwrap();

        // 1. $XDG_STATE_HOME/blackhawk-mcp/tor
        let (xdg_dir, is_eph) = resolve_tor_cache_dir_with_env(
            None,
            |k| {
                if k == "XDG_STATE_HOME" {
                    Some(xdg_root.path().to_string_lossy().into_owned())
                } else {
                    None
                }
            },
            fallback_root.path(),
        )
        .unwrap();
        assert!(!is_eph);
        assert_eq!(xdg_dir, xdg_root.path().join("blackhawk-mcp").join("tor"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::symlink_metadata(&xdg_dir).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // 2. $HOME/.local/state/blackhawk-mcp/tor
        let home_root = tempfile::tempdir().unwrap();
        let (home_dir, is_eph) = resolve_tor_cache_dir_with_env(
            None,
            |k| {
                if k == "HOME" {
                    Some(home_root.path().to_string_lossy().into_owned())
                } else {
                    None
                }
            },
            fallback_root.path(),
        )
        .unwrap();
        assert!(!is_eph);
        assert_eq!(
            home_dir,
            home_root
                .path()
                .join(".local")
                .join("state")
                .join("blackhawk-mcp")
                .join("tor")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::symlink_metadata(&home_dir).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // 3. Fallback creates distinct private 0o700 dirs, never shared /tmp/blackhawk-mcp-tor-cache.
        let (eph_a, is_eph_a) =
            resolve_tor_cache_dir_with_env(None, |_| None, fallback_root.path()).unwrap();
        let (eph_b, is_eph_b) =
            resolve_tor_cache_dir_with_env(None, |_| None, fallback_root.path()).unwrap();
        assert!(is_eph_a && is_eph_b);
        assert_ne!(eph_a, eph_b);
        assert_ne!(
            eph_a.file_name().and_then(|s| s.to_str()),
            Some("blackhawk-mcp-tor-cache")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::symlink_metadata(&eph_a).unwrap().mode() & 0o777,
                0o700
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tor_cache_dir_rejects_symlink_group_writable_and_non_owner() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let real_target = root.path().join("real");
        std::fs::create_dir(&real_target).unwrap();
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Symlink as explicit or default tor dir must fail closed.
        let link_path = root.path().join("tor-link");
        symlink(&real_target, &link_path).unwrap();
        let err =
            resolve_tor_cache_dir_with_env(Some(&link_path), |_| None, root.path()).unwrap_err();
        assert!(err.contains("symlink"), "{err}");

        // Group-writable directory must fail closed.
        let group_writable = root.path().join("group-writable");
        std::fs::create_dir(&group_writable).unwrap();
        std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = resolve_tor_cache_dir_with_env(Some(&group_writable), |_| None, root.path())
            .unwrap_err();
        assert!(err.contains("writable"), "{err}");

        // An explicit directory others can read is refused and left as it was.
        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = resolve_tor_cache_dir_with_env(Some(&shared), |_| None, root.path()).unwrap_err();
        assert!(err.contains("chmod 700"), "{err}");
        let mode = std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "an operator's directory must not be changed");

        // A missing explicit directory is created private and accepted.
        let created = root.path().join("nested").join("created");
        let (dir, is_eph) =
            resolve_tor_cache_dir_with_env(Some(&created), |_| None, root.path()).unwrap();
        assert!(!is_eph);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        // World-writable directory must fail closed.
        let world_writable = root.path().join("world-writable");
        std::fs::create_dir(&world_writable).unwrap();
        std::fs::set_permissions(&world_writable, std::fs::Permissions::from_mode(0o702)).unwrap();
        let err = resolve_tor_cache_dir_with_env(Some(&world_writable), |_| None, root.path())
            .unwrap_err();
        assert!(err.contains("writable"), "{err}");

        // Non-owner metadata check fails closed.
        let err = validate_private_dir_metadata(&real_target, false, true, 1000, 1001, 0o040700)
            .unwrap_err();
        assert!(err.contains("owned by uid"), "{err}");
    }

    #[test]
    fn failed_tor_start_removes_only_the_ephemeral_dir() {
        let root = tempfile::tempdir().unwrap();
        let (ephemeral, is_eph) =
            resolve_tor_cache_dir_with_env(None, |_| None, root.path()).unwrap();
        assert!(is_eph);

        start_or_remove_dir(Some(&ephemeral), || Ok::<(), String>(())).unwrap();
        assert!(ephemeral.is_dir(), "a successful start keeps the directory");

        let err = start_or_remove_dir(Some(&ephemeral), || Err("no bootstrap")).unwrap_err();
        assert!(err.contains("no bootstrap"), "{err}");
        assert!(!ephemeral.exists(), "a failed start must not leak it");

        let kept = root.path().join("kept");
        std::fs::create_dir(&kept).unwrap();
        start_or_remove_dir(None, || Err("no bootstrap")).unwrap_err();
        assert!(kept.is_dir());
    }

    #[test]
    fn broadcast_errors_warn_against_paying_twice() {
        let msg = broadcast_error("deadline exceeded.");
        assert!(msg.starts_with("deadline exceeded."), "{msg}");
        assert!(msg.contains("check darkfi_wallet_transactions"), "{msg}");
    }

    #[test]
    fn calls_while_tor_starts_fail_fast_with_a_reason() {
        let backend = LiveDarkfiBackend::new(McpConfig {
            network: "localnet".to_string(),
            lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
            tls_pins: Vec::new(),
            use_tor: false,
            tor_socks_port: 9050,
            tor_cache_dir: None,
            wallet: None,
            spend_policy: SpendPolicy::default(),
        })
        .unwrap();
        backend.walletless_tor_started.store(true, Ordering::SeqCst);
        for err in [
            backend.network_info().unwrap_err(),
            backend.chain_tip().unwrap_err(),
        ] {
            assert!(err.contains("Tor is still starting"), "{err}");
        }
    }

    #[test]
    fn summarize_compact_block_checks_height_and_formats_u64_max_fee() {
        let block = LightCompactBlock {
            height: 42,
            hash: vec![0xAA; 32],
            prev_hash: vec![0xBB; 32],
            timestamp: 1_766_000_000,
            txs: vec![LightCompactTx {
                tx_hash: vec![0xCC; 32],
                outputs: Vec::new(),
                nullifiers: Vec::new(),
                fee: u64::MAX,
            }],
        };
        let err = summarize_compact_block(43, &block).unwrap_err();
        assert!(err.contains("height mismatch"), "{err}");

        let ok = summarize_compact_block(42, &block).unwrap();
        assert_eq!(ok.height, 42);
        assert_eq!(ok.txs[0].fee_atomic, u64::MAX);
        assert_eq!(ok.txs[0].fee_drk, "184467440737.09551615");
    }

    #[test]
    fn server_verification_rejects_mismatches_and_caches_success() {
        check_server_verification(false);
    }

    /// A configured wallet must not switch the server check off.
    #[test]
    fn server_verification_also_runs_with_a_wallet_configured() {
        check_server_verification(true);
    }

    fn check_server_verification(wallet_configured: bool) {
        let mut backend = LiveDarkfiBackend::new(McpConfig {
            network: "localnet".to_string(),
            lightwallet_url: DEFAULT_LOCALNET_URL.to_string(),
            tls_pins: Vec::new(),
            use_tor: false,
            tor_socks_port: 9050,
            tor_cache_dir: None,
            wallet: None,
            spend_policy: SpendPolicy::default(),
        })
        .unwrap();
        backend.summary.wallet_configured = wallet_configured;

        let make_info = |chain_name: &str, proto_version: &str| LightServerInfo {
            server_version: "0.3.23".into(),
            chain_name: chain_name.into(),
            chain_tip_height: 100,
            block_target: 30,
            omr_supported: true,
            best_block_hash: vec![0u8; 32],
            backend_version: "0.5.0".into(),
            proto_version: proto_version.into(),
            proto_version_mismatch: false,
            tip_fetched_unix: 1_766_000_000,
            dao_vote_commitments: true,
        };

        // Wrong chain_name rejected and NOT cached.
        let calls = AtomicUsize::new(0);
        let err = backend
            .ensure_server_verified_with(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_info("darkfi-testnet", CLIENT_PROTO_VERSION))
            })
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Wrong proto major version rejected and NOT cached.
        let err = backend
            .ensure_server_verified_with(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_info("darkfi-localnet", "2.2.0"))
            })
            .unwrap_err();
        assert!(err.contains("incompatible"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Matching localnet + proto 4.0.0 succeeds and caches verification.
        backend
            .ensure_server_verified_with(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_info("darkfi-localnet", CLIENT_PROTO_VERSION))
            })
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Subsequent queries reuse cached result without another GetLightInfo RPC.
        backend
            .ensure_server_verified_with(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("should not be called once verified".into())
            })
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
