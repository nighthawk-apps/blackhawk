//! Runtime backend trait and live `blackhawk` implementation for `blackhawk-mcp`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use blackhawk::lightwallet_client::{
    proto_major_mismatch, set_default_socks5_proxy, validate_compact_block, LightwalletClient,
    CLIENT_PROTO_VERSION,
};
use blackhawk::transactions::SCHEDULE_TRANSFER_FEE_ATOMIC;
use blackhawk::{stop_arti_proxy, DarkfiWalletHandle, DrkBootstrapConfig};
use serde::{Deserialize, Serialize};

use crate::config::{validate_chain_name_for_network, validate_endpoint_and_pins, McpConfig};
use crate::policy::{
    check_fee_covered, check_spend_allowed, check_synced_for_onchain_op, decode_tx_hash_hex,
    format_atomic_drk, SpendSyncCheck, MAX_TX_LIST_LIMIT,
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
    /// Whether strict UnifOMR + streaming Batch PIR sync is enforced.
    pub strict_omr_only: bool,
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OmrCapabilitiesDto {
    /// Whether server-side UnifOMR detection is enabled.
    pub enabled: bool,
    /// Advertised OMR scheme (`"unifomr-v2"` when enabled).
    pub scheme: String,
    /// Informational server false-positive rate.
    pub false_positive_rate: f64,
    /// Maximum block span per digest request.
    pub max_range_per_request: u32,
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
    /// Active sync mode (`TrialDecryption`, `Omr`, etc.).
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

/// Live backend backed by `blackhawk::lightwallet_client::LightwalletClient`
/// and optional `blackhawk::DarkfiWalletHandle`.
pub struct LiveDarkfiBackend {
    summary: RuntimeConfigSummaryDto,
    network: String,
    spend_policy: crate::policy::SpendPolicy,
    client: LightwalletClient,
    wallet: Mutex<Option<DarkfiWalletHandle>>,
    walletless_tor_started: AtomicBool,
}

impl LiveDarkfiBackend {
    /// Construct and validate a live backend from [`McpConfig`].
    pub fn new(mut config: McpConfig) -> Result<Self, String> {
        let validated_url = validate_endpoint_and_pins(&config.lightwallet_url, &config.tls_pins)?;
        config.lightwallet_url = validated_url;
        config.spend_policy.validate()?;

        blackhawk::lightwallet_client::remember_tls_pins(&config.lightwallet_url, &config.tls_pins);

        let mut walletless_tor_started = false;
        let strict_omr_only = config
            .wallet
            .as_ref()
            .map(|w| w.strict_omr_only)
            .unwrap_or(false);

        let handle = if let Some(w) = config.wallet.take() {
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

            let bootstrap = DrkBootstrapConfig {
                network: config.network.clone(),
                mnemonic: w.mnemonic.to_vec(),
                wallet_db_path: w.wallet_db_path.to_string_lossy().into_owned(),
                cache_path: w.cache_path.to_string_lossy().into_owned(),
                wallet_pass: w.wallet_pass.to_string(),
                lightwallet_server_url: config.lightwallet_url.clone(),
                birthday_height: w.birthday_height,
                lightwallet_tls_pin_sha256: if config.tls_pins.is_empty() {
                    None
                } else {
                    Some(
                        config
                            .tls_pins
                            .iter()
                            .flat_map(|p| p.iter().copied())
                            .collect(),
                    )
                },
                use_tor: config.use_tor,
                tor_socks_port: config.tor_socks_port,
                use_nym: false,
                nym_socks_port: 1080,
                darkfid_rpc_url: None,
                strict_omr_only: w.strict_omr_only,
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
                    let tor_dir = match &config.tor_cache_dir {
                        Some(d) => d.clone(),
                        None => std::env::temp_dir().join("blackhawk-mcp-tor-cache"),
                    };
                    std::fs::create_dir_all(&tor_dir).map_err(|e| {
                        format!(
                            "failed to create Tor cache directory {}: {e}",
                            tor_dir.display()
                        )
                    })?;
                    blackhawk::set_network_storage_dir(tor_dir.to_string_lossy().into_owned());
                    let socks_listen = format!("127.0.0.1:{}", config.tor_socks_port);
                    blackhawk::start_arti_proxy(socks_listen)
                        .map_err(|e| format!("failed to start Arti Tor proxy: {e}"))?;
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
            strict_omr_only,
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
        })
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
        let info = smol::block_on(self.client.get_light_info())?;
        if info.proto_version_mismatch
            || proto_major_mismatch(&info.proto_version, CLIENT_PROTO_VERSION)
        {
            return Err(format!(
                "lightwalletd proto_version `{}` is incompatible with client `{CLIENT_PROTO_VERSION}` (hard stop)",
                info.proto_version
            ));
        }
        validate_chain_name_for_network(&self.network, &info.chain_name)?;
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
        let tip = smol::block_on(self.client.get_chain_tip())?;
        Ok(ChainTipDto {
            height: tip.height,
            hash: hex::encode(&tip.hash),
            prev_hash: hex::encode(&tip.prev_hash),
            timestamp: tip.timestamp,
        })
    }

    fn omr_capabilities(&self) -> Result<OmrCapabilitiesDto, String> {
        let caps = smol::block_on(self.client.get_omr_capabilities())?;
        Ok(OmrCapabilitiesDto {
            enabled: caps.enabled,
            scheme: caps.scheme,
            false_positive_rate: caps.false_positive_rate,
            max_range_per_request: caps.max_range_per_request,
        })
    }

    fn get_block(&self, height: u32) -> Result<CompactBlockSummaryDto, String> {
        let block = smol::block_on(self.client.get_block(height))?;
        validate_compact_block(&block)?;
        let mut total_outputs = 0usize;
        let mut total_nullifiers = 0usize;
        let mut txs = Vec::with_capacity(block.txs.len());
        for tx in &block.txs {
            total_outputs = total_outputs.saturating_add(tx.outputs.len());
            total_nullifiers = total_nullifiers.saturating_add(tx.nullifiers.len());
            let fee_i64 = i64::try_from(tx.fee).unwrap_or(i64::MAX);
            txs.push(CompactTxSummaryDto {
                tx_hash: hex::encode(&tx.tx_hash),
                output_count: tx.outputs.len(),
                nullifier_count: tx.nullifiers.len(),
                fee_atomic: tx.fee,
                fee_drk: format_atomic_drk(fee_i64),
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

    fn check_transaction(&self, tx_hash_hex: &str) -> Result<TransactionCheckDto, String> {
        let hash_bytes = decode_tx_hash_hex(tx_hash_hex)?;
        let found = smol::block_on(self.client.get_transaction(&hash_bytes))?;
        Ok(TransactionCheckDto {
            tx_hash: hex::encode(hash_bytes),
            found: found.is_some(),
            byte_len: found.map(|b| b.len()),
        })
    }

    fn get_tree_state(&self, height: u32) -> Result<TreeStateSummaryDto, String> {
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
            let normalized_token = token_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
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
        self.with_wallet(|handle| {
            let recipient_trimmed = recipient.trim();
            let amount_trimmed = amount.trim();
            let normalized_token = token_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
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
                .map_err(|e| e.to_string())?;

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
        let dao_trimmed = dao_name.trim();
        let amount_trimmed = amount.trim();
        if dao_trimmed.is_empty() {
            return Err("dao_name must not be empty".to_string());
        }
        let normalized_token = token_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.with_wallet(|handle| {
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
            check_spend_allowed(
                &self.spend_policy,
                amount_trimmed,
                normalized_token.as_deref(),
                &sync_check,
                confirmed_drk_atomic,
                SCHEDULE_TRANSFER_FEE_ATOMIC,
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
        let normalized_token = token_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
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
    }
}
