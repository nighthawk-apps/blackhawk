//! Exact decimal-to-atomic conversions, hex decoding, and fail-closed spend policy guards.

use serde::{Deserialize, Serialize};

/// Number of atomic units in 1 DRK (`10^8`).
pub const ATOMIC_PER_DRK: i64 = 100_000_000;

/// Maximum single stdio JSON-RPC line accepted from stdin (256 KiB).
pub const MAX_MCP_LINE_BYTES: usize = 256 * 1024;

/// Default transaction history limit when caller omits `limit`.
pub const DEFAULT_TX_LIST_LIMIT: usize = 25;

/// Hard upper bound on returned transaction history entries per call.
pub const MAX_TX_LIST_LIMIT: usize = 200;

/// Spend and mutation authorization limits configured at process startup.
///
/// Defaults are fail-closed: all on-chain mutations, key exports, and spends
/// are disabled until explicitly enabled via startup CLI flags or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpendPolicy {
    /// Whether `darkfi_send_transfer` is allowed at all.
    pub allow_spend: bool,
    /// Maximum single-transaction amount in atomic units when spending is enabled.
    pub max_send_atomic: i64,
    /// Whether spending non-DRK tokens is allowed (requires `allow_spend`).
    pub allow_token_spend: bool,
    /// Whether custom asset creation/mint/freeze tools are enabled.
    pub allow_token_admin: bool,
    /// Whether DAO write/governance tools (`create`, `fund`, `propose`, `vote`, `exec`, `import`) are enabled.
    pub allow_dao_write: bool,
    /// Whether `darkfi_dao_export_role` (returning sensitive DAO role secret keys) is enabled.
    pub allow_dao_key_export: bool,
}

impl SpendPolicy {
    /// Validate internal consistency of the startup spend and mutation policy.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_send_atomic < 0 {
            return Err("max_send_atomic must not be negative".to_string());
        }
        if self.allow_spend && self.max_send_atomic <= 0 {
            return Err(
                "allow_spend requires a positive max_send_atomic (--max-send-atomic / DARKFI_MCP_MAX_SEND_ATOMIC)"
                    .to_string(),
            );
        }
        if self.allow_token_spend && !self.allow_spend {
            return Err("allow_token_spend requires allow_spend to also be enabled".to_string());
        }
        Ok(())
    }

    /// Return `true` if any wallet mutation or key-export capability is enabled.
    pub fn has_any_wallet_mutation(&self) -> bool {
        self.allow_spend
            || self.allow_token_admin
            || self.allow_dao_write
            || self.allow_dao_key_export
    }
}

/// Minimal sync state snapshot required by [`check_spend_allowed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendSyncCheck {
    /// Human-readable sync status (`"Synced"` when caught up).
    pub status: String,
    /// Scanned block count reported by `sync_snapshot`.
    pub scanned_blocks: i64,
    /// Reported lightwalletd chain tip height.
    pub chain_tip: i64,
    /// Whether server `proto_version` is incompatible with `blackhawk`.
    pub proto_version_mismatch: bool,
}

/// Parse a strictly positive decimal DRK/token amount string into atomic units (`10^-8`).
///
/// Rejects empty strings, explicit signs (`+`/`-`), non-digit characters,
/// multiple decimal points, more than 8 fractional digits, zero values, and `i64` overflow.
pub fn parse_drk_amount_atomic(amount: &str) -> Result<i64, String> {
    let trimmed = amount.trim();
    if trimmed.is_empty() {
        return Err("amount must not be empty".to_string());
    }
    if trimmed.starts_with('+') || trimmed.starts_with('-') {
        return Err("amount must be an unsigned positive decimal string".to_string());
    }

    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err("amount must contain at most one decimal point".to_string());
            }
            if w.is_empty() && f.is_empty() {
                return Err("invalid empty decimal amount".to_string());
            }
            (w, f)
        }
        None => (trimmed, ""),
    };

    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("amount must contain only ASCII digits and optional '.'".to_string());
    }
    if frac_str.len() > 8 {
        return Err("amount supports at most 8 decimal places".to_string());
    }

    let whole_val: i128 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<i128>()
            .map_err(|_| "whole amount digits exceed integer range".to_string())?
    };

    let mut padded_frac = frac_str.to_string();
    while padded_frac.len() < 8 {
        padded_frac.push('0');
    }
    let frac_val: i128 = if padded_frac.is_empty() {
        0
    } else {
        padded_frac
            .parse::<i128>()
            .map_err(|_| "fractional amount digits invalid".to_string())?
    };

    let total = whole_val
        .checked_mul(i128::from(ATOMIC_PER_DRK))
        .and_then(|v| v.checked_add(frac_val))
        .ok_or_else(|| "amount overflows integer range".to_string())?;

    if total <= 0 {
        return Err("amount must be greater than zero".to_string());
    }
    i64::try_from(total).map_err(|_| "amount exceeds i64 atomic limit".to_string())
}

/// Format unsigned atomic units (`10^-8`) into an exact base-10 decimal string without floats.
pub fn format_u64_atomic_drk(atomic: u64) -> String {
    if atomic == 0 {
        return "0".to_string();
    }
    let unit = ATOMIC_PER_DRK as u64;
    let whole = atomic / unit;
    let frac = atomic % unit;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:08}");
    let trimmed_frac = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed_frac}")
}

/// Format signed atomic units (`10^-8`) into an exact base-10 decimal string without floats.
pub fn format_atomic_drk(atomic: i64) -> String {
    if atomic == 0 {
        return "0".to_string();
    }
    let sign = if atomic < 0 { "-" } else { "" };
    format!("{sign}{}", format_u64_atomic_drk(atomic.unsigned_abs()))
}

/// Decode a 64-character hex-encoded 32-byte transaction hash.
pub fn decode_tx_hash_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid tx hash hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "tx hash must decode to 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verify that the wallet is synced cleanly against a compatible lightwalletd server.
pub fn check_synced_for_onchain_op(sync: &SpendSyncCheck) -> Result<(), String> {
    if sync.proto_version_mismatch {
        return Err("server proto_version mismatch (hard stop)".to_string());
    }
    if sync.status != "Synced" || sync.chain_tip <= 0 || sync.scanned_blocks < sync.chain_tip {
        return Err(format!(
            "wallet is not synced yet (status={}, scanned_blocks={}, chain_tip={})",
            sync.status, sync.scanned_blocks, sync.chain_tip
        ));
    }
    Ok(())
}

/// Verify that confirmed DRK covers `fee_atomic`.
pub fn check_fee_covered(confirmed_drk_atomic: i64, fee_atomic: i64) -> Result<(), String> {
    if fee_atomic < 0 || confirmed_drk_atomic < 0 {
        return Err("invalid negative fee or balance reported by wallet".to_string());
    }
    if confirmed_drk_atomic < fee_atomic {
        return Err(format!(
            "insufficient confirmed DRK balance for fee: have {confirmed_drk_atomic} atomic, need {fee_atomic} atomic"
        ));
    }
    Ok(())
}

/// Trim a token argument. Empty or `DRK` (any case) means native DRK (`None`),
/// so naming the native coin is not mistaken for a custom token.
pub fn normalize_token(token_id: Option<&str>) -> Option<&str> {
    token_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DRK"))
}

/// Fail-fast check for spend and custom-token spend capability flags before
/// touching wallet state, sync snapshots, or fee estimators.
pub fn check_spend_capability(policy: &SpendPolicy, token_id: Option<&str>) -> Result<(), String> {
    if !policy.allow_spend {
        return Err(
            "spending is disabled in read-only mode (restart with --allow-spend and --max-send-atomic to enable)"
                .to_string(),
        );
    }

    let normalized_token = normalize_token(token_id);
    if normalized_token.is_some() && !policy.allow_token_spend {
        return Err(
            "custom token transfers are disabled (restart with --allow-token-spend to allow non-DRK transfers)"
                .to_string(),
        );
    }
    Ok(())
}

/// A proposal asks a DAO treasury to pay `amount`. When a limit per transfer is
/// set, the agent may not propose more than it may send. The limit is in DRK and
/// says nothing about another token, so those need `allow_token_spend`.
pub fn check_proposed_payment(
    policy: &SpendPolicy,
    amount: &str,
    token_id: Option<&str>,
) -> Result<(), String> {
    if normalize_token(token_id).is_some() && !policy.allow_token_spend {
        return Err(
            "proposals that pay a custom token are disabled (restart with --allow-token-spend to allow them)"
                .to_string(),
        );
    }
    let atomic = parse_drk_amount_atomic(amount)?;
    if policy.max_send_atomic > 0 && atomic > policy.max_send_atomic {
        return Err(format!(
            "proposed amount {atomic} atomic exceeds configured max_send_atomic limit {}",
            policy.max_send_atomic
        ));
    }
    Ok(())
}

/// Enforce every safety and balance invariant before building or broadcasting a transfer.
pub fn check_spend_allowed(
    policy: &SpendPolicy,
    amount_str: &str,
    token_id: Option<&str>,
    sync: &SpendSyncCheck,
    confirmed_drk_atomic: i64,
    fee_atomic: i64,
) -> Result<i64, String> {
    check_spend_capability(policy, token_id)?;
    let normalized_token = normalize_token(token_id);

    let amount_atomic = parse_drk_amount_atomic(amount_str)?;
    if policy.max_send_atomic <= 0 || amount_atomic > policy.max_send_atomic {
        return Err(format!(
            "requested amount {amount_atomic} atomic exceeds configured max_send_atomic limit {}",
            policy.max_send_atomic
        ));
    }

    check_synced_for_onchain_op(sync)?;
    check_fee_covered(confirmed_drk_atomic, fee_atomic)?;

    if normalized_token.is_none() {
        let required = amount_atomic
            .checked_add(fee_atomic)
            .ok_or_else(|| "amount + fee overflows i64".to_string())?;
        if confirmed_drk_atomic < required {
            return Err(format!(
                "insufficient confirmed DRK balance: have {confirmed_drk_atomic} atomic, need {required} atomic (amount {amount_atomic} + fee {fee_atomic})"
            ));
        }
    }

    Ok(amount_atomic)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synced_state() -> SpendSyncCheck {
        SpendSyncCheck {
            status: "Synced".to_string(),
            scanned_blocks: 100,
            chain_tip: 100,
            proto_version_mismatch: false,
        }
    }

    #[test]
    fn parse_drk_amount_atomic_accepts_valid_and_rejects_bad_inputs() {
        assert_eq!(parse_drk_amount_atomic("1").unwrap(), 100_000_000);
        assert_eq!(parse_drk_amount_atomic(" 0.0542 ").unwrap(), 5_420_000);
        assert_eq!(parse_drk_amount_atomic("0.00000001").unwrap(), 1);
        assert_eq!(parse_drk_amount_atomic(".5").unwrap(), 50_000_000);
        assert_eq!(parse_drk_amount_atomic("12.").unwrap(), 1_200_000_000);

        for bad in [
            "",
            "   ",
            "0",
            "0.0",
            "0.00000000",
            "-1",
            "+1",
            "1.000000001",
            "1.2.3",
            "1e5",
            "abc",
            ".",
            "99999999999999",
        ] {
            assert!(
                parse_drk_amount_atomic(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn format_atomic_drk_handles_edges_without_floats() {
        assert_eq!(format_atomic_drk(0), "0");
        assert_eq!(format_atomic_drk(100_000_000), "1");
        assert_eq!(format_atomic_drk(5_420_000), "0.0542");
        assert_eq!(format_atomic_drk(1), "0.00000001");
        assert_eq!(format_atomic_drk(-150_000_000), "-1.5");
        assert!(!format_atomic_drk(i64::MIN).is_empty());

        assert_eq!(format_u64_atomic_drk(0), "0");
        assert_eq!(format_u64_atomic_drk(1), "0.00000001");
        assert_eq!(format_u64_atomic_drk(5_420_000), "0.0542");
        assert_eq!(format_u64_atomic_drk(100_000_000), "1");
        assert_eq!(
            format_u64_atomic_drk(i64::MAX as u64 + 1),
            "92233720368.54775808"
        );
        assert_eq!(format_u64_atomic_drk(u64::MAX), "184467440737.09551615");
    }

    #[test]
    fn decode_tx_hash_hex_validates_length_and_chars() {
        let valid = "ab".repeat(32);
        assert_eq!(decode_tx_hash_hex(&valid).unwrap(), [0xab; 32]);
        assert!(decode_tx_hash_hex("ab").is_err());
        assert!(decode_tx_hash_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn a_proposal_stays_within_the_transfer_limit_when_one_is_set() {
        let mut policy = SpendPolicy {
            allow_dao_write: true,
            ..Default::default()
        };
        assert!(check_proposed_payment(&policy, "500", None).is_ok());
        assert!(check_proposed_payment(&policy, "0", None).is_err());
        policy.max_send_atomic = 100_000_000;
        assert!(check_proposed_payment(&policy, "1", Some("DRK")).is_ok());
        assert!(check_proposed_payment(&policy, "1.00000001", None).is_err());
        assert!(check_proposed_payment(&policy, "1", Some("token")).is_err());
        policy.allow_token_spend = true;
        assert!(check_proposed_payment(&policy, "1", Some("token")).is_ok());
    }

    #[test]
    fn check_spend_allowed_enforces_all_guards() {
        let sync = synced_state();
        let ro = SpendPolicy::default();
        assert!(check_spend_allowed(&ro, "0.1", None, &sync, 50_000_000, 5_420_000).is_err());

        let policy = SpendPolicy {
            allow_spend: true,
            max_send_atomic: 20_000_000,
            allow_token_spend: false,
            ..Default::default()
        };

        // Exceeds configured per-tx cap
        assert!(check_spend_allowed(&policy, "0.21", None, &sync, 500_000_000, 5_420_000).is_err());
        // Proto mismatch
        let mut bad_proto = sync.clone();
        bad_proto.proto_version_mismatch = true;
        assert!(
            check_spend_allowed(&policy, "0.1", None, &bad_proto, 500_000_000, 5_420_000).is_err()
        );
        // Not synced yet
        let mut unsynced = sync.clone();
        unsynced.scanned_blocks = 99;
        assert!(
            check_spend_allowed(&policy, "0.1", None, &unsynced, 500_000_000, 5_420_000).is_err()
        );
        // Insufficient balance including fee
        assert!(check_spend_allowed(&policy, "0.1", None, &sync, 15_419_999, 5_420_000).is_err());
        // Token spend disallowed
        assert!(check_spend_allowed(
            &policy,
            "0.1",
            Some("MyToken"),
            &sync,
            50_000_000,
            5_420_000
        )
        .is_err());
        // Naming DRK is native DRK, and still needs amount + fee.
        for drk in ["DRK", " drk "] {
            assert!(
                check_spend_allowed(&policy, "0.1", Some(drk), &sync, 15_420_000, 5_420_000)
                    .is_ok()
            );
            assert!(
                check_spend_allowed(&policy, "0.1", Some(drk), &sync, 15_419_999, 5_420_000)
                    .is_err()
            );
        }
        // Exact success boundary
        assert_eq!(
            check_spend_allowed(&policy, "0.1", None, &sync, 15_420_000, 5_420_000).unwrap(),
            10_000_000
        );

        let token_policy = SpendPolicy {
            allow_spend: true,
            max_send_atomic: 20_000_000,
            allow_token_spend: true,
            ..Default::default()
        };
        assert_eq!(
            check_spend_allowed(
                &token_policy,
                "0.1",
                Some("MyToken"),
                &sync,
                5_420_000,
                5_420_000
            )
            .unwrap(),
            10_000_000
        );
    }

    #[test]
    fn synced_and_fee_checks_reject_unsynced_and_insufficient_drk() {
        let sync = synced_state();
        assert!(check_synced_for_onchain_op(&sync).is_ok());

        let mut unsynced = sync.clone();
        unsynced.status = "Syncing".to_string();
        assert!(check_synced_for_onchain_op(&unsynced).is_err());

        let mut bad_proto = sync;
        bad_proto.proto_version_mismatch = true;
        assert!(check_synced_for_onchain_op(&bad_proto).is_err());

        assert!(check_fee_covered(5_420_000, 5_420_000).is_ok());
        assert!(check_fee_covered(5_419_999, 5_420_000).is_err());
        assert!(check_fee_covered(-1, 5_420_000).is_err());
        assert!(check_fee_covered(5_420_000, -1).is_err());

        let mut invalid = SpendPolicy::default();
        assert!(!invalid.has_any_wallet_mutation());
        invalid.allow_token_admin = true;
        assert!(invalid.has_any_wallet_mutation());
        assert!(invalid.validate().is_ok());
    }
}
