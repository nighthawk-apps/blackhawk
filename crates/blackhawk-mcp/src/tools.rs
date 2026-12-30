//! MCP tool schemas, annotations, resource definitions, and call dispatcher.

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::backend::DarkfiBackend;
use crate::policy::{DEFAULT_TX_LIST_LIMIT, MAX_TX_LIST_LIMIT};

/// Result of dispatching an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolDispatchResult {
    /// Successful tool invocation producing structured JSON content.
    Success(Value),
    /// Domain/runtime failure returned inside MCP `isError: true` result payload.
    ToolError(String),
    /// Unknown tool name (`-32602 Invalid params`).
    UnknownTool(String),
    /// Invalid or missing tool arguments, returned with `isError: true` so the
    /// model can read the reason and correct the call.
    InvalidParams(String),
}

fn annotations(read_only: bool, destructive: bool, idempotent: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world
    })
}

/// Return the 30 MCP tool definitions exposed by `blackhawk-mcp`.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "darkfi_network_info",
            "description": "Query GetLightInfo on darkfi-lightwalletd and verify protocol version 4.x and chain_name compatibility.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_chain_tip",
            "description": "Fetch the current DarkFi chain tip height, block hash, prev_hash, and timestamp from lightwalletd.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_omr_capabilities",
            "description": "Query lightwalletd UnifOMR detection capabilities (enabled, scheme).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_get_block",
            "description": "Fetch and validate a compact DarkFi block at the given height via lightwalletd.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "height": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 4294967295u64,
                        "description": "Block height to fetch."
                    }
                },
                "required": ["height"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_check_transaction",
            "description": "Check whether a 32-byte DarkFi transaction hash (64 hex chars) exists in lightwalletd mempool or mined chain.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_hash": {
                        "type": "string",
                        "description": "64-character hex transaction hash."
                    }
                },
                "required": ["tx_hash"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_get_tree_state",
            "description": "Fetch and authenticate the Money Merkle tree state_root at the tip or a retained 1024-block checkpoint height.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "height": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 4294967295u64,
                        "description": "Tip height or retained checkpoint height."
                    }
                },
                "required": ["height"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_lookup_zkas",
            "description": "Look up compiled zkas circuit namespaces and byte sizes for a Base58 DarkFi contract ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "contract_id": {
                        "type": "string",
                        "description": "Base58-encoded DarkFi contract ID."
                    }
                },
                "required": ["contract_id"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, true)
        }),
        json!({
            "name": "darkfi_wallet_sync_status",
            "description": "Inspect local wallet sync status, scanned height, chain tip, sync method, and proto mismatch flag.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_wallet_balance",
            "description": "Return confirmed native DRK balance (atomic + decimal) and token balances from the local wallet.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_wallet_addresses",
            "description": "Return the wallet primary deposit address and all derived HD receiving addresses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_wallet_new_address",
            "description": "Derive and store a fresh HD receiving address in the local wallet.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(false, false, false, false)
        }),
        json!({
            "name": "darkfi_wallet_transactions",
            "description": "List recent local wallet transaction history rows (default limit 25, max 200).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "Maximum number of transactions to return (1..=200)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_estimate_fee",
            "description": "Validate recipient, amount, optional token ID, and payment memo, and return the lightwallet transfer schedule fee.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recipient": {
                        "type": "string",
                        "description": "Target DarkFi address matching wallet network."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Positive decimal amount string (up to 8 decimal places)."
                    },
                    "token_id": {
                        "type": "string",
                        "description": "Optional token ID or alias (omit for native DRK)."
                    },
                    "payment_memo": {
                        "type": "string",
                        "description": "Optional UTF-8 payment memo."
                    }
                },
                "required": ["recipient", "amount"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_send_transfer",
            "description": "Build, prove, and broadcast a shielded DarkFi transfer when spending is explicitly enabled with --allow-spend and --max-send-atomic. Proving can take over a minute. After a timeout or an error, check darkfi_wallet_transactions before sending again: the first payment may have gone through.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recipient": {
                        "type": "string",
                        "description": "Target DarkFi address matching wallet network."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Positive decimal amount string (up to 8 decimal places)."
                    },
                    "token_id": {
                        "type": "string",
                        "description": "Optional token ID or alias (omit for DRK; other tokens require --allow-token-spend)."
                    },
                    "payment_memo": {
                        "type": "string",
                        "description": "Optional UTF-8 payment memo."
                    }
                },
                "required": ["recipient", "amount"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_list",
            "description": "List DAOs imported into the local wallet along with governance permissions.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_dao_proposals",
            "description": "List DAO proposals (optionally filtered by dao_name) or inspect a single proposal by proposal_bulla_b58.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dao_name": {
                        "type": "string",
                        "description": "Optional DAO name filter when listing proposals."
                    },
                    "proposal_bulla_b58": {
                        "type": "string",
                        "description": "Optional Base58 proposal bulla to inspect full proposal detail."
                    }
                },
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_wallet_tx_memo",
            "description": "Read locally persisted outgoing or received payment memo for a 64-char hex transaction hash.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_hash": {
                        "type": "string",
                        "description": "64-character hex transaction hash."
                    }
                },
                "required": ["tx_hash"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_wallet_tx_recipient",
            "description": "Read locally persisted recipient address recorded for an outgoing 64-char hex transaction hash.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_hash": {
                        "type": "string",
                        "description": "64-character hex transaction hash."
                    }
                },
                "required": ["tx_hash"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_token_list_authorities",
            "description": "List custom token mint authorities held in the local wallet, including aliases and frozen status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_token_generate",
            "description": "Generate and store a new custom token mint authority in the local wallet (requires --allow-token-admin).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": {
                        "type": "string",
                        "description": "Optional local alias for the generated token ID."
                    }
                },
                "additionalProperties": false
            },
            "annotations": annotations(false, false, false, false)
        }),
        json!({
            "name": "darkfi_token_mint",
            "description": "Mint units of a custom token for which this wallet holds mint authority (requires --allow-token-admin and DRK fee balance).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token_id": {
                        "type": "string",
                        "description": "Token ID or alias."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Positive decimal token amount (up to 8 decimals)."
                    },
                    "recipient": {
                        "type": "string",
                        "description": "Recipient DarkFi address matching wallet network."
                    }
                },
                "required": ["token_id", "amount", "recipient"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_token_freeze",
            "description": "Permanently freeze minting on-chain for a custom token authority (irreversible; requires --allow-token-admin).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token_id": {
                        "type": "string",
                        "description": "Token ID or alias to permanently freeze."
                    }
                },
                "required": ["token_id"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_treasury",
            "description": "Inspect the confirmed treasury balance summary lines for an imported DAO.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dao_name": {
                        "type": "string",
                        "description": "Local alias of the imported DAO."
                    }
                },
                "required": ["dao_name"],
                "additionalProperties": false
            },
            "annotations": annotations(true, false, true, false)
        }),
        json!({
            "name": "darkfi_dao_create",
            "description": "Create and mint a new DAO on-chain and store all generated role keys locally (requires --allow-dao-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Local DAO alias."
                    },
                    "proposer_limit": {
                        "type": "string",
                        "description": "Minimum governance token balance required to propose."
                    },
                    "quorum": {
                        "type": "string",
                        "description": "Minimum total vote quorum."
                    },
                    "early_exec_quorum": {
                        "type": "string",
                        "description": "Optional early-execution quorum (defaults to quorum)."
                    },
                    "approval_ratio": {
                        "type": "number",
                        "exclusiveMinimum": 0.0,
                        "maximum": 1.0,
                        "description": "Required yes vote fraction in (0.0, 1.0]."
                    },
                    "gov_token_id": {
                        "type": "string",
                        "description": "Governance token ID or alias (e.g. DRK or custom token)."
                    }
                },
                "required": ["name", "proposer_limit", "quorum", "approval_ratio", "gov_token_id"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_fund",
            "description": "Send DRK or custom tokens from the local wallet into an imported DAO treasury (requires both --allow-dao-write and --allow-spend with --max-send-atomic).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dao_name": {
                        "type": "string",
                        "description": "Target imported DAO alias."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Positive decimal amount (up to 8 decimals)."
                    },
                    "token_id": {
                        "type": "string",
                        "description": "Optional token ID or alias (non-DRK also requires --allow-token-spend)."
                    }
                },
                "required": ["dao_name", "amount"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_propose_transfer",
            "description": "Create an on-chain DAO treasury transfer proposal (requires --allow-dao-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dao_name": {
                        "type": "string",
                        "description": "Target imported DAO alias."
                    },
                    "duration_blockwindows": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Voting duration in DAO block windows."
                    },
                    "amount": {
                        "type": "string",
                        "description": "Positive decimal treasury payout amount."
                    },
                    "token_id": {
                        "type": "string",
                        "description": "Optional token ID or alias (omit for DRK)."
                    },
                    "recipient": {
                        "type": "string",
                        "description": "Recipient DarkFi address."
                    }
                },
                "required": ["dao_name", "duration_blockwindows", "amount", "recipient"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_vote",
            "description": "Cast a shielded yes/no vote on a DAO proposal (requires --allow-dao-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "proposal_bulla_b58": {
                        "type": "string",
                        "description": "Base58 proposal bulla."
                    },
                    "vote_yes": {
                        "type": "boolean",
                        "description": "True to vote yes, false to vote no."
                    }
                },
                "required": ["proposal_bulla_b58", "vote_yes"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_exec",
            "description": "Execute an approved DAO proposal and pay out treasury outputs on-chain (requires --allow-dao-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "proposal_bulla_b58": {
                        "type": "string",
                        "description": "Base58 proposal bulla."
                    }
                },
                "required": ["proposal_bulla_b58"],
                "additionalProperties": false
            },
            "annotations": annotations(false, true, false, true)
        }),
        json!({
            "name": "darkfi_dao_import",
            "description": "Import a DAO TOML definition/role file into the local wallet (requires --allow-dao-write).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Local alias to assign to the imported DAO."
                    },
                    "toml": {
                        "type": "string",
                        "description": "DAO parameters TOML contents."
                    }
                },
                "required": ["name", "toml"],
                "additionalProperties": false
            },
            "annotations": annotations(false, false, false, false)
        }),
        json!({
            "name": "darkfi_dao_export_role",
            "description": "SENSITIVE: Export a DAO role TOML containing private role secret keys (proposer, voter, executor, or all; requires --allow-dao-key-export).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dao_name": {
                        "type": "string",
                        "description": "Imported DAO alias."
                    },
                    "role": {
                        "type": "string",
                        "enum": ["proposer", "voter", "executor", "all"],
                        "description": "DAO role keys to include."
                    }
                },
                "required": ["dao_name", "role"],
                "additionalProperties": false
            },
            // Hosts may auto-approve read-only tools, and this one returns secret keys.
            "annotations": annotations(false, true, true, false)
        }),
    ]
}

/// Return MCP resource descriptors advertised on `resources/list`.
pub fn resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "darkfi://config",
            "name": "Active Runtime Configuration",
            "description": "Non-secret active runtime configuration, network endpoint, pin count, wallet status, and spend limits.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "darkfi://agent-guide",
            "name": "DarkFi Agent Operating Guide",
            "description": "Summary of DarkFi lightwallet transaction workflow, atomic units, TLS pinning, and read-only safety invariants.",
            "mimeType": "text/markdown"
        }),
    ]
}

/// Read an MCP resource by URI.
pub fn read_resource<B: DarkfiBackend>(backend: &B, uri: &str) -> Result<Value, String> {
    match uri {
        "darkfi://config" => {
            let summary = backend.runtime_config();
            let text = serde_json::to_string_pretty(&summary)
                .map_err(|e| format!("failed to serialize runtime config: {e}"))?;
            Ok(json!({
                "contents": [{
                    "uri": "darkfi://config",
                    "mimeType": "application/json",
                    "text": text
                }]
            }))
        }
        "darkfi://agent-guide" => {
            let summary = backend.runtime_config();
            let guide = format!(
                "# DarkFi MCP Agent Guide\n\n\
                 - **Protocol:** `darkfi.lightwallet` proto `{}` (`GetLightInfo` enforces matching major version `4.x` and `chain_name`).\n\
                 - **Active runtime:** network=`{}`, endpoint=`{}`, wallet_configured=`{}`, allow_spend=`{}`, max_send_atomic=`{}`, allow_token_admin=`{}`, allow_dao_write=`{}`, allow_dao_key_export=`{}`.\n\
                 - **Sync:** method=`{}`. Trial decryption is the standard method: the wallet downloads padded block ranges and decrypts them locally, so the server does not learn which notes are yours. UnifOMR v4 is experimental, meant for busy chains, and only used with `--unifomr-v4`. When it stops, `status` is `Error` and `status_message` says why; it never falls back to trial decryption.\n\
                 - **Units:** `1 DRK = 100_000_000` atomic units (up to 8 decimals). Default lightwallet transfer schedule fee is `5_420_000` atomic (`0.0542 DRK`).\n\
                 - **Flow:** `darkfi_network_info` -> `darkfi_wallet_sync_status` -> `darkfi_wallet_balance` -> `darkfi_estimate_fee` -> `darkfi_send_transfer` -> `darkfi_check_transaction`.\n\
                 - **Custom Tokens & DAOs:** `darkfi_token_*` admin calls require `--allow-token-admin`; DAO writes require `--allow-dao-write` (`darkfi_dao_fund` also enforces `--allow-spend` + `--max-send-atomic`); `darkfi_dao_export_role` outputs role secret keys and requires `--allow-dao-key-export`.\n\
                 - **Security:** Remote `https://` endpoints require a leaf certificate DER SHA-256 pin; mnemonics/passphrases stay local and are never logged or returned.\n",
                summary.client_proto_version,
                summary.network,
                summary.lightwallet_url,
                summary.wallet_configured,
                summary.allow_spend,
                summary.max_send_atomic,
                summary.allow_token_admin,
                summary.allow_dao_write,
                summary.allow_dao_key_export,
                summary.sync_method,
            );
            Ok(json!({
                "contents": [{
                    "uri": "darkfi://agent-guide",
                    "mimeType": "text/markdown",
                    "text": guide
                }]
            }))
        }
        other => Err(format!("unknown resource URI `{other}`")),
    }
}

fn reject_unknown_keys(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument `{key}`"));
        }
    }
    Ok(())
}

fn require_string<'a>(args: &'a Map<String, Value>, name: &str) -> Result<&'a str, String> {
    match args.get(name) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(format!("argument `{name}` must be a string")),
        None => Err(format!("missing required argument `{name}`")),
    }
}

fn optional_string<'a>(
    args: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("argument `{name}` must be a string")),
    }
}

fn require_u32(args: &Map<String, Value>, name: &str) -> Result<u32, String> {
    let val = args
        .get(name)
        .ok_or_else(|| format!("missing required argument `{name}`"))?;
    let num = val
        .as_u64()
        .ok_or_else(|| format!("argument `{name}` must be a non-negative integer"))?;
    u32::try_from(num).map_err(|_| format!("argument `{name}` exceeds u32::MAX"))
}

fn require_u64(args: &Map<String, Value>, name: &str) -> Result<u64, String> {
    let val = args
        .get(name)
        .ok_or_else(|| format!("missing required argument `{name}`"))?;
    val.as_u64()
        .ok_or_else(|| format!("argument `{name}` must be a non-negative integer"))
}

fn require_bool(args: &Map<String, Value>, name: &str) -> Result<bool, String> {
    let val = args
        .get(name)
        .ok_or_else(|| format!("missing required argument `{name}`"))?;
    val.as_bool()
        .ok_or_else(|| format!("argument `{name}` must be a boolean"))
}

fn require_f64(args: &Map<String, Value>, name: &str) -> Result<f64, String> {
    let val = args
        .get(name)
        .ok_or_else(|| format!("missing required argument `{name}`"))?;
    let num = val
        .as_f64()
        .ok_or_else(|| format!("argument `{name}` must be a number"))?;
    if !num.is_finite() {
        return Err(format!("argument `{name}` must be finite"));
    }
    Ok(num)
}

fn optional_usize(args: &Map<String, Value>, name: &str, default: usize) -> Result<usize, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let num = v
                .as_u64()
                .ok_or_else(|| format!("argument `{name}` must be a positive integer"))?;
            usize::try_from(num).map_err(|_| format!("argument `{name}` out of range"))
        }
    }
}

fn serialize_result<T: Serialize>(res: Result<T, String>) -> ToolDispatchResult {
    match res {
        Ok(val) => match serde_json::to_value(val) {
            Ok(json_val) => ToolDispatchResult::Success(json_val),
            Err(e) => ToolDispatchResult::ToolError(format!("serialization failed: {e}")),
        },
        Err(err) => ToolDispatchResult::ToolError(err),
    }
}

/// Wrap a list as `{ key: [...] }`. MCP requires `structuredContent` to be a
/// JSON object, and strict clients reject the whole reply when it is an array.
fn serialize_list<T: Serialize>(key: &str, res: Result<Vec<T>, String>) -> ToolDispatchResult {
    serialize_result(res.map(|items| json!({ key: items })))
}

/// Validate arguments and execute an MCP tool against `backend`.
pub fn dispatch_tool<B: DarkfiBackend>(
    backend: &B,
    name: &str,
    args: &Map<String, Value>,
) -> ToolDispatchResult {
    match name {
        "darkfi_network_info" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.network_info())
        }
        "darkfi_chain_tip" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.chain_tip())
        }
        "darkfi_omr_capabilities" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.omr_capabilities())
        }
        "darkfi_get_block" => {
            if let Err(e) = reject_unknown_keys(args, &["height"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let height = match require_u32(args, "height") {
                Ok(h) => h,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(backend.get_block(height))
        }
        "darkfi_check_transaction" => {
            if let Err(e) = reject_unknown_keys(args, &["tx_hash"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let tx_hash = match require_string(args, "tx_hash") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(backend.check_transaction(tx_hash))
        }
        "darkfi_get_tree_state" => {
            if let Err(e) = reject_unknown_keys(args, &["height"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let height = match require_u32(args, "height") {
                Ok(h) => h,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(backend.get_tree_state(height))
        }
        "darkfi_lookup_zkas" => {
            if let Err(e) = reject_unknown_keys(args, &["contract_id"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let contract_id = match require_string(args, "contract_id") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_list("circuits", backend.lookup_zkas(contract_id))
        }
        "darkfi_wallet_sync_status" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.wallet_sync_status())
        }
        "darkfi_wallet_balance" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.wallet_balance())
        }
        "darkfi_wallet_addresses" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(backend.wallet_addresses())
        }
        "darkfi_wallet_new_address" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_result(
                backend
                    .wallet_new_address()
                    .map(|address| json!({ "address": address })),
            )
        }
        "darkfi_wallet_transactions" => {
            if let Err(e) = reject_unknown_keys(args, &["limit"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let limit = match optional_usize(args, "limit", DEFAULT_TX_LIST_LIMIT) {
                Ok(l) => l,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            if limit == 0 || limit > MAX_TX_LIST_LIMIT {
                return ToolDispatchResult::InvalidParams(format!(
                    "argument `limit` must be in 1..={MAX_TX_LIST_LIMIT}"
                ));
            }
            serialize_list("transactions", backend.wallet_transactions(limit))
        }
        "darkfi_estimate_fee" => {
            if let Err(e) =
                reject_unknown_keys(args, &["recipient", "amount", "token_id", "payment_memo"])
            {
                return ToolDispatchResult::InvalidParams(e);
            }
            let recipient = match require_string(args, "recipient") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let amount = match require_string(args, "amount") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let token_id = match optional_string(args, "token_id") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let payment_memo = match optional_string(args, "payment_memo") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(backend.wallet_estimate_fee(recipient, amount, token_id, payment_memo))
        }
        "darkfi_send_transfer" => {
            if let Err(e) =
                reject_unknown_keys(args, &["recipient", "amount", "token_id", "payment_memo"])
            {
                return ToolDispatchResult::InvalidParams(e);
            }
            let recipient = match require_string(args, "recipient") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let amount = match require_string(args, "amount") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let token_id = match optional_string(args, "token_id") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let payment_memo = match optional_string(args, "payment_memo") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(backend.wallet_send_transfer(
                recipient,
                amount,
                token_id,
                payment_memo,
            ))
        }
        "darkfi_dao_list" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_list("daos", backend.wallet_list_daos())
        }
        "darkfi_dao_proposals" => {
            if let Err(e) = reject_unknown_keys(args, &["dao_name", "proposal_bulla_b58"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let dao_name = match optional_string(args, "dao_name") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let bulla = match optional_string(args, "proposal_bulla_b58") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            if let Some(b) = bulla.filter(|s| !s.trim().is_empty()) {
                serialize_result(backend.wallet_get_proposal(b))
            } else {
                serialize_list("proposals", backend.wallet_list_proposals(dao_name))
            }
        }
        "darkfi_wallet_tx_memo" => {
            if let Err(e) = reject_unknown_keys(args, &["tx_hash"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let tx_hash = match require_string(args, "tx_hash") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_tx_memo(tx_hash)
                    .map(|memo| json!({ "payment_memo": memo })),
            )
        }
        "darkfi_wallet_tx_recipient" => {
            if let Err(e) = reject_unknown_keys(args, &["tx_hash"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let tx_hash = match require_string(args, "tx_hash") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_tx_recipient(tx_hash)
                    .map(|recipient| json!({ "recipient_address": recipient })),
            )
        }
        "darkfi_token_list_authorities" => {
            if let Err(e) = reject_unknown_keys(args, &[]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            serialize_list("authorities", backend.wallet_list_mint_authorities())
        }
        "darkfi_token_generate" => {
            if let Err(e) = reject_unknown_keys(args, &["alias"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let alias = match optional_string(args, "alias") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_token_generate(alias)
                    .map(|token_id| json!({ "token_id": token_id })),
            )
        }
        "darkfi_token_mint" => {
            if let Err(e) = reject_unknown_keys(args, &["token_id", "amount", "recipient"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let token_id = match require_string(args, "token_id") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let amount = match require_string(args, "amount") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let recipient = match require_string(args, "recipient") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_token_mint(token_id, amount, recipient)
                    .map(|tx_hash| json!({ "tx_hash": tx_hash })),
            )
        }
        "darkfi_token_freeze" => {
            if let Err(e) = reject_unknown_keys(args, &["token_id"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let token_id = match require_string(args, "token_id") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_token_freeze(token_id)
                    .map(|tx_hash| json!({ "tx_hash": tx_hash })),
            )
        }
        "darkfi_dao_treasury" => {
            if let Err(e) = reject_unknown_keys(args, &["dao_name"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let dao_name = match require_string(args, "dao_name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_treasury(dao_name)
                    .map(|treasury| json!({ "treasury": treasury })),
            )
        }
        "darkfi_dao_create" => {
            if let Err(e) = reject_unknown_keys(
                args,
                &[
                    "name",
                    "proposer_limit",
                    "quorum",
                    "early_exec_quorum",
                    "approval_ratio",
                    "gov_token_id",
                ],
            ) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let name = match require_string(args, "name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let proposer_limit = match require_string(args, "proposer_limit") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let quorum = match require_string(args, "quorum") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let early_exec_quorum = match optional_string(args, "early_exec_quorum") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let approval_ratio = match require_f64(args, "approval_ratio") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            if !(approval_ratio > 0.0 && approval_ratio <= 1.0) {
                return ToolDispatchResult::InvalidParams(
                    "argument `approval_ratio` must be in (0.0, 1.0]".to_string(),
                );
            }
            let gov_token_id = match require_string(args, "gov_token_id") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_create(
                        name,
                        proposer_limit,
                        quorum,
                        early_exec_quorum,
                        approval_ratio,
                        gov_token_id,
                    )
                    .map(|dao_name| json!({ "dao_name": dao_name })),
            )
        }
        "darkfi_dao_fund" => {
            if let Err(e) = reject_unknown_keys(args, &["dao_name", "amount", "token_id"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let dao_name = match require_string(args, "dao_name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let amount = match require_string(args, "amount") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let token_id = match optional_string(args, "token_id") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_fund(dao_name, amount, token_id)
                    .map(|tx_hash| json!({ "tx_hash": tx_hash })),
            )
        }
        "darkfi_dao_propose_transfer" => {
            if let Err(e) = reject_unknown_keys(
                args,
                &[
                    "dao_name",
                    "duration_blockwindows",
                    "amount",
                    "token_id",
                    "recipient",
                ],
            ) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let dao_name = match require_string(args, "dao_name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let duration_blockwindows = match require_u64(args, "duration_blockwindows") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            if duration_blockwindows == 0 {
                return ToolDispatchResult::InvalidParams(
                    "argument `duration_blockwindows` must be >= 1".to_string(),
                );
            }
            let amount = match require_string(args, "amount") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let token_id = match optional_string(args, "token_id") {
                Ok(v) => v,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let recipient = match require_string(args, "recipient") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_propose_transfer(
                        dao_name,
                        duration_blockwindows,
                        amount,
                        token_id,
                        recipient,
                    )
                    .map(|proposal_bulla_b58| json!({ "proposal_bulla_b58": proposal_bulla_b58 })),
            )
        }
        "darkfi_dao_vote" => {
            if let Err(e) = reject_unknown_keys(args, &["proposal_bulla_b58", "vote_yes"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let proposal = match require_string(args, "proposal_bulla_b58") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let vote_yes = match require_bool(args, "vote_yes") {
                Ok(b) => b,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_vote(proposal, vote_yes)
                    .map(|tx_hash| json!({ "tx_hash": tx_hash })),
            )
        }
        "darkfi_dao_exec" => {
            if let Err(e) = reject_unknown_keys(args, &["proposal_bulla_b58"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let proposal = match require_string(args, "proposal_bulla_b58") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_exec(proposal)
                    .map(|tx_hash| json!({ "tx_hash": tx_hash })),
            )
        }
        "darkfi_dao_import" => {
            if let Err(e) = reject_unknown_keys(args, &["name", "toml"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let name = match require_string(args, "name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let toml = match require_string(args, "toml") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_import(name, toml)
                    .map(|dao_name| json!({ "dao_name": dao_name })),
            )
        }
        "darkfi_dao_export_role" => {
            if let Err(e) = reject_unknown_keys(args, &["dao_name", "role"]) {
                return ToolDispatchResult::InvalidParams(e);
            }
            let dao_name = match require_string(args, "dao_name") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            let role = match require_string(args, "role") {
                Ok(s) => s,
                Err(e) => return ToolDispatchResult::InvalidParams(e),
            };
            serialize_result(
                backend
                    .wallet_dao_export_role(dao_name, role)
                    .map(|toml| json!({ "toml": toml })),
            )
        }
        other => ToolDispatchResult::UnknownTool(format!("unknown tool `{other}`")),
    }
}
