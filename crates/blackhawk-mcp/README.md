# `blackhawk-mcp`

Local **stdio** [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server backed by [`blackhawk`](../blackhawk), giving AI agents direct read-only DarkFi network access and opt-in, spend-capped shielded wallet operations without writing custom Rust glue.

## Why `blackhawk-mcp` lives in `blackhawk` (not `darkfi-lightwalletd`)

DarkFi is shielded-only. `darkfi-lightwalletd` is intentionally stateless: it holds no seeds, viewing keys, balances, or Halo2 provers and only serves compact blocks, Merkle checkpoints, OMR digests/PIR, and raw transaction broadcast over gRPC (`proto/lightwallet.proto` `3.0.0`). Keeping the MCP server inside `blackhawk` lets agents use one unified connector for both:

1. **Walletless network queries** (`LightwalletClient` over pinned gRPC/TLS) — chain info, tip, validated compact blocks, transaction/mempool presence, authenticated tree state, UnifOMR capabilities, and zkas circuit lookups.
2. **Sovereign local wallet operations** (`DarkfiWalletHandle`) — local trial-decrypt or UnifOMR syncing, balance/address/history inspection, DAO inspection, fee estimation, and Halo2 transfer proving/broadcasting, **without ever sending seeds or viewing keys over a network**.

---

## Build

```bash
cd blackhawk
cargo build --release -p blackhawk-mcp
# Binary: ./target/release/blackhawk-mcp
```

---

## MCP Client Configuration

### 1. Walletless Read-Only Network Mode (Public Testnet)

First verify the live leaf DER SHA-256 TLS pin of `testnet.lightwalletd.com:443`:

```bash
echo | openssl s_client -connect testnet.lightwalletd.com:443 -servername testnet.lightwalletd.com 2>/dev/null \
  | openssl x509 -outform DER | shasum -a 256
```

Then configure your MCP host (`~/.claude.json`, Cursor `.cursor/mcp.json`, Claude Desktop, etc.):

```json
{
  "mcpServers": {
    "darkfi": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--lightwallet-url", "https://testnet.lightwalletd.com:443",
        "--tls-pin", "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2"
      ]
    }
  }
}
```

### 2. Localnet Dev Server (Cleartext Loopback)

```json
{
  "mcpServers": {
    "darkfi-localnet": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "localnet",
        "--lightwallet-url", "http://127.0.0.1:9067"
      ]
    }
  }
}
```

### 3. Active Wallet Mode (Read-Only Default vs. Spend-Capped)

Omit `--allow-spend` to expose balance, addresses, sync status, history, fee estimation, and DAO queries in read-only mode. Add `--allow-spend` and `--max-send-atomic` only when autonomous transfers are intended:

```json
{
  "mcpServers": {
    "darkfi-wallet": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--lightwallet-url", "https://testnet.lightwalletd.com:443",
        "--tls-pin", "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2",
        "--wallet-dir", "/path/to/agent-wallet",
        "--allow-spend",
        "--max-send-atomic", "100000000"
      ],
      "env": {
        "DARKFI_WALLET_MNEMONIC_FILE": "/path/to/agent-wallet/seed.txt",
        "DARKFI_WALLET_PASS_FILE": "/path/to/agent-wallet/pass.txt"
      }
    }
  }
}
```

---

## Security & Protocol Guarantees

- **Strict stdio framing:** `stdout` emits only compact JSON-RPC 2.0 lines; all startup diagnostics go to `stderr`. Stdin lines are bounded to **256 KiB** (`MAX_MCP_LINE_BYTES`) before heap allocation; oversized lines are drained cleanly up to `\n`, rejected with `-32600`, and subsequent requests keep working.
- **Mandatory TLS pinning off-loopback:** Public `https://` endpoints require 1–4 concatenated or comma-separated 32-byte leaf DER SHA-256 pins. Cleartext `http://` is permitted only on loopback (`127.0.0.1`, `localhost`, `::1`). URL userinfo (`@`) is rejected.
- **Protocol & chain hard-stop:** `darkfi_network_info` enforces `proto_major_mismatch(..., "3.0.0")` and `chain_name` consistency (`darkfi-testnet` / `localnet` vs. `mainnet`).
- **Fail-closed mutation & spend policy:** Spending, token administration, DAO mutations, and DAO key export all default to disabled. `--allow-spend` requires `--max-send-atomic`, `Synced` at tip (`proto_version_mismatch == false`), exact decimal-to-atomic parsing (`parse_drk_amount_atomic`), and confirmed DRK coverage for `amount + fee` (`5_420_000` atomic = `0.0542 DRK`); custom tokens also require `--allow-token-spend`. Custom token creation/mint/freeze require `--allow-token-admin`, DAO writes require `--allow-dao-write` (`darkfi_dao_fund` also enforces `--allow-spend` + `--max-send-atomic`), and `darkfi_dao_export_role` requires explicit `--allow-dao-key-export`.
- **Zero secret leaks:** Mnemonics (`DARKFI_WALLET_MNEMONIC` / `_FILE`) and passphrases (`DARKFI_WALLET_PASS` / `_FILE`) are stored in `zeroize::Zeroizing`, redacted in `Debug`, scrubbed by `DarkfiWalletHandle::new`, and never returned in `darkfi://config` or error strings.

---

## Exposed Tools & Resources

### Network Tools (Work With or Without a Wallet)

| Tool | Read-Only | Arguments | Purpose |
|---|:---:|---|---|
| `darkfi_network_info` | Yes | `{}` | `GetLightInfo` + proto `3.x` and `chain_name` check |
| `darkfi_chain_tip` | Yes | `{}` | `GetChainTip` height, hash, `prev_hash`, timestamp |
| `darkfi_omr_capabilities` | Yes | `{}` | `GetOmrCapabilities` scheme, FPR, max range |
| `darkfi_get_block` | Yes | `{ height }` | `GetBlock` + client `validate_compact_block` summary |
| `darkfi_check_transaction` | Yes | `{ tx_hash }` | `GetTransaction` presence and byte length |
| `darkfi_get_tree_state` | Yes | `{ height }` | `GetTreeState` + `state_root` BLAKE3 check |
| `darkfi_lookup_zkas` | Yes | `{ contract_id }` | `LookupZkas` circuit namespaces and byte sizes |

### Wallet Tools (Require `--wallet-dir` + 22-Word Seed + Passphrase)

| Tool | Capability Gate | Arguments | Purpose |
|---|---|---|---|
| `darkfi_wallet_sync_status` | Read-only | `{}` | Sync state, scanned height/blocks, chain tip, OMR availability |
| `darkfi_wallet_balance` | Read-only | `{}` | Confirmed DRK (atomic + decimal) and token balances |
| `darkfi_wallet_addresses` | Read-only | `{}` | Primary deposit address and derived HD addresses |
| `darkfi_wallet_new_address` | Key derive (wallet) | `{}` | Derive and store a new HD receiving address |
| `darkfi_wallet_transactions` | Read-only | `{ limit? }` | Local wallet transaction history (default 25, max 200) |
| `darkfi_wallet_tx_memo` | Read-only | `{ tx_hash }` | Locally stored payment memo for a 64-hex tx hash |
| `darkfi_wallet_tx_recipient` | Read-only | `{ tx_hash }` | Locally stored recipient address for an outgoing tx hash |
| `darkfi_estimate_fee` | Read-only | `{ recipient, amount, token_id?, payment_memo? }` | Validate params and return lightwallet schedule fee |
| `darkfi_send_transfer` | `--allow-spend` + `--max-send-atomic` (+ `--allow-token-spend` for tokens) | `{ recipient, amount, token_id?, payment_memo? }` | Build, Halo2-prove, and broadcast a shielded transfer |

### Custom Token & Asset Tools

| Tool | Capability Gate | Arguments | Purpose |
|---|---|---|---|
| `darkfi_token_list_authorities` | Read-only | `{}` | List local mint authorities, aliases, and frozen status |
| `darkfi_token_generate` | `--allow-token-admin` | `{ alias? }` | Generate a new token mint authority locally |
| `darkfi_token_mint` | `--allow-token-admin` | `{ token_id, amount, recipient }` | Mint custom token units on-chain |
| `darkfi_token_freeze` | `--allow-token-admin` | `{ token_id }` | Permanently freeze minting on-chain |

### DAO Governance Tools

| Tool | Capability Gate | Arguments | Purpose |
|---|---|---|---|
| `darkfi_dao_list` | Read-only | `{}` | List imported DAOs and local role capabilities |
| `darkfi_dao_proposals` | Read-only | `{ dao_name?, proposal_bulla_b58? }` | List proposals or inspect full proposal detail |
| `darkfi_dao_treasury` | Read-only | `{ dao_name }` | Inspect confirmed DAO treasury balance lines |
| `darkfi_dao_create` | `--allow-dao-write` | `{ name, proposer_limit, quorum, early_exec_quorum?, approval_ratio, gov_token_id }` | Create and mint a new DAO on-chain |
| `darkfi_dao_fund` | `--allow-dao-write` + `--allow-spend` + `--max-send-atomic` | `{ dao_name, amount, token_id? }` | Fund an imported DAO treasury |
| `darkfi_dao_propose_transfer` | `--allow-dao-write` | `{ dao_name, duration_blockwindows, amount, token_id?, recipient }` | Create a DAO treasury payout proposal |
| `darkfi_dao_vote` | `--allow-dao-write` | `{ proposal_bulla_b58, vote_yes }` | Cast a shielded yes/no DAO vote |
| `darkfi_dao_exec` | `--allow-dao-write` | `{ proposal_bulla_b58 }` | Execute an approved DAO proposal |
| `darkfi_dao_import` | `--allow-dao-write` | `{ name, toml }` | Import a DAO parameter/role TOML into local wallet |
| `darkfi_dao_export_role` | `--allow-dao-key-export` | `{ dao_name, role }` | **Sensitive:** export DAO role secret keys (`proposer`, `voter`, `executor`, `all`) |

### Resources

- `darkfi://config` (`application/json`) — non-secret active configuration, network, endpoint, pin count, wallet mode, and spend caps.
- `darkfi://agent-guide` (`text/markdown`) — compact agent operating rules and atomic unit reminders.
