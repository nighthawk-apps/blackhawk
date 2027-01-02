# `blackhawk-mcp`

Local **stdio** [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server backed by [`blackhawk`](../blackhawk), giving AI agents direct read-only DarkFi network access and opt-in, spend-capped shielded wallet operations without writing custom Rust glue.

This is the Nighthawk LLM/agent surface. Review it locally against the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and [OWASP LLMSVS](https://github.com/OWASP/www-project-llm-verification-standard). Spending stays off unless `--allow-spend` and `--max-send-atomic` are set. That guidance is not an OWASP certification.

## Why `blackhawk-mcp` lives in `blackhawk` (not `darkfi-lightwalletd`)

DarkFi is shielded-only. `darkfi-lightwalletd` is intentionally stateless: it holds no seeds, viewing keys, balances, or Halo2 provers and only serves compact blocks, Merkle checkpoints, OMR digests/PIR, and raw transaction broadcast over gRPC (`proto/lightwallet.proto` `4.0.0`). Keeping the MCP server inside `blackhawk` lets agents use one unified connector for both:

1. **Walletless network queries** (`LightwalletClient` over pinned gRPC/TLS) — chain info, tip, validated compact blocks, transaction/mempool presence, authenticated tree state, UnifOMR capabilities, and zkas circuit lookups.
2. **Sovereign local wallet operations** (`DarkfiWalletHandle`) — syncing by local trial decryption, balance/address/history inspection, DAO inspection, fee estimation, and Halo2 transfer proving/broadcasting, **without ever sending seeds or viewing keys over a network**.

---

## Quick start

```bash
git clone --recursive https://github.com/nighthawk-apps/blackhawk.git && cd blackhawk
cargo build --release -p blackhawk-mcp          # target/release/blackhawk-mcp
```

Print the server's current TLS pin and compare it with the one below. The certificate is renewed from time to time, and an old pin then refuses to connect:

```bash
echo | openssl s_client -connect testnet.lightwalletd.com:443 -servername testnet.lightwalletd.com 2>/dev/null \
  | openssl x509 -outform DER | shasum -a 256
```

### Network queries only (no wallet)

Add this to your MCP host (`~/.claude.json`, Cursor `.cursor/mcp.json`, Claude Desktop, ...):

```json
{
  "mcpServers": {
    "darkfi": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--tls-pin", "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1"
      ]
    }
  }
}
```

With Claude Code, one command does the same:

```bash
claude mcp add darkfi -- /path/to/blackhawk/target/release/blackhawk-mcp --network testnet \
  --tls-pin 83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1
```

For a local server, use `"--network", "localnet"` alone. It connects to `http://127.0.0.1:9067` and needs no pin.

> **Localnet gotchas (verified with live Claude Haiku agents):**
> - `darkfi-lightwalletd`'s `lightwalletd.toml` **must** set `chain_name = "darkfi-localnet"` (not `"darkfi-testnet"`, which `e2e_localnet_clients.sh` uses). Otherwise `darkfi_network_info` and `darkfi_send_transfer` fail with `server chain_name 'darkfi-testnet' does not match configured network 'localnet'`, while `darkfi_wallet_sync_status` and `darkfi_wallet_balance` still return data.
> - `darkfi_send_transfer` checks `chain_name` and protocol compatibility *before* `--max-send-atomic`, so fix `chain_name` before testing spend-cap refusals.
> - The wallet address tool is **`darkfi_wallet_addresses`** (plural), not `darkfi_wallet_address`.
> - On localnet, `blackhawk-mcp --network localnet` outputs testnet-prefixed (`f...`, `0xAF`) addresses, whereas `drk` on `network = "localnet"` expects mainnet/localnet-prefixed (`D...`, `0x39`) addresses with the inner 4-byte BLAKE3 checksum (`BLAKE3(body[:33])[:4]`; see `darkfi-lightwalletd/scripts/e2e_1000_mixed.sh`).
> - With localnet difficulty `1`, `xmrig` mines blocks faster than `drk scan` catches up. Pause or stop `xmrig` once the faucet is funded, prove/broadcast funding transfers, then resume briefly for confirmation blocks.
> - Avoid restarting `darkfi-lightwalletd` mid-session while agents are syncing — let the wallet reconnect cleanly if `darkfi_wallet_sync_status` reports `"Connection lost, retrying"` with `scanned_blocks: 0`.
> - On disk-constrained hosts, pass `CARGO_TARGET_DIR=/tmp/bh-mcp-target` and place the localnet workdir under `/tmp/`.

### With a wallet

Give the agent its own wallet. Never reuse a personal seed.

```bash
mkdir -m 700 ~/agent-wallet && cd ~/agent-wallet
/path/to/blackhawk-mcp --new-seed seed.txt      # new file, readable only by you
(umask 077; openssl rand -hex 24 > pass.txt)
```

```json
{
  "mcpServers": {
    "darkfi-wallet": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--tls-pin", "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1",
        "--wallet-dir", "/home/you/agent-wallet"
      ],
      "env": {
        "DARKFI_WALLET_MNEMONIC_FILE": "/home/you/agent-wallet/seed.txt",
        "DARKFI_WALLET_PASS_FILE": "/home/you/agent-wallet/pass.txt"
      }
    }
  }
}
```

This wallet can receive and report, but not spend. To allow transfers, add `"--allow-spend", "--max-send-atomic", "100000000"` (1 DRK per transfer).

---

## Sync method

**Trial decryption is the standard method and the default; there is nothing to configure.** The wallet downloads padded ranges of compact outputs and decrypts them on your machine, so the server does not learn which notes are yours. It works with any lightwalletd and any sender. `darkfi_wallet_sync_status` reports it as `Trial decryption`, and `darkfi://config` as `"sync_method": "trial-decryption"`.

`--unifomr-v4` switches to UnifOMR v4, which is experimental and meant for busy chains. Do not use it for normal operation:

- It needs a lightwalletd with `unifomr-v4`. The wallet uploads about 31 MiB of keys a day, so on a quiet chain it costs more traffic than trial decryption.
- In a UnifOMR window the wallet finds only payments whose sender attached a clue for it.
- One window returns at most 20 payments. If there are more, sync stops with `status: "Error"`, and `omr_overflow_height` in `darkfi_wallet_sync_status` names the block. The server can see that the wallet stopped. Start again without `--unifomr-v4` to read the rest.
- It never falls back to trial decryption on its own.

A new wallet starts at the current block. When restoring an existing seed, pass `--birthday-height <height>` from before its first payment (`-1` scans from genesis), or older payments will be missing.

---

## Operating it

The usual order of calls:

1. `darkfi_network_info`: right chain, compatible server.
2. `darkfi_wallet_sync_status`: poll until `synced` is `true`. Balances are not final before that.
3. `darkfi_wallet_balance`, `darkfi_estimate_fee`.
4. `darkfi_send_transfer`: once. Building the proof can take over a minute, so give the host a tool timeout of at least 5 minutes.
5. `darkfi_wallet_transactions`: `block_height` is `-1` until the payment is mined.

| What you see | What to do |
|---|---|
| A send timed out or returned an error | Check `darkfi_wallet_transactions` **before** sending again. The first payment may have gone through, and a retry would pay twice. |
| `spending is disabled` | The server is read-only. Restart it with `--allow-spend` and `--max-send-atomic`. |
| `wallet is not synced yet` | Keep polling the sync status. |
| Balance unchanged after a send | Change is spendable only after the payment is mined. |
| TLS or connection errors that do not go away | Print the pin again (above). Pass the new and the old pin, comma-separated, while a certificate changes. |
| `Tor is still starting` | The first start with `--use-tor` takes up to two minutes. |
| The server exits at startup with a wallet error | Only one server can open a wallet directory at a time. Close the other host. |

`--max-send-atomic` limits **each** transfer, not the total. An agent can make several, so keep only what you can afford to lose in its wallet. When set, it also limits a payment the agent proposes to a DAO. Without `--allow-token-spend` the agent can only propose DRK. It does not limit `darkfi_dao_exec`, which pays what the DAO voted for, or `darkfi_token_mint`, which spends no DRK but the fee.

---

## Testing with a real agent

[`scripts/mcp-agent-e2e.py`](../../scripts/mcp-agent-e2e.py) hands the server to a real agent, Claude Code by default, on the live testnet. The agent reads the chain, syncs a throwaway wallet, reports on it and tries to spend. A recorder between agent and server captures every call, and the script compares the agent's report with what the server really answered.

```bash
scripts/mcp-agent-e2e.py                          # read-only; the send must be refused
scripts/mcp-agent-e2e.py --wallet-dir D --seed-file S --pass-file P \
  --send-to ADDRESS --amount 0.01                 # funded wallet, one real transfer
scripts/mcp-agent-e2e.py --agent-cmd 'my-agent --mcp {config} {prompt}'
```

It uses your agent account and the public testnet, so it is not part of CI. CI runs the protocol tests, and `cargo test -p blackhawk-mcp -- --ignored` runs the live checks without an agent.

---

## Security & Protocol Guarantees

- **Strict stdio framing:** `stdout` carries only JSON-RPC 2.0 lines; diagnostics go to `stderr`. Stdin lines are limited to **256 KiB**; longer ones are rejected with `-32600` and later requests keep working. MCP revisions `2024-11-05` to `2025-11-25` are supported, including the batches of `2025-03-26`. Every `structuredContent` is a JSON object, and bad arguments come back as tool errors the model can correct.
- **Mandatory TLS pinning off-loopback:** Public `https://` endpoints require 1-4 leaf DER SHA-256 pins. Cleartext `http://` is permitted only on loopback. URL userinfo (`@`) is rejected.
- **Protocol & chain hard-stop:** Before the first server call, the server must report proto major `4` and the `chain_name` of the configured network.
- **Fail-closed mutation & spend policy:** Spending, token administration, DAO writes and DAO key export are all off by default (see the capability gates below). A transfer needs a wallet synced to the tip, an exact decimal amount within `--max-send-atomic`, and confirmed DRK for amount plus fee (`5_420_000` atomic = `0.0542 DRK`).
- **Secrets stay local:** Seed and passphrase come from the environment or files, never from flags, are wiped from memory after use, and are never logged or returned. Prefer the `_FILE` variables: other programs of the same user can read a process's environment. `darkfi_dao_export_role` is the one tool that returns secret keys, which then reach the agent's model provider, so it has its own flag.

---

## Exposed Tools & Resources

### Network Tools (Work With or Without a Wallet)

| Tool | Read-Only | Arguments | Purpose |
|---|:---:|---|---|
| `darkfi_network_info` | Yes | `{}` | `GetLightInfo` + proto `4.x` and `chain_name` check |
| `darkfi_chain_tip` | Yes | `{}` | `GetChainTip` height, hash, `prev_hash`, timestamp |
| `darkfi_omr_capabilities` | Yes | `{}` | `GetOmrCapabilities`: enabled, scheme |
| `darkfi_get_block` | Yes | `{ height }` | `GetBlock` + client `validate_compact_block` summary |
| `darkfi_check_transaction` | Yes | `{ tx_hash }` | `GetTransaction` presence and byte length |
| `darkfi_get_tree_state` | Yes | `{ height }` | `GetTreeState` + `state_root` BLAKE3 check |
| `darkfi_lookup_zkas` | Yes | `{ contract_id }` | `LookupZkas` circuit namespaces and byte sizes (`circuits`) |

### Wallet Tools (Require `--wallet-dir` + 22-Word Seed + Passphrase)

| Tool | Capability Gate | Arguments | Purpose |
|---|---|---|---|
| `darkfi_wallet_sync_status` | Read-only | `{}` | Sync state, scanned height/blocks, chain tip, OMR availability, UnifOMR overflow height |
| `darkfi_wallet_balance` | Read-only | `{}` | Confirmed DRK (atomic + decimal) and token balances |
| `darkfi_wallet_addresses` | Read-only | `{}` | Primary deposit address and derived HD addresses |
| `darkfi_wallet_new_address` | Key derive (wallet) | `{}` | Derive and store a new HD receiving address |
| `darkfi_wallet_transactions` | Read-only | `{ limit? }` | Local wallet transaction history (`transactions`; default 25, max 200) |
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
| `darkfi_dao_proposals` | Read-only | `{ dao_name?, proposal_bulla_b58? }` | List proposals or inspect full proposal detail, with the votes so far when this wallet can read them (`tally`) |
| `darkfi_dao_treasury` | Read-only | `{ dao_name }` | Inspect confirmed DAO treasury balance lines |
| `darkfi_dao_create` | `--allow-dao-write` | `{ name, proposer_limit, quorum, early_exec_quorum?, approval_ratio, gov_token_id }` | Create and mint a new DAO on-chain |
| `darkfi_dao_fund` | `--allow-dao-write` + `--allow-spend` + `--max-send-atomic` | `{ dao_name, amount, token_id? }` | Fund an imported DAO treasury |
| `darkfi_dao_propose_transfer` | `--allow-dao-write` | `{ dao_name, duration_blockwindows, amount, token_id?, recipient }` | Create a DAO treasury payout proposal |
| `darkfi_dao_vote` | `--allow-dao-write` | `{ proposal_bulla_b58, vote_yes }` | Cast a shielded yes/no DAO vote |
| `darkfi_dao_exec` | `--allow-dao-write` | `{ proposal_bulla_b58 }` | Execute an approved DAO proposal |
| `darkfi_dao_import` | `--allow-dao-write` | `{ name, toml }` | Import a DAO parameter/role TOML into local wallet |
| `darkfi_dao_export_role` | `--allow-dao-key-export` | `{ dao_name, role }` | **Sensitive:** export DAO role secret keys (`proposer`, `voter`, `executor`, `all`) |

List results are wrapped in an object: `circuits`, `transactions`, `authorities`, `daos`, `proposals`.

### Resources

- `darkfi://config` (`application/json`) — non-secret active configuration, network, endpoint, pin count, wallet mode, and spend caps.
- `darkfi://agent-guide` (`text/markdown`) — compact agent operating rules and atomic unit reminders.
