# Transacting on DarkFi with `blackhawk` (Agent Guide)

For MCP-capable agents (Claude, Cursor, Antigravity, or any stdio MCP host), prefer the workspace MCP server [`blackhawk-mcp`](../crates/blackhawk-mcp/README.md) so the agent can query `darkfi-lightwalletd` and operate a capped local wallet directly over JSON-RPC without writing or compiling custom Rust glue:

```json
{
  "mcpServers": {
    "darkfi": {
      "command": "/path/to/blackhawk/target/release/blackhawk-mcp",
      "args": [
        "--network", "testnet",
        "--lightwallet-url", "https://testnet.lightwalletd.com:443",
        "--tls-pin", "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1"
      ]
    }
  }
}
```

It syncs by trial decryption, the standard method, without any setting. The [`blackhawk-mcp` README](../crates/blackhawk-mcp/README.md) covers creating a wallet for the agent, the order of calls, and what to do after a failed send.

The rest of this guide gives a Rust-capable AI agent everything needed to open a DarkFi wallet, sync against the public lightwalletd, receive testnet DRK, and send a verified transaction directly in Rust using `blackhawk` — without reading the Nighthawk apps.

## Prerequisites

- **Rust toolchain:** Rust `1.97`+ (`crates/blackhawk/Cargo.toml` sets `rust-version = "1.97"`).
- **Clone with submodules:** `blackhawk` is `publish = false` and links `third_party/darkfi` plus workspace patches in the root `Cargo.toml` (`fjall`, `halo2_proofs`, `url`, `sysinfo`). Clone recursively:
  ```bash
  git clone --recursive https://github.com/nighthawk-apps/blackhawk.git
  ```
- **Crate & feature:** depend on `blackhawk` with the default `wallet` feature (`default = ["wallet"]`). Do not enable `darkirc` or `nym` unless you need chat or mixnet routing. Because Cargo ignores `[patch]` in path dependencies, either add your binary inside the `blackhawk` workspace or copy the `[patch.crates-io]` table from the root `Cargo.toml`.
- **One wallet per process:** transport, sync caches, and session state are process-wide. Call `handle.close()` and drop `DarkfiWalletHandle` before opening another wallet in the same process.
- **Writable directories:** create the `cache_path` directory (`std::fs::create_dir_all`) and the parent directory of `wallet_db_path` before opening the handle.
- **Async runtime:** `DarkfiWalletHandle` methods are synchronous. `LightwalletClient` methods are async and must be driven with `smol::block_on` (add the `smol` crate to the binary). Do not call them from `tokio::main`; the client starts its own Tokio runtime inside the call.

## 1. Connect, Pin TLS, and Check Proto Version

| Network | Endpoint | Status |
|---|---|---|
| Testnet (live) | `https://testnet.lightwalletd.com:443` | Active, `chain_name` `darkfi-testnet`. On 2026-12-21 it ran server `0.3.22`, which has protocol major version 3. This version of `blackhawk` needs a server with major version 4 |
| Mainnet (later) | `https://mainnet.lightwalletd.com:443` | Hostname does not resolve yet. Do **not** send real funds there |
| Local dev | `http://127.0.0.1:9067` (or `localhost` / `[::1]`) | Cleartext and unpinned allowed for loopback only. For `blackhawk-mcp --network localnet`, set `chain_name = "darkfi-localnet"` in `lightwalletd.toml` (not `"darkfi-testnet"`). |

**TLS pinning is mandatory for every public host.** `validate_bootstrap` and `LightwalletClient` reject remote `https://` endpoints without a leaf-certificate DER SHA-256 pin (32 bytes; not SPKI). Never disable pinning for a public host.

- Current testnet pin (printed 2026-12-21):
  ```text
  83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1
  ```
- Before pinning, re-print the live leaf pin. From a `darkfi-lightwalletd` checkout: `scripts/print_tls_pin.sh --host testnet.lightwalletd.com:443`. From anywhere:
  ```bash
  echo | openssl s_client -connect testnet.lightwalletd.com:443 -servername testnet.lightwalletd.com 2>/dev/null \
    | openssl x509 -outform DER | shasum -a 256
  ```
- Across a certificate rotation, pass **current pin first, then previous pin** (up to 4 pins / 128 bytes). `DrkBootstrapConfig.lightwallet_tls_pin_sha256` accepts concatenated 32-byte digests (split internally by `parse_tls_pins`); `LightwalletClient::new_with_tls_pins` takes `Vec<[u8; 32]>`.

**Protocol and chain check:** `blackhawk::lightwallet_client::CLIENT_PROTO_VERSION` is `"4.0.0"`. On connect, `GetLightInfo` (`LightwalletClient::get_light_info`) compares `LightServerInfo.proto_version` via `proto_major_mismatch`. A different major version (or empty/unparseable version) sets `proto_version_mismatch = true` and is a **hard stop**. The wallet `network` field stays `"testnet"`. The server `chain_name` is a different string: live testnet is `darkfi-testnet`. Sync accepts a testnet wallet when `chain_name` contains `testnet` or `localnet`, and a mainnet wallet only when it contains `mainnet` and not `testnet`. Do not put `darkfi-testnet` in `DrkBootstrapConfig.network`.

```rust
use blackhawk::lightwallet_client::{
    proto_major_mismatch, LightwalletClient, CLIENT_PROTO_VERSION,
};

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

async fn preflight_lightwalletd(
    endpoint: &str,
    current_pin_hex: &str,
    previous_pin_hex: Option<&str>,
) -> Result<u32, String> {
    let mut pins = vec![decode_hex_32(current_pin_hex)?];
    if let Some(prev) = previous_pin_hex {
        pins.push(decode_hex_32(prev)?);
    }
    let client = LightwalletClient::new_with_tls_pins(endpoint, pins);
    let info = client.get_light_info().await?;
    if info.proto_version_mismatch
        || proto_major_mismatch(&info.proto_version, CLIENT_PROTO_VERSION)
    {
        return Err(format!(
            "proto mismatch: server={} client={CLIENT_PROTO_VERSION}",
            info.proto_version
        ));
    }
    let chain = info.chain_name.to_ascii_lowercase();
    let mainnet_host = endpoint.contains("mainnet.");
    let chain_ok = if mainnet_host {
        chain.contains("mainnet") && !chain.contains("testnet") && !chain.contains("localnet")
    } else {
        chain.contains("testnet") || chain.contains("localnet")
    };
    if !chain_ok {
        return Err(format!(
            "chain_name '{}' does not match endpoint {endpoint}",
            info.chain_name
        ));
    }
    Ok(info.chain_tip_height)
}

fn preflight(
    endpoint: &str,
    current_pin_hex: &str,
    previous_pin_hex: Option<&str>,
) -> Result<u32, String> {
    smol::block_on(preflight_lightwalletd(
        endpoint,
        current_pin_hex,
        previous_pin_hex,
    ))
}
```

## 2. Create or Open the Wallet

`validate_bootstrap` enforces these rules on `DrkBootstrapConfig`:

- `network`: `"testnet"` (accepted values: `"testnet"`, `"mainnet"`, `"localnet"`).
- `mnemonic`: **exactly 22 words** (DarkFi's 22-word seed; 12-word BIP-39 is chat-only and rejected). Generate a fresh seed with `blackhawk::generate_darkfi_mnemonic()` and validate stored seeds with `blackhawk::validate_darkfi_mnemonic(...)`. Never commit or log a real seed.
- `wallet_db_path`: non-empty file path for the wallet database.
- `cache_path`: non-empty path to an existing directory (`drk` blockchain cache on Fjall through `kvdb-overlay`, encrypted SQLite compact-block cache, block times, zkas circuit cache, and Arti storage if Tor is later enabled).
- `wallet_pass`: non-empty password string (read from a secret store or environment variable). `DarkfiWalletHandle::new` zeroizes `mnemonic` and `wallet_pass` after copying them.
- `lightwallet_server_url`: non-empty URL with no userinfo (`@` is rejected).
- `birthday_height`: `0` for a fresh wallet (seeds scan cursor at lightwalletd tip), `> 0` to restore from a known block height, or `-1` for a full history scan from genesis.
- `lightwallet_tls_pin_sha256`: `Some(Vec<u8>)` of 32–128 bytes (1–4 concatenated 32-byte pins) for any non-loopback `https://` host.
- `use_tor` / `use_nym`: optional; leave `false` for the first direct-TLS testnet transaction (ports `9050` / `1080` are ignored when disabled).
- `darkfid_rpc_url`: `None` (lightwalletd-only).
- `unifomr_v4_enabled`: `false` (default: padded compact-block sync).

```rust
use blackhawk::{
    generate_darkfi_mnemonic, validate_darkfi_mnemonic, DarkfiWalletHandle, DrkBootstrapConfig,
};

fn open_testnet_wallet(
    wallet_dir: &std::path::Path,
    mnemonic: Option<Vec<String>>,
    wallet_pass: String,
    pin_hex: &str,
    birthday_height: i64,
) -> Result<DarkfiWalletHandle, Box<dyn std::error::Error>> {
    let cache_dir = wallet_dir.join("cache");
    std::fs::create_dir_all(&cache_dir)?;

    // Generate a fresh 22-word seed on first run; persist it encrypted outside logs.
    let words = match mnemonic {
        Some(existing) => {
            if !validate_darkfi_mnemonic(existing.clone()) {
                return Err("invalid 22-word DarkFi mnemonic".into());
            }
            existing
        }
        None => generate_darkfi_mnemonic(),
    };

    let pin = decode_hex_32(pin_hex)?.to_vec(); // helper from the preflight snippet; append the previous 32-byte pin during rotation
    let config = DrkBootstrapConfig {
        network: "testnet".into(),
        mnemonic: words, // placeholder: replace with freshly generated or loaded 22-word seed
        wallet_db_path: wallet_dir.join("wallet.db").to_string_lossy().into_owned(),
        cache_path: cache_dir.to_string_lossy().into_owned(),
        wallet_pass, // placeholder: load from secret store/env, never hardcode
        lightwallet_server_url: "https://testnet.lightwalletd.com:443".into(),
        birthday_height,
        lightwallet_tls_pin_sha256: Some(pin),
        use_tor: false,
        tor_socks_port: 9050,
        use_nym: false,
        nym_socks_port: 1080,
        darkfid_rpc_url: None,
        unifomr_v4_enabled: false,
    };

    Ok(DarkfiWalletHandle::new(config)?)
}
```

## 3. Sync

`DarkfiWalletHandle::new` starts the background sync loop automatically.

- **Trial decryption (`unifomr_v4_enabled: false`) is the standard method.** It downloads padded compact output ranges (`pad_block_range`, minimum 1024-block power-of-2 buckets) with `omit_omr_clues: true` and trial-decrypts locally.
- **UnifOMR v4 (`unifomr_v4_enabled: true`)** is an experimental opt-in for busy chains and never falls back to trial decryption. It needs a server whose `GetOmrCapabilities` reports `scheme == "unifomr-v4"`. When it stops, `status` is `Error` and `fallback_reason` says why; `set_unifomr_v4_enabled(false)` continues with trial decryption. Keep it off for standard transactions. See [UnifOMR v4](readme-extended.md#unifomr-v4).

Poll `sync_snapshot()` and `light_sync_snapshot()` until the wallet reaches `Synced` and `scanned_blocks >= chain_tip`:

```rust
use std::time::{Duration, Instant};

fn wait_until_synced(handle: &DarkfiWalletHandle, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let light = handle.light_sync_snapshot();
        if light.proto_version_mismatch {
            return Err("server proto_version mismatch (hard stop)".into());
        }
        let snap = handle.sync_snapshot().map_err(|e| e.to_string())?;
        if light.status == "Synced" && snap.chain_tip > 0 && snap.scanned_blocks >= snap.chain_tip {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "sync timeout at {}/{} (status={}: {})",
                snap.scanned_blocks, snap.chain_tip, light.status, light.status_message
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}
```

## 4. Receive

Read the wallet's deposit address with `primary_deposit_address()` (or derive an extra HD address with `generate_new_address()`), fund it on testnet, then re-poll `wait_until_synced` and check `confirmed_balance_atomic()`.

Amounts on wire and in balances are **atomic DRK**, where **`1 DRK = 100_000_000`** atomic units (8 decimal places).

```rust
const ATOMIC_PER_DRK: i64 = 100_000_000;

fn receive(handle: &DarkfiWalletHandle) -> Result<i64, Box<dyn std::error::Error>> {
    let deposit_addr = handle.primary_deposit_address()?;
    println!("Deposit address: {deposit_addr}");
    wait_until_synced(handle, Duration::from_secs(180))?;
    let balance_atomic = handle.confirmed_balance_atomic()?;
    println!(
        "Confirmed balance: {balance_atomic} atomic ({} DRK)",
        balance_atomic as f64 / ATOMIC_PER_DRK as f64
    );
    Ok(balance_atomic)
}
```

## 5. Send

The send sequence is: `confirmed_balance_atomic` → `estimate_transfer_fee` → `build_transfer` → `broadcast_transfer`.

- **Units:** `estimate_transfer_fee` and `build_transfer` take `amount` as a base-10 DRK string (up to 8 decimals, e.g. `"0.10"`), while `confirmed_balance_atomic()` and `estimate_transfer_fee()` return atomic `i64`. Pass `token_id: None` for DRK.
- **Fee constant:** Lightwalletd clients do not call `darkfid` gas simulation, so `estimate_transfer_fee` validates inputs and returns `blackhawk::transactions::SCHEDULE_TRANSFER_FEE_ATOMIC` (`5_420_000` atomic = `0.0542` DRK), which matches `drk::money::append_fee_call`: `compute_fee(&FEE_CALL_GAS)` (`420_000`) + `LIGHTWALLET_FEE_OVERESTIMATE_ATOMIC` (`5_000_000`). Do not invent a custom fee.
- **Merkle & zkas:** `build_transfer` automatically verifies/rebuilds the genesis-complete Money Merkle tree against lightwalletd and prefetches Money zkas circuits before proving.
- **Reservation & mempool check:** `broadcast_transfer` reserves inputs as `PendingBroadcast`, runs `simulate_tx`, submits the transaction via lightwalletd, verifies the returned hash, and runs `confirm_transaction_in_mempool` before returning `Ok(tx_hash)`.

```rust
use blackhawk::transactions::SCHEDULE_TRANSFER_FEE_ATOMIC;

fn send_drk(
    handle: &DarkfiWalletHandle,
    recipient: String,
    amount_drk: String,
    amount_atomic: i64,
    payment_memo: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    let fee_atomic = handle.estimate_transfer_fee(
        recipient.clone(),
        amount_drk.clone(),
        None,
        payment_memo.clone(),
    )?;
    assert_eq!(fee_atomic, SCHEDULE_TRANSFER_FEE_ATOMIC);

    let balance_atomic = handle.confirmed_balance_atomic()?;
    let required = amount_atomic.saturating_add(fee_atomic);
    if balance_atomic < required {
        return Err(format!(
            "insufficient funds: have {balance_atomic} atomic, need {required} atomic"
        )
        .into());
    }

    let tx_bytes = handle.build_transfer(
        recipient.clone(),
        amount_drk,
        None,
        payment_memo.clone(),
    )?;
    let tx_hash = handle.broadcast_transfer(tx_bytes, payment_memo, Some(recipient))?;
    Ok(tx_hash)
}
```

## 6. Confirm

`broadcast_transfer` already calls `LightwalletClient::confirm_transaction_in_mempool` internally (polling `GetTransaction` at `0 / 400 / 800 / 1200` ms) and returns an error if the transaction is not seen in the lightwalletd mempool.

You can also explicitly re-check mempool presence with `confirm_transaction_in_mempool` (passing the 32-byte raw hash decoded from the 64-char hex `tx_hash`) and wait for on-chain inclusion via `list_transactions()`. Drive `check_mempool` with `smol::block_on`, the same way as `preflight`.

```rust
// Optional explicit mempool check using a pinned LightwalletClient:
async fn check_mempool(
    endpoint: &str,
    pin_hex: &str,
    tx_hash_hex: &str,
) -> Result<(), String> {
    let pin = decode_hex_32(pin_hex)?;
    let tx_hash_bytes = decode_hex_32(tx_hash_hex)?;
    let client = LightwalletClient::new_with_tls_pins(endpoint, vec![pin]);
    client.confirm_transaction_in_mempool(&tx_hash_bytes).await
}

// Wait for mining confirmation in local wallet history (block_height >= 0; -1 = unmined):
fn wait_for_mined(
    handle: &DarkfiWalletHandle,
    tx_hash: &str,
    timeout: Duration,
) -> Result<i64, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let txs = handle.list_transactions().map_err(|e| e.to_string())?;
        if let Some(rec) = txs.iter().find(|r| r.tx_hash == tx_hash) {
            if rec.block_height >= 0 {
                return Ok(rec.block_height);
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("tx {tx_hash} still unmined after timeout"));
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}
```

When finished, call `handle.close()?` and drop `handle`.

## 7. Switching from Testnet to Mainnet Later

Mainnet uses the same client path once `https://mainnet.lightwalletd.com:443` exists and serves proto `4.x`. As of 2026-12-21 that hostname does not resolve.

1. **Verify readiness first:** `preflight` against `https://mainnet.lightwalletd.com:443` with the mainnet leaf pin (same `openssl` command, host `mainnet.lightwalletd.com`). Require proto major `4` and `chain_name` containing `mainnet` (expected `darkfi-mainnet`). **Do not send real funds until that check passes.**
2. **Switch config:** set `network: "mainnet".into()`, `lightwallet_server_url: "https://mainnet.lightwalletd.com:443".into()`, and `lightwallet_tls_pin_sha256` to the mainnet pin. Keep `network` as `"mainnet"`, not the server's `chain_name`.
3. **Isolate storage and keys:** use a separate `wallet_db_path`, `cache_path`, and freshly generated 22-word seed — never reuse a testnet DB, cache directory, or testnet seed on mainnet.

## 8. Transport Privacy Upgrade (Optional)

Direct TLS (`use_tor: false, use_nym: false`) with a leaf pin is enough for testnet transactions. For IP privacy later:

- **Tor:** set `use_tor: true` and `tor_socks_port: 9050` (starts the in-process Arti SOCKS5 proxy using `cache_path`; first bootstrap takes ~1–2 minutes and fails closed rather than leaking direct).
- **Nym:** compile `blackhawk` with `--features nym` and set `use_nym: true`, `nym_socks_port: 1080` (takes precedence over `use_tor`, fails closed).

TLS pinning still applies over Tor and Nym.

## What the Agent Must Not Do

- **Do not offload trial decryption:** never download or forward the full compact-block history (or viewing keys) to a third party to scan on your behalf; let `blackhawk` trial-decrypt locally over padded compact-block requests.
- **Do not log secrets:** never print or log `mnemonic`, `wallet_pass`, secret/viewing keys, or decrypted note contents.
- **Do not skip Merkle root checks:** never bypass `build_transfer` / `ensure_spendable_money_tree` / `verify_money_tree_root_with_lwd` or fabricate a partial tree; `darkfid` rejects spends against unknown roots (`TransferMerkleRootNotFound` / `Custom(5)`).
- **Do not broadcast externally built change outputs:** never submit a transaction whose change outputs were not constructed by `build_transfer` — hand-crafted transactions risk burning change, breaking `remember_own_outputs_from_tx`, or corrupting `PendingBroadcast` coin state.
- **Do not disable TLS pinning on public hosts.**

## Failure Modes

| Failure | What you see | Fix |
|---|---|---|
| **Proto mismatch** | `LightServerInfo.proto_version_mismatch == true`, `DrkLightSyncState.proto_version_mismatch == true`, or sync error `"lightwalletd proto ... does not match this wallet (4.0.0)"` | Hard stop. Server and `blackhawk` (`CLIENT_PROTO_VERSION = "4.0.0"`) are on different major versions. Upgrade the mismatched side; do not force-sync. |
| **TLS pin mismatch / missing pin** | `DarkfiWalletNativeError::InvalidBootstrapConfig` (missing or wrong-length pin) or TLS handshake `UnknownIssuer` / `Expired` / `NotValidForName` | Re-print the leaf pin with the `openssl` command above. Use 32 raw bytes, or 64 bytes (current then previous) during rotation. Never remove the pin for a public host. |
| **Cloudflare gRPC trailer** | `missing grpc-status trailer`, or the stream ends after a tip wait | Cloudflare drops trailers when the request content type is `application/grpc; charset=utf-8`. This client sends `application/grpc`. If you build your own tonic client, do the same, then retry `get_light_info` on `https://testnet.lightwalletd.com:443`. |
| **Not synced yet** | `build_transfer` fails with `"Wallet has not synced yet; wait for sync before spending"` or `status` stays `"Connecting"`/`"Syncing"`/`"Scanning"` | Keep polling `sync_snapshot()` and `light_sync_snapshot()` until `status == "Synced"` and `scanned_blocks >= chain_tip`. On a fresh wallet (`birthday_height: 0`), wait for initial tip/checkpoint seeding to complete. |
| **Insufficient funds** | Balance check fails or `build_transfer` returns an insufficient-funds error | Remember total spend is `amount_atomic + SCHEDULE_TRANSFER_FEE_ATOMIC` (`5_420_000` atomic = `0.0542` DRK). Also check whether coins are still locked as `PendingBroadcast` from an unmined prior send; wait for the next block and re-sync. |
