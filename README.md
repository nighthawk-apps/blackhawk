# Blackhawk

**Nighthawk's FFI and cryptography core for DarkFi** — standalone Rust workspace providing UniFFI bindings (Kotlin / Swift), C ABI, and pure-Rust UnifOMR v4 shared across Nighthawk Android, iOS, Desktop, Moonshine, and `darkfi-lightwalletd`.

**v0.4.13** · Light-wallet proto `4.0.0` (the tag `v0.4.13` still has 3.0.0) · DarkFi pin `5d4ee050f` (`nighthawk24/darkfi` `nighthawk-testnet` = upstream `master` + Nighthawk patches) · Default feature: `wallet` (opt-in: `darkirc`, `nym`, `nym-android`).

**Current status (2026-12-30):** the releases Android `3.4.01`, iOS `3.4.01`, desktop `3.4.1`, Moonshine `3.4.1` and lightwalletd `0.3.27` were built with tag [`v0.4.13`](https://github.com/nighthawk-apps/blackhawk/releases/tag/v0.4.13) (`8f89ec8`). On the current branches, Android (`third_party/blackhawk`) and iOS (`BLACKHAWK_PIN` in CI) still build `8f89ec8`, while desktop, Moonshine and lightwalletd CI build `aa463f9`, four commits after the tag and still crate version `0.4.13`. Moonshine uses `blackhawk-scan` and `blackhawk-pq`, and gets `blackhawk-unifomr` through lightwalletd; lightwalletd uses `blackhawk-unifomr`. DarkFi is still testnet.

**Security review (2026-12-29):** a local review checked git-history secrets, `cargo deny` advisories, and the wallet/MCP surfaces against OWASP MASVS-style storage, crypto, network, and platform controls. `blackhawk-mcp` is the LLM/agent surface; it can be reviewed locally against the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and [LLMSVS](https://github.com/OWASP/www-project-llm-verification-standard). This is not an OWASP certification.

## Crates

| Crate | Path | Description |
|---|---|---|
| **`blackhawk`** | [`crates/blackhawk`](crates/blackhawk) | DarkFi wallet, gRPC sync (compact-block default + opt-in, experimental UnifOMR v4), Nym + Arti Tor transport, DarkIRC + Double Ratchet DMs, and BLE mesh (`lib`, `cdylib`, `staticlib`, UniFFI + C ABI) |
| **`blackhawk-chat-frames`** | [`crates/blackhawk-chat-frames`](crates/blackhawk-chat-frames) | Pure-Rust wire format for encrypted chat wallet frames (`NHCLUE1:` signed clue keys and `NHPAY1:` payment notices), zero DarkFi / AGPL deps, shared with Moonshine |
| **`blackhawk-unifomr`** | [`crates/blackhawk-unifomr`](crates/blackhawk-unifomr) | Pure-Rust UnifOMR v4 (ePrint 2026/910, Param2): clues, detection, compact retrieval of up to 20 matches per window, and clue-key directory rules (zero DarkFi / AGPL deps) |
| **`blackhawk-scan`** | [`crates/blackhawk-scan`](crates/blackhawk-scan) | Batched trial decryption of DarkFi notes: Zakura's same-scalar GLV ladder (`zakura-pasta-curves`) with a self-checked fallback to upstream `pasta_curves` GLV, then DarkFi's note KDF and ChaCha20-Poly1305. No DarkFi dependency, so moonshine shares it |
| **`blackhawk-pq`** | [`crates/blackhawk-pq`](crates/blackhawk-pq) | Post-quantum pieces in pure Rust: the `X25519MLKEM768` TLS key exchange for `rustls` and ML-KEM-768 for DM sessions. Used by `blackhawk`, `blackhawk-rtc` and Moonshine |
| **`blackhawk-mcp`** | [`crates/blackhawk-mcp`](crates/blackhawk-mcp) | Local stdio MCP server wrapping `LightwalletClient` and `DarkfiWalletHandle` for agent network queries and opt-in, spend-capped wallet transfers |
| **`blackhawk-rtc`** (experimental) | [`crates/blackhawk-rtc`](crates/blackhawk-rtc) | 1:1 voice and video (`NHCALL2` signaling, DTLS-SRTP, Opus, H.264). Default policy is TURN relay only. Direct P2P is opt-in. Not a production call service |
| **`blackhawk-rtc-ffi`** (experimental) | [`crates/blackhawk-rtc-ffi`](crates/blackhawk-rtc-ffi) | UniFFI library around `CallEngine` for Android and iOS (`libblackhawk_rtc`), kept apart from the wallet library |

## Faster trial decryption

Sync trial-decrypts every note in a window with one viewing key. `blackhawk-scan` does that key agreement with Zakura's curve library, [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) 7.0.0 ([write-up](https://zakura.com/engineering/key-agreement/)). It multiplies many points by the same scalar in one shared ladder and uses AArch64 assembly on Android, iOS, macOS and Linux arm64.

On a Volla Phone Quintus, one Cortex-A78 core opens a note in 37 µs instead of 107 µs. A 4,096-note window on all eight cores takes 50 ms instead of 129 ms. On first use, a self-check compares Zakura with upstream `pasta_curves`; if they ever disagree, the crate switches to upstream GLV. The results are byte-identical either way. Android, iOS, desktop and Moonshine all use it. See the [extended README](docs/readme-extended.md#faster-trial-decryption) for details.

## Experimental

In the Nighthawk test builds, and still allowed to change between versions:

- **Nighthawk ID (`nhid1…`)** in `crates/blackhawk/src/nhid.rs`. Derived from the 22-word seed under `nighthawk-nhid-root-v1`, separate from spend keys (`nighthawk-drk-v1`). The signed contact card carries the ID, the DM public key, an ML-KEM-768 public key, call capability, and `omr4` (chat wallet frames). It does not carry a `drk:` address or clue key. DMs between Nighthawk users run a post-quantum Double Ratchet (ML-KEM-768 + X25519) seeded from those card keys and carry `NHCLUE1:` signed clue keys and `NHPAY1:` payment notices verified against normal sync commitments; DMs with stock DarkIRC users stay plain DarkIRC encryption. See [post-quantum DMs](docs/readme-extended.md#post-quantum-dms). Anyone who receives the ID can recognize it later. It does not reveal the seed or a balance.
- **Voice and video** in `blackhawk-rtc`, on Android and iOS since 3.3.04. Desktop has no calls and declines them. Both people need the same frame version (`NHCALL2`). Setup is a short `NHCALL2` frame inside an encrypted DarkIRC DM. Media is encrypted on the two endpoints. The default ICE policy sends those packets through a configured TURN relay so the peer does not learn your IP. The relay sees addresses and timing, not the decrypted call. `AllowDirectWithWarning` is opt-in and exposes the host address to the peer. Google STUN/TURN hosts are rejected. See the [`blackhawk-rtc` README](crates/blackhawk-rtc/README.md) and [API guide](docs/blackhawk-rtc-api.md). The [Communications SDK plan](docs/comm-sdk-plan.md) covers using identities, DMs and calls without the Nighthawk app.

## Quick start

```bash
git clone --recursive https://github.com/nighthawk-apps/blackhawk.git
cd blackhawk

# Pure UnifOMR crate (no DarkFi submodule required)
cargo test -p blackhawk-unifomr

# Full FFI crate (wallet-only default, or add --features darkirc,nym)
cargo test -p blackhawk --lib
cargo test -p blackhawk --lib --features darkirc,nym

# Mobile builds (called by Android/iOS wrapper scripts)
./scripts/build-android.sh
./scripts/build-ios.sh
```

## Documentation

- [Extended README](docs/readme-extended.md) — workspace layout, faster trial decryption with Zakura, publishing/consuming details, UnifOMR v4 sync, and security highlights
- [How a DarkFi transaction works](docs/darkfi-transactions.md) — coins, fees and DAO votes, compared with Ethereum
- [Agent transact guide](docs/agent-transact.md) — connect, sync, receive, send, and confirm DarkFi transactions via `blackhawk` and public lightwalletd
- [MCP server (`blackhawk-mcp`)](crates/blackhawk-mcp/README.md) — local stdio MCP tools and connector config for AI agents
- [Threat model](docs/security-threat-model.md) and [incident response](docs/INCIDENT_RESPONSE.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [UnifOMR v4 wire format](crates/blackhawk-unifomr/WIRE.md) and [chat wallet frames](crates/blackhawk-chat-frames/README.md)

## License

**MIT** ([`LICENSE`](LICENSE)).

> Compiled `blackhawk` binaries statically link upstream DarkFi crates (`darkfi`, `darkfi-sdk`, `darkirc`, money/DAO contracts), which are **AGPL-3.0-or-later** when distributed. `blackhawk-chat-frames`, `blackhawk-unifomr` and `blackhawk-scan` depend only on crates.io packages and have no AGPL dependencies (`blackhawk-scan` uses DarkFi only in its tests).
