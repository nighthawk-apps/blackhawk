# Blackhawk

**Nighthawk's FFI to DarkFi** — standalone Rust core, UniFFI bindings (Kotlin / Swift), C ABI, and pure-Rust UnifOMR library shared across Nighthawk Android, iOS, Desktop, Moonshine, and `darkfi-lightwalletd`.

Licensed under the **MIT License** ([`LICENSE`](LICENSE)).

> **Upstream DarkFi notice:** Blackhawk's own source code is MIT-licensed. Compiled binaries of the `blackhawk` FFI crate statically link upstream DarkFi crates (`darkfi`, `darkfi-sdk`, `darkirc`, `darkfi_money_contract`, `darkfi_dao_contract`), which are licensed under AGPL-3.0-or-later when distributed. `blackhawk-unifomr` depends only on crates.io packages and has no AGPL dependencies.

---

## Workspace Crates

| Crate | Path | Description | Publish Target |
|---|---|---|---|
| **`blackhawk`** | [`crates/blackhawk`](crates/blackhawk) | Full DarkFi wallet, gRPC sync (compact-block default + opt-in UnifOMR v2 / streaming Batch PIR), Nym mixnet + Arti Tor transport manager, DarkIRC + Double Ratchet DMs, and BLE mesh engine (`lib`, `cdylib`, `staticlib`, UniFFI + C ABI) | GitHub (`git` dep), SPM XCFramework, Android AAR, or custom Cargo registry |
| **`blackhawk-unifomr`** | [`crates/blackhawk-unifomr`](crates/blackhawk-unifomr) | Pure-Rust UnifOMR v2 Param2 (ePrint 2026/910) RLWE clue crypto, sparse BFV partial decryptor (`~30 MiB` seeded raw-NTT det-keys, `40 KiB` digests), streaming SealPIR batch PIR, and clue-directory helpers | **`crates.io`** (zero git/path dependencies) |

---

## Prerequisites & Self-Contained Layout

`crates/blackhawk` bundles upstream DarkFi at `third_party/darkfi` (`b87318e80968ea071fbd3a56eb1ea17110252753`) as a git submodule:

```bash
git clone --recursive https://github.com/nighthawk-apps/blackhawk.git
```

Or in sibling workspace checkouts:

```text
parent/
  blackhawk/                  # this repo (includes third_party/darkfi submodule)
  darkfi-lightwalletd/
  nighthawk-android-wallet/
  nighthawk-ios-wallet/
  nighthawk-desktop/
  moonshine/
```

---

## One UnifOMR

UnifOMR v2 is the only OMR implementation. Scheme byte `0x05`, name `unifomr-v2`. Constants and domain strings are in [`crates/blackhawk-unifomr/WIRE.md`](crates/blackhawk-unifomr/WIRE.md). Trial decryption is the compact-block scan, not another OMR scheme.

No end-user build has shipped. Do not reintroduce PerfOMR, BFV-OMR, or a second clue format. Leftover names to delete when DarkFi `breaking-darkfid` merges to `master` are listed in [`docs/tasks/single-unifomr.md`](docs/tasks/single-unifomr.md). That merge replaces `third_party/darkfi` in one update. Do not vendor a second DarkFi tree ahead of it.

## Publishing and consuming

Crate version, `bridge_version()`, and git tag are `v0.4.1`. Light-wallet proto is `2.2.0` (see [`CHANGELOG.md`](CHANGELOG.md)). The default Cargo feature is `wallet`. Pass `darkirc` and `nym` when you want chat and the mixnet.

### 1. `blackhawk-unifomr` (no DarkFi, MIT)

```bash
cargo test -p blackhawk-unifomr
cargo package -p blackhawk-unifomr
```

`cargo publish -p blackhawk-unifomr` is intentionally not part of this tag. Publish after the `breaking-darkfid` client update if `WIRE.md` is unchanged. Until then:

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.1" }
```

### 2. `blackhawk` Rust wallet

`publish = false`. DarkFi is the submodule `https://github.com/nighthawk24/darkfi.git` at `b87318e80968ea071fbd3a56eb1ea17110252753`. Clone with submodules. Cargo ignores `[patch]` inside a dependency, and this repo's patches use `path` entries under `vendor/`, so a third-party git dependency does not build from the README snippet alone. Nighthawk desktop, Android, and iOS build from a sibling checkout or from the Android submodule. A relocatable patch file lands with the DarkFi update, not before it.

One wallet runtime per process. Transport, Arti, Nym, and DarkIRC are process-wide.

### 3. iOS and Android binaries

Not published as an XCFramework or AAR on this tag. [`Package.swift`](Package.swift) stays a placeholder until those binaries exist. Wallet builds call [`scripts/build-ios.sh`](scripts/build-ios.sh) and [`scripts/build-android.sh`](scripts/build-android.sh). The Android repo may still keep a `third_party/blackhawk` submodule pinned to this tag for F-Droid, which clones submodules. A local sibling `../blackhawk` wins when it is present. Kotlin package `com.nighthawkapps.lib.uniffi.blackhawk` stays the ABI.

---

## Build & Test

```bash
# Pure UnifOMR crate (no DarkFi submodule required)
cargo test -p blackhawk-unifomr

# Full Blackhawk FFI crate (host). Needs `git submodule update --init --recursive`.
cargo test -p blackhawk

# Regenerate UniFFI bindings (Kotlin or Swift)
cargo run -p blackhawk --bin uniffi-bindgen -- generate \
  crates/blackhawk/src/blackhawk.udl --language kotlin --crate blackhawk --out-dir /tmp/out
```

---

## Security Highlights

- **Zero production `.unwrap()` calls** in `blackhawk` and `blackhawk-unifomr`; `[lints.rust] warnings = "deny"` enforced on both crates.
- **Nym + Arti Tor + Direct lock:** `transport_manager` supports atomic switching and a fail-closed `set_direct_disabled(true)` lock.
- **DarkIRC Double Ratchet (`NHDR1:`):** Optional wallet-level per-message forward secrecy layered inside the standard upstream `irc2::crypto::saltbox` wire envelope.
- **BLE Mesh static-key pinning:** Optional peer pubkey pinning for authenticated wallet control frames.
