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

## Publishing & Consuming Blackhawk

### 1. Publish `blackhawk-unifomr` to crates.io

`blackhawk-unifomr` uses only crates.io dependencies (`fhe`, `fhe-math`, `fhe-traits`, `rand`, `blake3`, `zeroize`, `rayon`) and can be published directly:

```bash
cargo test --offline -p blackhawk-unifomr
cargo package -p blackhawk-unifomr
cargo publish -p blackhawk-unifomr
```

Downstream Rust projects can then depend on it directly:

```toml
[dependencies]
blackhawk-unifomr = "0.4.0"
```

### 2. Include `blackhawk` in Rust projects (Cargo Git + Optional Sparse Registry)

`crates.io` rejects crates that contain git or path dependencies (`darkfi`, `halo2_proofs`, `nym-smolmix`, `kvdb-overlay`). Any Rust application can include `blackhawk` directly from GitHub by tag or commit, together with the `[patch.crates-io]` block from this repo's root `Cargo.toml`:

```toml
[dependencies]
blackhawk = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.0" }
```

If you want `cargo add blackhawk` / versioned registry resolution without crates.io restrictions, host a **Cargo sparse registry** (e.g. GitHub Pages via [`cargo-index`](https://github.com/rust-lang/cargo-index) or self-hosted [Kellnr](https://kellnr.io) / Cloudsmith) pointing at the vendored/tagged release tarball.

### 3. Publish for iOS / macOS (Swift Package Manager)

1. Build the release XCFramework on macOS (see `nighthawk-ios-wallet/scripts/build-darkfi-mobile-ffi-ios.sh`), zip `blackhawkFFI.xcframework` as `blackhawkFFI.xcframework.zip`, and compute its checksum (`swift package compute-checksum blackhawkFFI.xcframework.zip`).
2. Attach `blackhawkFFI.xcframework.zip` to a GitHub Release (`v0.4.0`) and update the `url` + `checksum` in [`Package.swift`](Package.swift), copying the generated `blackhawk.swift` wrapper into `swift/Sources/Blackhawk/`.
3. Any iOS/macOS app can add `https://github.com/nighthawk-apps/blackhawk.git` directly in Xcode / `Package.swift`.

### 4. Publish for Android (Maven Central / GitHub Packages / JitPack AAR)

Package `libblackhawk.so` (`arm64-v8a`, `x86_64`) and the generated UniFFI Kotlin bindings (`com.nighthawkapps.lib.uniffi.blackhawk`) inside an Android library module (`darkfi-android-sdk`) and publish the `.aar` via `maven-publish` to GitHub Packages, Maven Central, or JitPack.

---

## Build & Test

```bash
# Pure UnifOMR crate
cargo test --offline -p blackhawk-unifomr

# Full Blackhawk FFI crate (host)
cargo test --offline -p blackhawk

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
