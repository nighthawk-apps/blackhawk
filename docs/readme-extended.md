# Blackhawk — Extended Documentation

Detailed workspace layout, consumption notes, UnifOMR policy, and security guarantees moved out of the root [`README.md`](../README.md).

## Workspace layout

`crates/blackhawk` bundles upstream DarkFi at `third_party/darkfi` (`b87318e80968ea071fbd3a56eb1ea17110252753`) as a git submodule.

Sibling Nighthawk workspace layout:

```text
parent/
  blackhawk/                  # this repo (includes third_party/darkfi submodule)
  darkfi-lightwalletd/
  nighthawk-android-wallet/
  nighthawk-ios-wallet/
  nighthawk-desktop/
  moonshine/
```

## One UnifOMR

UnifOMR v2 is the only OMR implementation: scheme byte `0x05`, name `unifomr-v2`. Constants and domain strings live in [`crates/blackhawk-unifomr/WIRE.md`](../crates/blackhawk-unifomr/WIRE.md). Trial decryption is the default compact-block scan, not a second OMR scheme.

Do not reintroduce alternate OMR schemes or clue formats. Leftover cleanup items tracked for the upcoming DarkFi `breaking-darkfid` merge are in [`docs/tasks/single-unifomr.md`](tasks/single-unifomr.md); that merge will replace `third_party/darkfi` in one update without vendoring a second DarkFi tree ahead of it.

## Publishing & consuming

Crate version, `bridge_version()`, and git tag are `v0.4.3`; light-wallet proto is `2.2.0` ([`CHANGELOG.md`](../CHANGELOG.md)). The default Cargo feature is `wallet`. Pass `darkirc` and `nym` (or `nym-android` on Android) to enable chat and the mixnet.

### 1. `blackhawk-unifomr` (pure Rust, MIT)

```bash
cargo test -p blackhawk-unifomr
cargo package -p blackhawk-unifomr
```

`cargo publish -p blackhawk-unifomr` is deferred until after the `breaking-darkfid` client update confirms `WIRE.md` stability. Until then, consume via git or path dependency:

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.3" }
```

### 2. `blackhawk` Rust FFI crate

`publish = false`. DarkFi is pinned as a submodule at `https://github.com/nighthawk24/darkfi.git` (`b87318e80968ea071fbd3a56eb1ea17110252753`). Because Cargo ignores `[patch]` tables inside dependencies and this workspace patches `fjall` and `sysinfo` via local `vendor/` paths, Nighthawk Desktop, Android, and iOS build from a sibling checkout or from the Android `third_party/blackhawk` submodule.

One wallet runtime per process: Transport, Arti, Nym, and DarkIRC are process-wide singletons.

### 3. iOS & Android binaries

Prebuilt XCFramework / AAR archives are not published on this tag ([`Package.swift`](../Package.swift) remains a placeholder until release archives are attached). Mobile builds invoke [`scripts/build-ios.sh`](../scripts/build-ios.sh) and [`scripts/build-android.sh`](../scripts/build-android.sh). Android pins `third_party/blackhawk` as a git submodule for F-Droid (`submodules: true`), while Kotlin package `com.nighthawkapps.lib.uniffi.blackhawk` remains the stable ABI.

Regenerate UniFFI bindings manually:

```bash
cargo run -p blackhawk --bin uniffi-bindgen --features darkirc,nym -- generate \
  crates/blackhawk/src/blackhawk.udl --language kotlin --crate blackhawk --metadata-no-deps --out-dir /tmp/out --no-format
```

## Security highlights

- **Zero production `.unwrap()` calls** in `blackhawk` and `blackhawk-unifomr`; `[lints.rust] warnings = "deny"` is enforced on both crates.
- **Nym + Arti Tor + Direct lock:** `transport_manager` supports atomic route switching and a fail-closed `set_direct_disabled(true)` lock.
- **Fail-closed optional features:** Calling chat or Nym entrypoints when built without `darkirc`/`nym` returns `DarkfiWalletNativeError::FeatureDisabled` without mutating active transport state.
- **DarkIRC Double Ratchet (`NHDR1:`):** Optional wallet-level per-message forward secrecy layered inside the standard upstream `irc2::crypto::saltbox` wire envelope.
- **BLE Mesh static-key pinning:** Optional peer pubkey pinning for authenticated wallet control frames.
