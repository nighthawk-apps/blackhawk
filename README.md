# Blackhawk

**Nighthawk's FFI and cryptography core for DarkFi** — standalone Rust workspace providing UniFFI bindings (Kotlin / Swift), C ABI, and pure-Rust UnifOMR v2 shared across Nighthawk Android, iOS, Desktop, Moonshine, and `darkfi-lightwalletd`.

**v0.4.3** · Light-wallet proto `2.2.0` · DarkFi pin `b87318e80` · Default feature: `wallet` (opt-in: `darkirc`, `nym`, `nym-android`).

## Crates

| Crate | Path | Description |
|---|---|---|
| **`blackhawk`** | [`crates/blackhawk`](crates/blackhawk) | DarkFi wallet, gRPC sync (compact-block default + opt-in UnifOMR v2 / streaming Batch PIR), Nym + Arti Tor transport, DarkIRC + Double Ratchet DMs, and BLE mesh (`lib`, `cdylib`, `staticlib`, UniFFI + C ABI) |
| **`blackhawk-unifomr`** | [`crates/blackhawk-unifomr`](crates/blackhawk-unifomr) | Pure-Rust UnifOMR v2 Param2 (ePrint 2026/910) RLWE clues, sparse BFV partial decryptor (`~30 MiB` seeded raw-NTT det-keys, `40 KiB` digests), and streaming Batch PIR (zero DarkFi / AGPL deps) |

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

- [Extended README](docs/readme-extended.md) — workspace layout, publishing/consuming details, UnifOMR v2 policy, and security highlights
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [UnifOMR v2 wire format](crates/blackhawk-unifomr/WIRE.md)

## License

**MIT** ([`LICENSE`](LICENSE)).

> Compiled `blackhawk` binaries statically link upstream DarkFi crates (`darkfi`, `darkfi-sdk`, `darkirc`, money/DAO contracts), which are **AGPL-3.0-or-later** when distributed. `blackhawk-unifomr` depends only on crates.io packages and has no AGPL dependencies.
