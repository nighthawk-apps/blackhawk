# Task: one UnifOMR implementation

Nothing has shipped to end users. The tree must keep a single OMR implementation: UnifOMR v2 (`scheme` byte `0x05`, name `unifomr-v2`, Param2).

There is no second cryptography implementation left in `blackhawk`. What still looks like “multiple versions” is names, comments, and a feature flag from earlier designs (PerfOMR, BFV-OMR, a degree-2048 writeup, ePrint 2025). Those are not code paths. `OmrScheme::from_byte` already accepts only `0x05`.

Do this cleanup in the same client update that picks up DarkFi `master` after `breaking-darkfid` merges. That update replaces `third_party/darkfi` entirely, so do not start a second DarkFi pin or a vendored copy beforehand.

## Keep

- `blackhawk-unifomr` and [`crates/blackhawk-unifomr/WIRE.md`](../../crates/blackhawk-unifomr/WIRE.md).
- Domain strings `DarkFi-UnifOMR-ClueKey-v1`, `DarkFi-UnifOMR-DetKey-v1`, and `DarkFi-UnifOMR-DirDecoy-v1`. The `-v1` suffix is the current KDF label. Rotating it is a new derivation, not a deletion of dead code. If the `breaking-darkfid` update changes detection-key derivation, change the label once, together with `darkfi-lightwalletd` and Moonshine.
- Trial decryption. It is the compact-block scan, not an old OMR scheme.
- Git tag `v0.3.0`. It is history. Do not move it.

## Remove or rename when the DarkFi tree is replaced

- [x] Rename lightwalletd’s `fhe-omr` feature to `unifomr`. Default `cargo test --lib` is 118 passed. `cargo test --lib --features unifomr` is 136 passed, 1 ignored.
- [ ] Point Moonshine and lightwalletd at a crates.io `blackhawk-unifomr`. They still path-depend on `../blackhawk/crates/blackhawk-unifomr` at `0.4.1`. Publish is blocked on a crates.io token, and `Package.swift` still has no XCFramework.
- [x] Moonshine no longer says “No PerfOMR fallback.” Historical audit notes still mention PerfOMR and degree 2048 as past findings.
- [x] Proto comments in blackhawk, lightwalletd, and Moonshine say `unifomr-v2`. `proto_gen` in blackhawk matches.
- [ ] Android `third_party/blackhawk` stays a submodule so F-Droid can clone it. Local builds prefer the sibling `../blackhawk`. Pin that submodule to tag `v0.4.1` when the tag exists.
- [x] `scripts/build-android.sh` and `scripts/build-ios.sh` live in this repo. The wallet scripts exec them and pass `darkirc` plus `nym` or `nym-android`.
- [x] `wallet` is the only default feature. Desktop Cargo.toml and the build scripts opt into `darkirc` and `nym`. `cargo check -p blackhawk --no-default-features --tests` passes. `cargo test -p blackhawk --lib --features darkirc,nym` passes the scheme-name test.
- [x] Throwing DarkIRC and Nym entry points return `FeatureDisabled` when that feature is off. Kotlin and Swift stay on the previous generated bindings until the native library is rebuilt, because a new binding checksum would not match the shipped `.so` and XCFramework.
- [ ] XCFramework and AAR are not on a release yet. `Package.swift` stays a placeholder.

## Do not do in that update

- Do not vendor `third_party/darkfi` into the git tree to paper over submodules. Replace the submodule SHA with DarkFi `master` after `breaking-darkfid` lands.
- Do not put UnifOMR behind a second UniFFI crate.
- Do not publish `blackhawk` to crates.io. Publish `blackhawk-unifomr` only.
