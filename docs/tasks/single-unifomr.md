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

- [ ] Rename lightwalletd’s `fhe-omr` feature to `unifomr`. The feature already enables `blackhawk-unifomr` and advertises `unifomr-v2`.
- [ ] Point Moonshine and lightwalletd at the published `blackhawk-unifomr` crate instead of a path re-export, once `cargo publish -p blackhawk-unifomr` has run for the tag.
- [ ] Delete leftover comments that still describe PerfOMR, BFV-OMR, degree 2048, a 37 KiB query, or ePrint 2025 as if they were this build. `crates/blackhawk/src/omr.rs` was updated for the v0.4.0 tag; re-check after the DarkFi swap, including Moonshine’s “No PerfOMR fallback” string.
- [ ] Regenerate `proto_gen` comments that still say the scheme is `"unifomr"` rather than `unifomr-v2`. `OmrScheme::proto_name` now returns `unifomr-v2`. Matchers use `contains("unifomr")`, so both strings still match.
- [ ] Drop `nighthawk-android-wallet`’s `third_party/blackhawk` submodule and build from tag `v0.4.0` (or the tag cut with the DarkFi update).
- [ ] Move `build-darkfi-mobile-ffi-android.sh` and `build-darkfi-mobile-ffi-ios.sh` into this repo under `scripts/`, then have the wallets call them.
- [ ] Make `wallet` the only default Cargo feature. Pass `darkirc`, `nym`, and `nym-android` explicitly from the wallet build scripts. Today they stay in `default` so a pull does not drop chat or Nym before those scripts move.
- [ ] Return `FeatureDisabled` from UDL functions whose Cargo feature is off. `register_dm_contact` currently returns success when `darkirc` is off. Regenerating Kotlin and Swift belongs with that change, not before it.
- [ ] Publish the XCFramework and AAR on the tag, then restore `Package.swift`. The manifest on this tag is a placeholder and is not a working Swift package.

## Do not do in that update

- Do not vendor `third_party/darkfi` into the git tree to paper over submodules. Replace the submodule SHA with DarkFi `master` after `breaking-darkfid` lands.
- Do not put UnifOMR behind a second UniFFI crate.
- Do not publish `blackhawk` to crates.io. Publish `blackhawk-unifomr` only.
