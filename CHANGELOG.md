# Changelog

## 0.4.3 (2026-12-05)

### Added

- Adopt `changelog.d/` fragment workflow with `scripts/check-changelog.py`, `scripts/combine-changelog.py`, `CONTRIBUTING.md`, and CI validation.

### Changed

- Retry read-only lightwalletd streaming and UnifOMR RPCs (`GetBlockRange`, `GetBlock`, `GetCompactBlocksAtHeights`, `GetNoteCommitments`, `GetNullifiers`, `GetCompactOutputBodies`, `GetCompactOutputsByFunc`, `GetCompactDaoCalls`, `FetchPirBatchStream`, `FetchPirBatch`, `GetCheckpointSnapshot`, `GetUnifOmrDigest`, `RegisterDetectionKey`, `GetUnifOmrDigestFromPool`) on `UNAVAILABLE` with jittered backoff while preserving healthy HTTP/2 channels on server-capacity rejections.
- Retry `SendTransaction` when lightwalletd rejects pre-broadcast overload (`"too many transactions"`), and prevent exhausted pre-broadcast rejections from marking inputs `PendingBroadcast` across transfers and DAO transactions.

### Fixed

- Sample fresh uniform entropy on each attempt in `DarkfiMnemonic::make_seed` so a collision among the upper base-2048 words of an initial draw cannot fail all 50,000 iterations during 22-distinct-word wallet seed generation.
- Serialize `nym::tests` touching the process-wide `DNS_CACHE` so parallel unit test execution does not evict or clear cached entries mid-assertion.

### Dependencies

- Upgrade `tonic` (`0.12` -> `0.14.9`), `tonic-prost` / `tonic-prost-build` (`0.14.9`), and `prost` (`0.13` -> `0.14.6`), unifying `prost` across the workspace, preserving `blake3` `1.8.3` compatibility with Nym, removing unused `fhe`/`fhe-traits`/`rand09`/`rustls-pki-types` dependencies, and routing `rustls` 0.23.48 `*ring*` provider setup through a shared helper.
- Update lockfile crates including `curve25519-dalek` `5.1.0` (`RUSTSEC-2026-0620` 5.x fix), `rustls` `0.23.48`, `h2` `0.4.21`, and `pin-project-lite` `0.2.19`, and add workspace `deny.toml`.

## 0.4.2

Crate version `0.4.2`. Git tag `v0.4.2`.

Ships the post-`v0.4.1` tree: feature-gated transport, PIR stream bounds, the `unifomr-v2` scheme check, and TLS tests aimed at `testnet.lightwalletd.com`. Light-wallet proto stays `2.2.0`.

## 0.4.1

Crate version `0.4.1`. Git tag `v0.4.1`.

`wallet` is the only default feature. Nighthawk Android, iOS, and desktop builds pass `darkirc` and `nym` explicitly. UniFFI error `FeatureDisabled` is returned when a throwing DarkIRC or Nym entry point is called and that feature was not compiled. `register_dm_contact` no longer reports success in that build.

`OmrCapabilities` comments say `unifomr-v2`. Android and iOS build scripts live in `scripts/`.

## 0.4.0

Crate version `0.4.0`. Git tag `v0.4.0`.

UnifOMR v2 is the only OMR implementation (`scheme` `0x05`, name `unifomr-v2`, ePrint 2026/910 Param2). `blackhawk-unifomr` has no DarkFi dependency. `OmrError` is a `thiserror` type instead of a `String` alias. Wire constants are in `crates/blackhawk-unifomr/WIRE.md`.

Light-wallet protocol **2.2.0** is unchanged and is not the crate version. It covers UnifOMR v2, `omit_omr_clues`, and streaming `FetchPirBatchStream`. The same string is `CLIENT_PROTO_VERSION` in this repo and `LIGHTWALLET_PROTO_VERSION` in `darkfi-lightwalletd`.

DarkFi pin, until `breaking-darkfid` merges to DarkFi `master` and this repo is updated in one step:

- `https://github.com/nighthawk24/darkfi.git`
- `b87318e80968ea071fbd3a56eb1ea17110252753`

`Package.swift` does not resolve. No XCFramework is attached to this tag.

## 0.3.1

Pre-launch hardening across Double Ratchet, BLE mesh, transport C-ABI panic fences, RFC 1929 SOCKS5 auth, and clue bounds (`v0.3.1`).

## 0.3.0

First tagged Blackhawk tree (`v0.3.0`). Superseded by `0.4.0` before any end-user release.
