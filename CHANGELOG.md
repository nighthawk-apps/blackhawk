# Changelog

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
