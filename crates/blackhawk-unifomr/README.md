# blackhawk-unifomr

MIT-licensed UnifOMR v3 (ePrint 2026/910, Param2). This crate is the only OMR implementation in Blackhawk: RLWE clues, a BFV partial-decryption detector, fixed-shape message PIR, and the recipient-signed, bucketed clue-key directory.

It depends only on crates.io crates. It does not link DarkFi. Schnorr ownership proofs that need `darkfi-sdk` stay in the `blackhawk` crate (`blackhawk::unifomr`).

Wire bytes are specified in [`WIRE.md`](WIRE.md). Light-wallet protocol version `3.0.0` is a separate number from this crate's version. The server advertises scheme `unifomr-v2`.

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.11" }
```

Until this crate is on crates.io, use the git tag above. After publication the crates.io line is `blackhawk-unifomr = "0.4.11"`.

```bash
cargo test -p blackhawk-unifomr
cargo run -p blackhawk-unifomr --example clue_roundtrip
cargo package -p blackhawk-unifomr
```

This crate is in released test builds. Do not add a second scheme, clue version, or detection-key version beside the constants in `WIRE.md`. Domain-separation strings that end in `-v1` are the current KDF bytes, not an older algorithm.
