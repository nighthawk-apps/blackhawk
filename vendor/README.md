# Vendored crates

`fjall` is [fjall 3.1.12](https://github.com/fjall-rs/fjall) (MIT OR Apache-2.0) plus one change in `fjall/src/locked_file.rs`.

Rust 1.91, which the F-Droid recipe installs, returns `ErrorKind::Unsupported` from `std::fs::File::try_lock` on Android. Wallet open then failed with `Fjall error: try_lock() not supported`. The patch falls back to `libc::flock`, which Android has supported for years. Newer Rust (1.97+) calls `flock` itself; the fallback is unused there. Upstream dev-dependencies (`nanoid`, `test-log`, `rand`) are omitted so this copy stays a library patch.

`nym-crypto`, `nym-lthash` and `nym-contract-attestation` are copied unmodified (sources) from [nymtech/nym](https://github.com/nymtech/nym) rev `5f0dba82` (Apache-2.0), the same rev as `nym-smolmix` in the workspace `Cargo.toml`. Their manifests are flattened from Nym workspace inheritance, and `blake3` comes from the [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) git tag `1.8.3` instead of crates.io. Nym caps crates.io `blake3` below 1.8.4 to stay on `digest` 0.10. Upstream DarkFi `breaking-darkfid` requires `blake3 ^1.8.5`. A git source is a separate package to Cargo, so both versions build side by side. Remove these copies once Nym moves to `digest` 0.11.
