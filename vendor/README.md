# Vendored crates

`fjall` is [fjall 3.1.12](https://github.com/fjall-rs/fjall) (MIT OR Apache-2.0) plus one change in `fjall/src/locked_file.rs`.

Rust 1.91, which the F-Droid recipe installs, returns `ErrorKind::Unsupported` from `std::fs::File::try_lock` on Android. Wallet open then failed with `Fjall error: try_lock() not supported`. The patch falls back to `libc::flock`, which Android has supported for years. Newer Rust (1.97+) calls `flock` itself; the fallback is unused there. Upstream dev-dependencies (`nanoid`, `test-log`, `rand`) are omitted so this copy stays a library patch.

`nym-sdk` is [nym-sdk 2.0.0](https://github.com/nymtech/nym) (Apache-2.0) at `5f0dba82`, the commit that `Cargo.toml` pins for `nym-smolmix`, plus two changes.

The first is in `src/mixnet/stream/`. Upstream delivers the packets of a tunnel strictly in order. The mixnet loses packets, and the stream then waits for the lost one until 8 MiB of later data has arrived. A wallet or a chat never sends that much, so one lost packet silenced the whole tunnel. The change passes IP packets on as they arrive, because TCP and DNS repair a loss themselves. In a live test on 2026-12-23, 6 of 6 tunnels died within a minute before the change, and 6 of 6 kept working after it. Upstream `develop` still has the old behavior on that date.

The second is in `src/ipr_wrapper/ip_mix_stream.rs`. A connection attempt that fails or is given up stops its client. Upstream drops the client without a disconnect, and its tasks keep the gateway connection open and send cover traffic until the runtime ends.

The manifest names its dependencies directly instead of through the Nym workspace. Examples, integration tests and the two command-line tools are omitted. CI runs its unit tests with the versions of the workspace lock file. An app that builds Blackhawk as a path dependency needs the same `[patch."https://github.com/nymtech/nym.git"]` entry. Update this copy together with the `nym-smolmix` pin.
