# Contributing & Releasing (`blackhawk`)

## Development Checks

Run formatting, lints, unit tests, packaging, and advisory checks before opening a PR:

```bash
cargo fmt --check                       # never `cargo fmt --all`: it reaches third_party/darkfi
cargo clippy --workspace --all-targets --locked --no-deps -- -D warnings
cargo clippy -p blackhawk --features darkirc,nym --all-targets --locked --no-deps -- -D warnings
cargo test --workspace --locked
cargo test -p blackhawk --features darkirc,nym --locked
cargo package -p blackhawk-unifomr --allow-dirty
cargo deny --locked --all-features check advisories sources
python3 scripts/check-changelog.py
python3 scripts/check-docs.py
```

When editing TOML, shell scripts, YAML, or Python tools, also run `taplo check`,
`shellcheck`, `yq`, and `ruff check`.

The full crate needs DarkFi's compiled proofs once per checkout:

```bash
cd third_party/darkfi && cargo build --release --locked -p zkas
for zk in src/event_graph/proof/*.zk; do ./target/release/zkas "$zk" -o "$zk.bin"; done
```

`scripts/check-docs.py` compares the versions, protocol number and DarkFi pin in the docs with the code, and checks that links between files work.

## Fuzzing

Parsers of untrusted input have libFuzzer targets in [`fuzz/`](fuzz/README.md)
and [`fuzz-crypto/`](fuzz-crypto/README.md).
When you change one of them, run its target for a few minutes:
`scripts/fuzz.sh <target> 300`.

## Changelog Fragments (`changelog.d/`)

Do not edit `CHANGELOG.md` directly on feature or fix branches. Add a fragment file
in [`changelog.d/`](changelog.d/README.md) named `<slug>.<category>.md`.

## Release Checklist

1. Ensure CI checks, Android/iOS build checks, `cargo deny`, and tests pass.
2. Combine changelog fragments:
   ```bash
   python3 scripts/combine-changelog.py <X.Y.Z>
   ```
3. Bump `<X.Y.Z>` across workspace `Cargo.toml` files, `Cargo.lock`, `Package.swift`, `README.md`, `crates/blackhawk-unifomr/README.md`, and the docs. `python3 scripts/check-docs.py` names every place that still has the old version.
4. Commit, tag `v<X.Y.Z>`, push branch and tag, and publish the GitHub release using the new `CHANGELOG.md` entry.
