# Contributing & Releasing (`blackhawk`)

## Development Checks

Run formatting, lints, unit tests, packaging, and advisory checks before opening a PR:

```bash
cargo fmt -p blackhawk-unifomr -p blackhawk -- --check
cargo clippy -p blackhawk-unifomr --all-targets --no-deps -- -D warnings
cargo clippy -p blackhawk --all-targets --no-deps --features darkirc,nym -- -D warnings
cargo test -p blackhawk-unifomr
cargo test -p blackhawk --lib
cargo test -p blackhawk --lib --features darkirc,nym
cargo package -p blackhawk-unifomr --allow-dirty
cargo deny check advisories sources
python3 scripts/check-changelog.py
```

When editing TOML, shell scripts, YAML, or Python tools, also run `taplo check`,
`shellcheck`, `yq`, and `ruff check`.

## Fuzzing

Parsers of untrusted input have libFuzzer targets in [`fuzz/`](fuzz/README.md).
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
3. Bump `<X.Y.Z>` across workspace `Cargo.toml` files, `Cargo.lock`, `Package.swift`, `README.md`, `crates/blackhawk-unifomr/README.md`, and docs referencing the release version.
4. Commit, tag `v<X.Y.Z>`, push branch and tag, and publish the GitHub release using the new `CHANGELOG.md` entry.
