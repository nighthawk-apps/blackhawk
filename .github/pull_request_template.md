## Summary

<!-- Briefly describe what changed and why. -->

## Checklist

- [ ] **Tests:** Added targeted unit/integration regression tests covering the real boundary (not mocked away) and verified:
  - `cargo test --workspace --locked`
  - `cargo test -p blackhawk --features darkirc,nym --locked`
- [ ] **Formatting, Lints & Advisories:** Clean without weakening `clippy`, `rustfmt`, or `deny.toml` limits:
  - `cargo fmt -p blackhawk-pq -p blackhawk-unifomr -p blackhawk-scan -p blackhawk-rtc -p blackhawk-rtc-ffi -p blackhawk -p blackhawk-mcp -- --check`
  - `cargo clippy --workspace --all-targets --locked --no-deps -- -D warnings`
  - `cargo clippy -p blackhawk --features darkirc,nym --all-targets --locked --no-deps -- -D warnings`
  - `cargo deny check advisories sources`
- [ ] **UDL / Proto / Pin Lockstep:** Checked whether `crates/blackhawk/src/blackhawk.udl`, `crates/blackhawk-rtc-ffi/src/blackhawk_rtc.udl`, `crates/blackhawk/proto/lightwallet.proto`, or TLS pins changed; coordinated lockstep updates across Android, iOS, Desktop, Moonshine, and `darkfi-lightwalletd` (or confirmed no contract change).
- [ ] **Changelog:** Added a fragment under `changelog.d/` (or labeled the PR `skip-changelog` / `release`).
- [ ] **No Secrets:** Confirmed no mnemonics, passphrases, private keys, TURN credentials, or unredacted sensitive data appear in code, tests, fixtures, or logs.
