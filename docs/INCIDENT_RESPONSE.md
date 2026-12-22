# Nighthawk / Blackhawk Incident Response Playbook

Concise operational playbook for high-severity security incidents affecting `blackhawk` and its lockstep ecosystem (`darkfi-lightwalletd`, Nighthawk Android, iOS, Desktop, Moonshine, and `blackhawk-mcp`).

For external vulnerability intake (no bug bounty program), see [`SECURITY.md`](../SECURITY.md).

## Roles & Severity Triage

- **Incident Lead (`@nighthawk24`, `@tw0po1nt`):** Owns containment, lockstep coordination across repos, and user communication.
- **Crypto / Core Engineer:** Reproduces, develops minimal root-cause fix + boundary regression test, and validates builds (`cargo test`, `cargo clippy`, `cargo deny`).
- **Release / Infra Operator:** Rotates certificates, secrets, CI credentials, and publishes signed lockstep releases.

**Immediate triage rules:**
1. Confirm blast radius (which crates, features, platforms, and live endpoints are affected).
2. Keep active unpatched details private until a fix or mitigation is ready for users.
3. Preserve forensic artifacts (logs, offending certificates/commits, `Cargo.lock` diffs) before destroying compromised resources.

---

## Scenario A: Compromised `lightwalletd` TLS Certificate or Cloudflare Origin Key

Because clients enforce leaf certificate DER SHA-256 pinning (supporting up to 4 concurrent pins for seamless rotation), a compromised leaf/origin key requires coordinated pin rotation and revocation.

1. **Generate & verify new keypair/certificate** on a clean host/origin (never reuse the compromised key). Compute the new leaf DER SHA-256 digest:
   ```bash
   echo | openssl s_client -connect <host>:443 -servername <host> 2>/dev/null \
     | openssl x509 -outform DER | shasum -a 256
   ```
2. **Stage dual pins (if planned/non-active compromise) or emergency cutover (if active MITM/key theft):**
   - For active compromise: immediately replace the leaf cert on the TLS terminator/origin, revoke the compromised certificate with the CA / Cloudflare, and issue an emergency client update containing **only the new pin** (removing the compromised pin).
   - For precautionary rotation: add the new pin alongside the current pin in a lockstep release first, cut over the server cert once clients adopt it, then drop the old pin in the following release.
3. **Lockstep update across all consumers:**
   - Update pinned defaults/docs in `blackhawk` (e.g. `crates/blackhawk-mcp/README.md`, `docs/agent-transact.md`), Nighthawk Android, Nighthawk iOS, Nighthawk Desktop, Moonshine, and `darkfi-lightwalletd` deployment configs.
4. **Verify:** Confirm `PinnedVerifier` rejects the revoked certificate and accepts the new certificate (including SAN hostname match and validity window). Publish an advisory instructing `blackhawk-mcp` / self-hosted users to update `--tls-pin` / `DARKFI_TLS_PINS`.

---

## Scenario B: Leaked CI / Tunnel Secret or Compromised Signing Key

1. **Revoke immediately:**
   - Rotate leaked GitHub tokens, Cloudflare tunnel tokens, TURN shared secrets, Apple/Android/F-Droid signing credentials, or PGP subkeys immediately upon discovery.
   - Cancel in-flight CI runs and disable compromised workflows or runners.
2. **Audit access & artifacts:**
   - Review GitHub audit logs, release assets, git tags, and commit signatures back to the earliest possible exposure window.
   - Verify no unauthorized commits, workflow edits, or modified release archives were pushed.
3. **Re-establish trust:**
   - Replace secrets in GitHub Environments / secret stores with least-privilege scoped credentials.
   - If a release signing key was compromised: revoke the key, publish the revocation certificate, cut a new signed release with a fresh key, and publish checksums + advisory noting which tags/binaries must not be trusted.
4. **Prevent recurrence:** Scrub leaked values from logs/fixtures (rotate first; git history cleanup alone never revokes a leaked secret) and verify `.github/workflows/*.yml` actions remain pinned to full commit SHAs with minimal `permissions`.

---

## Scenario C: Critical Upstream DarkFi Consensus, ZK Circuit, or Cryptography Vulnerability

`blackhawk` pins DarkFi as a submodule at `third_party/darkfi` (`nighthawk24/darkfi`, branch `nighthawk-testnet`) in lockstep with `darkfi-lightwalletd`, Android, iOS, Desktop, and Moonshine.

1. **Private coordination:**
   - Do **not** open a public PR or issue on `blackhawk` or upstream DarkFi.
   - Notify upstream DarkFi maintainers privately with minimal reproduction details and proposed fix; agree on an embargo window.
2. **Assess client impact:**
   - Determine whether wallet funds, viewing privacy, Halo2 proof soundness, `drk` serialization, `darkirc` encryption, or `lightwalletd` indexing are affected.
   - If live user funds or privacy are actively at risk, disable the vulnerable path fail-closed (e.g. pause broadcast/sync or ship an emergency mitigation) while coordinating the upstream fix.
3. **Lockstep patch & verification:**
   - Land the patch in the pinned DarkFi branch (`nighthawk-testnet`), update `third_party/darkfi` and `NOTICE` in `blackhawk`, recompile `.zk.bin` circuits, and run full `cargo test --workspace --locked` + `--features darkirc,nym`.
   - Advance all sibling repos (`darkfi-lightwalletd`, Android, iOS, Desktop, Moonshine) to the exact same `blackhawk` / DarkFi commit in lockstep.
4. **Disclose:** Publish a coordinated security advisory once upstream and Nighthawk releases are available.

---

## Scenario D: Malicious or Yanked Crate Dependency

1. **Identify exposure:**
   - Inspect `Cargo.lock` and run `cargo tree -i <crate>` plus `cargo deny --all-features check advisories sources` across the workspace (including `darkirc,nym` features and `third_party/darkfi`).
   - Check whether the compromised crate runs in `build.rs`/proc-macros (build-time compromise) or runtime code.
2. **Contain:**
   - Freeze releases immediately. If a malicious `build.rs` or proc-macro executed in CI or on a release machine, treat build-host credentials as potentially compromised and execute **Scenario B**.
3. **Remediate:**
   - Upgrade to a vetted clean version, pin a verified commit/release, replace the dependency, or temporarily vendor an audited patch in `vendor/` without weakening `deny.toml`.
   - Do **not** silence an active vulnerability advisory in `deny.toml` without documented reachability analysis and owner sign-off.
4. **Verify & ship:**
   - Confirm `cargo deny --all-features check advisories sources`, `cargo clippy --workspace --all-targets --locked --no-deps -- -D warnings`, and full test suites pass from a clean target directory, then cut updated releases.

---

## Post-Incident Follow-Up

Within 7 days of closure, record a blameless postmortem covering root cause, detection latency, what prevented or missed the issue, and concrete hardening tasks (regression tests, lints, CI checks, or threat-model updates in [`docs/security-threat-model.md`](security-threat-model.md)).
