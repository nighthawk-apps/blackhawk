# Security Policy

## No Bug Bounty Program

Nighthawk Apps does **not** operate a bug bounty program and does not offer financial rewards for vulnerability reports. All security reports are received on a voluntary, coordinated-disclosure basis and handled directly by the Nighthawk team.

## Reporting a Vulnerability

**Do not open a public GitHub issue, pull request, or discussion for an unpatched security vulnerability.**

Please report security issues privately to **Nighthawk only** by encrypted email:

- `nighthawkwallet@protonmail.com`
- PGP fingerprint: `8c07e1261c5d9330287f4ec35aff0fd018b01972`

[GitHub Private Vulnerability Reporting](https://github.com/nighthawk-apps/blackhawk/security/advisories/new) is a second channel once it is enabled on this repository. Until then that link does not work, so use email.

### What to Include

- Affected crate(s), commit SHA or release tag, and enabled Cargo feature flags (e.g. default `wallet`, `darkirc`, `nym`, `nym-android`).
- Clear reproduction steps, proof-of-concept test case, or packet/wire capture.
- Security impact and affected trust boundary (see [`docs/security-threat-model.md`](docs/security-threat-model.md)).
- Any suggested mitigation or patch.

## Scope

This policy covers all seven crates in this workspace:

- `crates/blackhawk` (wallet core, gRPC lightwallet client, sync engine, DarkIRC/ratchet DMs, NHID/contact cards, Nym/Tor transport, BLE mesh)
- `crates/blackhawk-pq` (pure-Rust `X25519MLKEM768` TLS and ML-KEM-768 DM primitives)
- `crates/blackhawk-unifomr` (UnifOMR v3 Param2 RLWE clues, BFV detection, fixed-shape message PIR)
- `crates/blackhawk-scan` (batched Sapling/DarkFi trial decryption)
- `crates/blackhawk-rtc` and `crates/blackhawk-rtc-ffi` (1:1 encrypted voice/video calls, TURN/SOCKS5 stream relay)
- `crates/blackhawk-mcp` (local stdio MCP server)

If a vulnerability originates in upstream DarkFi (`third_party/darkfi`), still report it privately to Nighthawk first if it impacts Nighthawk clients so we can coordinate disclosure with the upstream DarkFi maintainers without exposing live users.

## Response & Disclosure Process

- We aim to acknowledge receipt within **72 hours** and provide an initial triage assessment within **7 days**.
- We coordinate remediation across affected Nighthawk consumers (`blackhawk`, `darkfi-lightwalletd`, Android, iOS, Desktop, and Moonshine) before publishing a security advisory.
- Please allow reasonable time for fixes and lockstep client releases before any public write-up.

## Related Documentation

- Threat model: [`docs/security-threat-model.md`](docs/security-threat-model.md)
- Incident response playbook: [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md)
