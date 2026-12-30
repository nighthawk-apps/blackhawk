# Blackhawk Security Threat Model

This document is the living threat model for all eight workspace crates in `blackhawk`. For private vulnerability disclosure (no bug bounty program), see [`SECURITY.md`](../SECURITY.md).

## 1. Architecture & Crate Scope

| Crate | Security Role |
|---|---|
| `blackhawk` | DarkFi wallet core (`drk` with its turso wallet database and its blockchain cache on Fjall through `kvdb-overlay`, the SQLite compact-block cache, and DarkIRC storage on Fjall through `kvdb-overlay`), TLS-pinned gRPC lightwallet client (`lightwallet.proto` `4.0.0`), compact-block & UnifOMR sync engine, DarkIRC P2P daemon + `NHDR1` post-quantum Double Ratchet DMs, `nhid1…` identity and signed `nighthawk://card?` contact cards, Nym/Tor/Direct transport routing with fail-closed direct lock and RFC 1929 SOCKS5 auth, and BLE mesh control relay (`NH_LWD_CTRL`). |
| `blackhawk-pq` | Pure-Rust post-quantum cryptography: `X25519MLKEM768` hybrid TLS key exchange for `rustls` (falling back to `X25519`) and ML-KEM-768 encapsulation for Nighthawk DM session initialization. |
| `blackhawk-chat-frames` | Pure-Rust wire encoding and bounded reassembly for Double Ratchet wallet frames (`NHCLUE1:` clue-key bundles and `NHPAY1:` payment notices). Zero DarkFi deps; signature and coin verification stay in the client. |
| `blackhawk-unifomr` | Pure-Rust UnifOMR v4: Param2 RLWE clues, sparse BFV detection keys and digests, window selection from public counts, compact retrieval with fixed-size answers, and clue-key directory rules. |
| `blackhawk-scan` | Batched trial decryption of DarkFi `AeadEncryptedNote`s using Zakura same-scalar GLV (`zakura-pasta-curves`, optional AArch64 asm) with startup self-check and automatic fallback to upstream `pasta_curves` GLV. |
| `blackhawk-rtc` & `blackhawk-rtc-ffi` | Experimental 1:1 encrypted voice/video stack: `NHCALL2:` signaling frames inside encrypted DarkIRC DMs, DTLS-SRTP media bound to a 6-digit Short Authentication String (SAS) with a commitment, `TurnRelayOnly` default ICE policy, RFC 5389/5766 authenticated TURN over UDP or `turns:` through local Tor/Nym SOCKS5 proxies, and UniFFI `CallEngine` surface. |
| `blackhawk-mcp` | Local **stdio** JSON-RPC 2.0 MCP server exposing read-only DarkFi network queries and opt-in, capability-gated wallet/token/DAO operations without ever binding a network listener or exporting seeds/viewing keys over a network. |

## 2. Assets to Protect

1. **Wallet root secrets:** 22-word DarkFi mnemonic, wallet passphrase, derived money/DAO/mint-authority secret keys, and UnifOMR `sk_clue` / detection keys.
2. **Communication secrets:** `nhid1…` Ed25519 root key, DarkIRC X25519 and ML-KEM-768 DM private keys, Double Ratchet chain/message keys, DTLS-SRTP media keys, and TURN/SOCKS5 credentials.
3. **Financial & ledger integrity:** Money Merkle tree consistency, nullifier SMT state, spendability flags, fee/amount arithmetic, and fail-closed broadcast confirmation.
4. **Network & metadata privacy:** Client IP address, wallet birthday/scan position, note match sets, recipient lookup sets, and call peer IP addresses.

## 3. Trust Boundaries & Adversaries

### T1: Remote `lightwalletd` / Network Path (`blackhawk`, `blackhawk-unifomr`, `blackhawk-pq`, `blackhawk-mcp`)
- **Adversary:** Compromised or malicious `lightwalletd`, active network MITM, or malicious Tor/Nym exit node.
- **Controls:**
  - Remote `https://` endpoints require 1–4 leaf certificate DER SHA-256 pins (`PinnedVerifier` checks pin, validity window, and RFC 6125 hostname with DNSName SAN precedence over Subject CN); cleartext `http://` is restricted to loopback.
  - `X25519MLKEM768` hybrid TLS offered first (`blackhawk-pq`) to mitigate harvest-now-decrypt-later against transport traffic.
  - Fail-closed protocol major-version negotiation (`proto_version` `4.x`) and network `chain_name` validation. `blackhawk-mcp` checks both on its first server call, with or without a wallet, and treats `localnet`, `testnet` and `mainnet` as mutually exclusive. Wallet sync (`sync/mod.rs`) keeps mainnet apart from the test networks but lets a testnet wallet use a `localnet` server.
  - Bounded gRPC decoding (16 MiB default cap, 1 to 4 MiB on every UnifOMR call) and per-stream item-count & cumulative byte caps prevent memory exhaustion.
  - Compact-block validation (`validate_compact_block_batch`), parent-hash chaining, duplicate-coin rejection, `window_end_hash` binding between both UnifOMR rounds and the token mints merged with them, and `GetTreeState` height/32-byte `block_hash`/`state_root` consistency checks.
  - Privacy mitigations: power-of-2 block range padding (`pad_block_range`), the UnifOMR rules below, and mandatory Nym/Tor routing when `direct_disabled` is set.

- **UnifOMR v4 core (`blackhawk-unifomr`):**
  - Which blocks a wallet reads with UnifOMR depends on published message counts, the tip and its position. False counts waste bandwidth or cause a full download; they reveal no match.
  - Round-2 requests and answers have sizes set by public data. Session keys, requests and answers have one valid length and are parsed strictly before any expensive work.
  - The clue-key directory is downloaded whole (at most 512 entries), so the server does not learn who is looked up. The epoch id is a hash of the content that wallets recompute, so the server cannot use it to mark a wallet.
- **UnifOMR v4 in the wallet (`blackhawk`, opt-in):**
  - Every window gets one Round 1 and one Round 2, also when nothing or too much matched. `GetCompactOutputBodies` is called only for blocks that the published counts leave to a full download. An error, a changed window or an overflow never leads to it, and never to trial decryption; the user chooses that.
  - Outputs from a window or a full download must be among the note commitments of their block, and a full download must hold all of them. Missing counts are an error, not a reason to download everything.
  - The hash of a window's last block is what the wallet remembers of it, not the blocks with its payments, because a later reorg check asks the server for remembered heights.
  - Session handle, overflow mark and known clue keys are encrypted in the wallet's cache and bound to the server, the network and the wallet. The keys of a session are encrypted anew for each one.
  - A clue key counts only with the signature of the payment address. An older version, or another key at the same version, never replaces a known one. The directory is downloaded whole and searched locally.
  - With UnifOMR on, every output that a transaction shows carries a clue, so clues do not tell change from payments. Every address registers over a Tor circuit of its own when Tor is on.
- **Remaining UnifOMR v4 leaks:**
  - **Use and position.** The server sees that a wallet uses UnifOMR, links its requests of one session, and sees how far it has read.
  - **Own addresses.** A wallet publishes the clue keys of up to 16 addresses one after another. Without Tor the server sees them come from one IP address and can link them. With Tor each uses its own circuit, but the timing can still link them.
  - **Overflow.** More than 20 matches in one window (rarely fewer) stop the wallet until it reads the block by trial decryption. The server can see the stop or the later full download and guess the cause.
  - **Selective corruption.** A server that corrupts one stored plaintext and sees the wallet reject the window learns that the wallet selected it, by match or at random. A wallet stops after five failures in a row.
  - **Omission.** A server can leave a message out or alter its contents. Altered outputs fail the comparison with the note commitments. A message left out of a window cannot be noticed; trial decryption stays the recovery path.
  - **First address.** A lookup shows the server that somebody on this connection is about to pay with a clue, not whom.
  - **Quantum attackers.** DarkFi payments are not post-quantum, whatever finds them.

### T2: DarkIRC P2P Graph & Contact Cards (`blackhawk`, `blackhawk-pq`)
- **Adversary:** Passive/active DarkIRC relay peers observing broadcast DM ciphertexts, replaying messages, or attempting PQ downgrade / contact-card substitution.
- **Controls:**
  - Signed contact cards (`nighthawk://card?`, domain `nighthawk-card-v2`) bind `nhid1…`, epoch, X25519 DM pubkey, ML-KEM-768 pubkey, and capabilities including `omr4`; unsigned `nighthawk://contact?` imports only a raw 32-byte DM key and never grants `pq` or `omr4`.
  - Nighthawk-to-Nighthawk DMs enforce `NHDR1` hybrid ML-KEM-768 + X25519 Double Ratchet inside `irc2::crypto::saltbox` and refuse plaintext saltbox downgrades.
  - Wallet frames (`NHCLUE1:` and `NHPAY1:`) are accepted only from the Double Ratchet (dropped in public channels and plain saltbox chats), and `send_chat_message` refuses user input beginning with either prefix.
  - Memory and storage bounds: `ClueKeyAssembler` caps unfinished transfers at `4` per peer / `16` global with a 10-minute TTL (dropping future-stamped entries if the clock moves back); incoming inbox caps at `64` per peer / `256` global; outgoing wallet-frame outbox caps at `512`; pending payment notices cap at `64` per peer / `256` global with 7-day expiry; contact clue keys cap at `64` per contact, and eviction never removes or downgrades a key another contact's list still holds or a directory-pinned anti-rollback version.
  - Sharing a clue key (`share_clue_key`) links a chat identity to a payment address, so apps invoke it only on explicit user action or a payment request in that chat.
  - `NHPAY1:` notices trigger zero targeted RPCs, never credit unspendable coins or duplicates (`coin` is primary key, `INSERT OR IGNORE`), and never display `tx_hash` or `hint_height` as verified (neither is covered by `CoinAttributes::to_coin()`). DarkFi payments remain non-post-quantum.
  - P2P transport follows the wallet route (`Direct`, `Tor`, `Nym`).

### T3: Voice/Video Relay & Signaling (`blackhawk-rtc`, `blackhawk-rtc-ffi`)
- **Adversary:** Malicious or curious TURN relay operator, spoofed UDP source, malicious local/upstream SOCKS5 proxy, or MitM impersonating a peer.
- **Controls:**
  - Signaling (`NHCALL2:`) travels inside encrypted DarkIRC DMs with short replay windows. The apps remember ended call IDs.
  - `TurnRelayOnly` is the default ICE policy; `AllowDirectWithWarning` requires explicit opt-in and is overridden by `disable_direct_connection`. Google STUN/TURN hosts are unconditionally rejected.
  - TURN `Allocate`/`Refresh`/`CreatePermission` success responses require verified RFC 5389 `MESSAGE-INTEGRITY` under the long-term credential key, transaction ID matching, and monotonic nonce-generation tracking to prevent error retry loops.
  - `turns:` stream relay dials via local Tor/Nym SOCKS5 with strict RFC 1928/1929 version/status validation, remote DNS resolution through the proxy, and post-quantum TLS; DTLS-SRTP endpoints bind both fingerprints into a 6-digit SAS.
  - The caller commits to its SAS nonce in the offer and reveals it over the encrypted call. A MitM holding a contact's DM keys therefore cannot search for certificates or nonces that give matching codes; it has one chance in a million per call. `NHCALL1` had no commitment and is refused.

### T4: Local AI Agent / MCP Host (`blackhawk-mcp`)
- **Adversary:** Prompt-injected or misbehaving local MCP client/LLM sending malformed JSON-RPC, oversized frames, invalid parameters, or unauthorized spend/governance/export requests; unprivileged local users on a shared host.
- **Controls:**
  - **Local-only stdio invariant:** `blackhawk-mcp` speaks only newline-delimited JSON-RPC 2.0 over stdin/stdout (256 KiB pre-allocation line bound; diagnostics on stderr) and never opens an inbound TCP/HTTP server or transmits mnemonics/passphrases over the network.
  - **Fail-closed startup capability gates:** Read-only by default. Spending (`--allow-spend` + `--max-send-atomic`), custom token transfers (`--allow-token-spend`), token admin (`--allow-token-admin`), DAO writes (`--allow-dao-write`), and DAO role key export (`--allow-dao-key-export`) are checked fail-fast before touching wallet state and require synced state plus exact atomic integer arithmetic.
  - **Secret hygiene & local isolation:** Mnemonics and passphrases enter only via environment variables or secret files, stay wrapped in `zeroize::Zeroizing`, are moved without extra cloning into `DrkBootstrapConfig` (scrubbed on exit by `ZeroizeConfigGuard`), and are never logged or returned in `darkfi://config`. Walletless `--use-tor` state uses a private per-user `0o700` directory (`$XDG_STATE_HOME/blackhawk-mcp/tor` or `$HOME/.local/state/blackhawk-mcp/tor`, or a unique `create_new`-bound ephemeral `0o700` dir), refusing symlinks, non-owner dirs, and group/other-writable dirs. An explicit `--tor-cache-dir` that other users can access is refused, never re-permissioned.

## 4. Explicit Non-Goals

- **Compromised host OS / privileged local attacker:** Root access, kernel compromise, live memory inspection (`ptrace`/debugger), or malicious replacement of the binary or wallet database is out of scope.
- **Physical side-channel extraction:** Power/EM analysis on unlocked devices is out of scope.
- **Global passive network adversary:** End-to-end traffic correlation against Tor, plain UDP TURN, or direct DarkIRC connections is a known limitation of those transports (Nym mixnet reduces metadata exposure at higher latency).
- **Full-node consensus verification:** `blackhawk` is a light client; `GetTreeState` verifies self-consistency (`blake3(tree_data) == state_root`) from the TLS-pinned `lightwalletd` rather than independently validating a PoW header chain or full-block ZK proofs.
- **Unverified out-of-band identity:** Call SAS verification and signed contact-card exchange rely on users verifying identities/codes out of band.

## 5. Licensing & Binary Boundary (MIT / AGPL)

- All eight workspace crate sources in `blackhawk` are licensed under **MIT** (`LICENSE`).
- Compiled `blackhawk` libraries (`libblackhawk`) and `blackhawk-mcp` binaries statically link upstream DarkFi crates (`third_party/darkfi`: `darkfi`, `darkfi-sdk`, `darkfi-serial`, `darkfi_money_contract`, `darkfi_dao_contract`, and optional `darkirc`), which are **AGPL-3.0-or-later** (`NOTICE`). Distributing those binaries requires compliance with AGPL-3.0-or-later corresponding source obligations.
- `blackhawk-chat-frames`, `blackhawk-pq`, `blackhawk-unifomr`, `blackhawk-scan`, `blackhawk-rtc`, and `blackhawk-rtc-ffi` have **zero AGPL runtime dependencies** (`blackhawk-scan` uses DarkFi only in `dev-dependencies` tests).

## 6. Vulnerability Reporting

There is **no bug bounty program**. Report vulnerabilities privately to Nighthawk only via [`SECURITY.md`](../SECURITY.md) (`nighthawkwallet@protonmail.com`, PGP `8c07e1261c5d9330287f4ec35aff0fd018b01972`; GitHub Private Vulnerability Reporting is a second channel once enabled).
