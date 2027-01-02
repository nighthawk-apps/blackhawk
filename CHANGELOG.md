# Changelog

## 0.4.16 (2027-01-02)

### Security

- Reject small-order X25519 keys in DM FFI and contact-card parsing.
- Fail closed on wallet DB and schema init errors and preserve undecryptable outbox rows.
- Bound compact-block, RPC, and mesh inputs and validate DAO snapshot blocks.
- Keep an existing HD seed on wallet open, wrap it at rest, and fail closed on a mismatched seed or a malformed TLS pin. A failed open, `close()`, or drop of an older wallet handle must not leave that wrapped seed unreadable while a live wallet is still in use.
- Reject all canonical and non-canonical Curve25519 small-order X25519 public keys across DM FFI, contact cards, Double Ratchet, and mesh sessions.
- Fail closed on DAO compact storage errors, rewind DAO wallets with empty vote tables during the 0.4.14 vote migration, and bound mesh C ABI buffers and encrypted note size to 64 KiB.
- Rotate the blackhawk-mcp testnet lightwalletd TLS pin to the renewed Cloudflare edge leaf `83d425ec…`, and test that the pinned verifier accepts the current or backup pin and fails closed on a wrong pin.

### Added

- Added a hyperfine hot-path performance regression gate in CI for `blackhawk-chat-frames` (500 ms ceiling).

### Fixed

- Backfill 0.4.14 release notes: require lightwalletd >= 0.3.28 DAO vote commitment support before syncing, refetch pre-0.4.13 unverified DAO votes on upgrade, and refuse Nym proxy dials after a displaced proxy stops.

## Unreleased

## 0.4.15 (2026-12-31)

### Changed

- Format fuzz-crypto/fuzz_targets/chat_frames.rs to satisfy workspace rustfmt checks in CI.

## 0.4.14 (2026-12-30)

### Added

- `blackhawk-chat-frames`: pure-Rust wire format for `NHCLUE1:` signed UnifOMR v4 clue-key bundles (nine frames of at most 430 bytes) and `NHPAY1:` payment notices (197-byte single frame), with no DarkFi dependency so Moonshine can share the same bytes.
- Double Ratchet wallet-frame handling in `blackhawk` (`share_clue_key`, `send_payment_notice`, `payment_notice` in `blackhawk.udl`), default `omr4` capability on signed contact cards, persistent encrypted outbox retries, zero-targeted-RPC verification against normal sync commitments, and local `nhTxEnv1` transaction envelopes.
- Evicting a contact's oldest clue key keeps the entry while another contact's list still holds that address, and preserves any directory-pinned anti-rollback version.
- Fuzz targets `chat_frames` (in `fuzz-crypto/`, ASan-capable) and `chat_clue_and_notice` (in `fuzz/`), invariant checks in `contact_card`, committed seed corpora, `scripts/fuzz.sh main`, PR smoke-fuzzing of `fuzz/` in `ci.yml`, and nightly fuzzing in `.github/workflows/fuzz.yml`.
- `fuzz-crypto/`: fuzz targets for UnifOMR v4 and `blackhawk-scan` that also run under AddressSanitizer on nightly, with committed seeds and a CI job.
- `clue_key_status` in the sync state says whether senders can find the wallet's clue keys, with a value of its own for a full directory.
- The wallet remembers the clue keys of recipients. A server cannot replace one with an older key, or with another one at the same version.
- `omr_overflow_height` in `darkfi_wallet_sync_status` of `blackhawk-mcp`.

### Changed

- The wallet syncs with UnifOMR v4 when the user turns it on (`unifomr_v4_enabled`, `set_unifomr_v4_enabled`, `--unifomr-v4`, `DARKFI_UNIFOMR_V4`; formerly `strict_omr_only`). It needs a lightwalletd with proto 4.0.0 and `unifomr-v4`. Trial decryption stays the default.
- A UnifOMR session outlives a restart of the app, so the 31 MiB of keys are uploaded at most once a day per server unless the server loses them.
- When more than 20 payments arrive in one UnifOMR window, the wallet takes in the blocks before the first one that does not fit and stops with `OmrWindowOverflow` and `omr_overflow_height`. Turning UnifOMR off reads the rest.
- UnifOMR never falls back to trial decryption by itself, and `fallback_reason` says why it stopped.
- With UnifOMR on, every output of a transaction carries a clue, and with it off none does. Clues of DAO transactions used to show the server which outputs belong to the wallet.
- A clue that the server refuses no longer makes a sent payment look failed.
- `blackhawk-unifomr` implements UnifOMR v4 (`unifomr-v4`, scheme byte `0x06`) and nothing older. Clues, clue keys, detection keys and digests of v3 are rejected.
- Retrieving matches takes one request and an 885,504-byte answer per window, about a twentieth of v3, for at most 20 matches. Wallets upload 31.1 MiB of session keys per day, so v4 is meant for busy chains.
- Wallets choose UnifOMR windows from published message counts and trial-decrypt quiet ranges.
- The clue-key directory is a full snapshot of at most 512 entries, a temporary limit.
- `fhe` is pinned to exactly 0.1.1, because its key and ciphertext encoding is part of the wire format.

### Removed

- `SyncFallbackReason` values `MissingOmrClues`, `KeyPoolExpired`, `KeyPoolNotRegistered` and `Unknown`, and the sync status `Degraded`.
- `false_positive_rate` and `max_range_per_request` in `darkfi_omr_capabilities` of `blackhawk-mcp`.
- `blackhawk-unifomr`: the 568-limb batch PIR (`batch_pir`), directory buckets, and the padded, height-based and whole-height-cap detector helpers.

### Dependencies

- `hmac` 0.13, `pbkdf2` 0.13, `sha2` 0.11 and `bech32` 0.12. Seeds are unchanged: a new test compares them with Python's `hashlib`.
- All dependency versions are in the workspace `Cargo.toml`; the crates inherit them.

## 0.4.13 (2026-12-28)

### Security

- A payment whose encrypted note names another amount than its coin is not counted. The sender writes the note and the chain does not compare the two, so a payment of 0.00000001 DRK could show any amount and any message in the history.
- DarkIRC messages that arrive over the mesh and are larger than 4 KiB are not passed on. DarkIRC nodes disconnect a peer that serves them.
- A DAO vote is counted only when it matches the commitments in the vote transaction and uses none of the nullifiers of another vote. A server could change the numbers of a vote on its way to the wallet, or send one vote twice. This needs a lightwalletd that sends the commitments (0.3.28).
- Two outputs with the same coin, two different blocks of the same height, or a coin that is not 32 bytes long stop the scan. The list of coins that the spend proofs are built from is checked the same way.
- A spend that the wallet cannot read stops the scan. It was skipped, and the spent coin stayed in the balance.
- With Tor, every address registers its UnifOMR key over a connection of its own. The registrations shared one, so the server could tell that the addresses belong together.
- A DM contact with a public key for which everyone can compute the shared key is refused.
- The MCP server lets an agent propose a DAO payment in another token than DRK only with `--allow-token-spend`. The limit per transfer is in DRK and did not apply to it.
- The block cache uses SQLite 3.54.1 instead of 3.50, which could read uninitialized memory when somebody put a crafted file next to the database (RUSTSEC-2026-0459).

### Fixed

- A chain reorganization that removes a DAO or a proposal also takes back its confirmation in the wallet.
- A proposal of an unknown DAO that is encrypted to a member no longer makes all DAO transactions of that member fail.
- Coins of a send that never reaches a block are spendable again. When the answer to `SendTransaction` was lost, they stayed reserved for good. The wallet now asks lightwalletd about such a send after 10 blocks. It gives the coins back, removes the change it had noted, and marks the payment `Failed` once the transaction has been unknown for 20 more blocks.
- A payment marked `Failed` or `Reverted` becomes `Confirmed` when a later block holds it.
- The error of a send that may still go through now says so, and asks to check the history before sending again.
- A mesh message whose earlier messages are missing is left out completely. Its header stayed in the DarkIRC event graph, which then asked for a message that no peer has.
- An interrupted write no longer leaves a broken proving key or block time file behind.
- A TURN address with an invalid port is refused instead of using the default port.
- One mint makes at most 92,233,720,368.54775807 tokens. A larger one was accepted, but no wallet could show it: the balance was cut off there, and Moonshine left the note out.
- A chain reorganization is found when the new chain is already longer, and when it happened while the app was closed. The wallet compared block hashes only at the tip and forgot them on exit, so coins from replaced blocks could stay in the balance. It now saves the hashes of scanned blocks and checks them against each download. Strict UnifOMR checks them without naming the block it stopped at, and a wallet that was away for long is checked at its last snapshot height.
- A rollback stops with an error when lightwalletd cannot be read, instead of guessing a height that may be too recent.
- Nym connects when another program holds its port. The proxy listens on a free port then, and the wallet and DarkIRC dial that one. Apps must read `socksPort` from `transport_snapshot_json` for their own connections, such as price quotes and calls.
- An exit gateway that never answers costs 20 seconds, not 75. A second attempt starts alongside, and the first tunnel that works is used.
- The tunnel that is built at launch is kept. A network change reported during the build, which the phones do at every launch, made the next connection drop it and build another.
- A moment without a network no longer ends the Nym proxy. The next connection tries again, and the status stays `reconnecting` until one succeeds.
- A Nym connection attempt that fails or is given up no longer goes on sending cover traffic in the background.
- Nym counts as stopped from the moment it is told to stop. It was reported as connected for a few more seconds.
- Nym can be switched off and on again at any time. The second start reported a failure while it was still connecting, a stop during a reconnect could take minutes, and a start shortly after it was ignored.
- When an old Nym connection hangs, a new start says so instead of failing on the port that is still in use.
- Rescan keeps the payments this wallet sent. They disappeared from the history, the coins of a payment that was still on its way were free to spend again, and a frozen token was shown as active. A rescan that is interrupted is done again at the next sync.
- The coins of a payment on its way stay reserved when a chain reorganization removes them and the scan finds them again.
- After a rescan the wallet builds its coin tree again. The old progress marks stayed, so an empty tree passed as complete and payments failed.
- A chain that was replaced from its first block is rolled back once, not in every sync.
- A rescan starts early enough to find a DAO from before the wallet was made.
- A payment on its way is no longer marked `Failed` too early when the app is opened while lightwalletd is behind the wallet.
- After a rescan, a payment this wallet sent is `Confirmed` only when the new scan finds it in a block.
- A wallet restored from its recovery phrase finds payments to the additional addresses it had. It looked only for payments to the first address. The scan now also tries the next 5 addresses, and takes in each one that was paid. With UnifOMR on, only the addresses the wallet knows are looked for.
- A wallet database that cannot be read stops the scan with an error. Some reads were taken as "no keys" or "no DAO", and the scan went on past the payments to them.

## 0.4.11 (2026-12-24)

### Added

- `DarkfiWalletHandle::sync_now` ends the wait before the next sync attempt, for a Refresh button. It is a Rust method, the UniFFI interface is unchanged.
- `DrkTransactionRecord.timestamp_unix` is the time of the block, also in `blackhawk-mcp`. No app could show the date of a received transaction, because the sync did not get the block times. It needs a lightwalletd that sends `CompactOutputBody.timestamp` (field 10). Transactions that were synced before get their date with the next full rescan. Apps must regenerate their UniFFI bindings.

### Changed

- `list_transactions` returns the newest transaction first, and transactions without a block on top. It returned the oldest first.

### Fixed

- A send that never landed on chain returns its coins after sync, and a reorg the wallet missed while it was closed is caught on the next open.
- A restored or rescanned wallet shows its own payments as sent. Trial decryption learns which coins are spent, but not by which transaction, so the change of a payment came back as money received. The transaction whose fee change belongs to the wallet is now taken as the one that spent them. Two own payments in one block stay undecided. Existing wallets need a full rescan.
- A burst of new blocks no longer stops the sync. The limit of 12 chain tip requests a minute returned an error, so the wallet showed a lost connection and waited up to five minutes, and DAO actions failed. Requests over the limit, now 30 a minute, wait their turn.
- A Nym tunnel no longer goes silent after the first lost packet. The Nym library held back everything after a lost packet until 8 MiB of later data had arrived, so a wallet or chat over Nym stopped working after a few seconds to a minute, and creating a wallet over Nym often failed. `vendor/nym-sdk` passes the packets on as they arrive. Apps that build Blackhawk from source need the new `[patch."https://github.com/nymtech/nym.git"]` entry from `Cargo.toml`.
- Error messages no longer start with "native drk unavailable: ". The apps show them as they are.
- A wallet can propose in a DAO again. A proposal proves against the tree of all nullifiers, and the wallet had only those from its birthday on, so darkfid refused every proposal of a wallet that was not scanned from the first block ("Transaction broadcast failed").
- A reorg that undoes a payment of this wallet no longer leaves it unable to load its coins.
- A text that is not a DAO file is refused with a message that says so.
- A member with a proposer file can propose. The file now also holds the notes key, which shows the treasury and cannot spend it. Without it drk refused every proposal ("Did not find any unspent coins owned by this DAO"). `can_propose` is false for a wallet with an older proposer file; share the DAO again.
- `dao_treasury` says "No key to see the treasury" to a member whose DAO file has no notes key, such as a voter. It said "0 DRK", as if the treasury were empty. Apps must translate this sentence.
- In strict UnifOMR mode every member with the notes key finds payments into the DAO's treasury. The clue was made for the paying wallet only. A payment from a member without the notes key still carries no clue: registering the DAO's key on the server would show it who shares that key.
- In strict UnifOMR mode a member who gets the notes key later finds the treasury's earlier payments too. The scan now goes back to the block of the DAO, as trial decryption already did.
- `blackhawk-mcp`: `--max-send-atomic` also limits a payment that the agent proposes to a DAO.
- A token is shown as frozen once its freeze is in a block. The compact blocks do not say which token was frozen, so the wallet kept offering to issue more, and such an issue was refused by the network. It now reads the token from its own freeze transaction, also for freezes sent with older versions.
- Importing a DAO file with fewer keys no longer removes the keys that the wallet already holds for that DAO.
- `dao_treasury` counts only what the network has confirmed. A payment into the treasury showed as soon as it was sent, although the apps say that it shows once it is confirmed, and a payment that the network never took stayed there.
- A silent Nym tunnel is replaced after about 11 seconds. Before, a tunnel that had worked within the last 30 seconds was kept, and requests kept failing on it.

## 0.4.10 (2026-12-23)

### Added

- DAO proposals now say how the vote stands (`DrkDaoProposalSummary.tally` and `DrkDaoProposalDetail.tally`, also in `blackhawk-mcp`): yes and no votes, quorum, what is still missing, whether it would pass now, and how this wallet voted. The value is empty when the wallet does not hold the DAO's votes key.

### Changed

- Rewrote the documentation against the code, and added `scripts/check-docs.py` to CI. It fails when a linked file is missing, or when a version, protocol number, DarkFi pin or renamed component in the docs is out of date.

### Fixed

- A member who imports a DAO after it was created now gets its earlier proposals, votes and payouts, and the coins its treasury already held. Before, these stayed missing, and a payout by that member failed. A vote that is scanned twice counts once.
- `dao_exec` refuses a proposal that did not pass before it builds a proof. drk's own check divides whole numbers, so lost votes got through to the proof and failed there.
- Amounts with more than 8 decimals are refused in transfers, DAO proposals and DAO funding. drk rounded the ninth decimal up, so a little more than the entered amount was sent. Digits outside ASCII are refused too.
- A DRK payment picks coins for the amount and the network fee together, so "send everything" works for any mix of coins. It failed with "Not enough native tokens to pay for fees" when the change and every other coin were each smaller than the fee. A payment that would need more than 100 coins is refused with a way out, instead of being rejected by the network.
- A new token can no longer take the name of another token in the wallet. A token named "DRK" replaced the native one, so the next payment without a token id tried to send that token instead. Names have at most 5 characters, without spaces or commas, because longer ones could not be looked up.
- `dao_treasury` lists a token without a name by its full id. It gave a shortened id, and a proposal to pay out that token was always refused.
- `dao_create` refuses a yes share that is not a whole percent instead of rounding it to another rule.
- Switching UnifOMR off now goes back to the block where it was switched on and trial-decrypts from there. Payments without a clue in those blocks stayed hidden until a manual rescan. Coins, balance and history stay in place meanwhile.
- A DAO vote is stored once, even if its block is scanned again. A repeated scan counted it twice.
- Closing a wallet no longer logs a failed query for the write-ahead log checkpoint.

## 0.4.9 (2026-12-22)

### Security

- Cap gRPC decoding at 16 MiB and bound the item count and bytes of every streaming RPC.
- Strict UnifOMR: validate the token-mint blocks merged with PIR results, reject conflicting hashes and duplicate coins, and still accept a mint that arrives through both.
- Check block header consistency in the default trial-decrypt path, and tree state height and block hash everywhere.
- TLS: never fall back to the certificate Common Name when a Subject Alternative Name is present.
- TURN: stop immediate Allocate retries on repeated nonces and on refused credentials, and check SOCKS5 reply versions.
- `blackhawk-mcp`: verify the server's protocol and chain with or without a wallet and before spending, keep Tor state in a private directory, and enforce tool argument bounds.
- Wipe more intermediate mnemonic and passphrase buffers.
- The six-digit call safety code now has a commitment. Before, someone relaying a call with stolen contact keys could try certificates until both phones showed the same code. A call becomes active only once it has its code, so nobody can hold the code back either.
- Call frames of every version are kept out of chat and out of the acknowledged-message envelope. They hold IP addresses.

### Added

- `blackhawk-mcp --new-seed <FILE>` creates a wallet seed in a new private file, and `darkfi://config` reports `sync_method` (`trial-decryption`, the standard method).
- `scripts/mcp-agent-e2e.py` lets a real AI agent operate `blackhawk-mcp` on the live testnet and checks its report against the recorded calls.
- Add `blackhawk-mcp` stdio MCP server crate exposing 30 tools across pinned `LightwalletClient` network queries and opt-in, capability-gated `DarkfiWalletHandle` wallet, custom token admin, and DAO governance operations.

### Changed

- **Breaking (calls):** `blackhawk-rtc` signals with `NHCALL2:` frames and has a new `CallEngine` API. Apps with `NHCALL1` cannot call apps with `NHCALL2`: update both sides.
- Calls run on the engine's own network thread instead of the app's timer. Audio gets a playout buffer with loss concealment, video follows the measured bandwidth, and the engine reports the peer's mute, camera and hangup during the call.
- A call through a UDP `turn:` server survives a change of network: the engine allocates a new relay address when the server no longer knows the old one. TURN servers that only have an IPv6 address work.

### Fixed

- Nym: a tunnel that fails a connection at once is now also checked and replaced when it is dead. Before, only a connection that hung was checked.
- Chat: stopping an old DarkIRC daemon no longer drops the acknowledgements of the one that replaced it, so a restart does not leave delivered messages marked as unsent.
- A transaction the server broadcast, but whose detection clue it refused, keeps its coins and DAO records instead of being treated as never sent.
- `blackhawk-mcp` list tools return `{ "circuits": [...] }`, `transactions`, `daos`, `proposals` or `authorities` instead of a bare array. MCP requires an object, and strict clients rejected the whole reply. Callers that read `structuredContent` as an array must read the named field.
- `blackhawk-mcp` accepts JSON-RPC batches, which the MCP revision it advertised requires, and supports revisions `2025-06-18` and `2025-11-25`. Bad tool arguments are returned as tool errors the model can correct.
- `blackhawk-mcp` treats `token_id: "DRK"` as native DRK instead of refusing it as a custom token.
- `blackhawk-mcp` says after a failed broadcast that the payment may still have been sent, so an agent does not pay twice. It also reports that Tor is still starting instead of timing out, and refuses `--tor-socks-port 0`.
- Tor: requests no longer stall in the in-app proxy. It never flushed partly filled Tor cells, so a TLS handshake did not leave the device and the wallet could not connect.
- Nym: a new tunnel must carry traffic before it is used, and a tunnel that stops forwarding is replaced within seconds instead of after about a minute.
- Creating a wallet no longer hangs on a connection that goes silent while the chain height is read.

### Dependencies

- DarkFi moves to `5d4ee050f` on `nighthawk-testnet`, which merges upstream `master` `28d5dfe67` and drops the fork's own Arti, zstd and `sapling_ka_agree` changes. `drk` now uses turso 0.8.4 (was 0.7.2).
- `arti-client` and `tor-rtcompat` come from the Arti revision DarkFi pins (after 0.49.0), so the build holds one copy of Arti. The `rsa` 0.9 advisory (RUSTSEC-2023-0071) no longer applies.

## 0.4.8 (2026-12-21)

### Added

- `docs/agent-transact.md` documents how an automated agent connects to `testnet.lightwalletd.com`, syncs, builds transfers, and broadcasts over gRPC with pinned TLS.

### Changed

- `blackhawk-scan` uses `zakura-pasta-curves` `=7.0.0` (was `=5.4.0`) for batched trial decryption. Self-check against upstream `pasta_curves` is unchanged.
- RTC call setup hardens TURN session allocation and ICE handling (`blackhawk-rtc`).
- DarkIRC daemon lifecycle and headless ownership behave correctly when chat restarts in the background.
- DAO and money transfer paths carry additional validation and test coverage.

### Dependencies

- Lockfile refresh for compatible crates.io updates, including `tokio` 1.55.0.

## 0.4.7 (2026-12-17)

### Security

- UnifOMR sync refuses a Round-1 digest that lists messages but has no `window_end_hash`. Without the hash, Round 2 sent an empty `expected_end_hash`, which lightwalletd reads as "skip the reorg check". Moonshine already refused this.

### Fixed

- The Android bindgen scripts also split a `typealias` that UniFFI fuses with the next top-level `fun` onto its own line.
- `scripts/build-ios.sh` builds `zkas` in DarkFi's own `target/` when it has to compile the event-graph proofs. It used to build into the iOS tree's `CARGO_TARGET_DIR` and then fail to find `./target/release/zkas`.

## 0.4.6 (2026-12-16)

### Security

- Bump `ecdsa` 0.17.0 -> 0.17.1 (RUSTSEC-2026-0675, P-521 prehash nonce reuse; pulled in by `str0m` for blackhawk-rtc) and `serde` 1.0.229 -> 1.0.230 (yanked).
- `NHDR1:` plaintexts with a spare block of padding are rejected: every plaintext now has exactly one valid padded form.
- UnifOMR Round 2 no longer pads a transaction's outputs with empty placeholders, which made block validation reject every match whose `output_index` was above 0. Rebuilt blocks hold only the retrieved outputs, and the client refuses a repeated output or coin, two block or parent hashes for one height, or an entry whose height is not its digest slot's height.
- `PirMessage` caps `output_index` at `MAX_PIR_OUTPUT_INDEX` (4096), and `decode_messages` returns an error instead of panicking on a slot outside the window. `FetchPirMessages` streams are capped per chunk (one ciphertext per query stripe, at most `MAX_PIR_RESPONSE_CIPHERTEXT_BYTES` each) before anything is decoded.
- Proto: `OmrDigestResponse.window_end_hash` and `PirMessagesRequest.expected_end_hash` bind Round 2 to the chain Round 1 read; lightwalletd answers `ABORTED` after a reorg between the rounds. Multi-key digests must agree on `slot_heights`, `complete` and `window_end_hash`, or the window is refused.
- `GetClueKeyBucket` responses are refused above `MAX_CLUE_BUCKET_ENTRIES` (1024) entries, or with a duplicate payment key, `key_version` 0, a misfiled entry, or a malformed clue key. `GetClueKeyBucket` and `RegisterCluePublicKey` are removed from the Bluetooth mesh allow-list.

### Added

- Fuzz targets for TURN packet handling (`turn_handle_packet`), H.264 RTP depacketizing (`h264_depacketizer`) and Round-2 PIR entries (`pir_message_decode`). `blackhawk-rtc` gains a `fuzzing` feature that exposes the drivers.
- `scripts/fuzz.sh` sets `-max_len` per target (32 MiB for `unifomr_detection_key`, 4 MiB for `h264_depacketizer`), with a `FUZZ_MAX_LEN` override. `nhdr_decrypt` takes arbitrary binary input and builds its session once.

### Changed

- CI formats, lints (`clippy -D warnings`) and tests all six workspace crates, and blackhawk again with `darkirc,nym`, after compiling DarkFi's RLN zkas proofs. It also runs `cargo deny --locked --all-features check advisories sources`.
- `deny.toml` drops ten advisory ignores that no longer match the dependency tree and states the real source of `RUSTSEC-2026-0459`: blackhawk's own `rusqlite 0.37` (`libsqlite3-sys 0.35.0`).
- Pin DarkFi back to the `nighthawk24/darkfi` `nighthawk-testnet` fork, now at `4567ceb9b`: upstream `master` `0cd5c5d66` merged on top of the Nighthawk patches, with `serde` 1.0.230 in DarkFi's lockfile (1.0.229 is yanked). This reverts the move to upstream `breaking-darkfid` `96b4cad89`, which uses a different genesis, does not sync the live testnet, and lacks the iOS build fixes (no jemalloc, no `proc_pid_rusage` on iOS). The `lwd_rpc_shim` and `drk_compat` workarounds and the vendored Nym blake3 split go away with it.

### Fixed

- A DAO transfer proposal whose broadcast timed out, lost its connection, or was accepted but not seen in the lightwalletd mempool keeps its local record, so it is still tracked if it lands on chain.
- Delivery acknowledgements wait until the DAG is synced and a peer is connected. Acks for DMs replayed from the local cache before peer connect no longer advance the ratchet on events no peer receives.
- Outgoing `NHACK1:` acknowledgements are no longer kept in the 256-entry sent-message echo cache, where a burst of them could evict the plaintexts of sent DMs.
- Double Ratchet session files are now named `nh_ratchet_v3_<id>.enc`, so a state file left by an earlier header version can no longer wedge a contact's DMs at the same `dm_epoch`.
- Strict UnifOMR sync registers the wallet's clue keys even when the wallet is already at the chain tip. It used to return early first, so a caught-up wallet stayed unregistered until the next block and UnifOMR senders could not find its clue key.
- Strict sync now fails closed on the caught-up path too: a server with OMR disabled or a scheme other than `unifomr-v2` is an error, and so is any payment address whose clue key did not register (before, one success was enough). Addresses that did register stay cached, so a retry only re-sends the rest.

### Dependencies

- Refresh the lockfile to the newest semver-compatible crates (76 packages), including `ml-kem` 0.3.8, `ml-dsa` 0.1.3, `hyper` 1.13.1, `aws-lc-rs` 1.20.0, and `chrono` 0.4.46. No major-version upgrades.
- Move `blackhawk-unifomr`, `blackhawk-scan`, `blackhawk-rtc`, and `blackhawk-rtc-ffi` to 0.4.6 with `blackhawk`, and `blackhawk-pq` to 0.1.1.
- `rustls` 0.23.49: a rustls server now ranks P-384 above X25519 whatever its configured order. Blackhawk is a TLS client only, so the X25519MLKEM768 + X25519 shares it sends are unchanged; the `blackhawk-pq` test that stands in for an X25519-first server now gives that rustls server groups of equal rank.

## 0.4.5 (2026-12-11)

### Security

- UnifOMR (proto `3.0.0`): senders look the recipient up by directory bucket (`clue_key_bucket`) and verify the recipient's own ownership proof, instead of trusting a server attestation that decoys also passed. Round 2 is fixed-shape message PIR (`message_queries` / `decode_messages`, `PIR_MESSAGE_LIMBS` = 568): one request of the same size whether or not anything matched. The directory attestation pin store, decoy keys and height-indexed PIR are removed.

### Added

- Add `blackhawk-scan`, batched trial decryption of DarkFi `AeadEncryptedNote`s. One wallet secret meets a whole window of ephemeral keys through Zakura's same-scalar GLV ladder, with a one-time self-check that falls back to upstream `pasta_curves` GLV. Key derivation and ChaCha20-Poly1305 match DarkFi byte for byte. Moonshine depends on it too.
- DMs to Nighthawk contacts are acknowledged end to end. `send_chat_message` returns a delivery id, or `""` for channels, stock darkirc contacts and call frames. The new `on_delivered(channel, message_id)` callback fires when the contact has the message. `resend_chat_message` resends a queued message under its original id, and `dm_retry_delay_secs(attempt)` is the shared retry schedule: 30 s backing off to hourly, then failed after a week. Every copy reaches the app as event id `nhmsg:<id>`, so resends and replays show as one message.
- `fuzz/` holds libFuzzer targets for call-signaling frames, contact cards and NHIDs, `NHDR1:` ratchet frames, UnifOMR clues and detection keys. Run them with `scripts/fuzz.sh`.
- TLS to lightwalletd and to TURN servers (`turns:`) offers the post-quantum hybrid `X25519MLKEM768` first, and falls back to X25519 with no extra round trip when the server lacks it. The new `blackhawk-pq` crate builds it in pure Rust on `*ring*` (RustCrypto `ml-kem`), so builds stay reproducible for F-Droid: no `aws-lc-rs`. For the server side, enable it in nginx with `ssl_ecdh_curve X25519MLKEM768:X25519;` on OpenSSL 3.5 or newer. The Tor and Nym TLS stacks keep their standard ClientHello.
- Extended `blackhawk-rtc` README, an API guide (`docs/blackhawk-rtc-api.md`) for identity, DarkIRC DMs and calls, and a plan for a Communications SDK and daemon that third-party apps and AI agents can use without the Nighthawk app (`docs/comm-sdk-plan.md`).
- Calls can reach the TURN relay over TCP or TLS through the local Tor or Nym SOCKS5 proxy (`RtcEngineConfig.relay_socks_port`), so the relay operator sees the proxy's exit instead of the device's IP. The TURN hostname is resolved by the proxy, each call gets its own Arti circuit, and a dropped stream is redialled. The mode requires relay-only calls and a `turns:` or `?transport=tcp` server. It is optional because it adds latency, most on Nym.
- CI runs `cargo fmt`, `clippy -D warnings` and the tests for `blackhawk-scan`, with and without the `aarch64-asm` feature, on x86_64 and ARM64 runners. The build scripts no longer pass the old-style `uniffi.toml` as `--config`; uniffi reads it from the crate root.

### Changed

- Wallet, DAO and token operations take one pooled, pinned `LightwalletClient` from the sync engine instead of a lightwalletd URL plus a single TLS pin, so pin rotation now covers transaction and DAO traffic.
- Transfers and DAO or token transactions share one broadcast path: reserve inputs, send, check the hash, and confirm in the mempool.
- `DarkfiWalletHandle` FFI methods share read and write lock helpers instead of repeating their own `block_on` wrappers.
- `LightwalletClient` constructors share one builder, and the client exposes its normalized `endpoint()`. Directory attestation pins are keyed by that endpoint on both the sync and send paths.
- Trial decryption prepares each window's ephemeral keys once and reuses them for every wallet secret. On a Volla Phone Quintus Cortex-A78 core a note now costs 37 us instead of 107 us, and a 4096-note window on all eight cores takes about 50 ms instead of 129 ms.
- Nighthawk Double Ratchet DMs (`NHDR1:`) now use header version 2. Every plaintext is zero-filled to 546 bytes: a 2-byte length, the 512-byte DarkIRC message cap and room for the delivery envelope. Text messages and call frames therefore all have the same size on the wire, and observers can no longer tell message length or spot call setup by size. Version 1 frames are rejected, so peers must upgrade together.
- Decode notes in parallel when a window holds more than one 48-note chunk; decoding decompresses each ephemeral key and was the slowest sequential step left. The Zakura self-check now covers batch sizes 1, 16 and 40, one in each of its three internal paths.
- DMs between Nighthawk contacts are post-quantum. Contact cards carry a signed ML-KEM-768 public key (`q`, capability `pq`, signature domain `nighthawk-card-v2`), derived from the DM secret. The `NHDR1` ratchet (version 3) starts from a hybrid ML-KEM-768 + X25519 secret: each side's encapsulation keys its first send chain, and the initiator's keys the root. The ML-KEM ciphertext rides on early messages until the contact has it. `register_dm_contact` now takes the contact's ML-KEM key, `None` meaning a stock DarkIRC contact with plain saltbox DMs; `register_dm_contact_ex` and the `ratchet_capable` auto-upgrade are gone.
- `LiveCallSession` (`CallEngine`) holds up to 32 ICE candidates that arrive before their offer and applies them when it lands. Apps no longer need their own early-candidate buffer.

### Removed

- Dead code the compiler flagged once its `allow(dead_code)` markers were removed: the single-block compact-block apply path, `update_coin_leaf`, `append_note_commitments`, `json_escape`, unused mesh constants and `new_corr_id`. In-progress mesh bulk-transfer and lightwalletd-splice code is marked with `expect(dead_code)` and a reason, so the marker fails the build once the code is used. `sync/block_apply.rs` is now `sync/pir_fetch.rs`, which is all it still holds.
- `DarkfiWalletHandle::refresh_now` (FFI). Use `sync_snapshot`, which it only forwarded to.
- The unreachable darkfid broadcast fallback for DAO and token transactions. Broadcasts always go through lightwalletd.
- The unused lightwalletd URL and pin parameters of `estimate_transfer_fee`. It now checks that the token resolves.
- Remove pre-release compatibility paths: the plaintext DarkIRC DM contact bundle loader, the outgoing-echo file purge, and plaintext rows in the compact-block cache and payment metadata. The cache key is now required, and a plaintext row is an error.
- The `Vp8` video codec variant in `blackhawk-rtc` and `RtcVideoCodec` (FFI). The engine rejected every VP8 frame; H.264 is the only negotiated codec.
- The duplicate `SIGNALING_PREFIX` constant; it is now a re-export of `signaling::PREFIX`.

### Fixed

- Importing a DAO that is already on chain now confirms it right away. Before, its card waited for the network until the next DAO action. A proposal whose transaction fails to build or broadcast is removed again, so no ghost proposal is left waiting for the network.
- Proposing from a DAO no longer panics with `PositionNotMarked` after a full-scan restore. Sync never kept the DAO trees whole, so DAO propose, vote and exec now rebuild the DAO and proposal trees from lightwalletd first. Proposing now returns an error, not a panic, if a DAO or governance-coin witness is missing.
- Voting on a DAO proposal now proves against the Money tree and nullifier snapshot the chain recorded. That snapshot is taken when the propose call runs, not at the end of its block, and a full-scan restore did not keep it at all. Before voting, blackhawk rebuilds it from lightwalletd. It fetches the proposal's block through a padded range, so the server can't tell which block holds the proposal.
- Send the standard `application/grpc` content type again. Cloudflare now ends `application/grpc; charset=utf-8` streams without trailers, so every call to `testnet.lightwalletd.com` failed with "missing grpc-status trailer": iOS wallet creation waited on the chain tip until it timed out, and Android sync failed.

### Dependencies

- Move Tor to Arti 0.49 and pin DarkFi to `nighthawk-testnet` `8d2a24c48`. That fork commit ports DarkFi to Arti 0.49: stream ports are now `NonZero<u16>`.
- Add `zakura-pasta-curves` `=5.4.0` (MIT OR Apache-2.0) for key agreement only, with its AArch64 field assembly, and enable the `glv` feature of `pasta_curves` `0.5.2`. The `blackhawk` MSRV rises to 1.97.
- Pin DarkFi to `nighthawk-testnet` `ad255f5f8`: `sapling_ka_agree` uses GLV, and the fork's batched key agreement patch is gone.

## 0.4.3 (2026-12-05)

### Added

- Adopt `changelog.d/` fragment workflow with `scripts/check-changelog.py`, `scripts/combine-changelog.py`, `CONTRIBUTING.md`, and CI validation.

### Changed

- Retry read-only lightwalletd streaming and UnifOMR RPCs (`GetBlockRange`, `GetBlock`, `GetCompactBlocksAtHeights`, `GetNoteCommitments`, `GetNullifiers`, `GetCompactOutputBodies`, `GetCompactOutputsByFunc`, `GetCompactDaoCalls`, `FetchPirBatchStream`, `FetchPirBatch`, `GetCheckpointSnapshot`, `GetUnifOmrDigest`, `RegisterDetectionKey`, `GetUnifOmrDigestFromPool`) on `UNAVAILABLE` with jittered backoff while preserving healthy HTTP/2 channels on server-capacity rejections.
- Retry `SendTransaction` when lightwalletd rejects pre-broadcast overload (`"too many transactions"`), and prevent exhausted pre-broadcast rejections from marking inputs `PendingBroadcast` across transfers and DAO transactions.

### Fixed

- Sample fresh uniform entropy on each attempt in `DarkfiMnemonic::make_seed` so a collision among the upper base-2048 words of an initial draw cannot fail all 50,000 iterations during 22-distinct-word wallet seed generation.
- Serialize `nym::tests` touching the process-wide `DNS_CACHE` so parallel unit test execution does not evict or clear cached entries mid-assertion.

### Dependencies

- Upgrade `tonic` (`0.12` -> `0.14.9`), `tonic-prost` / `tonic-prost-build` (`0.14.9`), and `prost` (`0.13` -> `0.14.6`), unifying `prost` across the workspace, preserving `blake3` `1.8.3` compatibility with Nym, removing unused `fhe`/`fhe-traits`/`rand09`/`rustls-pki-types` dependencies, and routing `rustls` 0.23.48 `*ring*` provider setup through a shared helper.
- Update lockfile crates including `curve25519-dalek` `5.1.0` (`RUSTSEC-2026-0620` 5.x fix), `rustls` `0.23.48`, `h2` `0.4.21`, and `pin-project-lite` `0.2.19`, and add workspace `deny.toml`.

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
