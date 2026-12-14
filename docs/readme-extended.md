# Blackhawk — Extended Documentation

Detailed workspace layout, trial decryption, consumption notes, UnifOMR policy, and security guarantees moved out of the root [`README.md`](../README.md).

## Workspace layout

`crates/blackhawk` bundles DarkFi at `third_party/darkfi` as a git submodule (see README headline for the current pin SHA).

### DarkFi upstream policy

Nighthawk requires every consumer (this repo, Android `third_party/blackhawk` → nested darkfi, iOS/desktop FFI, moonshine `darkfi-nighthawk-testnet`, `darkfi-lightwalletd`) to agree on **one commit that is on upstream [git.dark.fi/darkrenaissance/darkfi](https://git.dark.fi/darkrenaissance/darkfi) branch `breaking-darkfid`**. Every future pin must stay on that branch: maintainer releases must not advance the submodule until the merge-base check passes (`nighthawk-dev-tooling`). Do not pin `master`, the `nighthawk24/darkfi` `nighthawk-testnet` fork, or other fork-only commits without an explicit exception in the release notes.

**Current pin:** `third_party/darkfi` is at **`96b4cad896c506d2f4a75a58fbfe3d0647e68774`** (`96b4cad89`), the `breaking-darkfid` tip on 2026-12-14 ("darkfid,runtime: Align header P2P limits, backfill VK checksums, bound reorg walk and RPC height range"). Verify with `git -C third_party/darkfi rev-parse HEAD`. The submodule URL is git.dark.fi; neither `nighthawk24/darkfi` nor the GitHub mirror carries this commit. Tag `v0.4.5` and earlier shipped the fork pin `8d2a24c48` (`nighthawk-testnet`), which is not on `breaking-darkfid`.

Moving to upstream dropped the fork's `drk` and SDK patches. Blackhawk now covers them itself:

- **Light-wallet `drk` RPC:** `lwd_rpc_shim` serves the darkfid methods `drk` calls while building transactions (`blockchain.lookup_zkas`, `tx.calculate_fee`, `tx.simulate`, `blockchain.best_fork_next_block_height`, `blockchain.block_target`) on a loopback socket from lightwalletd data. Bootstrap hands that endpoint to `Drk::new` when no darkfid URL is configured. `tx.broadcast` and every other method return "method not found", so darkfid-only paths still fail closed.
- **Payment memos and coin selection:** `drk_compat::transfer` re-encrypts the recipient notes with the memo before signing. `drk_compat::spendable_token_coins` skips coins whose nullifier is already in the Money SMT.
- **Dependencies:** Arti is `0.42` (DarkFi's version), `kvdb-overlay` comes from git.dark.fi like DarkFi's, and the vendored `nym-crypto`, `nym-lthash` and `nym-contract-attestation` keep Nym on blake3 1.8.3 while DarkFi uses crates.io blake3 1.8.5+ (see [`vendor/README.md`](../vendor/README.md)). Workspaces that path-depend on `crates/blackhawk` (Desktop `src-tauri`) must copy that `[patch]` section.
- **DarkIRC mesh:** the BLE mesh ingest cap and admission call live in `darkirc_daemon` on top of `EventGraph::dag_insert_with_blobs`.

Sibling Nighthawk workspace layout:

```text
parent/
  blackhawk/                  # this repo (includes third_party/darkfi submodule)
  darkfi-lightwalletd/
  nighthawk-android-wallet/
  nighthawk-ios-wallet/
  nighthawk-desktop/
  moonshine/
```

## One UnifOMR

UnifOMR v2 is the only OMR implementation: scheme byte `0x05`, name `unifomr-v2`. Constants and domain strings live in [`crates/blackhawk-unifomr/WIRE.md`](../crates/blackhawk-unifomr/WIRE.md). Trial decryption is the default compact-block scan, not a second OMR scheme.

Do not reintroduce alternate OMR schemes or clue formats. Leftover cleanup items from the DarkFi `breaking-darkfid` move are tracked in [`docs/tasks/single-unifomr.md`](tasks/single-unifomr.md). `third_party/darkfi` is the only DarkFi tree; do not vendor a second one.

## Faster trial decryption

`crates/blackhawk-scan` opens DarkFi `AeadEncryptedNote`s in batches. It has no DarkFi dependency (DarkFi appears only in its tests), so Moonshine uses the same code without the FFI.

### Pipeline

For each sync window:

1. `prepare` normalizes every ephemeral key with one shared inversion and keeps its 32-byte encoding, so key derivation never re-encodes a point. Identity keys open nothing.
2. `agree_batch` multiplies a chunk of ephemeral keys by one scalar, `fp_mod_fv(secret)`.
3. `open_note` derives the note key (BLAKE2b-256, personal `DarkFiSaplingKDF`, over shared ‖ epk) and opens the ChaCha20-Poly1305 ciphertext (zero nonce, no AAD), as DarkFi's `AeadEncryptedNote::decrypt` does.

[`crates/blackhawk/src/note_batch.rs`](../crates/blackhawk/src/note_batch.rs) calls it for Android, iOS and desktop in chunks of 48 notes spread over rayon; note decoding, which decompresses each ephemeral key, is spread the same way. Moonshine calls it from `src/sync/trial.rs`. The FFI and its results are unchanged.

### Backends

| Backend | Library | How it works |
|---|---|---|
| `Zakura` (default) | [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) `=5.4.0` (MIT OR Apache-2.0), a fork of `pasta_curves` 0.5.2 | `batch_mul_same_scalar_vartime`: Eisenstein-integer joint NAF recoding of the scalar, then batch-affine ladder columns that share one inversion across points from 32 points up. The `aarch64-asm` feature, on by default, adds hand-written field multiplication on 64-bit little-endian AArch64 Unix targets: Android, iOS, macOS and Linux arm64. Other targets use portable Rust. |
| `Glv` (fallback) | `pasta_curves` 0.5.2 with the `glv` feature | Decomposes the scalar once, builds the point tables with one shared normalization, then multiplies each point. |

Zakura is a separate package under the alias `zpasta`, bridged through canonical encodings, because it moves `ff` and `group` to 0.14 while DarkFi stays on 0.13. The first call to `backend()` runs a self-check: three scalars (a fixed value, −1 and 3) against 40 multiples of the generator, at batch sizes 1, 16 and 40 (one in each of Zakura's three internal paths), compared with plain `P * k` from upstream `pasta_curves`. Any mismatch selects `Glv` for the rest of the process. The tests check that both backends give the same bytes as DarkFi's `decrypt` at batch sizes from 0 to 130.

Both backends take time that depends only on the viewing-key scalar, never on a note's contents or on whether it decrypts. Upstream DarkFi's windowed NAF behaves the same way. Zakura's write-up is at [zakura.com/engineering/key-agreement](https://zakura.com/engineering/key-agreement/).

### Measurements

Volla Phone Quintus (MediaTek MT6877V, Android 16), one core, microseconds per note including key derivation and AEAD, batches of 48:

| Path | Cortex-A78 | Cortex-A55 |
|---|---|---|
| Previous Nighthawk batch (wNAF) | 107 | 412 |
| `pasta_curves` GLV batch | 61 | 222 |
| Zakura with AArch64 assembly | 37 | 157 |

On all eight cores, one 4,096-note window takes 129 ms with the previous batch and 50 ms with Zakura. Chunk sizes from 32 to 128 measure the same within noise.

### DarkFi SDK

The old `nighthawk-testnet` fork pin switched `sapling_ka_agree` to `pasta_curves` GLV, which sped up a single-note `AeadEncryptedNote::decrypt` from 117 µs to 89 µs on the A78. Upstream `breaking-darkfid` does not have that change, so the current pin uses DarkFi's plain `sapling_ka_agree` for single-note decryption. Batched trial decryption above uses `blackhawk-scan` and does not depend on it.

Run the tests with `cargo test -p blackhawk-scan`.

## Publishing & consuming

Crate version, `bridge_version()`, and git tag are `v0.4.6`; light-wallet proto is `2.2.0` ([`CHANGELOG.md`](../CHANGELOG.md)). The default Cargo feature is `wallet`. Pass `darkirc` and `nym` (or `nym-android` on Android) to enable chat and the mixnet.

### 1. `blackhawk-unifomr` (pure Rust, MIT)

```bash
cargo test -p blackhawk-unifomr
cargo package -p blackhawk-unifomr
```

`cargo publish -p blackhawk-unifomr` is deferred until after the `breaking-darkfid` client update confirms `WIRE.md` stability. Until then, consume via git or path dependency:

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.6" }
```

### 2. `blackhawk` Rust FFI crate

`publish = false`. The submodule tracks upstream `https://git.dark.fi/darkrenaissance/darkfi.git` branch **`breaking-darkfid`**. Because Cargo ignores `[patch]` tables inside dependencies and this workspace patches `fjall`, `sysinfo` and three Nym crates via local `vendor/` paths, Nighthawk Desktop, Android, and iOS build from a sibling checkout or from the Android `third_party/blackhawk` submodule.

One wallet runtime per process: Transport, Arti, Nym, and DarkIRC are process-wide singletons.

### 3. iOS & Android binaries

Prebuilt XCFramework / AAR archives are not published on this tag ([`Package.swift`](../Package.swift) remains a placeholder until release archives are attached). Mobile builds invoke [`scripts/build-ios.sh`](../scripts/build-ios.sh) and [`scripts/build-android.sh`](../scripts/build-android.sh). Android pins `third_party/blackhawk` as a git submodule for F-Droid (`submodules: true`), while Kotlin package `com.nighthawkapps.lib.uniffi.blackhawk` remains the stable ABI.

Regenerate UniFFI bindings manually:

```bash
cargo run -p blackhawk --bin uniffi-bindgen --features darkirc,nym -- generate \
  crates/blackhawk/src/blackhawk.udl --language kotlin --crate blackhawk --metadata-no-deps --out-dir /tmp/out --no-format
```

## Post-quantum DMs

DarkIRC broadcasts every DM to every peer, so anyone can store the ciphertext
today and try to decrypt it once quantum computers break X25519. Nighthawk DMs
therefore start from a hybrid ML-KEM-768 + X25519 secret.

**The card.** `derive_nh_identity` derives an ML-KEM-768 key pair from the DM
secret (`blake3` key derivation `nighthawk-dm-mlkem768-v1`), so nothing new is
stored. The signed contact card (`nighthawk://card?…`, signature domain
`nighthawk-card-v2`) carries its 1,184-byte public key as `q` (base64url) and
the capability `pq`. A card without a valid `q`, or with a swapped one, fails
verification.

**The session.** Register a Nighthawk contact with the `q` key from their card:
`register_dm_contact(nick, my_secret, their_public, their_pq_public)`. Each side
encapsulates a fresh secret to the other's ML-KEM key when the session starts.

- Your secret keys your first ("init") send chain, mixed with the X25519 one.
- The initiator's secret also keys the root, so every later Double Ratchet key
  depends on it as well as on X25519.
- The 1,088-byte ML-KEM ciphertext rides after the `NHDR1` header (flag
  `0x02`, authenticated with the header) on every init message, and on the
  initiator's messages until the responder has answered after the first DH
  step. A contact that receives an early message without it refuses it.

Breaking the session needs both X25519 and ML-KEM-768 broken. The first few
messages of a session are about 1.1 KB larger; all later messages are the same
size (546-byte padded plaintext).

**Stock DarkIRC contacts.** Register them with `their_pq_public = None`: DMs
stay plain DarkIRC saltbox both ways, so chatting with the DarkFi app works
as before. A Nighthawk contact's plain saltbox DM is refused as a downgrade.

**Caveats.** The ML-KEM implementation is RustCrypto's `ml-kem` (pure Rust, so
F-Droid builds stay reproducible); it has not had an independent audit. Later
DH ratchet steps are X25519 only; their keys still depend on the post-quantum
root. Identity signatures (Ed25519) are not post-quantum.

## Security highlights

- **Zero production `.unwrap()` calls** in `blackhawk`, `blackhawk-unifomr` and `blackhawk-scan`; `[lints.rust] warnings = "deny"` is enforced on all three crates.
- **Nym + Arti Tor + Direct lock:** `transport_manager` supports atomic route switching and a fail-closed `set_direct_disabled(true)` lock.
- **Fail-closed optional features:** Calling chat or Nym entrypoints when built without `darkirc`/`nym` returns `DarkfiWalletNativeError::FeatureDisabled` without mutating active transport state.
- **Post-quantum Double Ratchet (`NHDR1:` v3):** every DM between Nighthawk contacts, inside the standard upstream `irc2::crypto::saltbox` envelope. See [post-quantum DMs](#post-quantum-dms).
- **Post-quantum TLS:** lightwalletd and `turns:` connections offer `X25519MLKEM768` first (pure Rust, `blackhawk-pq`), falling back to X25519.
- **BLE Mesh static-key pinning:** Optional peer pubkey pinning for authenticated wallet control frames.
