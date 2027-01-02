# Blackhawk — Extended Documentation

Workspace layout, trial decryption, how to consume the crates, the UnifOMR rules and the security properties behind the root [`README.md`](../README.md).

## Workspace layout

`crates/blackhawk` bundles DarkFi at `third_party/darkfi` as a git submodule: [`nighthawk24/darkfi`](https://github.com/nighthawk24/darkfi) branch `nighthawk-testnet` at `5d4ee050f`.

### DarkFi upstream policy

`nighthawk-testnet` follows upstream [git.dark.fi](https://git.dark.fi/darkrenaissance/darkfi) `master`: upstream changes come in by merge, and the branch carries only Nighthawk's patches on top (iOS build fixes, the light-wallet `drk` fallbacks, payment memos, blake3 1.8.3 for Nym, SOCKS5 authentication, dependency mirrors). Every consumer (this repo, Android `third_party/darkfi` and `third_party/blackhawk`, iOS, Desktop, Moonshine and `darkfi-lightwalletd` via `darkfi-nighthawk-testnet`) pins the same commit. Do not pin upstream `breaking-darkfid`: it has a different genesis and does not sync the live testnet. When the pin moves, change `third_party/darkfi`, [`NOTICE`](../NOTICE) and every consumer in the same update.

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

## UnifOMR v4

Trial decryption is the default way to sync. UnifOMR v4 (`unifomr-v4`, scheme byte `0x06`, proto `4.0.0`) is an experimental opt-in: `unifomr_v4_enabled` in `DrkBootstrapConfig`, or `set_unifomr_v4_enabled` on an open wallet. The server finds the payments for the wallet without learning which ones they are.

**It is meant for a busy chain.** The wallet uploads about 31 MiB of keys a day once it reads a UnifOMR window. On a quiet chain that is more total traffic than trial decryption.

### What a cycle does

1. It reads the published message counts of all closed 1,024-block ranges. `plan_sync` turns them into UnifOMR windows (at least 2,560 messages) and blocks to download in full. Nothing but the counts, the tip and the wallet's position decides this.
2. The first window opens a session. The handle is kept, encrypted, for up to 24 hours, so a restart does not upload the keys again.
3. Each window takes one Round 1 and exactly one Round 2, whatever matched. Outputs must be among the note commitments of their block.
4. Blocks with few messages, and those after the last closed range, are downloaded in full and trial-decrypted. `GetCompactOutputBodies` is used for nothing else in this mode.

Code: [`sync/unifomr_v4.rs`](../crates/blackhawk/src/sync/unifomr_v4.rs) (sync), [`lightwallet_client/omr.rs`](../crates/blackhawk/src/lightwallet_client/omr.rs) (RPCs), [`clue_keys.rs`](../crates/blackhawk/src/clue_keys.rs) (clue keys).

### Limits

- **20 payments per window.** If more match, the wallet takes in every block before the first one that does not fit, and stops there with the status `Error`, `OmrWindowOverflow` and `omr_overflow_height`. The server can see that it stopped. The user turns UnifOMR off to read on by trial decryption, which starts again at the block where UnifOMR was turned on. Later UnifOMR can be turned on again.
- **No fallback.** A server without `unifomr-v4`, or five failures in a row, stops the sync with a reason in `fallback_reason`. The wallet never changes to trial decryption on its own.
- **Payments without a clue** are not found in UnifOMR windows. Trial decryption finds them.
- **512 clue keys** fit in a server's directory, which wallets download whole. When it is full, `clue_key_status` is `DirectoryFull`: the wallet syncs as usual, but senders cannot look its key up. A wallet publishes the keys of its first 16 addresses.
- **DAO treasuries.** The clue of a deposit is for the wallet that pays. Other members see the deposit in blocks that are downloaded in full, or by trial decryption.
- **Not post-quantum.** DarkFi payments are not, whatever finds them.

### Sending

With UnifOMR on, every output of a transaction carries a clue, and one that nobody can detect when the recipient has no known key. The server cannot tell change from payments that way. A clue key is accepted only with the recipient's own signature. A key the wallet already knows is never replaced by an older version, or by another key of the same version. With UnifOMR off, transactions carry no clues and nothing is looked up.

### Chat clue keys and payment notices

Signed `nighthawk://card?` contact cards (`nighthawk-card-v2`) advertise capability `omr4` and keep URIs at most 2,000 bytes so QR codes remain scannable (no DarkFi address or clue key is placed in the card). Between Nighthawk contacts over the Double Ratchet (`NHDR1:` + `NHMSG1:`/`NHACK1:`):

- **Clue keys (`NHCLUE1:`):** `share_clue_key` sends this wallet's signed 2,702-byte clue-key bundle as nine frames (at most 430 bytes each) and repeats them until acknowledged (up to 7 days). Sharing links a chat identity to a payment address, so apps call it only when the user requests a payment in that chat or asks to share the key. Receivers verify the recipient's Schnorr ownership proof before storing the key, enforce monotonic anti-rollback, and pay that contact without querying the lightwalletd directory.
- **Payment notices (`NHPAY1:`):** `send_payment_notice` sends a single 197-byte frame describing the paid coin (`network`, claimed `tx_hash`, claimed `hint_height`, `recipient`, `value`, `token_id`, `coin_blind`). `payment_notice` makes no network request. Incoming notices never add to the spendable balance until normal sync meets the recomputed `CoinAttributes::to_coin()` commitment in a block; `value_blind` and `token_blind` are omitted because spending creates fresh blinds; `spend_hook` and `user_data` are omitted because plain spendable coins fix them to no hook and zero. `tx_hash` and `hint_height` are unverified sender claims.

Frames outside the Double Ratchet are dropped, and users cannot type `NHCLUE1:` or `NHPAY1:` prefixes into `send_chat_message`. Wire layouts live in [`crates/blackhawk-chat-frames/README.md`](../crates/blackhawk-chat-frames/README.md).

### Rules

- Do not add a second OMR scheme, clue format or UniFFI crate for UnifOMR.
- Constants and domain strings live in [`crates/blackhawk-unifomr/WIRE.md`](../crates/blackhawk-unifomr/WIRE.md). Changing one needs lightwalletd and Moonshine in the same update.
- `third_party/darkfi` is the only DarkFi tree; do not vendor a second one.
- Only `blackhawk-unifomr` is meant for crates.io. `blackhawk` stays `publish = false`.

## Faster trial decryption

`crates/blackhawk-scan` opens DarkFi `AeadEncryptedNote`s in batches. It has no DarkFi dependency (DarkFi appears only in its tests), so Moonshine uses the same code without the FFI.

### Pipeline

For each sync window:

1. `prepare` normalizes every ephemeral key with one shared inversion and keeps its 32-byte encoding, so key derivation never re-encodes a point. Identity keys open nothing.
2. `agree_batch` multiplies a chunk of ephemeral keys by one scalar, `fp_mod_fv(secret)`.
3. `open_note` derives the note key (BLAKE2b-256, personal `DarkFiSaplingKDF`, over shared ‖ epk) and opens the ChaCha20-Poly1305 ciphertext (zero nonce, no AAD), as DarkFi's `AeadEncryptedNote::decrypt` does.

[`crates/blackhawk/src/note_batch.rs`](../crates/blackhawk/src/note_batch.rs) calls it for Android, iOS and desktop in chunks of 48 notes spread over rayon; note decoding, which decompresses each ephemeral key, is spread the same way. Moonshine calls it from its own `sync/trial.rs`. The FFI and its results are unchanged.

### Backends

| Backend | Library | How it works |
|---|---|---|
| `Zakura` (default) | [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) `=7.0.0` (MIT OR Apache-2.0), a fork of `pasta_curves` 0.5.2 | `batch_mul_same_scalar_vartime`: Eisenstein-integer joint NAF recoding of the scalar, then batch-affine ladder columns that share one inversion across points from 32 points up. The `aarch64-asm` feature, on by default, adds hand-written field multiplication on 64-bit little-endian AArch64 Unix targets: Android, iOS, macOS and Linux arm64. Other targets use portable Rust. |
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

DarkFi's own code is unchanged: the pinned branch keeps upstream's `sapling_ka_agree`, and all of the speedup is in `blackhawk-scan`.

Run the tests with `cargo test -p blackhawk-scan`.

## Publishing & consuming

Crate version, `bridge_version()`, and git tag are `v0.4.16`; light-wallet proto is `4.0.0` ([`CHANGELOG.md`](../CHANGELOG.md)). This is the library for the Nighthawk `3.5.2` train, UnifOMR v4, and lightwalletd `0.3.29`. The default Cargo feature is `wallet`. Pass `darkirc` and `nym` (or `nym-android` on Android) to enable chat and the mixnet.

### 1. `blackhawk-unifomr` (pure Rust, MIT)

```bash
cargo test -p blackhawk-unifomr
cargo package -p blackhawk-unifomr
```

It is not on crates.io yet. Until it is, consume via git or path dependency:

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.16" }
```

### 2. `blackhawk` Rust FFI crate

`publish = false`. DarkFi is pinned as a submodule at `https://github.com/nighthawk24/darkfi.git` (`nighthawk-testnet`, `5d4ee050f`). Because Cargo ignores `[patch]` tables inside dependencies and this workspace patches `fjall` and `sysinfo` via local `vendor/` paths, Nighthawk Desktop, Android, and iOS build from a sibling checkout or from the Android `third_party/blackhawk` submodule.

One wallet runtime per process: Transport, Arti, Nym, and DarkIRC are process-wide singletons.

### 3. `blackhawk-mcp`

Each release attaches a Linux x86_64 build of the [MCP server](../crates/blackhawk-mcp/README.md) with a `SHA256SUMS.txt`. Other platforms build it from source.

### 4. iOS & Android libraries

Prebuilt XCFramework / AAR archives are not published ([`Package.swift`](../Package.swift) is a placeholder until a release attaches them). Mobile builds invoke [`scripts/build-ios.sh`](../scripts/build-ios.sh) and [`scripts/build-android.sh`](../scripts/build-android.sh) for the wallet library, and `scripts/build-ios-rtc.sh` and `scripts/build-android-rtc.sh` for calls. Android pins `third_party/blackhawk` as a git submodule for F-Droid (`submodules: true`), while Kotlin package `com.nighthawkapps.lib.uniffi.blackhawk` remains the stable ABI.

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

- **Zero production `.unwrap()` calls** in `blackhawk`, `blackhawk-unifomr` and `blackhawk-scan`; `[lints.rust] warnings = "deny"` is set on every crate.
- **Nym + Arti Tor + Direct lock:** `transport_manager` supports atomic route switching and a fail-closed `set_direct_disabled(true)` lock.
- **Fail-closed optional features:** Calling chat or Nym entrypoints when built without `darkirc`/`nym` returns `DarkfiWalletNativeError::FeatureDisabled` without changing the active transport.
- **Post-quantum Double Ratchet (`NHDR1:` v3):** every DM between Nighthawk contacts, inside the standard upstream `irc2::crypto::saltbox` envelope. See [post-quantum DMs](#post-quantum-dms).
- **Post-quantum TLS:** lightwalletd and `turns:` connections offer `X25519MLKEM768` first (pure Rust, `blackhawk-pq`), falling back to X25519.
- **BLE Mesh static-key pinning:** Optional peer pubkey pinning for authenticated wallet control frames.
