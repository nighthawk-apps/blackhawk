# blackhawk-unifomr

MIT-licensed UnifOMR v4 for DarkFi: private detection and retrieval of payments through a light-wallet server. The crate holds RLWE clues and a BFV partial-decryption detector (ePrint 2026/910, Param2), compact private retrieval of the matching messages, the public rule that decides which blocks are read this way, and the clue-key directory.

It depends only on crates.io crates. It does not link DarkFi. Schnorr ownership proofs that need `darkfi-sdk` stay in the `blackhawk` crate (`blackhawk::unifomr`).

Wire bytes are specified in [`WIRE.md`](WIRE.md). The scheme name is `unifomr-v4` and it belongs to light-wallet protocol 4.0.0, a separate number from this crate's version.

## When to use it

UnifOMR v4 is meant for busy chains. Trial decryption of padded block ranges stays the default and the recovery path.

- **Daily key cost.** A wallet uploads 31.1 MiB of session keys every 24 hours: a 31,490,055-byte detection key and a 1,116,931-byte evaluation key. On a quiet chain this costs more total traffic than normal sync.
- **Per window.** A window has up to 4,096 blocks and 2,560 to 32,768 messages (outputs with a clue). Its two rounds download 0.89 MiB at 4,096 messages and 1.17 MiB at 32,768. Round 2 uploads 108 KiB and 684.9 KiB.
- **Quiet ranges** are downloaded in full and trial-decrypted. So are the blocks since the last closed range, and any single block with more than 32,768 messages.
- **Server time.** One Round 2 at 4,096 messages took 252 ms (median of 15) with all 16 threads of a Ryzen 7 PRO 7840U. `cargo run --release -p blackhawk-unifomr --example compact_pir_timing` measures your machine.

## Limits

- **20 matches per window.** Change from your own payments counts too. If more match, or 20 do not fit the buckets, the wallet gets every payment up to the first block that does not fit and must stop there until that block is read by trial decryption. The request looks the same, but the server can see that the wallet stops or downloads an old range in full, and can guess why.
- **512 directory entries.** Senders download the whole clue-key directory, so the server does not learn whom they pay. The limit is temporary. A full directory refuses new keys with its own error, and clue keys can still be shared in chat.
- **A server that cheats** can leave out payments, which trial decryption against the chain's commitments finds. It can also corrupt one stored plaintext and watch whether a wallet stops, which hints at what the wallet selected.
- **DarkFi payments are not post-quantum.** The clues and queries use lattice cryptography. The payments they point to do not.

## Use

| Side | Steps |
|---|---|
| Both | `plan_sync` turns the published message counts into windows |
| Wallet, daily | `UnifOmrClient::build_detection_key`, `CompactPirClient::from_wallet` with a new salt, `build_eval_key` |
| Server, daily | `parse_detection_key`, `CompactPirEvalKey::from_bytes` |
| Server, Round 1 | `UnifOmrDetector::prepare_window`, `evaluate_prepared`, `SlotHeights::from_slots` |
| Wallet, Round 1 | `SlotHeights::from_bytes`, `decrypt_matching_slots` |
| Wallet, Round 2 | `BucketLayout::new`, `Schedule::new`, `build_request`, then `decode_response` |
| Server, Round 2 | `CompactPirDatabase::new` (cache it), `CompactPirQuery::parse`, `answer` |

Send exactly one Round-2 request per window, also when nothing or too much matched. `Schedule::overflow_height` says where to stop. Both server steps run on the current rayon pool; the caller limits how many run at once.

```toml
[dependencies]
blackhawk-unifomr = { git = "https://github.com/nighthawk-apps/blackhawk", tag = "v0.4.15" }
```

Until this crate is on crates.io, use the git tag above. After publication the crates.io line is `blackhawk-unifomr = "0.4.15"`. This crate is the UnifOMR v4 library for light-wallet proto `4.0.0` and lightwalletd `0.3.29`.

```bash
cargo test --release -p blackhawk-unifomr
cargo run -p blackhawk-unifomr --example clue_roundtrip
cargo package -p blackhawk-unifomr
```

Without `--release` the slowest tests are skipped. The server's own expansion is compared byte for byte with `fhe`'s in `tests/differential.rs`. Do not enable the `tfhe-ntt` feature of `fhe`: it changes the wire format, and the crate refuses to run with it.

Do not add a second scheme, clue version, or detection-key version beside the constants in `WIRE.md`.

## Version history

This section records every generation of Nighthawk's oblivious message retrieval that left a trace in the repositories. Only v4 is implemented here. Each generation replaced the one before it, with no compatibility between them.

| Generation | When (2026) | Wire name | Proto | Releases | Main change |
|---|---|---|---|---|---|
| Earlier OMR experiments | before August | `fmd`, PerfOMR `0x02`, BFV-OMR `0x03` | none | none public | Tried other detection schemes |
| Tag prototype | before August | called UnifOMR | none | none public | 8-byte hash tag compared under BFV |
| RLWE MVP | by July | not recorded | none | none public | First real RLWE clues, reduced parameters |
| Interim Param2 | July | not recorded | none | none public | Paper parameters with uniform noise |
| v1 | July to November | `unifomr` | up to `2.1.0` | lightwalletd 0.1.0 to 0.3.15, blackhawk 0.3.x | Paper Param2, retrieval of whole blocks |
| v2 | 28 November to December | `unifomr-v2` | `2.2.0` | blackhawk 0.4.0 to 0.4.4, lightwalletd 0.3.16 to 0.3.20 | One shared crate, smaller keys and digests |
| v3 | from 10 December | `unifomr-v2` | `3.0.0` | blackhawk 0.4.5 on, lightwalletd 0.3.21 on | Fixed-shape retrieval, recipient-signed key buckets |
| v4 | from 30 December | `unifomr-v4` | `4.0.0` | blackhawk 0.4.15, lightwalletd 0.3.29 | Compact retrieval, window choice from public counts, full directory snapshot |

"v1" is the name used here for the generation before v2. Public history starts on 1 August 2026. What is known about earlier work comes from documents and comments kept in those first commits.

### Parameters

| Parameter | RLWE MVP | Interim Param2 | v1 | v2 to v4 |
|---|---|---|---|---|
| Clue dimension `n` | 1024 | 1024 | 1024 | 1024 |
| Clue modulus `q` | 65,537 | 1,032,193 | 1,032,193 | 1,032,193 |
| Secret weight `h` | 64 | 80 | 80 | 80 |
| Error bound `r` | 2 | 84 | 84 | 84 |
| Error distribution | not recorded | uniform in [-84, 84] | Gaussian, σ = 0.5 | Gaussian, σ = 0.5 |
| Bits checked `ℓ` | 1 | 2 | 2 | 2 |
| Match radius `r′` | 256 | 32,768 | 149 | 149 |
| BFV degree `D` | 2048 | 4096 | 4096 | 4096 |
| BFV moduli (bits) | `[36, 37]` | `[40, 40, 40]` | `[40, 40, 40]` | `[60]`, PIR `[32, 28]`; v4 PIR `[36, 36, 37]` |
| False match per bit | 0.78% | 6.3% | 0.029% | 0.029% |
| Clue size | not recorded | not recorded | 16,392 bytes | 2,573 bytes |
| Detection key | not recorded | not recorded | about 120 MiB | about 30 MiB |

The false-match rate is `(2r′ + 1) / q`. With two bits checked, v1 to v4 reach about 8.4 × 10⁻⁸ per message.

### Before UnifOMR

The first code could switch between several schemes. Fuzzy Message Detection (`fmd`), PerfOMR (`0x02`) and BFV-OMR (`0x03`) are named in leftover comments, and an old test script also lists LWEmongrass. The only recorded detail is that PerfOMR used BFV degree 4096 with three moduli and ciphertexts of about 56 KB. Their code is not in public history. UnifOMR kept the scheme byte `0x05` that it was given then until v3.

### Tag prototype

The first design called UnifOMR did not use the paper's clues. The sender attached an 8-byte BLAKE3 tag derived from the recipient's key. The wallet sent a BFV query of about 37 KB (degree 2048, two moduli), and the server compared tags homomorphically and returned one encrypted flag per block height. The wallet then fetched the matching blocks directly, which showed the server which heights had matched. Keys rotated every 5,760 blocks and could be registered ahead of time in a pool over a separate Tor circuit. Source: [`docs/UPGRADE_OMR.md`](https://github.com/nighthawk-apps/nighthawk-android-wallet/blob/b1f37cf2b999691adc5f290a55065d85208f197a/docs/UPGRADE_OMR.md).

### RLWE MVP and interim Param2

The "honest MVP" replaced the tag with an RLWE clue and kept BFV at degree 2048 so that keys stayed small. It checked one bit, so about 1 in 128 unrelated messages matched. Clues of several kilobytes needed a new envelope, `O2`, to travel beside a transaction.

The move to the paper's Param2 set first sampled errors uniformly across the whole `[-84, 84]` bound. That added so much noise that the match radius had to be 32,768. Source: [`docs/unifomr_mvp_archive.md`](https://github.com/nighthawk-apps/darkfi-lightwalletd/blob/41a6913ddd0dbf1ad0711230261c1ff3334ab111/docs/unifomr_mvp_archive.md).

### v1: Param2 with block retrieval

v1 used discrete Gaussian errors and the paper's radius of 149. A measurement on 22 July found all 4,096 matching messages and no false matches in 32,768. The same code was copied into lightwalletd and into the Android and iOS FFI trees.

- **Detection.** One slot per block height, with a separate layer for each extra clue at that height. Heights with more than 64 clues first matched for everyone, then were paged. From 30 August each message had its own slot, up to 262,144 per window.
- **Keys.** The wallet uploaded its detection key with each query. The first documents said 38 MB. The measured size was about 120 MiB, so uploads were split into 1 MiB chunks on 4 August. Version `2.0.0` of the protocol (27 October) added a server-side pool that kept a key for 24 hours.
- **Retrieval.** SealPIR-style retrieval of whole compact blocks, one limb per request. The number of limbs followed the size of the result. Until 20 October the limbs were too wide for the plaintext modulus.
- **Directory.** The sender asked for one recipient's key, so the server saw whom it was looking up. Unknown recipients got a decoy key. From 16 August the server signed every answer.
- **Default.** UnifOMR was the default in July. On 7 August the apps turned on a trial-decryption fallback, and on 30 August strict UnifOMR became the default again. On 5 November (wallets 3.01.00, lightwalletd 0.3.2) trial decryption became the default and UnifOMR an opt-in experiment.

### v2: shared crate and compact encoding

The clue parameters stayed the same and the encoding was rebuilt in this crate, which the server and all wallets now share.

- Clues pack their coefficients, which cut them from 16,392 to 2,573 bytes.
- The detector uses a single 60-bit modulus and a seeded detection key in NTT form, about a quarter of the v1 size.
- A digest is switched down to `q` and takes 40 KiB per 4,096 messages.
- `FetchPirBatchStream` returned a whole block fetch in two requests. It still fetched blocks by height, and the response length still depended on the result.
- The directory kept decoys signed by the server. Later v2 releases pinned that signing key on first use and stopped falling back to plain downloads in strict mode.

### v3: fixed-shape retrieval and signed buckets

v3 kept the v2 cryptography and wire name and changed what the server can observe.

- Retrieval works on single messages. Every window gets one request and a response of exactly 568 limbs, even when nothing matched, so the server cannot tell whether a payment arrived. A window holds at most 32,768 messages.
- The second round is bound to the last block hash of the first, so a chain reorganization in between aborts it.
- A lookup returns one of 256 buckets. Each entry carries the recipient's own signature, so the server cannot substitute a key. Decoys and the server's signing key are gone.
- Strict mode never falls back to trial decryption. The unpooled digest call was removed.

The cost was bandwidth: about 18.6 MB per 4,096 messages.

### v4: compact retrieval

v4 keeps the clue and detector parameters. Clues, keys and digests have new version bytes and key derivations, so nothing from v3 is accepted.

- **Retrieval.** The wallet uploads an evaluation key once per session. Messages are packed seven to a plaintext and copied into 4 of 24 buckets. Each window takes one request and 24 response ciphertexts, 885,504 bytes, about a twentieth of v3.
- **Match cap.** One window returns at most 20 messages, where v3 had no cap.
- **Windows.** The server publishes message counts for every 1,024 blocks. All wallets derive the same windows from them and read quiet ranges by trial decryption.
- **Slot heights** are one count per block instead of one height per message.
- **Directory.** Senders download the whole directory, at most 512 entries, instead of one of 256 buckets.
