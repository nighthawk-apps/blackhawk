# UnifOMR v3 wire

Source of truth: [`src/params.rs`](src/params.rs). This file is the integrator's copy of those constants. One scheme is implemented.

"UnifOMR v3" is the protocol described here, which came with light-wallet proto `3.0.0`: a recipient-signed, bucketed clue-key directory and fixed-shape message PIR. The clue cryptography did not change with it, so the scheme name on the wire is still `unifomr-v2`. Do not rename that string.

| Field | Value | Meaning |
|---|---|---|
| `SCHEME_UNIFOMR` | `0x05` | Only accepted scheme byte |
| `UNIFOMR_SCHEME_NAME` | `unifomr-v2` | `OmrCapabilities.scheme` and `UnifOmrDetector::scheme` |
| `CLUE_VERSION` | `0x02` | Clue and clue-public-key header |
| `DET_KEY_VERSION` | `0x03` | Seeded raw-NTT coefficient BFV detection key |
| `DIGEST_FORMAT_VERSION` | `0x02` | Compact digest, mod-switched to `q` |
| `OMR_KEY_VERSION` (wallet crate) | `0x02` | Detection-key RPC wrapper: version, network, scheme, epoch, material |

Param2 (ePrint 2026/910):

| Parameter | Value |
|---|---|
| `CLUE_N` | 1024 |
| `CLUE_Q` | 1032193 |
| `CLUE_H` | 80 |
| `CLUE_ELL` | 2 |
| `CLUE_ERROR_BOUND` | 84 |
| `CLUE_ERROR_SIGMA` | 0.5 |
| `R_PRIME` | 149 |
| `BFV_DEGREE` | 4096 |
| `BFV_SK_HAMMING_WEIGHT` | 128 |
| Detector moduli | `[60]` |
| Batch PIR moduli | `[32, 28]` |
| `UNIFOMR_MAX_CLUE_SIZE` | 4096 bytes (v2 clue is 2573 bytes) |
| `MAX_PIR_STRIPES` | 8 |
| `MAX_OMR_MESSAGES` | 32768 (`MAX_PIR_STRIPES × BFV_DEGREE`) |

Domain separation (current bytes, do not fork a second string):

| Constant | Bytes |
|---|---|
| `UNIFOMR_CLUE_DOMAIN` | `DarkFi-UnifOMR-ClueKey-v1` |
| `UNIFOMR_DET_DOMAIN` | `DarkFi-UnifOMR-DetKey-v1` |
| `UNIFOMR_CLUE_BUCKET_DOMAIN` | `DarkFi-UnifOMR-ClueBucket-v1` |
| `CLUE_PK_OWNERSHIP_DOMAIN` | `DarkFi-UnifOMR-CluePK` |

The `-v1` suffix is the KDF label for this implementation. It is not PerfOMR, BFV-OMR, or a previous UnifOMR parameter set.

A detection key is a seeded raw-NTT BFV secret of about 30 MiB. Digests are about 40 KiB. Budget that on the client before calling the detector.

## Clue-key directory

A registration is `(payment_pubkey, clue_public_key, key_version, ownership_proof)`, where the proof is the recipient's Schnorr signature by the payment key over `CLUE_PK_OWNERSHIP_DOMAIN || network || key_version (u64 LE) || payment_pubkey || clue_public_key`. Lightwalletd returns the proof unchanged, and a sender verifies it against the payment key, so the server cannot substitute a key. There are no decoys: an unregistered key is absent, and the sender sends without a clue.

Lookups are by bucket: `clue_key_bucket(pk)` is the top `CLUE_BUCKET_BITS` (8) bits of `blake3(UNIFOMR_CLUE_BUCKET_DOMAIN || pk)` read big-endian, and `GetClueKeyBucket` returns every registration in that bucket (at most `MAX_CLUE_BUCKET_ENTRIES`, 1024). The server learns the bucket, not the recipient. A client refuses the whole bucket if it has more entries, an entry from another bucket, a payment key listed twice, `key_version` 0, or a clue public key that is not `CLUE_PK_WIRE_LEN` bytes. The directory RPCs do not run over Bluetooth mesh.

## Round 2: message PIR

The PIR database is the digest window's messages in slot order (height ascending, then output order), one `PirMessage` per clue-carrying output:

`height u32 LE || block_hash 32 || prev_hash 32 || tx_hash 32 || output_index u32 LE || func_code u8 || coin 32 || note_len u16 LE || encrypted_note || meta_len u16 LE || omr_metadata_enc`

with `encrypted_note ≤ MAX_PIR_NOTE_BYTES` (544), `omr_metadata_enc ≤ MAX_PIR_METADATA_BYTES` (448) and `output_index ≤ MAX_PIR_OUTPUT_INDEX` (4096); an oversized entry is stored empty (length 0). A decoder rejects truncated entries, trailing bytes and any field past its bound. Each entry is length-prefixed and split into 2-byte limbs. Every request selects slots with one BFV ciphertext per stripe of `BFV_DEGREE` messages and receives exactly `PIR_MESSAGE_LIMBS` (568) limbs, so the request and response sizes do not depend on what matched. A client that matched nothing sends an all-zero selection. Each response ciphertext is at most `MAX_PIR_RESPONSE_CIPHERTEXT_BYTES` (48 KiB), one per query stripe per limb.

Both rounds are bound to one chain: `OmrDigestResponse.window_end_hash` is the hash of the block at the digest window's end height, and the client sends it back as `PirMessagesRequest.expected_end_hash`. The server answers `ABORTED` when that block's hash has changed (a reorg between the rounds), and the client starts the window again from Round 1. When a wallet queries with several detection keys, every digest must carry the same `slot_heights`, `complete` and `window_end_hash`, or the client refuses the window.

Nighthawk chat and mesh (`NHDR1:`, mesh magic `0x4E 0x48`) are not part of this format.
