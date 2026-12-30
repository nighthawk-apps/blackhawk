# UnifOMR v4 wire

Source of truth: [`src/params.rs`](src/params.rs). This file is the integrator's copy. One scheme is implemented, and parsers reject every other version or scheme byte. Integers are little-endian unless noted.

| Field | Value | Meaning |
|---|---|---|
| `SCHEME_UNIFOMR_V4` | `0x06` | Only accepted scheme byte |
| `UNIFOMR_SCHEME_NAME` | `unifomr-v4` | `OmrCapabilities.scheme` and `UnifOmrDetector::scheme` |
| `CLUE_VERSION` | `0x04` | First byte of clues and clue public keys |
| `DET_KEY_VERSION` | `0x04` | First byte of detection keys |
| `DIGEST_FORMAT_VERSION` | `0x04` | First byte of digests |
| `PIR_EVAL_KEY_VERSION` | `0x04` | First byte of evaluation keys |

Domain separation:

| Constant or use | Bytes |
|---|---|
| `UNIFOMR_CLUE_DOMAIN` | `DarkFi-UnifOMR-v4-ClueKey` |
| `UNIFOMR_DET_DOMAIN` | `DarkFi-UnifOMR-v4-DetKey` |
| `UNIFOMR_PIR_DOMAIN` | `DarkFi-UnifOMR-v4-PirKey` |
| `UNIFOMR_PBC_DOMAIN` | `DarkFi-UnifOMR-v4-PBC` and a zero byte |
| `UNIFOMR_DIRECTORY_DOMAIN` | `DarkFi-UnifOMR-v4-DirectoryEpoch` |
| `CLUE_PK_OWNERSHIP_DOMAIN` | `DarkFi-UnifOMR-v4-CluePK` |
| Clue public key, `a` from its seed | `DarkFi-UnifOMR-v4-CluePK-A` |
| Clue public key per address | `DarkFi-UnifOMR-v4-CluePK-Addr` |

## Clues and detection (Round 1)

Param2 of ePrint 2026/910:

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
| Detector modulus | 1152921504606830593 (60 bits) |
| `MAX_OMR_MESSAGES` | 32768 |

| Object | Layout | Bytes |
|---|---|---|
| Clue | version, scheme, `n` u16, `a` and `b` in 20-bit coefficients, first 4 bytes of their BLAKE3 hash | 2,573 |
| Clue public key | version, scheme, `n` u16, 32-byte seed of `a`, `b` in 20-bit coefficients | 2,596 |
| Detection key | version, network, scheme, `n` u16, `D` u16, then 1,024 times a 32-byte seed and 4,096 60-bit coefficients in NTT form | 31,490,055 |
| Digest | version, chunk count u32, then 4 polynomials of 20-bit coefficients per chunk of 4,096 messages | 5 + 40,960 per chunk |

A **message** is an output with a valid clue and a `PirMessage` that fits its bounds. Messages have slots `0..N` in order of height, then output order. An output that fails either test has no slot and is not counted.

**Slot heights** tell which block each slot belongs to: `start_height u32`, then one `u16` message count for every block of the window. The length is `4 + 2 × blocks`. A client accepts only the encoding of exactly the window it asked for, with at most 32,768 messages.

## Windows

The server publishes the message count of every closed range of `RANGE_BLOCKS` = 1,024 blocks. Range `r` is heights `1024r` to `1024r + 1023`, and it is closed when its last height is at or below the tip. Four ranges starting at a multiple of four form a group. In each group:

1. Every range with at least `MIN_WINDOW_MESSAGES` = 2,560 messages is a window.
2. Then each pair of ranges `(0, 1)` and `(2, 3)` that is closed, has no window in it and reaches 2,560 together is a window.
3. Then the group is a window if it is closed, has no window in it and reaches 2,560.
4. All other ranges, and all blocks after the last closed range, are downloaded in full and trial-decrypted.

A range with more than 32,768 messages needs its per-block counts and is split: take blocks in order while the sum stays within 32,768, then start the next run. A run with 2,560 to 32,768 messages is a window. A shorter run, or a single block above 32,768, is downloaded in full.

Every window is requested whole. A wallet that starts inside one skips the messages of blocks it has already read. It rejects a window whose slot heights disagree with the published count. The choice uses public data only and never depends on matches, balances or earlier results.

## Compact retrieval (Round 2)

| Parameter | Value |
|---|---|
| `PIR_DEGREE` | 4096 |
| `PIR_PLAINTEXT_MODULUS` | 65537 |
| `PIR_MODULI` | 68719403009, 68719230977, 137438822401 (36, 36 and 37 bits) |
| Secret | uniform in {-1, 0, 1} |
| `PIR_ERROR_VARIANCE` | 10 |
| `PIR_EXPANSION_LEVEL` | 10 |
| `PIR_SLOT_BYTES` | 1170 |
| `PIR_SLOTS_PER_PLAINTEXT` | 7 |
| `PIR_BUCKETS` | 24 |
| `PIR_HASH_COUNT` | 4 |
| `PIR_MATCH_CAP` | 20 |

**Message.** `height u32 || block_hash 32 || prev_hash 32 || tx_hash 32 || output_index u32 || func_code u8 || coin 32 || note_len u16 || encrypted_note || meta_len u16 || omr_metadata_enc`, with `encrypted_note` up to 544 bytes, `omr_metadata_enc` up to 448 and `output_index` up to 4,096. A slot is `length u16 || message || zero padding`, 1,170 bytes. A plaintext holds seven slots and two zero bytes, as 4,096 little-endian 16-bit coefficients.

**Buckets.** Message `i` is stored in four distinct buckets. Read `u64` words from the BLAKE3 output stream of `UNIFOMR_PBC_DOMAIN || window_end_hash || i u32`, and run the first four steps of a Fisher-Yates shuffle of `0..24`: step `j` swaps entry `j` with entry `j + (word mod (24 - j))`. The first four entries are the buckets. Test vectors: an all-zero hash and `i = 0` give 11, 5, 13, 21; a hash of `0xAB` bytes and `i = 32767` give 17, 1, 13, 21. Each bucket lists its messages in ascending order, seven to a plaintext.

**Positions.** `M` is the number of plaintexts in the largest bucket. Plaintext `p` of bucket `b` has position `P = bM + p`. It is selected by query ciphertext `P div 1024`, at the coefficient whose index is the 10-bit reversal of `P mod 1024`. There are `ceil(24M / 1024)` query ciphertexts. A selected coefficient is `1024^-1 mod 65537` = 65473, and all others are 0. Every bucket selects exactly one position. A bucket without a match selects a random one of its `M`.

**Objects.** Keys and ciphertexts are the protobuf bytes of `fhe` 0.1.1 with its default NTT order. Each has exactly one valid length. Parsers accept fields only in `fhe`'s order, each present once, and coefficients only below their modulus.

| Object | Form | Bytes |
|---|---|---|
| Evaluation key | version, network, scheme, then the Galois keys for exponents 4097, 2049, 1025, 513, 257, 129, 65, 33, 17 and 9 in any order, ciphertext level 1, key level 0 | 1,116,931 |
| Query ciphertext | seeded, level 1 | 36,915 |
| Response ciphertext | two polynomials, level 2 | 36,896 |

A response always has 24 ciphertexts, one per bucket. The number of query ciphertexts depends only on the message count and the end hash.

**Binding.** `window_end_hash` is the hash of the window's last block. The client sends it back in Round 2, and the server answers `ABORTED` when that block has changed. The client then starts the window again from Round 1.

**Checks.** The client decrypts all 24 ciphertexts. In every selected plaintext, including random ones, it checks lengths, padding, field bounds, heights against the slot heights, block hashes against each other and `window_end_hash`, and that no coin appears twice. One failure rejects the window.

**Overflow.** The client adds matches block by block, each block completely, while there are at most 20 and they can be given distinct buckets. The first block that does not fit is the overflow height. The request still goes out once, with the same size. Only blocks below the overflow height may be credited and marked as read. The wallet stops there until the block is read by trial decryption. The server can observe that stop.

## Clue-key directory

A registration is `(payment_pubkey, clue_public_key, key_version, ownership_proof)`. The proof is the recipient's 64-byte Schnorr signature by the payment key over `CLUE_PK_OWNERSHIP_DOMAIN || network || key_version u64 || payment_pubkey || clue_public_key`. The server returns it unchanged and a sender verifies it, so the server cannot substitute a key. There are no decoys: an unregistered address is absent, and the sender sends without a clue.

Senders download the whole directory. It holds at most `MAX_DIRECTORY_ENTRIES` = 512 keys. This limit is temporary. A new address is refused with its own error when the directory is full, and updates of listed addresses still work.

- **Mode.** The published mode is 1 for a full snapshot. Clients reject any other value, including 0.
- **Order.** Entries are in strictly ascending order of `payment_pubkey`.
- **Epoch id.** BLAKE3 of `UNIFOMR_DIRECTORY_DOMAIN || network || entry count u64`, then for each entry `payment_pubkey || key_version u64 || length u64 || clue_public_key || length u64 || ownership_proof`. Clients recompute it.
- **Versions.** `key_version` starts at 1 and never goes down. A version never changes its key. Servers and wallets both enforce this.

Nighthawk chat and mesh (`NHDR1:`, mesh magic `0x4E 0x48`) are not part of this format.
