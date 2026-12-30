# blackhawk-chat-frames

Pure-Rust wire format for the wallet frames that Nighthawk clients exchange in
encrypted Double Ratchet chats (`NHDR1:` + `NHMSG1:`/`NHACK1:`):

- `NHCLUE1:` carries a recipient-signed UnifOMR v4 clue key across nine frames.
- `NHPAY1:` tells a recipient which payment coin to watch for during normal sync.

It has no DarkFi dependency, `#![forbid(unsafe_code)]`, MIT license, and MSRV
`1.88`, so Moonshine can share the exact same bytes without linking `blackhawk`.
Signature verification of clue keys and Poseidon coin computation of notices
stay in each client with its own DarkFi dependency; until verified there, both
frames are untrusted claims.

DarkFi payments are not post-quantum, whether discovered by trial decryption,
UnifOMR v4, or a payment notice.

## Limits

- `MAX_FRAME_LEN`: `480` bytes (DarkIRC allows 512 bytes; `NHMSG1:<16-hex>:` uses 24).
- `frame_kind` classifies trimmed prefixes (`NHCLUE1:`, `NHPAY1:`). Clients never
  render wallet frames as plain chat text and never let users send them.
- `NETWORK_MAINNET = 0x00`, `NETWORK_TESTNET = 0x01`.

## `NHCLUE1:` clue-key bundle

Raw bundle (`CLUE_KEY_BUNDLE_LEN = 2,702` bytes, big-endian absent — integers are
little-endian):

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | `version = 0x04` |
| 1 | 1 | `network` (`0x00` mainnet, `0x01` testnet) |
| 2 | 32 | `payment_pubkey` |
| 34 | 8 | `key_version` (`u64` LE; callers require `>= 1`) |
| 42 | 2,596 | `clue_public_key` (`CLUE_PK_WIRE_LEN`) |
| 2,638 | 64 | `ownership_proof` (`OWNERSHIP_PROOF_LEN`, DarkFi Schnorr signature) |

The signature covers `blackhawk_unifomr::clue_pk_ownership_message` (the exact
same domain and fields used by the clue-key directory).

Encoding splits unpadded base64url (`3,603` chars) into `CLUE_KEY_FRAMES = 9`
frames of at most `CLUE_KEY_FRAME_CHARS = 401` payload chars:

```text
NHCLUE1:<tid_16hex>:<index_0_8>/9:<b64url_slice>
```

- `tid`: first 8 bytes of `blake3(raw_bundle)` as 16 lowercase hex chars.
- Frame lengths: eight frames of `430` bytes and one final frame of `424` bytes.
- Reassembly bounds (`ClueKeyAssembler`): `MAX_TRANSFERS_PER_PEER = 4`,
  `MAX_TRANSFERS = 16`, `TRANSFER_TTL_SECS = 600` (10 minutes). A clock that moves
  backward drops transfers whose start time is ahead of `now`. Conflicting slices
  for the same `(peer, tid, index)` immediately end the transfer with
  `FrameError::Mismatch`.

## `NHPAY1:` payment notice

Raw payload (`NOTICE_LEN = 142` bytes, unpadded base64url `190` chars, frame
`197` bytes):

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 1 | `version = 0x01` |
| 1 | 1 | `network` (`0x00` mainnet, `0x01` testnet) |
| 2 | 32 | `tx_hash` (unverified sender claim) |
| 34 | 4 | `hint_height` (`u32` LE, unverified sender claim) |
| 38 | 32 | `recipient` (payment public key) |
| 70 | 8 | `value` (`u64` LE, atomic units; must be `> 0`) |
| 78 | 32 | `token_id` |
| 110 | 32 | `coin_blind` |

Frame syntax:

```text
NHPAY1:<190_b64url_chars>
```

Fields intentionally omitted:

- `coin`: recomputed locally from `CoinAttributes::to_coin()` with
  `spend_hook = FuncId::none()` and `user_data = 0`.
- `output_index`, `spend_hook`, `user_data`: not needed for plain spendable
  wallet payments.
- `value_blind`, `token_blind`: not covered by `CoinAttributes::to_coin()`, and
  not read when spending in DarkFi (`TransferCallBuilder`, `FeeCallBuilder`, and
  `BurnCallBuilder` generate fresh random blinds).

`tx_hash` and `hint_height` are not covered by the coin commitment, so clients
must never present them as verified.
