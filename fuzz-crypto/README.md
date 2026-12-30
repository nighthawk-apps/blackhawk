# Fuzz targets without DarkFi

libFuzzer targets for `blackhawk-chat-frames`, `blackhawk-unifomr` and
`blackhawk-scan`. They link neither DarkFi nor `turso`, so they also build on
nightly with AddressSanitizer. Targets for the other crates are in
[`fuzz/`](../fuzz/README.md).

```sh
FUZZ_JOBS=4 scripts/fuzz.sh crypto 60             # every target here, 4 at a time
scripts/fuzz.sh window_plan 600                   # one target for 10 minutes
FUZZ_ASAN=1 scripts/fuzz.sh compact_pir_query 60  # nightly, AddressSanitizer
```

| Target | Input | Who controls it |
|---|---|---|
| `chat_frames` | `NHCLUE1:` and `NHPAY1:` wallet frames and bounded reassembly | any Double Ratchet contact |
| `clue_directory_decode` | entries of a directory snapshot | the lightwalletd server |
| `compact_pir_decode` | Round-2 responses, message slots and messages | the lightwalletd server |
| `compact_pir_query` | Round-2 requests | any client of a lightwalletd |
| `scan_point_decode` | ephemeral keys of notes; both scan backends must agree with `pasta_curves` | anyone who publishes a transaction |
| `unifomr_clue` | clues and clue public keys | anyone who publishes a transaction or shares a key |
| `unifomr_digest_decode` | Round-1 digests and slot heights | the lightwalletd server |
| `unifomr_session_key` | detection and evaluation keys | any client of a lightwalletd |
| `window_plan` | published message counts | the lightwalletd server |

`seeds/<target>/` holds small valid and broken inputs and is committed. Corpora and
crashes land in `corpus/` and `artifacts/`, which are not. Replay a crash with
`fuzz-crypto/target/<triple>/release/<target> <file>`.
