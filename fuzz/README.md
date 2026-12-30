# blackhawk fuzz targets

libFuzzer targets for the parsers in `blackhawk`, `blackhawk-pq` and
`blackhawk-rtc` that take untrusted input. UnifOMR and scan targets are in
[`fuzz-crypto/`](../fuzz-crypto/README.md). Run them with `scripts/fuzz.sh` (no
`cargo fuzz` or nightly needed):

```sh
scripts/fuzz.sh                    # list targets
scripts/fuzz.sh nhdr_decrypt 600   # one target for 10 minutes
scripts/fuzz.sh main 300           # every target here, 5 minutes each
scripts/fuzz.sh all 300            # every target in both workspaces
```

| Target | Input | Who controls it |
|---|---|---|
| `audio_playout` | Opus packets and their sequence numbers | the call peer |
| `call_signal` | `NHCALL2:` offer, answer, candidate and control frames | any DarkIRC contact |
| `chat_clue_and_notice` | `NHCLUE1:` bundles, `NHPAY1:` notices, and `nhTxEnv1` envelopes | any Double Ratchet contact or local envelope caller |
| `contact_card` | contact cards and `nhid1…` strings | anyone who hands you a QR code or link |
| `nhdr_decrypt` | `NHDR1:` Double Ratchet frames: header, counters, padding | a contact (inside the outer saltbox) |
| `turn_handle_packet` | TURN responses and Data indications | the TURN server, or anyone spoofing it |

Inputs are capped at 4 KiB, except `chat_clue_and_notice` (8 KiB) and `turn_handle_packet` (256 KiB);
`FUZZ_MAX_LEN` overrides the cap. The TURN and audio targets reach crate-private code through
`blackhawk-rtc`'s `fuzzing` feature; `chat_clue_and_notice` reaches coin, envelope, and Schnorr
checks through `blackhawk`'s `fuzzing` feature.

`seeds/<target>/` holds committed valid and broken inputs where present.
Crashes land in `fuzz/artifacts/<target>/`; replay one with
`fuzz/target/<triple>/release/<target> <file>`. Corpora in `fuzz/corpus/` are
not committed. The crate has its own workspace and lockfile, with the same
`[patch.crates-io]` as the main workspace, so the code under test is the code
that ships.
