# blackhawk fuzz targets

libFuzzer targets for every parser that takes untrusted input. Run them with
`scripts/fuzz.sh` (no `cargo fuzz` or nightly needed):

```sh
scripts/fuzz.sh                    # list targets
scripts/fuzz.sh nhdr_decrypt 600   # one target for 10 minutes
scripts/fuzz.sh all 300            # every target, 5 minutes each
```

| Target | Input | Who controls it |
|---|---|---|
| `call_signal` | `NHCALL1:` offer, answer, candidate and control frames | any DarkIRC contact |
| `contact_card` | contact cards and `nhid1…` strings | anyone who hands you a QR code or link |
| `nhdr_decrypt` | `NHDR1:` Double Ratchet frames: header, counters, padding | a contact (inside the outer saltbox) |
| `unifomr_clue` | UnifOMR clues on transaction outputs | anyone who publishes a transaction |
| `unifomr_detection_key` | detection keys uploaded to lightwalletd | any client of a lightwalletd detector |

Crashes land in `fuzz/artifacts/<target>/`; replay one with
`fuzz/target/<triple>/release/<target> <file>`. Corpora in `fuzz/corpus/` are
not committed. The crate has its own workspace and lockfile, with the same
`[patch.crates-io]` as the main workspace, so the code under test is the code
that ships.
