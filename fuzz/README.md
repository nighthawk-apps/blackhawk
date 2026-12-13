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
| `h264_depacketizer` | H.264 RTP payloads: single NAL, STAP-A, FU-A | the call peer |
| `nhdr_decrypt` | `NHDR1:` Double Ratchet frames: header, counters, padding | a contact (inside the outer saltbox) |
| `pir_message_decode` | Round-2 PIR entries and their length-prefixed limbs | the lightwalletd server |
| `turn_handle_packet` | TURN responses and Data indications | the TURN server, or anyone spoofing it |
| `unifomr_clue` | UnifOMR clues on transaction outputs | anyone who publishes a transaction |
| `unifomr_detection_key` | detection keys uploaded to lightwalletd | any client of a lightwalletd detector |

Inputs are capped at 4 KiB, except `unifomr_detection_key` (32 MiB, for the
30.03 MiB key), `h264_depacketizer` (4 MiB, past the 2 MiB frame cap) and
`turn_handle_packet` (256 KiB); `FUZZ_MAX_LEN` overrides the cap. The TURN and
H.264 targets reach crate-private code through `blackhawk-rtc`'s `fuzzing`
feature.

Crashes land in `fuzz/artifacts/<target>/`; replay one with
`fuzz/target/<triple>/release/<target> <file>`. Corpora in `fuzz/corpus/` are
not committed. The crate has its own workspace and lockfile, with the same
`[patch.crates-io]` as the main workspace, so the code under test is the code
that ships.
