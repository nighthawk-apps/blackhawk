# UnifOMR v2 wire

Source of truth: `src/params.rs`. This file is the integrator's copy of those constants. One scheme is implemented.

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
| `MAX_OMR_MESSAGES` | 262144 |

Domain separation (current bytes, do not fork a second string):

| Constant | Bytes |
|---|---|
| `UNIFOMR_CLUE_DOMAIN` | `DarkFi-UnifOMR-ClueKey-v1` |
| `UNIFOMR_DET_DOMAIN` | `DarkFi-UnifOMR-DetKey-v1` |
| `UNIFOMR_CLUE_DIR_DECOY` | `DarkFi-UnifOMR-DirDecoy-v1` |

The `-v1` suffix is the KDF label for this implementation. It is not PerfOMR, BFV-OMR, or a previous UnifOMR parameter set.

A detection key is a seeded raw-NTT BFV secret of about 30 MiB. Digests are about 40 KiB. Budget that on the client before calling the detector.

Nighthawk chat and mesh (`NHDR1:`, mesh magic `0x4E 0x48`) are not part of this format.
