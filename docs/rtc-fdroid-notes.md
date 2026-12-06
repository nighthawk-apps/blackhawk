# Nighthawk 1:1 Encrypted Calls — F-Droid & Source-Reproducible RTC Notes

This document records the architecture and F-Droid build constraints for Nighthawk's 1:1 encrypted audio + video calling stack (`crates/blackhawk-rtc` + isolated UniFFI wrapper `crates/blackhawk-rtc-ffi`).

## Core Principles

- **Wallet FFI isolation:** `crates/blackhawk` (`blackhawk.udl` / `libblackhawk`) stays strictly lean for wallet sync, UnifOMR, and DarkIRC signaling. All live WebRTC, DTLS-SRTP, ICE/TURN, and Opus codec APIs live in `crates/blackhawk-rtc` and its separate UniFFI cdylib/staticlib `crates/blackhawk-rtc-ffi` (`libblackhawk_rtc.so` on Android, `BlackhawkRtc.xcframework` on iOS).
- **Source-reproducible builds only:** Zero proprietary or prebuilt WebRTC `.so`, `.aar`, or `.xcframework` blobs (no Google `libwebrtc` binary artifacts).
- **No Google STUN:** `RtcCallConfig::validate()` rejects Google STUN/TURN hosts (such as `stun.l.google.com` and any `*.google.com` / `*.googleusercontent.com` host) under all ICE policies.
- **Privacy-first ICE default:** `RtcIcePolicy::TurnRelayOnly` is the default policy. Media packets route through configured Coturn relays rather than exposing peer IP addresses directly. Direct P2P ICE (`RtcIcePolicy::AllowDirectWithWarning`) is strictly opt-in behind an explicit warning and honors `disableDirectConnection`.

## Media & Transport Stack

| Layer | Rust / Shared | Android | iOS |
|---|---|---|---|
| ICE / DTLS-SRTP / SCTP | `str0m` (`rust-crypto`, Direct API) | via `blackhawk_rtc` UniFFI (`libblackhawk_rtc.so`) | via `BlackhawkRtc` XCFramework |
| Audio codec | `opus-pure` (pure-Rust RFC 6716 Opus, BSD-3-Clause; or Xiph `libopus` C source build if native `opus-sys`+`cc` is swapped in) | `AudioRecord` / `AudioTrack` (`VOICE_COMMUNICATION`, 48 kHz mono 20 ms) + `AcousticEchoCanceler` | `AVAudioEngine` (`.voiceChat`, 48 kHz mono) |
| Video codec & RTP | RFC 6184 H.264 Annex-B RTP packetizer/depacketizer in `blackhawk-rtc` | CameraX + `MediaCodec` (`video/avc`) | `AVCaptureSession` + `VideoToolbox` (`VTCompressionSession` / `VTDecompressionSession`) |
| Call UI | — | `CallStatusBanner` + `CallVideoStrip` (theme-aware) | SwiftUI call banner + Contact Info sheet |

## Opus & F-Droid Source Build Notes

- **Pure-Rust Opus (`opus-pure`):** Compiles directly via Cargo from crates.io Rust sources with zero external C toolchain dependencies, deterministic across NDK/Xcode/F-Droid builders.
- **Alternative Xiph C `libopus` (`opus` / `libopus_sys` + `cc`):** If a future build enables C `libopus` for SIMD/FEC parity, F-Droid builds must compile upstream Xiph `opus` C sources via `cc` (`FDROID_BUILD=1` with `-ffile-prefix-map` / `-fdebug-prefix-map` and pinned NDK `30.0.16248370`) rather than linking prebuilt `.a`/`.so` artifacts.
- **Android 16 KB page alignment & deterministic flags:** `scripts/build-android-rtc.sh` mirrors `scripts/build-android.sh` (`-C link-arg=-Wl,-z,max-page-size=16384`, NDK `30.0.16248370`, `--remap-path-prefix` under `FDROID_BUILD=1`).

## Signaling & Identity Binding

- **Transport:** Compact binary/ASCII payloads prefixed with `NHCALL1:` (`MAX_OFFER_TLV_BYTES = 512`) carried inside DarkIRC `NHDR1` end-to-end encrypted DMs over the user's configured Nym / Tor / Direct DarkIRC path.
- **Control channel:** Mid-call control messages (mute, camera toggle, keyframe requests) in `blackhawk-rtc::ControlMessage`.
- **Authentication:** Call-signaling DTLS fingerprints (64-char SHA-256 hex from `CallEngine::local_dtls_fingerprint_hex()`) are exchanged in `NHCALL1:O` / `NHCALL1:A` and verified via 6-digit Short Authentication String (SAS) (`derive_call_sas`).
- **Capabilities:** Contact cards advertise `rtc-audio` and `rtc-video` alongside `dm` and `dr`.
