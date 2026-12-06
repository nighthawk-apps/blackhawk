# Nighthawk 1:1 Encrypted Calls — F-Droid & Source-Reproducible RTC Notes

This document records the architecture and F-Droid build constraints for Nighthawk's 1:1 encrypted audio + video calling stack (`crates/blackhawk-rtc`, enabled via the `rtc` Cargo feature).

## Core Principles

- **Source-reproducible builds only:** Zero proprietary or prebuilt WebRTC `.so`, `.aar`, or `.xcframework` blobs (no Google `libwebrtc` binary artifacts).
- **No Google STUN:** `RtcCallConfig::validate()` rejects Google STUN/TURN hosts (such as `stun.l.google.com` and any `*.google.com` / `*.googleusercontent.com` host) under all ICE policies.
- **Privacy-first ICE default:** `RtcIcePolicy::TurnRelayOnly` is the default policy. Media packets route through Nighthawk-operated Coturn relays rather than exposing peer IP addresses directly. Direct P2P ICE (`RtcIcePolicy::AllowDirectWithWarning`) is strictly opt-in behind an explicit warning and honors `disableDirectConnection`.

## Media & Transport Stack

| Layer | Rust / Shared | Android | iOS |
|---|---|---|---|
| ICE / DTLS-SRTP / SCTP | `str0m` (pure Rust, source-built via Cargo) | via `blackhawk` UniFFI / C-ABI | via `blackhawk` XCFramework |
| Audio codec | `libopus` (compiled from source) | `AudioRecord` / `AudioTrack` + platform AEC | `AVAudioEngine` voice processing |
| Video codec & RTP | H.264 / VP8 RTP packetization in `blackhawk-rtc` | CameraX + `MediaCodec` | `AVCaptureSession` + `VideoToolbox` |
| Call UI & PiP | — | Dedicated `CallActivity` + PiP (no `FLAG_SECURE`) | SwiftUI call view + CallKit (where permitted) + PiP |

## Signaling & Identity Binding

- **Transport:** Compact binary TLV payloads prefixed with `NHCALL1:` (`MAX_OFFER_TLV_BYTES = 512` before chunking) carried inside DarkIRC `NHDR1` end-to-end encrypted DMs over the user's configured Nym / Tor / Direct DarkIRC path.
- **Control channel:** Mid-call control messages (mute, camera toggle, keyframe requests) ride over SCTP DataChannel `nh-call-ctrl`.
- **Authentication:** Call-signaling messages and DTLS fingerprints are bound to the peer's `nhid1…` Ed25519 identity key (`DOMAIN_CALL_SIG`) and verified via Short Authentication String (SAS) after DTLS connection establishment.
- **Capabilities:** Contact cards advertise `rtc-audio` and `rtc-video` alongside `dm` and `dr`.

## TURN Infrastructure & F-Droid Compliance

- **Coturn endpoints:** Dual-stack IPv4 + IPv6, supporting UDP 3478 and TLS 443 (`turn:` / `turns:` URIs). Short-lived HMAC credentials are fetched over Nym or Tor SOCKS rather than embedded statically.
- **F-Droid verification:** All Rust dependencies are pinned in `Cargo.lock` and built from source; `libopus` is built from upstream source without prebuilt binaries; hardware video coding delegates exclusively to standard OS APIs (`MediaCodec` on Android, `VideoToolbox` on iOS).
