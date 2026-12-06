# blackhawk-rtc

MIT-licensed, source-reproducible 1:1 encrypted audio + video WebRTC core for Nighthawk.

It depends only on crates.io pure-Rust / source-built crates (`str0m`, `opus-pure`, `sha2`, `rand`, `thiserror`) and does **not** link DarkFi, wallet state, or proprietary `libwebrtc` binary blobs.

## Isolation Layout

- **`crates/blackhawk-rtc`** — Pure-Rust signaling (`NHCALL1:` O/A/R/H/X + `C` ICE trickle), ICE/TURN privacy policy (`TurnRelayOnly` default, Google STUN/TURN rejection), RFC 5766 TURN UDP client, RFC 6184 H.264 RTP packetizer/depacketizer, `opus-pure` 48 kHz mono Opus codec, and `str0m` DTLS-SRTP `LiveCallSession`.
- **`crates/blackhawk-rtc-ffi`** — Standalone UniFFI `cdylib` / `staticlib` (`libblackhawk_rtc.so` for Android under `com.nighthawkapps.lib.uniffi.blackhawk_rtc`, `BlackhawkRtc.xcframework` for iOS) exposing `CallEngine` without bloating `crates/blackhawk` (`blackhawk.udl` / `libblackhawk`).

```bash
cargo test -p blackhawk-rtc
cargo test -p blackhawk-rtc-ffi
cargo clippy -p blackhawk-rtc -p blackhawk-rtc-ffi --all-targets -- -D warnings
```
