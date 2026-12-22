# blackhawk-rtc

MIT-licensed, source-reproducible 1:1 encrypted voice and video calls for
Nighthawk and for any app that wants the same call stack.

Call setup travels as short `NHCALL2:` text frames inside end-to-end encrypted
DarkIRC direct messages. There is no call server, no account and no phone
number. Media is DTLS-SRTP between the two endpoints. By default it goes
through a TURN relay you configure, so neither peer learns the other's IP
address.

> **Status: experimental.** The wire format, FFI and defaults may still change
> before the first production release. Do not rely on it for safety-critical
> calls yet.

The crate depends only on pure-Rust or source-built crates from crates.io
(`str0m`, `opus-pure`, `sha2`, `rand`, `thiserror`). It does **not** link
DarkFi, wallet state, or prebuilt `libwebrtc` binaries, so it builds the same
way on F-Droid, Xcode and a plain `cargo build`.

- **API guide:** [`docs/blackhawk-rtc-api.md`](../../docs/blackhawk-rtc-api.md)
- **Using it without the Nighthawk app:** [`docs/comm-sdk-plan.md`](../../docs/comm-sdk-plan.md)
- **F-Droid and reproducibility notes:** [`docs/rtc-fdroid-notes.md`](../../docs/rtc-fdroid-notes.md)

## What it gives you

| Property | How |
|---|---|
| No call server | Offer, answer, ringing, hangup and ICE candidates are `NHCALL2:` frames in DarkIRC DMs. DarkIRC is a P2P event graph. |
| Signaling is private | Frames ride inside `NHDR1` Double Ratchet DMs between registered contacts. Relays see neither the content nor who is calling whom. |
| Media is end-to-end encrypted | DTLS-SRTP terminates on the two devices. The TURN relay forwards ciphertext. |
| Your IP stays hidden | `TurnRelayOnly` is the default ICE policy. Only relay candidates are sent or accepted. |
| Man-in-the-middle check | Both sides show a 6-digit safety code (SAS) over the call ID, both DTLS fingerprints and a random number from each side. The caller commits to its number before it sees the other, so a man in the middle cannot search for values that give matching codes. Users compare it out loud. |
| No Google infrastructure | Google STUN and TURN hosts are rejected under every policy. |
| Reproducible | Pure Rust: Opus via `opus-pure`, ICE/DTLS/SRTP and H.264 packetizing via `str0m`. |

## Layout

- **`crates/blackhawk-rtc`** (this crate): the signaling codec and safety code
  (`signaling`), ICE and TURN privacy policy, a TURN client over UDP or TLS
  through a SOCKS5 proxy, the Opus codec with a playout buffer (`audio`), the
  call itself (`session`), and `CallEngine`, which runs one call on its own
  network thread.
- **`crates/blackhawk-rtc-ffi`**: a standalone UniFFI `cdylib`/`staticlib`
  around `CallEngine`. It ships as
  `libblackhawk_rtc.so` (Kotlin package `com.nighthawkapps.lib.uniffi.blackhawk_rtc`)
  and `BlackhawkRtc.xcframework`. It is kept apart from the wallet library
  (`libblackhawk`), so apps that never call do not carry the WebRTC code.

Identity, contact cards and the DarkIRC DM transport live in `crates/blackhawk`
(`nhid.rs`, `darkirc_daemon`). The call engine never touches the network
except for its own media socket. Your app moves signaling strings between
`CallEngine` and DarkIRC.

## How a call works

```text
 Alice                          DarkIRC (encrypted DMs)                    Bob
   |  start_outgoing()  ---- NHCALL2:O (commitment to nonce a) ---->  apply_signal()
   |                    ---- NHCALL2:C (ICE candidates) ---------->
   |                    <--- NHCALL2:R (ringing) -------------------
   |                                                        user taps accept
   |  apply_signal()    <--- NHCALL2:A (nonce b), then C ----------  accept_incoming()
   |  <=========== ICE + DTLS-SRTP via TURN relay (not DarkIRC) ===========>  |
   |  reveals nonce a over the encrypted call; Bob checks the commitment      |
   |  both show sas_code "123 456"; users compare it                          |
   |  end()             ---- NHCALL2:H ---------------------------->  apply_signal()
```

1. **Out of band, once:** the two people exchange signed contact cards
   (`nhid1…`, DM public key, `rtc-audio` / `rtc-video` capability) and
   register each other as DarkIRC DM contacts.
2. **Caller:** `start_outgoing`, then send every string `poll` puts in
   `outgoing_signals` as a DM to the peer, in order.
3. **Callee:** pass each incoming `NHCALL2:` DM to `apply_signal`. When the
   user accepts, call `accept_incoming`. The ringing and answer frames are in
   `outgoing_signals` too.
4. **Both:** read `poll` about every 100 ms for the state and the frames to
   send. The engine's own thread moves the media: push a 20 ms microphone
   frame when you have one, pull a 20 ms speaker frame when you need one, and
   do the same for video.
5. **Verify:** show the `sas_code` that `poll` reports; an active call always
   has one. If the two codes differ, end the call: someone is in the middle. A
   forged or withheld nonce ends the call by itself (`VerificationFailed`).
6. **Hang up:** send the frame `end` returns. The peer also hears it over the
   call itself.

## Privacy model and its limits

- **TURN relay operator:** over plain UDP TURN it sees both peers' IP
  addresses, packet sizes and timing, even when DarkIRC runs over Tor or Nym,
  because neither carries UDP. It never sees decrypted media or who the peers
  are in DarkIRC. Set `relay_socks_port` to reach the relay over TCP/TLS
  through the local Tor or Nym SOCKS5 proxy: the operator then sees only the
  proxy's exit. The hostname is resolved by the proxy, and Arti gets a fresh
  circuit per call. Expect added latency, most on Nym's mixnet. Each peer
  chooses this independently.
- **`AllowDirectWithWarning`:** sends host and server-reflexive candidates,
  so the peer learns your IP address. Only offer it behind an explicit
  warning. `disable_direct_connection = true` overrides it.
- **DarkIRC:** signaling inherits DarkIRC's transport (Direct, Tor or Nym).
  Over Direct, DarkIRC peers see your IP, but not the DM content or recipient.
- **SAS:** DTLS fingerprints travel inside the encrypted DM, so a relay
  cannot swap them. The SAS protects against a compromised or impersonated
  contact, who gets one guess in a million per call. It only helps if the users
  actually compare it.
- **Replay:** frames carry a timestamp and expire (offer 45 s, answer 30 s,
  control and candidates 120 s, 10 s clock skew). An engine takes one call.
  The app has to remember the IDs of ended calls, so that a replayed offer does
  not ring again.
- **Versions:** the frame format and the safety code changed from `NHCALL1` to
  `NHCALL2` together. Apps of different versions cannot call each other. Hide
  frames of every version from chat (`signaling::is_call_frame`): candidates
  hold IP addresses.

## Media formats

| | Format |
|---|---|
| Audio in/out | 48 kHz, mono, 16-bit little-endian PCM, exactly 960 samples (20 ms) per frame |
| Audio on the wire | Opus, about 32 kb/s |
| Video in/out | H.264 Annex-B access units with a microsecond timestamp and the rotation that puts the picture upright |
| Video on the wire | H.264 over RTP (RFC 6184), bitrate from the congestion estimate in `video_bitrate_bps` |

Capture, echo cancellation, encoding to H.264 and rendering stay on the
platform (`AudioRecord`/`AVAudioEngine`, `MediaCodec`/`VideoToolbox`).

## Build and test

```bash
cargo test -p blackhawk-rtc
cargo test -p blackhawk-rtc-ffi
cargo clippy -p blackhawk-rtc -p blackhawk-rtc-ffi --all-targets -- -D warnings
scripts/build-android-rtc.sh   # libblackhawk_rtc.so + Kotlin bindings
scripts/build-ios-rtc.sh       # BlackhawkRtc.xcframework + Swift bindings
```

## License

MIT. See [`LICENSE`](../../LICENSE).
