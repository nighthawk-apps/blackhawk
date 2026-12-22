# blackhawk-rtc API guide

How to place and receive encrypted 1:1 calls with `blackhawk-rtc` from Rust,
Kotlin or Swift, using DarkIRC for signaling and Nighthawk identities (`nhid1…`)
to know who you are talking to.

This guide covers the API as it exists today: you wire the call engine to
DarkIRC yourself. [`comm-sdk-plan.md`](comm-sdk-plan.md) describes the planned
`Communicator` API that will do that wiring for you.

> **Experimental.** The `NHCALL2` wire format and the FFI may still change.

## Contents

1. [Pieces and where they live](#1-pieces-and-where-they-live)
2. [Identity: derive an `nhid1…`](#2-identity-derive-an-nhid1)
3. [Exchange contact cards](#3-exchange-contact-cards)
4. [Start DarkIRC and register the contact](#4-start-darkirc-and-register-the-contact)
5. [Create a `CallEngine`](#5-create-a-callengine)
6. [Place a call](#6-place-a-call)
7. [Receive a call](#7-receive-a-call)
8. [Run the media loop](#8-run-the-media-loop)
9. [Verify the call (SAS)](#9-verify-the-call-sas)
10. [End a call](#10-end-a-call)
11. [Reference](#11-reference)

## 1. Pieces and where they live

| Need | Library | Calls |
|---|---|---|
| Identity and contact cards | `libblackhawk` (`crates/blackhawk`) | `nhid_root_from_wallet_mnemonic`, `derive_nh_identity`, `format_contact_card`, `parse_contact_card`, `safety_number_for_nhids` |
| Encrypted P2P messaging | `libblackhawk`, feature `darkirc` | `start_darkirc`, `register_dm_contact`, `send_chat_message`, `DarkircEventCallback` |
| Calls | `libblackhawk_rtc` (`crates/blackhawk-rtc-ffi`) | `CallEngine` |

The two libraries are separate on purpose. `libblackhawk_rtc` has no network
code except its own media socket and does not know about DarkIRC, so your app
carries strings between the two:

```text
DarkIRC DM in  --on_message-->  your app  --apply_signal-->  CallEngine
CallEngine  --poll().outgoing_signals-->  your app  --send_chat_message-->  DarkIRC DM out
```

Rust users can depend on the crates directly. Kotlin and Swift users load the
UniFFI bindings (`com.nighthawkapps.lib.uniffi.blackhawk`,
`com.nighthawkapps.lib.uniffi.blackhawk_rtc`, or the `blackhawk` and
`BlackhawkRtc` Swift modules). The examples below are Kotlin; the Swift API has
the same names in lowerCamelCase.

## 2. Identity: derive an `nhid1…`

An identity is a 32-byte `nhid_root`. Everything else is derived from it:

- `nhid1…`: a bech32m-encoded Ed25519 public key. This is the stable ID people
  save and compare.
- A per-epoch X25519 DM keypair (`dm_secret_b58`, `dm_public_b58`) used to
  encrypt DarkIRC DMs. Bumping `dm_epoch` rotates it without changing the ID.
- `persona_index` gives several unlinkable IDs from one root.

```kotlin
// From a 22-word DarkFi wallet seed (Nighthawk's own path):
val root = nhidRootFromWalletMnemonic(words)          // 32 bytes
val me = deriveNhIdentity(root, personaIndex = 0u, dmEpoch = 0uL)
println(me.nhid)                                       // nhid1…
```

The root is domain-separated from spend keys, so publishing an `nhid1…` never
reveals the seed, an address or a balance.

**Apps without a DarkFi wallet** can use any 32 uniformly random bytes from
the OS CSPRNG as `nhid_root`, stored in the platform keystore. Keep it secret:
whoever holds it can impersonate the identity and read its DMs. A dedicated
`nhid_root_generate()` / BIP-39 export is part of the SDK plan.

## 3. Exchange contact cards

A contact card is a signed bundle: `nhid1…`, the current DM public key and
epoch, an ML-KEM-768 public key (`q`, for post-quantum DMs), an optional
nickname, capabilities and a timestamp. Share it as a URI (QR code, link,
paste) or as JSON. With `q` the URI is about 1.8 KB, which still fits a QR code.

```kotlin
val card = formatContactCard(
    root, personaIndex = 0u, dmEpoch = 0uL,
    nick = "alice",
    capabilities = listOf("dm", "dr", "pq", "rtc-audio", "rtc-video"),
    timestampUnix = nowUnixS(),
)
shareAsQr(card.uri)

val peer = parseContactCard(scannedText)
require(peer.signatureVerified) { "unsigned or tampered card" }
val canCall = "rtc-audio" in peer.capabilities
```

Only trust cards with `signatureVerified == true`. Older import formats
(`nighthawk://contact?…`, `!darkfi-dm-pubkey:`) parse but are not signed.

After the first exchange, show both people the safety number and have them
compare it in person or over a channel they already trust:

```kotlin
val safety = safetyNumberForNhids(me.nhid, peer.nhid!!)
```

## 4. Start DarkIRC and register the contact

```kotlin
startDarkirc(
    datastorePath = filesDir.resolve("darkirc").path,
    transport = DarkircTransport.TOR,   // DIRECT, TOR or NYM
    socksPort = 9050u,                  // ignored for DIRECT
    callback = object : DarkircEventCallback {
        override fun onMessage(
            eventId: String, channel: String, nick: String,
            message: String, timestamp: ULong, isOutgoing: Boolean,
        ) = router.onDm(channel, message, isOutgoing)

        // The contact has the DM `sendChatMessage` returned this id for.
        override fun onDelivered(channel: String, messageId: String) =
            outbox.remove(messageId)
    },
)

registerDmContact(
    nick = peerLabel,                       // your local name for this contact
    mySecret = bs58Decode(me.dmSecretB58),
    theirPublic = bs58Decode(peer.dmPublicB58!!),
    theirPqPublic = peer.pqPublicB64?.let(::base64UrlDecode),  // null: stock DarkIRC contact
)
```

- A DM is a message on the "channel" named after the registered contact.
  `send_chat_message(channel = peerLabel, nick = myNick, message)` encrypts to
  that contact. Sending to an unregistered name fails instead of leaking
  plaintext.
- With the card's ML-KEM key, DMs use the post-quantum `NHDR1` Double Ratchet
  (ML-KEM-768 + X25519, forward secrecy, padded to one size, delivery
  acknowledgements). Without it (a stock DarkIRC contact) DMs are plain
  DarkIRC saltbox, so chatting with the DarkFi app works.
- `send_chat_message` returns a delivery id for ratchet DMs. Keep the message
  until `onDelivered` reports that id; resend with `resend_chat_message` on the
  `dm_retry_delay_secs` schedule.
- `send_chat_message` fails until the DAG has synced. Watch
  `darkirc_connection_phase()` for `connected`.
- DarkIRC privmsgs are capped at 512 bytes per field. Every `NHCALL2` frame
  fits.

## 5. Create a `CallEngine`

```kotlin
val engine = CallEngine(                     // resolves the TURN host: not on the UI thread
    RtcEngineConfig(
        icePolicy = RtcEngineIcePolicy.TURN_RELAY_ONLY,
        iceServers = listOf("turns:turn.example.org:5349"),
        disableDirectConnection = true,
        turnCredentials = RtcTurnCredentials(user, password),
        relaySocksPort = null,
    ),
)
```

| Field | Meaning |
|---|---|
| `ice_policy` | `TurnRelayOnly` (default, hides your IP) or `AllowDirectWithWarning` (peer learns your IP). |
| `ice_servers` | `turn:`, `turns:`, `stun:`, `stuns:` URIs. Google hosts are rejected. STUN is rejected under relay-only. |
| `disable_direct_connection` | Forces relay-only even with `AllowDirectWithWarning`. Wire it to your app's "never connect directly" setting. |
| `turn_credentials` | Long-term credentials for the TURN server. Required for relay-only calls. |
| `relay_socks_port` | Optional. The local Tor (Arti) or Nym SOCKS5 port: TURN then runs over TLS through that proxy, so the relay never sees the device's IP. Needs relay-only and a `turns:` server. Adds latency. |
| `relay_socks_username`, `relay_socks_password` | The proxy's credentials. Blackhawk's own Tor and Nym proxies require them (`current_socks_auth()`). |

Construction fails with `ConfigError` for a bad URI, a policy violation, or a
relay-only call without a usable TURN server. An engine handles one call and
cannot be reused. It runs its own network thread, and releasing it hangs up.

## 6. Place a call

```kotlin
val callId = randomHex(8)                    // 16 lowercase hex chars, from a CSPRNG
engine.startOutgoing(callId, video = false)
```

Then read `poll` (section 8). It hands you the offer (`NHCALL2:O|…`) and the
ICE candidates (`NHCALL2:C|…`). Send them to the peer in that order. Ringing
(`R`), the answer (`A`) and the peer's candidates arrive as DMs; pass them to
`apply_signal`.

## 7. Receive a call

Route every incoming DM that starts with `NHCALL2:` to the engine of that call.
Never show a call frame as chat text, whatever its version: candidates contain
IP addresses.

```kotlin
val anyCallFrame = Regex("^\\s*NHCALL\\d+:")

fun onDm(channel: String, message: String, isOutgoing: Boolean) {
    if (!anyCallFrame.containsMatchIn(message)) return showChat(channel, message)
    if (isOutgoing || !message.startsWith("NHCALL2:")) return
    val (kind, callId) = message.removePrefix("NHCALL2:").split("|")
    if (kind == "O" && callId !in endedCalls && engine == null) engine = CallEngine(config)
    engine?.applySignal(message)                 // throws for a malformed or expired frame
    if (engine?.poll()?.state == RtcEngineCallState.RINGING) showIncomingCall(channel)
}

// When the user accepts:
engine.acceptIncoming(video = false)
```

To decline, call `end()` and send the frame it returns (`NHCALL2:X`).

**Ordering:** DarkIRC delivers events in DAG order, not send order, so a
candidate can arrive before its offer. Hold a few and pass them on after the
offer.

**Replay:** DarkIRC can deliver an old frame again. Frames expire, and your app
should remember the IDs of ended calls so that a repeated offer does not ring.

## 8. Move the media

The engine's thread reads the socket, runs ICE, DTLS, SRTP and TURN, and paces
video. Your app only reads the status and moves audio and video, each from
whatever thread suits it:

```kotlin
// About every 100 ms:
val s = engine.poll()
s.outgoingSignals.forEach { sendChatMessage(channel, myNick, it) }
if (s.state == RtcEngineCallState.ENDED) return callOver(s.endReason)
s.sasCode?.let(ui::showSas)
encoder.setBitrate(s.videoBitrateBps)
if (s.keyframeWanted) encoder.requestKeyframe()

// Microphone and speaker, 20 ms at a time (960 × i16 little-endian, 48 kHz mono):
engine.pushAudio(mic.read20ms())
speaker.write(engine.pullAudio() ?: return)       // null: the call is over

// Camera and screen:
engine.pushVideo(RtcVideoFrame(keyframe, timestampUs, rotation, annexB))
engine.popVideo()?.let(decoder::render)
```

- Audio frames must be exactly 1,920 bytes. Anything else fails with
  `MediaError`. `pull_audio` returns silence while nothing arrives, so the
  speaker can always play what it gets.
- Video is H.264 Annex B, one access unit per frame, with SPS and PPS on every
  keyframe. `pop_video` leaves out frames that depend on a lost one and asks
  the peer for a keyframe itself.
- `set_muted(true)` and `set_camera_on(false)` stop sending. The peer sees both
  in `peer_muted` and `peer_camera_on`.
- After a network change (Wi-Fi to cellular), call `regather_ice`. New
  candidates appear in `outgoing_signals`.

## 9. Verify the call (SAS)

An active call always has a `sas_code`, for example `"482 019"`. Show it
prominently and ask the users to read it to each other. If the codes differ, end
the call: the media is going through someone else.

The code covers the call ID, both DTLS fingerprints and a random 16-byte nonce
from each side. The offer carries only a hash of the caller's nonce, the answer
carries the callee's, and the caller reveals its own over the encrypted call.
Nobody can therefore try values until two codes match. A nonce that does not
fit its hash ends the call with `VerificationFailed`.

## 10. End a call

```kotlin
engine.end()?.let { sendChatMessage(channel, myNick, it) }  // NHCALL2:H
```

When the peer hangs up or declines, `poll` returns `state == Ended` and an
`end_reason`. Release the engine after that.

## 11. Reference

### `CallEngine`

| Method | Notes |
|---|---|
| `constructor(config)` | `ConfigError` on bad ICE config. Resolves the TURN host, so never call it on a UI thread. |
| `start_outgoing(call_id, video)` | `InvalidState` unless idle. |
| `apply_signal(wire)` | Any `NHCALL2:` frame of this call. `SignalError` for malformed or expired frames. |
| `accept_incoming(video)` | Only in `Ringing`. |
| `poll()` | `RtcCallStatus`, about every 100 ms. |
| `push_audio(pcm)`, `pull_audio()` | 20 ms of 48 kHz mono, 1,920 bytes. |
| `push_video(frame)`, `pop_video()` | H.264 Annex B. |
| `set_muted(bool)`, `set_camera_on(bool)` | |
| `regather_ice()` | After a network change. |
| `end()` | The `NHCALL2:H` or `X` frame to send, or `None`. |

`RtcCallStatus`: `state`, `end_reason`, `media_linked`, `sas_code`,
`peer_muted`, `peer_camera_on`, `keyframe_wanted`, `video_bitrate_bps` and
`outgoing_signals`.

States: `Idle → Offering → Connecting → Active → Ended` for the caller, and
`Idle → Ringing → Connecting → Active → Ended` for the callee. End reasons:
`Local`, `PeerHungUp`, `PeerRejected`, `ConnectionLost`, `VerificationFailed`.

### `NHCALL2` wire format

```text
NHCALL2:O|<call_id>|<unix_s>|<video 0|1>|<ice_ufrag>|<ice_pwd>|<dtls_fp hex>|<sha256 commitment hex>
NHCALL2:A|<call_id>|<unix_s>|<video 0|1>|<ice_ufrag>|<ice_pwd>|<dtls_fp hex>|<nonce hex>
NHCALL2:C|<call_id>|<unix_s>|<r|s|h>|<ip>|<port>
NHCALL2:<R|H|X>|<call_id>|<unix_s>

O offer · A answer · C candidate (r relay, s server-reflexive, h host)
R ringing · H hangup · X reject
```

| Frame | Valid for |
|---|---|
| `O` | 45 s |
| `A` | 30 s |
| `R`, `H`, `X`, `C` | 120 s |

All frames allow 10 s of clock skew. Under relay-only, `h` and `s` candidates
are neither sent nor accepted. `NHCALL1` frames of older apps are not accepted.

### Capability tokens

| Token | Meaning |
|---|---|
| `dm` | Accepts encrypted DarkIRC DMs |
| `dr` | Supports `NHDR1` Double Ratchet DMs |
| `pq` | The card carries an ML-KEM-768 key (`q`) for post-quantum DMs |
| `rtc-audio` | Accepts voice calls |
| `rtc-video` | Accepts video calls |

### Errors

`RtcEngineError`: `ConfigError`, `SignalError`, `InvalidState`, `MediaError`,
`TransportError`. Each carries a human-readable message without secrets.
