# blackhawk-rtc API guide

How to place and receive encrypted 1:1 calls with `blackhawk-rtc` from Rust,
Kotlin or Swift, using DarkIRC for signaling and Nighthawk identities (`nhid1…`)
to know who you are talking to.

This guide covers the API as it exists today: you wire the call engine to
DarkIRC yourself. [`comm-sdk-plan.md`](comm-sdk-plan.md) describes the planned
`Communicator` API that will do that wiring for you.

> **Experimental.** The `NHCALL1` wire format and the FFI may still change.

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
| Calls | `libblackhawk_rtc` (`crates/blackhawk-rtc-ffi`) | `CallEngine`, `derive_call_sas` |

The two libraries are separate on purpose. `libblackhawk_rtc` has no network
code except its own media socket and does not know about DarkIRC, so your app
carries strings between the two:

```text
DarkIRC DM in  --on_message-->  your app  --apply_signal-->  CallEngine
CallEngine     --outgoing_signals-->  your app  --send_chat_message-->  DarkIRC DM out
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
- DarkIRC privmsgs are capped at 512 bytes per field. Every `NHCALL1` frame
  fits.

## 5. Create a `CallEngine`

```kotlin
val engine = CallEngine(
    RtcEngineConfig(
        video = false,
        icePolicy = RtcEngineIcePolicy.TURN_RELAY_ONLY,
        iceServers = listOf("turns:turn.example.org:5349"),
        disableDirectConnection = true,
        turnCredentials = RtcTurnCredentials(user, password, ttlS = 3600uL),
    ),
)
```

| Field | Meaning |
|---|---|
| `video` | Default media for this engine. `start_outgoing` and `accept_incoming` can override it per call. |
| `ice_policy` | `TurnRelayOnly` (default, hides your IP) or `AllowDirectWithWarning` (peer learns your IP). |
| `ice_servers` | `turn:`, `turns:`, `stun:`, `stuns:` URIs. Google hosts are rejected. STUN is rejected under relay-only. |
| `disable_direct_connection` | Forces relay-only even with `AllowDirectWithWarning`. Wire it to your app's "never connect directly" setting. |
| `turn_credentials` | Long-term credentials for the first TURN server. Required for relay-only calls. |
| `relay_socks_port` | Optional. The local Tor (Arti) or Nym SOCKS5 port: TURN then runs over TCP/TLS through that proxy, so the relay never sees the device's IP. Needs relay-only and a `turns:` or `?transport=tcp` server; `turns:` is preferred. Adds latency. |

Construction fails with `ConfigError` for a bad URI or a policy violation.
Each engine binds one UDP socket and handles one call at a time. Create a new
engine per call.

## 6. Place a call

```kotlin
val callId = randomHex(8)                    // 16 lowercase hex chars, from a CSPRNG
val offer = engine.startOutgoing(callId, nowUnixS(), video = false)
sendChatMessage(peerLabel, myNick, offer)    // NHCALL1:O|…
```

Then start the media loop (section 8). It emits ICE candidate frames
(`NHCALL1:C|…`) that you must send the same way. Ringing (`R`) and the answer
(`A`) arrive as DMs; pass them to `apply_signal`.

## 7. Receive a call

Route every incoming DM that starts with `NHCALL1:` to the engine for that
contact. Never show these frames as chat text: candidate frames contain IP
addresses.

```kotlin
fun onDm(channel: String, message: String, isOutgoing: Boolean) {
    if (isOutgoing || !message.startsWith("NHCALL1:")) return showChat(channel, message)
    val engine = engines.getOrPut(channel) { CallEngine(config) }
    val replies = engine.applySignal(message, nowUnixS())
    replies.forEach { sendChatMessage(channel, myNick, it) }   // e.g. NHCALL1:R
    if (engine.poll(nowUnixS()).state == RtcEngineCallState.RINGING) showIncomingCall(channel)
}

// When the user accepts:
val answer = engine.acceptIncoming(nowUnixS(), acceptVideo = false)
answer?.let { sendChatMessage(channel, myNick, it) }            // NHCALL1:A|…
```

To decline, call `end()` and send the frame it returns (`NHCALL1:X`).

**Ordering:** DarkIRC delivers events in DAG order, not send order, so a
candidate can arrive before its offer. Keep one engine per contact and pass
every frame to it as soon as it arrives: an idle engine holds up to 32 early
candidates and applies the ones for the right call when the offer lands.

## 8. Run the media loop

Call `poll` every 10–20 ms on a background thread from the moment the call
starts until it ends. Each `poll` reads the UDP socket, runs ICE, DTLS, SRTP and
TURN, and returns state plus frames you must send.

```kotlin
while (active) {
    val r = engine.poll(nowUnixS())
    r.outgoingSignals.forEach { sendChatMessage(channel, myNick, it) }
    if (r.state == RtcEngineCallState.ENDED) break
    if (r.mediaLinked) {
        mic.read20ms()?.let { engine.pushPcm20ms(it, nowMs()) }       // 960 × i16, 48 kHz mono
        while (true) { val pcm = engine.popPcm20ms() ?: break; speaker.write(pcm) }
        camera.nextAccessUnit()?.let { engine.pushEncodedVideo(it) } // H.264 Annex-B
        while (true) { val f = engine.popEncodedVideo() ?: break; decoder.render(f) }
    }
    r.sasCode?.let(ui::showSas)
    delay(20)
}
```

- Audio frames must be exactly 960 samples. Anything else fails with
  `MediaError`.
- Video is H.264 Annex-B access units with a 90 kHz timestamp. Send a keyframe
  first and whenever the far end asks for one.
- `set_muted(true)` stops sending audio, and `set_video_enabled(false)` stops
  sending video. Neither ends the call.
- After a network change (Wi-Fi to cellular), call `regather_ice` and send the
  frames it returns.

## 9. Verify the call (SAS)

When both DTLS fingerprints are known, `poll` returns `sas_code`, for example
`"482 019"`. Both sides derive the same code from the call ID and both
fingerprints. Show it prominently and ask the users to read it to each other.
If the codes differ, end the call: the media is going through someone else.

You can recompute it yourself with
`derive_call_sas(call_id, local_fp_hex, remote_fp_hex)`; `poll` also returns
`remote_dtls_fp_hex`.

## 10. End a call

```kotlin
engine.end(nowUnixS())?.let { sendChatMessage(channel, myNick, it) }  // NHCALL1:H
```

When the peer hangs up or declines, the next `poll` returns
`state == Ended`. Drop the engine after that. A replayed offer for an ended
call ID is ignored.

## 11. Reference

### `CallEngine`

| Method | Returns | Notes |
|---|---|---|
| `constructor(config)` | engine | `ConfigError` on bad ICE config. Binds a UDP socket. |
| `local_dtls_fingerprint_hex()` | 64 hex chars | SHA-256 of this engine's DTLS certificate. |
| `local_ice_ufrag()` | string | |
| `start_outgoing(call_id, now, video)` | `NHCALL1:O` frame | `InvalidState` unless idle. |
| `accept_incoming(now, accept_video)` | `NHCALL1:A` frame or `None` | Only in `Ringing`. |
| `apply_signal(wire, now)` | frames to send | Accepts any `NHCALL1:` frame, including candidates. `SignalError` for malformed or expired frames. |
| `poll(now)` | `RtcPollResult` | Drive every 10–20 ms. |
| `push_pcm_20ms(samples, ts_ms)` | | 960 samples, 48 kHz mono. |
| `pop_pcm_20ms()` | samples or `None` | Decoded far-end audio. |
| `push_encoded_video(frame)` / `pop_encoded_video()` | | H.264 Annex-B. |
| `set_muted(bool)`, `set_video_enabled(bool)` | | |
| `regather_ice(now)` | frames to send | After a network change. |
| `end(now)` | `NHCALL1:H` or `X` frame, or `None` | Hang up or decline. |

`RtcPollResult`: `state`, `media_linked`, `outgoing_signals`, `sas_code`,
`remote_ufrag`, `remote_dtls_fp_hex`, `remote_candidate_count`, and
`audio_tx_frames` / `audio_rx_frames` / `video_tx_frames` / `video_rx_frames`
counters.

States: `Idle → Offering → Connecting → Active → Ended` for the caller, and
`Idle → Ringing → Connecting → Active → Ended` for the callee.

### `NHCALL1` wire format

Lifecycle frame:

```text
NHCALL1:<K>|<call_id>|<unix_s>|<video 0|1>|<ice_ufrag or ->|<dtls_fp_hex or ->
K: O offer · A answer · R ringing · H hangup · X reject
```

ICE candidate frame:

```text
NHCALL1:C|<call_id>|<unix_s>|<r|s|h>|<u|t>|<ip>|<port>|<ufrag or ->|<pwd or ->
r relay · s server-reflexive · h host;  u UDP · t TCP
```

| Frame | Valid for |
|---|---|
| `O` | 45 s |
| `A` | 30 s |
| `R`, `H`, `X`, `C` | 120 s |

All frames allow 10 s of clock skew. Under relay-only, `h` and `s` candidates
are neither sent nor accepted.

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
