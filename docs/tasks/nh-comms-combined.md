# Task: Nighthawk ID, contact cards, DM inbox, and 1:1 audio+video calls

Nothing in this feature set has shipped to end users. There is no legacy “card version” or “12-word chat identity” product to maintain — implement one greenfield design.

## Product goals

1. **Nighthawk ID (`nhid1…`)** — Stable, shareable identity derived from the **22-word wallet mnemonic** (Scheme B), cryptographically separate from money spend keys.
2. **Exportable contact card** — Signed `nighthawk://card?…` + optional JSON; QR, share sheet, clipboard import; capabilities `dm`, `dr`, `rtc-audio`, `rtc-video`; **never** embed a static `drk:` address on the card (payments stay in-DM via fresh HD invoices).
3. **DM UX parity** — Under **Direct** tab: a **scrollable conversation list** (preview, time, unread) plus active thread; DM header with **phone** (audio) and **video** icons on the trailing edge.
4. **1:1 encrypted calls (audio + video together)** — Android ↔ iOS; signaling over **DarkIRC NHDR1 DMs**; media **DTLS-SRTP** (Opus + H.264/VP8); privacy-first **TURN relay default**; F-Droid **source-reproducible** stack (`str0m` + `libopus` in `blackhawk`, OS hardware video codecs).

## Non-goals

- Group calls / SFU
- Interactive media over Nym mixnet or Tor TCP
- Google STUN / proprietary WebRTC prebuilt `.so` blobs
- Changes inside `third_party/darkfi` wire formats
- PushKit / FCM wake for killed-app ringing (Phase later; foreground + existing DarkIRC FGS first)

---

## Identity (Scheme B only)

### Spend-key pitfall (must read `mnemonic.rs`)

`derivation_seed_from_mnemonic()` under `"nighthawk-drk-v1"` feeds money HD keys. **Do not** derive NH ID or DM keys from that seed or context.

### Derivation domains (`crates/blackhawk/src/nhid.rs`)

| Output | Domain label | Inputs |
|--------|----------------|--------|
| `nhid_root` | `nighthawk-nhid-root-v1` | NFKD-normalized 22 words, NUL-delimited |
| Ed25519 signing key | `nighthawk-nhid-ed25519-v1` | `nhid_root \|\| persona_index` (default `0`) |
| DM X25519 epoch key | `nighthawk-nhid-dm-x25519-v1` | `nhid_root \|\| persona \|\| epoch` |
| Card signature | `nighthawk-card\0` + canonical field bytes | Ed25519 |
| Call signaling sig | `nighthawk-call-v1\0` + call fields | Ed25519 |

- **Display:** Bech32m HRP `nhid` over `[0x01 \|\| ed25519_pk]` → `nhid1…` (~63 chars).
- **Storage:** Cache `nhid_root` + `dm_epoch` in chat secure store only; chat/RTC code never holds the 22-word phrase.
- **Locked wallet:** DMs and calls use cached `nhid_root`.
- **Watch-only / no seed:** Random local `nhid_root` with “not backed up” badge (optional Advanced later: “unlinked persona”).

### Android `DarkfiChatIdentity`

Dev-only scaffold exists (12-word + hex fingerprint). **Replace** with wallet-derived Scheme B; remove product UX for a second phrase (no deprecation banners — treat as never shipped).

---

## Contact card (single schema)

```text
nighthawk://card?id=<nhid1>&k=<dm_pub_b58>&e=<epoch>&cap=dm,dr,rtc-audio,rtc-video&ts=<unix>&sig=<b64url>[&n=<nick>]
```

Also parse: legacy share lines `!darkfi-dm-pubkey:`, raw base58 key, `drk:` for wallet-only.

JSON export mirrors fields; capabilities use same tokens as URI.

**Safety number:** symmetric over sorted NH ID public keys (not wallet address).

---

## Chat UI: DM list + call icons

### Conversation list (Direct tab)

| Platform | Today | Target |
|----------|-------|--------|
| iOS | `dmContactsList` on narrow; side-by-side on wide | Keep list; on phone show **list above thread** or master–detail with back affordance |
| Android | `LazyRow` chips only on narrow | **Vertical `LazyColumn`** like iOS: avatar/initial, display name, `nhid` short, last preview, time, unread; tap opens thread |

Shared behavior:

- Row sources: `dmConversations` from controller / TCA store.
- Empty state + **New DM** affordance.
- Swipe or overflow: delete thread, contact info (safety number, card share).

### DM thread header

- Leading: back (phone), peer name, subtitle `nhid1…` + E2E lock.
- Trailing: **`phone`** (audio call), **`videocam`** (video call); disabled with tooltip if peer lacks capability or DarkIRC offline.
- Move Android local display-name field and delete into **contact info** sheet (match iOS header).

---

## WebRTC (audio + video single milestone)

### Signaling (`NHCALL1:` on NHDR1 DM)

Shipped as text frames and since replaced by `NHCALL2:`, see the [API guide](../blackhawk-rtc-api.md#nhcall2-wire-format).

- Compact binary TLV in privmsg (offer/answer ~272 B); trickle `C:`; hangup `H:`; chunk `F:` if needed.
- TTL + `terminated_call_ids` for EventGraph replay.
- Mid-call control on SCTP DataChannel `nh-call-ctrl` (camera, mute, keyframe).
- Intercept before chat history; show call-log rows only.

### Media stack

- **Rust:** `crates/blackhawk-rtc` — `str0m` (pure-Rust DTLS), `libopus` (source build), H.264/VP8 RTP packetization.
- **Android:** CameraX + MediaCodec; AudioRecord/Track + AEC; `CallActivity` + PiP (not wallet `FLAG_SECURE` screen).
- **iOS:** AVCapture + VideoToolbox; AVAudioEngine voice processing; CallKit where allowed; video PiP.

### Privacy

- Signaling: existing Nym/Tor/Direct path for DarkIRC.
- Media: default **TURN relay only**; opt-in P2P with warning; honor `disableDirectConnection` (block unless user allows TURN for voice).
- DTLS fingerprint bound to `NHCALL1` + `nhid1`; SAS after connect.
- Coturn: IPv4+IPv6, UDP 3478 + TLS 443, short-lived HMAC creds fetched over Nym/Tor SOCKS.

### Video UX (same release as audio)

- Phone icon → audio-only start (camera off).
- Video icon → outgoing video offer.
- Incoming: Decline / Accept audio-only / Accept with video.
- In-call: mute, speaker/BT, camera toggle, flip, end; thermal/BWE ladder down to audio-only.

---

## Repo ownership

### `blackhawk`

- `nhid.rs`, UniFFI: derive, encode/decode card, parse imports, safety number.
- `blackhawk-rtc/` feature `rtc`.
- DarkIRC: route `NHCALL1:` to callback; require NHDR1 for call signaling.
- Tests: domain isolation `nhid_root ≠ derivation_seed_from_mnemonic`; golden vectors; signaling size tests.

### `nighthawk-android-wallet`

- Replace chat identity with `nhid_root` from wallet.
- FFI card parse/encode; contact store fields `nhId`, `dmEpoch`, `capabilities`.
- UI: DM list column, header icons, card sheets, call UI, manifests/permissions.
- Rebuild FFI; bump submodule pin when blackhawk moves.

### `nighthawk-ios-wallet`

- `ChatSecureStorage`: `nhid_root`, epoch, cached `nhid1`.
- Same contact/call models; `VoiceCall` TCA feature.
- DM list on all widths per design; header phone + video.
- Rebuild `DarkfiCore.xcframework`.

### Ops

- Staging/production Coturn + ticket endpoint (document in `docs/` when provisioned).

---

## Execution waves (orchestrator + Hydrogen agents)

Orchestrator **Neon** delegates parallel Hydrogen workstreams; each ends with tests and a short handoff note.

| Wave | Owner focus | Deliverables |
|------|-------------|--------------|
| **W0** | Rust infra | `nhid.rs` + unit tests; UDL stubs; `rtc` crate skeleton; F-Droid spike notes in `docs/` |
| **W1** | Mobile identity | FFI bindings regen; Android/iOS derive `nhid_root`; contact card export/import UI |
| **W2** | DM UX | Android vertical DM list; unified headers; deep link `nighthawk://card` |
| **W3** | Calls core | `NHCALL1` + `RtcCallHandle`; controllers; audio path E2E loopback tests |
| **W4** | Video + polish | Camera pipelines, PiP, capability gating, cross-device QA matrix |

**Do not** wait for `breaking-darkfid` to land `nhid.rs` and UI; **do** batch UniFFI binding / XCFramework regen once per wave to avoid churn.

---

## Verification

- `cargo test -p blackhawk --features darkirc,nym,rtc` (as implemented)
- `cargo clippy -D warnings` on touched crates
- Android: unit tests for card parse; instrumented DM smoke if present
- iOS: `ChatTests` / storage tests
- Manual: same 22 words → same `nhid1` on Android + iOS; QR round-trip; 10-min audio+video call Wi‑Fi + LTE, TURN default

---

## Effort (combined audio+video, Scheme B, 2 mobile + 1 Rust)

| Workstream | Likely person-weeks |
|------------|---------------------|
| NH ID + card + FFI | 5 |
| DM list + headers (both OS) | 3 |
| RTC core + signaling | 8 |
| Mobile audio | 5 |
| Mobile video + PiP | 6 |
| QA + Coturn + store | 3 |
| **Total** | **~30 pw** (~12–14 calendar weeks @ 3 FTE) |

Parallel W0–W2 can start immediately; W3–W4 after FFI freeze for `nhid` + contact APIs.

---

## Status checklist (W0–W4)

### W0 — Rust infra
- [x] `crates/blackhawk/src/nhid.rs` Scheme B BLAKE3 domains, `nhid1…` Bech32m, signed `nighthawk://card?…` + JSON, legacy imports, symmetric safety number, call signaling helpers, and 8 unit tests (golden vectors, money-seed isolation, tamper rejection)
- [x] UniFFI exports in `crates/blackhawk/src/blackhawk.udl` and `lib.rs` (`nhid_root_from_wallet_mnemonic`, `derive_nh_identity`, `format_contact_card`, `parse_contact_card`, `safety_number_for_nhids`)
- [x] `crates/blackhawk-rtc` scaffold behind optional `rtc` feature (`TurnRelayOnly` default, Google STUN rejection, `RtcCallHandle` stub, 5 unit tests)
- [x] F-Droid & source-reproducible RTC architecture notes in `docs/rtc-fdroid-notes.md`

### W1 — Mobile identity & cards
- [x] Android `DarkfiChatIdentity` replaced with Scheme B `nhid_root` cache + `NhidBridge` FFI seam; 12-word / "three secrets" UX removed from `ChatSettingsScreen`; `NighthawkContact` & `DmConversationMeta` extended with `nhId`, `dmEpoch`, `capabilities`; `NhidContactCardTest` (6 unit tests)
- [x] iOS `ChatSecureStorage` extended with `nhidRoot`, `nhidDisplay`, `dmEpoch`, `nhidWalletBacked`; `NighthawkIdentityBridge` FFI seam + `NighthawkContact` / `DmContact` extended; `PaymentRequestUriFindTests` & `ChatTests` updated
- [ ] Regenerate mobile FFI bindings & native binaries (`./scripts/build-darkfi-mobile-ffi-android.sh`, `./scripts/build-darkfi-mobile-ffi-ios.sh`)

### W2 — DM UX parity
- [x] Android vertical `DmConversationList` under Direct tab (narrow master–detail & wide split) and `DmConversationHeader` with phone + video buttons + Contact Info sheet
- [x] iOS `dmConversationHeader` extended with phone + video trailing buttons, `nhid1…` subtitle, and master–detail navigation on phone
- [ ] Deep link `nighthawk://card` intent/universal-link handler wiring in app shell

### W3 — Calls core (remaining)
- [ ] `NHCALL1:` binary TLV codec, TTL + `terminated_call_ids` replay guard, and DarkIRC `NHDR1` callback interception
- [ ] `str0m` DTLS-SRTP + source `libopus` media engine inside `blackhawk-rtc` and Coturn HMAC credential fetch over Nym/Tor SOCKS
- [ ] Android `AudioRecord`/`AudioTrack` + AEC and iOS `AVAudioEngine`/CallKit audio call E2E loopback tests

### W4 — Video + polish (remaining)
- [ ] Android CameraX + `MediaCodec` (`CallActivity` + PiP) and iOS `AVCaptureSession` + `VideoToolbox` + PiP
- [ ] Thermal/BWE ladder down to audio-only, peer capability gating on phone/video buttons, and cross-device Wi-Fi + LTE QA matrix