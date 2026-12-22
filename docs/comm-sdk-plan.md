# Plan: Blackhawk Communications SDK

**Goal:** any app, script or AI agent can do what Nighthawk does with only a
library or a local daemon, no Nighthawk app:

1. create a Nighthawk identity (`nhid1…`),
2. join the DarkIRC P2P network,
3. exchange signed contact cards with someone,
4. send end-to-end encrypted DMs,
5. place or answer an encrypted voice or video call.

This keeps the properties that make the protocol worth reusing: no server,
account or phone number; Double Ratchet DMs over a P2P event graph; DTLS-SRTP
media through a TURN relay by default so peers never learn each other's IP; and
a SAS check against a man in the middle.

Status: proposal, last checked against 0.4.9. The call engine it builds on is done; everything from Phase 1 on is not built.

## 1. Where things stand

The pieces exist, but only the Nighthawk apps can put them together:

| Piece | Exists in | Gap for an outside developer |
|---|---|---|
| Identity, contact cards, safety numbers | `blackhawk::nhid` (UniFFI) | The root comes only from a 22-word **wallet** seed. No way to create, back up or restore an identity without a DarkFi wallet. |
| Encrypted P2P DMs | `blackhawk::darkirc_daemon` (UniFFI, feature `darkirc`) | Process-wide singleton with a stringly callback. Contacts are addressed by a local nickname, not by `nhid1…`, and are not persisted; the app must re-register every contact on each start. |
| Call engine | `blackhawk-rtc` / `CallEngine` (separate UniFFI library) | Runs a call on its own thread, but knows nothing about DarkIRC. The app must route `NHCALL2:` frames, hold candidates that arrive before their offer, queue frames until the DAG syncs, remember ended calls, and move audio and video. |
| Glue | Written once per client | Android: `NhCallSignal`, `NhCallSession`, `CallMedia`, `EarlyCallCandidateBuffer`, `PendingCallSignalQueue`. iOS: `NhCallSignal`, `NhRtcMediaController` and its own `EarlyCallCandidateBuffer`. Desktop has no calls: `commands/mod.rs` only recognizes call frames and declines them. |
| Non-Rust, non-mobile access | `blackhawk-mcp`, for the wallet only | An agent can query the chain and, if allowed, send DRK. It cannot chat or call. No daemon, no RPC, no Python bindings. |

The duplicated glue is the strongest argument for this work. Moving it into
Rust once gives outside developers an API and lets the Nighthawk clients delete
their copies.

## 2. Target API

A new crate, **`blackhawk-comm`**, owns identity, contacts, DarkIRC and calls
behind one object. It depends on `blackhawk` (feature `darkirc`) and
`blackhawk-rtc`, and does no wallet work.

```rust
let id = Identity::generate();                      // or Identity::from_root / from_recovery_words
let comm = Communicator::start(CommConfig {
    data_dir,                                       // contacts, ratchet state, DAG
    transport: Transport::Tor { socks_port: 9050 }, // Direct | Tor | Nym
    turn: Some(TurnConfig { uri: "turns:relay.example:5349".into(), username, credential }),
    ice: IcePolicy::TurnRelayOnly,
}, id, event_sink)?;

let card: String = comm.my_contact_card(&["dm", "dr", "rtc-audio"])?;   // share as QR / link
let alice = comm.add_contact(&scanned_card)?;       // verifies signature, registers DM keys, persists
println!("compare: {}", alice.safety_number);

comm.send_message(&alice.nhid, "hi")?;
let call = comm.call(&alice.nhid, CallMedia::Audio)?;
call.push_pcm_20ms(&mic)?;                          // or attach a media source/sink
call.hang_up()?;
```

Events (one callback or channel), so apps never see wire frames:

```text
Connected { phase }            MessageReceived { from: Nhid, text, at }
ContactCardReceived { card }   IncomingCall { call_id, from: Nhid, video }
CallState { call_id, state }   CallSasReady { call_id, sas }
CallMediaReady { call_id }     CallEnded { call_id, reason }
```

Rules the SDK enforces, so each integrator does not have to:

- Contacts are addressed by `nhid1…`. Only cards with a valid signature are
  accepted. Unknown senders cannot reach the app.
- `NHCALL2:` frames are never surfaced as messages (candidate frames carry IPs).
- Outgoing frames wait until the DAG has synced; early candidates wait for
  their offer; one engine per contact; the poll loop runs on an SDK thread.
- An incoming call rings until the host app calls `accept()`. Nothing
  auto-answers unless the integrator opts in explicitly.
- Secrets never leave the process: no API returns the root or DM secrets,
  except the explicit `Identity::recovery_words()` export.

## 3. Ways to use it

| Consumer | Surface |
|---|---|
| Rust apps | `blackhawk-comm` crate |
| Android, iOS, Kotlin/JVM, Swift | UniFFI (`libblackhawk_comm`), same pattern as today |
| Python and other languages | UniFFI Python bindings, plus the C ABI |
| Anything else, including AI agents | **`blackhawk-commd`**: a headless daemon with JSON-RPC 2.0 over a Unix socket (`0600`, per-user), and an MCP server mode |

`blackhawk-commd` is what makes this usable by agents. Proposed MCP tools:

| Tool | Does |
|---|---|
| `whoami` | Returns this daemon's `nhid1…` and contact card |
| `add_contact(card)` | Verifies and stores a card; returns the safety number |
| `list_contacts` / `remove_contact(nhid)` | |
| `send_message(nhid, text)` / `read_messages(nhid?, since?)` | Encrypted DMs |
| `place_call(nhid, audio_only)` / `answer_call(call_id)` / `hang_up(call_id)` | Call control |
| `call_status(call_id)` | State, SAS, media counters |

Call audio for agents goes over a separate local stream, not MCP: the daemon
exposes 48 kHz mono PCM in and out on a per-call Unix socket or WebSocket, so a
speech-to-text and text-to-speech pipeline can sit on top. Every call still
shows its SAS to whoever is responsible for the agent. An agent must not answer
calls unless the operator configured it to.

## 4. Phases

### Phase 0: groundwork (done, 0.4.9)

- `CallEngine` runs one call on its own network thread, with the playout
  buffer, congestion control and hangup inside. Android and iOS use it.
- The safety code carries a commitment (`NHCALL2`).
- README and API guide for `blackhawk-rtc`.

### Phase 1: identity without a wallet

- `nhid_root_generate()` from the OS CSPRNG.
- Recovery words for the root (BIP-39, 24 words) with `from_recovery_words`,
  kept separate from DarkFi wallet seeds.
- **Done when:** a test creates two identities with no wallet, exchanges cards
  and verifies the safety numbers match.

### Phase 2: `blackhawk-comm` core

- Persistent contact store (encrypted at rest with a key from the root),
  addressed by `nhid1…`.
- DM router on top of the DarkIRC daemon: NHID addressing, card exchange,
  ratchet upgrade, and a send queue until the DAG syncs (today's
  `PendingCallSignalQueue`).
- Call router: one `CallEngine` per call, `NHCALL2` routing, early candidates,
  ended call IDs, an SDK poll thread, events.
- Turn the DarkIRC daemon's global state into an owned handle that
  `Communicator` holds (needed for tests and for more than one identity per
  process).
- **Done when:** a two-process test on the local DarkIRC testnet adds
  contacts, exchanges a DM and completes a call through a local coturn with a
  matching SAS.

### Phase 3: move the Nighthawk clients onto it

- Android, iOS and desktop call `Communicator` instead of their own glue, and
  delete `NhCallSignal`, `NhCallSession`, `PendingCallSignalQueue`,
  `EarlyCallCandidateBuffer` and the Swift and desktop equivalents.
- Platform audio, video capture and rendering stay in the apps.
- **Done when:** the existing two-phone call test
  (`ChatCallTwoPhoneE2eInstrumentedTest`) passes on the new path.

### Phase 4: daemon, MCP and bindings

- `blackhawk-commd` with JSON-RPC, MCP mode and the PCM call stream.
- Python bindings and a published Rust crate.
- Example integrations: a CLI (`bhchat`), an echo-call bot, and an agent
  example that answers a call with STT/TTS.
- **Done when:** an MCP client can add a contact and send a message to a
  Nighthawk phone, and the phone can call the daemon.

### Phase 5: hardening and a stable protocol

- Interop test vectors for contact cards, `NHDR1` and `NHCALL2`, so other
  implementations can be checked.
- Keep the fuzz targets for cards, `NHCALL2` and ratchet headers
  ([`fuzz/`](../fuzz/README.md)) running, and add one per new decoder.
- Written protocol specs.
- A security review before calling the protocol stable.

## 5. Decisions needed

1. **Licensing.** `blackhawk-rtc` and the Blackhawk sources are MIT, but the
   DarkIRC transport links AGPL-3.0 DarkFi crates (see `NOTICE`). Anything
   that embeds `blackhawk-comm` inherits AGPL source obligations. Options:
   accept that and document it; offer the daemon as the integration boundary
   (separate process, so callers keep their own license); or ask DarkFi about
   an exception for the DarkIRC client code. The daemon route needs nothing
   from anyone and is the recommendation.
2. **TURN.** Relay-only calls need a TURN server. Decide whether Nighthawk runs
   a public relay with short-lived credentials (and how those credentials are
   issued without accounts), or whether every integrator brings their own.
3. **Multiple devices per identity.** Today one root means one device. Decide
   whether a second device gets its own persona or shares ratchet state.
4. **Nicknames.** DarkIRC still carries a cleartext `nick` field on DMs.
   Decide whether the SDK fixes it to a random per-contact value so it cannot
   link sessions.
5. **Spam and abuse.** Only registered contacts can reach you today. Keep that
   as the SDK default; decide whether to allow "message requests" from
   unknown cards and how to rate-limit them.

## 6. What third parties get

- The same calls and DMs as Nighthawk, interoperable with Nighthawk users from
  day one.
- No server to run (except an optional TURN relay), no account, no phone
  number.
- One API in Rust, Kotlin, Swift, Python, C, JSON-RPC or MCP.
- Privacy defaults they cannot accidentally turn off: relay-only media,
  signature-checked contacts, no plaintext fallback.
