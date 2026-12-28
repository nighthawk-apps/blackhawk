# TransportManager (shared FFI)

One privacy route for the wallet, DarkIRC and price quotes (`src/transport_manager.rs`):

| Mode | SOCKS | Notes |
|------|-------|-------|
| `Nym` | `127.0.0.1:1080`, or a free port when another program holds it | Default; mixnet DNS. `socksPort` in `transport_snapshot_json` is the port to dial |
| `Tor` | Arti / external | `.onion` preferred for DarkIRC |
| `Direct` | none | A saved setting, or for one session through “Continue without Nym”. Refused while `set_direct_disabled(true)` is on |

## State machine

`Idle → Bootstrapping → Connecting → Ready → Degraded(retryIn)`

`apply` runs one switch at a time and stops the proxies the new route does not use. The app then reopens its `DarkfiWalletHandle` with the TLS pins, restarts DarkIRC, and points its price client at the new proxy.

## Hooks

- `on_network_changed()` — drop the Nym tunnel, the Arti circuits and the pooled gRPC channels. Call it only when the device moved to another network: a new tunnel takes about 10 seconds and cuts DarkIRC's peer links
- `on_background()` / `on_foreground()` — pause and resume. Resuming keeps the Nym tunnel, forgets its health proof and resets the gRPC channels
- Local SOCKS5 auth (RFC 1929) is required on both loopback proxies. Method `0x00` (no auth) is refused, except while desktop mines through the proxy: `set_allow_unauth_socks_for_miner(true)`, because xmrig cannot authenticate
- SOCKS username and password are lowercase hex (`0-9a-f`), with no `@`, `:`, `%`, or other URL delimiters, so they are copied into `socks5://user:pass@host` without percent-encoding. They rotate when the route changes (`apply`, `continue_without_nym`). `on_network_changed` does not rotate them: DarkIRC keeps that proxy URL until a transport switch restarts the daemon.

Wallet clients call `WalletTransportReprepare` (iOS) / coordinator reopen (Android) after mode changes.
