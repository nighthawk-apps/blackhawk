//! One privacy route for the wallet, DarkIRC, and fiat.
//!
//! `Nym`, `Tor`, and `Direct` switch together. An optional BLE mesh flag is
//! independent. Startup does not wait for the mixnet: proxies bootstrap on a
//! background thread and the sync loop waits on [`crate::sync::RouteGate`].
//! "Continue without Nym" is a process-local override and is not persisted.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use rand::RngCore;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Nym,
    Tor,
    Direct,
}

impl TransportKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportKind::Nym => "nym",
            TransportKind::Tor => "tor",
            TransportKind::Direct => "direct",
        }
    }

    pub fn from_i32(kind: i32) -> Self {
        match kind {
            1 => TransportKind::Tor,
            2 => TransportKind::Direct,
            _ => TransportKind::Nym,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportPhase {
    Idle,
    Bootstrapping,
    Connecting,
    Ready,
    Degraded,
}

impl TransportPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportPhase::Idle => "idle",
            TransportPhase::Bootstrapping => "bootstrapping",
            TransportPhase::Connecting => "connecting",
            TransportPhase::Ready => "ready",
            TransportPhase::Degraded => "degraded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksAuth {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug)]
struct State {
    kind: TransportKind,
    session_direct: bool,
    direct_disabled: bool,
    mesh_enabled: bool,
    nym_port: u16,
    tor_port: u16,
    socks_auth: SocksAuth,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(State {
            kind: TransportKind::Nym,
            session_direct: false,
            direct_disabled: false,
            mesh_enabled: false,
            nym_port: 1080,
            tor_port: 9050,
            socks_auth: fresh_socks_auth(),
        })
    })
}

fn lock() -> std::sync::MutexGuard<'static, State> {
    match state().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Lowercase hex only. The alphabet is `0-9a-f`, which is safe in a URL userinfo.
fn fresh_socks_auth() -> SocksAuth {
    let mut user = [0u8; 8];
    let mut pass = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut user);
    rand::rngs::OsRng.fill_bytes(&mut pass);
    SocksAuth {
        username: hex_encode(&user),
        password: hex_encode(&pass),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Effective route after the session-only Direct override.
pub fn effective_kind() -> TransportKind {
    let guard = lock();
    if guard.session_direct && !guard.direct_disabled {
        TransportKind::Direct
    } else if guard.direct_disabled && guard.kind == TransportKind::Direct {
        TransportKind::Tor
    } else {
        guard.kind
    }
}

pub fn session_direct() -> bool {
    let guard = lock();
    guard.session_direct && !guard.direct_disabled
}

pub fn direct_disabled() -> bool {
    lock().direct_disabled
}

pub fn set_direct_disabled(disabled: bool) {
    let mut guard = lock();
    guard.direct_disabled = disabled;
    if disabled {
        guard.session_direct = false;
        if guard.kind == TransportKind::Direct {
            guard.kind = TransportKind::Tor;
        }
    }
    drop(guard);
    if disabled {
        crate::lightwallet_client::invalidate_lightwallet_client_pool();
    }
}

pub fn mesh_enabled() -> bool {
    lock().mesh_enabled
}

/// RFC 1929 credentials for the local SOCKS5 proxies.
///
/// Username (16 chars) and password (32 chars) are lowercase hex (`0-9a-f`).
/// They contain no `@`, `:`, `%`, or other URL delimiters, so callers insert
/// them into `socks5://user:pass@127.0.0.1` without percent-encoding.
///
/// Rotated when the route changes: [`apply`] and [`continue_without_nym`].
/// Not rotated by [`on_network_changed`]. A running DarkIRC daemon keeps the
/// proxy URL until one of those route changes restarts it.
///
/// All first-party clients (`LightwalletClient`, `darkirc_daemon` via patched
/// `third_party/darkfi` `Socks5Client`, Android `RetrofitHelper`, iOS
/// `FiatPriceClient`) authenticate with RFC 1929 (`0x02`). `socks_method` keeps
/// `0x00` fallback only for external subprocesses that lack SOCKS5 auth support
/// (such as Desktop `xmrig` stratum mining over the local proxy).
pub fn current_socks_auth() -> SocksAuth {
    lock().socks_auth.clone()
}

/// JSON-encoded RFC 1929 credentials (`{"username":"...","password":"..."}`)
/// for platform HTTP clients (OkHttp / URLSession).
pub fn socks_auth_json() -> String {
    let auth = current_socks_auth();
    format!(
        "{{\"username\":\"{}\",\"password\":\"{}\"}}",
        auth.username, auth.password
    )
}

static ALLOW_UNAUTH_SOCKS_FOR_MINER: AtomicBool = AtomicBool::new(false);

/// Explicitly opt into `0x00` NO_AUTH fallback on the local SOCKS5 proxy while
/// Desktop `xmrig` stratum mining is running (default `false`: strict RFC 1929).
pub fn set_allow_unauth_socks_for_miner(allow: bool) {
    ALLOW_UNAUTH_SOCKS_FOR_MINER.store(allow, Ordering::Release);
}

/// Pick a SOCKS5 method. Enforces RFC 1929 (`0x02`) by default; only permits
/// `0x00` fallback when [`set_allow_unauth_socks_for_miner`] is enabled.
pub fn socks_method(offered: &[u8]) -> u8 {
    if ALLOW_UNAUTH_SOCKS_FOR_MINER.load(Ordering::Acquire) {
        if offered.contains(&0x02) {
            0x02
        } else if offered.contains(&0x00) {
            0x00
        } else {
            0xff
        }
    } else {
        socks_method_strict(offered)
    }
}

/// Strict RFC 1929 method selector (rejects `0x00` NO_AUTH).
pub fn socks_method_strict(offered: &[u8]) -> u8 {
    if offered.contains(&0x02) {
        0x02
    } else {
        0xff
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn socks_password_ok(username: &str, password: &str) -> bool {
    let auth = current_socks_auth();
    let user_ok = ct_eq_bytes(auth.username.as_bytes(), username.as_bytes());
    let pass_ok = ct_eq_bytes(auth.password.as_bytes(), password.as_bytes());
    user_ok & pass_ok
}

/// The port to dial for a proxy that is configured on `127.0.0.1:configured`.
/// The Nym proxy listens on another one when a different program holds that
/// port. Resolve it at the time of the dial: a saved endpoint or setting names
/// the configured port, and the other program must not get our traffic.
pub fn loopback_proxy_port(configured: u16) -> Option<u16> {
    #[cfg(feature = "nym")]
    return crate::nym::bound_port(configured);
    #[cfg(not(feature = "nym"))]
    Some(configured)
}

/// The route in use. `socksPort` is the port to dial, which can differ from the
/// configured one (see [`loopback_proxy_port`]).
pub fn snapshot_json() -> String {
    let guard = lock();
    let kind = if guard.session_direct && !guard.direct_disabled {
        TransportKind::Direct
    } else if guard.direct_disabled && guard.kind == TransportKind::Direct {
        TransportKind::Tor
    } else {
        guard.kind
    };
    let phase = phase_for(kind);
    let port = match kind {
        TransportKind::Nym => loopback_proxy_port(guard.nym_port),
        TransportKind::Tor => Some(guard.tor_port),
        TransportKind::Direct => None,
    };
    let port_json = match port {
        Some(port) => port.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\"kind\":\"{}\",\"phase\":\"{}\",\"mesh\":{},\"sessionDirect\":{},\"directDisabled\":{},\"socksPort\":{}}}",
        kind.as_str(),
        phase.as_str(),
        guard.mesh_enabled,
        guard.session_direct && !guard.direct_disabled,
        guard.direct_disabled,
        port_json,
    )
}

fn phase_for(kind: TransportKind) -> TransportPhase {
    match kind {
        TransportKind::Direct => TransportPhase::Ready,
        TransportKind::Nym => nym_phase(),
        TransportKind::Tor => match crate::tor::arti_phase() {
            "connected" => TransportPhase::Ready,
            "bootstrapping" => TransportPhase::Bootstrapping,
            "failed" => TransportPhase::Degraded,
            _ => TransportPhase::Idle,
        },
    }
}

#[cfg(feature = "nym")]
fn nym_phase() -> TransportPhase {
    match crate::nym::nym_status().as_str() {
        "connected" => TransportPhase::Ready,
        "reconnecting" => TransportPhase::Connecting,
        "bootstrapping" => TransportPhase::Bootstrapping,
        "failed" => TransportPhase::Degraded,
        _ => TransportPhase::Idle,
    }
}

#[cfg(not(feature = "nym"))]
fn nym_phase() -> TransportPhase {
    TransportPhase::Idle
}

/// Record the route chosen when a wallet handle opens. Does not block.
pub fn note_wallet_route(route: crate::sync::RouteGate, nym_port: u16, tor_port: u16) {
    let mut guard = lock();
    guard.kind = match route {
        crate::sync::RouteGate::Nym => TransportKind::Nym,
        crate::sync::RouteGate::Tor => TransportKind::Tor,
        crate::sync::RouteGate::Direct => TransportKind::Direct,
    };
    if nym_port > 0 {
        guard.nym_port = nym_port;
    }
    if tor_port > 0 {
        guard.tor_port = tor_port;
    }
}

pub fn note_proxy_started(kind: TransportKind, port: u16) {
    let mut guard = lock();
    if matches!(kind, TransportKind::Nym | TransportKind::Tor) {
        guard.session_direct = false;
    }
    match kind {
        TransportKind::Nym => {
            guard.kind = TransportKind::Nym;
            if port > 0 {
                guard.nym_port = port;
            }
        }
        TransportKind::Tor => {
            guard.kind = TransportKind::Tor;
            if port > 0 {
                guard.tor_port = port;
            }
        }
        TransportKind::Direct => guard.kind = TransportKind::Direct,
    }
}

pub fn note_proxy_stopped(kind: TransportKind) {
    let mut guard = lock();
    // A session-only Direct override stops Nym without forgetting the stored route.
    if guard.session_direct || guard.direct_disabled {
        return;
    }
    if guard.kind == kind {
        guard.kind = TransportKind::Direct;
    }
}

/// Switch wallet SOCKS, and the recorded DarkIRC/fiat route, without waiting
/// for Nym or Tor bootstrap. Callers reopen the wallet handle and DarkIRC.
pub fn apply(kind: TransportKind, nym_port: u16, tor_port: u16) -> Result<(), String> {
    #[cfg(not(feature = "nym"))]
    if kind == TransportKind::Nym {
        return Err("nym feature not compiled".into());
    }
    {
        let mut guard = lock();
        if guard.direct_disabled && kind == TransportKind::Direct {
            return Err("Direct connections are disabled in Advanced settings".into());
        }
        guard.session_direct = false;
        guard.kind = kind;
        if nym_port > 0 {
            guard.nym_port = nym_port;
        }
        if tor_port > 0 {
            guard.tor_port = tor_port;
        }
        guard.socks_auth = fresh_socks_auth();
    }
    let (nym_port, tor_port) = {
        let guard = lock();
        (guard.nym_port, guard.tor_port)
    };
    crate::lightwallet_client::invalidate_lightwallet_client_pool();
    match kind {
        TransportKind::Nym => {
            crate::tor::stop_arti_proxy();
            #[cfg(feature = "nym")]
            {
                crate::nym::start_nym_proxy(nym_port).map_err(|e| format!("{e}"))?;
                crate::lightwallet_client::set_default_socks5_proxy(Some((
                    "127.0.0.1".into(),
                    nym_port,
                )));
            }
            #[cfg(not(feature = "nym"))]
            {
                let _ = nym_port;
                unreachable!("nym disabled handled before state mutation");
            }
        }
        TransportKind::Tor => {
            #[cfg(feature = "nym")]
            crate::nym::stop_nym_proxy();
            crate::tor::start_arti_proxy(tor_port).map_err(|e| format!("{e}"))?;
            crate::lightwallet_client::set_default_socks5_proxy(Some((
                "127.0.0.1".into(),
                tor_port,
            )));
        }
        TransportKind::Direct => {
            #[cfg(feature = "nym")]
            crate::nym::stop_nym_proxy();
            crate::tor::stop_arti_proxy();
            crate::lightwallet_client::set_default_socks5_proxy(None);
        }
    }
    Ok(())
}

/// Session-only clearnet. Does not rewrite the stored Nym/Tor preference.
/// No-op when `direct_disabled` is enabled.
pub fn continue_without_nym() {
    {
        let mut guard = lock();
        if guard.direct_disabled {
            return;
        }
        guard.session_direct = true;
        guard.socks_auth = fresh_socks_auth();
    }
    #[cfg(feature = "nym")]
    crate::nym::stop_nym_proxy();
    crate::tor::stop_arti_proxy();
    crate::lightwallet_client::set_default_socks5_proxy(None);
    crate::lightwallet_client::invalidate_lightwallet_client_pool();
}

pub fn clear_session_override() {
    lock().session_direct = false;
}

/// Turn the mesh engine on or off. `start_mesh` / `stop_mesh` record the
/// result in [`mesh_enabled`] so the flag cannot drift from the engine.
pub fn set_mesh_enabled(on: bool) {
    if on {
        let _ = crate::mesh::start_mesh();
    } else {
        let _ = crate::mesh::stop_mesh();
    }
}

/// Record the engine's on/off state. Only `crate::mesh` calls this, after it
/// has released the engine lock (no nested locking with `STATE`).
pub(crate) fn note_mesh_enabled(on: bool) {
    lock().mesh_enabled = on;
}

static SUSPENDED: AtomicBool = AtomicBool::new(false);

pub fn on_network_changed() {
    #[cfg(feature = "nym")]
    crate::nym::on_network_changed();
    crate::tor::on_network_changed();
    crate::lightwallet_client::invalidate_lightwallet_client_pool();
    // Do NOT rotate `socks_auth` here: a running DarkIRC daemon caches the
    // proxy URL credentials in `p2p_settings` for the lifetime of the daemon.
    // Credentials still rotate whenever the transport switches (`apply` /
    // `continue_without_nym`), which restarts DarkIRC.
}

pub fn on_background() {
    SUSPENDED.store(true, Ordering::SeqCst);
    #[cfg(feature = "nym")]
    crate::nym::on_suspend();
    crate::tor::on_suspend();
}

/// Back in the foreground. This is not a network change; the platforms report
/// those through [`on_network_changed`], which drops the Nym tunnel. Dropping
/// it on every resume cut DarkIRC's peer links and paid for a new mixnet
/// bootstrap after even a short trip to the background. Keep the tunnel,
/// forget its health proof, and reset the gRPC channels, which rarely survive
/// a suspend.
pub fn on_foreground() {
    let was = SUSPENDED.swap(false, Ordering::SeqCst);
    if was {
        #[cfg(feature = "nym")]
        crate::nym::on_resume();
        crate::lightwallet_client::invalidate_lightwallet_client_pool();
    }
}

pub fn suspended() -> bool {
    SUSPENDED.load(Ordering::SeqCst)
}

fn abi_catch_i32(op: &str, f: impl FnOnce() -> i32) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(payload) => {
            let reason = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("panic");
            tracing::error!(
                target: "transport-abi",
                "panic caught at {op} C ABI boundary ({reason})"
            );
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn nh_transport_on_network_changed() -> i32 {
    abi_catch_i32("nh_transport_on_network_changed", || {
        on_network_changed();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_on_background() -> i32 {
    abi_catch_i32("nh_transport_on_background", || {
        on_background();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_on_foreground() -> i32 {
    abi_catch_i32("nh_transport_on_foreground", || {
        on_foreground();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_set_mesh(on: i32) -> i32 {
    abi_catch_i32("nh_transport_set_mesh", || {
        set_mesh_enabled(on != 0);
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_continue_without_nym() -> i32 {
    abi_catch_i32("nh_transport_continue_without_nym", || {
        continue_without_nym();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_clear_session_override() -> i32 {
    abi_catch_i32("nh_transport_clear_session_override", || {
        clear_session_override();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_set_direct_disabled(disabled: i32) -> i32 {
    abi_catch_i32("nh_transport_set_direct_disabled", || {
        set_direct_disabled(disabled != 0);
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_transport_is_direct_disabled() -> i32 {
    abi_catch_i32("nh_transport_is_direct_disabled", || {
        i32::from(direct_disabled())
    })
}

/// `kind`: 0 Nym, 1 Tor, 2 Direct. Ports `0` keep the last value.
#[no_mangle]
pub extern "C" fn nh_transport_apply(kind: i32, nym_port: i32, tor_port: i32) -> i32 {
    abi_catch_i32("nh_transport_apply", || {
        let nym_port = u16::try_from(nym_port).unwrap_or(0);
        let tor_port = u16::try_from(tor_port).unwrap_or(0);
        match apply(TransportKind::from_i32(kind), nym_port, tor_port) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_method_enforces_userpass_unless_miner_opt_in() {
        set_allow_unauth_socks_for_miner(false);
        assert_eq!(socks_method(&[0x00]), 0xff);
        assert_eq!(socks_method(&[0x00, 0x02]), 0x02);
        assert_eq!(socks_method(&[0x01]), 0xff);
        set_allow_unauth_socks_for_miner(true);
        assert_eq!(socks_method(&[0x00]), 0x00);
        set_allow_unauth_socks_for_miner(false);
    }

    /// Charset lock for SOCKS URL userinfo. Credentials rotate in `apply` and
    /// `continue_without_nym`, not in `on_network_changed`.
    #[test]
    fn socks_auth_is_lowercase_hex_without_url_delimiters() {
        const FORBIDDEN: &[u8] = b"@:/%?# \n\r[]";
        for _ in 0..16 {
            let auth = fresh_socks_auth();
            assert_eq!(auth.username.len(), 16);
            assert_eq!(auth.password.len(), 32);
            for part in [&auth.username, &auth.password] {
                assert!(part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
                assert!(part.bytes().all(|b| !FORBIDDEN.contains(&b)));
            }
            let raw = format!(
                "socks5://{}:{}@127.0.0.1:1080/example.onion:9601",
                auth.username, auth.password
            );
            let parsed = url::Url::parse(&raw).expect("hex credentials are url-safe");
            assert_eq!(parsed.username(), auth.username);
            assert_eq!(parsed.password(), Some(auth.password.as_str()));
        }
        assert_eq!(hex_encode(&[0x00, 0x0f, 0x10, 0xff]), "000f10ff");
    }

    #[test]
    fn socks_password_matches_the_session_credential() {
        let auth = current_socks_auth();
        assert!(socks_password_ok(&auth.username, &auth.password));
        assert!(!socks_password_ok(&auth.username, "nope"));
    }

    #[test]
    fn snapshot_json_names_the_route() {
        let json = snapshot_json();
        assert!(json.contains("\"kind\":"));
        assert!(json.contains("\"phase\":"));
        assert!(json.contains("\"sessionDirect\":"));
        assert!(json.contains("\"directDisabled\":"));
        assert!(json.contains("\"mesh\":"));
    }

    #[test]
    fn direct_disabled_blocks_direct_and_session_override() {
        set_direct_disabled(false);
        assert!(!direct_disabled());
        set_direct_disabled(true);
        assert!(direct_disabled());
        assert!(apply(TransportKind::Direct, 1080, 9050).is_err());
        continue_without_nym();
        assert!(!session_direct());
        assert_ne!(effective_kind(), TransportKind::Direct);
        note_proxy_stopped(TransportKind::Tor);
        assert_ne!(effective_kind(), TransportKind::Direct);
        set_direct_disabled(false);
    }
}
