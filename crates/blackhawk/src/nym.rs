//! In-process Nym mixnet SOCKS5 proxy for iOS and Android.
//!
//! Same transport as zkool2: a shared `nym_smolmix::Tunnel` sends TCP through
//! the mixnet and exits at an IPR gateway. Hostnames resolve over the tunnel
//! (DNS to 1.1.1.1 through the mixnet UDP socket), so server names never reach
//! the local resolver. The mixnet client is ephemeral and needs no bandwidth
//! credential.
//!
//! The proxy speaks SOCKS5 on localhost like the Arti proxy in `tor.rs`, so
//! the lightwalletd client routes through it unchanged.
//!
//! Status is derived from the actual tunnel bootstrap: it never reports
//! `Connected` unless a tunnel came up. Transport failures discard the tunnel
//! and the next connection bootstraps a fresh one. After the first tunnel the
//! proxy runs until it is stopped, however often a replacement fails.
//!
//! Another program can hold the configured port. The proxy then listens on a
//! free one; [`bound_port`] translates.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use nym_smolmix::{TcpStream as MixTcpStream, Tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// Default localhost SOCKS5 port for the Nym proxy.
pub const DEFAULT_NYM_SOCKS_PORT: u16 = 1080;

/// Give up on a DNS lookup after this long, all resolvers together.
const DNS_TIMEOUT: Duration = Duration::from_secs(8);
/// How long one resolver has to answer before the next is asked as well.
const RESOLVER_STAGGER: Duration = Duration::from_secs(2);
/// Public resolvers asked through the mixnet, so one slow resolver or exit
/// path does not fail the lookup (and tear down the tunnel).
const DNS_RESOLVERS: [[u8; 4]; 3] = [[1, 1, 1, 1], [9, 9, 9, 9], [8, 8, 8, 8]];
/// Looked up to tell a dead tunnel from an unreachable destination.
const HEALTH_PROBE_HOST: &str = "nymtech.net";
/// A tunnel that recently proved healthy is not probed again for this long.
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Check the tunnel when a DNS lookup has taken this long. An answer usually
/// takes one to two seconds.
const DNS_SLOW: Duration = Duration::from_secs(3);
/// How long a resolved address may be reused without a new lookup.
const DNS_TTL: Duration = Duration::from_secs(300);
/// Maximum cached DNS host entries before oldest eviction.
const MAX_DNS_CACHE_ENTRIES: usize = 256;
/// Give up on a TCP connect through the mixnet after this long.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Check the tunnel when a TCP connect has taken this long.
const TCP_CONNECT_SLOW: Duration = Duration::from_secs(8);
/// Give up on tunnel bootstrap after this long. The bootstrap holds the
/// tunnel lock, so a hang here would otherwise block every caller forever.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(90);
/// Longest wait for the tunnel to close. With the one second the accept loop
/// needs to see a stop, this stays below [`RESTART_WAIT`].
const CLOSE_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long a start waits for the previous proxy to leave the port.
const RESTART_WAIT: Duration = Duration::from_secs(3);
/// Told to the caller of a dial that found the tunnel dead.
const TUNNEL_DEAD: &str = "Nym tunnel stopped forwarding traffic";
/// Tunnels to build before giving up. Each one picks an exit gateway at random.
const TUNNEL_ATTEMPTS: usize = 3;
/// Build a second tunnel alongside one that has taken this long. A working exit
/// gateway needs about 10 seconds, a silent one is given up after 75.
const SECOND_ATTEMPT_AFTER: Duration = Duration::from_secs(20);
/// Wait this long after a failed attempt. Without a network it fails at once.
const ATTEMPT_PAUSE: Duration = Duration::from_secs(2);

const NYM_STOPPED: u8 = 0;
const NYM_BOOTSTRAPPING: u8 = 1;
const NYM_CONNECTED: u8 = 2;
const NYM_FAILED: u8 = 3;

static NYM_STATE: AtomicU8 = AtomicU8::new(NYM_STOPPED);
static NYM_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
/// Set while a replacement tunnel bootstraps after the previous one failed.
static NYM_REBUILDING: AtomicBool = AtomicBool::new(false);
/// Set by a network change so the next dial drops the cached tunnel.
static DROP_TUNNEL: AtomicBool = AtomicBool::new(false);
/// Generation and time of the last proof that the tunnel carries traffic.
static LAST_HEALTHY: StdMutex<Option<(u64, Instant)>> = StdMutex::new(None);

/// The configured port and the one the proxy listens on.
static SOCKS_PORT: StdMutex<Option<(u16, u16)>> = StdMutex::new(None);

struct TunnelSlot<T = Tunnel> {
    tunnel: Option<(u64, T)>,
    next_gen: u64,
    /// When the last build failed, and why.
    failed: Option<(Instant, String)>,
}

static TUNNEL: Mutex<TunnelSlot> = Mutex::const_new(TunnelSlot {
    tunnel: None,
    next_gen: 0,
    failed: None,
});

struct DnsCache {
    map: HashMap<String, (IpAddr, Instant)>,
    order: VecDeque<String>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

static DNS_CACHE: StdMutex<Option<DnsCache>> = StdMutex::new(None);
static NYM_THREAD: StdMutex<Option<std::thread::JoinHandle<()>>> = StdMutex::new(None);

fn take_finished_nym_thread() -> Option<std::thread::JoinHandle<()>> {
    let mut slot = match NYM_THREAD.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    match slot.as_ref().map(|h| h.is_finished()) {
        Some(true) => slot.take(),
        _ => None,
    }
}

/// Wait for a proxy that was stopped, or whose tunnel failed, to exit. Until
/// then it holds the port: a start would be taken for a duplicate, or fail to
/// bind. False when it is still there after [`RESTART_WAIT`].
fn previous_proxy_is_gone() -> bool {
    let deadline = Instant::now() + RESTART_WAIT;
    loop {
        let state = NYM_STATE.load(Ordering::SeqCst);
        let stopping = NYM_STOP_REQUESTED.load(Ordering::SeqCst) && state != NYM_STOPPED;
        let slot = NYM_THREAD.lock().unwrap_or_else(|e| e.into_inner());
        let alive = slot.as_ref().is_some_and(|thread| !thread.is_finished());
        drop(slot);
        if !alive || !(stopping || state == NYM_FAILED) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Listen on `configured`, or on a free port when another program holds it.
///
/// A restart keeps the port of the previous run, because a running DarkIRC
/// daemon holds the proxy URL.
fn bind_socks(configured: u16) -> std::io::Result<std::net::TcpListener> {
    let bind = |port| std::net::TcpListener::bind(("127.0.0.1", port));
    let mut ports = SOCKS_PORT.lock().unwrap_or_else(|e| e.into_inner());
    let previous = ports.filter(|(asked, _)| *asked == configured);
    let listener = previous
        .and_then(|(_, bound)| bind(bound).ok())
        .map_or_else(|| bind(configured).or_else(|_| bind(0)), Ok)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?.port();
    if bound != configured {
        tracing::warn!("port {configured} is taken; the Nym proxy listens on {bound}");
    }
    *ports = Some((configured, bound));
    Ok(listener)
}

/// The port to dial for a Nym proxy that is configured on `configured`.
///
/// Returns `None` when Nym was displaced off `configured` by another local
/// process and is currently stopped, so callers refuse the dial rather than
/// falling back to the foreign process on `configured`.
pub(crate) fn bound_port(configured: u16) -> Option<u16> {
    let stopped = lifecycle_state() == NYM_STOPPED;
    match *SOCKS_PORT.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((asked, bound)) if asked == configured => {
            if !stopped {
                Some(bound)
            } else if bound != configured {
                None
            } else {
                Some(configured)
            }
        }
        _ => Some(configured),
    }
}

/// Start the in-process Nym SOCKS proxy on the given port, or on a free one
/// when that is taken (see [`bound_port`]).
///
/// Returns `Ok(true)` when a new bootstrap was kicked off, `Ok(false)` when a
/// proxy is already running or bootstrapping. Bootstrap proceeds on a
/// background thread; poll [`is_nym_running`] to observe it.
pub fn start_nym_proxy(socks_port: u16) -> Result<bool, crate::DarkfiWalletNativeError> {
    #[cfg(feature = "darkirc")]
    crate::darkirc_daemon::init_logging();
    let _ = crate::lightwallet_client::ring_crypto_provider().install_default();

    // Two proxies would fight over the port and the state.
    if !previous_proxy_is_gone() {
        return Err(crate::DarkfiWalletNativeError::NativeDrkUnavailable(
            "Nym is still stopping, try again in a moment".into(),
        ));
    }
    if let Some(h) = take_finished_nym_thread() {
        let _ = h.join();
    }

    if NYM_STATE
        .compare_exchange(
            NYM_STOPPED,
            NYM_BOOTSTRAPPING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_err()
        && NYM_STATE
            .compare_exchange(
                NYM_FAILED,
                NYM_BOOTSTRAPPING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
    {
        return Ok(false);
    }

    // Listen before bootstrap so readiness probes see a listening socket while
    // the mixnet client comes up (same reason as the Arti proxy).
    let listener = bind_socks(socks_port).map_err(|e| {
        NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
        crate::DarkfiWalletNativeError::NativeDrkUnavailable(format!("SOCKS bind failed: {e}"))
    })?;
    NYM_STOP_REQUESTED.store(false, Ordering::SeqCst);

    let handle = std::thread::Builder::new()
        .name("nym-proxy".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("nym-proxy-rt")
                    .enable_all()
                    .build()
                    .map_err(|e| format!("nym runtime: {e}"))?
                    .block_on(run_socks_proxy(listener))
            }));
            match result {
                Ok(Ok(())) => NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst),
                Ok(Err(e)) => {
                    tracing::error!("nym proxy exited with error: {e}");
                    NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
                }
                Err(payload) => {
                    let msg = payload
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".into());
                    tracing::error!("nym proxy thread panicked: {msg}");
                    NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
                }
            }
        })
        .map_err(|e| {
            NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
            crate::DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "failed to spawn nym thread: {e}"
            ))
        })?;

    if let Ok(mut slot) = NYM_THREAD.lock() {
        *slot = Some(handle);
    }

    Ok(true)
}

/// Request the Nym SOCKS proxy to stop. The accept loop exits on its next
/// iteration, shuts the tunnel down, and resets the state to `Stopped`.
pub fn stop_nym_proxy() {
    NYM_STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether the mixnet tunnel genuinely came up and the proxy is accepting.
pub fn is_nym_running() -> bool {
    lifecycle_state() == NYM_CONNECTED
}

/// [`NYM_STATE`], but stopped from the moment a stop is asked for. The proxy
/// takes a few seconds to close, and nobody may take it for a usable one then.
fn lifecycle_state() -> u8 {
    if NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
        return NYM_STOPPED;
    }
    NYM_STATE.load(Ordering::SeqCst)
}

/// Proxy lifecycle for UI progress: `stopped` | `bootstrapping` | `connected` |
/// `reconnecting` (a failed tunnel is being replaced) | `failed`.
pub fn nym_status() -> String {
    match lifecycle_state() {
        NYM_BOOTSTRAPPING => "bootstrapping",
        NYM_CONNECTED if NYM_REBUILDING.load(Ordering::SeqCst) => "reconnecting",
        NYM_CONNECTED => "connected",
        NYM_FAILED => "failed",
        _ => "stopped",
    }
    .to_string()
}

/// Drop the cached mixnet tunnel on the next dial and forget DNS answers.
pub(crate) fn on_network_changed() {
    DROP_TUNNEL.store(true, Ordering::SeqCst);
    clear_dns_cache();
    if let Ok(mut last) = LAST_HEALTHY.lock() {
        *last = None;
    }
}

/// Forget DNS answers while the process is backgrounded. The tunnel stays up
/// so a quick resume does not pay for another bootstrap.
pub(crate) fn on_suspend() {
    clear_dns_cache();
}

/// Forget the tunnel's last health proof on return to the foreground.
/// `Instant` stops while the device sleeps, so a proof taken before suspend
/// can still look fresh. The tunnel and its live streams stay; if it died in
/// the background, the next failed dial probes it and replaces it.
pub(crate) fn on_resume() {
    if let Ok(mut last) = LAST_HEALTHY.lock() {
        *last = None;
    }
}

/// Block until the Nym tunnel is up (or `timeout` elapses / bootstrap failed).
#[cfg(test)]
pub fn wait_until_running(timeout: Duration) -> Result<(), crate::DarkfiWalletNativeError> {
    let deadline = Instant::now() + timeout;
    loop {
        if NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
            return Err(crate::DarkfiWalletNativeError::NativeDrkUnavailable(
                "Nym mixnet proxy was stopped".into(),
            ));
        }
        match NYM_STATE.load(Ordering::SeqCst) {
            NYM_CONNECTED => return Ok(()),
            NYM_FAILED => {
                return Err(crate::DarkfiWalletNativeError::NativeDrkUnavailable(
                    "Nym mixnet bootstrap failed".into(),
                ));
            }
            NYM_STOPPED => {
                return Err(crate::DarkfiWalletNativeError::NativeDrkUnavailable(
                    "Nym mixnet proxy is not running".into(),
                ));
            }
            _ => {
                if Instant::now() >= deadline {
                    return Err(crate::DarkfiWalletNativeError::NativeDrkUnavailable(
                        "Timed out waiting for Nym mixnet bootstrap".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
}

/// Bootstrap the tunnel and serve SOCKS5 CONNECT requests until stopped.
async fn run_socks_proxy(listener: std::net::TcpListener) -> Result<(), String> {
    let listener = TcpListener::from_std(listener).map_err(|e| format!("SOCKS listener: {e}"))?;
    tracing::info!("nym SOCKS listening; bootstrapping mixnet tunnel...");

    // A stop (e.g. the user continuing without Nym) abandons a slow bootstrap.
    // The directory fetch times out often on mobile; one failure used to kill
    // the proxy for the whole session, so DarkIRC never got a tunnel.
    let mut bootstrap_err = String::new();
    for attempt in 0..3 {
        if NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
            tracing::info!("nym bootstrap cancelled by stop request");
            return Ok(());
        }
        let tunnel_res = tokio::select! {
            res = get_tunnel() => res,
            _ = wait_for_stop() => {
                tracing::info!("nym bootstrap cancelled by stop request");
                return Ok(());
            }
        };
        match tunnel_res {
            Ok(_) => {
                bootstrap_err.clear();
                break;
            }
            Err(e) => {
                bootstrap_err = e;
                tracing::warn!("nym tunnel bootstrap failed (attempt {attempt}): {bootstrap_err}");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = wait_for_stop() => {
                        tracing::info!("nym bootstrap cancelled by stop request");
                        return Ok(());
                    }
                }
            }
        }
    }
    if !bootstrap_err.is_empty() {
        return Err(bootstrap_err);
    }
    NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
    tracing::info!("nym SOCKS proxy ready");

    struct TunnelCleanupGuard;
    impl Drop for TunnelCleanupGuard {
        fn drop(&mut self) {
            if let Ok(mut slot) = TUNNEL.try_lock() {
                drop(slot.tunnel.take());
            }
            clear_dns_cache();
        }
    }
    let _tunnel_guard = TunnelCleanupGuard;

    while !NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
        };
        match accepted {
            Ok((stream, _)) => {
                tokio::spawn(async move {
                    if let Err(e) = handle_socks_conn(stream).await {
                        // Info, not debug: a failed dial is why DarkIRC stays on
                        // "waiting for peers" after the tunnel itself is up.
                        // Redact any host/IP details before logging.
                        tracing::info!(
                            "nym SOCKS connection closed: {}",
                            crate::sync::redact_sync_error(&e)
                        );
                    }
                });
            }
            Err(e) => tracing::warn!("nym SOCKS accept error: {e}"),
        }
    }

    close_tunnel().await;
    Ok(())
}

/// Shut the tunnel down, but do not wait long for it. A dial that is building a
/// new tunnel holds the lock for minutes; it ends with the proxy's runtime.
async fn close_tunnel() {
    let close = async {
        let mut slot = TUNNEL.lock().await;
        if let Some((_, tunnel)) = slot.tunnel.take() {
            tunnel.shutdown().await;
        }
    };
    if tokio::time::timeout(CLOSE_TIMEOUT, close).await.is_err() {
        tracing::info!("Nym tunnel did not close in time; dropping it");
    }
    clear_dns_cache();
}

async fn wait_for_stop() {
    while !NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Minimal SOCKS5 CONNECT handler. Callers must log in with this process's
/// username and password (RFC 1929).
async fn handle_socks_conn(mut inbound: TcpStream) -> Result<(), String> {
    accept_socks_greeting(&mut inbound).await?;

    let mut req = [0u8; 4];
    inbound
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[0] != 0x05 {
        return Err("bad SOCKS5 request version".into());
    }
    if req[1] != 0x01 {
        let _ = inbound.write_all(&socks_reply(0x07)).await;
        return Err("unsupported SOCKS command".into());
    }

    let host: String = match req[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            inbound
                .read_exact(&mut addr)
                .await
                .map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            inbound
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut domain = vec![0u8; len[0] as usize];
            inbound
                .read_exact(&mut domain)
                .await
                .map_err(|e| e.to_string())?;
            String::from_utf8(domain).map_err(|e| e.to_string())?
        }
        0x04 => {
            let mut addr = [0u8; 16];
            inbound
                .read_exact(&mut addr)
                .await
                .map_err(|e| e.to_string())?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        other => {
            let _ = inbound.write_all(&socks_reply(0x08)).await;
            return Err(format!("unsupported SOCKS atyp {other}"));
        }
    };
    let mut port_bytes = [0u8; 2];
    inbound
        .read_exact(&mut port_bytes)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_bytes);

    // Onion services are only reachable over Tor; never fall back to clearnet.
    // Strip trailing DNS root dot(s) so `foo.onion.` is blocked identically to `foo.onion`.
    let normalized_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized_host.ends_with(".onion") || normalized_host == "onion" {
        let _ = inbound.write_all(&socks_reply(0x04)).await;
        return Err("Tor onion address rejected; Nym cannot reach .onion hosts".into());
    }

    let mut outbound = match nym_connect(&host, port).await {
        Ok(s) => s,
        Err(e) => {
            let _ = inbound.write_all(&socks_reply(0x04)).await;
            return Err(format!("Nym connect failed: {e}"));
        }
    };
    inbound
        .write_all(&socks_reply(0x00))
        .await
        .map_err(|e| e.to_string())?;

    tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// SOCKS5 reply with the given status and a dummy bound address (0.0.0.0:0).
fn socks_reply(status: u8) -> [u8; 10] {
    [0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// The shared tunnel, bootstrapping one if none is cached. The lock is held
/// during bootstrap so concurrent callers wait for the same tunnel, and share
/// its failure.
async fn get_tunnel() -> Result<(u64, Tunnel), String> {
    let asked = Instant::now();
    let mut slot = TUNNEL.lock().await;
    if let Some(error) = slot.failed_since(asked) {
        return Err(error);
    }
    if DROP_TUNNEL.swap(false, Ordering::SeqCst) {
        if let Some((_, tunnel)) = slot.tunnel.take() {
            tracing::info!("dropping Nym tunnel after a network change");
            tokio::spawn(async move { tunnel.shutdown().await });
        }
        clear_dns_cache();
    }
    if let Some((gen, tunnel)) = &slot.tunnel {
        return Ok((*gen, tunnel.clone()));
    }
    let discard = |tunnel: Tunnel| {
        tokio::spawn(async move { tunnel.shutdown().await });
    };
    let build = async {
        let tunnel = first_working(build_tunnel, carries_traffic, discard).await?;
        // `close_tunnel` may have given up on this build already.
        if NYM_STOP_REQUESTED.load(Ordering::SeqCst) {
            discard(tunnel);
            return Err("Nym proxy stopping".into());
        }
        Ok(tunnel)
    };
    fill_slot(&mut slot, build).await
}

impl<T> TunnelSlot<T> {
    /// The error of a build that failed after `asked`.
    fn failed_since(&self, asked: Instant) -> Option<String> {
        self.failed
            .as_ref()
            .filter(|(at, _)| *at > asked)
            .map(|(_, error)| error.clone())
    }
}

/// Build a tunnel into the empty `slot`.
///
/// A failure never ends the proxy. The first tunnel of a start is tried again
/// by the proxy itself, a replacement by the next dial; the status stays
/// `reconnecting` until then.
async fn fill_slot<T: Clone>(
    slot: &mut TunnelSlot<T>,
    build: impl std::future::Future<Output = Result<T, String>>,
) -> Result<(u64, T), String> {
    tracing::info!("bootstrapping Nym mixnet tunnel");
    let start = Instant::now();
    let rebuilding = NYM_STATE.load(Ordering::SeqCst) == NYM_CONNECTED;
    NYM_REBUILDING.store(rebuilding, Ordering::SeqCst);
    let tunnel = build
        .await
        .inspect_err(|e| slot.failed = Some((Instant::now(), e.clone())))?;
    NYM_REBUILDING.store(false, Ordering::SeqCst);
    // The tunnel has just carried traffic, so a network change that was
    // reported during the build says nothing about it. The platforms report one
    // at launch, which used to cost every start its first tunnel.
    DROP_TUNNEL.store(false, Ordering::SeqCst);
    tracing::info!("Nym mixnet tunnel ready in {:?}", start.elapsed());
    let gen = slot.next_gen;
    slot.next_gen += 1;
    slot.tunnel = Some((gen, tunnel.clone()));
    slot.failed = None;
    NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
    mark_healthy(gen);
    Ok((gen, tunnel))
}

async fn build_tunnel() -> Result<Tunnel, String> {
    match tokio::time::timeout(BOOTSTRAP_TIMEOUT, Tunnel::builder().build()).await {
        Ok(Ok(tunnel)) => Ok(tunnel),
        Ok(Err(e)) => Err(format!("failed to bootstrap Nym mixnet tunnel: {e}")),
        Err(_) => Err("Nym mixnet tunnel bootstrap timed out".to_string()),
    }
}

/// The first tunnel that carries traffic. Some exit gateways never answer, and
/// some accept a tunnel and then forward nothing. A caller given one of those
/// waits for its own timeouts, over and over, before the tunnel is replaced.
///
/// At most two attempts run at once. Dropping the slower one closes it.
async fn first_working<T: Clone, B, P>(
    build: impl Fn() -> B,
    works: impl Fn(T) -> P,
    discard: impl Fn(T),
) -> Result<T, String>
where
    B: std::future::Future<Output = Result<T, String>>,
    P: std::future::Future<Output = bool>,
{
    let (build, works, discard) = (&build, &works, &discard);
    let attempt = |pause: Duration| async move {
        tokio::time::sleep(pause).await;
        let tunnel = build().await?;
        if works(tunnel.clone()).await {
            return Ok(tunnel);
        }
        discard(tunnel);
        Err("Nym exit gateway forwards no traffic".to_string())
    };
    let mut running = FuturesUnordered::new();
    running.push(attempt(Duration::ZERO));
    let mut left = TUNNEL_ATTEMPTS - 1;
    loop {
        let slow = tokio::time::sleep(SECOND_ATTEMPT_AFTER);
        let pause = tokio::select! {
            Some(done) = running.next() => match done {
                Err(e) if left > 0 || !running.is_empty() => {
                    tracing::warn!("Nym tunnel attempt failed: {e}");
                    ATTEMPT_PAUSE
                }
                done => return done,
            },
            _ = slow, if left > 0 && running.len() == 1 => {
                tracing::warn!("Nym exit gateway is slow to answer; trying another alongside");
                Duration::ZERO
            }
        };
        if left > 0 {
            left -= 1;
            running.push(attempt(pause));
        }
    }
}

/// Whether a DNS lookup through `tunnel` gets an answer.
async fn carries_traffic(tunnel: Tunnel) -> bool {
    lookup(&tunnel, HEALTH_PROBE_HOST, RecordType::A)
        .await
        .is_ok()
}

/// Discard the cached tunnel if it is still generation `gen`, so the next
/// call bootstraps a fresh one. The stale tunnel shuts down in the background.
async fn invalidate_tunnel(gen: u64) {
    let mut slot = TUNNEL.lock().await;
    if matches!(&slot.tunnel, Some((g, _)) if *g == gen) {
        tracing::warn!("Nym tunnel failed; discarding it and clearing the DNS cache");
        if let Some((_, tunnel)) = slot.tunnel.take() {
            tokio::spawn(async move { tunnel.shutdown().await });
        }
        clear_dns_cache();
    }
}

/// Open a TCP stream to (host, port) through the mixnet.
///
/// A failed connect only discards the shared tunnel when a health probe shows
/// the tunnel itself is dead: P2P callers routinely dial offline peers, and
/// rebuilding on each of those would drop every other live connection.
async fn nym_connect(host: &str, port: u16) -> Result<MixTcpStream, String> {
    let (gen, tunnel) = get_tunnel().await?;

    // One dead or slow name is normal (old hostlist entries), so a failed
    // lookup drops the tunnel only when the tunnel itself is dead. Dropping it
    // on every DNS miss tears down in-flight peer dials and leaves DarkIRC on
    // "waiting for peers" forever.
    let resolved = unless_dead(
        DNS_SLOW,
        resolve_over_nym(&tunnel, host),
        carries_traffic(tunnel.clone()),
        tunnel_is_healthy(gen, &tunnel),
    )
    .await;
    let Some(resolved) = resolved else {
        invalidate_tunnel(gen).await;
        return Err(TUNNEL_DEAD.to_string());
    };
    let ip = resolved?.ok_or("no A/AAAA record from mixnet DNS")?;

    let connect = async {
        let connect = tunnel.tcp_connect(SocketAddr::new(ip, port));
        match tokio::time::timeout(TCP_CONNECT_TIMEOUT, connect).await {
            Ok(connected) => connected.map_err(|e| format!("mixnet TCP connect failed: {e}")),
            Err(_) => Err("mixnet TCP connect timed out".to_string()),
        }
    };
    let connected = unless_dead(
        TCP_CONNECT_SLOW,
        connect,
        carries_traffic(tunnel.clone()),
        tunnel_is_healthy(gen, &tunnel),
    )
    .await;
    match connected {
        Some(connected) => {
            if connected.is_ok() {
                mark_healthy(gen);
            }
            connected
        }
        None => {
            invalidate_tunnel(gen).await;
            Err(TUNNEL_DEAD.to_string())
        }
    }
}

/// Wait for `work`, but answer `None` when it is slow or fails and the tunnel
/// turns out to be dead. Work that is slow or fails over a live tunnel only
/// means that the destination is offline.
///
/// After `slow` without a result, `probe` asks the tunnel itself. A health
/// proof from before the wait says nothing then, so only a failure that comes
/// sooner may rely on `healthy`, which accepts a recent proof.
async fn unless_dead<T, E>(
    slow: Duration,
    work: impl std::future::Future<Output = Result<T, E>>,
    probe: impl std::future::Future<Output = bool>,
    healthy: impl std::future::Future<Output = bool>,
) -> Option<Result<T, E>> {
    tokio::pin!(work);
    tokio::pin!(probe);
    if let Ok(done) = tokio::time::timeout(slow, &mut work).await {
        return (done.is_ok() || healthy.await).then_some(done);
    }
    tokio::select! {
        done = &mut work => (done.is_ok() || probe.await).then_some(done),
        alive = &mut probe => if alive { Some(work.await) } else { None },
    }
}

fn mark_healthy(gen: u64) {
    if let Ok(mut last) = LAST_HEALTHY.lock() {
        *last = Some((gen, Instant::now()));
    }
}

/// First successful DNS answer. A fast UDP failure does not cancel TCP, and
/// a blackholed UDP query does not delay the TCP attempt.
async fn race_udp_tcp_dns<U, T>(udp: U, tcp: T) -> Result<Option<IpAddr>, String>
where
    U: std::future::Future<Output = Result<Option<IpAddr>, String>>,
    T: std::future::Future<Output = Result<Option<IpAddr>, String>>,
{
    tokio::pin!(udp);
    tokio::pin!(tcp);
    let mut udp_err: Option<String> = None;
    let mut tcp_err: Option<String> = None;
    loop {
        tokio::select! {
            res = &mut udp, if udp_err.is_none() => {
                match res {
                    Ok(answer) => return Ok(answer),
                    Err(e) => udp_err = Some(e),
                }
            }
            res = &mut tcp, if tcp_err.is_none() => {
                match res {
                    Ok(answer) => return Ok(answer),
                    Err(e) => tcp_err = Some(e),
                }
            }
        }
        if udp_err.is_some() && tcp_err.is_some() {
            return Err(format!(
                "udp: {}; tcp: {}",
                udp_err.unwrap_or_default(),
                tcp_err.unwrap_or_default()
            ));
        }
    }
}

/// Whether tunnel `gen` still carries traffic: recently proven, or answers a
/// fresh DNS query (UDP or TCP) through the mixnet.
async fn tunnel_is_healthy(gen: u64, tunnel: &Tunnel) -> bool {
    let recent = LAST_HEALTHY
        .lock()
        .ok()
        .and_then(|l| *l)
        .is_some_and(|(g, at)| g == gen && at.elapsed() < HEALTH_PROBE_INTERVAL);
    if recent {
        return true;
    }
    let healthy = carries_traffic(tunnel.clone()).await;
    if healthy {
        mark_healthy(gen);
    }
    healthy
}

/// Resolve `host` through the mixnet unless it is an IP literal or freshly
/// cached. Queries `A` first, then falls back cleanly to `AAAA` for IPv6-only
/// hosts. `Ok(None)` means no `A`/`AAAA` record exists (`Err` is a transport/DNS error).
async fn resolve_over_nym(tunnel: &Tunnel, host: &str) -> Result<Option<IpAddr>, String> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(Some(ip));
    }
    if let Some(ip) = dns_cache_get(host) {
        return Ok(Some(ip));
    }

    for record_type in [RecordType::A, RecordType::AAAA] {
        if let Some(ip) = lookup(tunnel, host, record_type).await? {
            dns_cache_put(host, ip);
            return Ok(Some(ip));
        }
    }
    Ok(None)
}

/// One lookup through the mixnet, over UDP and TCP at once.
async fn lookup(
    tunnel: &Tunnel,
    host: &str,
    record_type: RecordType,
) -> Result<Option<IpAddr>, String> {
    first_answer(|resolver| {
        race_udp_tcp_dns(
            dns_query(tunnel, host, resolver, record_type),
            dns_query_tcp(tunnel, host, resolver, record_type),
        )
    })
    .await
    .inspect_err(|e| {
        tracing::warn!(
            "mixnet DNS {record_type:?} lookup failed: {}",
            crate::sync::redact_sync_error(e)
        );
    })
}

/// The first answer from [`DNS_RESOLVERS`]. A resolver that has not answered
/// after [`RESOLVER_STAGGER`] stays in the race while the next one is asked.
async fn first_answer<F, Q>(query: F) -> Result<Option<IpAddr>, String>
where
    F: Fn([u8; 4]) -> Q,
    Q: std::future::Future<Output = Result<Option<IpAddr>, String>>,
{
    let query = &query;
    let mut queries: FuturesUnordered<_> = (0u32..)
        .zip(DNS_RESOLVERS)
        .map(|(turn, resolver)| async move {
            tokio::time::sleep(RESOLVER_STAGGER * turn).await;
            query(resolver).await
        })
        .collect();
    let first = async {
        let mut last_err = String::new();
        while let Some(answer) = queries.next().await {
            match answer {
                Ok(answer) => return Ok(answer),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    };
    tokio::time::timeout(DNS_TIMEOUT, first)
        .await
        .unwrap_or_else(|_| Err("mixnet DNS lookup timed out".to_string()))
}

/// One DNS query to `resolver` over a fresh tunnel UDP socket.
async fn dns_query(
    tunnel: &Tunnel,
    host: &str,
    resolver: [u8; 4],
    record_type: RecordType,
) -> Result<Option<IpAddr>, String> {
    let udp = tunnel.udp_socket().await.map_err(|e| e.to_string())?;
    let (txid, bytes) = dns_query_bytes_for(host, record_type)?;
    let resolver_addr = SocketAddr::from((resolver, 53));
    udp.send_to(&bytes, resolver_addr)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    for _ in 0..4 {
        let (len, src) = udp.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
        if src != resolver_addr {
            tracing::warn!(
                "ignoring unexpected DNS UDP responder {src} (expected {resolver_addr})"
            );
            continue;
        }
        let response = Message::from_vec(&buf[..len]).map_err(|e| e.to_string())?;
        return parse_dns_response(&response, txid, true);
    }
    Err(format!(
        "DNS UDP responses did not match expected resolver {resolver_addr}"
    ))
}

/// DNS over TCP (RFC 1035 length prefix) through the mixnet. Used when UDP
/// to the resolver does not return or is truncated.
async fn dns_query_tcp(
    tunnel: &Tunnel,
    host: &str,
    resolver: [u8; 4],
    record_type: RecordType,
) -> Result<Option<IpAddr>, String> {
    let mut tcp = tunnel
        .tcp_connect(SocketAddr::from((resolver, 53)))
        .await
        .map_err(|e| e.to_string())?;
    let (txid, bytes) = dns_query_bytes_for(host, record_type)?;
    if bytes.len() > u16::MAX as usize {
        return Err("DNS query too large".into());
    }
    tcp.write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_all(&bytes).await.map_err(|e| e.to_string())?;
    let mut len_buf = [0u8; 2];
    tcp.read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let n = u16::from_be_bytes(len_buf) as usize;
    if n == 0 || n > 4096 {
        return Err(format!("DNS TCP response length {n}"));
    }
    let mut buf = vec![0u8; n];
    tcp.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    let response = Message::from_vec(&buf).map_err(|e| e.to_string())?;
    parse_dns_response(&response, txid, false)
}

fn dns_query_bytes_for(host: &str, record_type: RecordType) -> Result<(u16, Vec<u8>), String> {
    let mut query = Message::query();
    let txid: u16 = rand::random();
    query.metadata.id = txid;
    query.metadata.recursion_desired = true;
    let name = Name::from_ascii(host).map_err(|e| e.to_string())?;
    query.add_query(Query::query(name, record_type));
    let bytes = query.to_vec().map_err(|e| e.to_string())?;
    Ok((txid, bytes))
}

#[cfg(test)]
fn dns_query_bytes(host: &str) -> Result<Vec<u8>, String> {
    dns_query_bytes_for(host, RecordType::A).map(|(_, bytes)| bytes)
}

fn parse_dns_response(
    response: &Message,
    expected_txid: u16,
    reject_truncated: bool,
) -> Result<Option<IpAddr>, String> {
    if response.metadata.id != expected_txid {
        return Err(format!(
            "DNS TXID mismatch: expected {expected_txid}, got {}",
            response.metadata.id
        ));
    }
    if reject_truncated && response.metadata.truncation {
        return Err("DNS UDP response truncated".into());
    }
    match response.metadata.response_code {
        ResponseCode::NoError => Ok(first_ip_record(response)),
        ResponseCode::NXDomain => Ok(None),
        other => Err(format!("DNS response error: {other:?}")),
    }
}

fn first_ip_record(msg: &Message) -> Option<IpAddr> {
    msg.answers
        .iter()
        .find_map(|record| match &record.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            _ => None,
        })
        .or_else(|| {
            msg.answers.iter().find_map(|record| match &record.data {
                RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                _ => None,
            })
        })
}

#[cfg(test)]
fn first_a_record(msg: &Message) -> Option<IpAddr> {
    first_ip_record(msg)
}

fn dns_cache_get(host: &str) -> Option<IpAddr> {
    let key = host.trim().to_ascii_lowercase();
    let cache = DNS_CACHE.lock().ok()?;
    let (ip, at) = cache.as_ref()?.map.get(&key)?;
    (at.elapsed() < DNS_TTL).then_some(*ip)
}

fn dns_cache_put(host: &str, ip: IpAddr) {
    let key = host.trim().to_ascii_lowercase();
    if let Ok(mut guard) = DNS_CACHE.lock() {
        let cache = guard.get_or_insert_with(DnsCache::new);
        let now = Instant::now();
        // Prune expired entries first.
        cache.map.retain(|_, (_, at)| at.elapsed() < DNS_TTL);
        cache.order.retain(|k| cache.map.contains_key(k));
        while cache.map.len() >= MAX_DNS_CACHE_ENTRIES && !cache.map.contains_key(&key) {
            if let Some(oldest) = cache.order.pop_front() {
                cache.map.remove(&oldest);
            } else {
                break;
            }
        }
        if !cache.map.contains_key(&key) {
            cache.order.push_back(key.clone());
        }
        cache.map.insert(key, (ip, now));
    }
}

fn clear_dns_cache() {
    if let Ok(mut cache) = DNS_CACHE.lock() {
        *cache = None;
    }
}

async fn accept_socks_greeting(inbound: &mut TcpStream) -> Result<(), String> {
    let mut head = [0u8; 2];
    inbound
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != 0x05 {
        return Err("not a SOCKS5 greeting".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    inbound
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    let method = crate::transport_manager::socks_method(&methods);
    inbound
        .write_all(&[0x05, method])
        .await
        .map_err(|e| e.to_string())?;
    if method == 0xff {
        return Err("no acceptable SOCKS5 method".into());
    }
    if method == 0x02 {
        let mut ver_ulen = [0u8; 2];
        inbound
            .read_exact(&mut ver_ulen)
            .await
            .map_err(|e| e.to_string())?;
        if ver_ulen[0] != 0x01 {
            return Err("bad SOCKS5 username/password version".into());
        }
        let mut user = vec![0u8; ver_ulen[1] as usize];
        inbound
            .read_exact(&mut user)
            .await
            .map_err(|e| e.to_string())?;
        let mut plen = [0u8; 1];
        inbound
            .read_exact(&mut plen)
            .await
            .map_err(|e| e.to_string())?;
        let mut pass = vec![0u8; plen[0] as usize];
        inbound
            .read_exact(&mut pass)
            .await
            .map_err(|e| e.to_string())?;
        let username = String::from_utf8(user).map_err(|e| e.to_string())?;
        let password = String::from_utf8(pass).map_err(|e| e.to_string())?;
        let ok = crate::transport_manager::socks_password_ok(&username, &password);
        inbound
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await
            .map_err(|e| e.to_string())?;
        if !ok {
            return Err("SOCKS5 username/password rejected".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{rdata, Name, RData, Record, RecordType};

    use super::*;

    #[test]
    fn first_a_record_skips_cname_and_picks_a() {
        let name = Name::from_str("example.com.").unwrap();
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name.clone(), RecordType::A));
        msg.add_answer(Record::from_rdata(
            name.clone(),
            300,
            RData::CNAME(rdata::CNAME(Name::from_str("alias.example.com.").unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        assert_eq!(
            first_a_record(&msg),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
    }

    #[test]
    fn first_a_record_none_when_no_a_answer() {
        assert_eq!(first_a_record(&Message::query()), None);
    }

    // Serialize tests that inspect or clear the process-wide DNS_CACHE.
    static DNS_CACHE_TEST_LOCK: StdMutex<()> = StdMutex::new(());

    #[test]
    fn dns_cache_round_trip() {
        let _guard = DNS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clear_dns_cache();
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        dns_cache_put("cache-test.example", ip);
        assert_eq!(dns_cache_get("cache-test.example"), Some(ip));
        assert_eq!(dns_cache_get("CACHE-TEST.EXAMPLE"), Some(ip));
        assert_eq!(dns_cache_get("cache-miss.example"), None);
        clear_dns_cache();
    }

    /// Returning to the foreground is not a network change: the tunnel, and
    /// the DarkIRC peer links it carries, must survive. Only the health proof,
    /// which can predate a deep sleep, is forgotten.
    #[test]
    fn resume_keeps_the_tunnel_and_forgets_its_health_proof() {
        let _guard = DNS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        DROP_TUNNEL.store(false, Ordering::SeqCst);
        mark_healthy(7);
        on_suspend();
        on_resume();
        assert!(!DROP_TUNNEL.load(Ordering::SeqCst));
        assert!(LAST_HEALTHY.lock().unwrap().is_none());
        on_network_changed();
        assert!(DROP_TUNNEL.swap(false, Ordering::SeqCst));
    }

    #[test]
    fn dns_cache_is_bounded() {
        let _guard = DNS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clear_dns_cache();
        for i in 0..(MAX_DNS_CACHE_ENTRIES + 32) {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8));
            dns_cache_put(&format!("host-{i}.example"), ip);
        }
        let len = DNS_CACHE
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, |c| c.map.len());
        assert_eq!(len, MAX_DNS_CACHE_ENTRIES);
        assert!(dns_cache_get("host-0.example").is_none());
        assert!(dns_cache_get(&format!("host-{}.example", MAX_DNS_CACHE_ENTRIES + 31)).is_some());
        clear_dns_cache();
    }

    #[test]
    fn parse_dns_response_validates_txid_rcode_tc_and_aaaa() {
        use std::net::Ipv6Addr;
        let name = Name::from_str("example.com.").unwrap();
        let mut msg = Message::new(42, MessageType::Response, OpCode::Query);
        msg.add_query(Query::query(name.clone(), RecordType::AAAA));
        msg.add_answer(Record::from_rdata(
            name,
            300,
            RData::AAAA(rdata::AAAA(Ipv6Addr::LOCALHOST)),
        ));

        // TXID mismatch rejected
        assert!(parse_dns_response(&msg, 99, true).is_err());

        // Matching TXID extracts AAAA cleanly
        assert_eq!(
            parse_dns_response(&msg, 42, true).unwrap(),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );

        // UDP truncation fails so TCP race can win
        msg.metadata.truncation = true;
        assert!(parse_dns_response(&msg, 42, true).is_err());
        assert!(parse_dns_response(&msg, 42, false).is_ok());
        msg.metadata.truncation = false;

        // SERVFAIL returns Err (failover to next resolver), NXDomain returns Ok(None)
        msg.metadata.response_code = ResponseCode::ServFail;
        assert!(parse_dns_response(&msg, 42, true).is_err());
        msg.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(parse_dns_response(&msg, 42, true).unwrap(), None);
    }

    // Serialize tests that read or set the process-wide proxy state.
    static NYM_STATE_TEST_LOCK: StdMutex<()> = StdMutex::new(());

    #[test]
    fn status_reports_stopped_before_start() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(nym_status(), "stopped");
    }

    /// The proxy needs seconds to close. The apps took it for a working one
    /// meanwhile, and told the user that Nym was connected.
    #[test]
    fn a_proxy_that_was_told_to_stop_is_not_connected() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
        assert!(is_nym_running());
        stop_nym_proxy();
        assert!(!is_nym_running());
        assert_eq!(nym_status(), "stopped");
        NYM_STOP_REQUESTED.store(false, Ordering::SeqCst);
        NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
    }

    /// The tunnel counter outlives a stop. The second start in a process then
    /// reported "failed" on its first error, while it was still trying.
    #[test]
    fn a_restart_is_not_failed_by_its_first_attempt() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let after_failed_build = |state: u8| {
            NYM_STATE.store(state, Ordering::SeqCst);
            let mut slot = empty_slot();
            let built = runtime.block_on(fill_slot(&mut slot, async { Err("offline".into()) }));
            assert!(built.is_err());
            NYM_STATE.swap(NYM_STOPPED, Ordering::SeqCst)
        };
        assert_eq!(after_failed_build(NYM_BOOTSTRAPPING), NYM_BOOTSTRAPPING);
    }

    fn empty_slot() -> TunnelSlot<u8> {
        TunnelSlot {
            tunnel: None,
            next_gen: 3,
            failed: None,
        }
    }

    /// Two seconds without a network, as in a lift, ended the proxy for good.
    #[test]
    fn a_failed_replacement_does_not_end_the_proxy() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut slot = empty_slot();
            NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);

            let before = Instant::now();
            let failed = fill_slot(&mut slot, async { Err("offline".into()) }).await;
            assert_eq!(failed, Err("offline".to_string()));
            assert_eq!(nym_status(), "reconnecting");
            // The dials that waited share the error, a later one builds again.
            assert_eq!(slot.failed_since(before), Some("offline".to_string()));
            assert_eq!(slot.failed_since(Instant::now()), None);

            let built = fill_slot(&mut slot, async { Ok(7) }).await;
            assert_eq!(built, Ok((3, 7)));
            assert_eq!(slot.failed_since(before), None);
            assert_eq!(nym_status(), "connected");
            NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
        });
    }

    /// The apps report a network change at launch, while the first tunnel is
    /// being built. The next dial then dropped that tunnel and built another.
    #[test]
    fn a_network_change_during_the_build_does_not_drop_the_new_tunnel() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _cache = DNS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            NYM_STATE.store(NYM_BOOTSTRAPPING, Ordering::SeqCst);
            let mut slot = empty_slot();
            let build = async {
                on_network_changed();
                Ok(7)
            };
            assert!(fill_slot(&mut slot, build).await.is_ok());
            NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
            assert!(!DROP_TUNNEL.load(Ordering::SeqCst));
            on_network_changed();
            assert!(DROP_TUNNEL.swap(false, Ordering::SeqCst));
        });
    }

    /// Another program holds the configured port. "Nym: failed" was all the
    /// user saw then, and the wallet kept dialling that program.
    #[test]
    fn a_taken_port_moves_the_proxy_and_every_dial_follows() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let other = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            other.set_nonblocking(true).unwrap();
            let configured = other.local_addr().unwrap().port();

            let ours = bind_socks(configured).unwrap();
            let bound = ours.local_addr().unwrap().port();
            assert_ne!(bound, configured);
            NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
            assert_eq!(bound_port(configured), Some(bound));
            assert_eq!(bound_port(bound), Some(bound));

            // The endpoint names the configured port, as a saved setting does.
            let endpoint = format!("socks5://127.0.0.1:{configured}/https://lw.example:443");
            let client = crate::lightwallet_client::LightwalletClient::from_endpoint_and_pin(
                &endpoint,
                Some([7; 32]),
            );
            let ours = TcpListener::from_std(ours).unwrap();
            // The client goes on until it was heard, or it hangs up after the dial.
            let greeted = async {
                let (mut dialled, _) = ours.accept().await.unwrap();
                let mut greeting = [0u8; 1];
                dialled.read_exact(&mut greeting).await.unwrap();
                (dialled, greeting)
            };
            let (dialled, greeting) = tokio::select! {
                greeted = greeted => greeted,
                answer = client.get_light_info() => panic!("no dial: {:?}", answer.err()),
            };
            assert_eq!(greeting, [0x05]);
            let elsewhere = other.accept().map(|_| ()).map_err(|e| e.kind());
            assert_eq!(elsewhere, Err(std::io::ErrorKind::WouldBlock));

            // A restart keeps the port, because DarkIRC holds the proxy URL.
            drop((dialled, ours, other));
            let again = bind_socks(configured).unwrap();
            assert_eq!(again.local_addr().unwrap().port(), bound);

            // Once stopped after displacement, do not fall back to the foreign port.
            NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
            assert_eq!(bound_port(configured), None);
            *SOCKS_PORT.lock().unwrap() = None;
        });
    }

    /// Once stop is requested after port displacement, `bound_port` must not
    /// revert to the configured port held by another local process, and client
    /// dials must refuse rather than offering RFC 1929 credentials to it.
    #[test]
    fn stop_after_port_displacement_refuses_dial_and_never_reverts_to_configured() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let other = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            other.set_nonblocking(true).unwrap();
            let configured = other.local_addr().unwrap().port();

            let ours = bind_socks(configured).unwrap();
            let bound = ours.local_addr().unwrap().port();
            assert_ne!(bound, configured);
            NYM_STOP_REQUESTED.store(false, Ordering::SeqCst);
            NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
            assert_eq!(bound_port(configured), Some(bound));

            // Stop requested while the proxy thread has not finished exiting.
            stop_nym_proxy();
            assert_eq!(bound_port(configured), None);

            let endpoint = format!("socks5://127.0.0.1:{configured}/https://lw.example:443");
            let client = crate::lightwallet_client::LightwalletClient::from_endpoint_and_pin(
                &endpoint,
                Some([7; 32]),
            );
            assert!(client.get_light_info().await.is_err());
            let accepted = other.accept().map(|_| ()).map_err(|e| e.kind());
            assert_eq!(accepted, Err(std::io::ErrorKind::WouldBlock));

            // Proxy has fully exited (state == STOPPED, stop flag cleared).
            NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
            NYM_STOP_REQUESTED.store(false, Ordering::SeqCst);
            assert_eq!(bound_port(configured), None);
            assert!(client.get_light_info().await.is_err());
            let accepted = other.accept().map(|_| ()).map_err(|e| e.kind());
            assert_eq!(accepted, Err(std::io::ErrorKind::WouldBlock));

            drop((ours, other));
            *SOCKS_PORT.lock().unwrap() = None;
        });
    }

    /// A stop waited for a dial that was building a new tunnel. A start in the
    /// meantime was taken for a duplicate, and no proxy ran after that.
    #[test]
    fn a_stop_does_not_wait_for_a_tunnel_being_built() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let _building = TUNNEL.lock().await;
            let closed = tokio::time::timeout(RESTART_WAIT, close_tunnel()).await;
            assert!(closed.is_ok());
        });
    }

    #[test]
    fn a_start_waits_until_a_failed_proxy_left_the_port() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let left = std::sync::Arc::new(AtomicBool::new(false));
        let leaving = std::sync::Arc::clone(&left);
        *NYM_THREAD.lock().unwrap() = Some(std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            leaving.store(true, Ordering::SeqCst);
        }));
        NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
        assert!(previous_proxy_is_gone());
        NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
        assert!(left.load(Ordering::SeqCst));
        NYM_THREAD.lock().unwrap().take();
    }

    /// A second proxy next to one that hangs could not bind the port, and the
    /// old one would overwrite its state. One that runs is not in the way.
    #[test]
    fn a_start_is_refused_only_while_the_old_proxy_hangs() {
        let _guard = NYM_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (end, wait) = std::sync::mpsc::channel::<()>();
        *NYM_THREAD.lock().unwrap() = Some(std::thread::spawn(move || {
            let _ = wait.recv();
        }));
        NYM_STATE.store(NYM_CONNECTED, Ordering::SeqCst);
        assert!(!start_nym_proxy(1).unwrap());
        NYM_STATE.store(NYM_FAILED, Ordering::SeqCst);
        assert!(start_nym_proxy(1).is_err());
        drop(end);
        assert!(previous_proxy_is_gone());
        NYM_STATE.store(NYM_STOPPED, Ordering::SeqCst);
        NYM_THREAD.lock().unwrap().take();
    }

    #[test]
    fn dns_query_bytes_is_a_recursive_a_query() {
        let bytes = dns_query_bytes("lilith0.dark.fi").unwrap();
        let msg = Message::from_vec(&bytes).unwrap();
        assert!(msg.metadata.recursion_desired);
        assert_eq!(msg.queries.len(), 1);
        assert_eq!(msg.queries[0].query_type(), RecordType::A);
    }

    const ANSWER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    /// A silent resolver costs one stagger, not its whole timeout.
    #[tokio::test]
    async fn a_silent_resolver_does_not_hold_up_the_lookup() {
        let started = Instant::now();
        let answer = first_answer(|resolver| async move {
            if resolver == DNS_RESOLVERS[0] {
                std::future::pending::<()>().await;
            }
            Ok(Some(ANSWER))
        })
        .await;
        assert_eq!(answer, Ok(Some(ANSWER)));
        assert!(started.elapsed() < RESOLVER_STAGGER * 2);
    }

    #[tokio::test]
    async fn only_one_resolver_is_asked_when_it_answers() {
        let asked = StdMutex::new(Vec::new());
        let answer = first_answer(|resolver| {
            asked.lock().unwrap().push(resolver);
            async { Ok(None) }
        })
        .await;
        assert_eq!(answer, Ok(None));
        assert_eq!(*asked.lock().unwrap(), [DNS_RESOLVERS[0]]);
    }

    /// A dead tunnel is noticed after one timeout for all resolvers together.
    #[tokio::test]
    async fn a_dead_tunnel_is_noticed_after_one_timeout() {
        let started = Instant::now();
        let answer = first_answer(|_| std::future::pending()).await;
        assert_eq!(answer, Err("mixnet DNS lookup timed out".to_string()));
        assert!(started.elapsed() < DNS_TIMEOUT + Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn an_exit_gateway_that_forwards_nothing_is_replaced() {
        let built = AtomicU8::new(0);
        let build = || async { Ok(built.fetch_add(1, Ordering::SeqCst)) };
        let discarded = StdMutex::new(Vec::new());
        let discard = |tunnel| discarded.lock().unwrap().push(tunnel);

        let working = first_working(build, |tunnel| async move { tunnel == 2 }, discard).await;
        assert_eq!(working, Ok(2));
        assert_eq!(*discarded.lock().unwrap(), [0, 1]);

        let none = first_working(build, |_| async { false }, discard).await;
        assert!(none.is_err());
        assert_eq!(built.load(Ordering::SeqCst), 3 + TUNNEL_ATTEMPTS as u8);
    }

    /// The directory is out of reach for a moment, for example right after the
    /// phone switched networks.
    #[tokio::test(start_paused = true)]
    async fn a_failed_attempt_is_tried_again() {
        let built = AtomicU8::new(0);
        let build = |fails: u8| {
            let turn = built.fetch_add(1, Ordering::SeqCst);
            async move {
                if turn < fails {
                    return Err("no network".to_string());
                }
                Ok(turn)
            }
        };
        let working = first_working(|| build(2), |_| async { true }, |_| {}).await;
        assert_eq!(working, Ok(2));

        built.store(0, Ordering::SeqCst);
        let never = first_working(|| build(u8::MAX), |_| async { true }, |_| {}).await;
        assert_eq!(never, Err("no network".to_string()));
        assert_eq!(built.load(Ordering::SeqCst), TUNNEL_ATTEMPTS as u8);
    }

    /// One gateway in ten never answers, and the SDK waits 75 seconds for it.
    #[tokio::test(start_paused = true)]
    async fn a_silent_exit_gateway_costs_twenty_seconds() {
        const HEALTHY: Duration = Duration::from_secs(9);
        let silent = Duration::from_secs(75);
        let started = tokio::time::Instant::now();
        let built = AtomicU8::new(0);
        // Counts the attempts that are running, also when one is dropped.
        let running = std::sync::Arc::new(());
        let most = AtomicU8::new(0);
        let build = |delays: &'static [Duration]| {
            let turn = built.fetch_add(1, Ordering::SeqCst);
            let mine = std::sync::Arc::clone(&running);
            most.fetch_max(
                std::sync::Arc::strong_count(&mine) as u8 - 1,
                Ordering::SeqCst,
            );
            async move {
                tokio::time::sleep(delays[usize::from(turn)]).await;
                drop(mine);
                Ok(turn)
            }
        };
        let works = |_| async { true };

        // The second attempt wins, and the silent one is dropped.
        let delays: &[Duration] = Box::leak(Box::new([silent, HEALTHY]));
        assert_eq!(first_working(|| build(delays), works, |_| {}).await, Ok(1));
        assert_eq!(started.elapsed(), SECOND_ATTEMPT_AFTER + HEALTHY);
        assert_eq!(std::sync::Arc::strong_count(&running), 1);

        // A gateway that is only slow may still win.
        built.store(0, Ordering::SeqCst);
        let slow: &[Duration] = Box::leak(Box::new([Duration::from_secs(25), HEALTHY]));
        assert_eq!(first_working(|| build(slow), works, |_| {}).await, Ok(0));

        // A quick one is not joined by another, and no more than two run.
        built.store(0, Ordering::SeqCst);
        assert_eq!(
            first_working(|| build(&[HEALTHY]), works, |_| {}).await,
            Ok(0)
        );
        assert_eq!(built.load(Ordering::SeqCst), 1);
        built.store(0, Ordering::SeqCst);
        let all_silent: &[Duration] = Box::leak(Box::new([silent; TUNNEL_ATTEMPTS]));
        assert_eq!(
            first_working(|| build(all_silent), works, |_| {}).await,
            Ok(0)
        );
        assert_eq!(most.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_slow_connect_ends_early_only_when_the_tunnel_is_dead() {
        let slow = || async {
            tokio::time::sleep(TCP_CONNECT_SLOW + Duration::from_secs(1)).await;
            Ok::<_, String>("connected")
        };
        let (dead, alive, quick) = tokio::join!(
            unless_dead(TCP_CONNECT_SLOW, slow(), async { false }, async { false }),
            unless_dead(TCP_CONNECT_SLOW, slow(), async { true }, async { true }),
            unless_dead(
                TCP_CONNECT_SLOW,
                async { Ok::<_, String>("connected") },
                async { false },
                async { false }
            ),
        );
        assert_eq!(dead, None);
        assert_eq!(alive, Some(Ok("connected")));
        assert_eq!(quick, Some(Ok("connected")));
    }

    /// A tunnel whose client is gone refuses every connect at once.
    #[tokio::test]
    async fn a_connect_that_fails_at_once_can_mean_a_dead_tunnel() {
        let refused = || async { Err::<(), _>("refused") };
        let slow = TCP_CONNECT_SLOW;
        let dead = unless_dead(slow, refused(), async { false }, async { false }).await;
        assert_eq!(dead, None);
        let offline = unless_dead(slow, refused(), async { true }, async { true }).await;
        assert_eq!(offline, Some(Err("refused")));
    }

    /// The tunnel worked a moment ago, then went silent. The lookup and the
    /// probe both time out, and the old proof must not keep the tunnel.
    #[tokio::test]
    async fn an_old_health_proof_does_not_excuse_a_silent_tunnel() {
        let silent = || first_answer(|_| std::future::pending());
        let started = Instant::now();
        let probe = async { silent().await.is_ok() };
        let outcome = unless_dead(DNS_SLOW, silent(), probe, async { true }).await;
        assert_eq!(outcome, None);
        assert!(started.elapsed() < DNS_SLOW + DNS_TIMEOUT + Duration::from_secs(1));
    }

    #[test]
    fn resolvers_are_distinct_public_servers() {
        let mut seen = DNS_RESOLVERS.to_vec();
        seen.dedup();
        assert_eq!(seen.len(), DNS_RESOLVERS.len());
        assert!(DNS_RESOLVERS.iter().all(|r| r[0] != 127 && r[0] != 10));
    }

    #[test]
    fn wait_fails_fast_when_never_started() {
        assert!(wait_until_running(Duration::from_millis(10)).is_err());
    }

    /// Live mainnet check that one tunnel keeps carrying traffic past lost
    /// packets: `cargo test -p blackhawk --features nym nym_live -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn nym_live_tunnel_outlives_lost_packets() {
        const REQUESTS: usize = 12;
        let answered = tokio::runtime::Runtime::new().unwrap().block_on(async {
            let tunnel = build_tunnel().await.unwrap();
            let mut answered = 0;
            for turn in 0..REQUESTS {
                let started = Instant::now();
                let answer = lookup(&tunnel, HEALTH_PROBE_HOST, RecordType::A).await;
                println!(
                    "lookup {turn}: {} in {:?}",
                    answer.is_ok(),
                    started.elapsed()
                );
                answered += usize::from(answer.is_ok());
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            tunnel.shutdown().await;
            answered
        });
        assert!(
            answered >= REQUESTS - 1,
            "{answered} of {REQUESTS} answered"
        );
    }

    /// Live mainnet check that an abandoned attempt leaves its gateway. A Nym
    /// client that keeps running sends cover traffic all the time.
    ///
    /// Idle HTTPS and DNS connections of the directory lookup stay for a while,
    /// also after a tunnel was closed.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn nym_live_dropped_attempt_stops() {
        let _ = crate::lightwallet_client::ring_crypto_provider().install_default();
        let mut abandoned = 0;
        for looks in [3, 6, 9, 12] {
            // The search for a near gateway opens short connections. Give up only
            // when one is held, which is the client's own.
            let give_up = async {
                let mut held = 0;
                while held < looks {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    held = if gateway_connections().is_empty() {
                        0
                    } else {
                        held + 1
                    };
                }
                gateway_connections()
            };
            let had = tokio::select! {
                built = build_tunnel() => {
                    println!("{looks} looks: built {:?}", built.is_ok());
                    Vec::new()
                }
                had = give_up => had,
            };
            tokio::time::sleep(Duration::from_secs(4)).await;
            let after = gateway_connections();
            println!("{looks} looks: had {had:?}, then {after:?}");
            assert_eq!(after, Vec::<String>::new());
            abandoned += usize::from(!had.is_empty());
        }
        assert!(abandoned > 0, "no attempt was abandoned with a gateway");
    }

    /// This process's connections, without those to web and DNS servers.
    fn gateway_connections() -> Vec<String> {
        let pid = std::process::id().to_string();
        let listed = std::process::Command::new("lsof")
            .args(["-nP", "-a", "-p", &pid, "-iTCP", "-sTCP:ESTABLISHED", "-Fn"])
            .output()
            .expect("lsof");
        String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter_map(|line| line.split_once("->"))
            .map(|(_, peer)| peer.to_string())
            .filter(|peer| !peer.ends_with(":443") && !peer.ends_with(":853"))
            .collect()
    }

    /// Live mainnet round trip: `cargo test -p blackhawk --features nym nym_live -- --ignored`.
    /// Another program holds the port that the proxy is asked to use.
    #[test]
    #[ignore]
    fn nym_live_http_through_socks() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("warn,nym_smolmix=info"))
            .with_writer(std::io::stderr)
            .try_init();
        let other = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let configured = other.local_addr().unwrap().port();
        assert!(start_nym_proxy(configured).unwrap());
        let port = bound_port(configured).unwrap();
        assert_ne!(port, configured);
        wait_until_running(Duration::from_secs(150)).unwrap();
        let body = tokio::runtime::Runtime::new().unwrap().block_on(async {
            let auth = crate::transport_manager::current_socks_auth();
            let mut s = tokio_socks::tcp::Socks5Stream::connect_with_password(
                ("127.0.0.1", port),
                ("example.com", 80),
                &auth.username,
                &auth.password,
            )
            .await
            .unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });
        stop_nym_proxy();
        assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    }

    #[cfg(test)]
    async fn socks_auth_greeting(c: &mut TcpStream) {
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut greet = [0u8; 2];
        c.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x02]);
        let auth = crate::transport_manager::current_socks_auth();
        let u = auth.username.as_bytes();
        let p = auth.password.as_bytes();
        let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
        auth_req.push(0x01);
        auth_req.push(u.len() as u8);
        auth_req.extend_from_slice(u);
        auth_req.push(p.len() as u8);
        auth_req.extend_from_slice(p);
        c.write_all(&auth_req).await.unwrap();
        let mut auth_reply = [0u8; 2];
        c.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [0x01, 0x00]);
    }

    #[tokio::test]
    async fn socks_rejects_onion_without_dialling() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            handle_socks_conn(s).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        socks_auth_greeting(&mut c).await;
        let host = b"abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&9067u16.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x04);
        assert!(server.await.unwrap().unwrap_err().contains("onion"));
    }

    #[tokio::test]
    async fn socks_rejects_trailing_dot_onion_without_dialling() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            handle_socks_conn(s).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        socks_auth_greeting(&mut c).await;
        let host = b"abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion.";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&9067u16.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x04);
        let err = server.await.unwrap().unwrap_err();
        assert!(err.contains("onion"));
        assert!(!err.contains("abcdefabcdef"));
    }
}
