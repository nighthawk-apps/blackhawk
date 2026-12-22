//! In-process Arti Tor integration for iOS and Android.
//!
//! Runs a real, in-process Arti SOCKS5 proxy on localhost. Outbound
//! connections accepted on the SOCKS port are dialled through a bootstrapped
//! [`arti_client::TorClient`] (the same arti-client build the vendored darkfi
//! `net` layer links), giving Tor-routed connectivity for wallet RPC and the
//! DarkIRC P2P transport without an external Tor app.
//!
//! NOTE: status is derived from the *actual* bootstrap result — it never
//! reports `Connected` unless the Tor client genuinely bootstrapped. A failed
//! bootstrap surfaces as `Failed`, so the UI cannot misrepresent Tor coverage.

use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc, Mutex, OnceLock,
};

use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{StreamPrefs, TorClient, TorClientConfig};
use async_compat::CompatExt;
use futures::{AsyncReadExt, AsyncWriteExt};
use smol::net::{TcpListener, TcpStream};

static ARTI_STORAGE_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();

/// App cache directory used for Arti state + cache (set at wallet open).
pub fn set_arti_storage_dir(path: std::path::PathBuf) {
    let _ = ARTI_STORAGE_DIR.set(path);
}

fn arti_dirs() -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let base = ARTI_STORAGE_DIR.get().cloned().ok_or_else(|| {
        "Tor was requested but no app cache directory is configured for Arti storage".to_string()
    })?;
    let state_dir = base.join("arti").join("state");
    let cache_dir = base.join("arti").join("cache");
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("arti state_dir: {e}"))?;
    std::fs::create_dir_all(&cache_dir).map_err(|e| format!("arti cache_dir: {e}"))?;
    Ok((state_dir, cache_dir))
}

/// Proxy lifecycle, exposed as a single atomic for cheap status polling.
const ARTI_STOPPED: u8 = 0;
const ARTI_BOOTSTRAPPING: u8 = 1;
const ARTI_CONNECTED: u8 = 2;
const ARTI_FAILED: u8 = 3;

static ARTI_STATE: AtomicU8 = AtomicU8::new(ARTI_STOPPED);

/// Set when a stop has been requested so the accept loop can wind down.
static ARTI_STOP_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Join handle for the single arti-proxy thread. Retries join a finished
/// thread before spawning again so we never run two proxies (or tear down
/// while a second start races into Arti).
static ARTI_THREAD: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

fn take_finished_arti_thread() -> Option<std::thread::JoinHandle<()>> {
    let mut slot = match ARTI_THREAD.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    match slot.as_ref().map(|h| h.is_finished()) {
        Some(true) => slot.take(),
        _ => None,
    }
}

/// Start the in-process Arti SOCKS proxy on the given port.
///
/// Returns `Ok(true)` when a new proxy bootstrap was kicked off, `Ok(false)`
/// when one is already running/bootstrapping. The actual bootstrap proceeds on
/// a background thread; poll [`is_arti_running`] / the FFI status to observe
/// real progress.
pub fn start_arti_proxy(socks_port: u16) -> Result<bool, crate::DarkfiWalletNativeError> {
    #[cfg(feature = "darkirc")]
    crate::darkirc_daemon::init_logging();
    // rustls 0.23 requires an explicit process-level CryptoProvider when both
    // `ring` and `aws-lc-rs` may be pulled in transitively (Arti + tonic).
    let _ = crate::lightwallet_client::ring_crypto_provider().install_default();

    // A pending stop is still winding down the previous proxy; let it exit
    // so this start is not mistaken for a duplicate.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while ARTI_STOP_REQUESTED.load(Ordering::SeqCst)
        && !matches!(
            ARTI_STATE.load(Ordering::SeqCst),
            ARTI_STOPPED | ARTI_FAILED
        )
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // Reap a previous proxy thread that already exited (Failed / Stopped) so a
    // Retry cannot overlap with teardown — that race SIGSEGV'd Arti on x86_64
    // emulator builds during F-Droid review of 3.00.018.
    if let Some(h) = take_finished_arti_thread() {
        let _ = h.join();
    }

    // Only one proxy at a time; transition STOPPED/FAILED -> BOOTSTRAPPING atomically.
    if ARTI_STATE
        .compare_exchange(
            ARTI_STOPPED,
            ARTI_BOOTSTRAPPING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_err()
        && ARTI_STATE
            .compare_exchange(
                ARTI_FAILED,
                ARTI_BOOTSTRAPPING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
    {
        return Ok(false);
    }

    ARTI_STOP_REQUESTED.store(false, Ordering::SeqCst);

    let handle = std::thread::Builder::new()
        .name("arti-proxy".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                smol::block_on(run_socks_proxy(socks_port))
            }));
            match result {
                Ok(Ok(())) => {
                    ARTI_STATE.store(ARTI_STOPPED, Ordering::SeqCst);
                }
                Ok(Err(e)) => {
                    tracing::error!("arti proxy exited with error: {e}");
                    ARTI_STATE.store(ARTI_FAILED, Ordering::SeqCst);
                }
                Err(_) => {
                    tracing::error!("arti proxy thread panicked");
                    ARTI_STATE.store(ARTI_FAILED, Ordering::SeqCst);
                }
            }
        })
        .map_err(|e| {
            ARTI_STATE.store(ARTI_FAILED, Ordering::SeqCst);
            crate::DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "failed to spawn arti thread: {e}"
            ))
        })?;

    let mut slot = match ARTI_THREAD.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    *slot = Some(handle);

    Ok(true)
}

/// Request the Arti SOCKS proxy to stop. The accept loop exits on its next
/// iteration and the background thread resets the state to `Stopped`.
pub fn stop_arti_proxy() {
    ARTI_STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether the proxy has *genuinely* bootstrapped and is accepting connections.
pub fn is_arti_running() -> bool {
    ARTI_STATE.load(Ordering::SeqCst) == ARTI_CONNECTED
}

/// Bootstrap failed or the proxy is not running; dials through the SOCKS route
/// cannot succeed until it is restarted.
pub fn arti_failed() -> bool {
    matches!(
        ARTI_STATE.load(Ordering::SeqCst),
        ARTI_FAILED | ARTI_STOPPED
    )
}

/// `connected` | `bootstrapping` | `failed` | `stopped`.
pub(crate) fn arti_phase() -> &'static str {
    match ARTI_STATE.load(Ordering::SeqCst) {
        ARTI_CONNECTED => "connected",
        ARTI_BOOTSTRAPPING => "bootstrapping",
        ARTI_FAILED => "failed",
        _ => "stopped",
    }
}

/// Arti redials new streams itself. Wallet gRPC channels are dropped by the
/// lightwallet client pool; this hook only records that circuits should be fresh.
pub(crate) fn on_network_changed() {
    tracing::info!("Tor network change; next streams use a new circuit");
}

pub(crate) fn on_suspend() {
    tracing::debug!("Tor proxy suspended with the process");
}

/// Bootstrap the Tor client and serve SOCKS5 CONNECT requests until stopped.
async fn run_socks_proxy(socks_port: u16) -> Result<(), String> {
    // Resolve storage *before* bind so a missing cache dir fails closed without
    // briefly advertising a SOCKS port that vanishes before Android probes it.
    let (state_dir, cache_dir) = arti_dirs()?;
    if ARTI_STOP_REQUESTED.load(Ordering::SeqCst) {
        return Ok(());
    }

    // Bind the SOCKS port *before* Tor bootstrap. Bootstrap can take 10–60s on
    // first launch; if we only listen afterwards, Android readiness probes
    // (30s) time out and darkirc/lightwalletd fail closed with "no SOCKS".
    // A listening socket accepts TCP probes while we bootstrap; CONNECT
    // handling starts only once the client is ready below.
    let listener = TcpListener::bind(("127.0.0.1", socks_port))
        .await
        .map_err(|e| format!("SOCKS bind on 127.0.0.1:{socks_port} failed: {e}"))?;
    tracing::info!("arti SOCKS bound on 127.0.0.1:{socks_port}; bootstrapping Tor client...");

    let mut builder = TorClientConfigBuilder::from_directories(state_dir, cache_dir);
    builder.address_filter().allow_onion_addrs(true);
    let config: TorClientConfig = builder
        .build()
        .map_err(|e| format!("Tor config (onion must be enabled): {e}"))?;

    // Poll stop during bootstrap so splash "Continue without Tor" / Retry can
    // abandon a hung create_bootstrapped instead of leaving BOOTSTRAPPING forever.
    let bootstrap = async {
        TorClient::create_bootstrapped(config)
            .await
            .map_err(|e| format!("Tor bootstrap failed: {e}"))
    };
    futures::pin_mut!(bootstrap);
    let tor_client: Arc<TorClient<tor_rtcompat::PreferredRuntime>> = loop {
        if ARTI_STOP_REQUESTED.load(Ordering::SeqCst) {
            return Ok(());
        }
        let tick = smol::Timer::after(std::time::Duration::from_millis(500));
        match smol::future::race(async { Some(bootstrap.as_mut().await) }, async {
            tick.await;
            None
        })
        .await
        {
            Some(result) => break result?,
            None => continue,
        }
    };

    if ARTI_STOP_REQUESTED.load(Ordering::SeqCst) {
        return Ok(());
    }

    ARTI_STATE.store(ARTI_CONNECTED, Ordering::SeqCst);
    tracing::info!("arti SOCKS proxy bootstrapped and ready on 127.0.0.1:{socks_port}");

    loop {
        if ARTI_STOP_REQUESTED.load(Ordering::SeqCst) {
            break;
        }

        // Bounded accept so we periodically re-check the stop flag.
        let accept = listener.accept();
        let timeout = smol::Timer::after(std::time::Duration::from_secs(1));
        let stream = match smol::future::race(async { Some(accept.await) }, async {
            timeout.await;
            None
        })
        .await
        {
            Some(Ok((stream, _addr))) => stream,
            Some(Err(e)) => {
                tracing::warn!("arti SOCKS accept error: {e}");
                continue;
            }
            None => continue,
        };

        let client = tor_client.isolated_client();
        smol::spawn(async move {
            if let Err(e) = handle_socks_conn(stream, client).await {
                tracing::debug!("arti SOCKS connection closed: {e}");
            }
        })
        .detach();
    }

    Ok(())
}

/// Minimal SOCKS5 CONNECT handler. Callers must log in with this process's
/// username and password (RFC 1929).
async fn handle_socks_conn(
    mut inbound: TcpStream,
    tor_client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
) -> Result<(), String> {
    accept_socks_greeting(&mut inbound).await?;

    // --- Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT ---
    let mut req = [0u8; 4];
    inbound
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[0] != 0x05 {
        return Err("bad SOCKS5 request version".into());
    }
    if req[1] != 0x01 {
        // Only CONNECT is supported; reply "command not supported".
        let _ = inbound
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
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
            let _ = inbound
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(format!("unsupported SOCKS atyp {other}"));
        }
    };

    let mut port_bytes = [0u8; 2];
    inbound
        .read_exact(&mut port_bytes)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_bytes);

    // --- Dial the target through Tor (onion enabled; never fall back to clearnet) ---
    let mut prefs = StreamPrefs::new();
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    let tor_stream = match tor_client
        .connect_with_prefs((host.as_str(), port), &prefs)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            // Reply "host unreachable".
            let _ = inbound
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(format!("Tor connect failed: {e}"));
        }
    };

    // Success reply with a dummy bound address (0.0.0.0:0).
    inbound
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;

    relay(inbound, tor_stream).await;
    Ok(())
}

/// Pipe bytes both ways until both sides are done. A Tor stream keeps a partly
/// filled cell back until it is flushed, and `tokio`'s copy flushes whenever
/// its source has nothing more to give; `futures::io::copy` only does at the
/// end, which left every request waiting for an answer that never came.
async fn relay(
    inbound: impl futures::AsyncRead + futures::AsyncWrite + Unpin,
    outbound: impl futures::AsyncRead + futures::AsyncWrite + Unpin,
) {
    let _ = tokio::io::copy_bidirectional(&mut inbound.compat(), &mut outbound.compat()).await;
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
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{ready, Context, Poll};

    /// Sends nothing until it is flushed, as an Arti `DataStream` does with a
    /// partly filled cell.
    struct HoldsUntilFlushed {
        stream: TcpStream,
        held: Vec<u8>,
    }

    impl futures::AsyncRead for HoldsUntilFlushed {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl futures::AsyncWrite for HoldsUntilFlushed {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.held.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            while !this.held.is_empty() {
                let sent = ready!(Pin::new(&mut this.stream).poll_write(cx, &this.held))?;
                this.held.drain(..sent);
            }
            Pin::new(&mut this.stream).poll_flush(cx)
        }

        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.stream).poll_close(cx)
        }
    }

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    /// A TLS hello is not a whole number of Tor cells, and the client waits for
    /// the answer before it sends more.
    #[test]
    fn a_request_is_answered_while_the_client_waits() {
        smol::block_on(async {
            let (mut client, inbound) = socket_pair().await;
            let (stream, mut server) = socket_pair().await;
            let piped = smol::spawn(relay(
                inbound,
                HoldsUntilFlushed {
                    stream,
                    held: Vec::new(),
                },
            ));
            let talk = async {
                for round in 0..3u8 {
                    let request = [round; 1_237];
                    client.write_all(&request).await.unwrap();
                    let mut got = [0xffu8; 1_237];
                    server.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, request);
                    server.write_all(b"answer").await.unwrap();
                    let mut answer = [0u8; 6];
                    client.read_exact(&mut answer).await.unwrap();
                    assert_eq!(&answer, b"answer");
                }
                // One side closing ends the other, and the relay with it.
                client.close().await.unwrap();
                assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);
                server.close().await.unwrap();
                piped.await;
                true
            };
            let too_long = async {
                smol::Timer::after(std::time::Duration::from_secs(5)).await;
                false
            };
            assert!(
                smol::future::or(talk, too_long).await,
                "the request never got through"
            );
        });
    }
}
