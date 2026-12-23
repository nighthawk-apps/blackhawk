use super::*;

/// Sliding-window client-side RPC throttle.
#[derive(Debug)]
pub struct SlidingWindowLimiter {
    stamps: Mutex<VecDeque<Instant>>,
    max_per_window: u32,
    window: Duration,
}

impl SlidingWindowLimiter {
    pub fn new(max_per_window: u32, window: Duration) -> Self {
        Self {
            stamps: Mutex::new(VecDeque::new()),
            max_per_window,
            window,
        }
    }

    pub fn try_acquire(&self) -> Result<(), String> {
        let now = Instant::now();
        let mut guard = self
            .stamps
            .lock()
            .map_err(|_| "rate limiter lock poisoned".to_string())?;
        while let Some(front) = guard.front() {
            if now.duration_since(*front) > self.window {
                guard.pop_front();
            } else {
                break;
            }
        }
        if guard.len() >= self.max_per_window as usize {
            return Err(format!(
                "rate limited: {} requests per {:?}",
                self.max_per_window, self.window
            ));
        }
        guard.push_back(now);
        Ok(())
    }

    /// Wait until a slot is free. A sync that needs more RPCs than the window
    /// allows must pause here; returning the limit error aborts the scan and
    /// the next cycle hits the same full window.
    pub async fn acquire(&self) -> Result<(), String> {
        let deadline = Instant::now() + self.window + Duration::from_secs(2);
        loop {
            match self.try_acquire() {
                Ok(()) => return Ok(()),
                Err(e) if e.starts_with("rate limited") => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    // smol executor — tokio::time::sleep panics outside Compat.
                    smol::Timer::after(Duration::from_millis(250)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Default per-message gRPC decode/encode cap (16 MiB). Covers every non-PIR
/// unary response and streamed frame (`CompactBlock`, `TreeState`,
/// `OmrDigestResponse`, `ZkasResponse`, `RawTransaction`) while bounding
/// pre-validation allocation from a hostile peer.
pub(super) const MAX_GRPC_DECODING_BYTES: usize = 16 * 1024 * 1024;

/// Outbound gRPC encoding cap (160 MiB) reserved for `RegisterDetectionKey`
/// UnifOMR v2 detection-key uploads (~30 MiB per key).
pub(super) const MAX_GRPC_ENCODING_BYTES: usize = 160 * 1024 * 1024;

pub(super) type LwdGrpcClient =
    lightwallet_proto::dark_fi_light_wallet_client::DarkFiLightWalletClient<
        tonic::transport::Channel,
    >;

pub(super) fn lwd_client(channel: tonic::transport::Channel) -> LwdGrpcClient {
    lightwallet_proto::dark_fi_light_wallet_client::DarkFiLightWalletClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_DECODING_BYTES)
        .max_encoding_message_size(MAX_GRPC_DECODING_BYTES)
}

/// Process-wide default SOCKS5 proxy for **remote** lightwalletd traffic.
///
/// Set at wallet bootstrap when `DrkBootstrapConfig.use_tor` is enabled (the
/// in-process arti proxy on `127.0.0.1:tor_socks_port`). Every
/// [`LightwalletClient`] constructed afterwards routes remote endpoints
/// through it — sync, broadcast, clue-directory lookups and bootstrap probes
/// all take the same Tor path, so no call site can accidentally leak the
/// device IP with a direct connection. Loopback endpoints stay direct.
pub(super) static DEFAULT_SOCKS5_PROXY: std::sync::RwLock<Option<(String, u16)>> =
    std::sync::RwLock::new(None);

/// Install (or clear) the process-wide SOCKS5 route for remote lightwalletd
/// traffic. Explicit `socks5://` endpoint URLs take precedence.
pub fn set_default_socks5_proxy(proxy: Option<(String, u16)>) {
    *DEFAULT_SOCKS5_PROXY
        .write()
        .unwrap_or_else(|e| e.into_inner()) = proxy;
    invalidate_lightwallet_client_pool();
}

pub(super) fn default_socks5_proxy_for(grpc_url: &str) -> Option<(String, u16)> {
    let host = extract_host_from_url(grpc_url);
    if is_loopback_host(host) {
        return None;
    }
    DEFAULT_SOCKS5_PROXY
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Client for the DarkFi lightwallet gRPC server.
///
/// This is designed to be used from the mobile sync engine. Each method
/// performs a single RPC call and returns the result.
///
/// ## Privacy features
///
/// - **Block range padding** (leak #4): All block range requests are rounded
///   up to power-of-2 bucket sizes so the server cannot infer the wallet's
///   exact birthday or age from the range endpoints.
///
/// - **TLS certificate pinning** (leak #6): When connecting to a known
///   lightwalletd server, the client can pin the server's TLS certificate
///   to prevent MITM attacks.
#[derive(Debug)]
pub struct LightwalletClient {
    pub(super) endpoint: String,
    /// Connection timeout for gRPC channel establishment.
    pub(super) connect_timeout: Duration,
    /// Per-request timeout.
    pub(super) request_timeout: Duration,
    /// SHA-256 hashes of accepted lightwalletd leaf certs (current + rotation).
    /// Empty = no pin (loopback / tests only).
    pub(super) tls_pins: Vec<[u8; 32]>,
    /// Optional SOCKS5 proxy `(host, port)` for Tor / privacy path.
    /// Set when the endpoint was a `socks5://proxy:port/dest:port` URL.
    pub(super) socks5_proxy: Option<(String, u16)>,
    /// S13: when true (default), refuse cleartext `http://` to remote hosts
    /// even when dialling via SOCKS5/Tor. Prefer `https://` + TLS pin.
    pub(super) require_https_over_socks: bool,
    /// Persistent cloneable gRPC channel — cleared on transport error so stale
    /// connections recover immediately on the next RPC.
    /// Pooled clients share one slot per endpoint, pin list, and SOCKS route.
    pub(super) channel: Arc<tokio::sync::Mutex<Option<tonic::transport::Channel>>>,
    /// RPC request metrics (chain tip, OMR, PIR, block requests).
    pub(super) metrics: Arc<RpcMetrics>,
    pub(super) omr_limiter: Arc<SlidingWindowLimiter>,
    pub(super) chain_tip_limiter: Arc<SlidingWindowLimiter>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ClientPoolKey {
    pub(super) endpoint: String,
    pub(super) pins: Vec<[u8; 32]>,
    pub(super) socks_host: String,
    pub(super) socks_port: u16,
}

#[derive(Clone)]
pub(super) struct SharedDial {
    pub(super) channel: Arc<tokio::sync::Mutex<Option<tonic::transport::Channel>>>,
    pub(super) metrics: Arc<RpcMetrics>,
    pub(super) omr_limiter: Arc<SlidingWindowLimiter>,
    pub(super) chain_tip_limiter: Arc<SlidingWindowLimiter>,
}

impl SharedDial {
    pub(super) fn new() -> Self {
        Self {
            channel: Arc::new(tokio::sync::Mutex::new(None)),
            metrics: Arc::new(RpcMetrics::default()),
            omr_limiter: Arc::new(SlidingWindowLimiter::new(
                LightwalletClient::OMR_RATE_LIMIT_PER_MIN,
                Duration::from_secs(60),
            )),
            chain_tip_limiter: Arc::new(SlidingWindowLimiter::new(
                LightwalletClient::CHAIN_TIP_RATE_LIMIT_PER_MIN,
                Duration::from_secs(60),
            )),
        }
    }
}

pub(super) fn client_pool() -> &'static Mutex<HashMap<ClientPoolKey, SharedDial>> {
    static POOL: std::sync::OnceLock<Mutex<HashMap<ClientPoolKey, SharedDial>>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn pin_memory() -> &'static Mutex<HashMap<String, Vec<[u8; 32]>>> {
    static PINS: std::sync::OnceLock<Mutex<HashMap<String, Vec<[u8; 32]>>>> =
        std::sync::OnceLock::new();
    PINS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Remember the full leaf-pin list for an endpoint. Later
/// [`LightwalletClient::from_endpoint_and_pin`] calls merge that list and
/// share one gRPC channel. Callers that never remember (unit tests) keep a
/// fresh client.
pub fn remember_tls_pins(endpoint: &str, pins: &[[u8; 32]]) {
    let key = normalize_lightwallet_url(endpoint);
    match pin_memory().lock() {
        Ok(mut guard) => {
            guard.insert(key, pins.to_vec());
        }
        Err(poisoned) => {
            poisoned.into_inner().insert(key, pins.to_vec());
        }
    }
}

pub(super) fn remembered_pins(endpoint: &str) -> Option<Vec<[u8; 32]>> {
    let key = normalize_lightwallet_url(endpoint);
    match pin_memory().lock() {
        Ok(guard) => guard.get(&key).cloned(),
        Err(poisoned) => poisoned.into_inner().get(&key).cloned(),
    }
}

pub(super) fn merge_pins(remembered: &[[u8; 32]], provided: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = remembered.to_vec();
    for pin in provided {
        if !out.contains(pin) {
            out.push(*pin);
        }
    }
    out
}

/// Drop pooled channels so the next dial observes a new SOCKS route or network.
pub fn invalidate_lightwallet_client_pool() {
    match client_pool().lock() {
        Ok(mut guard) => guard.clear(),
        Err(poisoned) => poisoned.into_inner().clear(),
    }
    clear_detection_key_pool();
}

pub(super) fn pool_key(
    endpoint: &str,
    pins: &[[u8; 32]],
    socks: &Option<(String, u16)>,
) -> ClientPoolKey {
    let (socks_host, socks_port) = match socks {
        Some((host, port)) => (host.clone(), *port),
        None => (String::new(), 0),
    };
    ClientPoolKey {
        endpoint: endpoint.to_string(),
        pins: pins.to_vec(),
        socks_host,
        socks_port,
    }
}

/// One pooled UnifOMR detection key. The handle and key are never logged.
pub(super) struct PooledDetectionKey {
    handle: Vec<u8>,
    expires_unix: u64,
}

impl Drop for PooledDetectionKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.handle.zeroize();
    }
}

type DetectionKeyPoolKey = (String, u8, [u8; 32]);
type DetectionKeyPoolMap = HashMap<DetectionKeyPoolKey, PooledDetectionKey>;

pub(super) fn detection_key_pool() -> &'static Mutex<DetectionKeyPoolMap> {
    static DETECTION_KEY_POOL: std::sync::OnceLock<Mutex<DetectionKeyPoolMap>> =
        std::sync::OnceLock::new();
    DETECTION_KEY_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Domain-separated pool identifier for one OMR detection secret on a network.
/// Never logs or exposes raw key bytes.
pub(crate) fn omr_secret_pool_tag(secret_bytes: &[u8], network: u8) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("darkfi-blackhawk omr-pool-tag v1");
    h.update(&[network]);
    h.update(secret_bytes);
    *h.finalize().as_bytes()
}

fn detection_pool_key(endpoint: &str, network: u8, secret_tag: [u8; 32]) -> (String, u8, [u8; 32]) {
    (normalize_lightwallet_url(endpoint), network, secret_tag)
}

/// Drop all pooled detection-key handles. Called on server switch, wallet close,
/// pool invalidation, and leaving strict OMR mode.
pub fn clear_detection_key_pool() {
    let mut guard = detection_key_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.clear();
}

/// Drop the pooled detection-key handle for one `(endpoint, network, secret_tag)` tuple.
pub(crate) fn clear_detection_key_pool_entry(endpoint: &str, network: u8, secret_tag: [u8; 32]) {
    let key = detection_pool_key(endpoint, network, secret_tag);
    let mut guard = detection_key_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.remove(&key);
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Handle for a detection key that has not expired. `None` when this process
/// has not registered one for `(endpoint, network, secret_tag)`, `expires_unix == 0`,
/// or the server-advertised expiry has passed.
pub(crate) fn fresh_detection_handle(
    endpoint: &str,
    network: u8,
    secret_tag: [u8; 32],
    now_unix: u64,
) -> Option<Vec<u8>> {
    let key = detection_pool_key(endpoint, network, secret_tag);
    let guard = detection_key_pool().lock().ok()?;
    let pooled = guard.get(&key)?;
    if pooled.handle.is_empty() {
        return None;
    }
    if pooled.expires_unix == 0 || pooled.expires_unix <= now_unix {
        return None;
    }
    Some(pooled.handle.clone())
}

pub(crate) fn store_detection_handle(
    endpoint: &str,
    network: u8,
    secret_tag: [u8; 32],
    handle: Vec<u8>,
    expires_unix: u64,
) {
    let key = detection_pool_key(endpoint, network, secret_tag);
    let mut guard = detection_key_pool()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if handle.is_empty() || expires_unix == 0 {
        guard.remove(&key);
        return;
    }
    // Overwriting drops the previous `PooledDetectionKey`, zeroizing its handle.
    guard.insert(
        key,
        PooledDetectionKey {
            handle,
            expires_unix,
        },
    );
}

/// `GetUnifOmrDigestFromPool` missed the handle or the server expired it.
pub(crate) fn pool_digest_needs_reregister(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("not_found")
        || lower.contains("not found")
        || lower.contains("notfound")
        || lower.contains("expired")
}

/// Output indexes that must carry the sender's clue, never the recipient clue.
pub fn non_payment_output_indexes(output_count: u32, payment_index: u32) -> Vec<u32> {
    (0..output_count)
        .filter(|idx| *idx != payment_index)
        .collect()
}

pub fn clues_for_indexes(
    indexes: &[u32],
    wallet_clue: &[u8],
) -> Vec<lightwallet_proto::OutputOmrClue> {
    indexes
        .iter()
        .copied()
        .map(|output_index| lightwallet_proto::OutputOmrClue {
            output_index,
            omr_clue: wallet_clue.to_vec(),
        })
        .collect()
}

/// One fresh clue ciphertext per output. Identical bytes are dropped by older
/// lightwalletd builds, which then omit the fee output from the digest.
pub fn fresh_clues_for_indexes(
    indexes: &[u32],
    pk: &crate::unifomr::RlwePublicKey,
) -> Vec<lightwallet_proto::OutputOmrClue> {
    indexes
        .iter()
        .copied()
        .map(|output_index| lightwallet_proto::OutputOmrClue {
            output_index,
            omr_clue: crate::unifomr::build_omr_clue_from_pk(pk),
        })
        .collect()
}

/// Chain tip notice from `GetChainTip` or `SubscribeBlocks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTipNotice {
    pub height: u32,
    pub hash: Vec<u8>,
    pub prev_hash: Vec<u8>,
    pub timestamp: u64,
}

/// One `CompactOutputBody` row.
#[derive(Debug, Clone)]
pub struct CompactOutputBodyDto {
    pub height: u32,
    pub hash: Vec<u8>,
    pub prev_hash: Vec<u8>,
    pub coin: Vec<u8>,
    pub encrypted_note: Vec<u8>,
    pub omr_clue: Vec<u8>,
    pub omr_metadata_enc: Vec<u8>,
    pub tx_hash: Vec<u8>,
    pub func_code: u32,
    /// Unix time of the block, 0 from a server that does not send it.
    pub timestamp: u64,
}
