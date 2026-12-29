use super::*;

pub(super) struct RpcAttemptErr {
    pub(super) message: String,
    pub(super) retryable: bool,
}

impl LightwalletClient {
    /// OMR requests allowed per minute before client-side throttling.
    pub const OMR_RATE_LIMIT_PER_MIN: u32 = 6;
    /// Chain tip requests allowed per minute before client-side throttling.
    /// An idle wallet already makes about 8 a minute, and sending or voting
    /// adds a few more. Past the limit a request waits for its turn.
    pub const CHAIN_TIP_RATE_LIMIT_PER_MIN: u32 = 30;

    /// Create an unpinned client targeting the given gRPC endpoint.
    ///
    /// The endpoint should be a URL like `http://127.0.0.1:9067`,
    /// `https://lightwallet.example.com:9067`, or Android Tor form
    /// `socks5://proxy_host:proxy_port/dest_host:dest_port`. Remote HTTPS
    /// needs a pin at connect time, so production callers use
    /// [`Self::from_endpoint_and_pins`].
    pub fn new(endpoint: &str) -> Self {
        Self::build(endpoint, Vec::new(), None)
    }

    /// Create a client that accepts any of `pins`: SHA-256 hashes of the
    /// server's **leaf certificate DER** (not SPKI). Passing the current and
    /// previous pin keeps clients working across a certificate rotation.
    ///
    /// PRIVACY: pinning stops a MITM from observing block range requests,
    /// detection keys, or transaction submissions.
    pub fn new_with_tls_pins(endpoint: &str, pins: Vec<[u8; 32]>) -> Self {
        Self::build(endpoint, pins, None)
    }

    /// Single-pin convenience for [`Self::new_with_tls_pins`].
    pub fn new_with_tls_pin(endpoint: &str, pin_sha256: [u8; 32]) -> Self {
        Self::new_with_tls_pins(endpoint, vec![pin_sha256])
    }

    /// Construct from endpoint + optional single pin (S8).
    pub fn from_endpoint_and_pin(endpoint: &str, pin: Option<[u8; 32]>) -> Self {
        Self::from_endpoint_and_pins(endpoint, pin.as_slice())
    }

    /// Production constructor. When the endpoint's full pin list was
    /// registered with [`remember_tls_pins`], `pins` are merged into it and the
    /// client shares one pooled gRPC channel, metrics and rate limiters with
    /// every other client for the same endpoint, pins and SOCKS route.
    /// Otherwise (unit tests) it returns a fresh, unpooled client.
    pub fn from_endpoint_and_pins(endpoint: &str, pins: &[[u8; 32]]) -> Self {
        let Some(remembered) = remembered_pins(endpoint) else {
            return Self::new_with_tls_pins(endpoint, pins.to_vec());
        };
        let pins = merge_pins(&remembered, pins);
        let parsed = parse_lightwallet_endpoint(endpoint);
        let socks5_proxy = parsed
            .socks5_proxy
            .or_else(|| default_socks5_proxy_for(&parsed.grpc_url));
        let key = pool_key(&parsed.grpc_url, &pins, &socks5_proxy);
        let shared = client_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert_with(SharedDial::new)
            .clone();
        Self::build(endpoint, pins, Some(shared))
    }

    fn build(endpoint: &str, tls_pins: Vec<[u8; 32]>, shared: Option<SharedDial>) -> Self {
        let parsed = parse_lightwallet_endpoint(endpoint);
        let socks5_proxy = parsed
            .socks5_proxy
            .or_else(|| default_socks5_proxy_for(&parsed.grpc_url));
        let shared = shared.unwrap_or_else(SharedDial::new);
        Self {
            endpoint: parsed.grpc_url,
            connect_timeout: if socks5_proxy.is_some() {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(10)
            },
            // Generous ceiling for UnifOMR v2 detection-key upload (~30 MiB) and
            // streaming Batch PIR over Tor/Nym mixnet circuits.
            request_timeout: Duration::from_secs(1800),
            tls_pins,
            socks5_proxy,
            require_https_over_socks: true,
            channel: shared.channel,
            metrics: shared.metrics,
            omr_limiter: shared.omr_limiter,
            chain_tip_limiter: shared.chain_tip_limiter,
        }
    }

    /// Access metrics recorded by this client.
    pub fn metrics(&self) -> Arc<RpcMetrics> {
        self.metrics.clone()
    }

    /// Allow cleartext remote endpoints over SOCKS5 (dev-only).
    ///
    /// Production should keep the default (`require_https_over_socks = true`).
    pub fn allow_cleartext_over_socks(mut self) -> Self {
        self.require_https_over_socks = false;
        self
    }

    /// Normalized gRPC endpoint this client dials (SOCKS form already unwrapped).
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Check if TLS certificate pinning is configured.
    pub fn has_tls_pin(&self) -> bool {
        !self.tls_pins.is_empty()
    }

    /// Get the primary pinned certificate hash, if configured.
    pub fn tls_pin(&self) -> Option<&[u8; 32]> {
        self.tls_pins.first()
    }

    /// Whether this client dials through a SOCKS5 proxy (Tor privacy path).
    pub fn has_socks5_proxy(&self) -> bool {
        self.socks5_proxy.is_some()
    }

    /// Convert from the tcp:// scheme used in DarkFi configs to http:// for tonic.
    pub(crate) fn grpc_endpoint(&self) -> String {
        // Endpoint is already normalized at construction (including socks5 rewrite).
        normalize_lightwallet_url(&self.endpoint)
    }

    /// S6/S8/S13 transport policy:
    /// - `http://` / cleartext: loopback only by default
    /// - remote cleartext via SOCKS5: refused when `require_https_over_socks`
    ///   (default true); opt out via [`Self::allow_cleartext_over_socks`]
    /// - `https://`: requires a TLS pin for remote hosts (even through SOCKS)
    pub(super) fn enforce_transport_policy(
        endpoint: &str,
        has_pin: bool,
        via_socks: bool,
        require_https_over_socks: bool,
    ) -> Result<(), String> {
        if crate::lightwallet_client::validation::url_has_userinfo(endpoint) {
            return Err("Refusing lightwallet endpoint URL with userinfo ('@')".into());
        }
        let parsed_url = url::Url::parse(endpoint)
            .map_err(|e| format!("Invalid lightwallet endpoint URL: {e}"))?;
        let is_https = parsed_url.scheme().eq_ignore_ascii_case("https");
        let is_http = parsed_url.scheme().eq_ignore_ascii_case("http");
        if !is_http && !is_https {
            return Err(format!(
                "Unsupported lightwallet endpoint scheme: {endpoint}"
            ));
        }
        let host = extract_host_from_url(endpoint);
        let loopback = is_loopback_host(host);
        if !loopback && !via_socks && crate::transport_manager::direct_disabled() {
            return Err(
                "Direct lightwallet connections are permanently disabled; configure Nym, Tor, or SOCKS5"
                    .into(),
            );
        }
        if is_http && !loopback {
            if via_socks && require_https_over_socks {
                return Err(
                    "Cleartext lightwallet over SOCKS5 is disabled (require_https_over_socks). \
                     Use https:// (with TLS pin) even through Tor, or call allow_cleartext_over_socks() for dev."
                        .into(),
                );
            }
            if !via_socks {
                return Err(
                    "Cleartext lightwallet URLs are only allowed for loopback (127.0.0.1 / ::1 / localhost) or via SOCKS5 (Tor). Use https:// or tcp+tls:// with a TLS pin."
                        .into(),
                );
            }
            tracing::warn!(
                target: "lightwallet-client",
                "SECURITY: cleartext lightwallet over SOCKS5 allowed (require_https_over_socks=false). Prefer https:// + TLS pin."
            );
        }
        if is_https && !has_pin && !loopback {
            return Err(
                "Remote HTTPS lightwallet requires TLS certificate pinning (new_with_tls_pin). Refusing system-roots-only connect."
                    .into(),
            );
        }
        Ok(())
    }

    /// Per-RPC deadline plus TCP and HTTP/2 keepalives. Idle Nym/Tor
    /// connections otherwise die, and the next call waits out the long
    /// UnifOMR request timeout.
    pub(super) fn tune_grpc_endpoint(
        endpoint: tonic::transport::Endpoint,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> tonic::transport::Endpoint {
        endpoint
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true)
    }

    pub(super) async fn dial_tcp(
        socks5_proxy: &Option<(String, u16)>,
        host: &str,
        port: u16,
        connect_timeout: Duration,
    ) -> Result<tokio::net::TcpStream, std::io::Error> {
        if crate::mesh::bulk_tcp_override().is_some() && socks5_proxy.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "mesh bulk TCP is disabled; lightwalletd stays on Tor or the configured proxy",
            ));
        }
        let clean_host = host.trim_matches(['[', ']']);
        if !is_loopback_host(clean_host)
            && socks5_proxy.is_none()
            && crate::transport_manager::direct_disabled()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "direct connections are disabled; configure Nym, Tor, or SOCKS5",
            ));
        }
        if let Some((proxy_host, proxy_port)) = socks5_proxy {
            let dest = (clean_host, port);
            let local =
                proxy_host == "127.0.0.1" || proxy_host == "localhost" || proxy_host == "::1";
            let proxy_port = if local {
                crate::transport_manager::loopback_proxy_port(*proxy_port).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "local Nym SOCKS proxy is stopped",
                    )
                })?
            } else {
                *proxy_port
            };
            let proxy = (proxy_host.as_str(), proxy_port);
            let socks_result = if local {
                let auth = crate::transport_manager::current_socks_auth();
                tokio::time::timeout(
                    connect_timeout,
                    tokio_socks::tcp::Socks5Stream::connect_with_password(
                        proxy,
                        dest,
                        &auth.username,
                        &auth.password,
                    ),
                )
                .await
            } else {
                tokio::time::timeout(
                    connect_timeout,
                    tokio_socks::tcp::Socks5Stream::connect(proxy, dest),
                )
                .await
            };
            let socks = socks_result
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "SOCKS5 connect timeout")
                })?
                .map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        format!("SOCKS5: {e}"),
                    )
                })?;
            Ok(socks.into_inner())
        } else {
            tokio::time::timeout(
                connect_timeout,
                tokio::net::TcpStream::connect((clean_host, port)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP connect timeout"))?
        }
    }

    /// Per-RPC deadline for fast metadata, broadcast, and single-item lookups.
    pub(crate) fn fast_rpc_timeout(&self) -> Duration {
        if self.socks5_proxy.is_some() {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(30)
        }
    }

    /// Per-RPC deadline for bounded compact-block / commitment / nullifier streams.
    pub(crate) fn stream_rpc_timeout(&self) -> Duration {
        Duration::from_secs(300)
    }

    pub(super) fn timed_request<T>(&self, msg: T, timeout: Duration) -> tonic::Request<T> {
        let mut req = tonic::Request::new(msg);
        req.set_timeout(timeout);
        req
    }

    pub(crate) fn is_transport_error_status(status: &tonic::Status) -> bool {
        matches!(
            status.code(),
            tonic::Code::Unavailable
                | tonic::Code::Unknown
                | tonic::Code::DeadlineExceeded
                | tonic::Code::Cancelled
                | tonic::Code::Internal
        )
    }

    /// Evict the cached channel so the next RPC immediately dials a fresh one.
    pub(crate) async fn evict_channel(&self) {
        *self.channel.lock().await = None;
    }

    pub(super) async fn handle_rpc_status(&self, label: &str, status: tonic::Status) -> String {
        if Self::is_transport_error_status(&status) {
            tracing::warn!(
                target: "lightwallet-client",
                "{label} hit transport error ({}); evicting pooled channel",
                status.code()
            );
            self.evict_channel().await;
        }
        format!("{label}: {status}")
    }

    pub(super) fn is_server_capacity_unavailable(status: &tonic::Status) -> bool {
        if status.code() != tonic::Code::Unavailable {
            return false;
        }
        let msg = status.message().to_ascii_lowercase();
        msg.contains("too many") || msg.contains("retry shortly")
    }

    pub(super) fn unavailable_retry_delay(base_ms: u64, attempt: u32) -> Duration {
        let shift = attempt.min(5);
        let exp_ms = base_ms.saturating_mul(1u64 << shift);
        let jitter_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::from(d.subsec_nanos()) % 75)
            .unwrap_or(0);
        Duration::from_millis(exp_ms.saturating_add(jitter_ms))
    }

    pub(super) async fn handle_rpc_attempt_status(
        &self,
        label: &str,
        status: tonic::Status,
    ) -> RpcAttemptErr {
        let retryable = status.code() == tonic::Code::Unavailable;
        if Self::is_server_capacity_unavailable(&status) {
            return RpcAttemptErr {
                message: format!("{label}: {status}"),
                retryable: true,
            };
        }
        let message = self.handle_rpc_status(label, status).await;
        RpcAttemptErr { message, retryable }
    }

    pub(super) async fn retry_unavailable<T, F, Fut>(
        &self,
        label: &str,
        mut op: F,
    ) -> Result<T, String>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, RpcAttemptErr>>,
    {
        const MAX_TRIES: u32 = 3;
        let mut last_err = None;
        for attempt in 0..MAX_TRIES {
            match op().await {
                Ok(val) => return Ok(val),
                Err(err) if err.retryable && attempt + 1 < MAX_TRIES => {
                    let delay = Self::unavailable_retry_delay(200, attempt);
                    tracing::warn!(
                        target: "lightwallet-client",
                        "{label} unavailable (try {}/{MAX_TRIES}); backing off {:?}",
                        attempt + 1,
                        delay
                    );
                    smol::Timer::after(delay).await;
                    last_err = Some(err.message);
                }
                Err(err) => return Err(err.message),
            }
        }
        Err(last_err.unwrap_or_else(|| format!("{label} unavailable")))
    }

    pub(super) async fn connect_channel(&self) -> Result<tonic::transport::Channel, String> {
        let mut guard = self.channel.lock().await;
        if let Some(ch) = guard.as_ref() {
            return Ok(ch.clone());
        }
        let fresh = self.dial_fresh_channel().await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    pub(super) async fn dial_fresh_channel(&self) -> Result<tonic::transport::Channel, String> {
        let endpoint = self.grpc_endpoint();
        let via_socks = self.socks5_proxy.is_some();
        Self::enforce_transport_policy(
            &endpoint,
            !self.tls_pins.is_empty(),
            via_socks,
            self.require_https_over_socks,
        )?;

        let socks5_proxy = self.socks5_proxy.clone();
        let connect_timeout = self.connect_timeout;
        let use_tls = endpoint.starts_with("https://");

        let fresh = if use_tls {
            let pins = self.tls_pins.clone();
            if pins.is_empty() {
                return Err("HTTPS lightwallet requires TLS certificate pinning".into());
            }
            let connector = tower::service_fn(move |uri: tonic::codegen::http::Uri| {
                let socks5_proxy = socks5_proxy.clone();
                let pins = pins.clone();
                async move {
                    let host = uri
                        .host()
                        .ok_or_else(|| {
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host")
                        })?
                        .to_string();
                    let port = uri.port_u16().unwrap_or(443);
                    let tcp_stream =
                        Self::dial_tcp(&socks5_proxy, &host, port, connect_timeout).await?;

                    let verifier = std::sync::Arc::new(PinnedVerifier {
                        pinned_sha256: pins,
                    });
                    // Post-quantum X25519MLKEM768 first, falling back to X25519.
                    let mut rustls_config = rustls::ClientConfig::builder_with_provider(
                        blackhawk_pq::tls::arc_provider(),
                    )
                    .with_safe_default_protocol_versions()
                    .map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("TLS protocol config failed: {e}"),
                        )
                    })?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
                    rustls_config.alpn_protocols = vec![b"h2".to_vec()];
                    let tls_connector =
                        tokio_rustls::TlsConnector::from(std::sync::Arc::new(rustls_config));
                    let sni_host = host.trim_matches(['[', ']']).to_string();
                    let server_name = sni_host.try_into().map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("Invalid domain name: {e}"),
                        )
                    })?;
                    let tls_stream = tls_connector
                        .connect(server_name, tcp_stream)
                        .await
                        .map_err(|e| {
                            std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!("TLS handshake failed: {e}"),
                            )
                        })?;
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls_stream))
                }
            });

            // Connector already wraps TLS + ALPN h2. Tonic must see `http://`
            // or it applies TLS again and fails against HTTPS reverse proxies.
            let origin = if let Some(rest) = endpoint.strip_prefix("https://") {
                format!("http://{rest}")
            } else {
                endpoint.clone()
            };
            Self::tune_grpc_endpoint(
                tonic::transport::Endpoint::from_shared(origin)
                    .map_err(|e| format!("Invalid endpoint: {e}"))?,
                connect_timeout,
                self.request_timeout,
            )
            .connect_with_connector(connector)
            .await
            .map_err(|e| format!("gRPC connect (TLS): {e}"))?
        } else if via_socks {
            // Cleartext gRPC through local Tor SOCKS (privacy path).
            let connector = tower::service_fn(move |uri: tonic::codegen::http::Uri| {
                let socks5_proxy = socks5_proxy.clone();
                async move {
                    let host = uri
                        .host()
                        .ok_or_else(|| {
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host")
                        })?
                        .to_string();
                    let port = uri.port_u16().unwrap_or(80);
                    let tcp_stream =
                        Self::dial_tcp(&socks5_proxy, &host, port, connect_timeout).await?;
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tcp_stream))
                }
            });

            Self::tune_grpc_endpoint(
                tonic::transport::Endpoint::from_shared(endpoint.clone())
                    .map_err(|e| format!("Invalid endpoint: {e}"))?,
                connect_timeout,
                self.request_timeout,
            )
            .connect_with_connector(connector)
            .await
            .map_err(|e| format!("gRPC connect (SOCKS5): {e}"))?
        } else {
            // Loopback cleartext only (policy already enforced above).
            Self::tune_grpc_endpoint(
                tonic::transport::Channel::from_shared(endpoint.clone())
                    .map_err(|e| format!("Invalid endpoint: {e}"))?,
                self.connect_timeout,
                self.request_timeout,
            )
            .connect()
            .await
            .map_err(|e| format!("gRPC connect: {e}"))?
        };

        Ok(fresh)
    }

    /// Startup health-check: verify the server is reachable and the
    /// backend node (darkfid) has synced past genesis.
    ///
    /// Probe the server up to `max_retries` times with backoff before
    /// accepting wallet sync requests. Returns the server info on success.
    ///
    /// This prevents the wallet from entering a sync loop against a
    /// lightwalletd whose backend darkfid hasn't synced yet.
    pub async fn probe_health(
        &self,
        max_retries: u32,
        retry_interval: Duration,
    ) -> Result<LightServerInfo, String> {
        // The first probe usually lands while the proxy circuit is still warm-
        // starting. Double from a short first wait instead of a fixed 30s gap.
        const PROBE_MAX_WAIT: Duration = Duration::from_secs(30);
        let mut attempt = 0u32;
        let mut wait = retry_interval;
        loop {
            let retry_interval = wait;
            wait = (wait * 2).min(PROBE_MAX_WAIT);
            match self.get_light_info().await {
                Ok(info) => {
                    if info.chain_tip_height == 0 {
                        attempt += 1;
                        if attempt >= max_retries {
                            return Err(format!(
                                "Server reachable but chain tip is 0 after {attempt} probes. \
                                 Is darkfid synced?"
                            ));
                        }
                        tracing::warn!(
                            target: "lightwallet-client",
                            "Health probe {attempt}/{max_retries}: chain tip is 0, \
                             darkfid may still be syncing. Retrying in {:?}…",
                            retry_interval,
                        );
                        smol::Timer::after(retry_interval).await;
                        continue;
                    }
                    if attempt > 0 {
                        tracing::info!(
                            target: "lightwallet-client",
                            "Health probe succeeded after {attempt} retries: tip={}",
                            info.chain_tip_height,
                        );
                    }
                    return Ok(info);
                }
                Err(e) => {
                    attempt += 1;
                    if attempt >= max_retries {
                        return Err(format!(
                            "Lightwalletd unreachable after {attempt} probes: {e}"
                        ));
                    }
                    tracing::warn!(
                        target: "lightwallet-client",
                        "Health probe {attempt}/{max_retries} failed: {e}. \
                         Retrying in {:?}…",
                        retry_interval,
                    );
                    smol::Timer::after(retry_interval).await;
                }
            }
        }
    }

    /// Probe the server for basic info (version, chain tip, OMR support).
    ///
    /// This is the first call the sync engine makes to determine which
    /// sync path to use.
    pub async fn get_light_info(&self) -> Result<LightServerInfo, String> {
        self.chain_tip_limiter.acquire().await?;
        let start = Instant::now();
        let timeout = self.fast_rpc_timeout();
        let result = async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;

            let mut client = lwd_client(channel);

            let resp = match client
                .get_light_info(self.timed_request(lightwallet_proto::Empty {}, timeout))
                .await
            {
                Ok(resp) => resp,
                Err(status) => {
                    return Err(self.handle_rpc_status("GetLightInfo RPC", status).await)
                }
            };

            let info = resp.into_inner();
            let proto_version = info.proto_version.clone();
            let proto_version_mismatch = proto_major_mismatch(&proto_version, CLIENT_PROTO_VERSION);

            self.metrics
                .chain_tip_requests
                .fetch_add(1, Ordering::Relaxed);

            Ok(LightServerInfo {
                server_version: info.version,
                chain_name: info.chain_name,
                chain_tip_height: info.block_height,
                block_target: info.block_target,
                omr_supported: info.omr_supported,
                best_block_hash: info.best_block_hash,
                backend_version: info.backend_version,
                proto_version,
                proto_version_mismatch,
                tip_fetched_unix: info.tip_fetched_unix,
            })
        })
        .await;
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetLightInfo: ok={}, tip={} ({:?})",
            result.is_ok(),
            result.as_ref().map(|i| i.chain_tip_height).unwrap_or(0),
            start.elapsed(),
        );
        result
    }

    /// Fetch compact blocks in the given height range [start, end] inclusive.
    ///
    /// PRIVACY: The requested range is automatically padded to a power-of-2
    /// bucket size via `pad_block_range()`. The server receives the padded
    /// range, so it cannot infer the wallet's exact birthday or scan position
    /// from the range endpoints. The client discards blocks outside the
    /// originally requested range after receiving them.
    ///
    /// `tip` clamps the padded end so GetBlockRange never asks past the
    /// known chain tip (server aborts on missing heights).
    ///
    /// Returns blocks in ascending height order.
    pub async fn get_compact_block_range(
        &self,
        start_height: u32,
        end_height: u32,
        tip: u32,
    ) -> Result<Vec<LightCompactBlock>, String> {
        validate_block_range(start_height, end_height)?;
        let (padded_start, padded_end) = pad_block_range(start_height, end_height, tip);
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetBlockRange({start_height}..={end_height}) padded to \
             ({padded_start}..={padded_end}) tip={tip}"
        );
        self.fetch_compact_block_range(padded_start, padded_end, start_height, end_height)
            .await
    }

    /// Fetch an already-padded compact-block range without re-padding.
    pub async fn get_compact_block_range_exact(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<LightCompactBlock>, String> {
        validate_block_range(start_height, end_height)?;
        self.fetch_compact_block_range(start_height, end_height, start_height, end_height)
            .await
    }

    pub(super) async fn fetch_compact_block_range(
        &self,
        request_start: u32,
        request_end: u32,
        filter_start: u32,
        filter_end: u32,
    ) -> Result<Vec<LightCompactBlock>, String> {
        let start = Instant::now();
        let timeout = self.stream_rpc_timeout();
        let blocks: Vec<LightCompactBlock> = self
            .retry_unavailable("GetBlockRange", || async {
                async_compat::Compat::new(async {
                    let channel =
                        self.connect_channel()
                            .await
                            .map_err(|message| RpcAttemptErr {
                                message,
                                retryable: false,
                            })?;

                    let mut client = lwd_client(channel);

                    let request = lightwallet_proto::BlockRange {
                        start_height: request_start,
                        end_height: request_end,
                        omit_omr_clues: false,
                    };

                    let mut stream = match client
                        .get_block_range(self.timed_request(request, timeout))
                        .await
                    {
                        Ok(resp) => resp.into_inner(),
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetBlockRange RPC", status)
                                .await);
                        }
                    };

                    let expected_count =
                        request_end.saturating_sub(request_start).saturating_add(1) as usize;
                    let mut budget = StreamBudget::new(
                        "GetBlockRange",
                        expected_count.min(MAX_STREAM_BLOCK_ITEMS),
                        MAX_STREAM_CUMULATIVE_BYTES,
                    );
                    let mut blocks = Vec::with_capacity(expected_count.min(10_000));
                    loop {
                        match stream.message().await {
                            Ok(Some(proto_block)) => {
                                use prost::Message;
                                budget
                                    .record(proto_block.encoded_len())
                                    .map_err(|message| RpcAttemptErr {
                                        message,
                                        retryable: false,
                                    })?;
                                blocks.push(proto_compact_to_light(proto_block))
                            }
                            Ok(None) => break,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("GetBlockRange stream", status)
                                    .await);
                            }
                        }
                    }

                    Ok::<Vec<LightCompactBlock>, RpcAttemptErr>(blocks)
                })
                .await
            })
            .await?;

        let filtered: Vec<LightCompactBlock> = blocks
            .into_iter()
            .filter(|b| b.height >= filter_start && b.height <= filter_end)
            .collect();

        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetBlockRange: {} after filter ({:?})",
            filtered.len(),
            start.elapsed(),
        );

        self.metrics.block_requests.fetch_add(1, Ordering::Relaxed);
        Ok(filtered)
    }

    /// Fetch a single compact block by height.
    pub async fn get_block(&self, height: u32) -> Result<LightCompactBlock, String> {
        let timeout = self.fast_rpc_timeout();
        self.retry_unavailable("GetBlock", || async {
            async_compat::Compat::new(async {
                let channel = self
                    .connect_channel()
                    .await
                    .map_err(|message| RpcAttemptErr {
                        message,
                        retryable: false,
                    })?;
                let mut client = lwd_client(channel);
                let resp = match client
                    .get_block(
                        self.timed_request(lightwallet_proto::BlockHeight { height }, timeout),
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(status) => {
                        return Err(self.handle_rpc_attempt_status("GetBlock RPC", status).await)
                    }
                };
                let block = proto_compact_to_light(resp.into_inner());
                if block.height != height {
                    return Err(RpcAttemptErr {
                        message: format!(
                            "GetBlock height mismatch: requested {height}, got {}",
                            block.height
                        ),
                        retryable: false,
                    });
                }
                Ok(block)
            })
            .await
        })
        .await
    }

    /// Sparse fetch: compact blocks at specific heights only.
    ///
    /// Server cap is 512 heights per call.
    pub async fn get_compact_blocks_at_heights(
        &self,
        heights: &[u32],
    ) -> Result<Vec<LightCompactBlock>, String> {
        if heights.is_empty() {
            return Ok(Vec::new());
        }

        let mut unique: Vec<u32> = heights.to_vec();
        unique.sort_unstable();
        unique.dedup();

        let start = Instant::now();
        let timeout = self.stream_rpc_timeout();
        let result = self
            .retry_unavailable("GetCompactBlocksAtHeights", || async {
                async_compat::Compat::new(async {
                    let channel =
                        self.connect_channel()
                            .await
                            .map_err(|message| RpcAttemptErr {
                                message,
                                retryable: false,
                            })?;
                    let mut client = lwd_client(channel);

                    match client
                        .get_compact_blocks_at_heights(self.timed_request(
                            lightwallet_proto::HeightList {
                                heights: unique.clone(),
                            },
                            timeout,
                        ))
                        .await
                    {
                        Ok(response) => {
                            let mut stream = response.into_inner();
                            let mut budget = StreamBudget::new(
                                "GetCompactBlocksAtHeights",
                                unique.len().min(MAX_STREAM_BLOCK_ITEMS),
                                MAX_STREAM_CUMULATIVE_BYTES,
                            );
                            let mut blocks = Vec::with_capacity(unique.len());
                            loop {
                                match stream.message().await {
                                    Ok(Some(proto_block)) => {
                                        use prost::Message;
                                        budget.record(proto_block.encoded_len()).map_err(
                                            |message| RpcAttemptErr {
                                                message,
                                                retryable: false,
                                            },
                                        )?;
                                        blocks.push(proto_compact_to_light(proto_block));
                                    }
                                    Ok(None) => break,
                                    Err(status) => {
                                        return Err(self
                                            .handle_rpc_attempt_status(
                                                "GetCompactBlocksAtHeights stream",
                                                status,
                                            )
                                            .await);
                                    }
                                }
                            }
                            Ok(blocks)
                        }
                        Err(status) => Err(self
                            .handle_rpc_attempt_status("GetCompactBlocksAtHeights RPC", status)
                            .await),
                    }
                })
                .await
            })
            .await;

        tracing::debug!(
            target: "lightwallet-client",
            "gRPC sparse compact blocks ({} heights): ok={} ({:?})",
            unique.len(),
            result.is_ok(),
            start.elapsed(),
        );
        result
    }

    /// Collect note commitments (coins) for `[start, end]` inclusive.
    pub async fn get_note_commitments(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
        validate_block_range(start_height, end_height)?;
        let start = Instant::now();
        let timeout = self.stream_rpc_timeout();
        let updates = self
            .retry_unavailable("GetNoteCommitments", || async {
                async_compat::Compat::new(async {
                    let channel =
                        self.connect_channel()
                            .await
                            .map_err(|message| RpcAttemptErr {
                                message,
                                retryable: false,
                            })?;
                    let mut client = lwd_client(channel);
                    let mut stream = match client
                        .get_note_commitments(self.timed_request(
                            lightwallet_proto::BlockRange {
                                start_height,
                                end_height,
                                omit_omr_clues: false,
                            },
                            timeout,
                        ))
                        .await
                    {
                        Ok(resp) => resp.into_inner(),
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetNoteCommitments RPC", status)
                                .await);
                        }
                    };

                    let expected_count =
                        end_height.saturating_sub(start_height).saturating_add(1) as usize;
                    let mut budget = StreamBudget::new(
                        "GetNoteCommitments",
                        expected_count.min(MAX_STREAM_BLOCK_ITEMS),
                        MAX_STREAM_CUMULATIVE_BYTES,
                    );
                    let mut out = Vec::new();
                    loop {
                        match stream.message().await {
                            Ok(Some(update)) => {
                                use prost::Message;
                                budget.record(update.encoded_len()).map_err(|message| {
                                    RpcAttemptErr {
                                        message,
                                        retryable: false,
                                    }
                                })?;
                                out.push((update.height, update.coins));
                            }
                            Ok(None) => break,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("GetNoteCommitments stream", status)
                                    .await);
                            }
                        }
                    }
                    Ok::<Vec<(u32, Vec<Vec<u8>>)>, RpcAttemptErr>(out)
                })
                .await
            })
            .await?;

        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetNoteCommitments({start_height}..={end_height}): {} updates ({:?})",
            updates.len(),
            start.elapsed(),
        );
        Ok(updates)
    }

    /// Collect nullifiers revealed in `[start, end]` inclusive.
    pub async fn get_nullifiers(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
        validate_block_range(start_height, end_height)?;
        let start = Instant::now();
        let timeout = self.stream_rpc_timeout();
        let updates = self
            .retry_unavailable("GetNullifiers", || async {
                async_compat::Compat::new(async {
                    let channel =
                        self.connect_channel()
                            .await
                            .map_err(|message| RpcAttemptErr {
                                message,
                                retryable: false,
                            })?;
                    let mut client = lwd_client(channel);
                    let mut stream = match client
                        .get_nullifiers(self.timed_request(
                            lightwallet_proto::BlockRange {
                                start_height,
                                end_height,
                                omit_omr_clues: false,
                            },
                            timeout,
                        ))
                        .await
                    {
                        Ok(resp) => resp.into_inner(),
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetNullifiers RPC", status)
                                .await);
                        }
                    };

                    let expected_count =
                        end_height.saturating_sub(start_height).saturating_add(1) as usize;
                    let mut budget = StreamBudget::new(
                        "GetNullifiers",
                        expected_count.min(MAX_STREAM_BLOCK_ITEMS),
                        MAX_STREAM_CUMULATIVE_BYTES,
                    );
                    let mut out = Vec::new();
                    loop {
                        match stream.message().await {
                            Ok(Some(update)) => {
                                use prost::Message;
                                budget.record(update.encoded_len()).map_err(|message| {
                                    RpcAttemptErr {
                                        message,
                                        retryable: false,
                                    }
                                })?;
                                out.push((update.height, update.nullifiers));
                            }
                            Ok(None) => break,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("GetNullifiers stream", status)
                                    .await);
                            }
                        }
                    }
                    Ok::<Vec<(u32, Vec<Vec<u8>>)>, RpcAttemptErr>(out)
                })
                .await
            })
            .await?;

        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetNullifiers({start_height}..={end_height}): {} updates ({:?})",
            updates.len(),
            start.elapsed(),
        );
        Ok(updates)
    }

    /// Query the server's OMR capabilities.
    pub async fn get_omr_capabilities(&self) -> Result<OmrServerCapabilities, String> {
        let timeout = self.fast_rpc_timeout();
        async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;

            let mut client = lwd_client(channel);

            let resp = match client
                .get_omr_capabilities(self.timed_request(lightwallet_proto::Empty {}, timeout))
                .await
            {
                Ok(resp) => resp,
                Err(status) => {
                    return Err(self
                        .handle_rpc_status("GetOmrCapabilities RPC", status)
                        .await);
                }
            };

            let caps = resp.into_inner();
            Ok(OmrServerCapabilities {
                enabled: caps.enabled,
                scheme: caps.scheme,
                false_positive_rate: caps.false_positive_rate,
                max_range_per_request: caps.max_range_per_request,
            })
        })
        .await
    }

    pub async fn register_omr_clue(
        &self,
        tx_hash: Vec<u8>,
        omr_clue: Vec<u8>,
    ) -> Result<(), String> {
        if tx_hash.len() != 32 {
            return Err(format!("tx_hash must be 32 bytes, got {}", tx_hash.len()));
        }
        if omr_clue.is_empty() {
            return Err("omr_clue cannot be empty".to_string());
        }

        let timeout = self.fast_rpc_timeout();
        async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            if let Err(status) = client
                .register_omr_clue(self.timed_request(
                    lightwallet_proto::OmrClueRegistration {
                        tx_hash,
                        omr_clue,
                        omr_clue_output_index: 0, // payment output
                        // No recipient-encrypted metadata on the standalone
                        // registration path; SendTransaction carries it instead.
                        omr_metadata_enc: Vec::new(),
                    },
                    timeout,
                ))
                .await
            {
                return Err(self.handle_rpc_status("RegisterOmrClue RPC", status).await);
            }
            Ok(())
        })
        .await
    }

    /// Broadcast a raw DarkFi transaction (optionally with OMR clue) via lightwalletd.
    ///
    /// Prefer this over darkfid broadcast + standalone `RegisterOmrClue` so the
    /// clue is bound to the same peer/session as the send (S12).
    pub async fn send_transaction(
        &self,
        tx_data: Vec<u8>,
        omr_clue: Vec<u8>,
        omr_metadata_enc: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.send_transaction_inner(tx_data, omr_clue, 0, omr_metadata_enc, Vec::new())
            .await
    }

    /// Broadcast `tx_data` and attach wallet clues on every output except the
    /// payment output. `payment_index` is where the recipient clue and metadata
    /// are stored. Change and fee outputs get their own clues.
    pub async fn send_transaction_with_wallet_clues(
        &self,
        tx_data: Vec<u8>,
        omr_clue: Vec<u8>,
        omr_metadata_enc: Vec<u8>,
        wallet_secret: &[u8],
        network: u8,
        payment_index: u32,
    ) -> Result<Vec<u8>, String> {
        let extra =
            match self_change_omr_clues(&tx_data, wallet_secret, network, payment_index, &omr_clue)
                .await
            {
                Ok(clues) => clues,
                Err(e) => {
                    tracing::warn!(
                        target: "lightwallet-client",
                        "sender change clues not attached: {e}"
                    );
                    Vec::new()
                }
            };
        self.send_transaction_inner(tx_data, omr_clue, payment_index, omr_metadata_enc, extra)
            .await
    }

    /// Broadcast a wallet-built contract transaction (DAO, token) with a clue on
    /// each of `own_outputs`, for the secret beside its index, and, when
    /// resolved, the recipient's clue on its output. Strict-OMR wallets only see
    /// outputs with a clue.
    pub async fn send_transaction_with_output_clues(
        &self,
        tx_data: Vec<u8>,
        own_outputs: &[(u32, zeroize::Zeroizing<[u8; 32]>)],
        recipient_clue: Option<(u32, Vec<u8>)>,
        network: u8,
    ) -> Result<Vec<u8>, String> {
        let mut extra = Vec::new();
        for (index, secret) in own_outputs {
            let (_sk, pk) = crate::unifomr::clue_keypair_from_wallet(&secret[..], network)?;
            extra.extend(fresh_clues_for_indexes(&[*index], &pk));
        }
        let (clue, clue_index) = match recipient_clue {
            Some((index, clue)) => {
                extra.retain(|c| c.output_index != index);
                (clue, index)
            }
            None => (Vec::new(), 0),
        };
        self.send_transaction_inner(tx_data, clue, clue_index, Vec::new(), extra)
            .await
    }

    pub(super) async fn send_transaction_inner(
        &self,
        tx_data: Vec<u8>,
        omr_clue: Vec<u8>,
        omr_clue_output_index: u32,
        omr_metadata_enc: Vec<u8>,
        extra_omr_clues: Vec<lightwallet_proto::OutputOmrClue>,
    ) -> Result<Vec<u8>, String> {
        let start = Instant::now();
        if tx_data.is_empty() {
            return Err("transaction data cannot be empty".into());
        }
        let timeout = Duration::from_secs(60);
        const MAX_TRIES: u32 = 3;
        let mut result: Result<Vec<u8>, String> = Err("SendTransaction failed".into());
        for attempt in 0..MAX_TRIES {
            let tx_data_try = tx_data.clone();
            let omr_clue_try = omr_clue.clone();
            let omr_metadata_try = omr_metadata_enc.clone();
            let extra_try = extra_omr_clues.clone();
            let attempt_res: Result<Result<Vec<u8>, String>, (bool, String)> =
                async_compat::Compat::new(async move {
                    let channel = self.connect_channel().await.map_err(|e| (false, e))?;
                    let mut client = lwd_client(channel);
                    let had_clue = !omr_clue_try.is_empty();
                    let resp = match client
                        .send_transaction(self.timed_request(
                            lightwallet_proto::RawTransaction {
                                data: tx_data_try,
                                omr_clue: omr_clue_try,
                                omr_clue_output_index,
                                omr_metadata_enc: omr_metadata_try,
                                extra_omr_clues: extra_try,
                            },
                            timeout,
                        ))
                        .await
                    {
                        Ok(resp) => resp,
                        Err(status) => {
                            if status.code() == tonic::Code::Unavailable
                                && status
                                    .message()
                                    .to_ascii_lowercase()
                                    .contains("too many transactions")
                            {
                                return Err((true, status.message().to_string()));
                            }
                            return Err((
                                false,
                                self.handle_rpc_status("SendTransaction RPC", status).await,
                            ));
                        }
                    };
                    let inner = resp.into_inner();
                    // Finding 5.5: validate server error format — empty means success
                    if !inner.error.is_empty() {
                        return Ok(Err(format!("Server rejected transaction: {}", inner.error)));
                    }
                    // Fail closed if a UnifOMR clue was supplied but not accepted.
                    if had_clue && !inner.clue_accepted {
                        return Ok(Err(format!(
                            "{} clue_accepted=false — UnifOMR hint not stored",
                            crate::transactions::SENT_BUT
                        )));
                    }
                    // Finding 5.5: validate tx_hash encoding consistency.
                    // DarkFi returns raw 32-byte hash; reject if server sends
                    // hex-encoded (64 bytes) or empty response.
                    if inner.tx_hash.len() != 32 {
                        return Ok(Err(format!(
                            "{} returned tx_hash of {} bytes (expected 32 raw bytes)",
                            crate::transactions::SENT_BUT,
                            inner.tx_hash.len()
                        )));
                    }
                    Ok(Ok(inner.tx_hash))
                })
                .await;

            match attempt_res {
                Ok(inner_res) => {
                    result = inner_res;
                    break;
                }
                Err((true, _busy_msg)) if attempt + 1 < MAX_TRIES => {
                    let delay = Self::unavailable_retry_delay(250, attempt);
                    tracing::warn!(
                        target: "lightwallet-client",
                        "SendTransaction pre-broadcast server busy (try {}/{MAX_TRIES}); backing off {:?}",
                        attempt + 1,
                        delay
                    );
                    smol::Timer::after(delay).await;
                }
                Err((true, busy_msg)) => {
                    result = Err(format!(
                        "SendTransaction pre-broadcast server busy: {busy_msg}"
                    ));
                    break;
                }
                Err((false, fatal)) => {
                    result = Err(fatal);
                    break;
                }
            }
        }
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC SendTransaction: ok={} ({:?})",
            result.is_ok(),
            start.elapsed(),
        );
        result
    }

    /// Fetch a raw serialized transaction by 32-byte hash from lightwalletd
    /// (mempool or mined chain). Returns `Ok(None)` if not found.
    pub async fn get_transaction(&self, tx_hash: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if tx_hash.len() != 32 {
            return Err(format!("tx_hash must be 32 bytes, got {}", tx_hash.len()));
        }
        let tx_hash = tx_hash.to_vec();
        let timeout = self.fast_rpc_timeout();
        async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            match client
                .get_transaction(
                    self.timed_request(lightwallet_proto::TxHash { hash: tx_hash }, timeout),
                )
                .await
            {
                Ok(resp) => {
                    let data = resp.into_inner().data;
                    if data.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(data))
                    }
                }
                Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
                Err(status) => Err(self.handle_rpc_status("GetTransaction RPC", status).await),
            }
        })
        .await
    }

    /// Poll `GetTransaction` briefly until lightwalletd confirms `tx_hash`
    /// is present in mempool or mined blocks. Fails closed if offline or absent.
    pub async fn confirm_transaction_in_mempool(&self, tx_hash: &[u8]) -> Result<(), String> {
        confirm_with_probe(&[0, 400, 800, 1200], || async {
            let found = self.get_transaction(tx_hash).await?;
            Ok(found.is_some())
        })
        .await
    }

    /// Upload one detection key. The returned handle is not logged.
    pub async fn register_detection_key(
        &self,
        detection_key: Vec<u8>,
    ) -> Result<(Vec<u8>, u64), String> {
        if detection_key.is_empty() {
            return Err("empty detection key not allowed".into());
        }
        self.omr_limiter.acquire().await?;
        let result = self
            .retry_unavailable("RegisterDetectionKey", || {
                let key = detection_key.clone();
                async move {
                    async_compat::Compat::new(async {
                        let channel =
                            self.connect_channel()
                                .await
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                        let mut client =
                            lwd_client(channel).max_encoding_message_size(MAX_GRPC_ENCODING_BYTES);
                        let chunk_size = 1024 * 1024;
                        let stream = async_stream::stream! {
                            yield lightwallet_proto::DetectionKeyChunk {
                                num_keys: 1,
                                data: vec![],
                                key_done: false,
                            };
                            let mut offset = 0;
                            while offset < key.len() {
                                let end_offset = (offset + chunk_size).min(key.len());
                                let chunk_data = key[offset..end_offset].to_vec();
                                offset = end_offset;
                                yield lightwallet_proto::DetectionKeyChunk {
                                    num_keys: 0,
                                    data: chunk_data,
                                    key_done: offset == key.len(),
                                };
                            }
                        };
                        let resp = match client
                            .register_detection_key(
                                self.timed_request(stream, self.request_timeout),
                            )
                            .await
                        {
                            Ok(resp) => resp,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("RegisterDetectionKey RPC", status)
                                    .await);
                            }
                        };
                        let inner = resp.into_inner();
                        if inner.handle.len() != 32 {
                            return Err(RpcAttemptErr {
                                message: format!(
                                    "RegisterDetectionKey handle is {} bytes (expected 32)",
                                    inner.handle.len()
                                ),
                                retryable: false,
                            });
                        }
                        Ok((inner.handle, inner.expires_unix))
                    })
                    .await
                }
            })
            .await;
        self.metrics.omr_requests.fetch_add(1, Ordering::Relaxed);
        result
    }

    /// Digest for a previously registered detection key. The handle is not logged.
    pub async fn get_unif_omr_digest_from_pool(
        &self,
        handle: &[u8],
        start_height: u32,
        end_height: u32,
    ) -> Result<OmrDigest, String> {
        validate_block_range(start_height, end_height)?;
        if handle.len() != 32 {
            return Err(format!(
                "detection handle is {} bytes (expected 32)",
                handle.len()
            ));
        }
        self.omr_limiter.acquire().await?;
        let handle = handle.to_vec();
        let result = self
            .retry_unavailable("GetUnifOmrDigestFromPool", || {
                let handle_try = handle.clone();
                async move {
                    async_compat::Compat::new(async {
                        let channel =
                            self.connect_channel()
                                .await
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                        let mut client = lwd_client(channel);
                        let resp = match client
                            .get_unif_omr_digest_from_pool(self.timed_request(
                                lightwallet_proto::PoolDigestRequest {
                                    handle: handle_try,
                                    start_height,
                                    end_height,
                                },
                                self.request_timeout,
                            ))
                            .await
                        {
                            Ok(resp) => resp,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status(
                                        "GetUnifOmrDigestFromPool RPC",
                                        status,
                                    )
                                    .await);
                            }
                        };
                        let inner = resp.into_inner();
                        let window_end_hash =
                            optional_block_hash(&inner.window_end_hash).map_err(|e| {
                                RpcAttemptErr {
                                    message: format!(
                                        "GetUnifOmrDigestFromPool window_end_hash: {e}"
                                    ),
                                    retryable: false,
                                }
                            })?;
                        Ok(OmrDigest {
                            encrypted_digest: inner.encrypted_digest,
                            slot_heights: inner.slot_heights,
                            complete: inner.complete,
                            window_end_hash,
                        })
                    })
                    .await
                }
            })
            .await;
        self.metrics.omr_requests.fetch_add(1, Ordering::Relaxed);
        result
    }

    /// Compact output bodies for a padded window. Callers fall back to
    /// `GetBlockRange` when this RPC fails.
    pub async fn get_compact_output_bodies(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<CompactOutputBodyDto>, String> {
        validate_block_range(start_height, end_height)?;
        let timeout = self.stream_rpc_timeout();
        self.retry_unavailable("GetCompactOutputBodies", || async {
            async_compat::Compat::new(async {
                let channel = self
                    .connect_channel()
                    .await
                    .map_err(|message| RpcAttemptErr {
                        message,
                        retryable: false,
                    })?;
                let mut client = lwd_client(channel);
                let mut stream = match client
                    .get_compact_output_bodies(self.timed_request(
                        lightwallet_proto::BlockRange {
                            start_height,
                            end_height,
                            omit_omr_clues: true,
                        },
                        timeout,
                    ))
                    .await
                {
                    Ok(resp) => resp.into_inner(),
                    Err(status) => {
                        return Err(self
                            .handle_rpc_attempt_status("GetCompactOutputBodies RPC", status)
                            .await);
                    }
                };
                let mut budget = StreamBudget::new(
                    "GetCompactOutputBodies",
                    MAX_STREAM_OUTPUT_BODY_ITEMS,
                    MAX_STREAM_CUMULATIVE_BYTES,
                );
                let mut out = Vec::new();
                loop {
                    match stream.message().await {
                        Ok(Some(body)) => {
                            use prost::Message;
                            budget
                                .record(body.encoded_len())
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                            out.push(CompactOutputBodyDto {
                                height: body.height,
                                hash: body.hash,
                                prev_hash: body.prev_hash,
                                coin: body.coin,
                                encrypted_note: body.encrypted_note,
                                omr_clue: body.omr_clue,
                                omr_metadata_enc: body.omr_metadata_enc,
                                tx_hash: body.tx_hash,
                                func_code: body.func_code,
                                timestamp: body.timestamp,
                            });
                        }
                        Ok(None) => break,
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetCompactOutputBodies stream", status)
                                .await);
                        }
                    }
                }
                Ok(out)
            })
            .await
        })
        .await
    }

    /// Money outputs of one function code. Callers skip this when the server
    /// proto is older than 2.1.0.
    pub async fn get_compact_outputs_by_func(
        &self,
        start_height: u32,
        end_height: u32,
        func_code: u32,
    ) -> Result<Vec<CompactOutputBodyDto>, String> {
        validate_block_range(start_height, end_height)?;
        let timeout = self.stream_rpc_timeout();
        self.retry_unavailable("GetCompactOutputsByFunc", || async {
            async_compat::Compat::new(async {
                let channel = self
                    .connect_channel()
                    .await
                    .map_err(|message| RpcAttemptErr {
                        message,
                        retryable: false,
                    })?;
                let mut client = lwd_client(channel);
                let mut stream = match client
                    .get_compact_outputs_by_func(self.timed_request(
                        lightwallet_proto::FuncBlockRange {
                            start_height,
                            end_height,
                            func_code,
                        },
                        timeout,
                    ))
                    .await
                {
                    Ok(resp) => resp.into_inner(),
                    Err(status) => {
                        return Err(self
                            .handle_rpc_attempt_status("GetCompactOutputsByFunc RPC", status)
                            .await);
                    }
                };
                let mut budget = StreamBudget::new(
                    "GetCompactOutputsByFunc",
                    MAX_STREAM_OUTPUT_BODY_ITEMS,
                    MAX_STREAM_CUMULATIVE_BYTES,
                );
                let mut out = Vec::new();
                loop {
                    match stream.message().await {
                        Ok(Some(body)) => {
                            use prost::Message;
                            budget
                                .record(body.encoded_len())
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                            out.push(CompactOutputBodyDto {
                                height: body.height,
                                hash: body.hash,
                                prev_hash: body.prev_hash,
                                coin: body.coin,
                                encrypted_note: body.encrypted_note,
                                omr_clue: body.omr_clue,
                                omr_metadata_enc: body.omr_metadata_enc,
                                tx_hash: body.tx_hash,
                                func_code: body.func_code,
                                timestamp: body.timestamp,
                            });
                        }
                        Ok(None) => break,
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetCompactOutputsByFunc stream", status)
                                .await);
                        }
                    }
                }
                Ok(out)
            })
            .await
        })
        .await
    }

    /// DAO calls with proofs removed. Same padding rule as output bodies.
    pub async fn get_compact_dao_calls(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<crate::dao_compact::CompactDaoCall>, String> {
        validate_block_range(start_height, end_height)?;
        let timeout = self.stream_rpc_timeout();
        self.retry_unavailable("GetCompactDaoCalls", || async {
            async_compat::Compat::new(async {
                let channel = self
                    .connect_channel()
                    .await
                    .map_err(|message| RpcAttemptErr {
                        message,
                        retryable: false,
                    })?;
                let mut client = lwd_client(channel);
                let mut stream = match client
                    .get_compact_dao_calls(self.timed_request(
                        lightwallet_proto::BlockRange {
                            start_height,
                            end_height,
                            omit_omr_clues: false,
                        },
                        timeout,
                    ))
                    .await
                {
                    Ok(resp) => resp.into_inner(),
                    Err(status) => {
                        return Err(self
                            .handle_rpc_attempt_status("GetCompactDaoCalls RPC", status)
                            .await);
                    }
                };
                let mut budget = StreamBudget::new(
                    "GetCompactDaoCalls",
                    MAX_STREAM_DAO_CALL_ITEMS,
                    MAX_STREAM_CUMULATIVE_BYTES,
                );
                let mut out = Vec::new();
                loop {
                    match stream.message().await {
                        Ok(Some(call)) => {
                            use prost::Message;
                            budget
                                .record(call.encoded_len())
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                            out.push(crate::dao_compact::CompactDaoCall {
                                height: call.height,
                                tx_hash: call.tx_hash,
                                kind: call.kind,
                                bulla: call.bulla,
                                payload: call.payload,
                            });
                        }
                        Ok(None) => break,
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status("GetCompactDaoCalls stream", status)
                                .await);
                        }
                    }
                }
                Ok(out)
            })
            .await
        })
        .await
    }

    pub async fn get_chain_tip(&self) -> Result<ChainTipNotice, String> {
        self.chain_tip_limiter.acquire().await?;
        let timeout = self.fast_rpc_timeout();
        async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            let resp = match client
                .get_chain_tip(self.timed_request(lightwallet_proto::Empty {}, timeout))
                .await
            {
                Ok(resp) => resp,
                Err(status) => {
                    return Err(self.handle_rpc_status("GetChainTip RPC", status).await);
                }
            };
            let notice = chain_tip_notice(resp.into_inner());
            crate::block_times::note_block_time(notice.height, notice.timestamp);
            Ok(notice)
        })
        .await
    }

    /// Wait up to `wait` for a `SubscribeBlocks` tip that differs from
    /// `last_height` / `last_hash`, or is lower than `last_height`.
    ///
    /// `Ok(None)` is a timeout. `Err` means the stream died; the caller falls
    /// back to a jittered poll and one `GetChainTip`.
    pub async fn await_tip_change(
        &self,
        wait: Duration,
        last_height: u32,
        last_hash: &[u8],
    ) -> Result<Option<ChainTipNotice>, String> {
        let last_hash = last_hash.to_vec();
        let subscribe_timeout = wait.saturating_add(self.fast_rpc_timeout());
        async_compat::Compat::new(async move {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            let mut stream = match client
                .subscribe_blocks(
                    self.timed_request(lightwallet_proto::Empty {}, subscribe_timeout),
                )
                .await
            {
                Ok(resp) => resp.into_inner(),
                Err(status) => {
                    return Err(self.handle_rpc_status("SubscribeBlocks RPC", status).await);
                }
            };
            let deadline = tokio::time::Instant::now() + wait;
            let mut unchanged_frames = 0usize;
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    return Ok(None);
                }
                match tokio::time::timeout(left, stream.message()).await {
                    Ok(Ok(Some(tip))) => {
                        let notice = chain_tip_notice(tip);
                        crate::block_times::note_block_time(notice.height, notice.timestamp);
                        let lower = notice.height < last_height;
                        let changed = notice.height != last_height
                            || notice.hash.as_slice() != last_hash.as_slice();
                        if lower || changed {
                            return Ok(Some(notice));
                        }
                        unchanged_frames = unchanged_frames.saturating_add(1);
                        if unchanged_frames > MAX_SUBSCRIBE_UNCHANGED_FRAMES {
                            return Err(format!(
                                "SubscribeBlocks exceeded unchanged frame cap ({MAX_SUBSCRIBE_UNCHANGED_FRAMES})"
                            ));
                        }
                    }
                    Ok(Ok(None)) => return Err("SubscribeBlocks ended".into()),
                    Ok(Err(status)) => {
                        return Err(self
                            .handle_rpc_status("SubscribeBlocks stream", status)
                            .await);
                    }
                    Err(_) => return Ok(None),
                }
            }
        })
        .await
    }

    pub async fn register_clue_public_key(
        &self,
        payment_pubkey: Vec<u8>,
        clue_public_key: Vec<u8>,
        ownership_proof: Vec<u8>,
        key_version: u64,
    ) -> Result<(), String> {
        let timeout = self.fast_rpc_timeout();
        let result = async_compat::Compat::new(async {
            // One connection is one Tor circuit. Addresses registered over the
            // same one could be linked to each other.
            let channel = if self.has_socks5_proxy() {
                self.dial_fresh_channel().await?
            } else {
                self.connect_channel().await?
            };
            let mut client = lwd_client(channel);
            if let Err(status) = client
                .register_clue_public_key(self.timed_request(
                    lightwallet_proto::CluePublicKeyRegistration {
                        payment_pubkey,
                        clue_public_key,
                        ownership_proof,
                        key_version,
                    },
                    timeout,
                ))
                .await
            {
                return Err(self
                    .handle_rpc_status("RegisterCluePublicKey RPC", status)
                    .await);
            }
            Ok(())
        })
        .await;
        result
    }

    /// Every clue-key registration in one directory bucket, checked with
    /// [`validate_clue_key_bucket`]. A response that fails any check is
    /// refused whole.
    pub async fn get_clue_key_bucket(
        &self,
        bucket: u32,
    ) -> Result<Vec<lightwallet_proto::ClueKeyEntry>, String> {
        if bucket >= blackhawk_unifomr::CLUE_BUCKET_COUNT {
            return Err(format!("clue key bucket {bucket} is out of range"));
        }
        let timeout = self.fast_rpc_timeout();
        let entries = async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel).max_decoding_message_size(MAX_CLUE_BUCKET_BYTES);
            match client
                .get_clue_key_bucket(
                    self.timed_request(lightwallet_proto::ClueKeyBucketRequest { bucket }, timeout),
                )
                .await
            {
                Ok(resp) => Ok(resp.into_inner().entries),
                Err(status) => Err(self.handle_rpc_status("GetClueKeyBucket RPC", status).await),
            }
        })
        .await?;
        validate_clue_key_bucket(bucket, &entries)?;
        Ok(entries)
    }

    /// A recipient's clue-key registration, fetched privately by directory
    /// bucket: the server learns only the bucket. `None` when unregistered.
    /// The caller verifies the entry's ownership proof against the payment key.
    pub async fn lookup_clue_key(
        &self,
        payment_pubkey: &[u8; 32],
    ) -> Result<Option<lightwallet_proto::ClueKeyEntry>, String> {
        let bucket = blackhawk_unifomr::clue_key_bucket(payment_pubkey);
        let entries = self.get_clue_key_bucket(bucket).await?;
        Ok(find_clue_key_entry(entries, payment_pubkey))
    }

    /// Allowlisted BLE `NH_LWD_CTRL` relay. The gateway uses this process's
    /// TLS-pinned client; UnifOMR / compact-block methods are refused.
    pub async fn relay_mesh_ctrl(&self, method: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut allow = method.as_bytes().to_vec();
        allow.push(b'\n');
        allow.extend_from_slice(body);
        let method = crate::mesh::validate_lwd_ctrl(&allow).map_err(|e| e.to_string())?;
        use prost::Message;
        match method {
            "GetLightInfo" => {
                let info = self.get_light_info().await?;
                Ok(lightwallet_proto::LightInfo {
                    version: info.server_version,
                    chain_name: info.chain_name,
                    block_height: info.chain_tip_height,
                    block_target: 0,
                    difficulty: String::new(),
                    omr_supported: info.omr_supported,
                    best_block_hash: info.best_block_hash,
                    backend_version: info.backend_version,
                    proto_version: info.proto_version,
                    tip_fetched_unix: info.tip_fetched_unix,
                }
                .encode_to_vec())
            }
            "GetOmrCapabilities" => {
                let c = self.get_omr_capabilities().await?;
                Ok(lightwallet_proto::OmrCapabilities {
                    enabled: c.enabled,
                    scheme: c.scheme,
                    false_positive_rate: c.false_positive_rate,
                    max_range_per_request: c.max_range_per_request,
                }
                .encode_to_vec())
            }
            "SendTransaction" => {
                let tx = lightwallet_proto::RawTransaction::decode(body)
                    .map_err(|e| format!("SendTransaction decode: {e}"))?;
                let clue_accepted = !tx.omr_clue.is_empty();
                let hash = self
                    .send_transaction_inner(
                        tx.data,
                        tx.omr_clue,
                        tx.omr_clue_output_index,
                        tx.omr_metadata_enc,
                        tx.extra_omr_clues,
                    )
                    .await?;
                Ok(lightwallet_proto::SendResponse {
                    tx_hash: hash,
                    error: String::new(),
                    clue_accepted,
                }
                .encode_to_vec())
            }
            _ => Err("not allowlisted".into()),
        }
    }

    /// UnifOMR Round 2: fixed-shape PIR over the digest window's messages.
    /// Returns every limb's stripe responses (`[limb][stripe]`), always
    /// `PIR_MESSAGE_LIMBS` of them, in order, with one bounded ciphertext per
    /// query stripe. `expected_end_hash` is the Round-1 `window_end_hash`:
    /// lightwalletd answers ABORTED if the window's chain changed since.
    pub async fn fetch_pir_messages(
        &self,
        query_ciphertexts: Vec<Vec<u8>>,
        start_height: u32,
        end_height: u32,
        expected_end_hash: Option<[u8; 32]>,
    ) -> Result<Vec<Vec<Vec<u8>>>, String> {
        validate_block_range(start_height, end_height)?;
        let stripes = query_ciphertexts.len();
        if stripes == 0 || stripes > blackhawk_unifomr::MAX_PIR_STRIPES {
            return Err(format!(
                "FetchPirMessages needs 1..={} stripe queries, got {stripes}",
                blackhawk_unifomr::MAX_PIR_STRIPES
            ));
        }
        let timeout = self.stream_rpc_timeout().max(Duration::from_secs(120));
        let limbs = blackhawk_unifomr::PIR_MESSAGE_LIMBS;
        let expected_end_hash = expected_end_hash.map(|h| h.to_vec()).unwrap_or_default();
        let result = self
            .retry_unavailable("FetchPirMessages", || {
                let queries = query_ciphertexts.clone();
                let expected_end_hash = expected_end_hash.clone();
                async move {
                    async_compat::Compat::new(async {
                        let channel =
                            self.connect_channel()
                                .await
                                .map_err(|message| RpcAttemptErr {
                                    message,
                                    retryable: false,
                                })?;
                        let mut client = lwd_client(channel)
                            .max_decoding_message_size(pir_chunk_max_bytes(stripes));
                        let mut stream = match client
                            .fetch_pir_messages(self.timed_request(
                                lightwallet_proto::PirMessagesRequest {
                                    start_height,
                                    end_height,
                                    query_ciphertexts: queries,
                                    expected_end_hash,
                                },
                                timeout,
                            ))
                            .await
                        {
                            Ok(resp) => resp.into_inner(),
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("FetchPirMessages RPC", status)
                                    .await);
                            }
                        };
                        let mut budget = StreamBudget::new(
                            "FetchPirMessages",
                            limbs,
                            limbs.saturating_mul(pir_chunk_max_bytes(stripes)),
                        );
                        let mut out = Vec::with_capacity(limbs);
                        loop {
                            match stream.message().await {
                                Ok(Some(chunk)) => {
                                    use prost::Message;
                                    budget.record(chunk.encoded_len()).map_err(|message| {
                                        RpcAttemptErr {
                                            message,
                                            retryable: false,
                                        }
                                    })?;
                                    validate_pir_chunk(&chunk, out.len(), stripes).map_err(
                                        |message| RpcAttemptErr {
                                            message,
                                            retryable: false,
                                        },
                                    )?;
                                    out.push(chunk.payload_ciphertexts);
                                }
                                Ok(None) if out.len() == limbs => break,
                                Ok(None) => {
                                    return Err(RpcAttemptErr {
                                        message: format!(
                                            "FetchPirMessages ended after {} of {limbs} limbs",
                                            out.len()
                                        ),
                                        retryable: false,
                                    });
                                }
                                Err(status) => {
                                    return Err(self
                                        .handle_rpc_attempt_status(
                                            "FetchPirMessages stream",
                                            status,
                                        )
                                        .await);
                                }
                            }
                        }
                        Ok(out)
                    })
                    .await
                }
            })
            .await;
        self.metrics.pir_requests.fetch_add(1, Ordering::Relaxed);
        result
    }

    /// Retrieve Merkle tree state at historical or tip height and verify
    /// response consistency (`ts.height == height`, 32-byte `block_hash`, and
    /// `blake3(tree_data) == state_root`).
    ///
    /// Note: this checks self-consistency of the tree payload against the
    /// `state_root` served by the TLS-pinned `lightwalletd`; it does not
    /// independently verify a PoW block header chain.
    pub async fn get_authenticated_tree_state(
        &self,
        height: u32,
    ) -> Result<AuthenticatedTreeState, String> {
        let start = Instant::now();
        let timeout = self.fast_rpc_timeout().max(Duration::from_secs(60));
        let result = async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            let resp = match client
                .get_tree_state(
                    self.timed_request(lightwallet_proto::BlockHeight { height }, timeout),
                )
                .await
            {
                Ok(resp) => resp,
                Err(status) => {
                    return Err(self
                        .handle_rpc_status(&format!("GetTreeState({height}) RPC"), status)
                        .await);
                }
            };
            validate_tree_state(height, resp.into_inner())
        })
        .await;
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetTreeState({height}): ok={}, elapsed={:?}",
            result.is_ok(),
            start.elapsed(),
        );
        result
    }

    /// Get a checkpoint snapshot for instant wallet restore.
    pub async fn get_checkpoint_snapshot(
        &self,
        preferred_height: u32,
    ) -> Result<CheckpointSnapshotDto, String> {
        let start = Instant::now();
        let result = self
            .retry_unavailable("GetCheckpointSnapshot", || async {
                async_compat::Compat::new(async {
                    let channel =
                        self.connect_channel()
                            .await
                            .map_err(|message| RpcAttemptErr {
                                message,
                                retryable: false,
                            })?;
                    let mut client = lwd_client(channel);
                    let mut stream = match client
                        .get_checkpoint_snapshot(self.timed_request(
                            lightwallet_proto::CheckpointRequest { preferred_height },
                            self.request_timeout,
                        ))
                        .await
                    {
                        Ok(resp) => resp.into_inner(),
                        Err(status) => {
                            return Err(self
                                .handle_rpc_attempt_status(
                                    &format!("GetCheckpointSnapshot({preferred_height}) RPC"),
                                    status,
                                )
                                .await);
                        }
                    };
                    let mut budget = StreamBudget::new(
                        "GetCheckpointSnapshot",
                        MAX_CHECKPOINT_STREAM_CHUNKS,
                        MAX_CHECKPOINT_STREAM_BYTES,
                    );
                    let mut chunks = Vec::new();
                    loop {
                        match stream.message().await {
                            Ok(Some(chunk)) => {
                                use prost::Message;
                                budget.record(chunk.encoded_len()).map_err(|message| {
                                    RpcAttemptErr {
                                        message,
                                        retryable: false,
                                    }
                                })?;
                                chunks.push(CheckpointSnapshotDto {
                                    height: chunk.height,
                                    block_hash: chunk.block_hash,
                                    state_root: chunk.state_root,
                                    tree_data: chunk.tree_data,
                                    nullifier_index: chunk.nullifier_index,
                                    scan_cursor: chunk.scan_cursor,
                                    snapshot_hash: chunk.snapshot_hash,
                                });
                            }
                            Ok(None) => break,
                            Err(status) => {
                                return Err(self
                                    .handle_rpc_attempt_status("Snapshot stream error", status)
                                    .await);
                            }
                        }
                    }
                    crate::checkpoint::assemble_checkpoint_chunks(chunks).map_err(|message| {
                        RpcAttemptErr {
                            message,
                            retryable: false,
                        }
                    })
                })
                .await
            })
            .await;
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC GetCheckpointSnapshot({preferred_height}): ok={}, elapsed={:?}",
            result.is_ok(),
            start.elapsed(),
        );
        result
    }

    /// Look up compiled zkas bincodes for a contract ID.
    pub async fn lookup_zkas(&self, contract_id: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
        let start = Instant::now();
        let timeout = self.fast_rpc_timeout().max(Duration::from_secs(60));
        let result = async_compat::Compat::new(async {
            let channel = self.connect_channel().await?;
            let mut client = lwd_client(channel);
            let resp = match client
                .lookup_zkas(self.timed_request(
                    lightwallet_proto::ContractId {
                        id: contract_id.to_string(),
                    },
                    timeout,
                ))
                .await
            {
                Ok(resp) => resp,
                Err(status) => {
                    return Err(self
                        .handle_rpc_status(&format!("LookupZkas({contract_id}) RPC"), status)
                        .await);
                }
            };
            let zkas = resp.into_inner();
            let bincodes = zkas
                .bincodes
                .into_iter()
                .map(|b| (b.namespace, b.bincode))
                .collect();
            Ok(bincodes)
        })
        .await;
        tracing::debug!(
            target: "lightwallet-client",
            "gRPC LookupZkas({contract_id}): ok={}, elapsed={:?}",
            result.is_ok(),
            start.elapsed(),
        );
        result
    }
}
