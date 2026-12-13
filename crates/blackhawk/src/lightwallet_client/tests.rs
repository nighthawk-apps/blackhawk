use super::*;

// =========================================================================
// SOCKS5 URL parsing
// =========================================================================

#[test]
fn parse_socks5_tor_url() {
    let p = parse_socks5_lightwallet_url("socks5://127.0.0.1:9050/node.dark.fi:9067").unwrap();
    assert_eq!(p.grpc_url, "http://node.dark.fi:9067");
    assert_eq!(p.socks5_proxy, Some(("127.0.0.1".into(), 9050)));
}

#[test]
fn parse_socks5_tls_terminator_uses_https() {
    let p = parse_socks5_lightwallet_url("socks5://127.0.0.1:9050/testnet.lightwalletd.com:443")
        .unwrap();
    assert_eq!(p.grpc_url, "https://testnet.lightwalletd.com:443");
    assert_eq!(p.socks5_proxy, Some(("127.0.0.1".into(), 9050)));
}

#[test]
fn dns_name_matches_exact_and_single_label_wildcard() {
    assert!(dns_name_matches(
        "*.lightwalletd.com",
        "testnet.lightwalletd.com"
    ));
    assert!(dns_name_matches("lw.example.com", "lw.example.com"));
    assert!(dns_name_matches("LW.EXAMPLE.COM", "lw.example.com"));
    assert!(!dns_name_matches("*.lightwalletd.com", "lightwalletd.com"));
    assert!(!dns_name_matches(
        "*.lightwalletd.com",
        "a.b.lightwalletd.com"
    ));
    assert!(!dns_name_matches("lw.example.com", "other.example.com"));
}

#[test]
fn parse_socks5_custom_proxy() {
    let p = parse_lightwallet_endpoint("socks5://10.0.0.5:9150/lw.example:9067");
    assert_eq!(p.grpc_url, "http://lw.example:9067");
    assert_eq!(p.socks5_proxy, Some(("10.0.0.5".into(), 9150)));
    let client = LightwalletClient::new("socks5://10.0.0.5:9150/lw.example:9067");
    assert!(client.has_socks5_proxy());
    assert_eq!(client.grpc_endpoint(), "http://lw.example:9067");
}

#[test]
fn parse_socks5_rejects_malformed() {
    assert!(parse_socks5_lightwallet_url("socks5://127.0.0.1:9050").is_none());
    assert!(parse_socks5_lightwallet_url("socks5://127.0.0.1/host:9067").is_none());
    assert!(parse_socks5_lightwallet_url("http://127.0.0.1:9067").is_none());
}

#[test]
fn normalize_socks5_to_http_dest() {
    assert_eq!(
        normalize_lightwallet_url("socks5://127.0.0.1:9050/node.dark.fi:9067"),
        "http://node.dark.fi:9067"
    );
}

#[test]
fn parse_socks5_preserves_non_443_tls_and_ipv6() {
    let p = parse_socks5_lightwallet_url("socks5+tls://127.0.0.1:9050/lw.example:9067")
        .expect("socks5+tls");
    assert_eq!(p.grpc_url, "https://lw.example:9067");
    assert_eq!(p.socks5_proxy, Some(("127.0.0.1".into(), 9050)));

    let p2 = parse_socks5_lightwallet_url("socks5://127.0.0.1:9050/https://lw.example:9067")
        .expect("socks5 with inner https");
    assert_eq!(p2.grpc_url, "https://lw.example:9067");
    assert_eq!(p2.socks5_proxy, Some(("127.0.0.1".into(), 9050)));

    let p3 = parse_socks5_lightwallet_url("socks5://127.0.0.1:9050/tcp+tls://lw.example:9067")
        .expect("socks5 with inner tcp+tls");
    assert_eq!(p3.grpc_url, "https://lw.example:9067");

    let v6 = parse_socks5_lightwallet_url("socks5://[::1]:9050/[::1]:9067").expect("ipv6");
    assert_eq!(v6.grpc_url, "http://[::1]:9067");
    assert_eq!(v6.socks5_proxy, Some(("::1".into(), 9050)));
}

#[test]
fn ipv6_loopback_passes_transport_policy() {
    assert_eq!(extract_host_from_url("http://[::1]:9067"), "::1");
    assert_eq!(extract_host_from_url("https://[::1]:9067"), "::1");
    assert!(
        LightwalletClient::enforce_transport_policy("http://[::1]:9067", false, false, true,)
            .is_ok()
    );
    assert!(
        LightwalletClient::enforce_transport_policy("https://[::1]:9067", false, false, true,)
            .is_ok()
    );
}

#[test]
fn enforce_rejects_remote_http_via_socks_by_default() {
    // S13: require_https_over_socks=true refuses cleartext remote via SOCKS.
    assert!(LightwalletClient::enforce_transport_policy(
        "http://node.dark.fi:9067",
        false,
        true,
        true,
    )
    .is_err());
    assert!(LightwalletClient::enforce_transport_policy(
        "http://node.dark.fi:9067",
        false,
        false,
        true,
    )
    .is_err());
    // Dev opt-out still allows cleartext over SOCKS.
    assert!(LightwalletClient::enforce_transport_policy(
        "http://node.dark.fi:9067",
        false,
        true,
        false,
    )
    .is_ok());
}

#[test]
fn enforce_still_requires_pin_for_remote_https() {
    assert!(LightwalletClient::enforce_transport_policy(
        "https://lw.darkfi.xyz:9067",
        false,
        true,
        true,
    )
    .is_err());
    assert!(LightwalletClient::enforce_transport_policy(
        "https://lw.darkfi.xyz:9067",
        true,
        true,
        true,
    )
    .is_ok());
}

// =========================================================================
// URL normalization
// =========================================================================

#[test]
fn normalize_tcp_url() {
    assert_eq!(
        normalize_lightwallet_url("tcp://127.0.0.1:9067"),
        "http://127.0.0.1:9067"
    );
}

#[test]
fn normalize_tcp_preserves_port() {
    assert_eq!(
        normalize_lightwallet_url("tcp://127.0.0.1:9067"),
        "http://127.0.0.1:9067"
    );
    assert_eq!(
        normalize_lightwallet_url("tcp://127.0.0.1:18345"),
        "http://127.0.0.1:18345"
    );
}

#[test]
fn normalize_https_passthrough() {
    assert_eq!(
        normalize_lightwallet_url("https://lw.darkfi.xyz:9067"),
        "https://lw.darkfi.xyz:9067"
    );
}

#[test]
fn normalize_bare_host() {
    assert_eq!(
        normalize_lightwallet_url("192.168.1.1:9067"),
        "http://192.168.1.1:9067"
    );
}

#[test]
fn client_grpc_endpoint_from_tcp() {
    let client = LightwalletClient::new("tcp://127.0.0.1:9067");
    assert_eq!(client.grpc_endpoint(), "http://127.0.0.1:9067");
}

#[test]
fn client_grpc_endpoint_from_tls() {
    let client = LightwalletClient::new("tcp+tls://lw.darkfi.xyz:9067");
    assert_eq!(client.grpc_endpoint(), "https://lw.darkfi.xyz:9067");
}

#[test]
fn client_grpc_endpoint_passthrough() {
    let client = LightwalletClient::new("http://localhost:9067");
    assert_eq!(client.grpc_endpoint(), "http://localhost:9067");
}

// =========================================================================
// TLS certificate pinning
// =========================================================================

#[test]
fn client_no_pin_by_default() {
    let client = LightwalletClient::new("http://localhost:9067");
    assert!(!client.has_tls_pin());
    assert!(client.tls_pin().is_none());
}

#[test]
fn client_with_tls_pin() {
    let pin = [0xAA; 32];
    let client = LightwalletClient::new_with_tls_pin("https://lw.darkfi.xyz:9067", pin);
    assert!(client.has_tls_pin());
    assert_eq!(client.tls_pin(), Some(&pin));
}

#[test]
fn client_accepts_rotation_pins() {
    let current = [0xAA; 32];
    let previous = [0xBB; 32];
    let client =
        LightwalletClient::new_with_tls_pins("https://lw.darkfi.xyz:9067", vec![current, previous]);
    assert_eq!(client.tls_pin(), Some(&current));
    assert!(client.has_tls_pin());
}

// =========================================================================
// Block range padding (Privacy leak #4)
// =========================================================================

#[test]
fn pad_single_block_to_min_bucket() {
    let (start, end) = pad_block_range(500, 500, u32::MAX);
    // Single block should pad to MIN_BUCKET_SIZE (1024)
    assert_eq!(start, 0);
    assert_eq!(end, 1023);
    assert_eq!(end - start + 1, 1024);
}

#[test]
fn pad_small_range_to_min_bucket() {
    let (start, end) = pad_block_range(42000, 42100, u32::MAX);
    // 101 blocks → pad to 1024 bucket
    let bucket_size = end - start + 1;
    assert_eq!(bucket_size, 1024);
    // Start should be aligned to 1024 boundary
    assert_eq!(start % 1024, 0);
    // Original range should be within padded range
    assert!(start <= 42000);
    assert!(end >= 42100);
}

#[test]
fn pad_medium_range_to_power_of_2() {
    let (start, end) = pad_block_range(10000, 12000, u32::MAX);
    // 2001 blocks → next power of 2 = 2048
    // Start aligned to 2048 boundary: (10000/2048)*2048 = 8192
    // First bucket ends at 10239, which < 12000, so extends
    assert_eq!(start % 2048, 0, "Start must be aligned to bucket boundary");
    assert!(start <= 10000, "Padded start must be ≤ original start");
    assert!(end >= 12000, "Padded end must be ≥ original end");
}

#[test]
fn pad_large_range() {
    let (start, end) = pad_block_range(0, 50000, u32::MAX);
    // 50001 blocks → next power of 2 = 65536
    let bucket_size = end - start + 1;
    assert_eq!(bucket_size, 65536);
    assert_eq!(start, 0);
    assert_eq!(end, 65535);
}

#[test]
fn pad_aligned_range_stays_same_size() {
    let (start, end) = pad_block_range(0, 1023, u32::MAX);
    // Already 1024 blocks = MIN_BUCKET_SIZE
    assert_eq!(start, 0);
    assert_eq!(end, 1023);
}

#[test]
fn pad_range_near_boundary() {
    let (start, end) = pad_block_range(1024, 2047, u32::MAX);
    // 1024 blocks starting at boundary
    assert_eq!(start, 1024);
    assert_eq!(end, 2047);
}

#[test]
fn pad_range_hides_birthday() {
    // Wallet born at block 42,000 syncing to tip 42,500
    let (start, end) = pad_block_range(42000, 42500, u32::MAX);
    // Server should NOT see exact birthday (42000)
    assert!(start < 42000, "Padding must hide exact birthday");
    assert!(end > 42500, "Padding must extend past exact scan point");
}

#[test]
fn pad_range_clamps_end_to_tip() {
    let (start, end) = pad_block_range(42000, 42500, 42500);
    assert!(start <= 42000);
    assert_eq!(end, 42500);
}

#[test]
fn pad_range_is_deterministic() {
    let r1 = pad_block_range(42000, 42500, u32::MAX);
    let r2 = pad_block_range(42000, 42500, u32::MAX);
    assert_eq!(r1, r2, "Padding must be deterministic for same input");
}

#[test]
fn pad_range_overflow_safety() {
    // Near u32::MAX — should not overflow
    let (start, end) = pad_block_range(u32::MAX - 100, u32::MAX, u32::MAX);
    assert!(start <= u32::MAX - 100);
    assert!(end >= u32::MAX - 100);
}

// =========================================================================
// GrpcErrorKind classification (finding 2.1)
// =========================================================================

#[test]
fn grpc_error_kind_unavailable_is_retryable() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Unavailable);
    assert_eq!(kind, GrpcErrorKind::Unavailable);
    assert!(kind.is_retryable());
    assert!(!kind.is_permanent());
}

#[test]
fn grpc_error_kind_resource_exhausted_is_retryable() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::ResourceExhausted);
    assert_eq!(kind, GrpcErrorKind::Unavailable);
    assert!(kind.is_retryable());
}

#[test]
fn grpc_error_kind_invalid_argument_is_permanent() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::InvalidArgument);
    assert_eq!(kind, GrpcErrorKind::InvalidArgument);
    assert!(kind.is_permanent());
    assert!(!kind.is_retryable());
}

#[test]
fn grpc_error_kind_not_found() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::NotFound);
    assert_eq!(kind, GrpcErrorKind::NotFound);
    assert!(!kind.is_retryable());
    assert!(!kind.is_permanent());
}

#[test]
fn grpc_error_kind_internal_is_retryable() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Internal);
    assert_eq!(kind, GrpcErrorKind::Internal);
    assert!(kind.is_retryable());
}

#[test]
fn grpc_error_kind_cancelled_is_permanent() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Cancelled);
    assert_eq!(kind, GrpcErrorKind::Cancelled);
    assert!(kind.is_permanent());
}

#[test]
fn grpc_error_kind_deadline_exceeded_is_cancelled() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::DeadlineExceeded);
    assert_eq!(kind, GrpcErrorKind::Cancelled);
}

#[test]
fn grpc_error_kind_unimplemented_is_invalid_argument() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Unimplemented);
    assert_eq!(kind, GrpcErrorKind::InvalidArgument);
    assert!(kind.is_permanent());
}

#[test]
fn grpc_error_kind_unknown_is_internal() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Unknown);
    assert_eq!(kind, GrpcErrorKind::Internal);
    assert!(kind.is_retryable());
}

#[test]
fn grpc_error_kind_data_loss_is_internal() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::DataLoss);
    assert_eq!(kind, GrpcErrorKind::Internal);
}

#[test]
fn grpc_error_kind_ok_is_other() {
    let kind = GrpcErrorKind::from_tonic_code(tonic::Code::Ok);
    assert_eq!(kind, GrpcErrorKind::Other);
}

// =========================================================================
// LightwalletError
// =========================================================================

#[test]
fn lightwallet_error_display() {
    let err = LightwalletError {
        kind: GrpcErrorKind::Unavailable,
        method: "GetLightInfo".to_string(),
        message: "connection refused".to_string(),
    };
    let display = format!("{err}");
    assert!(display.contains("GetLightInfo"));
    assert!(display.contains("unavailable"));
    assert!(display.contains("connection refused"));
}

#[test]
fn lightwallet_error_from_tonic_status() {
    let status = tonic::Status::unavailable("server overloaded");
    let err = LightwalletError::from_tonic("GetBlockRange", status);
    assert_eq!(err.kind, GrpcErrorKind::Unavailable);
    assert_eq!(err.method, "GetBlockRange");
    assert!(err.message.contains("overloaded"));
}

// =========================================================================
// Block validation (finding 5.1)
// =========================================================================

fn make_valid_block() -> LightCompactBlock {
    LightCompactBlock {
        height: 42000,
        hash: vec![0u8; 32],
        prev_hash: vec![1u8; 32],
        timestamp: 1700000000,
        txs: vec![LightCompactTx {
            tx_hash: vec![2u8; 32],
            outputs: vec![LightCompactOutput {
                coin: vec![3u8; 32],
                encrypted_note: vec![4u8; 128],
                value_commit: vec![5u8; 33],
                token_commit: vec![6u8; 32],
                omr_clue: Vec::new(),
                omr_metadata_enc: Vec::new(),
                func_code: 0,
            }],
            nullifiers: vec![vec![7u8; 32]],
            fee: 1000,
        }],
    }
}

#[test]
fn validate_block_valid() {
    assert!(validate_compact_block(&make_valid_block()).is_ok());
}

#[test]
fn validate_block_empty_txs() {
    let mut block = make_valid_block();
    block.txs.clear();
    assert!(validate_compact_block(&block).is_ok());
}

#[test]
fn validate_block_bad_hash_length() {
    let mut block = make_valid_block();
    block.hash = vec![0u8; 16];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("hash is 16 bytes"), "Got: {err}");
}

#[test]
fn validate_block_bad_prev_hash_length() {
    let mut block = make_valid_block();
    block.prev_hash = vec![0u8; 64];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("prev_hash is 64 bytes"), "Got: {err}");
}

#[test]
fn validate_adjacent_blocks_chain() {
    let mut parent = make_valid_block();
    parent.height = 100;
    parent.hash = vec![0xAAu8; 32];
    parent.prev_hash = vec![0x00u8; 32];
    let mut child = make_valid_block();
    child.height = 101;
    child.hash = vec![0xBBu8; 32];
    child.prev_hash = vec![0xAAu8; 32];
    assert!(validate_adjacent_compact_blocks(&parent, &child).is_ok());
    child.prev_hash = vec![0xCCu8; 32];
    let err = validate_adjacent_compact_blocks(&parent, &child).unwrap_err();
    assert!(err.contains("parent-hash chaining"), "Got: {err}");
}

#[test]
fn validate_batch_sparse_skips_gap() {
    let mut a = make_valid_block();
    a.height = 100;
    a.hash = vec![0x11u8; 32];
    let mut b = make_valid_block();
    b.height = 150;
    b.hash = vec![0x22u8; 32];
    b.prev_hash = vec![0xFFu8; 32];
    assert!(validate_compact_block_batch(&[a, b]).is_ok());
}

#[test]
fn validate_block_follows_parent_rejects_mismatch() {
    let mut block = make_valid_block();
    block.height = 101;
    block.prev_hash = vec![0x01u8; 32];
    let err = validate_block_follows_parent(&block, 100, &[0x02u8; 32]).unwrap_err();
    assert!(err.contains("accepted parent"), "Got: {err}");
}

#[test]
fn validate_block_bad_tx_hash_length() {
    let mut block = make_valid_block();
    block.txs[0].tx_hash = vec![0u8; 20];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("tx_hash is 20 bytes"), "Got: {err}");
}

#[test]
fn validate_block_bad_coin_length() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].coin = vec![0u8; 10];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("coin is 10 bytes"), "Got: {err}");
}

#[test]
fn validate_block_too_short_encrypted_note() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].encrypted_note = vec![0u8; 30];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("encrypted_note is 30 bytes"), "Got: {err}");
}

#[test]
fn validate_block_empty_encrypted_note_is_ok() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].encrypted_note = vec![];
    assert!(validate_compact_block(&block).is_ok());
}

#[test]
fn validate_block_bad_nullifier_length() {
    let mut block = make_valid_block();
    block.txs[0].nullifiers[0] = vec![0u8; 16];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("nullifier[0]: is 16 bytes"), "Got: {err}");
}

// =========================================================================
// Range validation (finding 5.4)
// =========================================================================

#[test]
fn validate_range_valid() {
    assert!(validate_block_range(1, 100).is_ok());
    assert!(validate_block_range(100, 100).is_ok());
}

#[test]
fn validate_range_start_greater_than_end() {
    let err = validate_block_range(200, 100).unwrap_err();
    assert!(err.contains("start (200) > end (100)"), "Got: {err}");
}

#[test]
fn validate_range_both_zero() {
    let err = validate_block_range(0, 0).unwrap_err();
    assert!(err.contains("both 0"), "Got: {err}");
}

#[test]
fn validate_range_start_zero_end_nonzero() {
    assert!(validate_block_range(0, 100).is_ok());
}

// =========================================================================
// Block height zero (finding 5.1 gap fix)
// =========================================================================

#[test]
fn validate_block_height_zero_accepted() {
    let mut block = make_valid_block();
    block.height = 0;
    assert!(validate_compact_block(&block).is_ok());
}

// =========================================================================
// LightServerInfo new fields (findings 5.3, 5.9)
// =========================================================================

#[test]
fn light_server_info_default_fields() {
    let info = LightServerInfo {
        server_version: "0.1.0".into(),
        chain_name: "testnet".into(),
        chain_tip_height: 42000,
        block_target: 120,
        omr_supported: true,
        best_block_hash: vec![0xAA; 32],
        backend_version: "darkfid 0.5.0".into(),
        proto_version: CLIENT_PROTO_VERSION.into(),
        proto_version_mismatch: false,
        tip_fetched_unix: 0,
    };
    assert_eq!(info.best_block_hash.len(), 32);
    assert_eq!(info.backend_version, "darkfid 0.5.0");
    assert_eq!(info.proto_version, CLIENT_PROTO_VERSION);
    assert!(!info.proto_version_mismatch);
}

#[test]
fn light_server_info_empty_optional_fields() {
    let info = LightServerInfo {
        server_version: "0.1.0".into(),
        chain_name: "testnet".into(),
        chain_tip_height: 42000,
        block_target: 120,
        omr_supported: false,
        best_block_hash: vec![],
        backend_version: String::new(),
        proto_version: String::new(),
        proto_version_mismatch: false,
        tip_fetched_unix: 0,
    };
    assert!(info.best_block_hash.is_empty());
    assert!(info.backend_version.is_empty());
    assert!(info.proto_version.is_empty());
}

// =========================================================================
// Constants sanity checks
// =========================================================================

#[test]
fn min_encrypted_note_len_covers_ephem_key_and_tag() {
    // 32 bytes ephemeral public key + 16 bytes Poly1305 tag = 48 minimum
    assert_eq!(MIN_ENCRYPTED_NOTE_LEN, 48);
}

#[test]
fn proto_major_mismatch_lockstep_3x() {
    assert!(!proto_major_mismatch("3.0.0", CLIENT_PROTO_VERSION));
    assert!(!proto_major_mismatch("3.1.4", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("2.2.0", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("4.0.0", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("not-semver", CLIENT_PROTO_VERSION));
}

#[test]
fn change_clue_indexes_skip_the_payment_output() {
    assert!(non_payment_output_indexes(1, 0).is_empty());
    assert_eq!(non_payment_output_indexes(3, 0), vec![1, 2]);
    assert_eq!(non_payment_output_indexes(4, 2), vec![0, 1, 3]);
}

#[test]
fn wallet_change_clue_is_not_copied_from_the_recipient() {
    let secret = [9u8; 32];
    let (_sk, pk) = crate::unifomr::clue_keypair_from_wallet(&secret, 1).unwrap();
    let wallet_clue = crate::unifomr::build_omr_clue_from_pk(&pk);
    let recipient_clue = vec![0xab; wallet_clue.len().max(1)];
    let clues = clues_for_indexes(&[1, 2], &wallet_clue);
    assert_eq!(clues.len(), 2);
    assert!(clues.iter().all(|c| c.output_index != 0));
    assert!(clues.iter().all(|c| c.omr_clue == wallet_clue));
    assert!(clues
        .iter()
        .all(|c| c.omr_clue.as_slice() != recipient_clue.as_slice()));
}

#[test]
fn pool_miss_detects_not_found_and_expiry() {
    assert!(pool_digest_needs_reregister(
        "GetUnifOmrDigestFromPool RPC: status: NotFound, message: \"handle expired\""
    ));
    assert!(pool_digest_needs_reregister("not found"));
    assert!(!pool_digest_needs_reregister("transport error"));
}

#[test]
fn rate_limiter_rejects_burst() {
    let lim = SlidingWindowLimiter::new(2, Duration::from_secs(60));
    assert!(lim.try_acquire().is_ok());
    assert!(lim.try_acquire().is_ok());
    assert!(lim.try_acquire().is_err());
}

#[tokio::test]
async fn confirm_with_probe_requires_mempool_presence_or_fails() {
    let mut calls = 0usize;
    let ok = confirm_with_probe(&[0, 1, 1], || {
        calls += 1;
        let hit = calls >= 2;
        async move { Ok(hit) }
    })
    .await;
    assert!(ok.is_ok());
    assert_eq!(calls, 2);

    let absent = confirm_with_probe(&[0, 1], || async { Ok(false) }).await;
    assert!(absent.is_err());
    assert!(absent.unwrap_err().contains("mempool"));

    let offline = confirm_with_probe(&[0, 1], || async {
        Err("GetTransaction RPC: transport error".to_string())
    })
    .await;
    assert!(offline.is_err());
    assert!(offline.unwrap_err().contains("transport error"));
}

#[test]
fn per_rpc_timeouts_distinguish_fast_stream_and_heavy() {
    let direct = LightwalletClient::new("http://127.0.0.1:9067");
    assert_eq!(direct.fast_rpc_timeout(), Duration::from_secs(30));
    assert_eq!(direct.stream_rpc_timeout(), Duration::from_secs(300));
    assert_eq!(direct.request_timeout, Duration::from_secs(1800));

    let proxied = LightwalletClient::new("socks5://127.0.0.1:1080/lw.example:9067");
    assert_eq!(proxied.fast_rpc_timeout(), Duration::from_secs(60));
    assert_eq!(proxied.stream_rpc_timeout(), Duration::from_secs(300));
    assert_eq!(proxied.request_timeout, Duration::from_secs(1800));
}

#[tokio::test]
async fn handle_rpc_status_evicts_cached_channel_on_transport_error() {
    let endpoint =
        tonic::transport::Endpoint::from_shared("http://127.0.0.1:1".to_string()).unwrap();
    let ch = endpoint.connect_lazy();
    let client = LightwalletClient::new("http://127.0.0.1:9067");
    *client.channel.lock().await = Some(ch.clone());

    // Non-transport status (NotFound) preserves the channel.
    let _ = client
        .handle_rpc_status("GetTransaction RPC", tonic::Status::not_found("missing"))
        .await;
    assert!(client.channel.lock().await.is_some());

    // Transport status (Unavailable) evicts the cached channel.
    let _ = client
        .handle_rpc_status("GetLightInfo RPC", tonic::Status::unavailable("broken"))
        .await;
    assert!(client.channel.lock().await.is_none());
}

#[tokio::test]
async fn retry_unavailable_handles_capacity_backoff_without_evicting_warm_channel() {
    use super::rpc::RpcAttemptErr;
    let endpoint =
        tonic::transport::Endpoint::from_shared("http://127.0.0.1:1".to_string()).unwrap();
    let ch = endpoint.connect_lazy();
    let client = LightwalletClient::new("http://127.0.0.1:9067");
    *client.channel.lock().await = Some(ch);

    let cap = client
        .handle_rpc_attempt_status(
            "GetBlockRange RPC",
            tonic::Status::unavailable("too many active streaming requests; retry shortly"),
        )
        .await;
    assert!(cap.retryable);
    assert!(client.channel.lock().await.is_some());

    let non_retryable = client
        .handle_rpc_attempt_status("GetBlockRange RPC", tonic::Status::invalid_argument("bad"))
        .await;
    assert!(!non_retryable.retryable);
    assert!(client.channel.lock().await.is_some());

    let net_drop = client
        .handle_rpc_attempt_status("GetBlockRange RPC", tonic::Status::unavailable("broken"))
        .await;
    assert!(net_drop.retryable);
    assert!(client.channel.lock().await.is_none());

    let mut calls = 0u32;
    let recovered = client
        .retry_unavailable("TestStream", || {
            calls += 1;
            let cur = calls;
            async move {
                if cur < 3 {
                    Err(RpcAttemptErr {
                        message: "busy".into(),
                        retryable: true,
                    })
                } else {
                    Ok(99u32)
                }
            }
        })
        .await
        .unwrap();
    assert_eq!(recovered, 99);
    assert_eq!(calls, 3);

    let mut fatal_calls = 0u32;
    let err = client
        .retry_unavailable::<u32, _, _>("TestStream", || {
            fatal_calls += 1;
            async move {
                Err(RpcAttemptErr {
                    message: "invalid".into(),
                    retryable: false,
                })
            }
        })
        .await
        .unwrap_err();
    assert_eq!(err, "invalid");
    assert_eq!(fatal_calls, 1);
}

#[test]
fn detection_key_pool_keys_by_endpoint_network_and_rejects_zero_expiry() {
    let ep_a = "https://pool-test-a.example:9067";
    let ep_b = "https://pool-test-b.example:9067";
    let tag_1 = omr_secret_pool_tag(&[0x11; 32], 0x01);
    let tag_2 = omr_secret_pool_tag(&[0x22; 32], 0x01);
    assert_ne!(tag_1, tag_2);
    clear_detection_key_pool();

    // expires_unix == 0 must be rejected as expired (not stored, and rejected on read).
    store_detection_handle(ep_a, 0x01, tag_1, vec![1, 2, 3], 0);
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 0).is_none());
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 100).is_none());

    // Valid future expiry is isolated by (endpoint, network, secret_tag).
    store_detection_handle(ep_a, 0x01, tag_1, vec![0xAA; 16], 1_000);
    store_detection_handle(ep_a, 0x01, tag_2, vec![0xAB; 16], 1_000);
    store_detection_handle(ep_a, 0x02, tag_1, vec![0xBB; 16], 1_000);
    store_detection_handle(ep_b, 0x01, tag_1, vec![0xCC; 16], 1_000);

    assert_eq!(
        fresh_detection_handle(ep_a, 0x01, tag_1, 500),
        Some(vec![0xAA; 16])
    );
    assert_eq!(
        fresh_detection_handle(ep_a, 0x01, tag_2, 500),
        Some(vec![0xAB; 16])
    );
    assert_eq!(
        fresh_detection_handle(ep_a, 0x02, tag_1, 500),
        Some(vec![0xBB; 16])
    );
    assert_eq!(
        fresh_detection_handle(ep_b, 0x01, tag_1, 500),
        Some(vec![0xCC; 16])
    );
    // At or past expiry returns None.
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 1_000).is_none());
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 1_001).is_none());

    // Overwriting with expires_unix == 0 clears that entry without touching others.
    store_detection_handle(ep_a, 0x01, tag_1, vec![0xDD; 16], 0);
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 500).is_none());
    assert_eq!(
        fresh_detection_handle(ep_a, 0x01, tag_2, 500),
        Some(vec![0xAB; 16])
    );
    assert_eq!(
        fresh_detection_handle(ep_a, 0x02, tag_1, 500),
        Some(vec![0xBB; 16])
    );

    // invalidate_lightwallet_client_pool clears the detection key pool.
    invalidate_lightwallet_client_pool();
    assert!(fresh_detection_handle(ep_a, 0x01, tag_2, 500).is_none());
    assert!(fresh_detection_handle(ep_a, 0x02, tag_1, 500).is_none());
    assert!(fresh_detection_handle(ep_b, 0x01, tag_1, 500).is_none());

    // set_strict_omr_only(false) clears the detection key pool.
    let engine = crate::lightwallet_sync::SyncEngine::new_strict(ep_a.to_string());
    store_detection_handle(ep_a, 0x01, tag_1, vec![0xEE; 16], 2_000);
    store_detection_handle(ep_a, 0x01, tag_2, vec![0xEF; 16], 2_000);
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 500).is_some());
    assert!(fresh_detection_handle(ep_a, 0x01, tag_2, 500).is_some());
    engine.set_strict_omr_only(false);
    assert!(fresh_detection_handle(ep_a, 0x01, tag_1, 500).is_none());
    assert!(fresh_detection_handle(ep_a, 0x01, tag_2, 500).is_none());
}

#[tokio::test]
async fn visible_money_outputs_handles_genesis_pow_and_rejects_short_fee_v1() {
    use darkfi::tx::Transaction;
    use darkfi::zk::halo2::Field;
    use darkfi_money_contract::{
        client::MoneyNote,
        model::{
            ClearInput, Coin, MoneyGenesisMintParamsV1, MoneyPoWRewardParamsV1, Output,
            DARK_TOKEN_ID,
        },
        MoneyFunction,
    };
    use darkfi_sdk::{
        crypto::{
            contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote, BaseBlind, FuncId, Keypair,
            ScalarBlind,
        },
        dark_tree::DarkLeaf,
        pasta::pallas,
        ContractCall,
    };
    use darkfi_serial::serialize;
    use rand::rngs::OsRng;

    let kp = Keypair::random(&mut OsRng);
    let note = MoneyNote {
        value: 500,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        coin_blind: BaseBlind::random(&mut OsRng),
        value_blind: ScalarBlind::random(&mut OsRng),
        token_blind: BaseBlind::random(&mut OsRng),
        memo: Vec::new(),
    };
    let enc_note = AeadEncryptedNote::encrypt(&note, &kp.public, &mut OsRng).unwrap();
    let output_public = Output {
        value_commit: pallas::Point::default(),
        token_commit: pallas::Base::ZERO,
        coin: Coin::from(pallas::Base::from(7u64)),
        note: enc_note.clone(),
        tx_local: false,
    };
    let output_local = Output {
        coin: Coin::from(pallas::Base::from(8u64)),
        tx_local: true,
        ..output_public.clone()
    };
    let clear_input = ClearInput {
        value: 500,
        token_id: *DARK_TOKEN_ID,
        value_blind: ScalarBlind::random(&mut OsRng),
        token_blind: BaseBlind::random(&mut OsRng),
        signature_public: kp.public,
    };

    let mut genesis_data = vec![MoneyFunction::GenesisMintV1 as u8];
    genesis_data.extend_from_slice(&serialize(&MoneyGenesisMintParamsV1 {
        input: clear_input.clone(),
        outputs: vec![output_local, output_public.clone()],
    }));

    let mut pow_data = vec![MoneyFunction::PoWRewardV1 as u8];
    pow_data.extend_from_slice(&serialize(&MoneyPoWRewardParamsV1 {
        input: clear_input,
        output: Output {
            coin: Coin::from(pallas::Base::from(9u64)),
            ..output_public
        },
    }));
    pow_data.extend_from_slice(&[0xAA, 0xBB]); // trailing PoW metadata

    let tx = Transaction {
        calls: vec![
            DarkLeaf {
                data: ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data: genesis_data,
                },
                parent_index: None,
                children_indexes: Vec::new(),
            },
            DarkLeaf {
                data: ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data: pow_data,
                },
                parent_index: None,
                children_indexes: Vec::new(),
            },
        ],
        proofs: Vec::new(),
        signatures: Vec::new(),
    };

    let visible = visible_money_outputs(&tx).await.unwrap();
    assert_eq!(visible.len(), 2);
    assert_eq!(visible[0].index, 0);
    assert_eq!(visible[0].func_code, MoneyFunction::GenesisMintV1 as u8);
    assert_eq!(visible[0].coin, Coin::from(pallas::Base::from(7u64)));
    assert_eq!(visible[1].index, 1);
    assert_eq!(visible[1].func_code, MoneyFunction::PoWRewardV1 as u8);
    assert_eq!(visible[1].coin, Coin::from(pallas::Base::from(9u64)));

    let short_fee_tx = Transaction {
        calls: vec![DarkLeaf {
            data: ContractCall {
                contract_id: *MONEY_CONTRACT_ID,
                data: vec![MoneyFunction::FeeV1 as u8, 1, 2, 3],
            },
            parent_index: None,
            children_indexes: Vec::new(),
        }],
        proofs: Vec::new(),
        signatures: Vec::new(),
    };
    let err = visible_money_outputs(&short_fee_tx).await.unwrap_err();
    assert!(err.contains("fee params too short"), "{err}");
}

// =========================================================================
// UnifOMR clue-key bucket and Round-2 stream bounds
// =========================================================================

/// `n` distinct 32-byte payment keys that hash to `bucket`.
fn payment_keys_in_bucket(bucket: u32, n: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u32;
    while out.len() < n {
        let mut pk = [0u8; 32];
        pk[..4].copy_from_slice(&i.to_le_bytes());
        if blackhawk_unifomr::clue_key_bucket(&pk) == bucket {
            out.push(pk);
        }
        i += 1;
    }
    out
}

fn clue_entry(payment_pubkey: [u8; 32]) -> lightwallet_proto::ClueKeyEntry {
    lightwallet_proto::ClueKeyEntry {
        payment_pubkey: payment_pubkey.to_vec(),
        clue_public_key: vec![0x5A; blackhawk_unifomr::CLUE_PK_WIRE_LEN],
        key_version: blackhawk_unifomr::CLUE_KEY_VERSION,
        ownership_proof: vec![0x01; 64],
    }
}

#[test]
fn clue_bucket_accepts_distinct_entries_and_finds_recipient() {
    let bucket = 17;
    let keys = payment_keys_in_bucket(bucket, 3);
    let entries: Vec<_> = keys.iter().copied().map(clue_entry).collect();
    validate_clue_key_bucket(bucket, &entries).unwrap();
    validate_clue_key_bucket(bucket, &[]).unwrap();
    let found = find_clue_key_entry(entries.clone(), &keys[1]).unwrap();
    assert_eq!(found, entries[1]);
    assert!(find_clue_key_entry(entries, &[0xEE; 32]).is_none());
}

#[test]
fn clue_bucket_rejects_more_than_max_entries() {
    let bucket = 3;
    let max = blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES;
    assert_eq!(max, 1024);
    let keys = payment_keys_in_bucket(bucket, max + 1);
    let mut entries: Vec<_> = keys.into_iter().map(clue_entry).collect();
    let err = validate_clue_key_bucket(bucket, &entries).unwrap_err();
    assert!(err.contains("1025 entries"), "{err}");
    entries.pop();
    validate_clue_key_bucket(bucket, &entries).unwrap();
}

#[test]
fn clue_bucket_rejects_duplicate_payment_pubkey() {
    let bucket = 200;
    let keys = payment_keys_in_bucket(bucket, 2);
    // The server offers two registrations for one recipient, so it would
    // pick which clue key the sender uses.
    let mut substitute = clue_entry(keys[0]);
    substitute.clue_public_key = vec![0xA5; blackhawk_unifomr::CLUE_PK_WIRE_LEN];
    substitute.key_version = 2;
    let entries = vec![clue_entry(keys[0]), clue_entry(keys[1]), substitute];
    let err = validate_clue_key_bucket(bucket, &entries).unwrap_err();
    assert!(err.contains("entry 2 repeats"), "{err}");
}

#[test]
fn clue_bucket_rejects_key_version_zero() {
    let bucket = 9;
    let keys = payment_keys_in_bucket(bucket, 2);
    let mut zero = clue_entry(keys[1]);
    zero.key_version = 0;
    let err = validate_clue_key_bucket(bucket, &[clue_entry(keys[0]), zero]).unwrap_err();
    assert!(err.contains("entry 1: key_version is 0"), "{err}");
}

#[test]
fn clue_bucket_rejects_malformed_or_misfiled_entries() {
    let bucket = 42;
    let key = payment_keys_in_bucket(bucket, 1)[0];

    let mut short_pk = clue_entry(key);
    short_pk.payment_pubkey.pop();
    let err = validate_clue_key_bucket(bucket, &[short_pk]).unwrap_err();
    assert!(err.contains("payment_pubkey is 31 bytes"), "{err}");

    let mut short_clue = clue_entry(key);
    short_clue.clue_public_key.pop();
    let err = validate_clue_key_bucket(bucket, &[short_clue]).unwrap_err();
    assert!(err.contains("clue_public_key"), "{err}");

    let other = payment_keys_in_bucket(bucket + 1, 1)[0];
    let err = validate_clue_key_bucket(bucket, &[clue_entry(other)]).unwrap_err();
    assert!(err.contains("another bucket"), "{err}");
}

#[test]
fn clue_bucket_decode_cap_fits_a_full_bucket() {
    use prost::Message;
    let bucket = 77;
    let entries: Vec<_> =
        payment_keys_in_bucket(bucket, blackhawk_unifomr::MAX_CLUE_BUCKET_ENTRIES)
            .into_iter()
            .map(clue_entry)
            .collect();
    let encoded = lightwallet_proto::ClueKeyBucket { entries }.encoded_len();
    assert!(
        encoded <= MAX_CLUE_BUCKET_BYTES,
        "{encoded} > {MAX_CLUE_BUCKET_BYTES}"
    );
}

#[test]
fn optional_block_hash_requires_32_bytes_when_present() {
    assert_eq!(optional_block_hash(&[]).unwrap(), None);
    assert_eq!(optional_block_hash(&[7u8; 32]).unwrap(), Some([7u8; 32]));
    assert!(optional_block_hash(&[7u8; 31]).is_err());
    assert!(optional_block_hash(&[7u8; 33]).is_err());
}

fn pir_chunk(
    limb_index: u32,
    stripes: usize,
    ct_len: usize,
) -> lightwallet_proto::PirMessagesChunk {
    lightwallet_proto::PirMessagesChunk {
        limb_index,
        payload_ciphertexts: vec![vec![0x11; ct_len]; stripes],
    }
}

#[test]
fn pir_chunk_must_be_next_limb_with_one_bounded_ciphertext_per_stripe() {
    let max = blackhawk_unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
    let limbs = blackhawk_unifomr::PIR_MESSAGE_LIMBS;
    validate_pir_chunk(&pir_chunk(0, 2, 33_000), 0, 2).unwrap();
    validate_pir_chunk(&pir_chunk(5, 1, max), 5, 1).unwrap();

    let err = validate_pir_chunk(&pir_chunk(1, 2, 100), 0, 2).unwrap_err();
    assert!(err.contains("out of order"), "{err}");
    let err = validate_pir_chunk(&pir_chunk(limbs as u32, 1, 100), limbs, 1).unwrap_err();
    assert!(err.contains("more than"), "{err}");

    // Extra stripes would grow memory before decode; fewer cannot decode.
    let err = validate_pir_chunk(&pir_chunk(0, 3, 100), 0, 2).unwrap_err();
    assert!(err.contains("3 ciphertexts (expected 2)"), "{err}");
    let err = validate_pir_chunk(&pir_chunk(0, 1, 100), 0, 2).unwrap_err();
    assert!(err.contains("1 ciphertexts (expected 2)"), "{err}");

    let err = validate_pir_chunk(&pir_chunk(0, 1, max + 1), 0, 1).unwrap_err();
    assert!(err.contains("ciphertext is"), "{err}");
    let err = validate_pir_chunk(&pir_chunk(0, 1, 0), 0, 1).unwrap_err();
    assert!(err.contains("ciphertext is 0 bytes"), "{err}");
}

#[test]
fn pir_chunk_decode_cap_fits_a_full_chunk() {
    use prost::Message;
    let max = blackhawk_unifomr::MAX_PIR_RESPONSE_CIPHERTEXT_BYTES;
    for stripes in [1, blackhawk_unifomr::MAX_PIR_STRIPES] {
        let chunk = pir_chunk(
            blackhawk_unifomr::PIR_MESSAGE_LIMBS as u32 - 1,
            stripes,
            max,
        );
        assert!(chunk.encoded_len() <= pir_chunk_max_bytes(stripes));
        assert!(pir_chunk_max_bytes(stripes) < stripes * (max + 64) + 64);
    }
}
