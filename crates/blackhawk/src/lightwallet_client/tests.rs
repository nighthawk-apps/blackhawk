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
    b.txs[0].outputs[0].coin = vec![0x33u8; 32];
    assert!(validate_compact_block_batch(&[a.clone(), b]).is_ok());

    // The same height twice has to be the same block.
    assert!(validate_compact_block_batch(&[a.clone(), a.clone()]).is_ok());
    let mut other = a.clone();
    other.txs[0].tx_hash = vec![0x44u8; 32];
    assert!(validate_compact_block_batch(&[a, other]).is_err());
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

/// A compact output whose note, clue, and commitments sit at the documented
/// field sizes still passes ingest validation.
#[test]
fn validate_block_accepts_generous_field_sizes() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].encrypted_note = vec![4u8; MAX_ENCRYPTED_NOTE_LEN];
    block.txs[0].outputs[0].value_commit = vec![5u8; 33];
    block.txs[0].outputs[0].token_commit = vec![6u8; 32];
    block.txs[0].outputs[0].omr_clue = vec![7u8; MAX_OMR_CLUE_LEN];
    block.txs[0].outputs[0].omr_metadata_enc = vec![8u8; MAX_OMR_METADATA_ENC_LEN];
    assert!(validate_compact_block(&block).is_ok());
}

/// A protocol-valid `MoneyNote` with a 20_000-byte memo serializes above
/// 8 KiB. Compact-block ingest must accept that note so sync does not abort
/// on a chain-valid payment that UnifOMR PIR cannot carry.
#[test]
fn validate_block_accepts_encrypted_note_with_large_memo() {
    use darkfi_money_contract::{client::MoneyNote, model::DARK_TOKEN_ID};
    use darkfi_sdk::{
        crypto::{note::AeadEncryptedNote, BaseBlind, FuncId, Keypair, ScalarBlind},
        pasta::pallas,
    };
    use darkfi_serial::serialize;
    use rand::rngs::OsRng;

    let kp = Keypair::random(&mut OsRng);
    let note = MoneyNote {
        value: 500,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::from(0u64),
        coin_blind: BaseBlind::random(&mut OsRng),
        value_blind: ScalarBlind::random(&mut OsRng),
        token_blind: BaseBlind::random(&mut OsRng),
        memo: vec![0xA5; 20_000],
    };
    let enc_note = AeadEncryptedNote::encrypt(&note, &kp.public, &mut OsRng).unwrap();
    let serialized = serialize(&enc_note);
    assert!(
        serialized.len() > 8 * 1024,
        "20_000-byte memo must serialize above the former 8 KiB cap, got {}",
        serialized.len()
    );
    assert!(
        serialized.len() < 2_000_000,
        "serialized note must stay under lightwalletd's default tx cap, got {}",
        serialized.len()
    );
    let opened: MoneyNote = enc_note.decrypt(&kp.secret).unwrap();
    assert_eq!(opened.memo, note.memo);

    let mut block = make_valid_block();
    block.txs[0].outputs[0].encrypted_note = serialized;
    assert!(
        validate_compact_block(&block).is_ok(),
        "protocol-valid note with a 20_000-byte memo must pass ingest"
    );
}

/// An encrypted note longer than [`MAX_ENCRYPTED_NOTE_LEN`] is rejected
/// before trial decryption.
#[test]
fn validate_block_rejects_oversized_encrypted_note() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].encrypted_note = vec![4u8; MAX_ENCRYPTED_NOTE_LEN + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("encrypted_note"), "Got: {err}");
    assert!(err.contains("maximum"), "Got: {err}");
}

/// Commitment and OMR fields longer than their caps are rejected.
#[test]
fn validate_block_rejects_oversized_output_fields() {
    let mut block = make_valid_block();
    block.txs[0].outputs[0].value_commit = vec![5u8; MAX_VALUE_COMMIT_LEN + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("value_commit"), "Got: {err}");

    let mut block = make_valid_block();
    block.txs[0].outputs[0].token_commit = vec![6u8; MAX_TOKEN_COMMIT_LEN + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("token_commit"), "Got: {err}");

    let mut block = make_valid_block();
    block.txs[0].outputs[0].omr_clue = vec![7u8; MAX_OMR_CLUE_LEN + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("omr_clue"), "Got: {err}");

    let mut block = make_valid_block();
    block.txs[0].outputs[0].omr_metadata_enc = vec![8u8; MAX_OMR_METADATA_ENC_LEN + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("omr_metadata_enc"), "Got: {err}");
}

/// A compact block with more transactions than [`MAX_COMPACT_TXS_PER_BLOCK`]
/// is rejected before per-tx processing.
#[test]
fn validate_block_rejects_too_many_transactions() {
    let mut block = make_valid_block();
    block.txs = vec![block.txs[0].clone(); MAX_COMPACT_TXS_PER_BLOCK + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("transactions"), "Got: {err}");
}

/// A compact transaction with more outputs or nullifiers than the per-tx
/// caps is rejected.
#[test]
fn validate_block_rejects_too_many_outputs_or_nullifiers() {
    let mut block = make_valid_block();
    let output = block.txs[0].outputs[0].clone();
    block.txs[0].outputs = vec![output; MAX_COMPACT_OUTPUTS_PER_TX + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("outputs"), "Got: {err}");

    let mut block = make_valid_block();
    block.txs[0].nullifiers = vec![vec![7u8; 32]; MAX_COMPACT_NULLIFIERS_PER_TX + 1];
    let err = validate_compact_block(&block).unwrap_err();
    assert!(err.contains("nullifiers"), "Got: {err}");
}

/// Sparse height lists longer than the 512-height server cap are rejected
/// on the client before the RPC is sent.
#[test]
fn sparse_heights_reject_more_than_512() {
    let ok: Vec<u32> = (0..MAX_SPARSE_COMPACT_HEIGHTS as u32).collect();
    assert!(validate_sparse_heights(&ok).is_ok());
    let too_many: Vec<u32> = (0..=MAX_SPARSE_COMPACT_HEIGHTS as u32).collect();
    let err = validate_sparse_heights(&too_many).unwrap_err();
    assert!(err.contains("512"), "Got: {err}");
}

/// `GetTransaction` payloads larger than [`MAX_RAW_TRANSACTION_BYTES`] fail
/// the application cap. Empty bytes stay valid.
#[test]
fn raw_transaction_bytes_reject_over_cap() {
    assert!(validate_raw_transaction_bytes(&[]).is_ok());
    assert!(validate_raw_transaction_bytes(&vec![1u8; MAX_RAW_TRANSACTION_BYTES]).is_ok());
    let err =
        validate_raw_transaction_bytes(&vec![1u8; MAX_RAW_TRANSACTION_BYTES + 1]).unwrap_err();
    assert!(err.contains("GetTransaction"), "Got: {err}");
}

/// `LookupZkas` rows that exceed the entry, namespace, bincode, or cumulative
/// caps are rejected.
#[test]
fn zkas_lookup_rejects_oversized_response() {
    let ok = vec![("fee_v1".into(), vec![1u8; 32])];
    assert!(validate_zkas_lookup(&ok).is_ok());

    let too_many = vec![("n".into(), vec![1u8; 1]); MAX_ZKAS_ENTRIES + 1];
    let err = validate_zkas_lookup(&too_many).unwrap_err();
    assert!(err.contains("entries"), "Got: {err}");

    let long_ns = vec![("n".repeat(MAX_ZKAS_NAMESPACE_BYTES + 1), vec![1u8; 8])];
    let err = validate_zkas_lookup(&long_ns).unwrap_err();
    assert!(err.contains("namespace"), "Got: {err}");

    let long_bc = vec![("fee_v1".into(), vec![1u8; MAX_ZKAS_BINCODE_BYTES + 1])];
    let err = validate_zkas_lookup(&long_bc).unwrap_err();
    assert!(err.contains("bincode"), "Got: {err}");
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
        dao_vote_commitments: true,
    };
    assert_eq!(info.best_block_hash.len(), 32);
    assert_eq!(info.backend_version, "darkfid 0.5.0");
    assert_eq!(info.proto_version, CLIENT_PROTO_VERSION);
    assert!(!info.proto_version_mismatch);
    assert!(info.dao_vote_commitments);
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
        dao_vote_commitments: false,
    };
    assert!(info.best_block_hash.is_empty());
    assert!(info.backend_version.is_empty());
    assert!(info.proto_version.is_empty());
    assert!(!info.dao_vote_commitments);
}

// =========================================================================
// Constants sanity checks
// =========================================================================

#[test]
fn min_encrypted_note_len_covers_ephem_key_and_tag() {
    // 32 bytes ephemeral public key + 16 bytes Poly1305 tag = 48 minimum
    assert_eq!(MIN_ENCRYPTED_NOTE_LEN, 48);
}

/// Compact-note ingest enforces a real per-note cap well below the 16 MiB gRPC
/// decode limit while still leaving generous headroom for large memos.
#[test]
fn max_encrypted_note_len_is_bounded_below_grpc_decode_cap() {
    const {
        assert!(MAX_ENCRYPTED_NOTE_LEN >= 64 * 1024);
        assert!(MAX_ENCRYPTED_NOTE_LEN < MAX_GRPC_DECODING_BYTES / 16);
    }
}

#[test]
fn only_proto_4_servers_match() {
    assert!(!proto_major_mismatch("4.0.0", CLIENT_PROTO_VERSION));
    assert!(!proto_major_mismatch("4.1.4", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("3.0.0", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("5.0.0", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("", CLIENT_PROTO_VERSION));
    assert!(proto_major_mismatch("not-semver", CLIENT_PROTO_VERSION));
}

#[test]
fn rate_limiter_rejects_burst() {
    let lim = SlidingWindowLimiter::new(2, Duration::from_secs(60));
    assert!(lim.try_acquire().is_ok());
    assert!(lim.try_acquire().is_ok());
    assert!(lim.try_acquire().is_err());
}

/// Past the limit a tip request waits for its turn. An error here reached the
/// wallet as "Connection lost" and as a failed DAO action, with a healthy server.
#[tokio::test]
async fn tip_requests_past_the_limit_wait_instead_of_failing() {
    let mut client = LightwalletClient::new("http://127.0.0.1:1");
    client.chain_tip_limiter = Arc::new(SlidingWindowLimiter::new(1, Duration::from_millis(300)));
    client.chain_tip_limiter.try_acquire().expect("first slot");
    let info = client.get_light_info().await.unwrap_err();
    let tip = client.get_chain_tip().await.unwrap_err();
    for err in [info, tip] {
        assert!(!err.contains("rate limited"), "{err}");
    }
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

#[tokio::test]
async fn visible_money_outputs_handles_genesis_pow_and_rejects_short_fee_v1() {
    use darkfi::tx::Transaction;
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
        user_data: pallas::Base::from(0u64),
        coin_blind: BaseBlind::random(&mut OsRng),
        value_blind: ScalarBlind::random(&mut OsRng),
        token_blind: BaseBlind::random(&mut OsRng),
        memo: Vec::new(),
    };
    let enc_note = AeadEncryptedNote::encrypt(&note, &kp.public, &mut OsRng).unwrap();
    let output_public = Output {
        value_commit: pallas::Point::default(),
        token_commit: pallas::Base::from(0u64),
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

fn wire_clue_entry(byte: u8) -> lightwallet_proto::ClueKeyEntry {
    lightwallet_proto::ClueKeyEntry {
        payment_pubkey: vec![byte; 32],
        clue_public_key: vec![0x5A; blackhawk_unifomr::CLUE_PK_WIRE_LEN],
        key_version: blackhawk_unifomr::CLUE_KEY_VERSION,
        ownership_proof: vec![0x01; 64],
    }
}

#[test]
fn a_directory_answer_has_at_most_512_entries_with_whole_keys() {
    let most = blackhawk_unifomr::MAX_DIRECTORY_ENTRIES;
    assert_eq!(most, 512);
    let entries = directory_entries_from_wire(vec![wire_clue_entry(1); most]).unwrap();
    assert_eq!(entries.len(), most);
    let err = directory_entries_from_wire(vec![wire_clue_entry(1); most + 1]).unwrap_err();
    assert!(err.message.contains("513 entries"), "{err}");
    for len in [0, 31, 33] {
        let mut entry = wire_clue_entry(1);
        entry.payment_pubkey = vec![1; len];
        assert!(directory_entries_from_wire(vec![entry]).is_err());
    }
}

#[test]
fn range_counts_list_all_blocks_of_a_range_or_none() {
    let count = |blocks: usize| lightwallet_proto::OmrRangeCount {
        total: 7,
        blocks: vec![0; blocks],
    };
    let counts = range_counts_from_wire(vec![count(0), count(1024)]).unwrap();
    assert_eq!(counts[0].blocks, None);
    assert_eq!(counts[1].blocks.as_ref().map(Vec::len), Some(1024));
    for blocks in [1, 1023, 1025] {
        assert!(range_counts_from_wire(vec![count(blocks)]).is_err());
    }
    assert!(range_counts_from_wire(vec![count(0); MAX_RANGE_COUNTS]).is_ok());
    assert!(range_counts_from_wire(vec![count(0); MAX_RANGE_COUNTS + 1]).is_err());
}

#[test]
fn grpc_decode_cap_is_lowered_and_stream_budget_enforces_item_and_byte_caps() {
    assert_eq!(MAX_GRPC_DECODING_BYTES, 16 * 1024 * 1024);

    let mut by_items = StreamBudget::new("TestStream", 2, 1024);
    by_items.record(100).unwrap();
    by_items.record(100).unwrap();
    let err = by_items.record(100).unwrap_err();
    assert!(err.contains("exceeded item cap"), "{err}");

    let mut by_bytes = StreamBudget::new("TestStream", 10, 250);
    by_bytes.record(150).unwrap();
    let err = by_bytes.record(101).unwrap_err();
    assert!(err.contains("exceeded cumulative byte cap"), "{err}");
}

/// Minimal real HTTP/2 gRPC loopback server for end-to-end `LightwalletClient`
/// wire tests (BH-01 stream caps, decode cap, and BH-05 TreeState / GetBlock).
#[derive(Clone, Default)]
struct MockLwdGrpcService {
    light_info: Arc<Option<lightwallet_proto::LightInfo>>,
    block_range_blocks: Arc<Vec<lightwallet_proto::CompactBlock>>,
    tree_state: Arc<Option<lightwallet_proto::TreeState>>,
    single_block: Arc<Option<lightwallet_proto::CompactBlock>>,
    send_response: lightwallet_proto::SendResponse,
    raw_transaction: Arc<Option<Vec<u8>>>,
    zkas_response: Arc<Option<lightwallet_proto::ZkasResponse>>,
}

impl tonic::server::NamedService for MockLwdGrpcService {
    const NAME: &'static str = "darkfi.lightwallet.DarkFiLightWallet";
}

impl tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for MockLwdGrpcService {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        let path = req.uri().path().to_string();
        let blocks = Arc::clone(&self.block_range_blocks);
        let tree_state = Arc::clone(&self.tree_state);
        let single_block = Arc::clone(&self.single_block);
        let light_info = Arc::clone(&self.light_info);
        let send_response = self.send_response.clone();
        let raw_transaction = Arc::clone(&self.raw_transaction);
        let zkas_response = Arc::clone(&self.zkas_response);
        Box::pin(async move {
            let resp = match path.as_str() {
                "/darkfi.lightwallet.DarkFiLightWallet/SendTransaction" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    struct SendSvc(lightwallet_proto::SendResponse);
                    impl tonic::server::UnaryService<lightwallet_proto::RawTransaction> for SendSvc {
                        type Response = lightwallet_proto::SendResponse;
                        type Future = std::future::Ready<
                            Result<tonic::Response<lightwallet_proto::SendResponse>, tonic::Status>,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::RawTransaction>,
                        ) -> Self::Future {
                            std::future::ready(Ok(tonic::Response::new(self.0.clone())))
                        }
                    }
                    grpc.unary(SendSvc(send_response), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/GetLightInfo" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    struct InfoSvc(Arc<Option<lightwallet_proto::LightInfo>>);
                    impl tonic::server::UnaryService<lightwallet_proto::Empty> for InfoSvc {
                        type Response = lightwallet_proto::LightInfo;
                        type Future = std::future::Ready<
                            Result<tonic::Response<lightwallet_proto::LightInfo>, tonic::Status>,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::Empty>,
                        ) -> Self::Future {
                            std::future::ready(
                                (*self.0)
                                    .clone()
                                    .map(tonic::Response::new)
                                    .ok_or_else(|| tonic::Status::unavailable("no info")),
                            )
                        }
                    }
                    grpc.unary(InfoSvc(light_info), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/GetBlockRange" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    struct BlockRangeSvc(Arc<Vec<lightwallet_proto::CompactBlock>>);
                    impl tonic::server::ServerStreamingService<lightwallet_proto::BlockRange> for BlockRangeSvc {
                        type Response = lightwallet_proto::CompactBlock;
                        type ResponseStream = std::pin::Pin<
                            Box<
                                dyn futures::Stream<
                                        Item = Result<
                                            lightwallet_proto::CompactBlock,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;
                        type Future = std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            tonic::Response<Self::ResponseStream>,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::BlockRange>,
                        ) -> Self::Future {
                            let items = (*self.0).clone();
                            let stream = futures::stream::iter(items.into_iter().map(Ok));
                            Box::pin(async move {
                                Ok(tonic::Response::new(
                                    Box::pin(stream) as Self::ResponseStream
                                ))
                            })
                        }
                    }
                    grpc.server_streaming(BlockRangeSvc(blocks), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/GetTreeState" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default());
                    struct TreeSvc(Arc<Option<lightwallet_proto::TreeState>>);
                    impl tonic::server::UnaryService<lightwallet_proto::BlockHeight> for TreeSvc {
                        type Response = lightwallet_proto::TreeState;
                        type Future = std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            tonic::Response<lightwallet_proto::TreeState>,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::BlockHeight>,
                        ) -> Self::Future {
                            let val = (*self.0).clone();
                            Box::pin(async move {
                                match val {
                                    Some(ts) => Ok(tonic::Response::new(ts)),
                                    None => Err(tonic::Status::not_found("no tree state")),
                                }
                            })
                        }
                    }
                    grpc.unary(TreeSvc(tree_state), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/GetBlock" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                        .max_encoding_message_size(usize::MAX);
                    struct BlockSvc(Arc<Option<lightwallet_proto::CompactBlock>>);
                    impl tonic::server::UnaryService<lightwallet_proto::BlockHeight> for BlockSvc {
                        type Response = lightwallet_proto::CompactBlock;
                        type Future = std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            tonic::Response<lightwallet_proto::CompactBlock>,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::BlockHeight>,
                        ) -> Self::Future {
                            let val = (*self.0).clone();
                            Box::pin(async move {
                                match val {
                                    Some(b) => Ok(tonic::Response::new(b)),
                                    None => Err(tonic::Status::not_found("no block")),
                                }
                            })
                        }
                    }
                    grpc.unary(BlockSvc(single_block), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/GetTransaction" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                        .max_encoding_message_size(usize::MAX);
                    struct TxSvc(Arc<Option<Vec<u8>>>);
                    impl tonic::server::UnaryService<lightwallet_proto::TxHash> for TxSvc {
                        type Response = lightwallet_proto::RawTransaction;
                        type Future = std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            tonic::Response<lightwallet_proto::RawTransaction>,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::TxHash>,
                        ) -> Self::Future {
                            let val = (*self.0).clone();
                            Box::pin(async move {
                                match val {
                                    Some(data) => Ok(tonic::Response::new(
                                        lightwallet_proto::RawTransaction {
                                            data,
                                            ..Default::default()
                                        },
                                    )),
                                    None => Err(tonic::Status::not_found("no tx")),
                                }
                            })
                        }
                    }
                    grpc.unary(TxSvc(raw_transaction), req).await
                }
                "/darkfi.lightwallet.DarkFiLightWallet/LookupZkas" => {
                    let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                        .max_encoding_message_size(usize::MAX);
                    struct ZkasSvc(Arc<Option<lightwallet_proto::ZkasResponse>>);
                    impl tonic::server::UnaryService<lightwallet_proto::ContractId> for ZkasSvc {
                        type Response = lightwallet_proto::ZkasResponse;
                        type Future = std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            tonic::Response<lightwallet_proto::ZkasResponse>,
                                            tonic::Status,
                                        >,
                                    > + Send,
                            >,
                        >;

                        fn call(
                            &mut self,
                            _request: tonic::Request<lightwallet_proto::ContractId>,
                        ) -> Self::Future {
                            let val = (*self.0).clone();
                            Box::pin(async move {
                                match val {
                                    Some(resp) => Ok(tonic::Response::new(resp)),
                                    None => Err(tonic::Status::not_found("no zkas")),
                                }
                            })
                        }
                    }
                    grpc.unary(ZkasSvc(zkas_response), req).await
                }
                _ => {
                    let mut resp = tonic::codegen::http::Response::new(tonic::body::Body::empty());
                    *resp.status_mut() = tonic::codegen::http::StatusCode::NOT_FOUND;
                    resp
                }
            };
            Ok(resp)
        })
    }
}

async fn spawn_mock_lwd(svc: MockLwdGrpcService) -> (String, tokio::task::JoinHandle<()>) {
    spawn_mock_lwd_after(0, svc).await
}

/// Like [`spawn_mock_lwd`], but the first `silent` connections are accepted and
/// never answered.
async fn spawn_mock_lwd_after(
    silent: usize,
    svc: MockLwdGrpcService,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = async_stream::stream! {
        let mut unanswered = Vec::new();
        loop {
            match listener.accept().await {
                Ok((stream, _)) if unanswered.len() < silent => unanswered.push(stream),
                Ok((stream, _)) => yield Ok::<_, std::io::Error>(stream),
                Err(e) => {
                    yield Err(e);
                    break;
                }
            }
        }
    };
    let handle = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), handle)
}

/// Right after a mixnet tunnel comes up a connection can go silent without an
/// error. "Create wallet" waits for this height, so the next attempt must use
/// a new connection instead of the pooled one.
#[tokio::test]
async fn chain_tip_is_read_over_a_new_connection_when_the_first_goes_silent() {
    let svc = MockLwdGrpcService {
        light_info: Arc::new(Some(lightwallet_proto::LightInfo {
            block_height: 99_889,
            proto_version: CLIENT_PROTO_VERSION.into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let attempt_timeout = Duration::from_millis(400);

    let (endpoint, handle) = spawn_mock_lwd_after(1, svc.clone()).await;
    let client = LightwalletClient::new(&endpoint);
    let started = Instant::now();
    let tip = crate::read_chain_tip(&client, 3, attempt_timeout).await;
    assert_eq!(tip, Ok(99_889));
    assert!(started.elapsed() < Duration::from_secs(5));
    handle.abort();

    let (endpoint, handle) = spawn_mock_lwd_after(9, svc).await;
    let client = LightwalletClient::new(&endpoint);
    let tip = crate::read_chain_tip(&client, 2, attempt_timeout).await;
    assert_eq!(tip, Err("GetLightInfo timed out".to_string()));
    handle.abort();
}

#[tokio::test]
async fn get_block_range_aborts_when_stream_exceeds_item_cap() {
    let make_pb = |height: u32| lightwallet_proto::CompactBlock {
        height,
        hash: vec![height as u8; 32],
        prev_hash: vec![0u8; 32],
        timestamp: 1_700_000_000,
        txs: Vec::new(),
    };
    // Request covers 2 heights (10..=11), but hostile server streams 3 blocks.
    let svc = MockLwdGrpcService {
        block_range_blocks: Arc::new(vec![make_pb(10), make_pb(11), make_pb(12)]),
        tree_state: Arc::new(None),
        single_block: Arc::new(None),
        ..Default::default()
    };
    let (endpoint, handle) = spawn_mock_lwd(svc).await;
    let client = LightwalletClient::new(&endpoint);
    let err = client
        .get_compact_block_range_exact(10, 11)
        .await
        .unwrap_err();
    assert!(err.contains("exceeded item cap"), "unexpected err: {err}");
    handle.abort();
}

#[tokio::test]
async fn get_authenticated_tree_state_rejects_mismatched_height_and_bad_block_hash() {
    let tree_data = b"serialized-money-merkle-tree".to_vec();
    let state_root = blake3::hash(&tree_data).as_bytes().to_vec();

    // 1. Mismatched height fails closed.
    let bad_height = lightwallet_proto::TreeState {
        height: 41,
        tree_data: tree_data.clone(),
        block_hash: vec![0xAA; 32],
        state_root: state_root.clone(),
        is_checkpoint: true,
    };
    let (ep, h1) = spawn_mock_lwd(MockLwdGrpcService {
        block_range_blocks: Arc::new(Vec::new()),
        tree_state: Arc::new(Some(bad_height)),
        single_block: Arc::new(None),
        ..Default::default()
    })
    .await;
    let err = LightwalletClient::new(&ep)
        .get_authenticated_tree_state(42)
        .await
        .unwrap_err();
    assert!(err.contains("height mismatch"), "unexpected err: {err}");
    h1.abort();

    // 2. 31-byte block_hash fails closed.
    let short_hash = lightwallet_proto::TreeState {
        height: 42,
        tree_data: tree_data.clone(),
        block_hash: vec![0xAA; 31],
        state_root: state_root.clone(),
        is_checkpoint: true,
    };
    let (ep, h2) = spawn_mock_lwd(MockLwdGrpcService {
        block_range_blocks: Arc::new(Vec::new()),
        tree_state: Arc::new(Some(short_hash)),
        single_block: Arc::new(None),
        ..Default::default()
    })
    .await;
    let err = LightwalletClient::new(&ep)
        .get_authenticated_tree_state(42)
        .await
        .unwrap_err();
    assert!(
        err.contains("block_hash is 31 bytes"),
        "unexpected err: {err}"
    );
    h2.abort();

    // 3. Valid height + 32-byte block_hash + matching blake3(tree_data) succeeds.
    let good = lightwallet_proto::TreeState {
        height: 42,
        tree_data,
        block_hash: vec![0xAA; 32],
        state_root,
        is_checkpoint: true,
    };
    let (ep, h3) = spawn_mock_lwd(MockLwdGrpcService {
        block_range_blocks: Arc::new(Vec::new()),
        tree_state: Arc::new(Some(good)),
        single_block: Arc::new(Some(lightwallet_proto::CompactBlock {
            height: 99,
            hash: vec![1u8; 32],
            prev_hash: vec![0u8; 32],
            timestamp: 1,
            txs: Vec::new(),
        })),
        ..Default::default()
    })
    .await;
    let client = LightwalletClient::new(&ep);
    let ok = client.get_authenticated_tree_state(42).await.unwrap();
    assert_eq!(ok.height, 42);
    assert_eq!(ok.block_hash.len(), 32);

    // GetBlock also rejects mismatched height.
    let blk_err = client.get_block(42).await.unwrap_err();
    assert!(
        blk_err.contains("height mismatch"),
        "unexpected err: {blk_err}"
    );
    h3.abort();
}

#[tokio::test]
async fn lwd_client_rejects_unary_response_exceeding_16_mib_decode_cap() {
    // Construct a CompactBlock whose protobuf wire encoding exceeds MAX_GRPC_DECODING_BYTES (16 MiB).
    let oversized_block = lightwallet_proto::CompactBlock {
        height: 42,
        hash: vec![1u8; MAX_GRPC_DECODING_BYTES + 1024],
        prev_hash: vec![0u8; 32],
        timestamp: 1,
        txs: Vec::new(),
    };
    let svc = MockLwdGrpcService {
        block_range_blocks: Arc::new(Vec::new()),
        tree_state: Arc::new(None),
        single_block: Arc::new(Some(oversized_block)),
        ..Default::default()
    };
    let (endpoint, handle) = spawn_mock_lwd(svc).await;
    let client = LightwalletClient::new(&endpoint);
    let err = client.get_block(42).await.unwrap_err();
    assert!(
        err.to_ascii_lowercase().contains("length")
            || err.to_ascii_lowercase().contains("too large")
            || err.to_ascii_lowercase().contains("limit")
            || err.contains("OutOfRange"),
        "expected decode size limit rejection, got: {err}"
    );
    handle.abort();
}

/// `GetCompactBlocksAtHeights` refuses more than 512 heights before dialing.
#[tokio::test]
async fn get_compact_blocks_at_heights_enforces_512_cap_client_side() {
    let client = LightwalletClient::new("http://127.0.0.1:1");
    let heights: Vec<u32> = (0..=MAX_SPARSE_COMPACT_HEIGHTS as u32).collect();
    let err = client
        .get_compact_blocks_at_heights(&heights)
        .await
        .unwrap_err();
    assert!(
        err.contains("512"),
        "expected client-side 512-height cap, got: {err}"
    );
}

/// `GetTransaction` rejects a raw payload above [`MAX_RAW_TRANSACTION_BYTES`].
#[tokio::test]
async fn get_transaction_rejects_oversized_response() {
    let (endpoint, handle) = spawn_mock_lwd(MockLwdGrpcService {
        raw_transaction: Arc::new(Some(vec![0xAB; MAX_RAW_TRANSACTION_BYTES + 1])),
        ..Default::default()
    })
    .await;
    let client = LightwalletClient::new(&endpoint);
    let err = client.get_transaction(&[0x11; 32]).await.unwrap_err();
    assert!(
        err.contains("GetTransaction"),
        "expected application size cap, got: {err}"
    );
    handle.abort();
}

/// `LookupZkas` rejects a bincode above [`MAX_ZKAS_BINCODE_BYTES`].
#[tokio::test]
async fn lookup_zkas_rejects_oversized_bincode() {
    let (endpoint, handle) = spawn_mock_lwd(MockLwdGrpcService {
        zkas_response: Arc::new(Some(lightwallet_proto::ZkasResponse {
            bincodes: vec![lightwallet_proto::ZkasBincode {
                namespace: "fee_v1".into(),
                bincode: vec![0xCD; MAX_ZKAS_BINCODE_BYTES + 1],
            }],
        })),
        ..Default::default()
    })
    .await;
    let client = LightwalletClient::new(&endpoint);
    let err = client.lookup_zkas("money").await.unwrap_err();
    assert!(
        err.contains("LookupZkas") || err.contains("bincode"),
        "expected application size cap, got: {err}"
    );
    handle.abort();
}

// =========================================================================
// BH-13: TLS SAN precedence over Subject CN
// =========================================================================

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else if content.len() <= 0xFF {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

/// Build a syntactically valid DER X.509v3 certificate with the given Subject CN
/// and optional SAN entries (`dns_sans` and/or `ip_sans`) for testing
/// `cert_hostname_matches` and `PinnedVerifier::verify_server_cert`.
fn build_test_x509_der(
    cn: &str,
    dns_sans: Option<&[&str]>,
    ip_sans: Option<&[[u8; 4]]>,
) -> Vec<u8> {
    // Version: [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    let sig_alg = der_seq(&[&der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
    )]);
    // Name with single CN (OID 2.5.4.3)
    let name_cn = |val: &str| {
        let atv = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x04, 0x03]),
            &der_tlv(0x0C, val.as_bytes()),
        ]);
        der_seq(&[&der_tlv(0x31, &atv)])
    };
    let issuer = name_cn("Test CA");
    let validity = der_seq(&[
        &der_tlv(0x17, b"200101000000Z"),
        &der_tlv(0x17, b"491231235959Z"),
    ]);
    let subject = name_cn(cn);
    // SPKI: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    let spki_alg = der_seq(&[
        &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let mut pubkey_bits = vec![0x00, 0x04];
    pubkey_bits.extend_from_slice(&[0x11; 64]);
    let spki = der_seq(&[&spki_alg, &der_tlv(0x03, &pubkey_bits)]);

    let mut tbs_items: Vec<Vec<u8>> = vec![
        version,
        serial,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
    ];
    if dns_sans.is_some() || ip_sans.is_some() {
        let mut san_body = Vec::new();
        if let Some(sans) = dns_sans {
            for dns in sans {
                // GeneralName::DNSName is context-specific implicit tag 2 (0x82).
                san_body.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
            }
        }
        if let Some(ips) = ip_sans {
            for ip in ips {
                // GeneralName::IPAddress is context-specific implicit tag 7 (0x87).
                san_body.extend_from_slice(&der_tlv(0x87, ip));
            }
        }
        let san_value = der_tlv(0x30, &san_body);
        // OID 2.5.29.17 (subjectAltName)
        let san_ext = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x1D, 0x11]),
            &der_tlv(0x04, &san_value),
        ]);
        let exts = der_seq(&[&san_ext]);
        tbs_items.push(der_tlv(0xA3, &exts));
    }
    let refs: Vec<&[u8]> = tbs_items.iter().map(Vec::as_slice).collect();
    let tbs = der_seq(&refs);
    let sig_bits = der_tlv(
        0x03,
        &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    );
    der_seq(&[&tbs, &sig_alg, &sig_bits])
}

#[test]
fn cert_hostname_matches_never_falls_back_to_cn_when_any_san_exists() {
    use rustls::client::danger::ServerCertVerifier;
    use sha2::{Digest, Sha256};

    // 1. Cert has matching CN ("target.lightwalletd.com") but mismatched DNSName SAN ("other.example.com").
    let der = build_test_x509_der(
        "target.lightwalletd.com",
        Some(&["other.example.com"]),
        None,
    );
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(!cert_hostname_matches(&cert, "target.lightwalletd.com"));
    assert!(cert_hostname_matches(&cert, "other.example.com"));

    // Verify end-to-end through PinnedVerifier with the matching leaf SHA-256 pin.
    let pin: [u8; 32] = Sha256::digest(&der).into();
    let verifier = PinnedVerifier {
        pinned_sha256: vec![pin],
    };
    let cert_der = rustls::pki_types::CertificateDer::from(der);
    let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(1_766_000_000));
    let target_name = rustls::pki_types::ServerName::try_from("target.lightwalletd.com").unwrap();
    let err = verifier
        .verify_server_cert(&cert_der, &[], &target_name, &[], now)
        .unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
    );
    let san_name = rustls::pki_types::ServerName::try_from("other.example.com").unwrap();
    assert!(verifier
        .verify_server_cert(&cert_der, &[], &san_name, &[], now)
        .is_ok());

    // 2. Cert has matching CN ("target.lightwalletd.com") and an IP-only SAN extension
    // (no DNSName entries): must NOT fall back to Subject CN.
    let ip_san_der = build_test_x509_der("target.lightwalletd.com", None, Some(&[[192, 0, 2, 1]]));
    let (_, ip_san_cert) = x509_parser::parse_x509_certificate(&ip_san_der).unwrap();
    assert!(!cert_hostname_matches(
        &ip_san_cert,
        "target.lightwalletd.com"
    ));
    let ip_pin: [u8; 32] = Sha256::digest(&ip_san_der).into();
    let ip_verifier = PinnedVerifier {
        pinned_sha256: vec![ip_pin],
    };
    let ip_cert_der = rustls::pki_types::CertificateDer::from(ip_san_der);
    let err = ip_verifier
        .verify_server_cert(&ip_cert_der, &[], &target_name, &[], now)
        .unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
    );

    // 3. Without any SAN extension, Subject CN fallback still applies.
    let cn_only_der = build_test_x509_der("legacy.lightwalletd.com", None, None);
    let (_, cn_only_cert) = x509_parser::parse_x509_certificate(&cn_only_der).unwrap();
    assert!(cert_hostname_matches(
        &cn_only_cert,
        "legacy.lightwalletd.com"
    ));
    assert!(!cert_hostname_matches(&cn_only_cert, "other.example.com"));
}

/// lightwalletd broadcasts first and reports a refused clue afterwards. The
/// payment is on its way then, so that is a success: an error would free the
/// inputs, and drop the only keys of a DAO that is on its way to the chain.
#[tokio::test]
async fn a_refused_clue_does_not_fail_a_transaction() {
    use crate::transactions::send_may_have_landed;
    let answer = |send_response| async {
        let svc = MockLwdGrpcService {
            send_response,
            ..Default::default()
        };
        let (endpoint, handle) = spawn_mock_lwd(svc).await;
        let sent = LightwalletClient::new(&endpoint)
            .send_transaction(lightwallet_proto::RawTransaction {
                data: vec![1],
                omr_clue: vec![5; 8],
                ..Default::default()
            })
            .await;
        handle.abort();
        sent
    };
    let hash = vec![7u8; 32];
    let no_clue = answer(lightwallet_proto::SendResponse {
        tx_hash: hash.clone(),
        ..Default::default()
    });
    assert_eq!(no_clue.await, Ok(hash.clone()));

    let bad_hash = answer(lightwallet_proto::SendResponse {
        clue_accepted: true,
        ..Default::default()
    });
    let err = bad_hash.await.unwrap_err();
    assert!(err.contains("tx_hash of 0 bytes"), "{err}");
    assert!(send_may_have_landed(&err), "{err}");

    let refused = answer(lightwallet_proto::SendResponse {
        error: "Transaction broadcast failed".into(),
        ..Default::default()
    });
    let err = refused.await.unwrap_err();
    assert!(!send_may_have_landed(&err), "{err}");

    let sent = answer(lightwallet_proto::SendResponse {
        tx_hash: hash.clone(),
        clue_accepted: true,
        ..Default::default()
    });
    assert_eq!(sent.await, Ok(hash));
}

#[test]
fn a_coin_in_two_blocks_is_refused() {
    let mut first = make_valid_block();
    first.height = 100;
    let mut second = make_valid_block();
    second.height = 150;
    let err = validate_compact_block_batch(&[first, second]).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");
}

/// A SOCKS5 proxy that sends every connection to `server`. The counter is the
/// number of connections, which is the number of Tor circuits.
async fn spawn_socks_proxy(server: std::net::SocketAddr) -> (u16, Arc<AtomicU64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicU64::new(0));
    let accepted = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                inbound.read_exact(&mut head).await?;
                let mut methods = vec![0u8; head[1] as usize];
                inbound.read_exact(&mut methods).await?;
                inbound.write_all(&[5, 2]).await?;
                // RFC 1929: version, then name and password with their lengths.
                inbound.read_u8().await?;
                for _ in 0..2 {
                    let len = inbound.read_u8().await?;
                    inbound.read_exact(&mut vec![0u8; len as usize]).await?;
                }
                inbound.write_all(&[1, 0]).await?;
                let mut request = [0u8; 10];
                inbound.read_exact(&mut request).await?;
                inbound.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                let mut outbound = tokio::net::TcpStream::connect(server).await?;
                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await
            });
        }
    });
    (port, count)
}

/// Addresses that are registered over one Tor circuit can be linked.
#[tokio::test]
async fn each_address_is_registered_over_its_own_circuit() {
    let svc = MockLwdGrpcService {
        light_info: Arc::new(Some(lightwallet_proto::LightInfo {
            proto_version: CLIENT_PROTO_VERSION.into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let (endpoint, handle) = spawn_mock_lwd(svc).await;
    let server = endpoint.strip_prefix("http://").unwrap().parse().unwrap();
    let (port, circuits) = spawn_socks_proxy(server).await;
    let client = LightwalletClient::new(&format!("socks5://127.0.0.1:{port}/{server}"));

    // Other requests share one connection.
    for _ in 0..2 {
        client.get_light_info().await.unwrap();
    }
    assert_eq!(circuits.load(Ordering::SeqCst), 1);
    for address in 1..=3u8 {
        // The mock server does not know this method; only the connection counts.
        let _ = client
            .register_clue_public_key(&blackhawk_unifomr::DirectoryEntry {
                payment_pubkey: [address; 32],
                clue_public_key: vec![1; 8],
                key_version: 1,
                ownership_proof: vec![2; 64],
            })
            .await;
    }
    assert_eq!(circuits.load(Ordering::SeqCst), 4);
    handle.abort();
}

#[test]
fn pinned_verifier_accepts_dual_pins_and_rejects_wrong_pin() {
    use rustls::client::danger::ServerCertVerifier;
    use sha2::{Digest, Sha256};

    let der = build_test_x509_der(
        "testnet.lightwalletd.com",
        Some(&["testnet.lightwalletd.com", "*.lightwalletd.com"]),
        None,
    );
    let live_pin: [u8; 32] = Sha256::digest(&der).into();
    let other_pin = [0x42u8; 32];
    let wrong_pin = [0x99u8; 32];
    let cert_der = rustls::pki_types::CertificateDer::from(der);
    let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(1_766_000_000));
    let server = rustls::pki_types::ServerName::try_from("testnet.lightwalletd.com").unwrap();

    // Primary pin matches
    let v_primary = PinnedVerifier {
        pinned_sha256: vec![live_pin, other_pin],
    };
    assert!(v_primary
        .verify_server_cert(&cert_der, &[], &server, &[], now)
        .is_ok());

    // Backup (second) pin matches
    let v_backup = PinnedVerifier {
        pinned_sha256: vec![other_pin, live_pin],
    };
    assert!(v_backup
        .verify_server_cert(&cert_der, &[], &server, &[], now)
        .is_ok());

    // Wrong pin fails closed with UnknownIssuer
    let v_wrong = PinnedVerifier {
        pinned_sha256: vec![wrong_pin],
    };
    let err = v_wrong
        .verify_server_cert(&cert_der, &[], &server, &[], now)
        .unwrap_err();
    assert_eq!(
        err,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
    );
}
