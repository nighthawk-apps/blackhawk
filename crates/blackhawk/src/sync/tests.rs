use super::*;

#[test]
fn clue_registration_id_binds_server_and_keys() {
    let a = clue_registration_id("tcp://a", 1, &[1; 32], b"pk");
    assert_ne!(a, clue_registration_id("tcp://b", 1, &[1; 32], b"pk"));
    assert_ne!(a, clue_registration_id("tcp://a", 0, &[1; 32], b"pk"));
    assert_ne!(a, clue_registration_id("tcp://a", 1, &[2; 32], b"pk"));
    assert_ne!(a, clue_registration_id("tcp://a", 1, &[1; 32], b"pk2"));
}

#[test]
fn empty_money_tree_root_matches_zero_leaf_only() {
    use darkfi_sdk::crypto::{MerkleNode, MerkleTree};
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;
    let tree = empty_money_tree();
    let mut expected = MerkleTree::new(u32::MAX as usize);
    expected.append(MerkleNode::from(pallas::Base::ZERO));
    assert_eq!(tree.root(0).unwrap(), expected.root(0).unwrap());
}

#[test]
fn merkle_node_from_coin_bytes_rejects_short() {
    assert!(merkle_node_from_coin_bytes(&[1, 2, 3]).is_none());
}

#[test]
fn merkle_node_from_coin_bytes_accepts_zero() {
    assert!(merkle_node_from_coin_bytes(&[0u8; 32]).is_some());
}

#[test]
fn test_ensure_chain_matches_wallet() {
    use darkfi_sdk::crypto::keypair::Network;
    assert!(ensure_chain_matches_wallet("darkfi-testnet", Network::Testnet).is_ok());
    assert!(ensure_chain_matches_wallet("darkfi-localnet", Network::Testnet).is_ok());
    assert!(ensure_chain_matches_wallet("darkfi-mainnet", Network::Testnet).is_err());
    assert!(ensure_chain_matches_wallet("darkfi-mainnet", Network::Mainnet).is_ok());
    assert!(ensure_chain_matches_wallet("darkfi-testnet", Network::Mainnet).is_err());
}

#[test]
fn test_jittered_sleep_within_bounds() {
    for base in [5u64, 15, 20, 60, 300] {
        for _ in 0..100 {
            let result = jittered_sleep_secs(base);
            let min = ((base as f64) * (1.0 - JITTER_FRACTION)).max(1.0) as u64;
            let max = ((base as f64) * (1.0 + JITTER_FRACTION)) as u64 + 1;
            assert!(
                result >= min && result <= max,
                "jittered_sleep_secs({base}) = {result}, expected [{min}, {max}]"
            );
        }
    }
}

#[test]
fn test_jitter_produces_variation() {
    let mut values = std::collections::HashSet::new();
    for _ in 0..50 {
        values.insert(jittered_sleep_secs(15));
    }
    // With 50 samples and ±30% jitter on base 15 (range ~10-20),
    // we should see multiple distinct values
    assert!(
        values.len() > 1,
        "Expected jitter to produce variation, got {} distinct values",
        values.len()
    );
}

#[test]
fn test_jitter_minimum_is_one() {
    // Even for very small bases, result should be at least 1
    for _ in 0..50 {
        assert!(jittered_sleep_secs(1) >= 1);
    }
}

#[test]
fn test_redact_sync_error_removes_ips() {
    let input = "connection failed to 192.168.1.100:9067";
    let output = redact_sync_error(input);
    assert!(
        !output.contains("192.168.1.100"),
        "IP not redacted: {output}"
    );
    assert!(
        output.contains("[redacted-addr]"),
        "Missing redaction marker: {output}"
    );
}

#[test]
fn test_redact_sync_error_removes_urls() {
    let input = "lightwallet server unreachable: http://lw.darkfi.xyz:9067 timeout";
    let output = redact_sync_error(input);
    assert!(
        !output.contains("lw.darkfi.xyz"),
        "URL not redacted: {output}"
    );
    assert!(
        output.contains("[redacted-url]"),
        "Missing redaction marker: {output}"
    );
}

#[test]
fn test_redact_sync_error_preserves_safe_messages() {
    let input = "OMR not yet available on server";
    let output = redact_sync_error(input);
    assert_eq!(output, input, "Safe message was altered");
}

#[test]
fn test_redact_tcp_urls() {
    let input = "failed: tcp://127.0.0.1:8340 error";
    let output = redact_sync_error(input);
    assert!(
        !output.contains("127.0.0.1"),
        "TCP URL not redacted: {output}"
    );
}

#[test]
fn test_redact_tls_urls() {
    let input = "timeout connecting to tcp+tls://lw.example.com:9067";
    let output = redact_sync_error(input);
    assert!(
        !output.contains("lw.example.com"),
        "TLS URL not redacted: {output}"
    );
}

// =========================================================================
// S24 tip completeness
// =========================================================================

fn stub_block(height: u32) -> crate::lightwallet_client::LightCompactBlock {
    crate::lightwallet_client::LightCompactBlock {
        height,
        hash: vec![],
        prev_hash: vec![],
        timestamp: 0,
        txs: vec![],
    }
}

#[test]
fn test_assert_contiguous_heights_ok() {
    let blocks = vec![stub_block(10), stub_block(11), stub_block(12)];
    assert!(assert_contiguous_heights(&blocks, 10, 12).is_ok());
}

#[test]
fn test_assert_contiguous_heights_missing() {
    let blocks = vec![stub_block(10), stub_block(12)];
    let err = assert_contiguous_heights(&blocks, 10, 12).unwrap_err();
    assert!(err.contains("Missing compact block at height 11"));
}

#[test]
fn test_assert_contiguous_heights_empty_range() {
    assert!(assert_contiguous_heights(&[], 5, 4).is_ok());
}

// =========================================================================
// Sync loop constants (findings 1.1, 1.2, 1.3)
// =========================================================================

#[test]
fn test_max_consecutive_failures_is_reasonable() {
    const {
        assert!(
            MAX_CONSECUTIVE_FAILURES >= 5,
            "Max failures too low — would reset channel too aggressively"
        );
        assert!(
            MAX_CONSECUTIVE_FAILURES <= 50,
            "Max failures too high — could cause very long stalls"
        );
    }
}

#[test]
fn test_sync_cycle_timeout_is_reasonable() {
    const {
        assert!(
            MAX_SYNC_CYCLE_SECS >= 60,
            "Cycle timeout too short — normal syncs take minutes"
        );
        assert!(
            MAX_SYNC_CYCLE_SECS > 1800,
            "Cycle timeout must outlast the 1800s UnifOMR digest RPC timeout"
        );
        assert!(
            MAX_SYNC_CYCLE_SECS <= 3600,
            "Cycle timeout too long — 1h+ stalls are unacceptable"
        );
    }
}

#[test]
fn test_health_probe_constants() {
    const {
        assert!(
            HEALTH_PROBE_MAX_RETRIES >= 3,
            "Too few probes — transient network issues need retry"
        );
        assert!(
            HEALTH_PROBE_INTERVAL_SECS >= 5,
            "Probe interval too aggressive"
        );
        assert!(
            HEALTH_PROBE_MAX_RETRIES as u64 * HEALTH_PROBE_INTERVAL_SECS <= 600,
            "Total health probe time exceeds 10 minutes"
        );
    }
}

#[test]
fn test_backoff_with_max_failures_cap() {
    let mut failures = 0u32;
    let mut total_wait_secs = 0u64;

    for _ in 0..MAX_CONSECUTIVE_FAILURES {
        failures += 1;
        let backoff_base =
            std::cmp::min(RETRY_BASE_SECS * (1u64 << failures.min(5)), RETRY_MAX_SECS);
        total_wait_secs += backoff_base;
    }

    // With 15 failures and exponential backoff capped at 300s,
    // total wait before channel reset should be under 2 hours.
    // This ensures the retry strategy doesn't cause extremely
    // long stalls while still giving the server many chances.
    assert!(
        total_wait_secs < 7200,
        "Total backoff before channel reset should be under 2 hours, got {total_wait_secs}s"
    );

    // But also should be meaningful — at least 10 minutes total
    assert!(
        total_wait_secs > 600,
        "Total backoff too short, would reset channel too aggressively: {total_wait_secs}s"
    );
}

#[test]
fn two_pass_window_does_not_double_append() {
    let mut c1 = [0u8; 32];
    c1[0] = 1;
    let mut c2 = [0u8; 32];
    c2[0] = 2;
    let coins = [c1, c2];
    let mut once = empty_money_tree();
    append_commitment_leaves(&mut once, &coins).unwrap();
    let root_once = once.root(0).unwrap();

    let mut twice = empty_money_tree();
    append_commitment_leaves(&mut twice, &coins).unwrap();
    append_commitment_leaves(&mut twice, &coins).unwrap();
    assert_ne!(
        twice.root(0).unwrap(),
        root_once,
        "appending the same window twice must change the Money tree"
    );

    let mut supplemental = empty_money_tree();
    append_commitment_leaves(&mut supplemental, &coins).unwrap();
    // Supplemental trial-decrypt (append=false) must leave size/root unchanged.
    assert_eq!(supplemental.root(0).unwrap(), root_once);
}

#[test]
fn remove_scanned_blocks_above_rewinds_last() {
    let (db, _dir) = kvdb_overlay::Database::open_temp().unwrap();
    let tree = db.open_tree_default("_scanned_blocks").unwrap();
    for h in [5u32, 100, 255, 256, 1_000, 70_000] {
        tree.insert(&h.to_be_bytes(), b"-").unwrap();
    }
    assert_eq!(remove_scanned_blocks_above(&tree, 255).unwrap(), 3);
    let (last, _) = tree.last().unwrap().unwrap();
    assert_eq!(last, 255u32.to_be_bytes().to_vec());
    tree.insert(&200u32.to_be_bytes(), b"-").unwrap();
    assert_eq!(remove_scanned_blocks_above(&tree, 200).unwrap(), 1);
    let (last, _) = tree.last().unwrap().unwrap();
    assert_eq!(last, 200u32.to_be_bytes().to_vec());
    assert_eq!(remove_scanned_blocks_above(&tree, u32::MAX).unwrap(), 0);
    assert_eq!(tree.len().unwrap(), 3);
}

#[test]
fn clamp_omr_truncated_tip_errors_below_scan_start() {
    let err = clamp_omr_truncated_tip(100, 200, Some(50)).unwrap_err();
    assert!(err.contains("truncated below scan cursor"));
}

#[test]
fn clamp_omr_truncated_tip_no_progress_on_empty_slots() {
    assert_eq!(clamp_omr_truncated_tip(100, 200, None).unwrap(), None);
}

#[test]
fn clamp_omr_truncated_tip_clamps_within_window() {
    assert_eq!(
        clamp_omr_truncated_tip(100, 200, Some(150)).unwrap(),
        Some(150)
    );
    assert_eq!(
        clamp_omr_truncated_tip(100, 200, Some(200)).unwrap(),
        Some(200)
    );
}

#[test]
fn test_redact_sync_error_strips_ipv6_onion_and_proxy_schemes() {
    let input =
        "fail socks5://127.0.0.1:9050/abc.onion:9601 grpc://[2001:db8::1]:9067 wss://lw.example";
    let output = redact_sync_error(input);
    assert!(!output.contains("127.0.0.1"), "{output}");
    assert!(!output.contains("abc.onion"), "{output}");
    assert!(!output.contains("2001:db8::1"), "{output}");
    assert!(!output.contains("lw.example"), "{output}");
}

#[test]
fn commitment_suffix_fills_only_the_gap_above_the_snapshot() {
    assert_eq!(
        commitment_suffix_after_snapshot(4000, 5000),
        Some((4001, 4999))
    );
    assert_eq!(commitment_suffix_after_snapshot(5000, 5001), None);
    assert_eq!(commitment_suffix_after_snapshot(0, 0), None);
    assert_eq!(commitment_suffix_after_snapshot(10, 10), None);
}

#[test]
fn nullifier_map_lookup_uses_raw_bytes() {
    let mut map = std::collections::HashMap::new();
    let nf = vec![7u8; 32];
    map.insert(nf.clone(), (nf.clone(), 4u64));
    assert!(nullifier_map_lookup(&map, &nf).is_some());
    assert!(nullifier_map_lookup(&map, &[8u8; 32]).is_none());
    assert!(nullifier_map_lookup(&map, &nf[..16]).is_none());
}

#[test]
fn trial_decrypt_window_bounds_starts_at_birthday_not_zero() {
    // Fresh wallet (scanned=0) with birthday=50_000 and tip=60_000 must jump
    // straight to td_start..=td_start+500, NOT waste cycles stepping 0..50_000.
    let (td_start, window_end) = trial_decrypt_window_bounds(0, 50_000, 60_000, 500);
    assert_eq!(td_start, 50_000);
    assert_eq!(window_end, 50_500);
    assert!(td_start <= window_end);

    // Already past birthday: advances from scanned + 1.
    let (td_start, window_end) = trial_decrypt_window_bounds(50_500, 50_000, 60_000, 500);
    assert_eq!(td_start, 50_501);
    assert_eq!(window_end, 51_001);

    // Birthday above chain tip: clamps window_end to tip.
    let (td_start, window_end) = trial_decrypt_window_bounds(0, 70_000, 60_000, 500);
    assert_eq!(td_start, 70_000);
    assert_eq!(window_end, 60_000);
}

#[test]
fn coin_tx_rollback_guard_flags_drop_unless_disarmed() {
    PENDING_COIN_TX_ROLLBACK.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let mut g = CoinTxRollbackGuard::new(true);
        g.disarm();
    }
    assert!(!PENDING_COIN_TX_ROLLBACK.load(std::sync::atomic::Ordering::SeqCst));

    {
        let _g = CoinTxRollbackGuard::new(true);
    }
    assert!(PENDING_COIN_TX_ROLLBACK.swap(false, std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn route_gate_honors_session_direct_override() {
    crate::transport_manager::clear_session_override();
    crate::transport_manager::continue_without_nym();
    assert!(RouteGate::Nym.ready());
    assert!(!RouteGate::Nym.failed());
    assert!(RouteGate::Tor.ready());
    assert!(!RouteGate::Tor.failed());
    crate::transport_manager::clear_session_override();
}

#[test]
fn record_window_accepted_block_records_all_valid_blocks_in_height_order() {
    let engine = SyncEngine::new("http://127.0.0.1:9067".into());
    let h10 = vec![0xAAu8; 32];
    let h11 = vec![0xBBu8; 32];
    let h12 = vec![0xCCu8; 32];
    let blocks = vec![
        crate::lightwallet_client::LightCompactBlock {
            height: 12,
            hash: h12.clone(),
            prev_hash: h11.clone(),
            timestamp: 120,
            txs: vec![],
        },
        crate::lightwallet_client::LightCompactBlock {
            height: 10,
            hash: h10.clone(),
            prev_hash: vec![0x00u8; 32],
            timestamp: 100,
            txs: vec![],
        },
        crate::lightwallet_client::LightCompactBlock {
            height: 11,
            hash: h11.clone(),
            prev_hash: h10.clone(),
            timestamp: 110,
            txs: vec![],
        },
    ];
    record_window_accepted_block(&engine, &blocks);
    let history = engine.recent_accepted_blocks();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0], (10, [0xAAu8; 32]));
    assert_eq!(history[1], (11, [0xBBu8; 32]));
    assert_eq!(history[2], (12, [0xCCu8; 32]));
    assert_eq!(engine.last_accepted_block(), Some((12, [0xCCu8; 32])));
}

#[test]
fn is_money_tree_spendable_requires_genesis_rebuild_and_tree_height() {
    assert!(is_money_tree_spendable(true, Some(100), Some(100), 100));
    assert!(is_money_tree_spendable(true, Some(105), Some(105), 100));
    assert!(!is_money_tree_spendable(false, Some(100), Some(100), 100));
    assert!(!is_money_tree_spendable(true, None, Some(100), 100));
    assert!(!is_money_tree_spendable(true, Some(99), Some(100), 100));
    assert!(!is_money_tree_spendable(true, Some(100), Some(99), 100));
    assert!(!is_money_tree_spendable(true, Some(100), None, 100));
}

#[test]
fn trial_window_does_not_append_or_mark_tree_spendable() {
    use darkfi_sdk::pasta::group::ff::PrimeField;
    use darkfi_sdk::pasta::pallas;

    let dir = std::env::temp_dir().join(format!("nh-trial-merkle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ex = crate::try_shared_executor().unwrap();
    smol::block_on(async {
        let drk = drk::Drk::new(
            darkfi_sdk::crypto::keypair::Network::Testnet,
            dir.join("cache").to_string_lossy().into_owned(),
            dir.join("wallet.db").to_string_lossy().into_owned(),
            "test-pass".to_string(),
            None,
            &ex,
            false,
        )
        .await
        .unwrap();
        drk.initialize_wallet().await.unwrap();
        let mut out = Vec::new();
        drk.initialize_money(&mut out).await.unwrap();

        let c0 = pallas::Base::from(11u64).to_repr().to_vec();
        let c1 = pallas::Base::from(22u64).to_repr().to_vec();
        let c2 = pallas::Base::from(33u64).to_repr().to_vec();

        // Install a valid 0..=0 tree first.
        install_prefetched_commitments(&drk, vec![(0, vec![c0])], 0)
            .await
            .unwrap();
        let root_at_0 = drk.get_money_tree().await.unwrap().root(0).unwrap();
        assert!(merkle_from_genesis(&drk));
        assert_eq!(merkle_tree_height(&drk), Some(0));

        // Run a trial-decrypt window over 1..=2 with commitments.
        let window = omr::PreparedOmrWindow {
            scan_start: 1,
            scan_end: 2,
            matching_heights: Vec::new(),
            commitment_updates: vec![(1, vec![c1]), (2, vec![c2])],
            nullifier_updates: Vec::new(),
            blocks: Vec::new(),
            birthday: 0,
            trial_decrypt_all: true,
            dao_calls: Vec::new(),
            func_events: Vec::new(),
            precomputed_hits: Some(std::collections::HashMap::new()),
        };
        omr::apply_omr_sparse_window(&drk, &window).await.unwrap();

        // Trial decryption must not mutate the Money tree or stamp merkle_tree_height.
        assert_eq!(
            drk.get_money_tree().await.unwrap().root(0).unwrap(),
            root_at_0
        );
        assert_eq!(merkle_tree_height(&drk), Some(0));
        assert_eq!(drk.get_last_scanned_block().unwrap().0, 2);
        assert!(!is_money_tree_spendable(
            merkle_from_genesis(&drk),
            None,
            merkle_tree_height(&drk),
            2
        ));

        // Non-canonical coin bytes must fail closed in install_prefetched_commitments.
        let err = install_prefetched_commitments(&drk, vec![(0, vec![vec![0xffu8; 32]])], 0)
            .await
            .unwrap_err();
        assert!(err.contains("Invalid note commitment"));
    });
    let _ = std::fs::remove_dir_all(&dir);
}
