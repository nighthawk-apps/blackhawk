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
fn strict_omr_rejects_disabled_or_unsupported_scheme_even_when_scan_start_exceeds_tip() {
    use crate::lightwallet_client::OmrServerCapabilities;
    let disabled = OmrServerCapabilities {
        enabled: false,
        scheme: blackhawk_unifomr::UNIFOMR_SCHEME_NAME.to_string(),
        false_positive_rate: 0.0,
        max_range_per_request: 10_000,
    };
    assert!(omr::check_omr_capabilities_for_sync(&disabled, 100, 50)
        .unwrap_err()
        .contains("disabled"));

    let unsupported = OmrServerCapabilities {
        enabled: true,
        scheme: "legacy-omr-v1".to_string(),
        false_positive_rate: 0.0,
        max_range_per_request: 10_000,
    };
    assert!(omr::check_omr_capabilities_for_sync(&unsupported, 100, 50)
        .unwrap_err()
        .contains("Unsupported OMR scheme"));

    let valid = OmrServerCapabilities {
        enabled: true,
        scheme: blackhawk_unifomr::UNIFOMR_SCHEME_NAME.to_string(),
        false_positive_rate: 0.0,
        max_range_per_request: 10_000,
    };
    assert_eq!(
        omr::check_omr_capabilities_for_sync(&valid, 100, 50),
        Ok(false)
    );
    assert_eq!(
        omr::check_omr_capabilities_for_sync(&valid, 50, 100),
        Ok(true)
    );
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

#[test]
fn publish_scan_status_synced_when_scanned_reaches_tip_without_merkle_from_genesis() {
    let dir = std::env::temp_dir().join(format!(
        "nh-publish-scan-status-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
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
        set_merkle_from_genesis(&drk, false).unwrap();
        assert!(!merkle_from_genesis(&drk));

        let engine = SyncEngine::new("http://127.0.0.1:9067".into());
        engine.set_chain_tip(500);
        engine.set_scanned_height(500);
        engine.set_status(LightSyncStatus::Syncing);
        omr::publish_scan_status(&engine, &drk);
        assert_eq!(engine.status(), LightSyncStatus::Synced);

        // Keep Degraded when already Degraded at tip.
        engine.set_status(LightSyncStatus::Degraded);
        omr::publish_scan_status(&engine, &drk);
        assert_eq!(engine.status(), LightSyncStatus::Degraded);

        // Keep Error when in Error state (at tip or behind tip).
        engine.set_status(LightSyncStatus::Error);
        omr::publish_scan_status(&engine, &drk);
        assert_eq!(engine.status(), LightSyncStatus::Error);

        engine.set_scanned_height(250);
        omr::publish_scan_status(&engine, &drk);
        assert_eq!(engine.status(), LightSyncStatus::Error);

        // Behind tip when not Error transitions to Scanning.
        engine.set_status(LightSyncStatus::Syncing);
        omr::publish_scan_status(&engine, &drk);
        assert_eq!(engine.status(), LightSyncStatus::Scanning);
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_load_window_blocks_never_falls_back_to_compact_output_bodies() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    smol::block_on(async {
        // 1. Strict mode with non-empty matches: PIR failure must return Err and never fetch bodies.
        let bodies_calls = AtomicUsize::new(0);
        let dummy_calls = AtomicUsize::new(0);
        let res = omr::load_window_blocks_with(
            &[42],
            true,
            false,
            || async { Err("FetchPirBatch RPC failed".to_string()) },
            || async {
                dummy_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || async {
                bodies_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await;
        assert!(res.is_err());
        assert_eq!(bodies_calls.load(Ordering::SeqCst), 0);
        assert_eq!(dummy_calls.load(Ordering::SeqCst), 0);

        // Recording the failure in SyncEngine increments OMR failure state.
        let engine = SyncEngine::new_strict("http://127.0.0.1:9067".into());
        assert_eq!(engine.snapshot().omr_failure_count, 0);
        assert!(!engine.record_omr_failure());
        assert_eq!(engine.snapshot().omr_failure_count, 1);

        // 2. Strict mode with use_pir=false must also refuse compact output bodies.
        let bodies_calls = AtomicUsize::new(0);
        let res = omr::load_window_blocks_with(
            &[42],
            false,
            false,
            || async { Ok(Vec::new()) },
            || async { Ok(()) },
            || async {
                bodies_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await;
        assert!(res.is_err());
        assert_eq!(bodies_calls.load(Ordering::SeqCst), 0);

        // 3. Strict mode with empty matches still issues dummy PIR and never fetches bodies.
        let bodies_calls = AtomicUsize::new(0);
        let dummy_calls = AtomicUsize::new(0);
        let blocks = omr::load_window_blocks_with(
            &[],
            true,
            false,
            || async { Err("unexpected non-empty pir".to_string()) },
            || async {
                dummy_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || async {
                bodies_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await
        .unwrap();
        assert!(blocks.is_empty());
        assert_eq!(dummy_calls.load(Ordering::SeqCst), 1);
        assert_eq!(bodies_calls.load(Ordering::SeqCst), 0);

        // Dummy PIR failure in strict mode returns Err without falling back to bodies.
        let bodies_calls = AtomicUsize::new(0);
        let res = omr::load_window_blocks_with(
            &[],
            true,
            false,
            || async { Ok(Vec::new()) },
            || async { Err("dummy PIR failed".to_string()) },
            || async {
                bodies_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await;
        assert!(res.is_err());
        assert_eq!(bodies_calls.load(Ordering::SeqCst), 0);

        // 4. Non-strict (trial_decrypt_all=true) fetches compact output bodies directly.
        let bodies_calls = AtomicUsize::new(0);
        let blocks = omr::load_window_blocks_with(
            &[],
            true,
            true,
            || async { Err("should not call pir".to_string()) },
            || async { Err("should not call dummy pir".to_string()) },
            || async {
                bodies_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await
        .unwrap();
        assert!(blocks.is_empty());
        assert_eq!(bodies_calls.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn verify_money_tree_root_falls_back_to_retained_snapshot_and_fails_closed() {
    use darkfi_sdk::pasta::group::ff::PrimeField;
    use darkfi_sdk::pasta::pallas;

    let dir = std::env::temp_dir().join(format!(
        "nh-verify-root-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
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

        let c0 = pallas::Base::from(101u64).to_repr().to_vec();
        let c1024 = pallas::Base::from(202u64).to_repr().to_vec();
        let c1050 = pallas::Base::from(303u64).to_repr().to_vec();
        let all_updates = vec![
            (0u32, vec![c0.clone()]),
            (1024u32, vec![c1024.clone()]),
            (1050u32, vec![c1050.clone()]),
        ];

        // Build local tree through height 1050.
        install_prefetched_commitments(&drk, all_updates.clone(), 1050)
            .await
            .unwrap();
        assert!(merkle_from_genesis(&drk));

        // Build server's retained snapshot tree at height 1024.
        let mut snap_1024 = empty_money_tree();
        snap_1024.append(merkle_node_from_coin_bytes(&c0).unwrap());
        snap_1024.append(merkle_node_from_coin_bytes(&c1024).unwrap());
        let snap_1024_bytes = darkfi_serial::serialize(&snap_1024);

        // 1. GetTreeState(1050) returns "not a retained snapshot"; falls back to 1024 + suffix and succeeds.
        merkle::verify_money_tree_root_with_fetchers(
            &drk,
            1050,
            1100,
            Some(&all_updates),
            |h| {
                let bytes = snap_1024_bytes.clone();
                async move {
                    if h == 1024 {
                        Ok(crate::lightwallet_client::AuthenticatedTreeState {
                            height: 1024,
                            tree_data: bytes,
                            block_hash: vec![0u8; 32],
                            state_root: vec![0u8; 32],
                            is_checkpoint: true,
                        })
                    } else {
                        Err(format!("height {h} is not a retained snapshot"))
                    }
                }
            },
            |_s, _e| async { Ok(Vec::new()) },
        )
        .await
        .unwrap();
        assert!(merkle_from_genesis(&drk));

        // 2. Skip verification ONLY when tip == 0.
        merkle::verify_money_tree_root_with_fetchers(
            &drk,
            1050,
            0,
            Some(&all_updates),
            |_h| async { Err("should not query when tip == 0".to_string()) },
            |_s, _e| async { Ok(Vec::new()) },
        )
        .await
        .unwrap();

        // 3. Transport errors must NOT be treated as skip and must clear spendable flags.
        let err = merkle::verify_money_tree_root_with_fetchers(
            &drk,
            1050,
            1100,
            Some(&all_updates),
            |_h| async { Err("Unavailable: connection reset".to_string()) },
            |_s, _e| async { Ok(Vec::new()) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("Money root not on chain"), "{err}");
        assert!(!merkle_from_genesis(&drk));
        assert!(merkle::merkle_rebuild_height(&drk).is_none());

        // 4. Root mismatch must clear spendable flags and return "Money root not on chain".
        install_prefetched_commitments(&drk, all_updates.clone(), 1050)
            .await
            .unwrap();
        assert!(merkle_from_genesis(&drk));
        assert_eq!(merkle::merkle_rebuild_height(&drk), Some(1050));
        let wrong_snap_bytes = darkfi_serial::serialize(&empty_money_tree());
        let err = merkle::verify_money_tree_root_with_fetchers(
            &drk,
            1050,
            1100,
            Some(&all_updates),
            |h| {
                let bytes = wrong_snap_bytes.clone();
                async move {
                    if h == 1024 {
                        Ok(crate::lightwallet_client::AuthenticatedTreeState {
                            height: 1024,
                            tree_data: bytes,
                            block_hash: vec![0u8; 32],
                            state_root: vec![0u8; 32],
                            is_checkpoint: true,
                        })
                    } else {
                        Err(format!("height {h} is not a retained snapshot"))
                    }
                }
            },
            |_s, _e| async { Ok(Vec::new()) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("Money root not on chain"), "{err}");
        assert!(!merkle_from_genesis(&drk));
        assert!(merkle::merkle_rebuild_height(&drk).is_none());
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn remember_own_output_clears_merkle_spendable_flags() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{Blind, FuncId};
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;

    let dir = std::env::temp_dir().join(format!(
        "nh-remember-output-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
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

        install_prefetched_commitments(&drk, Vec::new(), 10)
            .await
            .unwrap();
        assert!(merkle_from_genesis(&drk));
        assert_eq!(merkle::merkle_rebuild_height(&drk), Some(10));

        let keypair = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
        let secret = keypair.secret;
        let pubkey = keypair.public;
        let note = MoneyNote {
            value: 1_000,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::from(pallas::Base::ZERO),
            user_data: pallas::Base::ZERO,
            coin_blind: Blind(pallas::Base::from(1u64)),
            value_blind: Blind(pallas::Scalar::from(2u64)),
            token_blind: Blind(pallas::Base::from(3u64)),
            memo: Vec::new(),
        };
        let coin = CoinAttributes {
            public_key: pubkey,
            value: note.value,
            token_id: note.token_id,
            spend_hook: note.spend_hook,
            user_data: note.user_data,
            blind: note.coin_blind,
        }
        .to_coin();
        remember_own_output(&drk, 10, &coin, &note, &secret)
            .await
            .unwrap();
        assert!(!merkle_from_genesis(&drk));
        assert!(merkle::merkle_rebuild_height(&drk).is_none());
        assert!(!is_money_tree_spendable(
            merkle_from_genesis(&drk),
            merkle::merkle_rebuild_height(&drk),
            merkle_tree_height(&drk),
            10
        ));
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn next_clue_registration_version_upgrades_on_conflict_and_stale() {
    assert_eq!(
        omr::next_clue_registration_version(
            1,
            "RegisterCluePublicKey RPC: status: InvalidArgument, message: \"Failed to store clue pk: clue public key already registered at this key_version\""
        ),
        Some(2)
    );
    assert_eq!(
        omr::next_clue_registration_version(
            1,
            "RegisterCluePublicKey RPC: status: InvalidArgument, message: \"Failed to store clue pk: stale clue registration: key_version 1 < registered 3\""
        ),
        Some(3)
    );
    assert_eq!(
        omr::next_clue_registration_version(1, "transport unavailable"),
        None
    );
}

#[test]
fn clear_spendable_merkle_flags_forces_next_spend_rebuild() {
    let dir = std::env::temp_dir().join(format!(
        "blackhawk-clear-merkle-flags-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cache")).unwrap();
    let ex = std::sync::Arc::new(smol::Executor::new());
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

        install_prefetched_commitments(&drk, Vec::new(), 10)
            .await
            .unwrap();
        assert!(is_money_tree_spendable(
            merkle_from_genesis(&drk),
            merkle::merkle_rebuild_height(&drk),
            merkle_tree_height(&drk),
            10
        ));

        clear_spendable_merkle_flags(&drk);
        assert!(!merkle_from_genesis(&drk));
        assert!(merkle::merkle_rebuild_height(&drk).is_none());
        assert!(!is_money_tree_spendable(
            merkle_from_genesis(&drk),
            merkle::merkle_rebuild_height(&drk),
            merkle_tree_height(&drk),
            10
        ));
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn select_omr_client_secrets_dedups_hd_and_keeps_external_and_dao_secrets() {
    use darkfi_sdk::crypto::Keypair;
    use rand::rngs::OsRng;

    let default_sk = Keypair::random(&mut OsRng).secret;
    let hd1 = Keypair::random(&mut OsRng).secret;
    let hd2 = Keypair::random(&mut OsRng).secret;
    let external = Keypair::random(&mut OsRng).secret;
    let dao_notes = Keypair::random(&mut OsRng).secret;

    let wallet_secrets = vec![default_sk, hd1, hd2, external, dao_notes, external];
    let hd_secrets = vec![hd1, hd2];

    let selected = omr::select_omr_client_secrets(&default_sk, &wallet_secrets, &hd_secrets);
    assert_eq!(selected.len(), 3);
    assert_eq!(*selected[0], default_sk.inner().to_repr());
    assert_eq!(*selected[1], external.inner().to_repr());
    assert_eq!(*selected[2], dao_notes.inner().to_repr());

    assert_eq!(
        *omr::clue_secret_for_address(&default_sk, &default_sk, &hd_secrets),
        default_sk.inner().to_repr()
    );
    assert_eq!(
        *omr::clue_secret_for_address(&default_sk, &hd1, &hd_secrets),
        default_sk.inner().to_repr()
    );
    assert_eq!(
        *omr::clue_secret_for_address(&default_sk, &external, &hd_secrets),
        external.inner().to_repr()
    );
}

#[test]
fn decrypt_unif_omr_heights_unions_multi_secret_framed_digest() {
    use blackhawk_unifomr::{
        build_omr_clue_from_pk, clue_keypair_for_address, flatten_messages, pack_slot_heights,
        unpack_slot_heights, ClueNote, UnifOmrClient, UnifOmrDetector,
    };

    let wallet_a = [0x41u8; 32];
    let wallet_b = [0x42u8; 32];
    let client_a = UnifOmrClient::from_wallet(&wallet_a, 0x01).unwrap();
    let client_b = UnifOmrClient::from_wallet(&wallet_b, 0x01).unwrap();

    let (_, pk_a) = clue_keypair_for_address(&wallet_a, 0x01, &[0x01; 32]).unwrap();
    let (_, pk_b) = clue_keypair_for_address(&wallet_b, 0x01, &[0x02; 32]).unwrap();

    let notes = vec![
        (
            12u32,
            vec![ClueNote {
                omr_clue: build_omr_clue_from_pk(&pk_a),
            }],
        ),
        (
            44u32,
            vec![ClueNote {
                omr_clue: build_omr_clue_from_pk(&pk_b),
            }],
        ),
    ];

    let detector = UnifOmrDetector::new(0x01).unwrap();
    let (messages, slot_heights) = flatten_messages(&notes);
    let slot_bytes = pack_slot_heights(&slot_heights);
    let unpacked = unpack_slot_heights(&slot_bytes).unwrap();

    let det_a = client_a.build_detection_key(0x01).unwrap();
    let det_b = client_b.build_detection_key(0x01).unwrap();
    let digest_a = detector.encode_messages(&det_a, &messages).unwrap();
    let digest_b = detector.encode_messages(&det_b, &messages).unwrap();

    let mut framed = Vec::new();
    framed.extend_from_slice(&(digest_a.len() as u32).to_le_bytes());
    framed.extend_from_slice(&digest_a);
    framed.extend_from_slice(&(digest_b.len() as u32).to_le_bytes());
    framed.extend_from_slice(&digest_b);

    let union = omr::decrypt_unif_omr_heights(&[client_a, client_b], &framed, &unpacked).unwrap();
    assert_eq!(union, vec![12, 44]);
}

fn digest_window(slot_heights: &[u32], complete: bool, end_hash: Option<[u8; 32]>) -> DigestWindow {
    DigestWindow {
        slot_heights: slot_heights.to_vec(),
        complete,
        end_hash,
    }
}

#[test]
fn digest_with_messages_must_carry_window_end_hash() {
    let packed: Vec<u8> = [100u32, 100, 103]
        .iter()
        .flat_map(|h| h.to_le_bytes())
        .collect();
    let digest = |slot_heights: Vec<u8>, window_end_hash| crate::lightwallet_client::OmrDigest {
        encrypted_digest: Vec::new(),
        slot_heights,
        complete: true,
        window_end_hash,
    };

    let err = DigestWindow::from_digest(&digest(packed.clone(), None), 100, 110).unwrap_err();
    assert!(err.contains("no window_end_hash"), "{err}");

    let bound = DigestWindow::from_digest(&digest(packed, Some([1; 32])), 100, 110).unwrap();
    assert_eq!(bound.end_hash, Some([1; 32]));

    // An empty window has nothing for Round 2 to bind.
    let empty = DigestWindow::from_digest(&digest(Vec::new(), None), 100, 110).unwrap();
    assert_eq!(empty.end_hash, None);
}

#[test]
fn multi_key_digests_must_share_one_window() {
    let base = digest_window(&[100, 100, 103], true, Some([1; 32]));
    let mut seen = None;
    merge_digest_window(&mut seen, base.clone(), 0).unwrap();
    merge_digest_window(&mut seen, base.clone(), 1).unwrap();
    assert_eq!(seen.as_ref(), Some(&base));

    for (field, other) in [
        (
            "slot_heights",
            digest_window(&[100, 103], true, Some([1; 32])),
        ),
        (
            "complete",
            digest_window(&[100, 100, 103], false, Some([1; 32])),
        ),
        (
            "window_end_hash",
            digest_window(&[100, 100, 103], true, Some([2; 32])),
        ),
        (
            "window_end_hash",
            digest_window(&[100, 100, 103], true, None),
        ),
    ] {
        let err = merge_digest_window(&mut seen, other, 2).unwrap_err();
        assert!(
            err.contains(&format!("key 2 disagrees with key 0 on {field}")),
            "{err}"
        );
        // The first key's window is kept, never overwritten.
        assert_eq!(seen.as_ref(), Some(&base));
    }
}

#[test]
fn window_matches_keep_scan_range_slots() {
    use std::collections::BTreeSet;
    // Padded window [96, 111], scan range [100, 110].
    let window = digest_window(&[97, 100, 100, 104, 110, 111], true, None);
    let matched: BTreeSet<usize> = [0, 1, 2, 3, 5].into_iter().collect();
    let got = select_window_matches(&window, &matched, 100, 110)
        .unwrap()
        .unwrap();
    assert_eq!(
        got,
        WindowMatches {
            scan_end: 110,
            slots: vec![1, 2, 3],
            heights: vec![100, 104],
        }
    );

    let bad: BTreeSet<usize> = [6].into_iter().collect();
    let err = select_window_matches(&window, &bad, 100, 110).unwrap_err();
    assert!(err.contains("slot 6 of 6"), "{err}");
}

#[test]
fn truncated_window_never_advances_past_covered_height() {
    use std::collections::BTreeSet;
    let matched: BTreeSet<usize> = [0, 1, 2].into_iter().collect();

    // Truncated after height 104: scan end clamps there.
    let window = digest_window(&[100, 102, 104], false, None);
    let got = select_window_matches(&window, &matched, 100, 110)
        .unwrap()
        .unwrap();
    assert_eq!(got.scan_end, 104);
    assert_eq!(got.heights, vec![100, 102, 104]);

    // Truncated with nothing covered: no progress.
    let empty = digest_window(&[], false, None);
    assert_eq!(
        select_window_matches(&empty, &BTreeSet::new(), 100, 110).unwrap(),
        None
    );

    // Truncated inside the padding below the cursor: refuse the window.
    let below = digest_window(&[96, 98], false, None);
    let err = select_window_matches(&below, &matched, 100, 110).unwrap_err();
    assert!(err.contains("truncated below scan cursor"), "{err}");

    // A complete digest covers the whole scan range even with no clues.
    let none = digest_window(&[], true, None);
    let got = select_window_matches(&none, &BTreeSet::new(), 100, 110)
        .unwrap()
        .unwrap();
    assert_eq!(got.scan_end, 110);
    assert!(got.slots.is_empty());
}

fn make_omr_block(
    height: u32,
    hash: [u8; 32],
    prev_hash: [u8; 32],
    tx_hash: [u8; 32],
    coin: [u8; 32],
    encrypted_note: Vec<u8>,
    func_code: u32,
) -> crate::lightwallet_client::LightCompactBlock {
    crate::lightwallet_client::LightCompactBlock {
        height,
        hash: hash.to_vec(),
        prev_hash: prev_hash.to_vec(),
        timestamp: 1_766_000_000,
        txs: vec![crate::lightwallet_client::LightCompactTx {
            tx_hash: tx_hash.to_vec(),
            outputs: vec![crate::lightwallet_client::LightCompactOutput {
                coin: coin.to_vec(),
                encrypted_note,
                value_commit: Vec::new(),
                token_commit: Vec::new(),
                omr_clue: Vec::new(),
                omr_metadata_enc: Vec::new(),
                func_code,
            }],
            nullifiers: Vec::new(),
            fee: 0,
        }],
    }
}

#[test]
fn merge_compact_blocks_rejects_malformed_conflicts_and_duplicate_coins() {
    let h100 = [0x10u8; 32];
    let h99 = [0x09u8; 32];
    let tx1 = [0xA1u8; 32];
    let tx2 = [0xA2u8; 32];
    let coin1 = [0xC1u8; 32];
    let coin2 = [0xC2u8; 32];
    let note = vec![0x55u8; 64];

    // 1. Malformed extra block (short hash) rejected by validate_compact_block_batch.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let mut bad_extra = make_omr_block(101, [0x11; 32], h100, tx2, coin2, note.clone(), 6);
    bad_extra.hash = vec![0x11; 16];
    let err = omr::merge_compact_blocks(&mut base, vec![bad_extra], None).unwrap_err();
    assert!(err.contains("hash is 16 bytes"), "{err}");

    // 2. Conflicting hash at same height rejected.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let conflict_hash = make_omr_block(100, [0xFF; 32], h99, tx2, coin2, note.clone(), 6);
    let err = omr::merge_compact_blocks(&mut base, vec![conflict_hash], None).unwrap_err();
    assert!(err.contains("Conflicting block hash"), "{err}");

    // 3. Conflicting prev_hash at same height rejected.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let conflict_prev = make_omr_block(100, h100, [0xEE; 32], tx2, coin2, note.clone(), 6);
    let err = omr::merge_compact_blocks(&mut base, vec![conflict_prev], None).unwrap_err();
    assert!(err.contains("Conflicting block prev_hash"), "{err}");

    // 4a. Identical clued token mint present in BOTH PIR and `extra` deduplicates cleanly to 1 output.
    let mint_code = crate::note_batch::MONEY_FUNC_TOKEN_MINT;
    let mut base = vec![make_omr_block(
        100,
        h100,
        h99,
        tx1,
        coin1,
        note.clone(),
        mint_code,
    )];
    let identical_extra = make_omr_block(100, h100, h99, tx1, coin1, note.clone(), mint_code);
    omr::merge_compact_blocks(&mut base, vec![identical_extra], None).unwrap();
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].txs.len(), 1);
    assert_eq!(base[0].txs[0].outputs.len(), 1);
    assert_eq!(base[0].txs[0].outputs[0].coin, coin1.to_vec());

    // Identical clued mint alongside a second distinct output in the same tx keeps both once.
    let mut base = vec![make_omr_block(
        100,
        h100,
        h99,
        tx1,
        coin1,
        note.clone(),
        mint_code,
    )];
    let mut mixed_extra = make_omr_block(100, h100, h99, tx1, coin1, note.clone(), mint_code);
    mixed_extra.txs[0]
        .outputs
        .push(crate::lightwallet_client::LightCompactOutput {
            coin: coin2.to_vec(),
            encrypted_note: vec![0x66u8; 64],
            value_commit: Vec::new(),
            token_commit: Vec::new(),
            omr_clue: Vec::new(),
            omr_metadata_enc: Vec::new(),
            func_code: mint_code,
        });
    omr::merge_compact_blocks(&mut base, vec![mixed_extra], None).unwrap();
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].txs.len(), 1);
    assert_eq!(base[0].txs[0].outputs.len(), 2);

    // 4b. Matching (height, tx_hash, coin) with conflicting func_code or encrypted_note rejected.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let conflict_func = make_omr_block(100, h100, h99, tx1, coin1, note.clone(), mint_code);
    let err = omr::merge_compact_blocks(&mut base, vec![conflict_func], None).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");

    let mut base = vec![make_omr_block(
        100,
        h100,
        h99,
        tx1,
        coin1,
        note.clone(),
        mint_code,
    )];
    let conflict_note = make_omr_block(100, h100, h99, tx1, coin1, vec![0x99u8; 64], mint_code);
    let err = omr::merge_compact_blocks(&mut base, vec![conflict_note], None).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");

    // Matching coin in a different transaction rejected even if payload matches.
    let mut base = vec![make_omr_block(
        100,
        h100,
        h99,
        tx1,
        coin1,
        note.clone(),
        mint_code,
    )];
    let dup_other_tx = make_omr_block(100, h100, h99, tx2, coin1, note.clone(), mint_code);
    let err = omr::merge_compact_blocks(&mut base, vec![dup_other_tx], None).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");

    // 4c. Intra-source duplicate within `extra` rejected (both with and without PIR overlap).
    let mut base = Vec::new();
    let mut dup_in_extra = make_omr_block(100, h100, h99, tx1, coin1, note.clone(), mint_code);
    let repeated = dup_in_extra.txs[0].outputs[0].clone();
    dup_in_extra.txs[0].outputs.push(repeated);
    let err = omr::merge_compact_blocks(&mut base, vec![dup_in_extra.clone()], None).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");

    let mut base = vec![make_omr_block(
        100,
        h100,
        h99,
        tx1,
        coin1,
        note.clone(),
        mint_code,
    )];
    let err = omr::merge_compact_blocks(&mut base, vec![dup_in_extra], None).unwrap_err();
    assert!(err.contains("Duplicate coin"), "{err}");

    // Intra-source duplicate within PIR (`base`) rejected.
    let mut dup_in_base = make_omr_block(100, h100, h99, tx1, coin1, note.clone(), mint_code);
    let repeated = dup_in_base.txs[0].outputs[0].clone();
    dup_in_base.txs[0].outputs.push(repeated);
    let mut base = vec![dup_in_base];
    let err = omr::merge_compact_blocks(&mut base, Vec::new(), None).unwrap_err();
    assert!(err.contains("Duplicate coin in compact block"), "{err}");

    // 5. Broken adjacent chaining across merged blocks rejected.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let broken_chain = make_omr_block(101, [0x11; 32], [0xBB; 32], tx2, coin2, note.clone(), 6);
    let err = omr::merge_compact_blocks(&mut base, vec![broken_chain], None).unwrap_err();
    assert!(err.contains("parent-hash chaining"), "{err}");

    // 6. Valid distinct coin at same height merges cleanly.
    let mut base = vec![make_omr_block(100, h100, h99, tx1, coin1, note.clone(), 3)];
    let ok_extra = make_omr_block(100, h100, h99, tx2, coin2, note, 6);
    omr::merge_compact_blocks(&mut base, vec![ok_extra], None).unwrap();
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].txs.len(), 2);
}

#[test]
fn trial_decrypt_paths_reject_conflicting_compact_output_body_headers() {
    let make_body = |hash: [u8; 32],
                     prev_hash: [u8; 32],
                     coin: [u8; 32]|
     -> crate::lightwallet_client::CompactOutputBodyDto {
        crate::lightwallet_client::CompactOutputBodyDto {
            height: 100,
            hash: hash.to_vec(),
            prev_hash: prev_hash.to_vec(),
            coin: coin.to_vec(),
            encrypted_note: vec![0x55u8; 64],
            omr_clue: Vec::new(),
            omr_metadata_enc: Vec::new(),
            tx_hash: [0xA1u8; 32].to_vec(),
            func_code: 3,
            timestamp: 1_766_000_000,
        }
    };

    // The history shows this time, so it must survive the grouping into blocks.
    let row = make_body([0x10; 32], [0x09; 32], [0xC1; 32]);
    let blocks = trial::trial_blocks_from_bodies(vec![row], 100, 100).unwrap();
    assert_eq!(blocks[0].timestamp, 1_766_000_000);

    let conflicting_hash = vec![
        make_body([0x10; 32], [0x09; 32], [0xC1; 32]),
        make_body([0x11; 32], [0x09; 32], [0xC2; 32]),
    ];
    let conflicting_prev = vec![
        make_body([0x10; 32], [0x09; 32], [0xC1; 32]),
        make_body([0x10; 32], [0x08; 32], [0xC2; 32]),
    ];

    // Default trial-decrypt helper (`trial::trial_blocks_from_bodies`) rejects both conflicts.
    let err = trial::trial_blocks_from_bodies(conflicting_hash.clone(), 100, 100).unwrap_err();
    assert!(err.contains("Conflicting block header metadata"), "{err}");
    let err = trial::trial_blocks_from_bodies(conflicting_prev.clone(), 100, 100).unwrap_err();
    assert!(err.contains("Conflicting block header metadata"), "{err}");

    // OMR non-strict `load_window_blocks_with(..., trial_decrypt_all=true)` rejects both conflicts.
    smol::block_on(async {
        let err = omr::load_window_blocks_with(
            &[],
            true,
            true,
            || async { Err("should not call pir".into()) },
            || async { Err("should not call dummy pir".into()) },
            || async { Ok(conflicting_hash) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("Conflicting block header metadata"), "{err}");

        let err = omr::load_window_blocks_with(
            &[],
            true,
            true,
            || async { Err("should not call pir".into()) },
            || async { Err("should not call dummy pir".into()) },
            || async { Ok(conflicting_prev) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("Conflicting block header metadata"), "{err}");
    });
}

#[test]
fn merge_compact_blocks_verifies_window_end_hash() {
    let h110 = [0x44u8; 32];
    let wrong_end = [0x99u8; 32];
    let h109 = [0x43u8; 32];
    let note = vec![0x55u8; 64];

    let mut blocks = Vec::new();
    let extra = vec![make_omr_block(
        110,
        wrong_end,
        h109,
        [1u8; 32],
        [2u8; 32],
        note.clone(),
        crate::note_batch::MONEY_FUNC_TOKEN_MINT,
    )];
    let err = omr::merge_compact_blocks(&mut blocks, extra, Some((110, h110))).unwrap_err();
    assert!(err.contains("window_end_hash"), "{err}");

    let mut blocks = Vec::new();
    let extra_ok = vec![make_omr_block(
        110,
        h110,
        h109,
        [1u8; 32],
        [2u8; 32],
        note,
        crate::note_batch::MONEY_FUNC_TOKEN_MINT,
    )];
    omr::merge_compact_blocks(&mut blocks, extra_ok, Some((110, h110))).unwrap();
    assert_eq!(blocks.len(), 1);
}

#[test]
fn precompute_omr_window_hits_includes_extra_mint_heights_when_matching_empty() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{note::AeadEncryptedNote, BaseBlind, FuncId, Keypair, ScalarBlind};
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::serialize;
    use rand::rngs::OsRng;

    let kp = Keypair::random(&mut OsRng);
    let note = MoneyNote {
        value: 777_000,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        coin_blind: BaseBlind::random(&mut OsRng),
        value_blind: ScalarBlind::random(&mut OsRng),
        token_blind: BaseBlind::random(&mut OsRng),
        memo: Vec::new(),
    };
    let coin = CoinAttributes {
        public_key: kp.public,
        value: note.value,
        token_id: note.token_id,
        spend_hook: note.spend_hook,
        user_data: note.user_data,
        blind: note.coin_blind,
    }
    .to_coin();
    let enc_note = AeadEncryptedNote::encrypt(&note, &kp.public, &mut OsRng).unwrap();
    let coin_bytes = coin.to_bytes();

    let blocks = vec![make_omr_block(
        105,
        [0x55; 32],
        [0x54; 32],
        [0x77; 32],
        coin_bytes,
        serialize(&enc_note),
        crate::note_batch::MONEY_FUNC_TOKEN_MINT,
    )];

    // Strict OMR (trial_decrypt_all=false) with EMPTY matching_heights, but
    // extra_heights=[105] must still precompute and decrypt the token-mint note.
    let hits =
        omr::precompute_omr_window_hits(&[kp.secret], &blocks, 100, 110, 100, false, &[], &[105])
            .expect(
            "extra token-mint heights must trigger precompute even when matching_heights is empty",
        );
    let (decrypted, _) = hits
        .get(coin_bytes.as_slice())
        .expect("token-mint note must be present in precomputed hits");
    assert_eq!(decrypted.value, 777_000);
}

/// Runs `check` on a new empty wallet in its own directory.
pub(super) fn with_test_wallet(name: &str, check: impl AsyncFnOnce(drk::Drk, &std::path::Path)) {
    let dir = std::env::temp_dir().join(format!(
        "nh-{name}-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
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
        drk.initialize_money(&mut Vec::new()).await.unwrap();
        drk.initialize_dao().await.unwrap();
        // Without these tables, as in no app, a full reset stops half way.
        drk.initialize_deployooor().await.unwrap();
        check(drk, &dir).await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// A window of heights as each sync path prepares it.
fn scan_window(
    heights: std::ops::RangeInclusive<u32>,
    trial_decrypt_all: bool,
    blocks: Vec<crate::lightwallet_client::LightCompactBlock>,
) -> omr::PreparedOmrWindow {
    let commitment_updates = blocks
        .iter()
        .map(|b| (b.height, vec![b.txs[0].outputs[0].coin.clone()]))
        .collect();
    omr::PreparedOmrWindow {
        scan_start: *heights.start(),
        scan_end: *heights.end(),
        matching_heights: Vec::new(),
        commitment_updates,
        nullifier_updates: Vec::new(),
        // UnifOMR never downloads a block that its digest did not point to.
        blocks: if trial_decrypt_all {
            blocks
        } else {
            Vec::new()
        },
        birthday: 0,
        trial_decrypt_all,
        dao_calls: Vec::new(),
        func_events: Vec::new(),
        precomputed_hits: None,
    }
}

/// A coin that is left out, or that comes twice, moves every later leaf.
#[test]
fn a_bad_list_of_coins_stops_the_scan() {
    use darkfi_sdk::pasta::group::ff::PrimeField;
    use darkfi_sdk::pasta::pallas;

    with_test_wallet("bad-coin-list", async |drk, _| {
        let coin = |value: u64| pallas::Base::from(value).to_repr().to_vec();
        install_prefetched_commitments(&drk, vec![(0, vec![coin(1)])], 0)
            .await
            .unwrap();
        let root = async || drk.get_money_tree().await.unwrap().root(0);
        let before = root().await;
        for (coins, error) in [
            (vec![coin(2)[..31].to_vec(), coin(3)], "got 31"),
            (vec![coin(2), coin(3), coin(2)], "Duplicate"),
        ] {
            let mut window = scan_window(1..=1, false, Vec::new());
            window.commitment_updates = vec![(1, coins.clone())];
            let err = apply_omr_sparse_window(&drk, &window).await.unwrap_err();
            assert!(err.contains(error), "{err}");
            assert!(root().await == before);
            let updates = vec![(0, vec![coin(1)]), (1, coins)];
            assert!(install_prefetched_commitments(&drk, updates, 1)
                .await
                .is_err());
            assert!(root().await == before);
        }
    });
}

/// A restored wallet knows its payments only from the chain. Their change came
/// back as a payment received, because nothing tied the spent coin to it.
#[test]
fn a_restored_wallet_shows_its_own_payment_as_sent() {
    use darkfi_money_contract::client::{MoneyNote, OwnCoin};
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{note::AeadEncryptedNote, Blind, FuncId};
    use darkfi_sdk::pasta::group::ff::{Field, PrimeField};
    use darkfi_sdk::pasta::pallas;

    const TRANSFER: u32 = 3;
    with_test_wallet("restored-sent", async |drk, _| {
        let keys = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
        drk.import_money_secrets(vec![keys.secret], &mut Vec::new())
            .await
            .unwrap();
        let output = |value: u64, func_code: u32| {
            let note = MoneyNote {
                value,
                token_id: *DARK_TOKEN_ID,
                spend_hook: FuncId::from(pallas::Base::ZERO),
                user_data: pallas::Base::ZERO,
                coin_blind: Blind(pallas::Base::from(value)),
                value_blind: Blind(pallas::Scalar::from(2u64)),
                token_blind: Blind(pallas::Base::from(3u64)),
                memo: Vec::new(),
            };
            let coin = CoinAttributes {
                public_key: keys.public,
                value,
                token_id: note.token_id,
                spend_hook: note.spend_hook,
                user_data: note.user_data,
                blind: note.coin_blind,
            }
            .to_coin();
            let sealed =
                AeadEncryptedNote::encrypt(&note, &keys.public, &mut rand::rngs::OsRng).unwrap();
            let owned = OwnCoin {
                coin,
                note,
                secret: keys.secret,
                leaf_position: placeholder_leaf_position().unwrap(),
            };
            let block = make_omr_block(
                1,
                [1; 32],
                [0; 32],
                [101; 32],
                coin.inner().to_repr(),
                darkfi_serial::serialize(&sealed),
                func_code,
            );
            (block, owned.nullifier().to_bytes().to_vec())
        };

        // Block 1 pays 1000. Block 2 spends it with 700 change and 90 fee
        // change, and somebody else pays 40.
        let (first, spent) = output(1000, TRANSFER);
        let (mut second, _) = output(700, TRANSFER);
        second.height = 2;
        second.hash = vec![2; 32];
        second.prev_hash = vec![1; 32];
        second.txs[0].tx_hash = vec![102; 32];
        let (fee_change, _) = output(90, crate::note_batch::MONEY_FUNC_FEE);
        second.txs[0]
            .outputs
            .push(fee_change.txs[0].outputs[0].clone());
        let (mut other, _) = output(40, TRANSFER);
        other.txs[0].tx_hash = vec![103; 32];
        second.txs.push(other.txs.remove(0));

        let mut window = scan_window(1..=2, true, vec![first, second.clone()]);
        window.commitment_updates[1].1 = second
            .txs
            .iter()
            .flat_map(|tx| tx.outputs.iter().map(|o| o.coin.clone()))
            .collect();
        window.nullifier_updates = vec![(2, vec![spent])];
        apply_omr_sparse_window(&drk, &window).await.unwrap();

        let history = crate::transactions::list_transaction_history(&drk)
            .await
            .unwrap();
        let entry = |byte: u8| {
            let hash = darkfi_sdk::tx::TransactionHash([byte; 32]).to_string();
            let row = history.iter().find(|row| row.tx_hash == hash).unwrap();
            (row.is_sent, row.net_value_atomic)
        };
        assert_eq!(history.len(), 3);
        assert_eq!(entry(101), (false, 1000));
        assert_eq!(entry(102), (true, -210));
        assert_eq!(entry(103), (false, 40));
    });
}

/// The phrase does not say how many addresses the wallet had. Only the first one
/// was looked for, so payments to the others stayed invisible.
#[test]
fn a_restored_wallet_finds_payments_to_its_other_addresses() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{note::AeadEncryptedNote, Blind, FuncId, PublicKey, SecretKey};
    use darkfi_sdk::pasta::group::ff::{Field, PrimeField};
    use darkfi_sdk::pasta::pallas;

    let pay = |height: u8, secret: SecretKey| {
        let public_key = PublicKey::from_secret(secret);
        let note = MoneyNote {
            value: u64::from(height),
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::from(pallas::Base::ZERO),
            user_data: pallas::Base::ZERO,
            coin_blind: Blind(pallas::Base::from(u64::from(height))),
            value_blind: Blind(pallas::Scalar::from(2u64)),
            token_blind: Blind(pallas::Base::from(3u64)),
            memo: Vec::new(),
        };
        let coin = CoinAttributes {
            public_key,
            value: note.value,
            token_id: note.token_id,
            spend_hook: note.spend_hook,
            user_data: note.user_data,
            blind: note.coin_blind,
        }
        .to_coin();
        let sealed = AeadEncryptedNote::encrypt(&note, &public_key, &mut rand::rngs::OsRng);
        make_omr_block(
            height.into(),
            [height; 32],
            [height - 1; 32],
            [100 + height; 32],
            coin.inner().to_repr(),
            darkfi_serial::serialize(&sealed.unwrap()),
            3,
        )
    };

    with_test_wallet("restored-addresses", async |drk, _| {
        let phrase = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
        let seed = phrase.secret.inner().to_repr();
        crate::bootstrap::persist_hd_seed(&drk, &seed)
            .await
            .unwrap();
        let ahead = crate::bootstrap::hd_secrets_ahead(&drk).await.unwrap();
        let address =
            |index: u32| crate::mnemonic::secret_key_from_seed_index(&seed, index).unwrap();
        assert!(ahead.iter().all(|(index, _)| *index != 6));

        // Block 1 pays address 6, which is only in reach once block 2 has shown address 3.
        let mut window = scan_window(1..=2, true, vec![pay(1, address(6)), pay(2, address(3))]);
        let mut secrets = trial::trial_secrets(&drk).await.unwrap();
        window.precomputed_hits = Some(precompute_window_note_hits(
            &secrets,
            &window.blocks,
            1,
            2,
            0,
            true,
            &Default::default(),
        ));
        trial::adopt_paid_addresses(&drk, &mut window, &mut secrets)
            .await
            .unwrap();
        apply_omr_sparse_window(&drk, &window).await.unwrap();

        let mut found: Vec<u64> = drk
            .get_coins(true)
            .await
            .unwrap()
            .iter()
            .map(|row| row.0.note.value)
            .collect();
        found.sort_unstable();
        assert_eq!(found, [1, 2]);
        assert_eq!(drk.get_money_secrets().await.unwrap().len(), 6);
        assert_eq!(
            crate::bootstrap::hd_secrets_ahead(&drk).await.unwrap()[0].0,
            7
        );
    });
}

#[test]
fn switching_unifomr_off_finds_the_payments_it_missed() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{note::AeadEncryptedNote, Blind, FuncId};
    use darkfi_sdk::pasta::group::ff::{Field, PrimeField};
    use darkfi_sdk::pasta::pallas;

    with_test_wallet("unifomr-off", async |drk, _| {
        let keys = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
        drk.import_money_secrets(vec![keys.secret], &mut Vec::new())
            .await
            .unwrap();
        let payment = |value: u64, height: u32| {
            let note = MoneyNote {
                value,
                token_id: *DARK_TOKEN_ID,
                spend_hook: FuncId::from(pallas::Base::ZERO),
                user_data: pallas::Base::ZERO,
                coin_blind: Blind(pallas::Base::from(value)),
                value_blind: Blind(pallas::Scalar::from(2u64)),
                token_blind: Blind(pallas::Base::from(3u64)),
                memo: Vec::new(),
            };
            let coin = CoinAttributes {
                public_key: keys.public,
                value,
                token_id: note.token_id,
                spend_hook: note.spend_hook,
                user_data: note.user_data,
                blind: note.coin_blind,
            }
            .to_coin();
            let sealed =
                AeadEncryptedNote::encrypt(&note, &keys.public, &mut rand::rngs::OsRng).unwrap();
            make_omr_block(
                height,
                [height as u8; 32],
                [height as u8 - 1; 32],
                [height as u8 + 100; 32],
                coin.inner().to_repr(),
                darkfi_serial::serialize(&sealed),
                0,
            )
        };
        let coins = async |drk: &drk::Drk| drk.get_coins(true).await.unwrap().len();

        // Trial decryption reads 1..=2 and finds the payment in 2.
        assert_eq!(resume_trial_scan(&drk).unwrap(), (0, false));
        let window = scan_window(1..=2, true, vec![payment(5, 2)]);
        apply_omr_sparse_window(&drk, &window).await.unwrap();
        assert_eq!(coins(&drk).await, 1);

        // UnifOMR passes 3..=5. The payment in 4 has no clue, so it is not seen.
        note_unifomr_scan(&drk, 0).unwrap();
        let missed = payment(7, 4);
        let window = scan_window(3..=5, false, vec![missed.clone()]);
        apply_omr_sparse_window(&drk, &window).await.unwrap();
        assert_eq!(coins(&drk).await, 1);
        assert_eq!(drk.get_last_scanned_block().unwrap().0, 5);

        // Off again: the scan goes back to 3, keeps the first coin and finds the second.
        assert_eq!(resume_trial_scan(&drk).unwrap(), (2, true));
        assert_eq!(drk.get_last_scanned_block().unwrap().0, 2);
        assert_eq!(coins(&drk).await, 1);
        let window = scan_window(3..=5, true, vec![missed]);
        apply_omr_sparse_window(&drk, &window).await.unwrap();
        assert_eq!(coins(&drk).await, 2);
        assert_eq!(resume_trial_scan(&drk).unwrap(), (5, false));
    });
}

#[test]
fn a_wallet_from_an_older_version_knows_where_unifomr_may_have_started() {
    with_test_wallet("unifomr-legacy", async |drk, _| {
        // Trial decryption is on: nothing suggests a gap, so nothing is scanned again.
        persist_scanned_height(&drk, 90).unwrap();
        assert_eq!(resume_trial_scan(&drk).unwrap(), (90, false));
    });
    with_test_wallet("unifomr-legacy-strict", async |drk, _| {
        // UnifOMR is on, and may have been since the birthday.
        persist_scanned_height(&drk, 90).unwrap();
        note_unifomr_scan(&drk, 40).unwrap();
        assert_eq!(resume_trial_scan(&drk).unwrap(), (39, true));
    });
    with_test_wallet("unifomr-reorg", async |drk, _| {
        // Blocks that a reorg replaced have not been trial-decrypted.
        persist_scanned_height(&drk, 90).unwrap();
        set_trial_scan_height(&drk, 90).unwrap();
        rewind_wallet_after_reorg(&drk, None, 80).await.unwrap();
        persist_scanned_height(&drk, 95).unwrap();
        assert_eq!(resume_trial_scan(&drk).unwrap(), (80, true));
    });
}

/// In strict UnifOMR mode nothing is trial-decrypted, so moving only that
/// height back never found the payments a new DAO key can read.
#[test]
fn a_key_that_came_later_moves_the_unifomr_scan_back_once() {
    with_test_wallet("unifomr-new-key", async |drk, _| {
        persist_scanned_height(&drk, 90).unwrap();
        note_unifomr_scan(&drk, 60).unwrap();
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (90, false));

        rescan_from(&drk, 40).unwrap();
        assert_eq!(trial_scan_height(&drk), Some(39));
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (39, true));
        assert_eq!(drk.get_last_scanned_block().unwrap().0, 39);
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (39, false));
        persist_scanned_height(&drk, 90).unwrap();
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (90, false));

        // A DAO that the scan has not reached yet changes nothing.
        rescan_from(&drk, 95).unwrap();
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (90, false));
    });
}

#[test]
fn rescan_from_keeps_the_earlier_unifomr_height() {
    with_test_wallet("unifomr-rescan-min", async |drk, _| {
        persist_scanned_height(&drk, 90).unwrap();
        rescan_from(&drk, 10).unwrap();
        rescan_from(&drk, 50).unwrap();
        assert_eq!(trial_scan_height(&drk), Some(9));
        assert_eq!(resume_unifomr_scan(&drk).unwrap(), (9, true));
    });
}

/// A wallet that starts at its birthday scans only the nullifiers after it. A
/// DAO proposal needs the tree that the chain has, with every one of them.
#[test]
fn a_proposal_gets_the_nullifiers_from_before_the_birthday() {
    use darkfi_sdk::crypto::smt::{MemoryStorageFp, PoseidonFp, SmtMemoryFp, EMPTY_NODES_FP};
    use darkfi_sdk::pasta::pallas;

    let nullifier = |n: u64| pallas::Base::from(n);
    let list = |height: u32, ns: &[u64]| {
        let bytes = |n: &u64| nullifier(*n).to_repr().to_vec();
        (height, ns.iter().map(bytes).collect::<Vec<_>>())
    };
    let mut chain = SmtMemoryFp::new(MemoryStorageFp::new(), PoseidonFp::new(), &EMPTY_NODES_FP);
    let all = [11u64, 12, 21, 41, 42];
    chain
        .insert_batch(all.map(|n| (nullifier(n), nullifier(n))).to_vec())
        .unwrap();

    with_test_wallet("nullifiers", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let root = || omr::open_money_smt(&drk).unwrap().root();
        let mut window = scan_window(3..=5, true, Vec::new());
        window.nullifier_updates = vec![list(4, &[41, 42])];
        apply_omr_sparse_window(&drk, &window).await.unwrap();
        assert_ne!(root(), chain.root());

        // A nullifier from a block that is no longer on the chain goes away.
        let mut tree = omr::open_money_smt(&drk).unwrap();
        tree.insert_batch(vec![(nullifier(99), nullifier(99))])
            .unwrap();
        omr::commit_money_smt(&mut tree).unwrap();

        let updates = [list(1, &[11, 12]), list(2, &[21]), list(4, &[41, 42])];
        merkle::install_nullifiers(&drk, &updates).unwrap();
        assert_eq!(root(), chain.root());
        assert!(merkle::install_nullifiers(&drk, &[(1, vec![vec![0xff; 32]])]).is_err());
        assert_eq!(root(), chain.root());
    });
}

/// The rewind wrote a value that drk cannot read back, and the wallet could
/// not load any coin from then on.
#[test]
fn a_reorg_that_undoes_a_payment_gives_the_coin_back() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{BaseBlind, FuncId, Keypair, ScalarBlind};
    use darkfi_sdk::pasta::pallas;

    with_test_wallet("reorg-spent", async |drk, _| {
        let keys = Keypair::random(&mut rand::rngs::OsRng);
        let note = MoneyNote {
            value: 5,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::from(0),
            coin_blind: BaseBlind::random(&mut rand::rngs::OsRng),
            value_blind: ScalarBlind::random(&mut rand::rngs::OsRng),
            token_blind: BaseBlind::random(&mut rand::rngs::OsRng),
            memo: Vec::new(),
        };
        let coin = CoinAttributes {
            public_key: keys.public,
            value: note.value,
            token_id: note.token_id,
            spend_hook: note.spend_hook,
            user_data: note.user_data,
            blind: note.coin_blind,
        }
        .to_coin();
        remember_own_output(&drk, 50, &coin, &note, &keys.secret)
            .await
            .unwrap();
        let owned = drk.get_coins(false).await.unwrap().remove(0).0;
        let nullifier = owned.nullifier();
        let own = [(nullifier.to_bytes(), (coin.to_bytes(), owned.leaf_position))];
        drk.mark_spent_coins(None, &own.into(), &[nullifier], &Some(90), "tx")
            .await
            .unwrap();
        persist_scanned_height(&drk, 95).unwrap();
        assert!(drk.get_coins(false).await.unwrap().is_empty());

        rewind_wallet_after_reorg(&drk, None, 80).await.unwrap();
        let coins = drk.get_coins(false).await.unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!((coins[0].2, coins[0].3), (false, None));
    });
}

#[test]
fn closing_a_wallet_empties_the_write_ahead_log() {
    with_test_wallet("checkpoint", async |drk, dir| {
        let wal = dir.join("wallet.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        let drk: DrkPtr = std::sync::Arc::new(smol::lock::RwLock::new(drk));
        checkpoint_wallet(&drk).await;
        assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);
    });
}

#[test]
fn a_sync_request_ends_the_retry_pause() {
    let engine = std::sync::Arc::new(SyncEngine::new("http://127.0.0.1:1".into()));
    let asker = std::sync::Arc::clone(&engine);
    let started = std::time::Instant::now();
    smol::block_on(smol::future::zip(
        idle_for_tip_or_timeout(&engine, RETRY_MAX_SECS),
        async move {
            smol::Timer::after(std::time::Duration::from_millis(500)).await;
            asker.request_sync();
        },
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(!engine.take_sync_request(), "one request, one extra cycle");
}

/// A coin of `value` paid to `keys`, with a call that a transaction can carry.
pub(super) fn payment_to(
    keys: &darkfi_sdk::crypto::Keypair,
    value: u64,
) -> (
    darkfi_money_contract::client::MoneyNote,
    darkfi_money_contract::model::Coin,
) {
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{BaseBlind, FuncId, ScalarBlind};
    use darkfi_sdk::pasta::pallas;

    let mut rng = rand::rngs::OsRng;
    let note = darkfi_money_contract::client::MoneyNote {
        value,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::from(0),
        coin_blind: BaseBlind::random(&mut rng),
        value_blind: ScalarBlind::random(&mut rng),
        token_blind: BaseBlind::random(&mut rng),
        memo: Vec::new(),
    };
    let coin = CoinAttributes {
        public_key: keys.public,
        value,
        token_id: note.token_id,
        spend_hook: note.spend_hook,
        user_data: note.user_data,
        blind: note.coin_blind,
    }
    .to_coin();
    (note, coin)
}

/// A wallet with one coin of 9 that a send reserved, and the change of 4 that
/// the wallet noted for that send. Returns the hash of the send.
pub(super) async fn reserve_for_send(drk: &drk::Drk) -> String {
    use darkfi_money_contract::{
        model::{Input, MoneyTransferParamsV1, Output},
        MoneyFunction,
    };
    use darkfi_sdk::crypto::{
        contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote, Keypair, MerkleNode,
    };
    use darkfi_sdk::{dark_tree::DarkLeaf, pasta::pallas, ContractCall};

    let mut rng = rand::rngs::OsRng;
    let keys = Keypair::random(&mut rng);
    drk.import_money_secrets(vec![keys.secret], &mut Vec::new())
        .await
        .unwrap();
    let (note, coin) = payment_to(&keys, 9);
    remember_own_output(drk, 50, &coin, &note, &keys.secret)
        .await
        .unwrap();
    let nullifier = drk.get_coins(false).await.unwrap()[0].0.nullifier();

    let (change, change_coin) = payment_to(&keys, 4);
    let (commit, token) = (pallas::Point::default(), pallas::Base::from(0));
    let params = MoneyTransferParamsV1 {
        inputs: vec![Input {
            value_commit: commit,
            token_commit: token,
            nullifier,
            merkle_root: MerkleNode::from(pallas::Base::from(1)),
            user_data_enc: pallas::Base::from(0),
            signature_public: keys.public,
            tx_local: false,
        }],
        outputs: vec![Output {
            value_commit: commit,
            token_commit: token,
            coin: change_coin,
            note: AeadEncryptedNote::encrypt(&change, &keys.public, &mut rng).unwrap(),
            tx_local: false,
        }],
    };
    let mut data = vec![MoneyFunction::TransferV1 as u8];
    data.extend(darkfi_serial::serialize(&params));
    let call = ContractCall {
        contract_id: *MONEY_CONTRACT_ID,
        data,
    };
    let tx = darkfi::tx::Transaction {
        calls: vec![DarkLeaf {
            data: call,
            parent_index: None,
            children_indexes: vec![],
        }],
        ..Default::default()
    };
    crate::transactions::PendingBroadcast::reserve(drk, &tx)
        .await
        .unwrap();
    drk.put_tx_history_record(&tx, "PendingBroadcast", None)
        .await
        .unwrap();
    remember_own_outputs_from_tx(drk, &tx).await.unwrap();
    tx.hash().to_string()
}

/// Values of the coins the wallet would spend.
pub(super) async fn spendable(drk: &DrkPtr) -> Vec<u64> {
    let coins = drk.read().await.get_coins(false).await.unwrap();
    coins.iter().map(|row| row.0.note.value).collect()
}

/// A send whose answer was lost kept its coins reserved for good when the
/// transaction never reached the chain.
#[test]
fn a_send_that_never_lands_gives_its_coins_back() {
    with_test_wallet("lost-send", async |drk, _| {
        let tx_hash = reserve_for_send(&drk).await;
        let drk: DrkPtr = std::sync::Arc::new(smol::lock::RwLock::new(drk));
        assert_eq!(
            spendable(&drk).await,
            [4],
            "the change was noted, the input is held"
        );
        let check = async |tip: u32, answer: Result<bool, String>| {
            let answer = &answer;
            reservations::release_lost_sends(&drk, tip, async |_| answer.clone()).await
        };

        // Absent at once is normal: an unconfirmed block may hold it.
        assert_eq!(check(100, Ok(false)).await, Ok(0));
        assert_eq!(check(109, Ok(false)).await, Ok(0));
        assert_eq!(check(110, Ok(false)).await, Ok(0));
        assert_eq!(check(129, Ok(false)).await, Ok(0));
        // No answer proves nothing.
        assert_eq!(check(130, Err("timed out".into())).await, Ok(0));
        assert_eq!(spendable(&drk).await, [4]);

        assert_eq!(check(131, Ok(false)).await, Ok(1));
        assert_eq!(
            spendable(&drk).await,
            [9],
            "the input is back, its change is gone"
        );
        let history = drk.read().await.get_txs_history().await.unwrap();
        assert_eq!(history, [(tx_hash, "Failed".to_string(), None)]);
        assert_eq!(check(200, Ok(false)).await, Ok(0));
    });
}

/// A rescan deletes the history and puts the own transactions back. One that
/// stopped half way lost them, and with them the hold on their coins. The coin
/// tree and the scan position were gone already, so the next sync has to reset
/// again instead of going on.
#[test]
fn a_rescan_that_fails_is_done_again() {
    with_test_wallet("rescan-fails", async |drk, _| {
        persist_scanned_height(&drk, 60).unwrap();
        let tx_hash = reserve_for_send(&drk).await;
        let sql = async |query| drk.wallet.exec_sql(query, vec![]).await.unwrap();
        sql("CREATE TRIGGER full BEFORE INSERT ON transactions_history \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
        .await;
        assert!(!rescan_pending(&drk).unwrap());

        let client = SyncEngine::new("http://127.0.0.1:1".into()).lightwallet_client();
        assert!(reset_for_rescan(&drk, &client).await.is_err());
        let sent = [(tx_hash, "PendingBroadcast".to_string(), None)];
        assert_eq!(drk.get_txs_history().await.unwrap(), sent);
        let coins = drk.get_coins(true).await.unwrap();
        let held: Vec<_> = coins.iter().map(|row| (row.0.note.value, row.2)).collect();
        assert_eq!(held, [(9, true), (4, false)]);
        assert!(rescan_pending(&drk).unwrap());

        sql("DROP TRIGGER full;").await;
        reset_for_rescan(&drk, &client).await.unwrap();
        assert_eq!(drk.get_txs_history().await.unwrap(), sent);
        assert!(drk.get_coins(true).await.unwrap().is_empty());
        assert_eq!(drk.get_last_scanned_block().unwrap().0, 0);
        set_rescan_pending(&drk, false).unwrap();
        assert!(!rescan_pending(&drk).unwrap());
    });
}

/// A rescan can follow a chain restart. A send of the old chain must not stay
/// `Confirmed` at a height where the new chain does not have it.
#[test]
fn a_rescan_confirms_the_own_sends_again() {
    with_test_wallet("rescan-confirmed", async |drk, _| {
        persist_scanned_height(&drk, 60).unwrap();
        let tx_hash = reserve_for_send(&drk).await;
        let (_, _, _, tx) = drk.get_tx_history_record(&tx_hash).await.unwrap();
        drk.put_tx_history_record(&tx, "Confirmed", Some(50))
            .await
            .unwrap();
        let engine = SyncEngine::new("http://127.0.0.1:1".into());
        reset_for_rescan(&drk, &engine.lightwallet_client())
            .await
            .unwrap();
        let history = drk.get_txs_history().await.unwrap();
        assert_eq!(history, [(tx_hash, "Reverted".to_string(), None)]);
    });
}

/// The app can be closed between a rewind and the next scanned block. A hash of
/// the old first block that stayed on disk would then undo every later scan.
#[test]
fn a_rewind_to_the_start_forgets_the_saved_block_hashes() {
    with_test_wallet("rewind-anchors", async |drk, _| {
        persist_scanned_height(&drk, 5).unwrap();
        save_block_anchors(&drk, &[(0, [1; 32]), (5, [2; 32])]).unwrap();
        rewind_wallet_after_reorg(&drk, None, 0).await.unwrap();
        assert_eq!(load_block_anchors(&drk, u32::MAX), []);
    });
}

/// The coins of a send came back spendable when a reorg or a rescan deleted them
/// and the scan found them again. The send could still be in the mempool, and a
/// rescan also dropped it from the history.
#[test]
fn a_pending_send_keeps_its_coins_when_they_are_found_again() {
    use darkfi_sdk::crypto::{note::AeadEncryptedNote, PublicKey};
    use darkfi_sdk::pasta::group::ff::PrimeField;

    for rescan in [false, true] {
        with_test_wallet("found-again", async |drk, _| {
            persist_scanned_height(&drk, 60).unwrap();
            let tx_hash = reserve_for_send(&drk).await;
            let coins = drk.get_coins(true).await.unwrap();
            let held = coins.iter().find(|row| row.2).unwrap().0.clone();
            if rescan {
                // A row nobody can read does not stop the rescan that repairs it.
                drk.wallet
                    .exec_sql(
                        "INSERT INTO transactions_history VALUES ('damaged', 'Confirmed', 7, X'00');",
                        vec![],
                    )
                    .await
                    .unwrap();
                let engine = SyncEngine::new("http://127.0.0.1:1".into());
                reset_for_rescan(&drk, &engine.lightwallet_client())
                    .await
                    .unwrap();
            } else {
                rewind_wallet_after_reorg(&drk, None, 40).await.unwrap();
            }
            assert!(drk.get_coins(true).await.unwrap().is_empty());
            let history = drk.get_txs_history().await.unwrap();
            assert_eq!(
                history,
                [(tx_hash.clone(), "PendingBroadcast".to_string(), None)]
            );

            let to = PublicKey::from_secret(held.secret);
            let note = AeadEncryptedNote::encrypt(&held.note, &to, &mut rand::rngs::OsRng).unwrap();
            let block = make_omr_block(
                50,
                [50; 32],
                [49; 32],
                [150; 32],
                held.coin.inner().to_repr(),
                darkfi_serial::serialize(&note),
                0,
            );
            let window = scan_window(41..=60, true, vec![block]);
            apply_omr_sparse_window(&drk, &window).await.unwrap();
            let coins = drk.get_coins(true).await.unwrap();
            let row = (coins[0].2, coins[0].3, coins[0].4.as_str());
            assert_eq!(row, (true, None, tx_hash.as_str()), "rescan: {rescan}");

            // It is still given back when the send never lands.
            let drk: DrkPtr = std::sync::Arc::new(smol::lock::RwLock::new(drk));
            for tip in [100, 110, 130] {
                reservations::release_lost_sends(&drk, tip, async |_| Ok(false))
                    .await
                    .unwrap();
            }
            assert_eq!(spendable(&drk).await, [9]);
        });
    }
}

/// Consensus does not compare a note with its coin. A payment of one atomic unit
/// could carry a note that claims any amount, and history showed that amount.
#[test]
fn a_note_that_does_not_match_its_coin_is_not_income() {
    use darkfi_money_contract::{
        model::{MoneyTransferParamsV1, Output},
        MoneyFunction,
    };
    use darkfi_sdk::crypto::{contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote, Keypair};
    use darkfi_sdk::{dark_tree::DarkLeaf, pasta::pallas, ContractCall};

    with_test_wallet("false-note", async |drk, _| {
        let keys = Keypair::random(&mut rand::rngs::OsRng);
        drk.import_money_secrets(vec![keys.secret], &mut Vec::new())
            .await
            .unwrap();
        let (honest, coin) = payment_to(&keys, 1);
        let (claim, _) = payment_to(&keys, 1_000_000);
        let (_, other_coin) = payment_to(&keys, 2);
        let output = |note, coin| Output {
            value_commit: pallas::Point::default(),
            token_commit: pallas::Base::from(0),
            coin,
            note: AeadEncryptedNote::encrypt(note, &keys.public, &mut rand::rngs::OsRng).unwrap(),
            tx_local: false,
        };
        let params = MoneyTransferParamsV1 {
            inputs: Vec::new(),
            outputs: vec![output(&honest, coin), output(&claim, other_coin)],
        };
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        data.extend(darkfi_serial::serialize(&params));
        let tx = darkfi::tx::Transaction {
            calls: vec![DarkLeaf {
                data: ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data,
                },
                parent_index: None,
                children_indexes: vec![],
            }],
            ..Default::default()
        };
        let hash = tx.hash().to_string();
        let net = crate::tx_inspect::net_value_atomic(&drk, &tx, &hash).await;
        assert_eq!(net, Ok(1));
        remember_own_outputs_from_tx(&drk, &tx).await.unwrap();
        let coins = drk.get_coins(true).await.unwrap();
        let values: Vec<u64> = coins.iter().map(|row| row.0.note.value).collect();
        assert_eq!(values, [1]);
    });
}

#[test]
fn a_send_the_server_still_has_keeps_its_coins() {
    with_test_wallet("pending-send", async |drk, _| {
        reserve_for_send(&drk).await;
        let drk: DrkPtr = std::sync::Arc::new(smol::lock::RwLock::new(drk));
        let check = async |tip: u32, known: bool| {
            reservations::release_lost_sends(&drk, tip, async |_| Ok(known)).await
        };
        assert_eq!(check(100, true).await, Ok(0));
        assert_eq!(check(110, false).await, Ok(0));
        // It was seen again, so the wait starts over.
        assert_eq!(check(130, true).await, Ok(0));
        assert_eq!(check(140, false).await, Ok(0));
        assert_eq!(check(159, false).await, Ok(0));
        assert_eq!(spendable(&drk).await, [4]);
        // A reset chain restarts the wait instead of holding the coins until
        // the new chain is as long as the old one.
        assert_eq!(check(20, false).await, Ok(0));
        assert_eq!(check(30, false).await, Ok(0));
        assert_eq!(check(50, false).await, Ok(1));
        assert_eq!(spendable(&drk).await, [9]);
    });
}

fn body_row(
    height: u32,
    hash: u8,
    prev_hash: u8,
) -> crate::lightwallet_client::CompactOutputBodyDto {
    crate::lightwallet_client::CompactOutputBodyDto {
        height,
        hash: vec![hash; 32],
        prev_hash: vec![prev_hash; 32],
        coin: Vec::new(),
        encrypted_note: Vec::new(),
        omr_clue: Vec::new(),
        omr_metadata_enc: Vec::new(),
        tx_hash: Vec::new(),
        func_code: 0,
        timestamp: 0,
    }
}

/// The wallet compared hashes only at the tip height, so a replacement chain
/// that was already longer went unnoticed.
#[test]
fn a_longer_replacement_chain_is_noticed() {
    let anchors = [(99, [9; 32]), (100, [10; 32])];
    let same = hashes_named_by(&[body_row(100, 10, 9), body_row(101, 11, 10)]);
    assert!(!chain_was_replaced(&anchors, &same, 101));
    let other = hashes_named_by(&[body_row(100, 77, 9), body_row(101, 78, 77)]);
    assert!(chain_was_replaced(&anchors, &other, 101));
    // At the edge of a padded bucket only the parent hash names block 100.
    let edge = hashes_named_by(&[body_row(101, 78, 77)]);
    assert!(chain_was_replaced(&anchors, &edge, 101));
    // A block the wallet is about to scan again is no contradiction.
    assert!(!chain_was_replaced(&anchors, &other, 100));
}

#[test]
fn a_reorg_during_a_restart_is_noticed() {
    with_test_wallet("reorg-restart", async |drk, _| {
        persist_scanned_height(&drk, 100).unwrap();
        save_block_anchors(&drk, &[(99, [9; 32]), (100, [10; 32])]).unwrap();

        // A new engine, as after a restart. The tip is at the scanned height.
        let engine = SyncEngine::new("http://127.0.0.1:9067".into());
        assert!(
            !engine.update_chain_tip_hash(100, &[77; 32]),
            "nothing to compare with"
        );
        let engine = SyncEngine::new("http://127.0.0.1:9067".into());
        engine.restore_accepted_blocks(load_block_anchors(&drk, 100));
        assert!(engine.update_chain_tip_hash(100, &[77; 32]));

        // Rolling back keeps the anchors below, also on disk.
        rewind_wallet_after_reorg(&drk, None, 99).await.unwrap();
        engine.rewind_to_height(99);
        assert_eq!(engine.recent_accepted_blocks(), [(99, [9; 32])]);
        assert_eq!(load_block_anchors(&drk, u32::MAX), [(99, [9; 32])]);
    });
}

#[test]
fn a_rollback_goes_to_the_newest_block_still_on_the_chain() {
    let anchors = [(98, [8; 32]), (99, [9; 32]), (100, [10; 32])];
    let served = |good: u32| {
        move |height: u32| {
            let hash = if height <= good {
                height as u8 - 90
            } else {
                77
            };
            std::future::ready(Ok(vec![hash; 32]))
        }
    };
    smol::block_on(async {
        let newest = newest_anchor_on_chain(&anchors, 100, 120, 94, served(99)).await;
        assert_eq!(newest, Ok(99));
        // Every anchor is gone: the old guess of 94 could still be above the fork.
        let newest = newest_anchor_on_chain(&anchors, 100, 120, 94, served(1)).await;
        assert_eq!(newest, Ok(0));
        let newest = newest_anchor_on_chain(&[], 100, 120, 94, served(1)).await;
        assert_eq!(newest, Ok(94));
        let missing = async |_| Err("GetBlock RPC: Block not found at height 1".to_string());
        assert_eq!(
            newest_anchor_on_chain(&anchors, 100, 120, 94, missing).await,
            Ok(0)
        );
        let offline = async |_| Err("GetBlock RPC: transport error".to_string());
        assert!(newest_anchor_on_chain(&anchors, 100, 120, 94, offline)
            .await
            .is_err());
    });
}

struct FakeChain {
    tip: u32,
    /// Blocks from this height on were replaced.
    fork: u32,
    asked: std::sync::Mutex<Vec<Vec<u32>>>,
}

impl FakeChain {
    fn hash(&self, height: u32) -> Vec<u8> {
        vec![if height >= self.fork { 0xFF } else { 1 }; 32]
    }
}

impl continuity::ChainProbe for FakeChain {
    async fn tip(&self) -> Result<crate::lightwallet_client::ChainTipNotice, String> {
        Ok(crate::lightwallet_client::ChainTipNotice {
            height: self.tip,
            hash: self.hash(self.tip),
            prev_hash: self.hash(self.tip - 1),
            timestamp: 0,
        })
    }

    async fn hashes(&self, heights: &[u32]) -> Result<Vec<(u32, Vec<u8>)>, String> {
        self.asked.lock().unwrap().push(heights.to_vec());
        Ok(heights.iter().map(|h| (*h, self.hash(*h))).collect())
    }

    async fn snapshot_hash(&self, height: u32) -> Result<Vec<u8>, String> {
        self.asked.lock().unwrap().push(vec![height]);
        Ok(self.hash(height))
    }
}

#[test]
fn strict_unifomr_notices_a_replaced_chain_without_naming_its_cursor() {
    let anchors = [(2048, [1; 32]), (2100, [1; 32])];
    let check = |tip: u32, fork: u32| {
        let chain = FakeChain {
            tip,
            fork,
            asked: Default::default(),
        };
        let replaced = smol::block_on(strict_chain_was_replaced(&chain, &anchors, tip)).unwrap();
        (replaced, chain.asked.into_inner().unwrap())
    };
    assert_eq!(check(2101, 2101), (false, vec![]));
    assert_eq!(check(2101, 2100), (true, vec![]));
    // The heights follow from the tip, not from the 2100 the wallet scanned.
    let near: Vec<u32> = (2078..=2110).collect();
    assert_eq!(check(2110, 2101), (false, vec![near.clone()]));
    assert_eq!(check(2110, 2100), (true, vec![near]));
    // Far behind: only the public snapshot height.
    assert_eq!(check(9000, 2040), (true, vec![vec![2048]]));
    assert_eq!(check(9000, 2050), (false, vec![vec![2048]]));
}

#[test]
fn old_anchors_thin_out_to_the_snapshot_heights() {
    let engine = SyncEngine::new("http://127.0.0.1:9067".into());
    for height in 1000..=2100u32 {
        engine.record_accepted_block(height, &[1; 32]);
    }
    let heights: Vec<u32> = engine
        .recent_accepted_blocks()
        .iter()
        .map(|a| a.0)
        .collect();
    let mut expected = vec![1024, 2048];
    expected.extend(2069..=2100);
    assert_eq!(heights, expected);
}

/// A send that a reorg undid can still be in the mempool. And when the wallet
/// file cannot be read, no coin may be taken for a free one.
#[test]
fn inputs_of_a_reverted_send_stay_reserved() {
    with_test_wallet("reverted-inputs", async |drk, _| {
        let tx_hash = reserve_for_send(&drk).await;
        let coins = drk.get_coins(true).await.unwrap();
        let spent = coins.iter().find(|row| row.2).unwrap().0.nullifier();
        let history = [(tx_hash.clone(), "Reverted".to_string(), None)];
        let inputs = reservations::inputs_of_pending_sends(&drk, &history).await;
        assert_eq!(
            inputs.unwrap().get(spent.to_bytes().as_slice()),
            Some(&tx_hash)
        );
        drk.wallet
            .exec_sql("DROP TABLE transactions_history;", vec![])
            .await
            .unwrap();
        let inputs = reservations::inputs_of_pending_sends(&drk, &history).await;
        assert!(inputs.is_err());
    });
}

/// A spend the wallet cannot read must stop the scan. Going on would leave the
/// coin in the balance for good.
#[test]
fn a_window_with_a_broken_nullifier_does_not_move_the_cursor() {
    with_test_wallet("broken-nullifier", async |drk, _| {
        persist_scanned_height(&drk, 60).unwrap();
        for broken in [vec![1; 31], vec![0xff; 32]] {
            let mut window = scan_window(61..=61, true, Vec::new());
            window.precomputed_hits = Some(Default::default());
            window.nullifier_updates = vec![(61, vec![broken])];
            let err = apply_omr_sparse_window(&drk, &window).await.unwrap_err();
            assert!(err.contains("Invalid nullifier at height 61"), "{err}");
            assert_eq!(drk.get_last_scanned_block().unwrap().0, 60);
        }
    });
}

#[test]
fn size_omr_window_halves_when_padded_range_crosses_max_range() {
    // At window = 4096, pad_block_range(100, 4195, 20_000) returns (0, 8191),
    // which exceeds max_range = 4096; halving to 2048 yields (0, 4095).
    let (scan_end, padded_start, padded_end) = size_omr_window(100, 20_000, 4096);
    assert_eq!((scan_end, padded_start, padded_end), (2147, 0, 4095));
    assert!(padded_end - padded_start < 4096);
}

#[test]
fn size_omr_window_halves_repeatedly_to_fit_max_range() {
    assert_eq!(size_omr_window(0, 20_000, 10_000), (4095, 0, 4095));
    assert_eq!(size_omr_window(0, 20_000, 2048), (2047, 0, 2047));
    assert_eq!(size_omr_window(0, 20_000, 1024), (1023, 0, 1023));
}

#[test]
fn size_omr_window_stops_halving_at_single_block_when_max_range_below_min_bucket() {
    // Even a single block pads to MIN_BUCKET_SIZE (1024 > 512), so the loop
    // must halve all the way down to window = 1 and return scan_end = scan_start.
    assert_eq!(size_omr_window(0, 20_000, 512), (0, 0, 1023));
}

#[test]
fn size_omr_window_clamps_to_tip() {
    assert_eq!(size_omr_window(100, 500, 1024), (500, 0, 500));
}
