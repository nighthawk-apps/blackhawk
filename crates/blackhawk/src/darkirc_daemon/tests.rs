use super::*;
use darkfi_serial::serialize_async;

/// Held by every test that starts the process-wide daemon or touches its
/// status, stop channel or shared session, so one cannot steal another's.
static DAEMON_LIFECYCLE_TEST_MUTEX: Mutex<()> = Mutex::new(());

fn lock_daemon_lifecycle() -> std::sync::MutexGuard<'static, ()> {
    DAEMON_LIFECYCLE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Waits until the daemon status is one of `statuses` and returns it, or
/// returns the last status seen once `within` has passed.
fn wait_for_daemon_status(statuses: &[u8], within: std::time::Duration) -> u8 {
    let deadline = std::time::Instant::now() + within;
    loop {
        let status = DAEMON_STATUS.load(Ordering::SeqCst);
        if statuses.contains(&status) || std::time::Instant::now() >= deadline {
            return status;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// An in-process stop must release the DAG store so the next start can open
/// it. The P2P protocol registry used to hold the EventGraph strongly while
/// the EventGraph held P2P; neither was ever dropped, the store kept its
/// lock, and every later start failed with `open kvdb` until the process was
/// killed.
#[test]
fn stop_releases_the_datastore_for_an_in_process_restart() {
    let _lifecycle = lock_daemon_lifecycle();
    // A start records the process-wide datastore path, which the DM tests
    // expect to be unset.
    let _dm = DM_TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    struct ForgetDatastore(PathBuf);
    impl Drop for ForgetDatastore {
        fn drop(&mut self) {
            if let Ok(mut path) = DATASTORE_PATH.write() {
                *path = None;
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "darkirc-restart-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _cleanup = ForgetDatastore(dir.clone());
    // Tor through a closed loopback port: every dial is refused locally, so
    // nothing leaves the host and the daemon idles in `waiting_for_peers`.
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("pick a loopback port")
        .port();

    for round in 1..=2 {
        start_darkirc_inner(
            dir.to_string_lossy().into_owned(),
            crate::DarkircTransport::Tor,
            closed_port,
            None,
        )
        .unwrap_or_else(|e| panic!("start {round}: {e}"));
        let status = wait_for_daemon_status(
            &[STATUS_RUNNING, STATUS_FAILED],
            std::time::Duration::from_secs(60),
        );
        assert_eq!(
            status,
            STATUS_RUNNING,
            "start {round} did not come up (status {}, phase {})",
            darkirc_status(),
            darkirc_connection_phase()
        );
        stop_darkirc().unwrap();
        let status =
            wait_for_daemon_status(&[STATUS_NOT_RUNNING], std::time::Duration::from_secs(15));
        assert_eq!(status, STATUS_NOT_RUNNING, "stop {round} did not finish");
    }

    // Nothing else may hold the store once the daemon reports stopped.
    let reopened = kvdb_overlay::Database::open_default(&dir);
    assert!(
        reopened.is_ok(),
        "the stopped daemon still holds the datastore lock"
    );
    drop(reopened);
}

#[test]
fn datastore_reopens_after_the_previous_handle_is_dropped() {
    let dir = std::env::temp_dir().join(format!(
        "darkirc-reopen-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let held = kvdb_overlay::Database::open_default(&dir).expect("first open");
    assert!(
        kvdb_overlay::Database::open_default(&dir).is_err(),
        "a second open must fail while the first handle still holds the lock"
    );
    drop(held);
    kvdb_overlay::Database::open_default(&dir).expect("reopen after drop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fresh_stop_is_kept_and_a_stuck_stop_can_be_replaced() {
    assert!(!may_replace_daemon(STATUS_RUNNING, None));
    assert!(!may_replace_daemon(STATUS_STARTING, Some(60_000)));
    assert!(!may_replace_daemon(STATUS_STOPPING, Some(0)));
    assert!(!may_replace_daemon(
        STATUS_STOPPING,
        Some(STUCK_STOP_MS - 1)
    ));
    assert!(may_replace_daemon(STATUS_STOPPING, Some(STUCK_STOP_MS)));
    assert!(may_replace_daemon(STATUS_STOPPING, None));
    assert!(may_replace_daemon(STATUS_FAILED, None));
    assert!(may_replace_daemon(STATUS_NOT_RUNNING, None));
}

#[test]
fn a_late_thread_does_not_own_a_newer_generation() {
    assert!(daemon_generation_owns(4, 4));
    assert!(!daemon_generation_owns(4, 5));
}

/// A public-channel PRIVMSG produced by upstream `darkirc` is serialized as
/// `version | msg_type | channel | nick | msg`. This buffer is hand-encoded
/// in that exact layout (u8 + VarInt-prefixed UTF-8 strings) so the test
/// fails if the struct field order/count ever drifts from upstream.
fn upstream_public_privmsg_bytes() -> Vec<u8> {
    let mut bytes = vec![0x00u8, 0x00u8]; // version = 0, msg_type = 0
    for s in ["#dev", "alice", "hello world"] {
        bytes.push(s.len() as u8); // VarInt length (single byte for <0xFD)
        bytes.extend_from_slice(s.as_bytes());
    }
    bytes
}

#[test]
fn deserializes_upstream_public_channel_wire_format() {
    let bytes = upstream_public_privmsg_bytes();
    let (msg, consumed): (Privmsg, usize) =
        smol::block_on(deserialize_async_partial(&bytes)).expect("deserialize");

    assert_eq!(msg.version, 0);
    assert_eq!(msg.msg_type, 0);
    assert_eq!(msg.channel, "#dev");
    assert_eq!(msg.nick, "alice");
    assert_eq!(msg.msg, "hello world");
    assert_eq!(consumed, bytes.len());
}

#[test]
fn serialized_output_matches_upstream_layout() {
    let msg = new_privmsg("#dev".into(), "alice".into(), "hello world".into());
    let encoded = smol::block_on(serialize_async(&msg));
    // The first two bytes MUST be the version/msg_type prefix.
    assert_eq!(&encoded[..2], &[0x00, 0x00]);
    assert_eq!(encoded, upstream_public_privmsg_bytes());
}

#[test]
fn round_trips_through_serialize_deserialize() {
    let original = new_privmsg("#math".into(), "bob".into(), "2+2=4".into());
    let encoded = smol::block_on(serialize_async(&original));
    let (decoded, _): (Privmsg, usize) =
        smol::block_on(deserialize_async_partial(&encoded)).expect("deserialize");
    assert_eq!(decoded.version, original.version);
    assert_eq!(decoded.msg_type, original.msg_type);
    assert_eq!(decoded.channel, original.channel);
    assert_eq!(decoded.nick, original.nick);
    assert_eq!(decoded.msg, original.msg);
}

#[test]
fn tor_socks5_seeds_use_proxy_authority_and_onion_path() {
    let auth = crate::transport_manager::current_socks_auth();
    let seeds = tor_socks5_seeds(9050);
    assert_eq!(seeds.len(), DARKIRC_ONION_SEEDS.len());

    for (seed, onion) in seeds.iter().zip(DARKIRC_ONION_SEEDS.iter()) {
        // Scheme + proxy authority must point at the local Tor SOCKS proxy
        // with RFC 1929 credentials so darkfi's socks5 dialer authenticates.
        assert_eq!(seed.scheme(), "socks5");
        assert_eq!(seed.username(), auth.username);
        assert_eq!(seed.password(), Some(auth.password.as_str()));
        assert_eq!(seed.host_str(), Some("127.0.0.1"));
        assert_eq!(seed.port(), Some(9050));
        // The onion destination must live in the path (proxy semantics).
        assert_eq!(seed.path(), format!("/{onion}"));
        assert!(seed.path().ends_with(":9601"));
    }
}

#[test]
fn tor_socks5_seeds_honor_custom_proxy_port() {
    let seeds = tor_socks5_seeds(9150);
    assert!(seeds.iter().all(|s| s.port() == Some(9150)));
}

#[test]
fn nym_plan_proxies_clearnet_seeds_and_peers_through_nym() {
    let plan = transport_plan(crate::DarkircTransport::Nym, 1080);
    assert_eq!(plan.profile_name, "socks5+tls");
    assert_eq!(plan.seeds.len(), DARKIRC_CLEARNET_SEEDS.len());
    for seed in &plan.seeds {
        assert_eq!(seed.scheme(), "socks5+tls");
        assert_eq!(seed.host_str(), Some("127.0.0.1"));
        assert_eq!(seed.port(), Some(1080));
        assert!(seed.path().ends_with(".dark.fi:9600"), "{seed}");
    }
    assert_eq!(plan.mixed_profiles, vec!["tcp+tls".to_string()]);
    let proxy = plan.nym_socks5_proxy.unwrap();
    assert_eq!(
        (proxy.scheme(), proxy.host_str(), proxy.port()),
        ("socks5", Some("127.0.0.1"), Some(1080))
    );
    assert!(plan.tor_socks5_proxy.is_none());
    assert!(plan.slow_links);
}

#[test]
fn nym_plan_mixes_discovered_tcp_tls_peers_via_nym_proxy() {
    let plan = transport_plan(crate::DarkircTransport::Nym, 1080);
    let peer = url::Url::parse("tcp+tls://203.0.113.7:9600").unwrap();
    let routes = darkfi::net::hosts::HostContainer::mix_host(
        &peer,
        &[plan.profile_name.to_string()],
        &plan.mixed_profiles,
        &plan.tor_socks5_proxy,
        &plan.nym_socks5_proxy,
    );
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].scheme(), "socks5+tls");
    assert_eq!(routes[0].port(), Some(1080));
    assert_eq!(routes[0].path(), "/203.0.113.7:9600");
    let onion = url::Url::parse(
        "tor://abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion:9601",
    )
    .unwrap();
    assert!(darkfi::net::hosts::HostContainer::mix_host(
        &onion,
        &[plan.profile_name.to_string()],
        &plan.mixed_profiles,
        &plan.tor_socks5_proxy,
        &plan.nym_socks5_proxy,
    )
    .is_empty());
}

#[test]
fn tor_and_direct_plans_are_unchanged() {
    let tor = transport_plan(crate::DarkircTransport::Tor, 9050);
    assert_eq!(tor.profile_name, "socks5");
    assert_eq!(tor.mixed_profiles, vec!["tor".to_string()]);
    assert!(tor.nym_socks5_proxy.is_none());
    let direct = transport_plan(crate::DarkircTransport::Direct, 0);
    assert_eq!(direct.profile_name, "tcp+tls");
    assert!(direct.seeds.iter().all(|s| s.scheme() == "tcp+tls"));
    assert!(direct.mixed_profiles.is_empty() && !direct.slow_links);
}

#[test]
fn outbound_hud_json_pads_three_sleeping_slots() {
    let json = format_outbound_slots_json(0, false);
    assert_eq!(
        json,
        r#"[{"slot":0,"state":"sleeping"},{"slot":1,"state":"sleeping"},{"slot":2,"state":"sleeping"}]"#
    );
}

#[test]
fn outbound_hud_json_never_includes_peer_urls() {
    let json = format_outbound_slots_json(1, true);
    assert!(!json.contains("url"));
    assert!(json.contains(r#""state":"connected""#));
    assert!(json.contains(r#""state":"handshake""#));
}

#[test]
fn outbound_slots_api_when_daemon_stopped_is_sleeping_hud() {
    let _lifecycle = lock_daemon_lifecycle();
    let json = darkirc_outbound_slots();
    assert!(json.contains("sleeping"));
    assert!(json.contains("\"slot\":2"));
}

#[test]
fn public_channel_privmsg_stays_plaintext() {
    let mut msg = new_privmsg("#dev".into(), "alice".into(), "hello".into());
    try_encrypt_privmsg(&mut msg).unwrap();
    assert_eq!(msg.channel, "#dev");
    assert_eq!(msg.msg, "hello");
}

static DM_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn dm_encrypts_channel_nick_and_message() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    let kp = crate::generate_dm_keypair();
    let sk = bs58::decode(&kp.secret_b58).into_vec().unwrap();
    let pk = bs58::decode(&kp.public_b58).into_vec().unwrap();
    register_dm_contact("bob".into(), sk, pk, None).unwrap();
    let mut msg = new_privmsg("bob".into(), "alice".into(), "hello".into());
    try_encrypt_privmsg(&mut msg).unwrap();
    assert_ne!(msg.channel, "bob");
    assert_ne!(msg.nick, "alice");
    assert_ne!(msg.msg, "hello");
    clear_dm_contacts();
}

#[test]
fn dm_register_encrypt_decrypt_unregister_clear_in_memory_only() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    // Ensure zero disk datastore path is needed or touched.
    assert!(current_datastore_path().is_none());

    let alice = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let alice_sk = bs58::decode(&alice.secret_b58).into_vec().unwrap();
    let alice_pk = bs58::decode(&alice.public_b58).into_vec().unwrap();
    let bob_sk = bs58::decode(&bob.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();

    // Alice registers Bob, encrypts a DM in memory.
    register_dm_contact("bob".into(), alice_sk, bob_pk, None).unwrap();
    let mut wire = new_privmsg("bob".into(), "alice".into(), "secret hello".into());
    try_encrypt_privmsg(&mut wire).unwrap();

    // Now unregister Bob on Alice's side -> cannot send or decrypt.
    unregister_dm_contact("bob".into());
    let mut blocked = new_privmsg("bob".into(), "alice".into(), "blocked".into());
    assert!(try_encrypt_privmsg(&mut blocked).is_err());
    assert!(present_privmsg(wire.clone()).is_none());

    // Bob registers Alice in memory -> decrypts Alice's wire message cleanly.
    register_dm_contact("alice".into(), bob_sk, alice_pk, None).unwrap();
    let decrypted = present_privmsg(wire.clone()).expect("bob decrypts alice DM");
    assert_eq!(decrypted.channel, "alice");
    assert_eq!(decrypted.nick, "alice");
    assert_eq!(decrypted.msg, "secret hello");
    assert!(!decrypted.is_outgoing);

    // clear_dm_contacts wipes everything from memory.
    clear_dm_contacts();
    assert!(present_privmsg(wire).is_none());
}

#[test]
fn undecryptable_foreign_dm_is_dropped_not_forwarded_raw() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();

    let alice = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let carol = crate::generate_dm_keypair();
    let alice_sk = bs58::decode(&alice.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();
    let carol_sk = bs58::decode(&carol.secret_b58).into_vec().unwrap();
    let carol_pk = bs58::decode(&carol.public_b58).into_vec().unwrap();

    // Alice encrypts to Bob.
    register_dm_contact("bob".into(), alice_sk, bob_pk, None).unwrap();
    let mut wire = new_privmsg("bob".into(), "alice".into(), "for bob only".into());
    try_encrypt_privmsg(&mut wire).unwrap();
    clear_dm_contacts();

    // Carol only has a contact with herself; foreign DM for Bob MUST drop cleanly.
    register_dm_contact("dave".into(), carol_sk, carol_pk, None).unwrap();
    assert!(present_privmsg(wire).is_none());
    clear_dm_contacts();
}

#[test]
fn dm_register_rejects_empty_nick_and_short_key() {
    let empty = register_dm_contact(String::new(), vec![0; 32], vec![0; 32], None);
    assert!(empty.is_err());
    let hash_prefix = register_dm_contact("#bob".into(), vec![1; 32], vec![2; 32], None);
    assert!(hash_prefix.is_err());
    let short = register_dm_contact("bob".into(), vec![1; 16], vec![0; 32], None);
    assert!(short.is_err());
}

#[test]
fn bounded_id_set_caps_size_and_evicts_oldest() {
    let mut set = BoundedIdSet::new(3);
    assert!(set.insert("e1".into()));
    assert!(!set.insert("e1".into()));
    assert!(set.insert("e2".into()));
    assert!(set.insert("e3".into()));
    assert!(set.insert("e4".into()));
    assert_eq!(set.set.len(), 3);
    assert!(!set.set.contains("e1"));
    assert!(set.set.contains("e2"));
    assert!(set.set.contains("e4"));
}

#[test]
fn configure_darkirc_clamps_dags_and_sets_fast_mode() {
    configure_darkirc(0, true);
    assert_eq!(
        DARKIRC_DAGS_COUNT.load(Ordering::Relaxed),
        DARKIRC_MAX_DAGS as u32
    );
    assert!(DARKIRC_FAST_MODE.load(Ordering::Relaxed));

    configure_darkirc(6, false);
    assert_eq!(DARKIRC_DAGS_COUNT.load(Ordering::Relaxed), 6);
    assert!(!DARKIRC_FAST_MODE.load(Ordering::Relaxed));

    configure_darkirc(999, false);
    assert_eq!(
        DARKIRC_DAGS_COUNT.load(Ordering::Relaxed),
        DARKIRC_MAX_DAGS as u32
    );
}

#[test]
fn dm_decrypt_rejects_non_zero_channel_sentinel() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    let alice = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let alice_sk = bs58::decode(&alice.secret_b58).into_vec().unwrap();
    let alice_pk = bs58::decode(&alice.public_b58).into_vec().unwrap();
    let bob_sk = bs58::decode(&bob.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();

    let a_sk = crypto_box::SecretKey::from_slice(&alice_sk).unwrap();
    let b_pk = crypto_box::PublicKey::from_slice(&bob_pk).unwrap();
    let saltbox = crypto_box::ChaChaBox::new(&b_pk, &a_sk);
    let self_box = crypto_box::ChaChaBox::new(&a_sk.public_key(), &a_sk);
    let bad_channel = Privmsg {
        version: PRIVMSG_VERSION,
        msg_type: PRIVMSG_MSG_TYPE,
        channel: irc2::crypto::saltbox::encrypt(&saltbox, b"not-zero-sentinel"),
        nick: irc2::crypto::saltbox::encrypt(&self_box, &[0x00; MAX_NICK_LEN]),
        msg: irc2::crypto::saltbox::encrypt(&saltbox, b"hello"),
    };

    register_dm_contact("alice".into(), bob_sk, alice_pk, None).unwrap();
    assert!(present_privmsg(bad_channel).is_none());
    clear_dm_contacts();
}

#[test]
fn needs_dag_refresh_detects_wall_clock_suspend_skew() {
    let threshold = std::time::Duration::from_secs(3600);
    // Short monotonic and short wall -> no refresh
    assert!(!needs_dag_refresh(
        std::time::Duration::from_secs(30),
        Some(std::time::Duration::from_secs(30)),
        threshold,
    ));
    // Suspended > 1h: monotonic barely moved, wall jumped > 1h -> refresh
    assert!(needs_dag_refresh(
        std::time::Duration::from_secs(30),
        Some(std::time::Duration::from_secs(3700)),
        threshold,
    ));
    // Normal uptime >= 1h with backwards wall clock -> still refreshes on monotonic
    assert!(needs_dag_refresh(
        std::time::Duration::from_secs(3600),
        None,
        threshold,
    ));
}

/// The ML-KEM-768 card key a contact with this DM secret publishes.
fn card_pq(card: &crate::nhid::ParsedContactCard) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(card.pq_public_b64.as_deref().unwrap())
        .unwrap()
}

fn pq_of(dm_secret: &[u8]) -> Vec<u8> {
    blackhawk_pq::dm::DmKem::from_dm_secret(dm_secret.try_into().unwrap())
        .public_key()
        .to_vec()
}

#[test]
fn dm_ratchet_is_post_quantum_and_stock_contacts_stay_plain() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    crate::ratchet::clear_outgoing_echo_cache();

    let alice = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let alice_sk = bs58::decode(&alice.secret_b58).into_vec().unwrap();
    let alice_pk = bs58::decode(&alice.public_b58).into_vec().unwrap();
    let bob_sk = bs58::decode(&bob.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();
    let a_sk = crypto_box::SecretKey::from_slice(&alice_sk).unwrap();
    let b_sk = crypto_box::SecretKey::from_slice(&bob_sk).unwrap();
    let a_pk = crypto_box::PublicKey::from_slice(&alice_pk).unwrap();
    let b_pk = crypto_box::PublicKey::from_slice(&bob_pk).unwrap();
    let inner = |from_sk: &crypto_box::SecretKey, to_pk: &crypto_box::PublicKey, msg: &Privmsg| {
        let raw = irc2::crypto::saltbox::try_decrypt(
            &crypto_box::ChaChaBox::new(to_pk, from_sk),
            &bs58::decode(&msg.msg).into_vec().unwrap(),
        )
        .unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    };

    // 1. Nighthawk to Nighthawk: Alice has Bob's card key, so she ratchets.
    register_dm_contact(
        "bob".into(),
        alice_sk.clone(),
        bob_pk.clone(),
        Some(pq_of(&bob_sk)),
    )
    .unwrap();
    let mut outgoing = new_privmsg("bob".into(), "alice_nick".into(), "secret #1".into());
    try_encrypt_privmsg(&mut outgoing).unwrap();
    assert!(inner(&a_sk, &b_pk, &outgoing).starts_with(crate::ratchet::NHDR_PREFIX));

    // A contact registered without a card key cannot read ratchet DMs.
    clear_dm_contacts();
    register_dm_contact("alice".into(), bob_sk.clone(), alice_pk.clone(), None).unwrap();
    assert!(present_privmsg(outgoing.clone()).is_none());

    // Bob with Alice's card key reads it and ratchets his reply.
    clear_dm_contacts();
    register_dm_contact(
        "alice".into(),
        bob_sk.clone(),
        alice_pk.clone(),
        Some(pq_of(&alice_sk)),
    )
    .unwrap();
    let shown = present_privmsg(outgoing).expect("bob decrypts the post-quantum ratchet DM");
    assert_eq!(shown.channel, "alice");
    assert_eq!(shown.msg, "secret #1");
    assert!(!shown.is_outgoing);
    let mut bob_reply = new_privmsg("alice".into(), "bob_nick".into(), "bob reply 1".into());
    try_encrypt_privmsg(&mut bob_reply).unwrap();
    assert!(inner(&b_sk, &a_pk, &bob_reply).starts_with(crate::ratchet::NHDR_PREFIX));

    // A plain saltbox DM claiming to be from the Nighthawk contact is a downgrade: refused.
    let mut forged = new_privmsg("bob".into(), "alice_nick".into(), "plain from alice".into());
    clear_dm_contacts();
    register_dm_contact("bob".into(), alice_sk.clone(), bob_pk.clone(), None).unwrap();
    try_encrypt_privmsg(&mut forged).unwrap();
    clear_dm_contacts();
    register_dm_contact(
        "alice".into(),
        bob_sk.clone(),
        alice_pk.clone(),
        Some(pq_of(&alice_sk)),
    )
    .unwrap();
    assert!(present_privmsg(forged).is_none());

    // 2. Stock DarkIRC contact (no card key): plain saltbox both ways.
    clear_dm_contacts();
    register_dm_contact("stock_bob".into(), alice_sk.clone(), bob_pk.clone(), None).unwrap();
    let mut stock_msg = new_privmsg("stock_bob".into(), "alice".into(), "plain hello".into());
    try_encrypt_privmsg(&mut stock_msg).unwrap();
    assert_eq!(inner(&a_sk, &b_pk, &stock_msg), "plain hello");
    clear_dm_contacts();
    register_dm_contact("stock_alice".into(), bob_sk, alice_pk, None).unwrap();
    let plain = present_privmsg(stock_msg).expect("stock DM reads as plain saltbox");
    assert_eq!(plain.msg, "plain hello");
    clear_dm_contacts();
    crate::ratchet::clear_outgoing_echo_cache();
}

#[test]
fn plain_saltbox_acks_are_refused_and_sent_acks_skip_the_echo_cache() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    crate::ratchet::clear_outgoing_echo_cache();

    let alice = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let alice_sk = bs58::decode(&alice.secret_b58).into_vec().unwrap();
    let alice_pk = bs58::decode(&alice.public_b58).into_vec().unwrap();
    let bob_sk = bs58::decode(&bob.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();
    let a_secret: [u8; 32] = alice_sk.clone().try_into().unwrap();
    let b_public: [u8; 32] = bob_pk.clone().try_into().unwrap();
    // The `NHDR1:` frame inside Alice's outer saltbox to Bob.
    let nhdr_wire = |msg: &Privmsg| {
        let saltbox = crypto_box::ChaChaBox::new(
            &crypto_box::PublicKey::from(b_public),
            &crypto_box::SecretKey::from(a_secret),
        );
        let raw = irc2::crypto::saltbox::try_decrypt(
            &saltbox,
            &bs58::decode(&msg.msg).into_vec().unwrap(),
        )
        .unwrap();
        String::from_utf8(raw).unwrap()
    };
    let id = delivery::new_message_id();
    let ack = delivery::ack(&id);

    // 1. `NHACK1:` in a plain saltbox DM from a stock contact is shown as
    //    text, never taken as a delivery acknowledgement.
    register_dm_contact("bob".into(), alice_sk.clone(), bob_pk.clone(), None).unwrap();
    let mut spoof = new_privmsg("bob".into(), "alice_nick".into(), ack.clone());
    try_encrypt_privmsg(&mut spoof).unwrap();
    clear_dm_contacts();
    register_dm_contact("alice".into(), bob_sk.clone(), alice_pk.clone(), None).unwrap();
    let shown = present_privmsg(spoof.clone()).expect("stock DM reads as plain saltbox");
    assert_eq!(shown.ack_for, None);
    assert_eq!(shown.message_id, None);
    assert_eq!(shown.msg, ack);

    // 2. The same frame from a Nighthawk contact is a downgrade: dropped.
    clear_dm_contacts();
    register_dm_contact(
        "alice".into(),
        bob_sk.clone(),
        alice_pk.clone(),
        Some(pq_of(&alice_sk)),
    )
    .unwrap();
    assert!(present_privmsg(spoof).is_none());

    // 3. Ratchet acknowledgements are not cached as sent-message echoes, so
    //    a burst of them cannot evict a sent text from the bounded cache.
    clear_dm_contacts();
    register_dm_contact(
        "bob".into(),
        alice_sk.clone(),
        bob_pk.clone(),
        Some(pq_of(&bob_sk)),
    )
    .unwrap();
    let text = delivery::wrap(&id, "sent text");
    let mut sent_text = new_privmsg("bob".into(), "alice_nick".into(), text.clone());
    try_encrypt_privmsg(&mut sent_text).unwrap();
    let mut sent_acks = Vec::new();
    for _ in 0..300 {
        let mut sent_ack = new_privmsg("bob".into(), "alice_nick".into(), ack.clone());
        try_encrypt_privmsg(&mut sent_ack).unwrap();
        sent_acks.push(sent_ack);
    }
    let echo = |msg: &Privmsg| {
        crate::ratchet::lookup_outgoing_echo(None, &a_secret, &b_public, &nhdr_wire(msg))
    };
    assert_eq!(echo(&sent_text).as_deref(), Some(text.as_str()));
    assert!(sent_acks.iter().all(|a| echo(a).is_none()));
    // Our own acknowledgement echoed back from the DAG shows nothing.
    assert!(present_privmsg(sent_acks[0].clone()).is_none());
    let own_text = present_privmsg(sent_text.clone()).expect("sent text echo");
    assert!(own_text.is_outgoing);
    assert_eq!(own_text.msg, "sent text");

    // Bob still reads each ratchet acknowledgement as one.
    clear_dm_contacts();
    register_dm_contact(
        "alice".into(),
        bob_sk.clone(),
        alice_pk.clone(),
        Some(pq_of(&alice_sk)),
    )
    .unwrap();
    let got_text = present_privmsg(sent_text).expect("bob reads the text");
    assert_eq!(got_text.message_id.as_deref(), Some(id.as_str()));
    let got_ack = present_privmsg(sent_acks.pop().unwrap()).expect("bob reads the ack");
    assert_eq!(got_ack.ack_for.as_deref(), Some(id.as_str()));
    assert!(!got_ack.is_outgoing);
    clear_dm_contacts();
    crate::ratchet::clear_outgoing_echo_cache();
}

#[test]
fn acks_wait_for_a_synced_dag_with_peers() {
    let _lifecycle = lock_daemon_lifecycle();
    let prev = DAG_SYNCED.swap(0, Ordering::SeqCst);
    assert!(smol::block_on(P2P.read()).is_none(), "no daemon session");
    assert!(!smol::block_on(ack_peers_ready()));
    DAG_SYNCED.store(1, Ordering::SeqCst);
    assert!(!smol::block_on(ack_peers_ready()), "synced but no peers");
    DAG_SYNCED.store(0, Ordering::SeqCst);

    // Before peers, the sender holds a queued ack instead of publishing it:
    // with nothing to wait for it would fail to publish and exit at once.
    let (tx, rx) = ack_queue();
    assert!(tx.try_send(("bob".into(), delivery::new_message_id())));
    drop(tx);
    let finished = smol::block_on(smol::future::or(
        async {
            run_ack_sender(rx).await;
            true
        },
        async {
            smol::Timer::after(std::time::Duration::from_millis(300)).await;
            false
        },
    ));
    DAG_SYNCED.store(prev, Ordering::SeqCst);
    assert!(!finished, "the ack must wait for a synced DAG with peers");
}

/// The cached history is replayed before peer connect, while the ack sender waits
/// for a synced DAG, and its messages are marked seen: none of their acks may be
/// dropped.
#[test]
fn acks_for_a_long_cached_history_are_all_kept() {
    let _lifecycle = lock_daemon_lifecycle();
    let (tx, rx) = ack_queue();
    let prev = ACK_QUEUE.lock().unwrap().replace(tx);
    for n in 0..1000 {
        queue_ack("bob", &format!("id-{n}"));
    }
    *ACK_QUEUE.lock().unwrap() = prev;
    assert_eq!(rx.len(), 1000);
    assert_eq!(smol::block_on(rx.recv()).unwrap().1, "id-0");
}

#[test]
fn ack_queue_dedups_pending_and_allows_reenqueue_after_recv() {
    let (tx, rx) = ack_queue();
    assert!(tx.try_send(("bob".into(), "id-1".into())));
    assert!(!tx.try_send(("bob".into(), "id-1".into())));
    assert!(tx.try_send(("alice".into(), "id-1".into())));
    assert!(tx.try_send(("bob".into(), "id-2".into())));
    assert_eq!(rx.len(), 3);

    let first = smol::block_on(rx.recv()).unwrap();
    assert_eq!(first, ("bob".into(), "id-1".into()));
    assert!(tx.try_send(("bob".into(), "id-1".into())));
    assert_eq!(rx.len(), 3);
}

#[test]
fn ack_queue_is_bounded_at_max_ack_queue() {
    let (tx, rx) = ack_queue();
    for n in 0..(MAX_ACK_QUEUE + 50) {
        let accepted = tx.try_send(("bob".into(), format!("id-{n}")));
        assert_eq!(accepted, n < MAX_ACK_QUEUE, "index {n}");
    }
    assert_eq!(rx.len(), MAX_ACK_QUEUE);
    let _ = smol::block_on(rx.recv()).unwrap();
    assert!(tx.try_send(("bob".into(), "after-drain".into())));
    assert_eq!(rx.len(), MAX_ACK_QUEUE);
}

#[test]
fn start_darkirc_refuses_direct_when_disabled() {
    let _lifecycle = lock_daemon_lifecycle();
    let prev = crate::transport_manager::direct_disabled();
    crate::transport_manager::set_direct_disabled(true);
    let res = start_darkirc_inner(
        "/tmp/nh_unused_darkirc_test".into(),
        crate::DarkircTransport::Direct,
        0,
        None,
    );
    crate::transport_manager::set_direct_disabled(prev);
    assert!(matches!(
        res,
        Err(DarkfiWalletNativeError::ConnectionFailed(_))
    ));
}

#[test]
fn stale_generation_cannot_clear_lifecycle_slots() {
    let _lifecycle = lock_daemon_lifecycle();
    let current = DAEMON_GENERATION.load(Ordering::SeqCst);
    let stale = current.wrapping_sub(1);
    let (tx, rx) = smol::channel::bounded(1);
    smol::block_on(async {
        *STOP_CHANNEL.write().await = Some((tx, rx));
    });
    // An exiting daemon that lost its generation must leave the slots alone.
    smol::block_on(clear_lifecycle_slots_if_owner(stale));
    assert!(smol::block_on(async {
        STOP_CHANNEL.read().await.is_some()
    }));
    // The owning generation clears them.
    smol::block_on(clear_lifecycle_slots_if_owner(current));
    assert!(smol::block_on(async {
        STOP_CHANNEL.read().await.is_none()
    }));
    assert!(smol::block_on(async { CALLBACK.read().await.is_none() }));
}

#[test]
fn nhid_contact_card_dm_and_call_offer_route_to_contact_label() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();

    let root_a = vec![0x11u8; 32];
    let root_b = vec![0x22u8; 32];
    let id_a = crate::nhid::derive_nh_identity(root_a.clone(), 0, 0).unwrap();
    let id_b = crate::nhid::derive_nh_identity(root_b.clone(), 0, 0).unwrap();
    let card_a = crate::nhid::format_contact_card(
        root_a,
        0,
        0,
        Some("nh_100147".into()),
        vec!["dm".into(), "dr".into(), "rtc-audio".into()],
        1_700_000_000,
    )
    .unwrap();
    let card_b = crate::nhid::format_contact_card(
        root_b,
        0,
        0,
        Some("nh_100253".into()),
        vec!["dm".into(), "dr".into(), "rtc-audio".into()],
        1_700_000_000,
    )
    .unwrap();

    let parsed_a = crate::nhid::parse_contact_card(card_a.uri).unwrap();
    let parsed_b = crate::nhid::parse_contact_card(card_b.uri).unwrap();
    assert!(parsed_a.signature_verified);
    assert!(parsed_b.signature_verified);

    // Phone A pairs Phone B under "phoneB" using Phone A's NHID-derived DM secret.
    register_dm_contact(
        "phoneB".into(),
        bs58::decode(&id_a.dm_secret_b58).into_vec().unwrap(),
        bs58::decode(parsed_b.dm_public_b58.clone().unwrap())
            .into_vec()
            .unwrap(),
        Some(card_pq(&parsed_b)),
    )
    .unwrap();
    // Case-insensitive / padded channel target resolves to canonical "phoneB".
    let mut warm = new_privmsg(" phoneb ".into(), "nh_100147".into(), "e2e-warm-1".into());
    let echo_label = try_encrypt_privmsg(&mut warm).unwrap();
    assert_eq!(echo_label, "phoneB");
    let mut offer = new_privmsg(
        "phoneB".into(),
        "nh_100147".into(),
        format!(
            "NHCALL2:O|aabbccddeeff0011|1700000000|0|Ab12cd34|PwdToken1234567890abcd|{}|{}",
            "ab".repeat(32),
            "cd".repeat(32)
        ),
    );
    try_encrypt_privmsg(&mut offer).unwrap();

    // Switch to Phone B's process view: Phone B pairs Phone A under "phoneA".
    clear_dm_contacts();
    register_dm_contact(
        "phoneA".into(),
        bs58::decode(&id_b.dm_secret_b58).into_vec().unwrap(),
        bs58::decode(parsed_a.dm_public_b58.clone().unwrap())
            .into_vec()
            .unwrap(),
        Some(card_pq(&parsed_a)),
    )
    .unwrap();
    // Re-registering without clearing preserves the session cleanly.
    register_dm_contact(
        "phoneA".into(),
        bs58::decode(&id_b.dm_secret_b58).into_vec().unwrap(),
        bs58::decode(&id_a.dm_public_b58).into_vec().unwrap(),
        Some(card_pq(&parsed_a)),
    )
    .unwrap();

    let rx_warm = present_privmsg(warm).expect("phoneB decrypts e2e-warm on phoneA label");
    assert_eq!(rx_warm.channel, "phoneA");
    assert_eq!(rx_warm.nick, "phoneA");
    assert_eq!(rx_warm.msg, "e2e-warm-1");
    assert!(!rx_warm.is_outgoing);

    let rx_offer = present_privmsg(offer).expect("phoneB decrypts the call offer on phoneA label");
    assert_eq!(rx_offer.channel, "phoneA");
    assert!(rx_offer.msg.starts_with("NHCALL2:O|"));
    assert!(!rx_offer.is_outgoing);

    clear_dm_contacts();
}

#[test]
fn dm_register_refuses_case_only_name_collision_with_other_keys() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();

    let me = crate::generate_dm_keypair();
    let bob = crate::generate_dm_keypair();
    let other = crate::generate_dm_keypair();
    let my_sk = bs58::decode(&me.secret_b58).into_vec().unwrap();
    let bob_pk = bs58::decode(&bob.public_b58).into_vec().unwrap();
    let other_pk = bs58::decode(&other.public_b58).into_vec().unwrap();

    register_dm_contact("Bob".into(), my_sk.clone(), bob_pk.clone(), None).unwrap();
    // A different person named "bob" must not evict "Bob".
    assert!(register_dm_contact("bob".into(), my_sk.clone(), other_pk.clone(), None).is_err());
    let mut still_bob = new_privmsg("Bob".into(), "me".into(), "hi".into());
    assert_eq!(try_encrypt_privmsg(&mut still_bob).unwrap(), "Bob");

    // Same keys under another case is a rename.
    register_dm_contact("bob".into(), my_sk.clone(), bob_pk, None).unwrap();
    let mut renamed = new_privmsg("BOB".into(), "me".into(), "hi".into());
    assert_eq!(try_encrypt_privmsg(&mut renamed).unwrap(), "bob");

    // The exact name with new keys is a re-key of the same contact.
    register_dm_contact("bob".into(), my_sk, other_pk, None).unwrap();
    clear_dm_contacts();
}

#[test]
fn failure_token_keeps_only_the_stage_name() {
    assert_eq!(
        failure_token("P2P start: failed to bind 0.0.0.0:26661"),
        "p2p-start"
    );
    assert_eq!(
        failure_token("open kvdb: /data/user/0/app/files/darkirc_db: locked"),
        "open-kvdb"
    );
    assert_eq!(failure_token("failed to bind 10.0.0.2"), "unknown");
    assert_eq!(failure_token("/data/user/0/app: denied"), "unknown");
    assert_eq!(failure_token(""), "unknown");
}

#[test]
fn live_catch_up_backs_off_when_idle_and_resets_on_activity() {
    let mut secs = LIVE_CATCH_UP_SECS;
    let mut seen = vec![secs];
    for _ in 0..8 {
        secs = next_catch_up_secs(secs, false);
        seen.push(secs);
    }
    assert_eq!(&seen[..6], &[5, 10, 20, 40, 80, 120]);
    assert!(seen.iter().all(|s| *s <= LIVE_CATCH_UP_MAX_SECS));
    assert_eq!(
        next_catch_up_secs(LIVE_CATCH_UP_MAX_SECS, true),
        LIVE_CATCH_UP_SECS
    );
}

/// A daemon that is slow to stop can finish after its replacement has started.
/// It must not take the replacement's acknowledgement queue away.
#[test]
fn a_stopped_daemon_leaves_the_next_ones_acknowledgements_alone() {
    let _lifecycle = lock_daemon_lifecycle();
    let (old, _old_acks) = ack_queue();
    let (new, new_acks) = ack_queue();
    install_ack_queue(&old);
    install_ack_queue(&new);
    remove_ack_queue(&old);
    queue_ack("alice", "1");
    assert_eq!(new_acks.len(), 1);

    remove_ack_queue(&new);
    queue_ack("alice", "2");
    assert_eq!(new_acks.len(), 1);
}

/// DarkIRC peers drop a peer that serves an event above 4 KiB. The largest DM
/// this app sends has to fit, and an event from the mesh must not bring one in.
#[test]
fn chat_events_stay_below_the_size_peers_accept() {
    let _guard = DM_TEST_MUTEX.lock().unwrap();
    clear_dm_contacts();
    let keys = |pair: &crate::DmKeypair| {
        let decode = |text: &str| bs58::decode(text).into_vec().unwrap();
        (decode(&pair.secret_b58), decode(&pair.public_b58))
    };
    let alice = keys(&crate::generate_dm_keypair());
    let bob = keys(&crate::generate_dm_keypair());
    register_dm_contact("bob".into(), alice.0, bob.1, Some(pq_of(&bob.0))).unwrap();
    let text = "x".repeat(MAX_PRIVMSG_FIELD_LEN);
    let payload = delivery::wrap(&delivery::new_message_id(), &text);
    let mut msg = new_privmsg("bob".into(), "alice".into(), payload);
    try_encrypt_privmsg(&mut msg).unwrap();
    clear_dm_contacts();
    let content = smol::block_on(serialize_async(&msg));

    let event = |content: Vec<u8>| darkfi::event_graph::Event {
        header: darkfi::event_graph::Header {
            timestamp: 0,
            parents: darkfi::event_graph::NULL_PARENTS,
            layer: 0,
            content_hash: blake3::hash(&content),
        },
        content,
    };
    assert!(mesh_event_fits(&event(content), &[]));
    let largest = event(vec![1; MAX_EVENT_CONTENT_BYTES]);
    assert!(mesh_event_fits(&largest, &[]));
    assert!(mesh_event_fits(&largest, &vec![0u8; MAX_RLN_BLOB_BYTES]));
    assert!(!mesh_event_fits(
        &largest,
        &vec![0u8; MAX_RLN_BLOB_BYTES + 1]
    ));
    let too_large = event(vec![1; MAX_EVENT_CONTENT_BYTES + 1]);
    assert!(!mesh_event_fits(&too_large, &[]));
}

/// The event graph kept the header of a mesh event that it then refused.
#[test]
fn a_mesh_event_without_its_parent_leaves_no_header() {
    use darkfi::event_graph::{Event, EventGraph, EventGraphConfig, Header, NULL_ID};
    let dir = std::env::temp_dir().join(format!("nh-mesh-header-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ex = crate::try_shared_executor().unwrap();
    smol::block_on(async {
        let p2p = darkfi::net::P2p::new(Default::default(), ex.clone())
            .await
            .unwrap();
        let config = EventGraphConfig {
            initial_genesis: DARKIRC_INITIAL_GENESIS,
            hours_rotation: DARKIRC_HOURS_ROTATION,
            genesis_contents: DARKIRC_GENESIS_CONTENTS.to_vec(),
            rln_enabled: false,
            pregenerated_identity_commitments: Vec::new(),
            max_dags: Some(DARKIRC_MAX_DAGS),
        };
        let kvdb = kvdb_overlay::Database::open_default(&dir.join("db")).unwrap();
        let eg = EventGraph::new(p2p, kvdb, dir.clone(), false, config, ex.clone())
            .await
            .unwrap();
        let dag = eg.current_genesis.read().await.header.timestamp.to_string();
        let headers = async || {
            let headers = eg.fetch_headers_with_tips(&dag, &Default::default()).await;
            headers.unwrap().len()
        };

        let parent = Event::new(vec![1; 8], &eg).await.unwrap();
        let content = vec![2; 8];
        let mut header = Header::new(&content, &eg).await.unwrap();
        header.layer = parent.header.layer + 1;
        header.parents = header.parents.map(|_| NULL_ID);
        header.parents[0] = parent.id();
        let child = Event { header, content };

        // The header of the parent came from a peer, its message did not. The
        // graph has the header of its genesis too.
        let known = vec![parent.header.clone()];
        eg.header_dag_insert(known, &dag).await.unwrap();
        assert!(!admit_mesh_event(&eg, child.clone(), vec![]).await.unwrap());
        assert_eq!(headers().await, 2);

        assert!(admit_mesh_event(&eg, parent, vec![]).await.unwrap());
        assert!(admit_mesh_event(&eg, child, vec![]).await.unwrap());
        assert_eq!(headers().await, 3);
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_contact_key_that_gives_everyone_the_shared_key_is_refused() {
    let own = [7u8; 32];
    let mut one = [0u8; 32];
    one[0] = 1;
    for weak in [[0u8; 32], one] {
        assert!(register_dm_contact("weak".into(), own.to_vec(), weak.to_vec(), None).is_err());
    }
    let good = crypto_box::SecretKey::from([9u8; 32]).public_key();
    let no_secret = vec![0; 32];
    assert!(register_dm_contact("weak".into(), no_secret, good.to_bytes().to_vec(), None).is_err());
}
