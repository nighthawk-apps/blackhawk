//! Payment notices from a chat, against the same server.

use super::*;
use crate::payment_notice::{describe_frame, receive, Received};
use crate::PaymentNoticeStatus as State;

const PEER: [u8; 32] = [7; 32];

/// Hand the wallet a notice from a contact, as message `id`.
async fn tell(drk: &DrkPtr, peer: &[u8; 32], id: u8, notice: &PaymentNotice) -> Received {
    let now = crate::lightwallet_client::unix_now();
    let wallet = drk.write().await;
    receive(&wallet, peer, &[id; 16], notice, now)
        .await
        .unwrap()
}

async fn state(drk: &DrkPtr, notice: &PaymentNotice) -> (State, Option<u32>) {
    let shown = describe_frame(&*drk.read().await, &notice.to_frame())
        .await
        .unwrap();
    assert!(!shown.is_outgoing);
    assert_eq!(shown.value_atomic, notice.value);
    (shown.status, shown.verified_height)
}

async fn history_ids(drk: &DrkPtr) -> Vec<String> {
    let wallet = drk.read().await;
    let rows = crate::transactions::list_transaction_history(&wallet).await;
    rows.unwrap().into_iter().map(|row| row.tx_hash).collect()
}

/// Everything that needs a UnifOMR window, in one: windows are expensive.
#[test]
fn a_notice_finds_a_payment_that_unifomr_does_not() {
    tests::with_test_wallet("v4-notice", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[2560, 30]);
        let by_clue = blocks.pay(5, &me, 1, true);
        let by_both = blocks.pay(100, &me, 2, true);
        let by_notice = blocks.pay(200, &me, 4, false);
        let unannounced = blocks.pay(300, &me, 8, false);
        let misstated = blocks.pay(400, &me, 32, false);
        let spent = blocks.pay(500, &me, 64, false);
        // Never mined.
        let missing = Blocks::new(&[1024]).pay(700, &me, 16, false);
        let more = PaymentNotice {
            value: 33,
            ..misstated.clone()
        };
        let attributes = crate::payment_notice::coin_of(&spent).unwrap();
        let nullifier =
            darkfi_money_contract::model::Nullifier::from(darkfi_sdk::crypto::poseidon_hash([
                me.keys.secret.inner(),
                attributes.to_coin().inner(),
            ]));
        blocks
            .nullifiers
            .insert(600, vec![nullifier.to_bytes().to_vec()]);

        let lwd = Lwd(Arc::new(Mutex::new(World::new(blocks, 1100))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        for (id, notice) in [&by_both, &by_notice, &more, &spent, &missing]
            .into_iter()
            .enumerate()
        {
            assert_eq!(tell(&drk, &PEER, id as u8, notice).await, Received::Show);
            assert_eq!(state(&drk, notice).await, (State::Pending, None));
        }
        // A notice alone changes no balance, and asks the server for nothing.
        assert!(values(&drk).await.is_empty());
        assert_eq!(lwd.take_calls(), []);

        let engine = unifomr_engine(&url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Synced);
        assert_eq!(values(&drk).await, [1, 2, 4, 64]);
        for (notice, height) in [(&by_both, 100), (&by_notice, 200), (&spent, 500)] {
            assert_eq!(state(&drk, notice).await, (State::Verified, Some(height)));
        }
        assert_eq!(state(&drk, &more).await, (State::Pending, None));
        assert_eq!(state(&drk, &missing).await, (State::Pending, None));

        // The requests are those of a wallet without notices: one Round 2 of the
        // usual size, and full downloads only after the window.
        let calls = lwd.take_calls();
        let rounds: Vec<_> = of(&calls, "FetchCompactPir");
        assert_eq!(rounds.len(), 1);
        assert_eq!(rounds[0].range, (0, 1023));
        assert_eq!(rounds[0].ciphertexts, ROUND_2_OF_2560);
        for call in of(&calls, "GetCompactOutputBodies") {
            assert!(call.range.0 >= 1024, "{call:?}");
        }

        {
            let wallet = drk.read().await;
            let tree = wallet.get_money_tree().await.unwrap();
            for (own, _, is_spent, spent_height, _) in wallet.get_coins(true).await.unwrap() {
                // The spent coin is known as spent, and every other one has a
                // place in the tree, which spending needs.
                assert_eq!(is_spent, own.note.value == 64);
                assert_eq!(spent_height, is_spent.then_some(600));
                if !is_spent {
                    assert!(tree.witness(own.leaf_position, 0).is_ok());
                }
            }
        }
        let ids = history_ids(&drk).await;
        let from_notices = ids.iter().filter(|id| id.starts_with("notice:")).count();
        assert_eq!(from_notices, 2, "the one with a clue has a transaction");

        // Too late: the block was read. No coin is made up for it.
        assert_eq!(tell(&drk, &PEER, 9, &unannounced).await, Received::Show);
        assert_eq!(tell(&drk, &PEER, 10, &by_clue).await, Received::Show);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(values(&drk).await, [1, 2, 4, 64]);
        assert_eq!(state(&drk, &unannounced).await, (State::MaybeMissed, None));
        assert_eq!(state(&drk, &by_clue).await, (State::Verified, Some(5)));
        assert!(of(&lwd.take_calls(), "GetCompactOutputBodies").is_empty());

        // A rescan with trial decryption finds all of them, once.
        let engine = SyncEngine::new(url);
        rescan_from(&*drk.write().await, 0).unwrap();
        while scanned(&drk).await < 1100 || engine.status() != LightSyncStatus::Synced {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        }
        assert_eq!(values(&drk).await, [1, 2, 4, 8, 32, 64]);
        assert_eq!(
            state(&drk, &unannounced).await,
            (State::Verified, Some(300))
        );
    });
}

/// A sender who seals the note wrongly still pays, if they say what they sent.
#[test]
fn a_reorg_takes_back_what_a_notice_confirmed() {
    tests::with_test_wallet("notice-reorg", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[1024]);
        let notice = blocks.pay(40, &me, 5, false);
        let coin = crate::payment_notice::coin_of(&notice).unwrap().to_coin();
        blocks.outputs[40]
            .iter_mut()
            .find(|output| output.coin == coin.to_bytes())
            .unwrap()
            .note = vec![6; 64];
        let with_payment = Arc::new(blocks);
        let lwd = Lwd(Arc::new(Mutex::new(World::new(Blocks::new(&[1024]), 50))));
        lwd.world().blocks = Arc::clone(&with_payment);
        let url = serve_on_loopback(lwd.clone());
        let client = crate::lightwallet_client::LightwalletClient::new(&url);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(url);
        assert_eq!(tell(&drk, &PEER, 1, &notice).await, Received::Show);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(state(&drk, &notice).await, (State::Verified, Some(40)));
        assert_eq!(values(&drk).await, [5]);
        assert_eq!(history_ids(&drk).await.len(), 1);

        // Other blocks take the place of 31 and up, first without the payment.
        for (chain, tip, paid) in [
            (Arc::new(Blocks::new(&[1024])), 60, false),
            (with_payment, 70, true),
        ] {
            {
                let wallet = drk.write().await;
                rewind_wallet_after_reorg(&wallet, Some(&client), 30)
                    .await
                    .unwrap();
            }
            assert_eq!(state(&drk, &notice).await.0, State::Pending);
            assert!(values(&drk).await.is_empty());
            assert!(history_ids(&drk).await.is_empty());
            {
                let mut world = lwd.world();
                world.blocks = chain;
                world.tip = tip;
            }
            for _ in 0..3 {
                run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            }
            assert_eq!(scanned(&drk).await, tip);
            let expected = if paid {
                (State::Verified, Some(40))
            } else {
                (State::Pending, None)
            };
            assert_eq!(state(&drk, &notice).await, expected);
            assert_eq!(values(&drk).await.len(), usize::from(paid));
        }
    });
}

#[test]
fn a_notice_is_taken_in_once_and_only_for_an_own_address() {
    tests::with_test_wallet("notice-rules", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[1024]);
        let mut next = 0;
        let mut pay = |to: &Payee| {
            next += 1;
            blocks.pay(next, to, u64::from(next), false)
        };
        let notice = pay(&me);
        let foreign = pay(&Payee {
            keys: Keypair::random(&mut rand::rngs::OsRng),
            clue_key: me.clue_key.clone(),
        });
        let mainnet = PaymentNotice {
            network: 0,
            ..notice.clone()
        };
        let now = 1_000_000;
        let give = async |peer: u8, id: usize, notice: &PaymentNotice, now: u64| {
            let mut message = [0; 16];
            message[..8].copy_from_slice(&(id as u64).to_le_bytes());
            receive(&drk, &[peer; 32], &message, notice, now)
                .await
                .unwrap()
        };
        assert!(matches!(
            give(1, 0, &foreign, now).await,
            Received::Refused(_)
        ));
        assert_eq!(give(1, 0, &mainnet, now).await, Received::WrongNetwork);
        assert_eq!(give(1, 0, &notice, now).await, Received::Show);
        // The same message again, when the acknowledgement was lost.
        assert_eq!(give(1, 0, &notice, now).await, Received::Show);
        // The same payment under another id, with other claims, or by another
        // contact.
        let other_claim = PaymentNotice {
            tx_hash: [3; 32],
            hint_height: 9,
            ..notice.clone()
        };
        assert_eq!(give(1, 1, &notice, now).await, Received::Duplicate);
        assert_eq!(give(1, 2, &other_claim, now).await, Received::Duplicate);
        assert_eq!(give(2, 0, &notice, now).await, Received::Duplicate);

        // 64 from one contact, 256 from all.
        for id in 1..64 {
            assert_eq!(give(1, id, &pay(&me), now).await, Received::Show);
        }
        assert_eq!(give(1, 64, &pay(&me), now).await, Received::Full);
        for id in 0..192 {
            assert_eq!(
                give(2 + id as u8 / 64, id, &pay(&me), now).await,
                Received::Show
            );
        }
        let waiting = pay(&me);
        assert_eq!(give(9, 0, &waiting, now).await, Received::Full);
        // After a week the unpaid ones make room.
        let later = now + 7 * 24 * 60 * 60;
        assert_eq!(give(9, 0, &waiting, later).await, Received::Show);
        assert_eq!(give(1, 64, &pay(&me), later).await, Received::Show);
    });
}

#[test]
fn a_clue_key_from_a_contact_replaces_the_directory() {
    use crate::clue_keys::{accept_contact_clue_key, has_contact_clue_key};
    use blackhawk_chat_frames::{transfer_id, ClueKeyBundle};
    tests::with_test_wallet("chat-clue-key", async |drk, _| {
        crate::sync::set_payment_meta_key(TEST_META_KEY);
        let (lwd, client) = directory_server(512);
        let payment = SecretKey::random(&mut rand::rngs::OsRng);
        let bundle = |entry: DirectoryEntry| ClueKeyBundle {
            network: NETWORK,
            entry,
        };
        let id = |bundle: &ClueKeyBundle| transfer_id(&bundle.to_bytes().unwrap());
        let old = bundle(signed_entry(&payment, 1, 1));
        let new = bundle(signed_entry(&payment, 2, 2));

        // Signed by somebody else, or for another network.
        let mut forged = signed_entry(&SecretKey::random(&mut rand::rngs::OsRng), 3, 9);
        forged.payment_pubkey = new.entry.payment_pubkey;
        assert!(accept_contact_clue_key(&drk, &PEER, &bundle(forged)).is_err());
        let mainnet = ClueKeyBundle {
            network: 0,
            ..new.clone()
        };
        assert_eq!(
            accept_contact_clue_key(&drk, &PEER, &mainnet),
            Err(crate::clue_keys::ClueKeyError::WrongNetwork)
        );

        accept_contact_clue_key(&drk, &PEER, &new).unwrap();
        assert!(has_contact_clue_key(&drk, &PEER, &id(&new)).unwrap());
        assert!(!has_contact_clue_key(&drk, &[8; 32], &id(&new)).unwrap());
        // An older one does not take its place.
        let _ = accept_contact_clue_key(&drk, &PEER, &old);
        // The directory is not asked: the fault is still there afterwards.
        lwd.world().faults = vec![("GetClueDirectoryInfo", Code::Internal)];
        let recipient = new.entry.payment_pubkey;
        let key = resolve_clue_key(&drk, NETWORK, &recipient, &client)
            .await
            .unwrap()
            .expect("the shared key");
        assert_eq!(
            blackhawk_unifomr::serialize_public_key(&key),
            new.entry.clue_public_key
        );
        assert_eq!(lwd.world().faults.len(), 1);

        // One contact fills only their own 64 places.
        for _ in 0..64 {
            let payment = SecretKey::random(&mut rand::rngs::OsRng);
            let key = bundle(signed_entry(&payment, 4, 1));
            accept_contact_clue_key(&drk, &[9; 32], &key).unwrap();
        }
        assert!(has_contact_clue_key(&drk, &PEER, &id(&new)).unwrap());
    });
}

#[test]
fn another_contact_cannot_wipe_a_pinned_clue_key() {
    use crate::clue_keys::{accept_clue_key, accept_contact_clue_key, known_clue_key, KeySource};
    use blackhawk_chat_frames::ClueKeyBundle;
    tests::with_test_wallet("chat-clue-evict", async |drk, _| {
        crate::sync::set_payment_meta_key(TEST_META_KEY);
        let (lwd, client) = directory_server(512);
        let alice = SecretKey::random(&mut rand::rngs::OsRng);
        let dir_owner = SecretKey::random(&mut rand::rngs::OsRng);
        let eve: [u8; 32] = [9; 32];
        let bundle = |entry: DirectoryEntry| ClueKeyBundle {
            network: NETWORK,
            entry,
        };

        let alice_entry = signed_entry(&alice, 1, 2);
        let alice_old = signed_entry(&alice, 2, 1);
        let dir_entry = signed_entry(&dir_owner, 3, 5);
        let dir_old = signed_entry(&dir_owner, 4, 4);

        // Alice shares her key in chat; dir_owner is already pinned from the directory.
        accept_contact_clue_key(&drk, &PEER, &bundle(alice_entry.clone())).unwrap();
        accept_clue_key(&drk, NETWORK, &dir_entry, KeySource::Directory).unwrap();

        // Eve forwards both valid public keys, then floods 64 of her own valid keys.
        accept_contact_clue_key(&drk, &eve, &bundle(alice_entry.clone())).unwrap();
        accept_contact_clue_key(&drk, &eve, &bundle(dir_entry.clone())).unwrap();
        for _ in 0..64 {
            let filler = SecretKey::random(&mut rand::rngs::OsRng);
            accept_contact_clue_key(&drk, &eve, &bundle(signed_entry(&filler, 5, 1))).unwrap();
        }

        // Alice's chat key is untouched and still bypasses the directory.
        lwd.world().faults = vec![("GetClueDirectoryInfo", Code::Internal)];
        let resolved = resolve_clue_key(&drk, NETWORK, &alice_entry.payment_pubkey, &client)
            .await
            .unwrap()
            .expect("alice key kept");
        assert_eq!(
            blackhawk_unifomr::serialize_public_key(&resolved),
            alice_entry.clue_public_key
        );
        assert_eq!(lwd.world().faults.len(), 1);
        assert!(matches!(
            accept_clue_key(&drk, NETWORK, &alice_old, KeySource::Directory),
            Err(crate::clue_keys::ClueKeyError::Update(
                KeyUpdateError::Rollback { .. }
            ))
        ));

        // The directory-pinned key kept its version pin after Eve evicted her copy.
        let kept_dir = known_clue_key(&drk, NETWORK, &dir_entry.payment_pubkey)
            .unwrap()
            .expect("directory pin kept");
        assert_eq!(kept_dir.source, KeySource::Directory);
        assert_eq!(kept_dir.entry.key_version, 5);
        assert!(matches!(
            accept_clue_key(&drk, NETWORK, &dir_old, KeySource::Directory),
            Err(crate::clue_keys::ClueKeyError::Update(
                KeyUpdateError::Rollback { .. }
            ))
        ));
    });
}

#[test]
fn clue_key_survives_attacker_eviction_in_both_delivery_orders() {
    use crate::clue_keys::{accept_clue_key, accept_contact_clue_key, known_clue_key, KeySource};
    use blackhawk_chat_frames::ClueKeyBundle;
    tests::with_test_wallet("chat-clue-shared", async |drk, _| {
        crate::sync::set_payment_meta_key(TEST_META_KEY);
        let (lwd, client) = directory_server(512);
        let eve: [u8; 32] = [9; 32];
        let bundle = |entry: DirectoryEntry| ClueKeyBundle {
            network: NETWORK,
            entry,
        };
        let flood = |peer: &[u8; 32], tag: u8| {
            for _ in 0..64 {
                let filler = SecretKey::random(&mut rand::rngs::OsRng);
                accept_contact_clue_key(&drk, peer, &bundle(signed_entry(&filler, tag, 1)))
                    .unwrap();
            }
        };

        // Order 1: attacker delivers first, owner delivers second, attacker floods 64 keys.
        let order1 = SecretKey::random(&mut rand::rngs::OsRng);
        let order1_v1 = signed_entry(&order1, 1, 1);
        let order1_v2 = signed_entry(&order1, 2, 2);
        let eve_only = signed_entry(&SecretKey::random(&mut rand::rngs::OsRng), 3, 1);
        accept_contact_clue_key(&drk, &eve, &bundle(eve_only.clone())).unwrap();
        accept_contact_clue_key(&drk, &eve, &bundle(order1_v2.clone())).unwrap();
        accept_contact_clue_key(&drk, &PEER, &bundle(order1_v2.clone())).unwrap();

        // Order 2: owner delivers v1 first, attacker delivers newer v2 second, attacker floods.
        let order2 = SecretKey::random(&mut rand::rngs::OsRng);
        let order2_v1 = signed_entry(&order2, 4, 1);
        let order2_v2 = signed_entry(&order2, 5, 2);
        accept_contact_clue_key(&drk, &PEER, &bundle(order2_v1.clone())).unwrap();
        accept_contact_clue_key(&drk, &eve, &bundle(order2_v2.clone())).unwrap();

        flood(&eve, 6);

        // Both shared keys remain pinned as chat keys and bypass the directory.
        lwd.world().faults = vec![("GetClueDirectoryInfo", Code::Internal)];
        for (expected, old) in [(&order1_v2, &order1_v1), (&order2_v2, &order2_v1)] {
            let kept = known_clue_key(&drk, NETWORK, &expected.payment_pubkey)
                .unwrap()
                .expect("shared key kept");
            assert_eq!(
                kept.source,
                KeySource::Chat {
                    also_directory: false
                }
            );
            assert_eq!(kept.entry.key_version, 2);
            let resolved = resolve_clue_key(&drk, NETWORK, &expected.payment_pubkey, &client)
                .await
                .unwrap()
                .expect("shared key resolved");
            assert_eq!(
                blackhawk_unifomr::serialize_public_key(&resolved),
                expected.clue_public_key
            );
            assert!(matches!(
                accept_clue_key(&drk, NETWORK, old, KeySource::Directory),
                Err(crate::clue_keys::ClueKeyError::Update(
                    KeyUpdateError::Rollback { .. }
                ))
            ));
        }
        assert_eq!(lwd.world().faults.len(), 1);

        // A non-directory key delivered solely by Eve is still evicted.
        assert!(known_clue_key(&drk, NETWORK, &eve_only.payment_pubkey)
            .unwrap()
            .is_none());
    });
}

#[test]
fn trial_sync_credits_a_noticed_coin_once_and_rebuilds_its_witness() {
    tests::with_test_wallet("trial-notice", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[1024]);
        let both = blocks.pay(20, &me, 11, false);
        let notice_only = blocks.pay(30, &me, 13, false);
        let coin_only = crate::payment_notice::coin_of(&notice_only)
            .unwrap()
            .to_coin();
        blocks.outputs[30]
            .iter_mut()
            .find(|output| output.coin == coin_only.to_bytes())
            .unwrap()
            .note = vec![6; 64];

        let lwd = Lwd(Arc::new(Mutex::new(World::new(blocks, 50))));
        let url = serve_on_loopback(lwd.clone());
        let client = crate::lightwallet_client::LightwalletClient::new(&url);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(url);

        assert_eq!(tell(&drk, &PEER, 1, &both).await, Received::Show);
        assert_eq!(tell(&drk, &PEER, 2, &notice_only).await, Received::Show);
        let _ = lwd.take_calls();

        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(values(&drk).await, [11, 13]);
        assert_eq!(state(&drk, &both).await, (State::Verified, Some(20)));
        assert_eq!(state(&drk, &notice_only).await, (State::Verified, Some(30)));

        // Trial sync fetches output bodies rather than GetNoteCommitments.
        let calls = lwd.take_calls();
        assert!(of(&calls, "GetNoteCommitments").is_empty(), "{calls:?}");
        assert!(!of(&calls, "GetCompactOutputBodies").is_empty());

        // The dual-found payment has its transaction row and no duplicate notice row.
        let ids = history_ids(&drk).await;
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert_eq!(ids.iter().filter(|id| id.starts_with("notice:")).count(), 1);

        // Rebuilding before a spend gives the notice-only coin a valid Merkle witness.
        {
            let wallet = drk.read().await;
            ensure_spendable_money_tree(&wallet, &client).await.unwrap();
            let tree = wallet.get_money_tree().await.unwrap();
            let coins = wallet.get_coins(true).await.unwrap();
            assert_eq!(coins.len(), 2);
            for (own, _, is_spent, _, _) in coins {
                assert!(!is_spent);
                assert!(tree.witness(own.leaf_position, 0).is_ok());
            }
        }
    });
}
