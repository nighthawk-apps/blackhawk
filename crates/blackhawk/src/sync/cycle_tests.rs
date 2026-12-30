//! Whole sync cycles against a lightwalletd on a real socket.

use std::sync::{Arc, Mutex};

use super::*;
use crate::lightwallet_client::lightwallet_proto as proto;

/// The chain the server serves. Every block has one output and a hash made of
/// its height and the branch it is on.
#[derive(Clone, Copy)]
struct Chain {
    tip: u32,
    /// First height of the replacement branch.
    fork: u32,
}

impl Chain {
    /// A chain that was replaced from the start has an empty first block.
    fn has_output(self, height: u32) -> bool {
        height > 0 || self.fork > 0
    }

    fn hash(self, height: u32) -> Vec<u8> {
        let mut hash = vec![u8::from(height >= self.fork) + 1; 32];
        hash[..4].copy_from_slice(&height.to_be_bytes());
        hash
    }

    fn coin(self, height: u32) -> Vec<u8> {
        let mut coin = vec![0; 32];
        coin[0] = u8::from(height >= self.fork) + 1;
        coin[1..5].copy_from_slice(&height.to_le_bytes());
        coin
    }

    fn body(self, height: u32) -> proto::CompactOutputBody {
        proto::CompactOutputBody {
            height,
            hash: self.hash(height),
            prev_hash: height.checked_sub(1).map_or(vec![0; 32], |h| self.hash(h)),
            coin: self.coin(height),
            encrypted_note: vec![5; 64],
            tx_hash: self.coin(height),
            func_code: 2,
            timestamp: 1_766_000_000,
            ..Default::default()
        }
    }
}

/// Answers any request with what `answer` makes of it.
pub(super) struct Respond<F>(F);

impl<Q, A, F> tonic::server::UnaryService<Q> for Respond<F>
where
    F: FnMut(Q) -> Result<A, tonic::Status>,
{
    type Response = A;
    type Future = std::future::Ready<Result<tonic::Response<A>, tonic::Status>>;

    fn call(&mut self, request: tonic::Request<Q>) -> Self::Future {
        std::future::ready((self.0)(request.into_inner()).map(tonic::Response::new))
    }
}

impl<Q, A, F> tonic::server::ServerStreamingService<Q> for Respond<F>
where
    A: Send + 'static,
    F: FnMut(Q) -> Vec<A>,
{
    type Response = A;
    type ResponseStream = futures::stream::Iter<std::vec::IntoIter<Result<A, tonic::Status>>>;
    type Future = std::future::Ready<Result<tonic::Response<Self::ResponseStream>, tonic::Status>>;

    fn call(&mut self, request: tonic::Request<Q>) -> Self::Future {
        let rows: Vec<_> = (self.0)(request.into_inner()).into_iter().map(Ok).collect();
        std::future::ready(Ok(tonic::Response::new(futures::stream::iter(rows))))
    }
}

#[derive(Clone)]
struct Server {
    chain: Arc<Mutex<Chain>>,
    dao_vote_commitments: bool,
}

impl tonic::server::NamedService for Server {
    const NAME: &'static str = "darkfi.lightwallet.DarkFiLightWallet";
}

pub(super) type HttpRequest = tonic::codegen::http::Request<tonic::body::Body>;
pub(super) type HttpResponse = tonic::codegen::http::Response<tonic::body::Body>;

pub(super) async fn unary<Q, A>(
    request: HttpRequest,
    answer: impl FnMut(Q) -> Result<A, tonic::Status>,
) -> HttpResponse
where
    Q: prost::Message + Default + Send + 'static,
    A: prost::Message + Send + 'static,
{
    tonic::server::Grpc::new(tonic_prost::ProstCodec::<A, Q>::default())
        .unary(Respond(answer), request)
        .await
}

pub(super) async fn stream<Q, A>(
    request: HttpRequest,
    rows: impl FnMut(Q) -> Vec<A>,
) -> HttpResponse
where
    Q: prost::Message + Default + Send + 'static,
    A: prost::Message + Send + 'static,
{
    tonic::server::Grpc::new(tonic_prost::ProstCodec::<A, Q>::default())
        .server_streaming(Respond(rows), request)
        .await
}

impl tower::Service<HttpRequest> for Server {
    type Response = HttpResponse;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<HttpResponse, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: HttpRequest) -> Self::Future {
        let chain = *self.chain.lock().unwrap();
        let dao_vote_commitments = self.dao_vote_commitments;
        let heights = move |r: proto::BlockRange| r.start_height..=r.end_height.min(chain.tip);
        let method = request.uri().path().rsplit('/').next().unwrap().to_string();
        Box::pin(async move {
            Ok(match method.as_str() {
                "GetLightInfo" => {
                    unary(request, move |_: proto::Empty| {
                        Ok(proto::LightInfo {
                            chain_name: "darkfi-testnet".into(),
                            block_height: chain.tip,
                            best_block_hash: chain.hash(chain.tip),
                            proto_version: crate::lightwallet_client::CLIENT_PROTO_VERSION.into(),
                            dao_vote_commitments,
                            ..Default::default()
                        })
                    })
                    .await
                }
                "GetChainTip" => {
                    unary(request, move |_: proto::Empty| {
                        let body = chain.body(chain.tip);
                        Ok(proto::ChainTip {
                            height: chain.tip,
                            hash: body.hash,
                            prev_hash: body.prev_hash,
                            ..Default::default()
                        })
                    })
                    .await
                }
                "GetBlock" => {
                    unary(request, move |r: proto::BlockHeight| {
                        let body = chain.body(r.height);
                        Ok(proto::CompactBlock {
                            height: r.height,
                            hash: body.hash,
                            prev_hash: body.prev_hash,
                            timestamp: body.timestamp,
                            ..Default::default()
                        })
                    })
                    .await
                }
                "GetCompactOutputBodies" => {
                    stream(request, move |r| {
                        heights(r)
                            .filter(|h| chain.has_output(*h))
                            .map(|h| chain.body(h))
                            .collect()
                    })
                    .await
                }
                "GetNoteCommitments" => {
                    stream(request, move |r| {
                        heights(r)
                            .filter(|h| chain.has_output(*h))
                            .map(|height| proto::NoteCommitmentUpdate {
                                height,
                                coins: vec![chain.coin(height)],
                            })
                            .collect()
                    })
                    .await
                }
                "GetNullifiers" => {
                    stream(request, move |r| {
                        heights(r)
                            .map(|height| proto::NullifierUpdate {
                                height,
                                nullifiers: Vec::new(),
                            })
                            .collect()
                    })
                    .await
                }
                "GetCompactDaoCalls" => {
                    stream(request, |_: proto::BlockRange| {
                        Vec::<proto::CompactDaoCall>::new()
                    })
                    .await
                }
                "GetCompactOutputsByFunc" => {
                    stream(request, |_: proto::FuncBlockRange| {
                        Vec::<proto::CompactOutputBody>::new()
                    })
                    .await
                }
                _ => {
                    unary(request, |_: proto::Empty| {
                        Err::<proto::Empty, _>(tonic::Status::not_found("not found"))
                    })
                    .await
                }
            })
        })
    }
}

/// Serve `chain` until the test ends.
fn serve(chain: &Arc<Mutex<Chain>>) -> String {
    serve_with_dao_vote_commitments(chain, true)
}

/// Serve `chain` with explicit control over the `dao_vote_commitments` capability flag.
fn serve_with_dao_vote_commitments(
    chain: &Arc<Mutex<Chain>>,
    dao_vote_commitments: bool,
) -> String {
    serve_on_loopback(Server {
        chain: Arc::clone(chain),
        dao_vote_commitments,
    })
}

/// Run `server` on a free loopback port until the test ends. Returns its URL.
pub(super) fn serve_on_loopback<S>(server: S) -> String
where
    S: tower::Service<HttpRequest, Response = HttpResponse, Error = std::convert::Infallible>
        + tonic::server::NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            sender.send(listener.local_addr().unwrap()).unwrap();
            let incoming = async_stream::stream! {
                loop {
                    yield listener.accept().await.map(|(socket, _)| socket);
                }
            };
            let _ = tonic::transport::Server::builder()
                .add_service(server)
                .serve_with_incoming(incoming)
                .await;
        });
    });
    format!("http://{}", receiver.recv().unwrap())
}

pub(super) async fn scanned(drk: &DrkPtr) -> u32 {
    drk.read().await.get_last_scanned_block().unwrap().0
}

/// A coin that the wallet holds from block `height`.
async fn hold_coin_from(drk: &DrkPtr, height: u32) {
    let keys = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
    let (note, coin) = tests::payment_to(&keys, 9);
    let wallet = drk.read().await;
    remember_own_output(&wallet, height, &coin, &note, &keys.secret)
        .await
        .unwrap();
}

/// Scan to block 50, then let blocks 41 and up be replaced by a longer branch.
fn after_a_reorg(name: &str, restart: bool, new_tip: u32) {
    tests::with_test_wallet(name, async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let url = serve(&chain);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let mut engine = SyncEngine::new(url.clone());
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(scanned(&drk).await, 50);
        hold_coin_from(&drk, 45).await;
        hold_coin_from(&drk, 30).await;

        *chain.lock().unwrap() = Chain {
            tip: new_tip,
            fork: 41,
        };
        if restart {
            engine = SyncEngine::new(url);
        }
        for _ in 0..3 {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        }
        assert_eq!(scanned(&drk).await, new_tip);
        let wallet = drk.read().await;
        let coins = wallet.get_coins(true).await.unwrap();
        let heights: Vec<u32> = coins.iter().map(|row| row.1).collect();
        assert_eq!(heights, [30], "the coin from the replaced block 45 is gone");
        let anchors = load_block_anchors(&wallet, u32::MAX);
        let served = Chain {
            tip: new_tip,
            fork: 41,
        };
        assert!(anchors.iter().all(|(h, hash)| served.hash(*h) == hash));
    });
}

#[test]
fn a_running_wallet_follows_a_longer_replacement_chain() {
    after_a_reorg("cycle-longer", false, 60);
}

#[test]
fn a_restarted_wallet_follows_a_longer_replacement_chain() {
    after_a_reorg("cycle-restart", true, 60);
}

#[test]
fn a_restarted_wallet_follows_a_replacement_chain_of_the_same_length() {
    after_a_reorg("cycle-same", true, 50);
}

/// The sync cycle itself has to ask about a lost send, not only the function
/// that does it.
#[test]
fn syncing_gives_back_the_coins_of_a_lost_send() {
    tests::with_test_wallet("cycle-lost-send", async |drk, _| {
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let engine = SyncEngine::new(serve(&chain));
        tests::reserve_for_send(&drk).await;
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        for (tip, spendable) in [(50, 4), (60, 4), (79, 4), (80, 9)] {
            chain.lock().unwrap().tip = tip;
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            assert_eq!(scanned(&drk).await, tip);
            assert_eq!(tests::spendable(&drk).await, [spendable], "at {tip}");
        }
    });
}

/// The app is opened while its server is behind. That server does not know a new
/// send, and the blocks it catches up on are old. They counted as the wait, so a
/// payment still on its way was marked failed and its coins came back.
#[test]
fn a_server_that_is_behind_does_not_end_the_wait_for_a_send() {
    tests::with_test_wallet("cycle-behind", async |drk, _| {
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let url = serve(&chain);
        tests::reserve_for_send(&drk).await;
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        run_sync_cycle_fenced(&drk, &SyncEngine::new(url.clone()))
            .await
            .unwrap();

        let engine = SyncEngine::new(url);
        for (tip, spendable) in [(28, 4), (38, 4), (58, 4), (60, 4), (80, 9)] {
            chain.lock().unwrap().tip = tip;
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            assert_eq!(tests::spendable(&drk).await, [spendable], "at {tip}");
        }
    });
}

/// A testnet that starts over is much shorter than what the wallet has read,
/// so no window is fetched that could show the replaced blocks.
#[test]
fn a_restarted_wallet_follows_a_chain_that_started_over() {
    tests::with_test_wallet("cycle-started-over", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let url = serve(&chain);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        run_sync_cycle_fenced(&drk, &SyncEngine::new(url.clone()))
            .await
            .unwrap();
        hold_coin_from(&drk, 45).await;

        let served = Chain { tip: 25, fork: 1 };
        *chain.lock().unwrap() = served;
        let engine = SyncEngine::new(url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();

        assert_eq!(engine.status(), LightSyncStatus::Synced);
        assert_eq!(scanned(&drk).await, 25);
        let wallet = drk.read().await;
        assert!(wallet.get_coins(true).await.unwrap().is_empty());
        let anchors = load_block_anchors(&wallet, u32::MAX);
        assert!(anchors.iter().any(|(height, _)| *height == 25));
        assert!(anchors.iter().all(|(h, hash)| served.hash(*h) == hash));
    });
}

/// A wallet made before the testnet started over: nothing it knows is on the
/// new chain. It must not claim to be synced, and Rescan must read every block.
#[test]
fn a_birthday_above_the_tip_is_reported_and_rescan_reads_the_whole_chain() {
    const BIRTHDAY: u32 = 99_000;
    tests::with_test_wallet("cycle-birthday", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        crate::birthday::seed_birthday_scan_cursor(&drk, BIRTHDAY)
            .await
            .unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 20,
            fork: u32::MAX,
        }));
        let url = serve(&chain);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(url.clone());
        engine.set_birthday_height(BIRTHDAY);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Scanning);
        let message = engine.snapshot().status_message;
        assert!(message.contains("server is at block 20"), "{message}");

        engine.request_rescan();
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Synced);
        assert!(!engine.rescan_requested());

        // The old birthday comes back with every start of the app.
        chain.lock().unwrap().tip = 30;
        let engine = SyncEngine::new(url);
        engine.set_birthday_height(BIRTHDAY);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Synced);
        let read: Vec<u32> = load_block_anchors(&*drk.read().await, u32::MAX)
            .iter()
            .map(|(height, _)| *height)
            .collect();
        assert_eq!(read, (0..=30).collect::<Vec<u32>>());
    });
}

/// Rescan rebuilds from the chain, starts at the birthday and reports no reorg.
#[test]
fn a_rescan_starts_at_the_birthday() {
    struct Reorgs(std::sync::atomic::AtomicU32);
    impl crate::ReorgEventCallback for Reorgs {
        fn on_reorg(&self, _: crate::ReorgEvent) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    tests::with_test_wallet("cycle-rescan", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(serve(&chain));
        engine.set_birthday_height(30);
        let reorgs = Arc::new(Reorgs(std::sync::atomic::AtomicU32::new(0)));
        *engine.reorg_callback.lock().unwrap() = Some(reorgs.clone());
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        hold_coin_from(&drk, 45).await;

        engine.request_rescan();
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Synced);
        assert_eq!(scanned(&drk).await, 50);
        let wallet = drk.read().await;
        assert!(wallet.get_coins(true).await.unwrap().is_empty());
        let first = load_block_anchors(&wallet, u32::MAX)[0].0;
        assert_eq!(first, 30);
        assert_eq!(reorgs.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    });
}

/// The wallet kept the hash of the old first block. The new chain has no output
/// there that would have replaced it, so every cycle after the first saw a reorg.
#[test]
fn a_replaced_first_block_is_rolled_back_once() {
    tests::with_test_wallet("cycle-new-genesis", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let url = serve(&chain);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        run_sync_cycle_fenced(&drk, &SyncEngine::new(url.clone()))
            .await
            .unwrap();

        let engine = SyncEngine::new(url);
        for tip in [25, 30] {
            *chain.lock().unwrap() = Chain { tip, fork: 0 };
            for _ in 0..3 {
                run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            }
            assert!(!engine.needs_reorg_recovery(), "at {tip}");
            assert_eq!(scanned(&drk).await, tip);
        }
    });
}

/// Rescan empties the Money tree. The marks of the old one stayed, so the empty
/// tree passed as complete and nothing built it again.
#[test]
fn a_rescan_builds_the_money_tree_again() {
    tests::with_test_wallet("cycle-rescan-tree", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(serve(&chain));
        let after_two_cycles = async || {
            for _ in 0..2 {
                run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            }
            let wallet = drk.read().await;
            let spendable = is_money_tree_spendable(
                merkle_from_genesis(&wallet),
                merkle_rebuild_height(&wallet),
                merkle_tree_height(&wallet),
                50,
            );
            (spendable, wallet.get_money_tree().await.unwrap().root(0))
        };
        let before = after_two_cycles().await;
        assert!(before.0);
        engine.request_rescan();
        assert_eq!(after_two_cycles().await, before);
    });
}

/// A pre-0.3.27 lightwalletd reports proto 3.0.0 without advertising
/// `dao_vote_commitments`; sync must fail explicitly without advancing the cursor.
#[test]
fn pre_0_3_27_server_without_dao_vote_commitments_fails_without_advancing_cursor() {
    tests::with_test_wallet("cycle-no-dao-vote-commits", async |drk, _| {
        drk.money_keygen(&mut Vec::new()).await.unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            tip: 50,
            fork: u32::MAX,
        }));
        let url = serve_with_dao_vote_commitments(&chain, false);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = SyncEngine::new(url);
        let err = try_lightwallet_sync(&drk, &engine).await.unwrap_err();
        assert!(
            err.contains("DAO vote commitment support"),
            "unexpected error: {err}"
        );
        assert_eq!(scanned(&drk).await, 0);
    });
}
