//! UnifOMR sync against a lightwalletd on a real socket, which runs the same
//! detection and PIR code as the real one.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use blackhawk_chat_frames::PaymentNotice;
use blackhawk_unifomr::{
    bfv_params, check_key_update, directory_epoch_id, parse_detection_key, plan_sync,
    CompactPirDatabase, CompactPirEvalKey, CompactPirQuery, DirectoryEntry, KeyUpdateError,
    ParsedDetectionKey, PirMessage, RangeCount, Retrieval, RlweCiphertext, Segment, SlotHeights,
    UnifOmrDetector, DETECTION_KEY_WIRE_LEN, RANGE_BLOCKS,
};
use darkfi_sdk::crypto::{Keypair, SecretKey};
use darkfi_sdk::pasta::group::ff::PrimeField;
use tonic::{Code, Status};

use super::cycle_tests::{scanned, serve_on_loopback, stream, unary, HttpRequest, HttpResponse};
use super::*;
use crate::clue_keys::{own_clue_key, register_own_clue_keys, resolve_clue_key, ClueKeyStatus};
use crate::lightwallet_client::lightwallet_proto as proto;
use crate::lightwallet_sync::OmrHalt;

mod notices;

/// Testnet, like the test wallets.
const NETWORK: u8 = 1;

#[derive(Clone)]
struct Output {
    coin: [u8; 32],
    note: Vec<u8>,
    clue: Option<Arc<RlweCiphertext>>,
    func_code: u32,
}

/// Outputs of every block. The hash of a block follows from its height.
struct Blocks {
    outputs: Vec<Vec<Output>>,
    /// The clue of everybody else's outputs.
    stranger: Arc<RlweCiphertext>,
    nullifiers: BTreeMap<u32, Vec<Vec<u8>>>,
}

fn clue(key: Option<&blackhawk_unifomr::RlwePublicKey>) -> Arc<RlweCiphertext> {
    let bytes = crate::clue_keys::clue_for(key).unwrap();
    Arc::new(blackhawk_unifomr::deserialize_clue(&bytes).unwrap())
}

fn hash(height: u32) -> [u8; 32] {
    let mut hash = [9; 32];
    hash[..4].copy_from_slice(&height.to_be_bytes());
    hash
}

fn header(height: u32) -> proto::CompactBlock {
    proto::CompactBlock {
        height,
        hash: hash(height).to_vec(),
        prev_hash: height.checked_sub(1).map_or([0; 32], hash).to_vec(),
        ..Default::default()
    }
}

impl Blocks {
    /// `counts[r]` outputs with a clue, spread over the blocks of range `r`.
    fn new(counts: &[u32]) -> Self {
        let stranger = clue(None);
        let mut outputs = Vec::new();
        for (range, count) in counts.iter().enumerate() {
            for block in 0..RANGE_BLOCKS {
                let here = count / RANGE_BLOCKS + u32::from(block < count % RANGE_BLOCKS);
                let height = range as u32 * RANGE_BLOCKS + block;
                let output = |index: u32| {
                    let mut coin = [0; 32];
                    coin[..4].copy_from_slice(&height.to_le_bytes());
                    coin[4..8].copy_from_slice(&index.to_le_bytes());
                    coin[8] = 1;
                    Output {
                        coin,
                        note: vec![5; 64],
                        clue: Some(Arc::clone(&stranger)),
                        func_code: 3,
                    }
                };
                outputs.push((0..here).map(output).collect());
            }
        }
        Self {
            outputs,
            stranger,
            nullifiers: BTreeMap::new(),
        }
    }

    /// Turn an output of a stranger in block `height` into a payment. Returns the
    /// notice that its sender can write.
    fn pay(&mut self, height: u32, to: &Payee, value: u64, with_clue: bool) -> PaymentNotice {
        use darkfi_sdk::crypto::note::AeadEncryptedNote;
        let (note, coin) = tests::payment_to(&to.keys, value);
        let sealed = AeadEncryptedNote::encrypt(&note, &to.keys.public, &mut rand::rngs::OsRng);
        let stranger = &self.stranger;
        let output = self.outputs[height as usize]
            .iter_mut()
            .find(|output| {
                let clue = output.clue.as_ref();
                output.note == [5; 64] && clue.is_some_and(|clue| Arc::ptr_eq(clue, stranger))
            })
            .expect("a stranger's output in this block");
        output.coin = coin.to_bytes();
        output.note = darkfi_serial::serialize(&sealed.unwrap());
        if with_clue {
            output.clue = Some(clue(Some(&to.clue_key)));
        }
        PaymentNotice {
            network: NETWORK,
            tx_hash: tx_hash(output),
            hint_height: height,
            recipient: to.keys.public.to_bytes(),
            value,
            token_id: note.token_id.to_bytes(),
            coin_blind: note.coin_blind.inner().to_repr(),
        }
    }

    fn messages(&self, height: u32) -> u32 {
        let outputs = &self.outputs[height as usize];
        outputs.iter().filter(|o| o.clue.is_some()).count() as u32
    }

    fn range_counts(&self, first: u32, tip: u32) -> Vec<RangeCount> {
        (first..blackhawk_unifomr::closed_range_count(tip))
            .map(|range| {
                let start = range * RANGE_BLOCKS;
                let total: u32 = (start..start + RANGE_BLOCKS)
                    .map(|height| self.messages(height))
                    .sum();
                total.into()
            })
            .collect()
    }

    /// The published segment that starts at `start`.
    fn segment(&self, start: u32, end: u32, tip: u32) -> Option<Segment> {
        let first = blackhawk_unifomr::group_first_range(start);
        let plan = plan_sync(start, tip, &self.range_counts(first, tip)).unwrap();
        plan.into_iter()
            .find(|s| (s.start_height, s.end_height) == (start, end))
    }

    fn body(&self, height: u32, index: usize) -> proto::CompactOutputBody {
        let output = &self.outputs[height as usize][index];
        proto::CompactOutputBody {
            height,
            hash: hash(height).to_vec(),
            prev_hash: height.checked_sub(1).map_or([0; 32], hash).to_vec(),
            coin: output.coin.to_vec(),
            encrypted_note: output.note.clone(),
            tx_hash: tx_hash(output).to_vec(),
            func_code: output.func_code,
            timestamp: 1_766_000_000,
            ..Default::default()
        }
    }

    fn bodies(&self, height: u32) -> impl Iterator<Item = proto::CompactOutputBody> + '_ {
        (0..self.outputs[height as usize].len()).map(move |index| self.body(height, index))
    }

    /// The serialized Money tree after block `height`.
    fn tree(&self, height: u32) -> Vec<u8> {
        use darkfi_sdk::crypto::{MerkleNode, MerkleTree};
        use darkfi_sdk::pasta::{group::ff::Field, pallas};
        let mut tree = MerkleTree::new(1);
        tree.append(MerkleNode::from(pallas::Base::ZERO));
        for output in self.outputs[..=height as usize].iter().flatten() {
            tree.append(MerkleNode::from_bytes(output.coin).unwrap());
        }
        darkfi_serial::serialize(&tree)
    }

    fn pir_messages(&self, window: &Segment) -> (Vec<RlweCiphertext>, Vec<Vec<u8>>, SlotHeights) {
        let heights = window.start_height..=window.end_height;
        let mut clues = Vec::new();
        let mut messages = Vec::new();
        for height in heights.clone() {
            for (index, output) in self.outputs[height as usize].iter().enumerate() {
                let Some(clue) = &output.clue else { continue };
                let message = PirMessage {
                    height,
                    block_hash: hash(height),
                    prev_hash: height.checked_sub(1).map_or([0; 32], hash),
                    tx_hash: tx_hash(output),
                    output_index: index as u32,
                    func_code: output.func_code as u8,
                    coin: output.coin,
                    encrypted_note: output.note.clone(),
                    omr_metadata_enc: Vec::new(),
                };
                clues.push((**clue).clone());
                messages.push(message.encode().unwrap());
            }
        }
        let counts: Vec<u32> = heights.map(|height| self.messages(height)).collect();
        let heights = SlotHeights::from_counts(window.start_height, counts.into_iter()).unwrap();
        (clues, messages, heights)
    }
}

fn tx_hash(output: &Output) -> [u8; 32] {
    *blake3::hash(&output.coin).as_bytes()
}

/// Someone to pay.
pub(crate) struct Payee {
    pub(crate) keys: Keypair,
    clue_key: blackhawk_unifomr::RlwePublicKey,
}

type SessionKeys = (ParsedDetectionKey, CompactPirEvalKey);

/// One request: method, range and the number of bytes of each ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Call {
    method: &'static str,
    range: (u32, u32),
    ciphertexts: Vec<usize>,
}

struct World {
    blocks: Arc<Blocks>,
    tip: u32,
    offers_unifomr: bool,
    /// Published totals instead of the true ones.
    false_totals: Option<Vec<u32>>,
    sessions: HashMap<Vec<u8>, Arc<SessionKeys>>,
    /// Round-1 answers, so that repeated windows cost nothing.
    digests: HashMap<(Vec<u8>, u32), Vec<u8>>,
    directory: BTreeMap<[u8; 32], DirectoryEntry>,
    directory_mode: u32,
    directory_room: usize,
    corrupt_directory_snapshot: bool,
    synthetic_split_page_size: Option<usize>,
    /// Errors to answer the next calls of a method with.
    faults: Vec<(&'static str, Code)>,
    calls: Vec<Call>,
}

impl World {
    fn new(blocks: Blocks, tip: u32) -> Self {
        Self {
            blocks: Arc::new(blocks),
            tip,
            offers_unifomr: true,
            false_totals: None,
            sessions: HashMap::new(),
            digests: HashMap::new(),
            directory: BTreeMap::new(),
            directory_mode: 1,
            directory_room: 512,
            corrupt_directory_snapshot: false,
            synthetic_split_page_size: None,
            faults: Vec::new(),
            calls: Vec::new(),
        }
    }

    fn entries(&self) -> Vec<DirectoryEntry> {
        self.directory.values().cloned().collect()
    }
}

#[derive(Clone)]
struct Lwd(Arc<Mutex<World>>);

const METHODS: [&str; 18] = [
    "GetLightInfo",
    "GetChainTip",
    "GetBlock",
    "GetCompactBlocksAtHeights",
    "GetCompactOutputBodies",
    "GetNoteCommitments",
    "GetNullifiers",
    "GetTreeState",
    "GetCompactDaoCalls",
    "GetCompactOutputsByFunc",
    "GetOmrCapabilities",
    "GetOmrRangeCounts",
    "RegisterOmrSession",
    "GetOmrDigest",
    "FetchCompactPir",
    "RegisterCluePublicKey",
    "GetClueDirectoryInfo",
    "GetClueDirectorySnapshot",
];

impl Lwd {
    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    fn record(&self, method: &'static str, range: (u32, u32), ciphertexts: Vec<usize>) {
        self.world().calls.push(Call {
            method,
            range,
            ciphertexts,
        });
    }

    /// Requests since the last call of this function.
    fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.world().calls)
    }

    fn range_counts(&self, first: u32) -> proto::OmrRangeCounts {
        let world = self.world();
        if let Some(page_size) = world.synthetic_split_page_size {
            let remaining = blackhawk_unifomr::closed_range_count(world.tip).saturating_sub(first);
            let n = page_size.min(remaining as usize);
            let ranges = vec![
                proto::OmrRangeCount {
                    total: 40 * RANGE_BLOCKS,
                    blocks: vec![40; RANGE_BLOCKS as usize],
                };
                n
            ];
            return proto::OmrRangeCounts {
                tip_height: world.tip,
                ranges,
            };
        }
        let totals = world.false_totals.clone().unwrap_or_else(|| {
            let counts = world.blocks.range_counts(first, world.tip);
            counts.iter().map(|count| count.total).collect()
        });
        let count = |total| proto::OmrRangeCount {
            total,
            blocks: Vec::new(),
        };
        proto::OmrRangeCounts {
            tip_height: world.tip,
            ranges: totals.into_iter().map(count).collect(),
        }
    }

    fn register(&self, keys: &[u8]) -> Result<proto::OmrSessionHandle, Status> {
        let bad = |e: String| Status::invalid_argument(e);
        let (detection, evaluation) = keys.split_at(DETECTION_KEY_WIRE_LEN.min(keys.len()));
        let (_, detection) = parse_detection_key(detection, &bfv_params().unwrap()).map_err(bad)?;
        let evaluation = CompactPirEvalKey::from_bytes(evaluation).map_err(|e| bad(e.into()))?;
        let handle = rand::random::<[u8; 32]>().to_vec();
        let keys = Arc::new((detection, evaluation));
        self.world().sessions.insert(handle.clone(), keys);
        Ok(proto::OmrSessionHandle {
            handle,
            expires_unix: crate::lightwallet_client::unix_now() + 24 * 60 * 60,
        })
    }

    /// Session and window of a request, both checked like the real server does.
    #[allow(clippy::type_complexity)]
    fn open(
        &self,
        handle: &[u8],
        range: (u32, u32),
    ) -> Result<(Arc<SessionKeys>, Arc<Blocks>, Segment), Status> {
        let world = self.world();
        let session = world.sessions.get(handle).cloned();
        let session = session.ok_or_else(|| Status::not_found("unknown session"))?;
        let window = world
            .blocks
            .segment(range.0, range.1, world.tip)
            .filter(|segment| segment.retrieval == Retrieval::Unifomr)
            .ok_or_else(|| Status::failed_precondition("not a published window"))?;
        Ok((session, Arc::clone(&world.blocks), window))
    }

    fn digest(&self, request: proto::OmrDigestRequest) -> Result<proto::OmrDigestResponse, Status> {
        let range = (request.start_height, request.end_height);
        self.record("GetOmrDigest", range, Vec::new());
        let (session, blocks, window) = self.open(&request.handle, range)?;
        let (clues, _, heights) = blocks.pir_messages(&window);
        let key = (request.handle, range.0);
        let cached = self.world().digests.get(&key).cloned();
        let encrypted_digest = cached.unwrap_or_else(|| {
            let detector = UnifOmrDetector::new(NETWORK).unwrap();
            let prepared = detector.prepare_window(&clues).unwrap();
            let digest = detector.evaluate_prepared(&session.0, &prepared).unwrap();
            self.world().digests.insert(key, digest.clone());
            digest
        });
        Ok(proto::OmrDigestResponse {
            encrypted_digest,
            slot_heights: heights.to_bytes(),
            window_end_hash: hash(range.1).to_vec(),
        })
    }

    fn pir(&self, request: proto::CompactPirRequest) -> Result<proto::CompactPirResponse, Status> {
        let range = (request.start_height, request.end_height);
        let sizes = request.query_ciphertexts.iter().map(Vec::len).collect();
        self.record("FetchCompactPir", range, sizes);
        let (session, blocks, window) = self.open(&request.handle, range)?;
        if request.expected_end_hash != hash(range.1) {
            return Err(Status::aborted("the window changed"));
        }
        let (_, messages, _) = blocks.pir_messages(&window);
        let database = CompactPirDatabase::new(Arc::new(messages), &hash(range.1)).unwrap();
        let query = CompactPirQuery::parse(&request.query_ciphertexts)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(proto::CompactPirResponse {
            bucket_ciphertexts: database.answer(&session.1, &query).unwrap(),
        })
    }

    fn register_clue(&self, request: proto::CluePublicKeyRegistration) -> Result<(), Status> {
        let entry = DirectoryEntry {
            payment_pubkey: request.payment_pubkey.try_into().unwrap(),
            key_version: request.key_version,
            clue_public_key: request.clue_public_key,
            ownership_proof: request.ownership_proof,
        };
        crate::unifomr::verify_clue_pk_ownership(
            NETWORK,
            entry.key_version,
            &entry.payment_pubkey,
            &entry.clue_public_key,
            &entry.ownership_proof,
        )
        .map_err(Status::unauthenticated)?;
        let mut world = self.world();
        let known = world.directory.get(&entry.payment_pubkey);
        let known = known.map(|known| (known.key_version, known.clue_public_key.as_slice()));
        if known.is_none() && world.directory.len() >= world.directory_room {
            return Err(Status::failed_precondition(
                KeyUpdateError::DirectoryFull.to_string(),
            ));
        }
        check_key_update(known, entry.key_version, &entry.clue_public_key)
            .map_err(|e| Status::already_exists(e.to_string()))?;
        world.directory.insert(entry.payment_pubkey, entry);
        Ok(())
    }

    fn info(&self) -> proto::LightInfo {
        let world = self.world();
        proto::LightInfo {
            chain_name: "darkfi-testnet".into(),
            block_height: world.tip,
            best_block_hash: hash(world.tip).to_vec(),
            omr_supported: world.offers_unifomr,
            proto_version: crate::lightwallet_client::CLIENT_PROTO_VERSION.into(),
            dao_vote_commitments: true,
            ..Default::default()
        }
    }

    async fn answer(self, method: &'static str, request: HttpRequest) -> HttpResponse {
        let fault = {
            let mut world = self.world();
            let at = world.faults.iter().position(|(name, _)| *name == method);
            at.map(|at| world.faults.remove(at).1)
        };
        if let Some(code) = fault {
            self.record(method, (0, 0), Vec::new());
            // The request is not read: a refused upload ends early as well.
            return Status::new(code, "injected error").into_http();
        }
        let (blocks, tip) = {
            let world = self.world();
            (Arc::clone(&world.blocks), world.tip)
        };
        let heights = move |r: &proto::BlockRange| r.start_height..=r.end_height.min(tip);
        match method {
            "GetLightInfo" => unary(request, move |_: proto::Empty| Ok(self.info())).await,
            "GetChainTip" => {
                unary(request, move |_: proto::Empty| {
                    Ok(proto::ChainTip {
                        height: tip,
                        hash: hash(tip).to_vec(),
                        prev_hash: hash(tip - 1).to_vec(),
                        ..Default::default()
                    })
                })
                .await
            }
            "GetBlock" => unary(request, |r: proto::BlockHeight| Ok(header(r.height))).await,
            "GetCompactBlocksAtHeights" => {
                stream(request, move |r: proto::HeightList| {
                    r.heights.into_iter().map(header).collect()
                })
                .await
            }
            "GetCompactOutputBodies" => {
                stream(request, move |r: proto::BlockRange| {
                    self.record(method, (r.start_height, r.end_height), Vec::new());
                    heights(&r).flat_map(|h| blocks.bodies(h)).collect()
                })
                .await
            }
            "GetNoteCommitments" => {
                stream(request, move |r: proto::BlockRange| {
                    heights(&r)
                        .map(|height| proto::NoteCommitmentUpdate {
                            height,
                            coins: blocks.bodies(height).map(|body| body.coin).collect(),
                        })
                        .collect()
                })
                .await
            }
            "GetNullifiers" => {
                stream(request, move |r: proto::BlockRange| {
                    heights(&r)
                        .map(|height| proto::NullifierUpdate {
                            height,
                            nullifiers: blocks.nullifiers.get(&height).cloned().unwrap_or_default(),
                        })
                        .collect()
                })
                .await
            }
            "GetTreeState" => {
                unary(request, move |r: proto::BlockHeight| {
                    let tree_data = blocks.tree(r.height);
                    Ok(proto::TreeState {
                        height: r.height,
                        block_hash: hash(r.height).to_vec(),
                        state_root: blake3::hash(&tree_data).as_bytes().to_vec(),
                        tree_data,
                        is_checkpoint: true,
                    })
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
                stream(request, move |r: proto::FuncBlockRange| {
                    (r.start_height..=r.end_height.min(tip))
                        .flat_map(|h| blocks.bodies(h))
                        .filter(|body| body.func_code == r.func_code)
                        .collect()
                })
                .await
            }
            "GetOmrCapabilities" => {
                unary(request, |_: proto::Empty| {
                    Ok(proto::OmrCapabilities {
                        enabled: true,
                        scheme: "unifomr-v4".into(),
                    })
                })
                .await
            }
            "GetOmrRangeCounts" => {
                unary(request, move |r: proto::OmrRangeCountsRequest| {
                    self.record("GetOmrRangeCounts", (r.first_range, 0), Vec::new());
                    Ok(self.range_counts(r.first_range))
                })
                .await
            }
            "RegisterOmrSession" => {
                self.record(method, (0, 0), Vec::new());
                tonic::server::Grpc::new(tonic_prost::ProstCodec::<
                    proto::OmrSessionHandle,
                    proto::OmrSessionKeyChunk,
                >::default())
                .client_streaming(Upload(self), request)
                .await
            }
            "GetOmrDigest" => unary(request, move |r| self.digest(r)).await,
            "FetchCompactPir" => unary(request, move |r| self.pir(r)).await,
            "RegisterCluePublicKey" => {
                self.record(method, (0, 0), Vec::new());
                unary(request, move |r| {
                    self.register_clue(r).map(|()| proto::Empty {})
                })
                .await
            }
            "GetClueDirectoryInfo" => {
                unary(request, move |_: proto::Empty| {
                    self.record("GetClueDirectoryInfo", (0, 0), Vec::new());
                    let world = self.world();
                    let entries = world.entries();
                    Ok(proto::ClueDirectoryInfo {
                        mode: world.directory_mode,
                        epoch_id: directory_epoch_id(NETWORK, &entries).to_vec(),
                        entry_count: entries.len() as u32,
                        max_entries: 512,
                    })
                })
                .await
            }
            _ => {
                unary(request, move |_: proto::Empty| {
                    self.record("GetClueDirectorySnapshot", (0, 0), Vec::new());
                    let world = self.world();
                    let entries = world.entries();
                    let mut epoch_id = directory_epoch_id(NETWORK, &entries).to_vec();
                    if world.corrupt_directory_snapshot {
                        epoch_id[0] ^= 1;
                    }
                    Ok(proto::ClueDirectorySnapshot {
                        epoch_id,
                        entries: entries
                            .into_iter()
                            .map(|entry| proto::ClueKeyEntry {
                                payment_pubkey: entry.payment_pubkey.to_vec(),
                                clue_public_key: entry.clue_public_key,
                                key_version: entry.key_version,
                                ownership_proof: entry.ownership_proof,
                            })
                            .collect(),
                    })
                })
                .await
            }
        }
    }
}

/// `RegisterOmrSession`.
struct Upload(Lwd);

impl tonic::server::ClientStreamingService<proto::OmrSessionKeyChunk> for Upload {
    type Response = proto::OmrSessionHandle;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<tonic::Response<proto::OmrSessionHandle>, Status>,
                > + Send,
        >,
    >;

    fn call(
        &mut self,
        request: tonic::Request<tonic::Streaming<proto::OmrSessionKeyChunk>>,
    ) -> Self::Future {
        let lwd = self.0.clone();
        Box::pin(async move {
            let mut chunks = request.into_inner();
            let mut keys = Vec::new();
            while let Some(chunk) = chunks.message().await? {
                keys.extend_from_slice(&chunk.data);
            }
            lwd.register(&keys).map(tonic::Response::new)
        })
    }
}

impl tonic::server::NamedService for Lwd {
    const NAME: &'static str = "darkfi.lightwallet.DarkFiLightWallet";
}

impl tower::Service<HttpRequest> for Lwd {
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
        let name = request.uri().path().rsplit('/').next().unwrap();
        let Some(method) = METHODS.into_iter().find(|method| *method == name) else {
            let status = Status::not_found("nothing here");
            return Box::pin(std::future::ready(Ok(status.into_http())));
        };
        let answer = self.clone().answer(method, request);
        Box::pin(async move { Ok(answer.await) })
    }
}

/// A wallet with one address, and what others need to pay it with a clue.
pub(crate) async fn wallet_and_payee(drk: &drk::Drk) -> Payee {
    crate::sync::set_payment_meta_key(TEST_META_KEY);
    drk.money_keygen(&mut Vec::new()).await.unwrap();
    drk.set_default_address(1).await.unwrap();
    let secret = drk.default_secret().await.unwrap();
    let detection = crate::clue_keys::detection_secret(drk).await.unwrap();
    let keys = Keypair::new(secret);
    let address = keys.public.to_bytes();
    let (_, clue_key) =
        blackhawk_unifomr::clue_keypair_for_address(&detection[..], NETWORK, &address).unwrap();
    Payee { keys, clue_key }
}

fn unifomr_engine(url: &str) -> SyncEngine {
    let engine = SyncEngine::new(url.to_string());
    engine.set_unifomr_v4_enabled(true);
    engine
}

async fn values(drk: &DrkPtr) -> Vec<u64> {
    let coins = drk.read().await.get_coins(true).await.unwrap();
    let mut values: Vec<u64> = coins.iter().map(|row| row.0.note.value).collect();
    values.sort_unstable();
    values
}

fn of<'c>(calls: &'c [Call], method: &str) -> Vec<&'c Call> {
    calls.iter().filter(|call| call.method == method).collect()
}

/// Both rounds, the credit rule and the way back, on a chain with two windows.
#[test]
fn unifomr_finds_payments_and_stops_before_an_overflow() {
    tests::with_test_wallet("v4-overflow", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[2560, 2560, 30]);
        blocks.pay(5, &me, 1, true);
        blocks.pay(700, &me, 2, true);
        blocks.pay(700, &me, 3, true);
        // Only trial decryption can find a payment without a clue.
        blocks.pay(900, &me, 4, false);
        // 19 payments fit, but not the two of block 1500 on top of them.
        for i in 0..19 {
            blocks.pay(1100 + i, &me, 10 + u64::from(i), true);
        }
        blocks.pay(1500, &me, 50, true);
        blocks.pay(1500, &me, 51, true);
        blocks.pay(2060, &me, 60, true);
        let tip = 2100;
        let lwd = Lwd(Arc::new(Mutex::new(World::new(blocks, tip))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = unifomr_engine(&url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();

        // Everything before block 1500 is in the wallet, nothing after it.
        let mut fit = vec![1, 2, 3];
        fit.extend(10..29);
        assert_eq!(scanned(&drk).await, 1499);
        assert_eq!(values(&drk).await, fit);
        assert_eq!(engine.snapshot().omr_halt, Some(OmrHalt::Overflow(1500)));
        assert_eq!(engine.status(), LightSyncStatus::Error);
        assert_eq!(engine.snapshot().clue_key_status, ClueKeyStatus::Registered);
        // One Round 2 for each window, of the same size, and no full download:
        // the quiet blocks at the tip come after the overflow.
        let calls = lwd.take_calls();
        assert_eq!(of(&calls, "RegisterOmrSession").len(), 1);
        let ranges = [(0, 1023), (1024, 2047)];
        for method in ["GetOmrDigest", "FetchCompactPir"] {
            let asked: Vec<_> = of(&calls, method).iter().map(|call| call.range).collect();
            assert_eq!(asked, ranges, "{method}");
        }
        for call in of(&calls, "FetchCompactPir") {
            assert_eq!(call.ciphertexts, ROUND_2_OF_2560);
        }
        assert!(of(&calls, "GetCompactOutputBodies").is_empty());

        // It stays stopped, also after a restart, and asks for nothing more.
        for engine in [engine, unifomr_engine(&url)] {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            assert_eq!(engine.snapshot().omr_halt, Some(OmrHalt::Overflow(1500)));
            assert_eq!(engine.status(), LightSyncStatus::Error);
            assert_eq!(scanned(&drk).await, 1499);
            assert_eq!(lwd.take_calls(), []);
        }

        // The user switches to trial decryption, which finds all of them.
        let engine = SyncEngine::new(url.clone());
        while scanned(&drk).await < tip || engine.status() != LightSyncStatus::Synced {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        }
        let mut all = vec![1, 2, 3, 4];
        all.extend(10..29);
        all.extend([50, 51, 60]);
        assert_eq!(values(&drk).await, all);
        assert_eq!(engine.snapshot().omr_halt, None);
        lwd.take_calls();

        // Back in UnifOMR mode the mark no longer counts.
        let engine = unifomr_engine(&url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.snapshot().omr_halt, None);
        assert_eq!(engine.status(), LightSyncStatus::Synced);
        assert_eq!(values(&drk).await, all);
    });
}

/// Round 2 of a window with 2,560 messages, whatever matched in it.
const ROUND_2_OF_2560: [usize; 2] = [blackhawk_unifomr::PIR_QUERY_CIPHERTEXT_BYTES; 2];

/// The keys are uploaded once a day. A server that restarted gets them again.
#[test]
fn a_session_outlives_the_wallet_process_and_is_replaced_when_lost() {
    tests::with_test_wallet("v4-session", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[2560, 2560, 2560, 0]);
        blocks.pay(3000, &me, 7, true);
        let lwd = Lwd(Arc::new(Mutex::new(World::new(blocks, 1023))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let sync = async |tip: u32| {
            lwd.world().tip = tip;
            run_sync_cycle_fenced(&drk, &unifomr_engine(&url))
                .await
                .unwrap();
            assert_eq!(scanned(&drk).await, tip);
            lwd.take_calls()
        };

        // Nothing matched here, and Round 2 looks the same.
        let calls = sync(1023).await;
        assert_eq!(of(&calls, "RegisterOmrSession").len(), 1);
        assert_eq!(of(&calls, "FetchCompactPir").len(), 1);
        assert_eq!(
            of(&calls, "FetchCompactPir")[0].ciphertexts,
            ROUND_2_OF_2560
        );

        // Another process. A window that changed is read again from Round 1.
        lwd.world().faults = vec![("FetchCompactPir", Code::Aborted)];
        let calls = sync(2047).await;
        assert_eq!(of(&calls, "RegisterOmrSession").len(), 0);
        assert_eq!(of(&calls, "GetOmrDigest").len(), 2);
        assert_eq!(of(&calls, "FetchCompactPir").len(), 2);

        // The server lost its sessions, and is busy at first.
        lwd.world().sessions.clear();
        lwd.world().faults = vec![("GetOmrDigest", Code::ResourceExhausted)];
        let calls = sync(3071).await;
        assert_eq!(of(&calls, "RegisterOmrSession").len(), 1);
        assert_eq!(of(&calls, "GetOmrDigest").len(), 3);
        assert_eq!(values(&drk).await, [7]);
        assert!(of(&calls, "GetCompactOutputBodies").is_empty());

        // Quiet blocks at the tip are published for a full download.
        let calls = sync(3080).await;
        let full = of(&calls, "GetCompactOutputBodies");
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].range, (3072, 3080));
        assert!(of(&calls, "GetOmrDigest").is_empty());
    });
}

/// Whatever the server answers, the wallet neither moves on nor downloads the
/// window, which would tell the server that it wanted something in it.
#[test]
fn no_error_leads_to_a_full_download_or_to_trial_decryption() {
    tests::with_test_wallet("v4-errors", async |drk, _| {
        wallet_and_payee(&drk).await;
        let lwd = Lwd(Arc::new(Mutex::new(World::new(
            Blocks::new(&[2560, 0]),
            1030,
        ))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let refused = async |faults: &[(&'static str, Code)]| {
            lwd.world().faults = faults.to_vec();
            let engine = unifomr_engine(&url);
            let result = run_sync_cycle_fenced(&drk, &engine).await;
            assert!(result.is_err(), "{faults:?}");
            assert!(lwd.world().faults.is_empty(), "not reached: {faults:?}");
            assert_eq!(scanned(&drk).await, 0, "{faults:?}");
            assert_ne!(engine.snapshot().sync_type, LightSyncType::TrialDecryption);
            let calls = lwd.take_calls();
            assert!(
                of(&calls, "GetCompactOutputBodies").is_empty(),
                "{faults:?}"
            );
            engine.snapshot().omr_failure_count
        };
        for method in [
            "GetOmrCapabilities",
            "GetOmrRangeCounts",
            "RegisterOmrSession",
            "GetOmrDigest",
            "FetchCompactPir",
        ] {
            for code in [Code::Unimplemented, Code::InvalidArgument] {
                assert_eq!(refused(&[(method, code)]).await, 1, "{method}");
            }
        }
        // Blocks that keep changing and a busy server are not failures.
        let aborted = ("FetchCompactPir", Code::Aborted);
        assert_eq!(refused(&[aborted; 2]).await, 0);
        assert_eq!(refused(&[("GetOmrDigest", Code::Unavailable); 5]).await, 0);
        // A server that forgets every new session at once gets no third upload.
        let lost = ("GetOmrDigest", Code::NotFound);
        refused(&[lost; 2]).await;

        // The offer is withdrawn: the wallet waits for the user.
        lwd.world().offers_unifomr = false;
        let engine = unifomr_engine(&url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.snapshot().omr_halt, Some(OmrHalt::ServerUnsupported));
        assert_eq!(scanned(&drk).await, 0);
        assert!(lwd.take_calls().is_empty());
    });
}

/// The published counts decide what is downloaded in full, so a server must not
/// be able to leave some out, or to show others than Round 1 has.
#[test]
fn false_message_counts_are_refused() {
    tests::with_test_wallet("v4-counts", async |drk, _| {
        wallet_and_payee(&drk).await;
        let lwd = Lwd(Arc::new(Mutex::new(World::new(
            Blocks::new(&[3000, 0]),
            1030,
        ))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        for (totals, expected) in [
            (vec![], "no message count for range 0"),
            (vec![2990], "3000 messages"),
        ] {
            lwd.world().false_totals = Some(totals);
            let engine = unifomr_engine(&url);
            let err = run_sync_cycle_fenced(&drk, &engine).await.unwrap_err();
            assert!(err.contains(expected), "{err}");
            assert_eq!(scanned(&drk).await, 0);
            let calls = lwd.take_calls();
            assert!(of(&calls, "FetchCompactPir").is_empty());
            assert!(of(&calls, "GetCompactOutputBodies").is_empty());
        }
    });
}

#[test]
fn outputs_that_are_left_out_or_not_on_chain_are_refused() {
    let blocks = Blocks::new(&[2560, 0]);
    let window = blocks.segment(0, 1023, 1030).unwrap();
    assert_eq!(window.retrieval, Retrieval::Unifomr);
    assert_eq!(window.messages, Some(2560));
    let bodies: Vec<_> = blocks.bodies(3).collect();
    assert!(!bodies.is_empty());
    let commitments = |coins: Vec<Vec<u8>>| vec![(3, coins)];
    let coins: Vec<_> = bodies.iter().map(|body| body.coin.clone()).collect();
    let compact = |height: u32| {
        let rows =
            blocks
                .bodies(height)
                .map(|body| crate::lightwallet_client::CompactOutputBodyDto {
                    height,
                    hash: body.hash,
                    prev_hash: body.prev_hash,
                    coin: body.coin,
                    encrypted_note: body.encrypted_note,
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    tx_hash: body.tx_hash,
                    func_code: body.func_code,
                    timestamp: body.timestamp,
                });
        crate::lightwallet_client::compact_bodies_to_blocks(rows.collect())
    };
    let check = unifomr_v4::check_outputs_are_committed;
    assert_eq!(
        check(&compact(3), &commitments(coins.clone()), Retrieval::Full),
        Ok(())
    );
    // An output that is left out of a full download would be lost for good.
    let err = check(&[], &commitments(coins.clone()), Retrieval::Full).unwrap_err();
    assert!(err.contains("left out"), "{err}");
    // A window returns only the wallet's outputs, but they must be on chain.
    assert_eq!(check(&[], &commitments(coins), Retrieval::Unifomr), Ok(()));
    let err = check(&compact(3), &commitments(Vec::new()), Retrieval::Unifomr).unwrap_err();
    assert!(err.contains("not a note commitment"), "{err}");
}

/// The clue key of another wallet's address, signed by it.
pub(crate) fn signed_entry(payment: &SecretKey, wallet: u8, version: u64) -> DirectoryEntry {
    let payment_pubkey = darkfi_sdk::crypto::PublicKey::from_secret(*payment).to_bytes();
    let (_, key) =
        blackhawk_unifomr::clue_keypair_for_address(&[wallet; 32], NETWORK, &payment_pubkey)
            .unwrap();
    let clue_public_key = blackhawk_unifomr::serialize_public_key(&key);
    let ownership_proof = crate::unifomr::sign_clue_pk_ownership(
        payment,
        NETWORK,
        version,
        &payment_pubkey,
        &clue_public_key,
    );
    DirectoryEntry {
        payment_pubkey,
        key_version: version,
        clue_public_key,
        ownership_proof,
    }
}

fn directory_server(room: usize) -> (Lwd, crate::lightwallet_client::LightwalletClient) {
    let mut world = World::new(Blocks::new(&[]), 0);
    world.directory_room = room;
    let lwd = Lwd(Arc::new(Mutex::new(world)));
    let client = crate::lightwallet_client::LightwalletClient::new(&serve_on_loopback(lwd.clone()));
    (lwd, client)
}

#[test]
fn a_server_cannot_take_back_or_replace_a_known_clue_key() {
    tests::with_test_wallet("v4-lookup", async |drk, _| {
        crate::sync::set_payment_meta_key(TEST_META_KEY);
        let (lwd, client) = directory_server(512);
        let payment = SecretKey::random(&mut rand::rngs::OsRng);
        let old = signed_entry(&payment, 1, 1);
        let new = signed_entry(&payment, 2, 2);
        let recipient = old.payment_pubkey;
        let stranger = SecretKey::random(&mut rand::rngs::OsRng);
        let list = |entry: Option<&DirectoryEntry>| {
            let mut world = lwd.world();
            world.directory.clear();
            // Somebody else is always listed.
            let other = signed_entry(&stranger, 5, 1);
            for entry in entry.into_iter().chain([&other]) {
                world.directory.insert(entry.payment_pubkey, entry.clone());
            }
        };
        let resolve = async || {
            let key = resolve_clue_key(&drk, NETWORK, &recipient, &client).await?;
            Ok::<_, String>(key.map(|key| blackhawk_unifomr::serialize_public_key(&key)))
        };
        let key = |entry: &DirectoryEntry| Ok(Some(entry.clue_public_key.clone()));

        // Not listed is not an error; the payment goes out without a key.
        list(None);
        assert_eq!(resolve().await, Ok(None));
        // Nobody else can list a key for an address that is not theirs.
        let mut forged = signed_entry(&stranger, 6, 9);
        forged.payment_pubkey = recipient;
        list(Some(&forged));
        assert!(resolve().await.unwrap_err().contains("refused"));

        list(Some(&old));
        assert_eq!(resolve().await, key(&old));
        list(Some(&new));
        assert_eq!(resolve().await, key(&new));
        // The old key again, another key at the same version, no key, a forged
        // one, an unknown lookup mode, and a directory that fails.
        list(Some(&old));
        assert_eq!(resolve().await, key(&new));
        list(Some(&signed_entry(&payment, 3, 2)));
        assert_eq!(resolve().await, key(&new));
        list(None);
        assert_eq!(resolve().await, key(&new));
        list(Some(&forged));
        assert_eq!(resolve().await, key(&new));
        lwd.world().directory_mode = 2;
        assert_eq!(resolve().await, key(&new));
        lwd.world().directory_mode = 1;
        lwd.world().faults = vec![("GetClueDirectoryInfo", Code::Unimplemented)];
        assert_eq!(resolve().await, key(&new));
        // A real newer key still replaces it.
        let newest = signed_entry(&payment, 4, 3);
        list(Some(&newest));
        assert_eq!(resolve().await, key(&newest));
    });
}

#[test]
fn own_clue_keys_are_published_once_a_day_at_a_version_that_wins() {
    tests::with_test_wallet("v4-register", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let (lwd, client) = directory_server(512);
        // Another wallet with the same address has published its key.
        let theirs = signed_entry(&me.keys.secret, 9, 3);
        let address = theirs.payment_pubkey;
        lwd.world().directory.insert(address, theirs);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        for attempts in [2, 0] {
            let status = register_own_clue_keys(&drk, &client).await;
            assert_eq!(status, ClueKeyStatus::Registered);
            let calls = lwd.take_calls();
            assert_eq!(of(&calls, "RegisterCluePublicKey").len(), attempts);
        }
        let listed = lwd.world().directory[&address].clone();
        assert_eq!(listed.key_version, 4);
        let wallet = drk.read().await;
        let detection = crate::clue_keys::detection_secret(&wallet).await.unwrap();
        let (_, mine) =
            blackhawk_unifomr::clue_keypair_for_address(&detection[..], NETWORK, &address).unwrap();
        assert_eq!(
            listed.clue_public_key,
            blackhawk_unifomr::serialize_public_key(&mine)
        );
        // The version is remembered, so a server that lost it gets it back.
        let again = own_clue_key(&wallet, NETWORK, &detection, &me.keys.secret).unwrap();
        assert_eq!(again.key_version, 4);
        assert_eq!(again.clue_public_key, listed.clue_public_key);
    });
}

#[test]
fn a_full_directory_has_its_own_status_and_is_left_alone_for_a_while() {
    tests::with_test_wallet("v4-full", async |drk, _| {
        wallet_and_payee(&drk).await;
        let (lwd, client) = directory_server(0);
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        for attempts in [1, 0] {
            let status = register_own_clue_keys(&drk, &client).await;
            assert_eq!(status, ClueKeyStatus::DirectoryFull);
            let calls = lwd.take_calls();
            assert_eq!(of(&calls, "RegisterCluePublicKey").len(), attempts);
        }
    });
}

#[test]
fn overflow_at_block_zero_does_not_apply_block_zero() {
    assert_eq!(unifomr_v4::apply_end(0, 1023, Some(0)), None);
    assert_eq!(unifomr_v4::apply_end(0, 0, Some(0)), None);
    assert_eq!(unifomr_v4::apply_end(0, 1023, Some(1)), Some(0));
    assert_eq!(unifomr_v4::apply_end(1024, 2047, Some(1024)), None);
    assert_eq!(unifomr_v4::apply_end(1024, 2047, Some(1500)), Some(1499));
    assert_eq!(unifomr_v4::apply_end(0, 1023, None), Some(1023));

    tests::with_test_wallet("v4-overflow-zero", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let mut blocks = Blocks::new(&[2560]);
        let stranger = Arc::clone(&blocks.stranger);
        for index in 3..23u32 {
            let mut coin = [0; 32];
            coin[4..8].copy_from_slice(&index.to_le_bytes());
            coin[8] = 1;
            blocks.outputs[0].push(Output {
                coin,
                note: vec![5; 64],
                clue: Some(Arc::clone(&stranger)),
                func_code: 3,
            });
        }
        for i in 0..21u64 {
            blocks.pay(0, &me, 1 + i, true);
        }
        let tip = 1023;
        let lwd = Lwd(Arc::new(Mutex::new(World::new(blocks, tip))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = unifomr_engine(&url);
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();

        assert_eq!(scanned(&drk).await, 0);
        {
            let wallet = drk.read().await;
            assert_eq!(merkle_tree_height(&wallet), None);
            assert!(!merkle_from_genesis(&wallet));
        }
        assert!(values(&drk).await.is_empty());
        assert!(engine.recent_accepted_blocks().is_empty());
        assert_eq!(engine.snapshot().omr_halt, Some(OmrHalt::Overflow(0)));
        assert_eq!(engine.status(), LightSyncStatus::Error);
        lwd.take_calls();

        // Stays stopped across cycles and restarts without issuing RPCs.
        for engine in [engine, unifomr_engine(&url)] {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
            assert_eq!(engine.snapshot().omr_halt, Some(OmrHalt::Overflow(0)));
            assert_eq!(engine.status(), LightSyncStatus::Error);
            assert!(lwd.take_calls().is_empty());
        }

        // Switching to trial decryption recovers all 21 payments in block 0.
        let engine = SyncEngine::new(url);
        while scanned(&drk).await < tip || engine.status() != LightSyncStatus::Synced {
            run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        }
        assert_eq!(values(&drk).await, (1..=21).collect::<Vec<_>>());
        assert_eq!(engine.snapshot().omr_halt, None);
    });
}

#[test]
fn dao_broadcast_clues_and_directory_rpc_are_uniform_for_own_and_external() {
    use darkfi_money_contract::{
        client::MoneyNote,
        model::{
            CoinAttributes, MoneyTokenMintParamsV1, MoneyTransferParamsV1, Output, DARK_TOKEN_ID,
        },
        MoneyFunction,
    };
    use darkfi_sdk::crypto::{
        contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote, BaseBlind, FuncId, ScalarBlind,
    };
    use darkfi_sdk::pasta::{group::ff::Field, pallas};
    use rand::rngs::OsRng;

    let make_output = |to: &darkfi_sdk::crypto::PublicKey, value: u64| {
        let note = MoneyNote {
            value,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            coin_blind: BaseBlind::random(&mut OsRng),
            value_blind: ScalarBlind::random(&mut OsRng),
            token_blind: BaseBlind::random(&mut OsRng),
            memo: Vec::new(),
        };
        let coin = CoinAttributes {
            public_key: *to,
            value,
            token_id: note.token_id,
            spend_hook: note.spend_hook,
            user_data: note.user_data,
            blind: note.coin_blind,
        }
        .to_coin();
        Output {
            value_commit: pallas::Point::default(),
            token_commit: pallas::Base::ZERO,
            coin,
            note: AeadEncryptedNote::encrypt(&note, to, &mut OsRng).unwrap(),
            tx_local: false,
        }
    };
    let transfer_tx = |change_to: &darkfi_sdk::crypto::PublicKey,
                       pay_to: &darkfi_sdk::crypto::PublicKey| {
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        data.extend(darkfi_serial::serialize(&MoneyTransferParamsV1 {
            inputs: Vec::new(),
            outputs: vec![make_output(change_to, 1), make_output(pay_to, 5)],
        }));
        darkfi::tx::Transaction {
            calls: vec![darkfi_sdk::dark_tree::DarkLeaf {
                data: darkfi_sdk::ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data,
                },
                parent_index: None,
                children_indexes: Vec::new(),
            }],
            proofs: Vec::new(),
            signatures: Vec::new(),
        }
    };
    let mint_tx = |change_to: &darkfi_sdk::crypto::PublicKey,
                   pay_to: &darkfi_sdk::crypto::PublicKey| {
        let mut fee_data = vec![MoneyFunction::FeeV1 as u8];
        fee_data.extend(1u64.to_le_bytes());
        fee_data.extend(darkfi_serial::serialize(
            &darkfi_money_contract::model::MoneyFeeParamsV1 {
                input: darkfi_money_contract::model::Input {
                    value_commit: pallas::Point::default(),
                    token_commit: pallas::Base::ZERO,
                    nullifier: darkfi_money_contract::model::Nullifier::from(pallas::Base::ZERO),
                    merkle_root: darkfi_sdk::crypto::MerkleNode::from(pallas::Base::ZERO),
                    user_data_enc: pallas::Base::ZERO,
                    signature_public: *change_to,
                    tx_local: false,
                },
                output: make_output(change_to, 1),
                fee_value_blind: ScalarBlind::random(&mut OsRng),
                token_blind: BaseBlind::random(&mut OsRng),
            },
        ));
        let minted = make_output(pay_to, 5);
        let mut mint_data = vec![MoneyFunction::TokenMintV1 as u8];
        mint_data.extend(darkfi_serial::serialize(&MoneyTokenMintParamsV1 {
            coin: minted.coin,
            enc_note: minted.note,
        }));
        darkfi::tx::Transaction {
            calls: vec![
                darkfi_sdk::dark_tree::DarkLeaf {
                    data: darkfi_sdk::ContractCall {
                        contract_id: *MONEY_CONTRACT_ID,
                        data: fee_data,
                    },
                    parent_index: None,
                    children_indexes: Vec::new(),
                },
                darkfi_sdk::dark_tree::DarkLeaf {
                    data: darkfi_sdk::ContractCall {
                        contract_id: *MONEY_CONTRACT_ID,
                        data: mint_data,
                    },
                    parent_index: None,
                    children_indexes: Vec::new(),
                },
            ],
            proofs: Vec::new(),
            signatures: Vec::new(),
        }
    };

    tests::with_test_wallet("v4-dao-uniform", async |drk, _| {
        let me = wallet_and_payee(&drk).await;
        let (lwd, client) = directory_server(512);
        let ext_secret = SecretKey::random(&mut OsRng);
        let ext_pk = darkfi_sdk::crypto::PublicKey::from_secret(ext_secret);
        let ext_entry = signed_entry(&ext_secret, 9, 1);
        let (ext_clue_sk, _) = blackhawk_unifomr::clue_keypair_for_address(
            &[9; 32],
            NETWORK,
            &ext_entry.payment_pubkey,
        )
        .unwrap();
        let my_detection = crate::clue_keys::detection_secret(&drk).await.unwrap();
        let (my_clue_sk, _) =
            blackhawk_unifomr::clue_keypair_from_wallet(&my_detection[..], NETWORK).unwrap();
        let matches = |sk: &blackhawk_unifomr::RlweSecretKey, raw_clue: &[u8]| {
            let clue = blackhawk_unifomr::deserialize_clue(raw_clue).unwrap();
            sk.decrypt_error(&clue)
                .iter()
                .all(|e| e.abs() <= blackhawk_unifomr::CLUE_ERROR_BOUND)
        };
        lwd.world()
            .directory
            .insert(ext_entry.payment_pubkey, ext_entry);

        // Warm static DIRECTORY with the current epoch so both calls observe the same RPC shape.
        let _ = resolve_clue_key(&drk, NETWORK, &[0xAB; 32], &client).await;
        lwd.take_calls();

        for (label, tx_own, tx_ext) in [
            (
                "transfer",
                transfer_tx(&me.keys.public, &me.keys.public),
                transfer_tx(&me.keys.public, &ext_pk),
            ),
            (
                "mint",
                mint_tx(&me.keys.public, &me.keys.public),
                mint_tx(&me.keys.public, &ext_pk),
            ),
        ] {
            let raw_own = crate::dao::build_raw_wallet_tx(
                &drk,
                &tx_own,
                Some((me.keys.public, 1)),
                &client,
                true,
            )
            .await
            .unwrap();
            let own_calls = lwd.take_calls();
            let raw_ext =
                crate::dao::build_raw_wallet_tx(&drk, &tx_ext, Some((ext_pk, 1)), &client, true)
                    .await
                    .unwrap();
            let ext_calls = lwd.take_calls();

            // Another test running in parallel may overwrite the process-wide
            // DIRECTORY cache epoch between these calls, causing either one to
            // refresh the snapshot; both must always begin with GetClueDirectoryInfo.
            for (kind, calls) in [("own", &own_calls), ("ext", &ext_calls)] {
                let methods: Vec<&str> = calls.iter().map(|c| c.method).collect();
                assert!(
                    matches!(
                        methods.as_slice(),
                        ["GetClueDirectoryInfo"]
                            | ["GetClueDirectoryInfo", "GetClueDirectorySnapshot"]
                    ),
                    "{label} ({kind}): unexpected RPC sequence {methods:?}"
                );
            }
            assert!(raw_own.omr_clue.is_empty(), "{label}");
            assert_eq!(raw_own.omr_clue_output_index, 0, "{label}");
            assert!(raw_ext.omr_clue.is_empty(), "{label}");
            assert_eq!(raw_ext.omr_clue_output_index, 0, "{label}");
            let indices = |raw: &proto::RawTransaction| {
                raw.extra_omr_clues
                    .iter()
                    .map(|c| c.output_index)
                    .collect::<Vec<_>>()
            };
            assert_eq!(indices(&raw_own), [0, 1], "{label}");
            assert_eq!(indices(&raw_ext), [0, 1], "{label}");
            assert!(
                matches(&my_clue_sk, &raw_own.extra_omr_clues[0].omr_clue),
                "{label}"
            );
            assert!(
                matches(&my_clue_sk, &raw_own.extra_omr_clues[1].omr_clue),
                "{label}"
            );
            assert!(
                matches(&my_clue_sk, &raw_ext.extra_omr_clues[0].omr_clue),
                "{label}"
            );
            assert!(
                matches(&ext_clue_sk, &raw_ext.extra_omr_clues[1].omr_clue),
                "{label}"
            );
            assert!(
                !matches(&my_clue_sk, &raw_ext.extra_omr_clues[1].omr_clue),
                "{label}"
            );
        }
    });
}

#[test]
fn uncached_recipient_rejects_unknown_directory_mode_and_bad_snapshot() {
    tests::with_test_wallet("v4-dir-mode", async |drk, _| {
        crate::sync::set_payment_meta_key(TEST_META_KEY);
        let (lwd, client) = directory_server(512);
        let recipient = SecretKey::random(&mut rand::rngs::OsRng);
        let recipient_pk = darkfi_sdk::crypto::PublicKey::from_secret(recipient).to_bytes();

        for mode in [2, 0] {
            lwd.world().directory_mode = mode;
            let err = resolve_clue_key(&drk, NETWORK, &recipient_pk, &client)
                .await
                .map(|_| ())
                .unwrap_err();
            assert!(err.contains("mode"), "mode {mode}: {err}");
        }

        // Fresh entry ensures a new epoch_id that misses the static DIRECTORY cache.
        let stranger = SecretKey::random(&mut rand::rngs::OsRng);
        let entry = signed_entry(&stranger, 7, 1);
        {
            let mut world = lwd.world();
            world.directory_mode = 1;
            world.directory.insert(entry.payment_pubkey, entry);
            world.corrupt_directory_snapshot = true;
        }
        assert!(resolve_clue_key(&drk, NETWORK, &recipient_pk, &client)
            .await
            .is_err());

        // A transient outage still lets sends proceed without a clue key.
        {
            let mut world = lwd.world();
            world.corrupt_directory_snapshot = false;
            world.faults = vec![("GetClueDirectoryInfo", Code::Unavailable)];
        }
        assert!(matches!(
            resolve_clue_key(&drk, NETWORK, &recipient_pk, &client).await,
            Ok(None)
        ));
    });
}

#[test]
fn closed_range_counts_caps_ranges_per_cycle_on_huge_tip() {
    let (lwd, client) = directory_server(512);
    smol::block_on(async {
        {
            let mut world = lwd.world();
            world.tip = u32::MAX;
            world.synthetic_split_page_size = Some(512);
        }
        let (plan_tip, counts, more) = unifomr_v4::closed_range_counts(&client, 0, u32::MAX)
            .await
            .unwrap();
        assert_eq!(counts.len(), 512);
        assert_eq!(plan_tip, 512 * RANGE_BLOCKS - 1);
        assert!(more);
        assert_eq!(of(&lwd.take_calls(), "GetOmrRangeCounts").len(), 1);
        let plan = plan_sync(0, plan_tip, &counts).unwrap();
        assert!(plan.iter().all(|seg| seg.messages.is_some()));

        // Mid-chain starts from its group boundary and caps at 512 aligned ranges.
        let (plan_tip, counts, more) = unifomr_v4::closed_range_counts(&client, 5_000, u32::MAX)
            .await
            .unwrap();
        assert_eq!(counts.len(), 512);
        assert_eq!(plan_tip, 516 * RANGE_BLOCKS - 1);
        assert!(more);
        assert_eq!(of(&lwd.take_calls(), "GetOmrRangeCounts").len(), 1);

        // Multi-page response still stops at 512 ranges.
        {
            let mut world = lwd.world();
            world.tip = 600_000;
            world.synthetic_split_page_size = Some(200);
        }
        let (plan_tip, counts, more) = unifomr_v4::closed_range_counts(&client, 0, 600_000)
            .await
            .unwrap();
        assert_eq!(counts.len(), 512);
        assert_eq!(plan_tip, 512 * RANGE_BLOCKS - 1);
        assert!(more);
        assert_eq!(of(&lwd.take_calls(), "GetOmrRangeCounts").len(), 3);

        // Near u32::MAX the batch ends at the chain tip without overflowing.
        {
            let mut world = lwd.world();
            world.tip = u32::MAX;
            world.synthetic_split_page_size = Some(512);
        }
        let (plan_tip, counts, more) =
            unifomr_v4::closed_range_counts(&client, u32::MAX - 10, u32::MAX)
                .await
                .unwrap();
        assert_eq!(counts.len(), 4);
        assert_eq!(plan_tip, u32::MAX);
        assert!(!more);
    });
}

#[test]
fn repeated_failed_precondition_halts_unifomr_sync() {
    tests::with_test_wallet("v4-precond-halt", async |drk, _| {
        wallet_and_payee(&drk).await;
        let lwd = Lwd(Arc::new(Mutex::new(World::new(
            Blocks::new(&[2560, 0]),
            1030,
        ))));
        let url = serve_on_loopback(lwd.clone());
        let drk: DrkPtr = Arc::new(smol::lock::RwLock::new(drk));
        let engine = unifomr_engine(&url);

        lwd.world().faults = vec![("GetOmrRangeCounts", Code::FailedPrecondition); 5];
        for i in 1..=5 {
            assert!(run_sync_cycle_fenced(&drk, &engine).await.is_err());
            assert_eq!(engine.snapshot().omr_failure_count, i);
        }
        assert!(matches!(
            engine.snapshot().omr_halt,
            Some(OmrHalt::Failures(_))
        ));
        assert_eq!(engine.status(), LightSyncStatus::Error);
        assert!(engine.unifomr_halted());
        lwd.take_calls();

        // Once halted, the next cycle stays Idle and issues no range-count RPCs.
        run_sync_cycle_fenced(&drk, &engine).await.unwrap();
        assert_eq!(engine.status(), LightSyncStatus::Error);
        assert!(of(&lwd.take_calls(), "GetOmrRangeCounts").is_empty());
    });
}
