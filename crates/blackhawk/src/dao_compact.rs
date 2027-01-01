//! Apply compact DAO calls from lightwalletd.
//!
//! The server drops proofs. Payload layouts match `compact_dao_call` in
//! `darkfi-lightwalletd`:
//! - mint (0): `PublicKey`; bulla is the DAO bulla
//! - propose (1): `(pallas::Base, AeadEncryptedNote)`; bulla is the proposal bulla
//! - vote (2): [`VotePayload`]; bulla is the proposal bulla
//! - exec (3): `u8` early-exec flag; bulla is the proposal bulla
//!
//! Auth transfers (4) are not used.

use std::collections::{HashMap, HashSet};

use darkfi_dao_contract::model::{DaoBulla, DaoProposal, DaoProposalBulla};
use darkfi_money_contract::model::Nullifier;
use darkfi_sdk::crypto::note::{AeadEncryptedNote, ElGamalEncryptedNote};
use darkfi_sdk::crypto::{MerkleNode, MerkleTree, PublicKey};
use darkfi_sdk::pasta::pallas;
use darkfi_sdk::tx::TransactionHash;
use darkfi_serial::{deserialize, serialize};
use drk::dao::{
    ProposalRecord, VoteRecord, KVDB_MERKLE_TREES_DAO_DAOS, KVDB_MERKLE_TREES_DAO_PROPOSALS,
};
use drk::Drk;
use num_bigint::BigUint;

use crate::dao_tally::{open_vote, OpenedVote, VoteCommits};
use crate::note_batch::{MONEY_FUNC_AUTH_TOKEN_FREEZE, MONEY_FUNC_AUTH_TOKEN_MINT};

const DAO_KIND_MINT: u32 = 0;
const DAO_KIND_PROPOSE: u32 = 1;
const DAO_KIND_VOTE: u32 = 2;
const DAO_KIND_EXEC: u32 = 3;
const DISCOVERED_DAOS_TREE: &str = "discovered_daos";
const MONEY_FUNC_HISTORY_TREE: &str = "money_func_history";

/// One `CompactDaoCall` from the lightwalletd stream.
#[derive(Debug, Clone)]
pub struct CompactDaoCall {
    pub height: u32,
    pub tx_hash: Vec<u8>,
    pub kind: u32,
    pub bulla: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Auth-token mint or freeze. `coin` is 32 zero bytes and the note is empty.
#[derive(Debug, Clone)]
pub struct CompactFuncEvent {
    pub height: u32,
    pub tx_hash: Vec<u8>,
    pub func_code: u32,
}

/// `(note, nullifiers, yes commitment, sum of the weight commitments)`
type VotePayload = (
    ElGamalEncryptedNote<4>,
    Vec<Nullifier>,
    pallas::Point,
    pallas::Point,
);

/// Undo the DAO and token freeze records above `rollback_height`.
pub async fn rewind_compact_records(drk: &Drk, rollback_height: u32) -> Result<(), String> {
    let height = drk::walletdb::Value::from(i64::from(rollback_height));
    let sql = [
        format!(
            "UPDATE {} SET {} = NULL, {} = NULL WHERE {} > ?1;",
            *drk::dao::DAO_PROPOSALS_TABLE,
            drk::dao::DAO_PROPOSALS_COL_EXEC_HEIGHT,
            drk::dao::DAO_PROPOSALS_COL_EXEC_TX_HASH,
            drk::dao::DAO_PROPOSALS_COL_EXEC_HEIGHT,
        ),
        format!(
            "DELETE FROM {} WHERE {} > ?1 AND {} IS NULL;",
            *drk::dao::DAO_PROPOSALS_TABLE,
            drk::dao::DAO_PROPOSALS_COL_MINT_HEIGHT,
            drk::dao::DAO_PROPOSALS_COL_DATA,
        ),
        format!(
            "DELETE FROM {} WHERE {} > ?1;",
            *drk::dao::DAO_VOTES_TABLE,
            drk::dao::DAO_VOTES_COL_BLOCK_HEIGHT,
        ),
    ];
    for query in sql {
        drk.wallet
            .exec_sql(&query, vec![height.clone()])
            .await
            .map_err(|e| format!("dao reorg: {e}"))?;
    }
    let mut output = Vec::new();
    drk.unconfirm_daos_after(&rollback_height, &mut output)
        .await
        .map_err(|e| format!("DAO reorg: {e}"))?;
    drk.unconfirm_dao_proposals_after(&rollback_height, &mut output)
        .await
        .map_err(|e| format!("DAO proposal reorg: {e}"))?;
    drk.unfreeze_mint_authorities_after(&rollback_height, &mut Vec::new())
        .await
        .map_err(|e| format!("token freeze reorg: {e}"))?;
    prune_height_prefixed(drk, MONEY_FUNC_HISTORY_TREE, rollback_height)?;
    prune_discovered_daos(drk, rollback_height)?;
    Ok(())
}

fn prune_height_prefixed(drk: &Drk, tree_name: &str, rollback_height: u32) -> Result<(), String> {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(tree_name) else {
        return Ok(());
    };
    let stale: Vec<Vec<u8>> = tree
        .iter()
        .flatten()
        .filter_map(|(key, _)| {
            if key.len() < 4 {
                return None;
            }
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&key[..4]);
            (u32::from_le_bytes(bytes) > rollback_height).then(|| key.to_vec())
        })
        .collect();
    for key in stale {
        tree.remove(key.as_slice())
            .map_err(|e| format!("prune {tree_name}: {e}"))?;
    }
    Ok(())
}

fn prune_discovered_daos(drk: &Drk, rollback_height: u32) -> Result<(), String> {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(DISCOVERED_DAOS_TREE) else {
        return Ok(());
    };
    let stale: Vec<Vec<u8>> = tree
        .iter()
        .flatten()
        .filter_map(|(key, value)| {
            if value.len() < 36 {
                return None;
            }
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&value[32..36]);
            (u32::from_le_bytes(bytes) > rollback_height).then(|| key.to_vec())
        })
        .collect();
    for key in stale {
        tree.remove(key.as_slice())
            .map_err(|e| format!("prune discovered daos: {e}"))?;
    }
    Ok(())
}

/// Test entry point: apply DAO calls against the wallet's current Money tree
/// and nullifier SMT. Sync uses [`apply_dao_calls_with_state`] directly.
#[cfg(test)]
pub async fn apply_dao_calls(drk: &Drk, calls: &[CompactDaoCall]) -> Result<(), String> {
    use drk::cache::{CacheOverlay, CacheSmtStorage, KVDB_MONEY_SMT_TREE};
    if calls.is_empty() {
        return Ok(());
    }
    let money_tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("load money tree for DAO calls: {e}"))?;
    let overlay = CacheOverlay::new(&drk.cache)
        .map_err(|e| format!("open cache overlay for DAO SMT: {e}"))?;
    let smt_store = CacheSmtStorage::new(overlay, KVDB_MONEY_SMT_TREE);
    let smt_snapshot = smt_store
        .snapshot()
        .map_err(|e| format!("snapshot money nullifiers SMT: {e}"))?;
    apply_dao_calls_with_state(drk, calls, &money_tree, &smt_snapshot, true).await
}

/// Require lightwalletd >= 0.3.28 advertising 4-part DAO vote payloads
/// (including yes and weight commitments) before syncing or rebuilding DAO state.
pub(crate) fn ensure_dao_vote_commitments_supported(
    info: &crate::lightwallet_client::LightServerInfo,
) -> Result<(), String> {
    if !info.dao_vote_commitments {
        return Err(
            "lightwalletd does not advertise DAO vote commitment support \
             (requires darkfi-lightwalletd >= 0.3.28); update the server before syncing"
                .into(),
        );
    }
    Ok(())
}

enum ApplyCallError {
    /// Wire/decode or storage failure (e.g. legacy 2-part vote payload from
    /// pre-0.3.28 lightwalletd). Must abort the batch so the scan cursor does
    /// not advance past dropped votes.
    Fatal(String),
    /// Per-call validation rejection (e.g. forged commitment mismatch or bad
    /// non-vote call) that is logged and skipped.
    Skipped(String),
}

pub(crate) async fn apply_dao_calls_with_state(
    drk: &Drk,
    calls: &[CompactDaoCall],
    money_tree: &MerkleTree,
    nullifiers_smt_snapshot: &HashMap<BigUint, pallas::Base>,
    append_trees: bool,
) -> Result<(), String> {
    if calls.is_empty() {
        return Ok(());
    }
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let (mut daos_tree, mut proposals_tree) = drk
        .get_dao_trees()
        .await
        .map_err(|e| format!("load DAO merkle trees: {e}"))?;
    let mut daos_tree_dirty = false;
    let mut proposals_tree_dirty = false;
    for call in calls {
        match apply_one(
            drk,
            &daos,
            call,
            &mut daos_tree,
            &mut daos_tree_dirty,
            &mut proposals_tree,
            &mut proposals_tree_dirty,
            money_tree,
            nullifiers_smt_snapshot,
            append_trees,
        )
        .await
        {
            Ok(()) => {}
            Err(ApplyCallError::Fatal(e)) => return Err(e),
            Err(ApplyCallError::Skipped(e)) => {
                tracing::warn!(
                    target: "wallet-sync",
                    "compact DAO call kind {} at height {} skipped: {e}",
                    call.kind,
                    call.height
                );
            }
        }
    }
    if daos_tree_dirty || proposals_tree_dirty {
        drk.cache
            .insert_merkle_trees(&[
                (KVDB_MERKLE_TREES_DAO_DAOS, &daos_tree),
                (KVDB_MERKLE_TREES_DAO_PROPOSALS, &proposals_tree),
            ])
            .map_err(|e| format!("persist DAO merkle trees: {e}"))?;
        let _ = drk.cache.kvdb.flush_default_mode();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_one(
    drk: &Drk,
    daos: &[drk::dao::DaoRecord],
    call: &CompactDaoCall,
    daos_tree: &mut MerkleTree,
    daos_tree_dirty: &mut bool,
    proposals_tree: &mut MerkleTree,
    proposals_tree_dirty: &mut bool,
    money_tree: &MerkleTree,
    nullifiers_smt_snapshot: &HashMap<BigUint, pallas::Base>,
    append_trees: bool,
) -> Result<(), ApplyCallError> {
    match call.kind {
        DAO_KIND_MINT => apply_mint(drk, call, daos_tree, daos_tree_dirty, append_trees).await,
        DAO_KIND_PROPOSE => {
            apply_propose(
                drk,
                daos,
                call,
                proposals_tree,
                proposals_tree_dirty,
                money_tree,
                nullifiers_smt_snapshot,
                append_trees,
            )
            .await
        }
        DAO_KIND_VOTE => apply_vote(drk, daos, call).await,
        DAO_KIND_EXEC => apply_exec(drk, call).await,
        _ => Ok(()),
    }
}

async fn dao_exists_by_bulla(drk: &Drk, bulla: &DaoBulla) -> Result<bool, ApplyCallError> {
    let query = format!(
        "SELECT 1 FROM {} WHERE {} = ?1 LIMIT 1;",
        *drk::dao::DAO_DAOS_TABLE,
        drk::dao::DAO_DAOS_COL_BULLA,
    );
    let rows = drk
        .wallet
        .query_custom(&query, vec![drk::walletdb::Value::from(serialize(bulla))])
        .await
        .map_err(|e| ApplyCallError::Fatal(format!("query DAO record: {e}")))?;
    Ok(!rows.is_empty())
}

async fn lookup_dao_proposal_by_bulla(
    drk: &Drk,
    bulla: &DaoProposalBulla,
) -> Result<Option<ProposalRecord>, ApplyCallError> {
    let query = format!(
        "SELECT 1 FROM {} WHERE {} = ?1 LIMIT 1;",
        *drk::dao::DAO_PROPOSALS_TABLE,
        drk::dao::DAO_PROPOSALS_COL_BULLA,
    );
    let rows = drk
        .wallet
        .query_custom(&query, vec![drk::walletdb::Value::from(serialize(bulla))])
        .await
        .map_err(|e| ApplyCallError::Fatal(format!("query DAO proposal: {e}")))?;
    if rows.is_empty() {
        return Ok(None);
    }
    drk.get_dao_proposal_by_bulla(bulla)
        .await
        .map(Some)
        .map_err(|e| ApplyCallError::Fatal(format!("load DAO proposal: {e}")))
}

async fn apply_mint(
    drk: &Drk,
    call: &CompactDaoCall,
    daos_tree: &mut MerkleTree,
    daos_tree_dirty: &mut bool,
    append_trees: bool,
) -> Result<(), ApplyCallError> {
    let bulla = dao_bulla(&call.bulla).map_err(ApplyCallError::Skipped)?;
    if append_trees {
        if !daos_tree.append(MerkleNode::from(bulla.inner())) {
            return Err(ApplyCallError::Fatal(
                "DAO Merkle tree append failed (capacity reached)".into(),
            ));
        }
        *daos_tree_dirty = true;
    }
    let notes_public: PublicKey = deserialize(&call.payload)
        .map_err(|e| ApplyCallError::Skipped(format!("mint notes key: {e}")))?;
    let tx_hash = tx_hash(&call.tx_hash).map_err(ApplyCallError::Skipped)?;
    if dao_exists_by_bulla(drk, &bulla).await? {
        let leaf = if append_trees {
            daos_tree
                .mark()
                .ok_or_else(|| ApplyCallError::Fatal("DAO Merkle tree mark failed".to_string()))?
        } else {
            crate::sync::placeholder_leaf_position().map_err(ApplyCallError::Fatal)?
        };
        drk.confirm_dao(&bulla, &leaf, &tx_hash, &0, &call.height)
            .await
            .map_err(|e| ApplyCallError::Fatal(e.to_string()))?;
        return Ok(());
    }
    remember_discovered_dao(drk, &bulla, &notes_public, call.height, &tx_hash)
        .map_err(ApplyCallError::Fatal)
}

#[allow(clippy::too_many_arguments)]
async fn apply_propose(
    drk: &Drk,
    daos: &[drk::dao::DaoRecord],
    call: &CompactDaoCall,
    proposals_tree: &mut MerkleTree,
    proposals_tree_dirty: &mut bool,
    money_tree: &MerkleTree,
    nullifiers_smt_snapshot: &HashMap<BigUint, pallas::Base>,
    append_trees: bool,
) -> Result<(), ApplyCallError> {
    let expected = proposal_bulla(&call.bulla).map_err(ApplyCallError::Skipped)?;
    if append_trees {
        if !proposals_tree.append(MerkleNode::from(expected.inner())) {
            return Err(ApplyCallError::Fatal(
                "DAO proposals Merkle tree append failed (capacity reached)".into(),
            ));
        }
        *proposals_tree_dirty = true;
    }
    let (token_commit, note): (pallas::Base, AeadEncryptedNote) = deserialize(&call.payload)
        .map_err(|e| ApplyCallError::Skipped(format!("propose payload: {e}")))?;
    let _ = token_commit;
    for dao in daos {
        let Some(secret) = dao.params.proposals_secret_key else {
            continue;
        };
        let Ok(proposal) = note.decrypt::<DaoProposal>(&secret) else {
            continue;
        };
        if proposal.dao_bulla != dao.bulla() || proposal.to_bulla() != expected {
            continue;
        }
        let leaf_pos = if append_trees {
            Some(proposals_tree.mark().ok_or_else(|| {
                ApplyCallError::Fatal("DAO proposals Merkle tree mark failed".to_string())
            })?)
        } else {
            None
        };
        let tx = tx_hash(&call.tx_hash).map_err(ApplyCallError::Skipped)?;
        if let Some(mut existing) = lookup_dao_proposal_by_bulla(drk, &expected).await? {
            if let Some(pos) = leaf_pos {
                existing.leaf_position = Some(pos);
            }
            existing.money_snapshot_tree = Some(money_tree.clone());
            existing.nullifiers_smt_snapshot = Some(nullifiers_smt_snapshot.clone());
            existing.mint_height = Some(call.height);
            existing.tx_hash = Some(tx);
            existing.call_index = Some(0);
            drk.put_dao_proposal(&existing)
                .await
                .map_err(|e| ApplyCallError::Fatal(format!("confirm proposal: {e}")))?;
            return Ok(());
        }
        let record = ProposalRecord {
            proposal,
            data: None,
            leaf_position: leaf_pos,
            money_snapshot_tree: Some(money_tree.clone()),
            nullifiers_smt_snapshot: Some(nullifiers_smt_snapshot.clone()),
            mint_height: Some(call.height),
            tx_hash: Some(tx),
            call_index: Some(0),
            exec_height: None,
            exec_tx_hash: None,
        };
        drk.put_dao_proposal(&record)
            .await
            .map_err(|e| ApplyCallError::Fatal(e.to_string()))?;
        return Ok(());
    }
    Ok(())
}

async fn apply_vote(
    drk: &Drk,
    daos: &[drk::dao::DaoRecord],
    call: &CompactDaoCall,
) -> Result<(), ApplyCallError> {
    let proposal_bulla = proposal_bulla(&call.bulla).map_err(ApplyCallError::Skipped)?;
    let Some(proposal_row) = lookup_dao_proposal_by_bulla(drk, &proposal_bulla).await? else {
        return Err(ApplyCallError::Skipped(
            "vote proposal is not stored".into(),
        ));
    };
    let Some(dao) = daos
        .iter()
        .find(|dao| dao.bulla() == proposal_row.proposal.dao_bulla)
    else {
        return Ok(());
    };
    let Some(secret) = dao.params.votes_secret_key else {
        return Ok(());
    };
    let (note, nullifiers, yes, all): VotePayload = deserialize(&call.payload).map_err(|e| {
        ApplyCallError::Fatal(format!(
            "vote payload decode failed at height {} (server may be pre-0.3.28): {e}",
            call.height
        ))
    })?;
    let vote = open_vote(&note, &VoteCommits { yes, all }, &secret)
        .ok_or_else(|| ApplyCallError::Skipped("the vote does not match its commitments".into()))?;
    store_vote(drk, call, &proposal_bulla, vote, nullifiers).await
}

async fn store_vote(
    drk: &Drk,
    call: &CompactDaoCall,
    proposal: &DaoProposalBulla,
    vote: OpenedVote,
    nullifiers: Vec<Nullifier>,
) -> Result<(), ApplyCallError> {
    let spent: HashSet<[u8; 32]> = nullifiers.iter().map(Nullifier::to_bytes).collect();
    if spent.is_empty() || spent.len() != nullifiers.len() {
        return Err(ApplyCallError::Skipped(
            "a vote needs nullifiers that all differ".into(),
        ));
    }
    let vote = VoteRecord {
        id: 0,
        proposal: *proposal,
        vote_option: vote.yes,
        yes_vote_blind: vote.yes_blind,
        all_vote_value: vote.weight,
        all_vote_blind: vote.weight_blind,
        block_height: call.height,
        tx_hash: tx_hash(&call.tx_hash).map_err(ApplyCallError::Skipped)?,
        call_index: 0,
        nullifiers,
    };
    // The wallet can scan a block twice, and drk would count this vote again.
    // The contract refuses a vote that reuses any one nullifier.
    let known = drk
        .get_dao_proposal_votes(proposal)
        .await
        .map_err(|e| ApplyCallError::Fatal(e.to_string()))?;
    let mut counted = known.iter().flat_map(|seen| &seen.nullifiers);
    if counted.any(|nullifier| spent.contains(&nullifier.to_bytes())) {
        return Ok(());
    }
    drk.put_dao_vote(&vote)
        .await
        .map_err(|e| ApplyCallError::Fatal(e.to_string()))
}

async fn apply_exec(drk: &Drk, call: &CompactDaoCall) -> Result<(), ApplyCallError> {
    let bulla = proposal_bulla(&call.bulla).map_err(ApplyCallError::Skipped)?;
    if lookup_dao_proposal_by_bulla(drk, &bulla).await?.is_none() {
        return Ok(());
    }
    let early: u8 = deserialize(&call.payload)
        .map_err(|e| ApplyCallError::Skipped(format!("exec payload: {e}")))?;
    let _ = early;
    let key = serialize(&bulla);
    let tx = serialize(&tx_hash(&call.tx_hash).map_err(ApplyCallError::Skipped)?);
    let query = format!(
        "UPDATE {} SET {} = ?1, {} = ?2 WHERE {} = ?3;",
        *drk::dao::DAO_PROPOSALS_TABLE,
        drk::dao::DAO_PROPOSALS_COL_EXEC_HEIGHT,
        drk::dao::DAO_PROPOSALS_COL_EXEC_TX_HASH,
        drk::dao::DAO_PROPOSALS_COL_BULLA,
    );
    drk.wallet
        .exec_sql(
            &query,
            vec![
                drk::walletdb::Value::from(i64::from(call.height)),
                drk::walletdb::Value::from(tx),
                drk::walletdb::Value::from(key),
            ],
        )
        .await
        .map_err(|e| ApplyCallError::Fatal(format!("exec update: {e}")))?;
    Ok(())
}

pub fn record_func_events(drk: &Drk, events: &[CompactFuncEvent]) -> Result<(), String> {
    if events.is_empty() {
        return Ok(());
    }
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(MONEY_FUNC_HISTORY_TREE)
        .map_err(|e| format!("open func history: {e}"))?;
    for event in events {
        if event.func_code != MONEY_FUNC_AUTH_TOKEN_MINT
            && event.func_code != MONEY_FUNC_AUTH_TOKEN_FREEZE
        {
            continue;
        }
        let mut key = event.height.to_le_bytes().to_vec();
        key.extend_from_slice(&event.tx_hash);
        key.push(event.func_code as u8);
        tree.insert(key.as_slice(), &[event.func_code as u8])
            .map_err(|e| format!("store func history: {e}"))?;
    }
    Ok(())
}

/// Mark the tokens as frozen whose freeze is in a block.
///
/// A compact block tells that a freeze happened, not of which token. Only the
/// wallet with the mint key can freeze, so its own copy of the transaction tells.
pub(crate) async fn apply_own_freezes(drk: &Drk) -> Result<(), String> {
    let authorities = drk
        .get_mint_authorities()
        .await
        .map_err(|e| format!("mint authorities: {e}"))?;
    if authorities.iter().all(|(_, _, _, frozen, _)| *frozen) {
        return Ok(());
    }
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(MONEY_FUNC_HISTORY_TREE)
        .map_err(|e| format!("open func history: {e}"))?;
    // Key: height (4 bytes), transaction hash (32 bytes), function code.
    for (key, _) in tree.iter().flatten() {
        if key.len() != 37 || u32::from(key[36]) != MONEY_FUNC_AUTH_TOKEN_FREEZE {
            continue;
        }
        let hash = tx_hash(&key[4..36])?.to_string();
        let Ok((_, _, _, tx)) = drk.get_tx_history_record(&hash).await else {
            continue; // Another wallet froze its token.
        };
        let height = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        for token_id in crate::tx_inspect::frozen_tokens(&tx) {
            let query = format!(
                "UPDATE {} SET {} = 1, {} = ?1 WHERE {} = ?2;",
                *drk::money::MONEY_TOKENS_TABLE,
                drk::money::MONEY_TOKENS_COL_IS_FROZEN,
                drk::money::MONEY_TOKENS_COL_FREEZE_HEIGHT,
                drk::money::MONEY_TOKENS_COL_TOKEN_ID,
            );
            drk.wallet
                .exec_sql(
                    &query,
                    vec![
                        drk::walletdb::Value::from(i64::from(height)),
                        drk::walletdb::Value::from(serialize(&token_id)),
                    ],
                )
                .await
                .map_err(|e| format!("mark token frozen: {e}"))?;
        }
    }
    Ok(())
}

fn remember_discovered_dao(
    drk: &Drk,
    bulla: &DaoBulla,
    notes_public: &PublicKey,
    height: u32,
    tx_hash: &TransactionHash,
) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(DISCOVERED_DAOS_TREE)
        .map_err(|e| format!("open discovered daos: {e}"))?;
    let mut value = notes_public.to_bytes().to_vec();
    value.extend_from_slice(&height.to_le_bytes());
    value.extend_from_slice(tx_hash.inner());
    let key = bulla.to_bytes();
    tree.insert(key.as_slice(), value.as_slice())
        .map_err(|e| format!("store discovered dao: {e}"))?;
    Ok(())
}

/// DAOs seen in a mint whose quorum and role keys are not in this wallet.
pub fn discovered_daos(drk: &Drk) -> Vec<DiscoveredDao> {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(DISCOVERED_DAOS_TREE) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in tree.iter().flatten() {
        let (key, value) = item;
        if key.len() != 32 || value.len() < 36 {
            continue;
        }
        let mut bulla = [0u8; 32];
        bulla.copy_from_slice(&key);
        let mut height_bytes = [0u8; 4];
        height_bytes.copy_from_slice(&value[32..36]);
        out.push(DiscoveredDao {
            bulla,
            height: u32::from_le_bytes(height_bytes),
        });
    }
    out
}

#[derive(Debug, Clone)]
pub struct DiscoveredDao {
    pub bulla: [u8; 32],
    pub height: u32,
}

/// Rebuild the DAOs and proposals Merkle trees from every DAO call through
/// `height`, and rewrite this wallet's DAO and proposal leaf positions.
///
/// Sync cannot keep these trees whole: a non-strict scan never appends to them
/// and a strict scan starts at the wallet birthday. A stored leaf can then name
/// a position the local tree never marked (drk panics with `PositionNotMarked`),
/// or the tree root is one the chain never had. DAO transactions rebuild first.
pub(crate) async fn rebuild_dao_trees(
    drk: &Drk,
    client: &crate::lightwallet_client::LightwalletClient,
    height: u32,
) -> Result<(), String> {
    let info = client.get_light_info().await?;
    ensure_dao_vote_commitments_supported(&info)?;
    let calls = fetch_dao_calls_through(client, height).await?;
    install_dao_trees(drk, &calls).await
}

async fn fetch_dao_calls_through(
    client: &crate::lightwallet_client::LightwalletClient,
    height: u32,
) -> Result<Vec<CompactDaoCall>, String> {
    crate::sync::fetch_from_genesis(client, height, |start, end, tip| async move {
        let (padded_start, padded_end) =
            crate::lightwallet_client::pad_block_range(start, end, tip);
        let calls = client
            .get_compact_dao_calls(padded_start, padded_end)
            .await?;
        Ok(calls
            .into_iter()
            .filter(|call| (start..=end).contains(&call.height))
            .collect())
    })
    .await
}

/// One-time upgrade migration: purge DAO votes stored before 0.4.13 (which were
/// inserted without commitment verification) and rewind sync so they are
/// refetched and verified.
///
/// Returns `Ok(true)` when pre-0.4.13 votes were purged and sync was rewound.
/// Subsequent calls see the persisted marker and return `Ok(false)` without
/// touching verified 0.4.13+ votes.
///
/// Sync is rewound before the purge, and the marker is stored only after both
/// succeed, so a crash at any point either retries the purge and rewind or
/// already has the rewound cursor and refetches the votes.
pub(crate) async fn migrate_unverified_dao_votes(drk: &Drk) -> Result<bool, String> {
    if crate::sync::dao_votes_verified_migrated(drk)? {
        return Ok(false);
    }
    let has_votes_table = dao_votes_table_exists(drk).await?;
    let rows = if has_votes_table {
        drk.wallet
            .query_multiple(
                &drk::dao::DAO_VOTES_TABLE,
                &[drk::dao::DAO_VOTES_COL_BLOCK_HEIGHT],
                vec![],
            )
            .await
            .map_err(|e| format!("query stored DAO votes for migration: {e}"))?
    } else {
        Vec::new()
    };
    if rows.is_empty() {
        let daos = if wallet_table_exists(drk, drk::dao::DAO_DAOS_TABLE.as_str()).await? {
            drk.get_daos()
                .await
                .map_err(|e| format!("query stored DAOs for vote migration: {e}"))?
        } else {
            Vec::new()
        };
        let proposals = if wallet_table_exists(drk, drk::dao::DAO_PROPOSALS_TABLE.as_str()).await? {
            drk.get_proposals()
                .await
                .map_err(|e| format!("query stored DAO proposals for vote migration: {e}"))?
        } else {
            Vec::new()
        };
        let has_confirmed_dao = daos.iter().any(|d| d.mint_height.is_some());
        if proposals.is_empty() && !has_confirmed_dao {
            crate::sync::mark_dao_votes_verified_migrated(drk)?;
            return Ok(false);
        }
        let rewind_height = proposals
            .iter()
            .filter_map(|p| p.mint_height)
            .chain(daos.iter().filter_map(|d| d.mint_height))
            .min()
            .unwrap_or(0);
        crate::sync::rescan_from(drk, rewind_height)?;
        crate::sync::lower_dao_scan_floor(drk, rewind_height)?;
        crate::sync::mark_dao_votes_verified_migrated(drk)?;
        tracing::info!(
            target: "wallet-sync",
            "rewinding sync to height {} to refetch any DAO votes skipped before 0.4.14 ({} DAO(s), {} proposal(s), 0 stored votes)",
            rewind_height,
            daos.len(),
            proposals.len(),
        );
        return Ok(true);
    }
    let min_height = rows
        .iter()
        .map(|row| match row.first() {
            Some(drk::walletdb::Value::Integer(h)) => u32::try_from(*h).unwrap_or(0),
            _ => 0,
        })
        .min()
        .unwrap_or(0);
    crate::sync::rescan_from(drk, min_height)?;
    crate::sync::lower_dao_scan_floor(drk, min_height)?;
    let query = format!("DELETE FROM {};", *drk::dao::DAO_VOTES_TABLE);
    drk.wallet
        .exec_sql(&query, vec![])
        .await
        .map_err(|e| format!("purge pre-0.4.13 DAO votes: {e}"))?;
    crate::sync::mark_dao_votes_verified_migrated(drk)?;
    tracing::info!(
        target: "wallet-sync",
        "purged {} pre-0.4.13 unverified DAO vote(s); rewinding sync to recheck from height {}",
        rows.len(),
        min_height
    );
    Ok(true)
}

/// True when `table` exists in the wallet SQLite schema.
///
/// `WalletDb::query_multiple` reports a missing table as
/// `WalletDbError::QueryPreparationFailed`, so this checks `sqlite_master`
/// before querying optional DAO tables.
///
/// DAO table names embed the mixed-case contract id. Turso writes schema names
/// ASCII-lowercased, and `name = ?1` uses BINARY collation, so the lookup
/// compares with `COLLATE NOCASE`.
async fn dao_votes_table_exists(drk: &Drk) -> Result<bool, String> {
    wallet_table_exists(drk, drk::dao::DAO_VOTES_TABLE.as_str()).await
}

async fn wallet_table_exists(drk: &Drk, table: &str) -> Result<bool, String> {
    let rows = drk
        .wallet
        .query_custom(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?1 COLLATE NOCASE;",
            vec![drk::walletdb::Value::from(table)],
        )
        .await
        .map_err(|e| format!("check wallet table {table}: {e}"))?;
    Ok(!rows.is_empty())
}

/// Replace both DAO trees with ones built from `calls` (every DAO call from
/// genesis, in chain order) and mark the leaves this wallet owns.
///
/// Records the proposals, votes and payouts this wallet can read as well. A
/// member who joins a DAO late passed those blocks before holding its keys, and
/// a payout proves the sum of all votes, so one that is missing makes it fail.
pub(crate) async fn install_dao_trees(drk: &Drk, calls: &[CompactDaoCall]) -> Result<(), String> {
    migrate_unverified_dao_votes(drk).await?;
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let mut proposals = drk.get_proposals().await.map_err(|e| e.to_string())?;
    let mut ordered: Vec<&CompactDaoCall> = calls.iter().collect();
    // Stable: calls within one block keep the server's transaction order.
    ordered.sort_by_key(|call| call.height);

    let mut daos_tree = MerkleTree::new(u32::MAX as usize);
    let mut proposals_tree = MerkleTree::new(u32::MAX as usize);
    for call in ordered {
        match call.kind {
            DAO_KIND_MINT => {
                let bulla = dao_bulla(&call.bulla)?;
                if !daos_tree.append(MerkleNode::from(bulla.inner())) {
                    return Err("DAO Merkle tree append failed (capacity reached)".into());
                }
                let Some(dao) = daos.iter().find(|dao| dao.bulla() == bulla) else {
                    continue;
                };
                let leaf = daos_tree
                    .mark()
                    .ok_or_else(|| "DAO Merkle tree mark failed".to_string())?;
                if dao.mint_height.is_none() && dao.params.notes_secret_key.is_some() {
                    crate::sync::rescan_from(drk, call.height)?;
                }
                if dao.leaf_position != Some(leaf) || dao.mint_height != Some(call.height) {
                    drk.confirm_dao(&bulla, &leaf, &tx_hash(&call.tx_hash)?, &0, &call.height)
                        .await
                        .map_err(|e| format!("confirm DAO: {e}"))?;
                }
            }
            DAO_KIND_PROPOSE => {
                let bulla = proposal_bulla(&call.bulla)?;
                if !proposals_tree.append(MerkleNode::from(bulla.inner())) {
                    return Err("DAO proposals Merkle tree append failed (capacity reached)".into());
                }
                if !proposals.iter().any(|p| p.bulla() == bulla) {
                    proposals.extend(earlier_proposal(&daos, call, &bulla)?);
                }
                let Some(proposal) = proposals.iter_mut().find(|p| p.bulla() == bulla) else {
                    continue;
                };
                let leaf = proposals_tree
                    .mark()
                    .ok_or_else(|| "DAO proposals Merkle tree mark failed".to_string())?;
                if proposal.leaf_position != Some(leaf) {
                    proposal.leaf_position = Some(leaf);
                    drk.put_dao_proposal(proposal)
                        .await
                        .map_err(|e| format!("update proposal leaf: {e}"))?;
                }
            }
            DAO_KIND_VOTE | DAO_KIND_EXEC => {
                let bulla = proposal_bulla(&call.bulla)?;
                let Some(proposal) = proposals.iter().find(|p| p.bulla() == bulla) else {
                    continue;
                };
                let recorded = if call.kind == DAO_KIND_VOTE {
                    apply_vote(drk, &daos, call).await
                } else if proposal.exec_tx_hash.is_none() {
                    apply_exec(drk, call).await
                } else {
                    Ok(())
                };
                match recorded {
                    Ok(()) => {}
                    Err(ApplyCallError::Fatal(e)) => return Err(e),
                    Err(ApplyCallError::Skipped(e)) => {
                        tracing::warn!(
                            target: "wallet-dao",
                            "DAO call kind {} at height {} skipped: {e}",
                            call.kind,
                            call.height
                        );
                    }
                }
            }
            _ => {}
        }
    }
    drk.cache
        .insert_merkle_trees(&[
            (KVDB_MERKLE_TREES_DAO_DAOS, &daos_tree),
            (KVDB_MERKLE_TREES_DAO_PROPOSALS, &proposals_tree),
        ])
        .map_err(|e| format!("persist DAO merkle trees: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// The record for a proposal that went on chain before this wallet could read it.
/// `None` when no DAO key in the wallet opens it.
///
/// The Money snapshots stay empty: [`rebuild_proposal_snapshot`] makes them
/// before a vote, and a payout only needs them to be there.
fn earlier_proposal(
    daos: &[drk::dao::DaoRecord],
    call: &CompactDaoCall,
    bulla: &DaoProposalBulla,
) -> Result<Option<ProposalRecord>, String> {
    let (_, note): (pallas::Base, AeadEncryptedNote) =
        deserialize(&call.payload).map_err(|e| format!("propose payload: {e}"))?;
    // The DAO whose key opens the note must be the one the proposal names. Anyone
    // can encrypt a proposal of another DAO to this key.
    let proposal = daos.iter().find_map(|dao| {
        let secret = dao.params.proposals_secret_key?;
        let proposal = note.decrypt::<DaoProposal>(&secret).ok()?;
        (proposal.dao_bulla == dao.bulla() && proposal.to_bulla() == *bulla).then_some(proposal)
    });
    Ok(proposal.map(|proposal| ProposalRecord {
        proposal,
        data: None,
        leaf_position: None,
        money_snapshot_tree: Some(crate::sync::empty_money_tree()),
        nullifiers_smt_snapshot: Some(HashMap::new()),
        mint_height: Some(call.height),
        tx_hash: tx_hash(&call.tx_hash).ok(),
        call_index: Some(0),
        exec_height: None,
        exec_tx_hash: None,
    }))
}

/// Rebuild the Money tree and nullifier SMT snapshots a vote on `bulla` proves
/// against, and store them on the proposal.
///
/// The DAO contract snapshots Money's latest roots when the propose call runs:
/// every earlier block, plus the transactions before the proposal in its own
/// block. Not the proposal's own fee call, which runs after it. Sync stores the
/// tree as of the end of the block (and a full scan does not keep the tree at
/// all), so votes built from it prove against a root the chain never recorded.
pub(crate) async fn rebuild_proposal_snapshot(
    drk: &Drk,
    client: &crate::lightwallet_client::LightwalletClient,
    bulla: &DaoProposalBulla,
) -> Result<(), String> {
    let mut proposal = drk
        .get_dao_proposal_by_bulla(bulla)
        .await
        .map_err(|e| format!("load proposal: {e}"))?;
    let height = proposal
        .mint_height
        .ok_or("The proposal is not confirmed on chain yet")?;
    let propose_tx = proposal
        .tx_hash
        .ok_or("The proposal is not confirmed on chain yet")?;
    let tip = client.get_chain_tip().await?.height.max(height);

    let commitments = crate::sync::fetch_commitment_chunks(client, height).await?;
    let nullifiers = crate::sync::fetch_nullifier_chunks(client, height).await?;
    // Padded range: the server cannot tell which block holds the proposal.
    let blocks = client.get_compact_block_range(height, height, tip).await?;
    let block = snapshot_block_from_range(blocks, height)?;
    let inputs = snapshot_inputs(commitments, nullifiers, &block, propose_tx.inner())?;

    let own: std::collections::HashSet<Vec<u8>> = drk
        .get_coins(false)
        .await
        .map_err(|e| format!("load wallet coins: {e}"))?
        .iter()
        .map(|(coin, ..)| coin.coin.to_bytes().to_vec())
        .collect();
    let (tree, smt) = build_snapshot(&inputs.coins, &inputs.nullifiers, &own)?;
    proposal.money_snapshot_tree = Some(tree);
    proposal.nullifiers_smt_snapshot = Some(smt);
    drk.put_dao_proposal(&proposal)
        .await
        .map_err(|e| format!("store proposal snapshot: {e}"))
}

/// Per-height lists of 32-byte values, as lightwalletd streams them.
type HeightLists = Vec<(u32, Vec<Vec<u8>>)>;

/// What Money held when a propose call ran.
#[derive(Debug, PartialEq)]
struct SnapshotInputs {
    /// Coin commitments in tree order.
    coins: Vec<Vec<u8>>,
    nullifiers: Vec<Vec<u8>>,
}

/// Validate every compact block from a DAO snapshot `GetBlockRange` and
/// return the block at `height`.
fn snapshot_block_from_range(
    blocks: Vec<crate::lightwallet_client::LightCompactBlock>,
    height: u32,
) -> Result<crate::lightwallet_client::LightCompactBlock, String> {
    for block in &blocks {
        crate::lightwallet_client::validate_compact_block(block)
            .map_err(|e| format!("DAO snapshot compact block at height {}: {e}", block.height))?;
    }
    blocks
        .into_iter()
        .find(|block| block.height == height)
        .ok_or_else(|| format!("lightwalletd returned no block at height {height}"))
}

/// Coins (in tree order) and nullifiers on chain when the propose call in
/// `propose_tx` ran: all of `0..block.height`, plus the transactions listed
/// before `propose_tx` in `block`. Blocks apply transactions in list order,
/// and drk appends the fee call after the propose call, so the proposal's own
/// coins and nullifiers are after the snapshot.
fn snapshot_inputs(
    commitments: HeightLists,
    nullifiers: HeightLists,
    block: &crate::lightwallet_client::LightCompactBlock,
    propose_tx: &[u8],
) -> Result<SnapshotInputs, String> {
    use std::collections::{BTreeMap, HashSet};

    let height = block.height;
    let position = block
        .txs
        .iter()
        .position(|tx| tx.tx_hash == propose_tx)
        .ok_or_else(|| format!("proposal transaction is not in block {height}"))?;
    let later = &block.txs[position..];
    let later_coins: HashSet<&[u8]> = later
        .iter()
        .flat_map(|tx| tx.outputs.iter().map(|output| output.coin.as_slice()))
        .collect();
    let later_nullifiers: HashSet<&[u8]> = later
        .iter()
        .flat_map(|tx| tx.nullifiers.iter().map(Vec::as_slice))
        .collect();

    let mut coins_by_height: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    for (h, coins) in commitments {
        coins_by_height.entry(h).or_default().extend(coins);
    }
    let mut coins = Vec::new();
    for (h, list) in coins_by_height.range(..=height) {
        if *h < height {
            coins.extend(list.iter().cloned());
        } else {
            // Coins are in execution order, so the proposal's block is cut at
            // the first coin from the proposal transaction or a later one.
            coins.extend(
                list.iter()
                    .take_while(|coin| !later_coins.contains(coin.as_slice()))
                    .cloned(),
            );
        }
    }
    let nullifiers = nullifiers
        .into_iter()
        .filter(|(h, _)| *h <= height)
        .flat_map(|(h, list)| list.into_iter().map(move |nf| (h, nf)))
        .filter(|(h, nf)| *h < height || !later_nullifiers.contains(nf.as_slice()))
        .map(|(_, nf)| nf)
        .collect();
    Ok(SnapshotInputs { coins, nullifiers })
}

/// Money tree with this wallet's coins marked, and the nullifier SMT node map
/// in the form drk keeps in `ProposalRecord::nullifiers_smt_snapshot`.
fn build_snapshot(
    coins: &[Vec<u8>],
    nullifiers: &[Vec<u8>],
    own: &std::collections::HashSet<Vec<u8>>,
) -> Result<(MerkleTree, HashMap<BigUint, pallas::Base>), String> {
    use darkfi_sdk::crypto::smt::{MemoryStorageFp, PoseidonFp, SmtMemoryFp, EMPTY_NODES_FP};
    use darkfi_sdk::pasta::group::ff::PrimeField;

    let mut tree = crate::sync::empty_money_tree();
    for coin in coins {
        let node = crate::sync::merkle_node_from_coin_bytes(coin)
            .ok_or("note commitment is not a canonical pallas::Base")?;
        if !tree.append(node) {
            return Err("Money Merkle tree append failed (capacity reached)".into());
        }
        if own.contains(coin) {
            tree.mark().ok_or("Money Merkle tree mark failed")?;
        }
    }

    let mut leaves = Vec::with_capacity(nullifiers.len());
    for nf in nullifiers {
        let repr: [u8; 32] = nf
            .as_slice()
            .try_into()
            .map_err(|_| "nullifier must be 32 bytes")?;
        let value = Option::<pallas::Base>::from(pallas::Base::from_repr(repr))
            .ok_or("nullifier is not a canonical pallas::Base")?;
        leaves.push((value, value));
    }
    let mut smt = SmtMemoryFp::new(MemoryStorageFp::new(), PoseidonFp::new(), &EMPTY_NODES_FP);
    smt.insert_batch(leaves)
        .map_err(|e| format!("build nullifier SMT: {e}"))?;
    Ok((tree, smt.store.tree))
}

fn dao_bulla(bytes: &[u8]) -> Result<DaoBulla, String> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "DAO bulla is not 32 bytes".to_string())?;
    DaoBulla::from_bytes(bytes).map_err(|e| format!("DAO bulla: {e}"))
}

fn proposal_bulla(bytes: &[u8]) -> Result<DaoProposalBulla, String> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "proposal bulla is not 32 bytes".to_string())?;
    DaoProposalBulla::from_bytes(bytes).map_err(|e| format!("proposal bulla: {e}"))
}

fn tx_hash(bytes: &[u8]) -> Result<TransactionHash, String> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "tx hash is not 32 bytes".to_string())?;
    Ok(TransactionHash(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi::zk::halo2::Field;
    use darkfi_money_contract::model::DARK_TOKEN_ID;
    use darkfi_sdk::crypto::{
        keypair::Keypair,
        smt::{PoseidonFp, EMPTY_NODES_FP},
        BaseBlind, Blind,
    };
    use drk::cache::{CacheOverlay, CacheSmt, CacheSmtStorage, KVDB_MONEY_SMT_TREE};
    use drk::dao::DaoParams;
    use rand::rngs::OsRng;

    /// Fresh wallet with Money and DAO tables, one nullifier in the Money SMT,
    /// and the DAO "alpha" imported (not yet confirmed on chain).
    async fn wallet_with_dao(
        dir: &std::path::Path,
        ex: &std::sync::Arc<smol::Executor<'static>>,
    ) -> Drk {
        let drk = Drk::new(
            darkfi_sdk::crypto::keypair::Network::Testnet,
            dir.join("cache").to_string_lossy().into_owned(),
            dir.join("wallet.db").to_string_lossy().into_owned(),
            "test-pass".to_string(),
            None,
            ex,
            false,
        )
        .await
        .unwrap();
        drk.initialize_wallet().await.unwrap();
        let mut out = Vec::new();
        drk.initialize_money(&mut out).await.unwrap();
        drk.initialize_dao().await.unwrap();
        drk.initialize_deployooor().await.unwrap();

        // Seed one nullifier into KVDB_MONEY_SMT_TREE so snapshots are non-empty.
        {
            let overlay = CacheOverlay::new(&drk.cache).unwrap();
            let store = CacheSmtStorage::new(overlay, KVDB_MONEY_SMT_TREE);
            let mut smt = CacheSmt::new(store, PoseidonFp::new(), &EMPTY_NODES_FP);
            let nf = Nullifier::from(pallas::Base::from(42u64));
            drk.smt_insert(&mut smt, &[nf]).unwrap();
            let diff = smt.store.overlay.0.diff(&[]).unwrap();
            smt.store.overlay.0.apply_diff(&diff).unwrap();
        }

        let notes = Keypair::random(&mut OsRng);
        let proposer = Keypair::random(&mut OsRng);
        let proposals = Keypair::random(&mut OsRng);
        let votes = Keypair::random(&mut OsRng);
        let exec = Keypair::random(&mut OsRng);
        let early_exec = Keypair::random(&mut OsRng);
        let params = DaoParams::new(
            100,
            100,
            200,
            100,
            50,
            *DARK_TOKEN_ID,
            Some(notes.secret),
            notes.public,
            Some(proposer.secret),
            proposer.public,
            Some(proposals.secret),
            proposals.public,
            Some(votes.secret),
            votes.public,
            Some(exec.secret),
            exec.public,
            Some(early_exec.secret),
            early_exec.public,
            BaseBlind::random(&mut OsRng),
        );
        drk.import_dao("alpha", &params, &mut out).await.unwrap();
        drk
    }

    fn coin(n: u64) -> Vec<u8> {
        use darkfi_sdk::pasta::group::ff::PrimeField;
        pallas::Base::from(n).to_repr().to_vec()
    }

    fn compact_tx(
        hash: u8,
        coins: &[u64],
        nullifiers: &[u64],
    ) -> crate::lightwallet_client::LightCompactTx {
        crate::lightwallet_client::LightCompactTx {
            tx_hash: vec![hash; 32],
            outputs: coins
                .iter()
                .map(|n| crate::lightwallet_client::LightCompactOutput {
                    coin: coin(*n),
                    encrypted_note: vec![],
                    value_commit: vec![],
                    token_commit: vec![],
                    omr_clue: vec![],
                    omr_metadata_enc: vec![],
                    func_code: 0,
                })
                .collect(),
            nullifiers: nullifiers.iter().map(|n| coin(*n)).collect(),
            fee: 0,
        }
    }

    /// Block 5 runs A, then the proposal T (its fee call spends 41 and makes
    /// change 51), then B, then the producer reward. The snapshot holds block 3
    /// and A only.
    #[test]
    fn proposal_snapshot_stops_before_the_proposal_transaction() {
        let block = crate::lightwallet_client::LightCompactBlock {
            height: 5,
            hash: vec![],
            prev_hash: vec![],
            timestamp: 0,
            txs: vec![
                compact_tx(0xa, &[50], &[40]),
                compact_tx(0x7, &[51], &[41]),
                compact_tx(0xb, &[52], &[42]),
                compact_tx(0xc, &[53], &[]),
            ],
        };
        let commitments = vec![
            (3, vec![coin(30)]),
            (5, vec![coin(50), coin(51), coin(52), coin(53)]),
            (6, vec![coin(60)]),
        ];
        let nullifiers = vec![
            (3, vec![coin(31)]),
            (5, vec![coin(40), coin(41), coin(42)]),
            (6, vec![coin(61)]),
        ];
        let inputs = snapshot_inputs(commitments, nullifiers, &block, &[0x7; 32]).unwrap();
        assert_eq!(
            inputs,
            SnapshotInputs {
                coins: vec![coin(30), coin(50)],
                nullifiers: vec![coin(31), coin(40)],
            }
        );

        assert!(snapshot_inputs(vec![], vec![], &block, &[0x9; 32]).is_err());
    }

    /// A DAO snapshot range whose compact block fails ingest validation is
    /// rejected before the Money tree is rebuilt.
    #[test]
    fn snapshot_range_rejects_malformed_compact_block() {
        let mut good = crate::lightwallet_client::LightCompactBlock {
            height: 5,
            hash: vec![1u8; 32],
            prev_hash: vec![2u8; 32],
            timestamp: 0,
            txs: vec![compact_tx(0x7, &[51], &[41])],
        };
        assert!(snapshot_block_from_range(vec![good.clone()], 5).is_ok());

        good.hash = vec![1u8; 16];
        let err = snapshot_block_from_range(vec![good], 5).unwrap_err();
        assert!(err.contains("DAO snapshot"), "Got: {err}");
        assert!(err.contains("hash is 16 bytes"), "Got: {err}");
    }

    /// Recording a vote whose proposal is not stored returns an explicit skip
    /// instead of reporting success.
    #[test]
    fn vote_without_stored_proposal_is_not_silent_success() {
        with_dao_wallet("dao-vote-missing-proposal", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (bulla, calls) = chain_calls(&dao, two_strangers);
            let applied = apply_vote(&drk, std::slice::from_ref(&dao), &calls[2]).await;
            assert!(
                matches!(applied, Err(ApplyCallError::Skipped(_))),
                "missing proposal must not report success"
            );
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());
        });
    }

    #[test]
    fn proposal_snapshot_marks_own_coins_and_matches_drk_smt() {
        use darkfi_sdk::crypto::smt::{MemoryStorageFp, PoseidonFp, SmtMemoryFp, EMPTY_NODES_FP};

        let coins = vec![coin(1), coin(2), coin(3)];
        let nullifiers = vec![coin(7), coin(8)];
        let own: std::collections::HashSet<Vec<u8>> = [coin(2)].into_iter().collect();
        let (tree, smt_nodes) = build_snapshot(&coins, &nullifiers, &own).unwrap();
        // Position 0 is empty_money_tree's zero leaf, so coin 2 sits at 2.
        assert!(tree.witness(2.into(), 0).is_ok());
        assert!(tree.witness(1.into(), 0).is_err());

        // drk's dao_vote rebuilds the SMT from the node map; it must have the
        // same root as one built from the nullifiers directly.
        let restored = SmtMemoryFp::new(
            MemoryStorageFp { tree: smt_nodes },
            PoseidonFp::new(),
            &EMPTY_NODES_FP,
        );
        let mut direct =
            SmtMemoryFp::new(MemoryStorageFp::new(), PoseidonFp::new(), &EMPTY_NODES_FP);
        direct
            .insert_batch(vec![
                (pallas::Base::from(7u64), pallas::Base::from(7u64)),
                (pallas::Base::from(8u64), pallas::Base::from(8u64)),
            ])
            .unwrap();
        assert_eq!(restored.root(), direct.root());
    }

    /// A non-strict scan applies DAO calls without appending to the DAO trees,
    /// so our DAO gets a leaf the tree never marked and proposing panicked with
    /// `PositionNotMarked`. The spend-time rebuild must repair the leaves.
    #[test]
    fn rebuild_marks_dao_and_proposal_leaves_a_full_scan_left_unmarked() {
        let dir = std::env::temp_dir().join(format!("nh-dao-rebuild-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = wallet_with_dao(&dir, &ex).await;
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let foreign_pk = Keypair::random(&mut OsRng).public;
            let proposal = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 2,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla: dao.bulla(),
                blind: Blind::random(&mut OsRng),
            };
            let note = AeadEncryptedNote::encrypt(
                &proposal,
                &dao.params.dao.proposals_public_key,
                &mut OsRng,
            )
            .unwrap();
            let call =
                |height: u32, tx: u8, kind: u32, bulla: Vec<u8>, payload: Vec<u8>| CompactDaoCall {
                    height,
                    tx_hash: vec![tx; 32],
                    kind,
                    bulla,
                    payload,
                };
            let calls = vec![
                call(
                    10,
                    1,
                    DAO_KIND_MINT,
                    DaoBulla::from(pallas::Base::from(99u64))
                        .to_bytes()
                        .to_vec(),
                    serialize(&foreign_pk),
                ),
                call(
                    10,
                    2,
                    DAO_KIND_MINT,
                    dao.bulla().to_bytes().to_vec(),
                    serialize(&dao.params.dao.notes_public_key),
                ),
                call(
                    11,
                    3,
                    DAO_KIND_PROPOSE,
                    proposal.to_bulla().to_bytes().to_vec(),
                    serialize(&(pallas::Base::ZERO, note)),
                ),
            ];

            // What a full scan does today: confirm without touching the trees.
            let money_tree = crate::sync::empty_money_tree();
            apply_dao_calls_with_state(&drk, &calls, &money_tree, &HashMap::new(), false)
                .await
                .unwrap();
            let stale = drk.get_dao_by_name("alpha").await.unwrap();
            let (daos_tree, _) = drk.get_dao_trees().await.unwrap();
            assert!(daos_tree.witness(stale.leaf_position.unwrap(), 0).is_err());

            // The rebuild sorts by height, so feed the calls out of order.
            let mut shuffled = calls.clone();
            shuffled.rotate_left(2);
            for _ in 0..2 {
                install_dao_trees(&drk, &shuffled).await.unwrap();
                let fixed = drk.get_dao_by_name("alpha").await.unwrap();
                assert_eq!(fixed.leaf_position.map(u64::from), Some(1));
                assert_eq!(fixed.mint_height, Some(10));
                let stored = drk
                    .get_dao_proposal_by_bulla(&proposal.to_bulla())
                    .await
                    .unwrap();
                assert_eq!(stored.leaf_position.map(u64::from), Some(0));
                let (daos_tree, proposals_tree) = drk.get_dao_trees().await.unwrap();
                assert!(daos_tree.witness(fixed.leaf_position.unwrap(), 0).is_ok());
                assert!(proposals_tree
                    .witness(stored.leaf_position.unwrap(), 0)
                    .is_ok());
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_dao_calls_populates_merkle_trees_and_proposal_snapshots_on_insert_and_update() {
        let dir = std::env::temp_dir().join(format!("nh-dao-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = wallet_with_dao(&dir, &ex).await;
            let dao = drk.get_dao_by_name("alpha").await.unwrap();

            // Foreign DAO mint first (position 0) + our DAO mint (position 1).
            let foreign_dao_bulla = DaoBulla::from(pallas::Base::from(99u64));
            let foreign_pk = Keypair::random(&mut OsRng).public;
            let mint_calls = vec![
                CompactDaoCall {
                    height: 10,
                    tx_hash: vec![0x01; 32],
                    kind: DAO_KIND_MINT,
                    bulla: foreign_dao_bulla.to_bytes().to_vec(),
                    payload: serialize(&foreign_pk),
                },
                CompactDaoCall {
                    height: 10,
                    tx_hash: vec![0x02; 32],
                    kind: DAO_KIND_MINT,
                    bulla: dao.bulla().to_bytes().to_vec(),
                    payload: serialize(&dao.params.dao.notes_public_key),
                },
            ];
            apply_dao_calls(&drk, &mint_calls).await.unwrap();

            let confirmed_dao = drk.get_dao_by_name("alpha").await.unwrap();
            let dao_pos = confirmed_dao.leaf_position.expect("DAO leaf_position");
            assert_eq!(u64::from(dao_pos), 1);
            let (daos_tree, _) = drk.get_dao_trees().await.unwrap();
            assert!(daos_tree.witness(dao_pos, 0).is_ok());

            // Foreign proposal (pos 0), INSERT proposal (pos 1), UPDATE proposal (pos 2).
            let foreign_prop_bulla = DaoProposalBulla::from(pallas::Base::from(777u64));
            let foreign_note = AeadEncryptedNote::encrypt(
                &DaoProposal {
                    auth_calls: vec![],
                    creation_blockwindow: 1,
                    duration_blockwindows: 5,
                    user_data: pallas::Base::ZERO,
                    dao_bulla: foreign_dao_bulla,
                    blind: Blind::random(&mut OsRng),
                },
                &foreign_pk,
                &mut OsRng,
            )
            .unwrap();

            let prop_insert = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 2,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla: dao.bulla(),
                blind: Blind::random(&mut OsRng),
            };
            let enc_insert = AeadEncryptedNote::encrypt(
                &prop_insert,
                &dao.params.dao.proposals_public_key,
                &mut OsRng,
            )
            .unwrap();

            let prop_update = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 3,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla: dao.bulla(),
                blind: Blind::random(&mut OsRng),
            };
            let enc_update = AeadEncryptedNote::encrypt(
                &prop_update,
                &dao.params.dao.proposals_public_key,
                &mut OsRng,
            )
            .unwrap();
            // Pre-insert local unconfirmed proposal with plaintext `data`.
            drk.put_dao_proposal(&ProposalRecord {
                proposal: prop_update.clone(),
                data: Some(b"plaintext-proposal".to_vec()),
                leaf_position: None,
                money_snapshot_tree: None,
                nullifiers_smt_snapshot: None,
                mint_height: None,
                tx_hash: None,
                call_index: None,
                exec_height: None,
                exec_tx_hash: None,
            })
            .await
            .unwrap();

            let propose_calls = vec![
                CompactDaoCall {
                    height: 11,
                    tx_hash: vec![0x03; 32],
                    kind: DAO_KIND_PROPOSE,
                    bulla: foreign_prop_bulla.to_bytes().to_vec(),
                    payload: serialize(&(pallas::Base::ZERO, foreign_note)),
                },
                CompactDaoCall {
                    height: 11,
                    tx_hash: vec![0x04; 32],
                    kind: DAO_KIND_PROPOSE,
                    bulla: prop_insert.to_bulla().to_bytes().to_vec(),
                    payload: serialize(&(pallas::Base::ZERO, enc_insert)),
                },
                CompactDaoCall {
                    height: 12,
                    tx_hash: vec![0x05; 32],
                    kind: DAO_KIND_PROPOSE,
                    bulla: prop_update.to_bulla().to_bytes().to_vec(),
                    payload: serialize(&(pallas::Base::ZERO, enc_update)),
                },
            ];
            apply_dao_calls(&drk, &propose_calls).await.unwrap();

            let inserted = drk
                .get_dao_proposal_by_bulla(&prop_insert.to_bulla())
                .await
                .unwrap();
            assert_eq!(inserted.leaf_position.map(u64::from), Some(1));
            assert!(inserted.money_snapshot_tree.is_some());
            assert!(inserted
                .nullifiers_smt_snapshot
                .as_ref()
                .is_some_and(|s| !s.is_empty()));

            let updated = drk
                .get_dao_proposal_by_bulla(&prop_update.to_bulla())
                .await
                .unwrap();
            assert_eq!(
                updated.data.as_deref(),
                Some(b"plaintext-proposal".as_slice())
            );
            assert_eq!(updated.leaf_position.map(u64::from), Some(2));
            assert!(updated.money_snapshot_tree.is_some());
            assert!(updated
                .nullifiers_smt_snapshot
                .as_ref()
                .is_some_and(|s| !s.is_empty()));
            assert_eq!(updated.mint_height, Some(12));

            let (_, proposals_tree) = drk.get_dao_trees().await.unwrap();
            assert!(proposals_tree
                .witness(inserted.leaf_position.unwrap(), 0)
                .is_ok());
            assert!(proposals_tree
                .witness(updated.leaf_position.unwrap(), 0)
                .is_ok());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A yes vote of 40 atomic tokens.
    fn vote_payload(dao: &drk::dao::DaoRecord, nullifiers: Vec<Nullifier>) -> VotePayload {
        use darkfi_sdk::crypto::{pedersen_commitment_u64, util::fp_mod_fv};
        let commit =
            |blind: u64| pedersen_commitment_u64(40, Blind(fp_mod_fv(pallas::Base::from(blind))));
        let note = ElGamalEncryptedNote::<4>::encrypt_unsafe(
            [1u64, 5, 40, 6].map(pallas::Base::from),
            &darkfi_sdk::crypto::SecretKey::random(&mut OsRng),
            &PublicKey::from_secret(dao.params.votes_secret_key.unwrap()),
        );
        (note.unwrap(), nullifiers, commit(5), commit(6))
    }

    /// The DAO's mint in block 10, its proposal in 11, then one yes vote of 40
    /// atomic tokens per entry of `nullifiers`.
    fn chain_calls(
        dao: &drk::dao::DaoRecord,
        nullifiers: impl Fn(&DaoProposalBulla) -> Vec<Nullifier>,
    ) -> (DaoProposalBulla, Vec<CompactDaoCall>) {
        let proposal = DaoProposal {
            auth_calls: vec![],
            creation_blockwindow: 2,
            duration_blockwindows: 5,
            user_data: pallas::Base::ZERO,
            dao_bulla: dao.bulla(),
            blind: Blind::random(&mut OsRng),
        };
        let note =
            AeadEncryptedNote::encrypt(&proposal, &dao.params.dao.proposals_public_key, &mut OsRng)
                .unwrap();
        let bulla = proposal.to_bulla();
        let mut calls = vec![
            CompactDaoCall {
                height: 10,
                tx_hash: vec![10; 32],
                kind: DAO_KIND_MINT,
                bulla: serialize(&dao.bulla()),
                payload: serialize(&dao.params.dao.notes_public_key),
            },
            CompactDaoCall {
                height: 11,
                tx_hash: vec![11; 32],
                kind: DAO_KIND_PROPOSE,
                bulla: bulla.to_bytes().to_vec(),
                payload: serialize(&(pallas::Base::ZERO, note)),
            },
        ];
        calls.extend(
            (12u32..)
                .zip(nullifiers(&bulla))
                .map(|(height, nullifier)| CompactDaoCall {
                    height,
                    tx_hash: vec![height as u8; 32],
                    kind: DAO_KIND_VOTE,
                    bulla: bulla.to_bytes().to_vec(),
                    payload: serialize(&vote_payload(dao, vec![nullifier])),
                }),
        );
        (bulla, calls)
    }

    fn two_strangers(_: &DaoProposalBulla) -> Vec<Nullifier> {
        [1u64, 2].map(|n| pallas::Base::from(n).into()).to_vec()
    }

    fn with_dao_wallet(name: &str, check: impl AsyncFnOnce(Drk)) {
        let dir = std::env::temp_dir().join(format!("nh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async { check(wallet_with_dao(&dir, &ex).await).await });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A block is scanned again when UnifOMR is switched off, or when the app
    /// stopped before the scan position was stored.
    #[test]
    fn a_vote_that_is_scanned_twice_counts_once() {
        with_dao_wallet("dao-votes", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (bulla, calls) = chain_calls(&dao, two_strangers);
            apply_dao_calls(&drk, &calls).await.unwrap();
            apply_dao_calls(&drk, &calls[2..]).await.unwrap();
            assert_eq!(drk.get_dao_proposal_votes(&bulla).await.unwrap().len(), 2);
        });
    }

    /// The wallet scanned past the DAO's blocks before a member shared its keys.
    #[test]
    fn a_member_who_joins_late_gets_the_earlier_proposals_and_votes() {
        with_dao_wallet("dao-late", async |drk| {
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (_, mut calls) = chain_calls(&dao, two_strangers);
            for _ in 0..2 {
                install_dao_trees(&drk, &calls).await.unwrap();
                let rows = crate::dao::list_proposals(&drk, Some("alpha".into()))
                    .await
                    .unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!((rows[0].mint_height, rows[0].is_executed), (11, false));
                let tally = rows[0].tally.as_ref().unwrap();
                assert_eq!(tally.yes_display, "0.0000008");
                assert_eq!(
                    (tally.missing_display.as_str(), tally.passing),
                    ("0.0000002", false)
                );
                assert_eq!((tally.own_vote, tally.own_vote_pending), (None, false));
            }
            // Payments into the treasury since the mint are read at the next sync.
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(9));

            let mut payout = calls[1].clone();
            (payout.height, payout.tx_hash) = (30, vec![30; 32]);
            (payout.kind, payout.payload) = (DAO_KIND_EXEC, serialize(&0u8));
            calls.push(payout);
            install_dao_trees(&drk, &calls).await.unwrap();
            let rows = crate::dao::list_proposals(&drk, None).await.unwrap();
            assert_eq!((rows[0].exec_height, rows[0].is_executed), (30, true));
        });
    }

    /// The wallet went on showing a group whose block a reorg had removed.
    #[test]
    fn a_reorg_takes_back_the_group_and_its_proposals() {
        with_dao_wallet("dao-reorg", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (_, calls) = chain_calls(&dao, two_strangers);
            let minted = async || drk.get_dao_by_name("alpha").await.unwrap().mint_height;
            apply_dao_calls(&drk, &calls).await.unwrap();
            crate::sync::persist_scanned_height(&drk, 20).unwrap();
            crate::sync::rewind_wallet_after_reorg(&drk, None, 10)
                .await
                .unwrap();
            assert_eq!(minted().await, Some(10));
            assert!(drk.get_proposals().await.unwrap().is_empty());
            let trees = drk.get_dao_trees().await.unwrap();
            let sizes = [&trees.0, &trees.1].map(|tree| tree.current_position());
            assert_eq!(sizes, [None, None], "leaves of undone calls stayed");

            crate::sync::rewind_wallet_after_reorg(&drk, None, 9)
                .await
                .unwrap();
            assert_eq!(minted().await, None);
            apply_dao_calls(&drk, &calls).await.unwrap();
            assert_eq!(minted().await, Some(10));

            // A proposal made here keeps its row, to be found in another block.
            let mut own = drk.get_proposals().await.unwrap().remove(0);
            assert!(own.mint_height.is_some());
            own.data = Some(vec![1]);
            drk.put_dao_proposal(&own).await.unwrap();
            rewind_compact_records(&drk, 10).await.unwrap();
            assert_eq!(drk.get_proposals().await.unwrap()[0].mint_height, None);
        });
    }

    /// A member who joined late has a group from before the wallet birthday. A
    /// rescan from the birthday never found it again.
    #[test]
    fn a_rescan_goes_back_to_the_block_of_an_old_group() {
        with_dao_wallet("dao-rescan", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (_, calls) = chain_calls(&dao, two_strangers);
            apply_dao_calls(&drk, &calls).await.unwrap();
            for _ in 0..2 {
                crate::sync::rewind_wallet_after_reorg(&drk, None, 0)
                    .await
                    .unwrap();
                assert_eq!(crate::sync::first_payment_height(&drk, 100).await, Ok(10));
            }
        });
    }

    /// Anyone who proposes in another DAO can encrypt that proposal to this DAO's
    /// members. Rebuilding the trees then failed, and with it every DAO transaction.
    #[test]
    fn a_proposal_of_an_unknown_dao_does_not_stop_the_tree_rebuild() {
        with_dao_wallet("dao-foreign", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (_, mut calls) = chain_calls(&dao, |_| Vec::new());
            let proposal = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 2,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla: DaoBulla::from(pallas::Base::from(99u64)),
                blind: Blind::random(&mut OsRng),
            };
            let to = dao.params.dao.proposals_public_key;
            let note = AeadEncryptedNote::encrypt(&proposal, &to, &mut OsRng).unwrap();
            calls[1].bulla = proposal.to_bulla().to_bytes().to_vec();
            calls[1].payload = serialize(&(pallas::Base::ZERO, note));
            apply_dao_calls(&drk, &calls).await.unwrap();
            assert!(drk.get_proposals().await.unwrap().is_empty());
            install_dao_trees(&drk, &calls).await.unwrap();
            assert!(drk.get_proposals().await.unwrap().is_empty());
        });
    }

    /// The contract refuses a vote that reuses a nullifier. A server can send one
    /// with the nullifiers in another order, or next to new ones.
    #[test]
    fn a_vote_that_reuses_a_nullifier_is_not_counted() {
        with_dao_wallet("dao-vote-reuse", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let [n1, n2, n3] = [1u64, 2, 3].map(|n| Nullifier::from(pallas::Base::from(n)));
            let (bulla, calls) = chain_calls(&dao, |_| vec![n1]);
            apply_dao_calls(&drk, &calls).await.unwrap();
            let vote = async |nullifiers: Vec<Nullifier>| {
                let mut call = calls[2].clone();
                call.payload = serialize(&vote_payload(&dao, nullifiers));
                let applied = apply_vote(&drk, std::slice::from_ref(&dao), &call).await;
                let counted = drk.get_dao_proposal_votes(&bulla).await.unwrap().len();
                (applied.is_ok(), counted)
            };
            assert_eq!(vote(vec![n2, n1]).await, (true, 1));
            assert_eq!(vote(vec![]).await, (false, 1));
            assert_eq!(vote(vec![n3, n3]).await, (false, 1));
            assert_eq!(vote(vec![n2, n3]).await, (true, 2));
        });
    }

    /// Whoever passes a vote on can shift its numbers without the key.
    #[test]
    fn a_vote_that_does_not_match_its_commitments_is_not_counted() {
        with_dao_wallet("dao-vote-forged", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (bulla, mut calls) = chain_calls(&dao, two_strangers);
            let nullifier = Nullifier::from(pallas::Base::from(1u64));
            let mut forged = vote_payload(&dao, vec![nullifier]);
            forged.0.encrypted_values[0] -= pallas::Base::from(1u64);
            calls[2].payload = serialize(&forged);
            apply_dao_calls(&drk, &calls).await.unwrap();
            let votes = drk.get_dao_proposal_votes(&bulla).await.unwrap();
            assert_eq!(votes.len(), 1);
            assert!(votes[0].vote_option && votes[0].all_vote_value == 40);
        });
    }

    #[test]
    fn the_wallet_recognises_its_own_vote() {
        use darkfi_sdk::crypto::util::poseidon_hash;
        with_dao_wallet("dao-own-vote", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let secret = pallas::Base::from(7u64);
            let nullifier = poseidon_hash([secret, pallas::Base::from(8u64)]);
            // As vote-input.zk derives it.
            let (bulla, calls) = chain_calls(&dao, |bulla| {
                vec![poseidon_hash([nullifier, secret, bulla.inner()]).into()]
            });
            apply_dao_calls(&drk, &calls).await.unwrap();
            let own = crate::dao_tally::Tallies::with_coin(nullifier, secret);
            let tally = own.of(&drk, &dao, &bulla).await.unwrap().unwrap();
            assert_eq!(tally.own_vote, Some(true));
            let other = crate::dao_tally::Tallies::with_coin(nullifier, nullifier);
            let tally = other.of(&drk, &dao, &bulla).await.unwrap().unwrap();
            assert_eq!(tally.own_vote, None);
        });
    }

    #[test]
    fn a_token_is_frozen_while_its_freeze_is_in_a_block() {
        use darkfi::tx::Transaction;
        use darkfi_money_contract::{model::MoneyAuthTokenFreezeParamsV1, MoneyFunction};
        use darkfi_sdk::{dark_tree::DarkLeaf, tx::ContractCall};
        with_dao_wallet("token-freeze", async |drk| {
            let mut tokens = Vec::new();
            for _ in 0..2 {
                let mint = Keypair::random(&mut OsRng);
                let blind = BaseBlind::random(&mut OsRng);
                let id = drk.import_mint_authority(mint.secret, blind).await.unwrap();
                tokens.push((mint.public, id));
            }
            let (mint_public, token_id) = tokens[1];
            let mut data = vec![MoneyFunction::AuthTokenFreezeV1 as u8];
            data.extend(serialize(&MoneyAuthTokenFreezeParamsV1 {
                mint_public,
                token_id,
            }));
            let tx = Transaction {
                calls: vec![DarkLeaf {
                    data: ContractCall {
                        contract_id: *darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID,
                        data,
                    },
                    parent_index: None,
                    children_indexes: Vec::new(),
                }],
                proofs: Vec::new(),
                signatures: Vec::new(),
            };
            let frozen = async || {
                let list = crate::dao::list_mint_authorities(&drk).await.unwrap();
                tokens
                    .iter()
                    .map(|(_, id)| {
                        let id = id.to_string();
                        list.iter().find(|a| a.token_id == id).unwrap().frozen
                    })
                    .collect::<Vec<_>>()
            };
            drk.put_tx_history_record(&tx, "Broadcasted", None)
                .await
                .unwrap();
            assert_eq!(frozen().await, [false, false], "not in a block yet");

            let event = |height, tx_hash: &[u8]| CompactFuncEvent {
                height,
                tx_hash: tx_hash.to_vec(),
                func_code: MONEY_FUNC_AUTH_TOKEN_FREEZE,
            };
            // The first one belongs to another wallet.
            let events = [event(19, &[9; 32]), event(20, tx.hash().inner())];
            record_func_events(&drk, &events).unwrap();
            assert_eq!(frozen().await, [false, true]);

            rewind_compact_records(&drk, 19).await.unwrap();
            assert_eq!(frozen().await, [false, false], "the block is gone");

            // A rescan finds the freeze again, but only this copy tells the token.
            let url = "http://127.0.0.1:1".to_string();
            let client = crate::lightwallet_sync::SyncEngine::new(url).lightwallet_client();
            crate::sync::reset_for_rescan(&drk, &client).await.unwrap();
            assert_eq!(frozen().await, [false, false]);
            record_func_events(&drk, &events).unwrap();
            assert_eq!(frozen().await, [false, true]);
        });
    }

    /// Anyone can encrypt a proposal of one DAO to the key of another.
    #[test]
    fn a_proposal_under_the_key_of_another_dao_is_not_stored() {
        with_dao_wallet("dao-cross-spoof", async |drk| {
            let alpha = drk.get_dao_by_name("alpha").await.unwrap();
            let beta_key = Keypair::random(&mut OsRng);
            let beta_dao = darkfi_dao_contract::model::Dao {
                notes_public_key: beta_key.public,
                proposer_public_key: beta_key.public,
                proposals_public_key: beta_key.public,
                votes_public_key: beta_key.public,
                exec_public_key: beta_key.public,
                early_exec_public_key: beta_key.public,
                bulla_blind: BaseBlind::random(&mut OsRng),
                ..alpha.params.dao.clone()
            };
            let beta_bulla = beta_dao.to_bulla();
            let mut beta_params = alpha.params.clone();
            beta_params.dao = beta_dao;
            beta_params.proposals_secret_key = Some(beta_key.secret);
            drk.import_dao("beta", &beta_params, &mut Vec::new())
                .await
                .unwrap();

            let (_, mut calls) = chain_calls(&alpha, |_| Vec::new());
            let spoofed = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 2,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla: beta_bulla,
                blind: Blind::random(&mut OsRng),
            };
            let note = AeadEncryptedNote::encrypt(
                &spoofed,
                &alpha.params.dao.proposals_public_key,
                &mut OsRng,
            )
            .unwrap();
            calls[1].bulla = spoofed.to_bulla().to_bytes().to_vec();
            calls[1].payload = serialize(&(pallas::Base::ZERO, note));

            apply_dao_calls(&drk, &calls).await.unwrap();
            assert!(drk.get_proposals().await.unwrap().is_empty());
            install_dao_trees(&drk, &calls).await.unwrap();
            assert!(drk.get_proposals().await.unwrap().is_empty());
            let (_, stored) = drk.get_dao_trees().await.unwrap();
            assert!(stored
                .witness(darkfi_sdk::bridgetree::Position::from(0), 0)
                .is_err());
        });
    }

    /// Pre-0.3.28 lightwalletd servers send 2-part DAO vote payloads (without
    /// yes/weight commitments) and omit the `dao_vote_commitments` capability.
    /// Decode errors must abort both `apply_dao_calls` and `install_dao_trees`
    /// instead of silently dropping votes, and the capability check must reject
    /// servers that do not advertise commitment support.
    #[test]
    fn legacy_two_part_or_malformed_vote_payload_returns_error() {
        with_dao_wallet("dao-vote-legacy", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (bulla, mut calls) = chain_calls(&dao, two_strangers);
            let nullifier = Nullifier::from(pallas::Base::from(1u64));
            let (note, nullifiers, _, _) = vote_payload(&dao, vec![nullifier]);

            // Legacy 2-part payload: (note, nullifiers) with no commitments.
            calls[2].payload = serialize(&(note, nullifiers));
            let err = apply_dao_calls(&drk, &calls).await.unwrap_err();
            assert!(err.contains("vote payload"), "unexpected error: {err}");
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());

            let err = install_dao_trees(&drk, &calls).await.unwrap_err();
            assert!(err.contains("vote payload"), "unexpected error: {err}");
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());

            // Truncated/corrupt payload bytes.
            calls[2].payload = vec![0xFF, 0x01];
            let err = apply_dao_calls(&drk, &calls).await.unwrap_err();
            assert!(err.contains("vote payload"), "unexpected error: {err}");
            let err = install_dao_trees(&drk, &calls).await.unwrap_err();
            assert!(err.contains("vote payload"), "unexpected error: {err}");

            // Capability check rejects pre-0.3.28 LightInfo and accepts >= 0.3.28.
            let mut info = crate::lightwallet_client::LightServerInfo {
                server_version: "0.3.26".into(),
                chain_name: "darkfi-testnet".into(),
                chain_tip_height: 100,
                block_target: 30,
                omr_supported: false,
                best_block_hash: vec![0u8; 32],
                backend_version: String::new(),
                proto_version: crate::lightwallet_client::CLIENT_PROTO_VERSION.into(),
                proto_version_mismatch: false,
                tip_fetched_unix: 0,
                dao_vote_commitments: false,
            };
            let cap_err = ensure_dao_vote_commitments_supported(&info).unwrap_err();
            assert!(
                cap_err.contains("DAO vote commitment support"),
                "unexpected error: {cap_err}"
            );
            info.dao_vote_commitments = true;
            assert!(ensure_dao_vote_commitments_supported(&info).is_ok());
        });
    }

    /// Pre-0.4.13 wallets may hold unverified DAO votes whose nullifiers would
    /// otherwise cause deduplication to skip the new verified copy. The one-time
    /// migration must purge them, rewind sync (including below the wallet
    /// birthday), allow the verified copy to be stored, and never wipe votes again.
    #[test]
    fn upgrade_migration_purges_pre_0_4_13_unverified_votes_once_and_rewinds_sync() {
        with_dao_wallet("dao-vote-migrate", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let n1 = Nullifier::from(pallas::Base::from(1u64));
            let (bulla, calls) = chain_calls(&dao, |_| vec![n1]);

            // Apply mint and propose only, leaving sync at height 90.
            apply_dao_calls(&drk, &calls[..2]).await.unwrap();
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();
            assert_eq!(crate::sync::first_payment_height(&drk, 50).await, Ok(10));

            // Simulate a pre-0.4.13 stored unverified/tampered vote at height 5
            // (below the DAO mint at 10 and birthday at 50).
            let tampered = VoteRecord {
                id: 0,
                proposal: bulla,
                vote_option: false,
                yes_vote_blind: darkfi_sdk::crypto::ScalarBlind::random(&mut OsRng),
                all_vote_value: 999_999,
                all_vote_blind: darkfi_sdk::crypto::ScalarBlind::random(&mut OsRng),
                block_height: 5,
                tx_hash: TransactionHash([5; 32]),
                call_index: 0,
                nullifiers: vec![n1],
            };
            drk.put_dao_vote(&tampered).await.unwrap();
            assert_eq!(
                drk.get_dao_proposal_votes(&bulla).await.unwrap()[0].all_vote_value,
                999_999
            );

            // Migration purges the unverified vote and rewinds both sync cursors.
            assert!(migrate_unverified_dao_votes(&drk).await.unwrap());
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(4));
            assert_eq!(crate::sync::first_payment_height(&drk, 50).await, Ok(5));
            assert_eq!(crate::sync::resume_unifomr_scan(&drk), Ok((4, true)));

            // Refetching the genuine vote stores the verified copy.
            apply_dao_calls(&drk, &calls[2..]).await.unwrap();
            let stored = drk.get_dao_proposal_votes(&bulla).await.unwrap();
            assert_eq!(stored.len(), 1);
            assert!(stored[0].vote_option);
            assert_eq!(stored[0].all_vote_value, 40);

            // Subsequent runs do not wipe verified votes or rewind sync again.
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();
            assert!(!migrate_unverified_dao_votes(&drk).await.unwrap());
            let after = drk.get_dao_proposal_votes(&bulla).await.unwrap();
            assert_eq!(after.len(), 1);
            assert!(after[0].vote_option);
            assert_eq!(after[0].all_vote_value, 40);
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(90));
        });
    }

    /// A wallet that already tracks a DAO but has an empty votes table must
    /// still rewind once so votes skipped by 0.4.13 are refetched, then never
    /// rewind again on subsequent runs.
    #[test]
    fn upgrade_migration_rewinds_dao_wallet_with_empty_votes_table() {
        with_dao_wallet("dao-vote-migrate-empty", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (bulla, calls) = chain_calls(&dao, two_strangers);
            // Mint + proposal synced under 0.4.13 while votes were skipped (dao_votes empty).
            apply_dao_calls(&drk, &calls[..2]).await.unwrap();
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();

            assert!(migrate_unverified_dao_votes(&drk).await.unwrap());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(9));

            apply_dao_calls(&drk, &calls[2..]).await.unwrap();
            assert_eq!(drk.get_dao_proposal_votes(&bulla).await.unwrap().len(), 2);
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();
            assert!(!migrate_unverified_dao_votes(&drk).await.unwrap());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(90));
            assert_eq!(drk.get_dao_proposal_votes(&bulla).await.unwrap().len(), 2);
        });
    }

    /// A wallet with no DAOs and no proposals marks the migration done without
    /// rewinding sync.
    #[test]
    fn upgrade_migration_skips_rewind_when_no_dao_activity() {
        with_dao_wallet("dao-vote-migrate-no-dao", async |drk| {
            let drop_daos = format!("DELETE FROM {};", *drk::dao::DAO_DAOS_TABLE);
            drk.wallet.exec_sql(&drop_daos, vec![]).await.unwrap();
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();

            assert!(!migrate_unverified_dao_votes(&drk).await.unwrap());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(90));
        });
    }

    /// An unreadable DAO proposals table must abort `apply_dao_calls` as a
    /// fatal storage error instead of silently skipping votes.
    #[test]
    fn unreadable_proposals_table_is_fatal_not_skipped() {
        with_dao_wallet("dao-unreadable-proposals", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let (_, calls) = chain_calls(&dao, two_strangers);
            let drop_table = format!("DROP TABLE {};", *drk::dao::DAO_PROPOSALS_TABLE);
            drk.wallet.exec_sql(&drop_table, vec![]).await.unwrap();

            let vote_err = apply_dao_calls(&drk, &calls[2..])
                .await
                .expect_err("unreadable proposals table must fail vote application");
            assert!(vote_err.contains("query DAO proposal"), "{vote_err}");

            let propose_err = apply_dao_calls(&drk, &calls[..2])
                .await
                .expect_err("unreadable proposals table must fail proposal application");
            assert!(propose_err.contains("query DAO proposal"), "{propose_err}");
        });
    }

    /// A crash after the scan cursor is rewound, but before the migration
    /// marker is stored, must still purge the unverified votes and leave sync
    /// rewound so the verified copies are refetched.
    #[test]
    fn upgrade_migration_interrupted_after_rewind_still_refetches_votes() {
        with_dao_wallet("dao-vote-migrate-crash", async |drk| {
            let dao = drk.get_dao_by_name("alpha").await.unwrap();
            let n1 = Nullifier::from(pallas::Base::from(1u64));
            let (bulla, calls) = chain_calls(&dao, |_| vec![n1]);

            apply_dao_calls(&drk, &calls[..2]).await.unwrap();
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();

            let tampered = VoteRecord {
                id: 0,
                proposal: bulla,
                vote_option: false,
                yes_vote_blind: darkfi_sdk::crypto::ScalarBlind::random(&mut OsRng),
                all_vote_value: 999_999,
                all_vote_blind: darkfi_sdk::crypto::ScalarBlind::random(&mut OsRng),
                block_height: 5,
                tx_hash: TransactionHash([5; 32]),
                call_index: 0,
                nullifiers: vec![n1],
            };
            drk.put_dao_vote(&tampered).await.unwrap();

            // Simulate a crash after rewind and before the purge is marked done.
            crate::sync::rescan_from(&drk, 5).unwrap();
            crate::sync::lower_dao_scan_floor(&drk, 5).unwrap();
            assert!(!crate::sync::dao_votes_verified_migrated(&drk).unwrap());
            assert_eq!(
                drk.get_dao_proposal_votes(&bulla).await.unwrap()[0].all_vote_value,
                999_999
            );
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(4));
            assert_eq!(crate::sync::first_payment_height(&drk, 50).await, Ok(5));

            // The next run retries the purge and keeps the rewound cursor.
            assert!(migrate_unverified_dao_votes(&drk).await.unwrap());
            assert!(drk.get_dao_proposal_votes(&bulla).await.unwrap().is_empty());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(4));
            assert_eq!(crate::sync::first_payment_height(&drk, 50).await, Ok(5));
            assert_eq!(crate::sync::resume_unifomr_scan(&drk), Ok((4, true)));

            apply_dao_calls(&drk, &calls[2..]).await.unwrap();
            let stored = drk.get_dao_proposal_votes(&bulla).await.unwrap();
            assert_eq!(stored.len(), 1);
            assert!(stored[0].vote_option);
            assert_eq!(stored[0].all_vote_value, 40);
        });
    }

    /// A wallet whose DAO votes table has not been created yet has no
    /// pre-0.4.13 unverified votes to purge. Migration records the marker
    /// without querying the missing table or rewinding sync.
    #[test]
    fn upgrade_migration_marks_wallet_without_dao_votes_table() {
        with_dao_wallet("dao-vote-migrate-no-table", async |drk| {
            crate::sync::persist_scanned_height(&drk, 90).unwrap();
            crate::sync::set_trial_scan_height(&drk, 90).unwrap();
            drk.wallet
                .exec_sql(
                    &format!("DELETE FROM {};", *drk::dao::DAO_DAOS_TABLE),
                    vec![],
                )
                .await
                .unwrap();
            drk.wallet
                .exec_sql(
                    &format!("DROP TABLE {};", *drk::dao::DAO_VOTES_TABLE),
                    vec![],
                )
                .await
                .unwrap();
            assert!(!dao_votes_table_exists(&drk).await.unwrap());

            assert!(!migrate_unverified_dao_votes(&drk).await.unwrap());
            assert!(crate::sync::dao_votes_verified_migrated(&drk).unwrap());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(90));
            assert!(!migrate_unverified_dao_votes(&drk).await.unwrap());
            assert_eq!(crate::sync::trial_scan_height(&drk), Some(90));
        });
    }
}
