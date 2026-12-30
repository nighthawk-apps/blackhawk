//! Read-only DAO wallet queries (upstream `bin/drk/src/dao.rs`).

use darkfi::util::parse::encode_base10;
use darkfi_dao_contract::model::DaoProposalBulla;
use darkfi_sdk::crypto::pasta_prelude::PrimeField;
use darkfi_sdk::pasta::pallas;
use drk::dao::{DaoRecord, ProposalRecord};
use drk::money::BALANCE_BASE10_DECIMALS;
use drk::Drk;

use crate::clue_keys::{clue_for, clues_for_other_outputs, resolve_clue_key};
use crate::dao_tally::Tallies;
use crate::lightwallet_client::{lightwallet_proto::RawTransaction, LightwalletClient};
use crate::transactions::{
    network_byte, parse_positive_amount, parse_recipient, resolve_token, send_may_have_landed,
    send_reserved_and_confirm, HASH_MISMATCH, MEMPOOL_UNCONFIRMED,
};
use crate::{DrkDaoProposalDetail, DrkDaoProposalSummary, DrkDaoSummary, DrkDaoTally};

fn base_to_b58(base: pallas::Base) -> String {
    bs58::encode(base.to_repr()).into_string()
}

fn opt_height(h: Option<u32>) -> i64 {
    h.map(i64::from).unwrap_or(-1)
}

fn approval_ratio_percent(base: u64, quot: u64) -> f64 {
    if base == 0 {
        0.0
    } else {
        (quot as f64 / base as f64) * 100.0
    }
}

fn map_dao(record: &DaoRecord) -> DrkDaoSummary {
    let dao = &record.params.dao;
    DrkDaoSummary {
        name: record.name.clone(),
        bulla_b58: base_to_b58(record.bulla().inner()),
        gov_token_id: dao.gov_token_id.to_string(),
        quorum_display: encode_base10(dao.quorum, BALANCE_BASE10_DECIMALS),
        proposer_limit_display: encode_base10(dao.proposer_limit, BALANCE_BASE10_DECIMALS),
        approval_ratio_percent: approval_ratio_percent(
            dao.approval_ratio_base,
            dao.approval_ratio_quot,
        ),
        mint_height: opt_height(record.mint_height),
        // drk checks a proposal against the treasury, which the notes key shows.
        can_propose: record.params.proposer_secret_key.is_some()
            && record.params.notes_secret_key.is_some(),
        can_vote: record.params.votes_secret_key.is_some(),
        can_exec: record.params.exec_secret_key.is_some(),
    }
}

fn proposal_status_word(proposal: &ProposalRecord) -> &'static str {
    if proposal.exec_tx_hash.is_some() {
        "Paid"
    } else if proposal.mint_height.is_some() {
        "Open"
    } else {
        "Waiting"
    }
}

fn proposal_summary_line(
    proposal: &ProposalRecord,
    dao_name: &str,
    network: darkfi_sdk::crypto::keypair::Network,
) -> String {
    let status = proposal_status_word(proposal);
    if let Some(data) = proposal.data.as_ref() {
        if let Ok(attrs) =
            darkfi_serial::deserialize::<darkfi_money_contract::model::CoinAttributes>(data)
        {
            use darkfi_sdk::crypto::keypair::{Address, StandardAddress};
            let address: Address = StandardAddress::from_public(network, attrs.public_key).into();
            let shown = address.to_string();
            let short: String = shown.chars().take(6).collect();
            return format!(
                "{status} · Pay {} {} to {short}…",
                encode_base10(attrs.value, BALANCE_BASE10_DECIMALS),
                attrs.token_id,
            );
        }
    }
    format!("{status} · 1 payment · {dao_name}")
}

fn map_proposal(
    proposal: &ProposalRecord,
    dao_name: &str,
    network: darkfi_sdk::crypto::keypair::Network,
    tally: Option<DrkDaoTally>,
) -> DrkDaoProposalSummary {
    let p = &proposal.proposal;
    DrkDaoProposalSummary {
        proposal_bulla_b58: base_to_b58(proposal.bulla().inner()),
        dao_name: dao_name.to_string(),
        dao_bulla_b58: base_to_b58(p.dao_bulla.inner()),
        auth_call_count: u32::try_from(p.auth_calls.len()).unwrap_or(u32::MAX),
        duration_blockwindows: p.duration_blockwindows,
        creation_blockwindow: p.creation_blockwindow,
        mint_height: opt_height(proposal.mint_height),
        exec_height: opt_height(proposal.exec_height),
        is_executed: proposal.exec_tx_hash.is_some(),
        summary_line: proposal_summary_line(proposal, dao_name, network),
        tally,
    }
}

fn map_proposal_detail(
    proposal: &ProposalRecord,
    dao_name: &str,
    network: darkfi_sdk::crypto::keypair::Network,
    tally: Option<DrkDaoTally>,
) -> DrkDaoProposalDetail {
    let summary = map_proposal(proposal, dao_name, network, tally);
    DrkDaoProposalDetail {
        proposal_bulla_b58: summary.proposal_bulla_b58,
        dao_name: summary.dao_name,
        dao_bulla_b58: summary.dao_bulla_b58,
        auth_call_count: summary.auth_call_count,
        duration_blockwindows: summary.duration_blockwindows,
        creation_blockwindow: summary.creation_blockwindow,
        mint_height: summary.mint_height,
        exec_height: summary.exec_height,
        is_executed: summary.is_executed,
        summary_line: summary.summary_line,
        tally: summary.tally,
        propose_tx_hash: proposal.tx_hash.as_ref().map(|t| t.to_string()),
        exec_tx_hash: proposal.exec_tx_hash.as_ref().map(|t| t.to_string()),
        has_plaintext_data: proposal.data.is_some(),
    }
}

fn dao_of<'a>(daos: &'a [DaoRecord], proposal: &ProposalRecord) -> Option<&'a DaoRecord> {
    daos.iter()
        .find(|dao| dao.bulla() == proposal.proposal.dao_bulla)
}

fn dao_name_or_unknown(dao: Option<&DaoRecord>) -> &str {
    dao.map_or("(unknown DAO)", |dao| dao.name.as_str())
}

pub async fn list_daos(drk: &Drk) -> Result<Vec<DrkDaoSummary>, String> {
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let mut rows: Vec<DrkDaoSummary> = daos.iter().map(map_dao).collect();
    let known: std::collections::HashSet<String> =
        rows.iter().map(|dao| dao.bulla_b58.clone()).collect();
    for found in crate::dao_compact::discovered_daos(drk) {
        let bulla_b58 = bs58::encode(found.bulla).into_string();
        if known.contains(&bulla_b58) {
            continue;
        }
        let short: String = bulla_b58.chars().take(8).collect();
        rows.push(DrkDaoSummary {
            name: format!("unknown-{short}"),
            bulla_b58,
            gov_token_id: "unknown".into(),
            quorum_display: "unknown".into(),
            proposer_limit_display: "unknown".into(),
            approval_ratio_percent: 0.0,
            mint_height: i64::from(found.height),
            can_propose: false,
            can_vote: false,
            can_exec: false,
        });
    }
    Ok(rows)
}

pub async fn list_proposals(
    drk: &Drk,
    dao_name: Option<String>,
) -> Result<Vec<DrkDaoProposalSummary>, String> {
    let proposals: Vec<ProposalRecord> = match dao_name.as_deref() {
        Some(name) => drk
            .get_dao_proposals(name)
            .await
            .map_err(|e| e.to_string())?,
        None => drk.get_proposals().await.map_err(|e| e.to_string())?,
    };

    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let tallies = Tallies::load(drk, &daos).await?;
    let mut rows = Vec::with_capacity(proposals.len());
    for proposal in &proposals {
        let dao = dao_of(&daos, proposal);
        let tally = match dao {
            Some(dao) => tallies.of(drk, dao, &proposal.bulla()).await?,
            None => None,
        };
        rows.push(map_proposal(
            proposal,
            dao_name_or_unknown(dao),
            drk.network,
            tally,
        ));
    }
    Ok(rows)
}

/// Build the `RawTransaction` for a wallet transaction.
///
/// With UnifOMR on, every visible output carries a clue in `extra_omr_clues` in
/// ascending `output_index` order and `omr_clue` stays empty (`omr_metadata_enc`
/// is never attached here). When `recipient` is given, the directory lookup
/// runs before checking whether that address belongs to this wallet, so the RPC
/// sequence and wire shape do not reveal whether a payout is self-directed or
/// which output is the payout. Without UnifOMR there are no clues.
pub(crate) async fn build_raw_wallet_tx(
    drk: &Drk,
    tx: &darkfi::tx::Transaction,
    recipient: Option<(darkfi_sdk::crypto::PublicKey, u32)>,
    lwd: &LightwalletClient,
    unifomr_v4: bool,
) -> Result<RawTransaction, String> {
    let bytes = darkfi_serial::serialize_async(tx).await;
    let mut raw = RawTransaction {
        data: bytes,
        ..Default::default()
    };
    if unifomr_v4 {
        let mut recipient_clue = None;
        if let Some((public_key, index)) = recipient {
            let key = resolve_clue_key(drk, network_byte(drk), &public_key.to_bytes(), lwd).await?;
            let secrets = drk.get_money_secrets().await.map_err(|e| e.to_string())?;
            let own = secrets
                .iter()
                .any(|secret| darkfi_sdk::crypto::PublicKey::from_secret(*secret) == public_key);
            if !own {
                recipient_clue = Some((index, clue_for(key.as_ref())?));
            }
        }
        let payment = recipient_clue.as_ref().map(|(index, _)| *index);
        let mut clues = clues_for_other_outputs(drk, tx, payment).await?;
        if let Some((output_index, omr_clue)) = recipient_clue {
            clues.push(
                crate::lightwallet_client::lightwallet_proto::OutputOmrClue {
                    output_index,
                    omr_clue,
                },
            );
            clues.sort_by_key(|clue| clue.output_index);
        }
        raw.extra_omr_clues = clues;
    }
    Ok(raw)
}

/// Broadcast a built transaction through lightwalletd.
///
/// With UnifOMR on, every visible output carries a clue in `extra_omr_clues`
/// (see [`build_raw_wallet_tx`]). Without UnifOMR there are no clues, as in a
/// money transfer.
async fn broadcast_wallet_tx(
    drk: &Drk,
    tx: &darkfi::tx::Transaction,
    recipient: Option<(darkfi_sdk::crypto::PublicKey, u32)>,
    lwd: &LightwalletClient,
) -> Result<(), String> {
    let raw = build_raw_wallet_tx(
        drk,
        tx,
        recipient,
        lwd,
        crate::lightwallet_sync::unifomr_v4_enabled(),
    )
    .await?;
    send_reserved_and_confirm(drk, lwd, tx, lwd.send_transaction(raw)).await?;
    // The network has the transaction now. A failed local write must not be
    // reported as a failed send: the caller would retry it, or delete the
    // proposal it just put on chain.
    if let Err(e) = drk.put_tx_history_record(tx, "Broadcasted", None).await {
        tracing::warn!(target: "wallet-tx", "broadcast not recorded in history: {e}");
    }
    if let Err(e) = crate::sync::remember_own_outputs_from_tx(drk, tx).await {
        tracing::warn!(target: "wallet-tx", "own fee notes not recorded yet: {e}");
    }
    Ok(())
}

/// Give drk the chain tip and block target from lightwalletd, since the
/// mobile wallet has no darkfid to ask. Returns the info for reuse.
async fn install_lightwallet_chain_context(
    lwd: &LightwalletClient,
) -> Option<crate::lightwallet_client::LightServerInfo> {
    match lwd.get_light_info().await {
        Ok(info) if info.chain_tip_height > 0 && info.block_target > 0 => {
            drk::rpc::set_chain_context_fallback(
                Some(info.chain_tip_height.saturating_add(1)),
                Some(info.block_target),
            );
            Some(info)
        }
        _ => {
            drk::rpc::set_chain_context_fallback(None, None);
            None
        }
    }
}

/// Create a DAO transfer proposal, build the on-chain propose transaction,
/// broadcast it, and return the proposal bulla as b58.
#[allow(clippy::too_many_arguments)]
pub async fn propose_transfer(
    drk: &Drk,
    dao_name: &str,
    duration_blockwindows: u64,
    amount: &str,
    token_id_str: Option<&str>,
    recipient_address: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    let amount = amount.trim();
    parse_positive_amount("amount", amount)?;
    install_lightwallet_chain_context(lwd).await;
    let token = resolve_token(drk, token_id_str).await?;
    let recipient = *parse_recipient(drk, recipient_address)?.public_key();

    // Step 1: Prefetch MONEY + DAO zkas and ensure spendable Money tree.
    prepare_dao_spend(drk, lwd)
        .await
        .map_err(|e| format!("prepare DAO propose: {e}"))?;
    crate::sync::rebuild_nullifier_tree(drk, lwd)
        .await
        .map_err(|e| format!("prepare DAO propose: {e}"))?;
    check_propose_witnesses(drk, dao_name).await?;

    let proposal_record = drk
        .dao_propose_transfer(
            dao_name,
            duration_blockwindows,
            amount,
            token,
            recipient,
            None, // spend_hook
            None, // user_data
        )
        .await
        .map_err(|e| format!("dao_propose_transfer: {e}"))?;

    let proposal_bulla = proposal_record.bulla();

    // Step 2: Build the on-chain propose transaction (ZK proofs + fee)
    let sent = async {
        let tx = drk
            .dao_transfer_proposal_tx(&proposal_record)
            .await
            .map_err(|e| format!("dao_transfer_proposal_tx: {e}"))?;
        broadcast_wallet_tx(drk, &tx, None, lwd).await
    }
    .await;
    if let Err(e) = sent {
        // Never broadcast: drop the local record so no ghost proposal waits
        // for the network. A send that may have landed keeps it, so the
        // proposal is still tracked if it confirms.
        if dao_send_may_have_landed(&e) {
            tracing::warn!(target: "wallet-dao", "proposal send outcome unknown; keeping the local record");
        } else if let Err(remove) = remove_unsent_proposal(drk, &proposal_bulla).await {
            tracing::warn!(target: "wallet-dao", "remove unsent proposal failed: {remove}");
        }
        return Err(e);
    }

    Ok(base_to_b58(proposal_bulla.inner()))
}

/// Whether a failed DAO mint or propose broadcast may still land on chain:
/// a timeout or dropped connection on SendTransaction, or a transaction
/// lightwalletd accepted but answered with another hash for, or did not show
/// in its mempool.
fn dao_send_may_have_landed(err: &str) -> bool {
    send_may_have_landed(err) || err.contains(MEMPOOL_UNCONFIRMED) || err.contains(HASH_MISMATCH)
}

/// Vote on a DAO proposal (yes/no with full governance token weight).
/// Returns the transaction hash on success.
pub async fn vote_on_proposal(
    drk: &Drk,
    proposal_bulla_b58: &str,
    vote_yes: bool,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    install_lightwallet_chain_context(lwd).await;
    prepare_dao_spend(drk, lwd)
        .await
        .map_err(|e| format!("prepare DAO vote: {e}"))?;

    let bulla = parse_proposal_bulla(proposal_bulla_b58)?;
    crate::dao_compact::rebuild_proposal_snapshot(drk, lwd, &bulla)
        .await
        .map_err(|e| format!("rebuild proposal snapshot: {e}"))?;

    // Build vote tx (full weight, no fractional voting)
    let tx = drk
        .dao_vote(&bulla, vote_yes, None)
        .await
        .map_err(|e| format!("dao_vote: {e}"))?;

    broadcast_wallet_tx(drk, &tx, None, lwd).await?;

    Ok(tx.hash().to_string())
}

pub async fn get_proposal(
    drk: &Drk,
    proposal_bulla_b58: &str,
) -> Result<DrkDaoProposalDetail, String> {
    let bulla = parse_proposal_bulla(proposal_bulla_b58)?;

    let proposal = drk
        .get_dao_proposal_by_bulla(&bulla)
        .await
        .map_err(|e| e.to_string())?;

    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let dao = dao_of(&daos, &proposal);
    let tally = match dao {
        Some(dao) => {
            let tallies = Tallies::load(drk, std::slice::from_ref(dao)).await?;
            tallies.of(drk, dao, &bulla).await?
        }
        None => None,
    };
    Ok(map_proposal_detail(
        &proposal,
        dao_name_or_unknown(dao),
        drk.network,
        tally,
    ))
}

fn parse_proposal_bulla(proposal_bulla_b58: &str) -> Result<DaoProposalBulla, String> {
    let bytes = bs58::decode(proposal_bulla_b58.trim())
        .into_vec()
        .map_err(|e| format!("invalid proposal bulla: {e}"))?;
    let repr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "proposal bulla must be 32 bytes".to_string())?;
    DaoProposalBulla::from_bytes(repr).map_err(|e| format!("{e}"))
}

async fn confirm_imported_dao(drk: &Drk, lwd: &LightwalletClient) -> Result<(), String> {
    let tip = lwd.get_chain_tip().await?.height;
    let height = crate::sync::spendable_rebuild_height(drk, tip)?;
    if height == 0 {
        return Err("wallet has not synced yet".into());
    }
    crate::dao_compact::rebuild_dao_trees(drk, lwd, height).await
}

/// Delete a proposal this wallet created but never got on chain.
async fn remove_unsent_proposal(drk: &Drk, bulla: &DaoProposalBulla) -> Result<(), String> {
    use drk::dao::{DAO_PROPOSALS_COL_BULLA, DAO_PROPOSALS_COL_TX_HASH, DAO_PROPOSALS_TABLE};
    let query = format!(
        "DELETE FROM {} WHERE {} = ?1 AND {} IS NULL;",
        *DAO_PROPOSALS_TABLE, DAO_PROPOSALS_COL_BULLA, DAO_PROPOSALS_COL_TX_HASH,
    );
    drk.wallet
        .exec_sql(
            &query,
            vec![drk::walletdb::Value::from(darkfi_serial::serialize(bulla))],
        )
        .await
        .map_err(|e| e.to_string())
}

/// drk unwraps the DAO and governance-coin witnesses when it builds a
/// proposal. Check them first so a stale tree is an error, not a panic.
async fn check_propose_witnesses(drk: &Drk, dao_name: &str) -> Result<(), String> {
    let dao = drk
        .get_dao_by_name(dao_name)
        .await
        .map_err(|e| format!("load DAO: {e}"))?;
    let leaf = dao
        .leaf_position
        .ok_or("The DAO is not confirmed on chain yet")?;
    let (daos_tree, _) = drk
        .get_dao_trees()
        .await
        .map_err(|e| format!("load DAO trees: {e}"))?;
    daos_tree
        .witness(leaf, 0)
        .map_err(|e| format!("DAO is missing from the local DAO tree ({e:?}); sync and retry"))?;
    let money_tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("load Money tree: {e}"))?;
    let coins = drk
        .spendable_token_coins(&dao.params.dao.gov_token_id)
        .await
        .map_err(|e| format!("load governance coins: {e}"))?;
    for coin in coins {
        money_tree.witness(coin.leaf_position, 0).map_err(|e| {
            format!("governance coin is missing from the Money tree ({e:?}); sync and retry")
        })?;
    }
    Ok(())
}

fn dao_exec_spend_hook() -> darkfi_sdk::crypto::FuncId {
    use darkfi_dao_contract::DaoFunction;
    use darkfi_sdk::crypto::{FuncRef, DAO_CONTRACT_ID};
    FuncRef {
        contract_id: *DAO_CONTRACT_ID,
        func_code: DaoFunction::Exec as u8,
    }
    .to_func_id()
}

async fn prepare_dao_spend(drk: &Drk, lwd: &LightwalletClient) -> Result<(), String> {
    crate::sync::ensure_spendable_money_tree(drk, lwd).await?;
    let tip = lwd.get_chain_tip().await?.height;
    let height = crate::sync::spendable_rebuild_height(drk, tip)?;
    if height == 0 {
        return Err("Wallet has not synced yet; wait for sync before using a DAO".into());
    }
    crate::dao_compact::rebuild_dao_trees(drk, lwd, height)
        .await
        .map_err(|e| format!("rebuild DAO trees: {e}"))?;
    use darkfi_sdk::crypto::contract_id::{DAO_CONTRACT_ID, MONEY_CONTRACT_ID};
    let money = MONEY_CONTRACT_ID.to_string();
    let dao = DAO_CONTRACT_ID.to_string();
    crate::transactions::prefetch_contract_zkas(lwd, &[&money, &dao]).await
}

/// True while the proposal's voting window is still open on the chain tip
/// reported by lightwalletd. Unknown tip or block target counts as closed.
fn voting_window_open(
    proposal: &ProposalRecord,
    info: Option<&crate::lightwallet_client::LightServerInfo>,
) -> bool {
    let Some(info) = info.filter(|i| i.block_target > 0) else {
        return false;
    };
    let now = darkfi_dao_contract::blockwindow(
        info.chain_tip_height.saturating_add(1),
        info.block_target,
    );
    let p = &proposal.proposal;
    now < p
        .creation_blockwindow
        .saturating_add(p.duration_blockwindows)
}

/// Pay an approved proposal from the treasury.
///
/// While the voting window is open, payment needs the early-exec key and the
/// early quorum (`early-exec.zk` rejects a closed window). After it closes,
/// the normal path is the only one that verifies.
pub async fn exec_proposal(
    drk: &Drk,
    proposal_bulla_b58: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    let info = install_lightwallet_chain_context(lwd).await;
    let bulla = parse_proposal_bulla(proposal_bulla_b58)?;
    let proposal = drk
        .get_dao_proposal_by_bulla(&bulla)
        .await
        .map_err(|e| e.to_string())?;
    let dao = drk
        .get_dao_by_bulla(&proposal.proposal.dao_bulla)
        .await
        .map_err(|e| e.to_string())?;
    let early = voting_window_open(&proposal, info.as_ref());
    if early && dao.params.early_exec_secret_key.is_none() {
        return Err(
            "Voting is still open. Paying early needs the early-exec key; wait for the window to close."
                .into(),
        );
    }
    prepare_dao_spend(drk, lwd).await?;
    // After the rebuild above, which also records votes the wallet had missed.
    let tally = Tallies::load(drk, std::slice::from_ref(&dao))
        .await?
        .of(drk, &dao, &bulla)
        .await?;
    payout_allowed(tally.as_ref(), early)?;
    let tx = drk
        .dao_exec_transfer(&proposal, early)
        .await
        .map_err(|e| format!("dao_exec_transfer: {e}"))?;
    let recipient = payout_output(&proposal, &tx).await;
    broadcast_wallet_tx(drk, &tx, recipient, lwd).await?;
    Ok(tx.hash().to_string())
}

/// Refuse a payout the network would reject. drk compares the yes share with a
/// limit it rounds down to 0, so a proposal that lost gets as far as the proof.
fn payout_allowed(tally: Option<&DrkDaoTally>, early: bool) -> Result<(), String> {
    let tally = tally.ok_or("Paying out needs the key that reads the votes of this DAO")?;
    if early && tally.passing && !tally.passing_early {
        return Err(
            "Paying out early needs more votes. Wait until voting ends, then pay out.".into(),
        );
    }
    if if early {
        tally.passing_early
    } else {
        tally.passing
    } {
        return Ok(());
    }
    if tally.missing_display != "0" {
        return Err(format!(
            "Not enough votes: {} more are needed",
            tally.missing_display
        ));
    }
    Err(format!(
        "The proposal did not pass: {} % voted yes, {} % are needed",
        tally.yes_percent, tally.needed_percent
    ))
}

/// The payout output of an exec transaction, found by the coin the proposal commits to.
async fn payout_output(
    proposal: &ProposalRecord,
    tx: &darkfi::tx::Transaction,
) -> Option<(darkfi_sdk::crypto::PublicKey, u32)> {
    let data = proposal.data.as_ref()?;
    let attrs =
        darkfi_serial::deserialize::<darkfi_money_contract::model::CoinAttributes>(data).ok()?;
    let coin = attrs.to_coin();
    let outputs = crate::lightwallet_client::visible_money_outputs(tx)
        .await
        .ok()?;
    let index = outputs.iter().find(|o| o.coin == coin)?.index;
    Some((attrs.public_key, index))
}

/// A name for a token that `get_token` can look up: its alias, or its full id.
/// Apps pass it back to `dao_propose_transfer`, so it is never a shortened id.
fn token_reference(
    token_id: &darkfi_money_contract::model::TokenId,
    aliases: &std::collections::HashMap<String, darkfi_money_contract::model::TokenId>,
) -> String {
    aliases
        .iter()
        .filter(|(_, named)| *named == token_id)
        .map(|(alias, _)| alias)
        .min()
        .cloned()
        .unwrap_or_else(|| token_id.to_string())
}

/// The treasury of the DAO `user_data` as the chain has it, by token.
///
/// The wallet notes the coins of a transaction when it sends it. Such a coin
/// counts here only when a block holds the transaction, and a coin that the
/// transaction spends counts until then.
async fn confirmed_treasury(
    drk: &Drk,
    user_data: pallas::Base,
) -> Result<std::collections::BTreeMap<String, (darkfi_money_contract::model::TokenId, u64)>, String>
{
    let hook = dao_exec_spend_hook();
    let unconfirmed = unconfirmed_coins(drk).await?;
    let mut totals = std::collections::BTreeMap::new();
    for (coin, _, is_spent, spent_height, _) in
        drk.get_coins(true).await.map_err(|e| e.to_string())?
    {
        if coin.note.spend_hook != hook
            || coin.note.user_data != user_data
            || (is_spent && spent_height.is_some())
            || unconfirmed.contains(&coin.coin.to_bytes())
        {
            continue;
        }
        let entry = totals
            .entry(coin.note.token_id.to_string())
            .or_insert((coin.note.token_id, 0u64));
        entry.1 = entry.1.saturating_add(coin.note.value);
    }
    Ok(totals)
}

/// Every coin made by a transaction this wallet sent that no block holds yet.
async fn unconfirmed_coins(drk: &Drk) -> Result<std::collections::HashSet<[u8; 32]>, String> {
    let mut coins = std::collections::HashSet::new();
    for (hash, status, height) in drk.get_txs_history().await.map_err(|e| e.to_string())? {
        if height.is_some() || status == "Confirmed" {
            continue;
        }
        let tx = match drk.get_tx_history_record(&hash).await {
            Ok((_, _, _, tx)) => tx,
            Err(e @ darkfi::Error::DatabaseError(_)) => return Err(e.to_string()),
            // One damaged row must not hide the treasury.
            Err(_) => continue,
        };
        let outputs = crate::lightwallet_client::visible_money_outputs(&tx).await?;
        coins.extend(outputs.iter().map(|output| output.coin.to_bytes()));
    }
    Ok(coins)
}

/// Balances held by this DAO's treasury, one line per token: the amount, then
/// the token's alias, or its full id when it has none.
///
/// Only what the network has confirmed counts, see [`confirmed_treasury`].
/// Two fixed sentences stand for a DAO that is not on chain yet, and for a
/// wallet whose DAO file has no key for the treasury. The apps translate them.
pub async fn treasury_lines(drk: &Drk, dao_name: &str) -> Result<String, String> {
    let dao = drk
        .get_dao_by_name(dao_name)
        .await
        .map_err(|e| e.to_string())?;
    if dao.mint_height.is_some() && dao.params.notes_secret_key.is_none() {
        return Ok("No key to see the treasury".to_string());
    }
    let totals = confirmed_treasury(drk, dao.bulla().inner()).await?;
    if totals.is_empty() {
        return Ok(if dao.mint_height.is_none() {
            "Waiting for the group to be confirmed on chain".to_string()
        } else {
            "0 DRK".to_string()
        });
    }
    let aliases = drk.get_aliases(None, None).await.unwrap_or_default();
    Ok(totals
        .values()
        .map(|(token_id, total)| {
            format!(
                "{} {}",
                encode_base10(*total, BALANCE_BASE10_DECIMALS),
                token_reference(token_id, &aliases)
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The yes share as the whole percent a DAO stores. Another value is refused,
/// because rounding it would create a DAO with other rules than were asked for.
fn whole_percent(ratio: f64) -> Result<u64, String> {
    let percent = ratio * 100.0;
    let whole = percent.round();
    if !percent.is_finite() || !(1.0..=100.0).contains(&whole) || (percent - whole).abs() > 1e-6 {
        return Err("yes share must be a whole percent, from 0.01 to 1".into());
    }
    Ok(whole as u64)
}

/// Create the DAO parameters and mint the DAO on chain.
///
/// All six role keys are kept: `mint.zk` proves every one of them, and a key
/// dropped before it is exported is lost. Hand roles to other members with
/// [`export_role`] after the DAO is minted.
#[allow(clippy::too_many_arguments)]
pub async fn create_dao(
    drk: &Drk,
    name: &str,
    proposer_limit: &str,
    quorum: &str,
    early_exec_quorum: &str,
    approval_ratio: f64,
    gov_token_id: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    use darkfi_sdk::crypto::{keypair::Keypair, BaseBlind};
    use drk::dao::DaoParams;
    use rand::rngs::OsRng;

    let name = name.trim();
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    let approval_ratio_quot = whole_percent(approval_ratio)?;
    let proposer_limit = parse_positive_amount("proposer minimum", proposer_limit)?;
    let quorum = parse_positive_amount("quorum", quorum)?;
    let early_exec_quorum = if early_exec_quorum.trim().is_empty() {
        quorum
    } else {
        parse_positive_amount("early quorum", early_exec_quorum)?
    };
    if early_exec_quorum < quorum {
        return Err("early quorum must be at least the quorum".into());
    }
    if early_exec_quorum == u64::MAX {
        return Err("early quorum is too large".into());
    }
    let gov_token_id = drk
        .get_token(gov_token_id.trim().to_string())
        .await
        .map_err(|e| format!("governance token: {e}"))?;
    let approval_ratio_base = 100_u64;

    let notes = Keypair::random(&mut OsRng);
    let proposer = Keypair::random(&mut OsRng);
    let proposals = Keypair::random(&mut OsRng);
    let votes = Keypair::random(&mut OsRng);
    let exec = Keypair::random(&mut OsRng);
    let early_exec = Keypair::random(&mut OsRng);
    let bulla_blind = BaseBlind::random(&mut OsRng);
    let params = DaoParams::new(
        proposer_limit,
        quorum,
        early_exec_quorum,
        approval_ratio_base,
        approval_ratio_quot,
        gov_token_id,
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
        bulla_blind,
    );
    // Circuits and the spend tree first: a failure here leaves nothing behind.
    prepare_dao_spend(drk, lwd).await?;
    let mut output = Vec::new();
    drk.import_dao(name, &params, &mut output)
        .await
        .map_err(|e| format!("import dao: {e}"))?;
    let minted = async {
        let tx = drk
            .dao_mint(name)
            .await
            .map_err(|e| format!("dao_mint: {e}"))?;
        broadcast_wallet_tx(drk, &tx, None, lwd).await
    }
    .await;
    if let Err(e) = minted {
        // Never broadcast: drop the record so the name can be used again. A mint
        // that may have landed keeps it: the record holds the DAO's only keys.
        let mut output = Vec::new();
        if dao_send_may_have_landed(&e) {
            tracing::warn!(target: "wallet-dao", "DAO mint outcome unknown; keeping the local record");
        } else if let Err(_remove) = drk.remove_dao(name, &mut output).await {
            tracing::warn!(target: "wallet-dao", "remove unminted DAO failed");
        }
        return Err(e);
    }
    Ok(name.to_string())
}

/// Send coins into the treasury. The spend hook and DAO id are set here.
pub async fn fund_dao(
    drk: &Drk,
    dao_name: &str,
    amount: &str,
    token_id_str: Option<&str>,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    let amount = parse_positive_amount("amount", amount)?;
    let dao = drk
        .get_dao_by_name(dao_name)
        .await
        .map_err(|e| e.to_string())?;
    let token = resolve_token(drk, token_id_str).await?;
    prepare_dao_spend(drk, lwd).await?;
    let payment = crate::transfer::Payment {
        recipient: dao.params.dao.notes_public_key,
        amount,
        token,
        spend_hook: Some(dao_exec_spend_hook()),
        user_data: Some(dao.bulla().inner()),
        blind: darkfi_sdk::crypto::Blind::random(&mut rand::rngs::OsRng),
        memo: Vec::new(),
    };
    let tx = crate::transfer::build(drk, payment)
        .await
        .map_err(|e| format!("fund dao: {e}"))?;
    broadcast_wallet_tx(drk, &tx, None, lwd).await?;
    Ok(tx.hash().to_string())
}

/// Secret keys a role needs, as `drk` names them.
///
/// "notes" shows the treasury and cannot spend it: its coins leave only through
/// `DAO::Exec`. A proposer needs it, because drk refuses a proposal for more
/// than the treasury coins it can see.
fn role_secrets(role: &str) -> Result<&'static [&'static str], String> {
    Ok(match role {
        "proposer" => &["notes", "proposer", "proposals"],
        "voter" => &["proposals", "votes"],
        "executor" => &["notes", "proposals", "votes", "exec", "early_exec"],
        "all" => &[
            "notes",
            "proposer",
            "proposals",
            "votes",
            "exec",
            "early_exec",
        ],
        _ => return Err("role must be proposer, voter, executor, or all".into()),
    })
}

/// DAO parameters with only `role`'s secret keys, as `drk dao import` TOML.
///
/// The exact approval ratio follows as integers: `drk` truncates the float
/// (0.29 reads as 28/100), which changes the DAO bulla.
pub async fn export_role(drk: &Drk, dao_name: &str, role: &str) -> Result<String, String> {
    let dao = drk
        .get_dao_by_name(dao_name)
        .await
        .map_err(|e| e.to_string())?;
    let keep = role_secrets(role)?;
    let mut params = dao.params.clone();
    if !keep.contains(&"notes") {
        params.notes_secret_key = None;
    }
    if !keep.contains(&"proposer") {
        params.proposer_secret_key = None;
    }
    if !keep.contains(&"proposals") {
        params.proposals_secret_key = None;
    }
    if !keep.contains(&"votes") {
        params.votes_secret_key = None;
    }
    if !keep.contains(&"exec") {
        params.exec_secret_key = None;
    }
    if !keep.contains(&"early_exec") {
        params.early_exec_secret_key = None;
    }
    let missing = [
        ("notes", dao.params.notes_secret_key.is_none()),
        ("proposer", dao.params.proposer_secret_key.is_none()),
        ("proposals", dao.params.proposals_secret_key.is_none()),
        ("votes", dao.params.votes_secret_key.is_none()),
        ("exec", dao.params.exec_secret_key.is_none()),
        ("early_exec", dao.params.early_exec_secret_key.is_none()),
    ];
    if let Some((key, _)) = missing
        .iter()
        .find(|(key, absent)| *absent && keep.contains(key))
    {
        return Err(format!(
            "this phone does not hold the {key} key for the {role} role"
        ));
    }
    let full = params.toml_str();
    let mut toml = full
        .lines()
        .filter(|line| !line.trim_start().starts_with('#') && !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    toml.push_str(&format!(
        "\napproval_ratio_quot = {}\napproval_ratio_base = {}\n",
        params.dao.approval_ratio_quot, params.dao.approval_ratio_base
    ));
    Ok(toml)
}

fn exact_ratio_field(toml: &str, key: &str) -> Option<u64> {
    toml.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        if k.trim() == key {
            v.trim().parse::<u64>().ok()
        } else {
            None
        }
    })
}

/// Store a DAO file. drk replaces the keys of a DAO it knows, so the keys this
/// wallet already holds are kept: a member's file with fewer keys must not take
/// away the keys of a co-owner.
async fn add_dao_keys(
    drk: &Drk,
    name: &str,
    mut params: drk::dao::DaoParams,
) -> Result<(), String> {
    let known = drk.get_dao_by_bulla(&params.dao.to_bulla()).await.ok();
    let mut treasury_from = None;
    if let Some(known) = known {
        let old = known.params;
        if old.notes_secret_key.is_none() && params.notes_secret_key.is_some() {
            treasury_from = known.mint_height;
        }
        for (new, old) in [
            (&mut params.notes_secret_key, old.notes_secret_key),
            (&mut params.proposer_secret_key, old.proposer_secret_key),
            (&mut params.proposals_secret_key, old.proposals_secret_key),
            (&mut params.votes_secret_key, old.votes_secret_key),
            (&mut params.exec_secret_key, old.exec_secret_key),
            (&mut params.early_exec_secret_key, old.early_exec_secret_key),
        ] {
            *new = new.or(old);
        }
    }
    drk.import_dao(name, &params, &mut Vec::new())
        .await
        .map_err(|e| format!("import dao: {e}"))?;
    // The scan passed the treasury's payments without the key that reads them.
    match treasury_from {
        Some(height) => crate::sync::rescan_from(drk, height),
        None => Ok(()),
    }
}

/// Import a DAO from [`export_role`] output or a `drk dao create` file.
pub async fn import_dao_toml(
    drk: &Drk,
    name: &str,
    toml: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    use drk::dao::DaoParams;

    let name = name.trim();
    if name.is_empty() {
        return Err("group name is empty".into());
    }
    let mut params = DaoParams::from_toml_str(toml).map_err(|e| {
        tracing::info!(target: "wallet-dao", "DAO file refused: {e}");
        "This is not a DAO file. Paste the whole text that the member shared."
    })?;
    if let (Some(quot), Some(base)) = (
        exact_ratio_field(toml, "approval_ratio_quot"),
        exact_ratio_field(toml, "approval_ratio_base"),
    ) {
        if base == 0 || quot > base {
            return Err("This DAO file is damaged: its yes share is not valid.".into());
        }
        params.dao.approval_ratio_quot = quot;
        params.dao.approval_ratio_base = base;
    }
    add_dao_keys(drk, name, params).await?;
    // A DAO minted before the import was scanned without this wallet knowing
    // it, so confirm it from the chain now. Offline, the next DAO action does.
    if let Err(e) = confirm_imported_dao(drk, lwd).await {
        tracing::info!(target: "wallet-dao", "imported DAO not confirmed yet: {e}");
    }
    Ok(name.to_string())
}

/// `get_token` looks up names of at most this many characters.
const MAX_TOKEN_ALIAS_CHARS: usize = 5;

/// Check the name for a new token. Saving an alias replaces the token that had
/// it, so a taken name would send the wrong token: "DRK" is what every payment
/// without a token id resolves.
async fn new_token_alias<'a>(drk: &Drk, alias: Option<&'a str>) -> Result<Option<&'a str>, String> {
    let Some(alias) = alias.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if alias.chars().count() > MAX_TOKEN_ALIAS_CHARS {
        return Err(format!(
            "alias: a token name has at most {MAX_TOKEN_ALIAS_CHARS} characters"
        ));
    }
    if alias
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ',')
    {
        return Err("alias: a token name has no spaces or commas".into());
    }
    let taken = drk
        .get_aliases(None, None)
        .await
        .map_err(|e| format!("alias: {e}"))?;
    if alias.eq_ignore_ascii_case("DRK")
        || taken.keys().any(|name| name.eq_ignore_ascii_case(alias))
    {
        return Err(format!(
            "alias: this wallet already has a token named {alias}"
        ));
    }
    Ok(Some(alias))
}

pub async fn generate_token(drk: &Drk, alias: Option<&str>) -> Result<String, String> {
    use darkfi_sdk::crypto::{keypair::SecretKey, BaseBlind};
    use rand::rngs::OsRng;

    let alias = new_token_alias(drk, alias).await?;
    let mint_authority = SecretKey::random(&mut OsRng);
    let token_blind = BaseBlind::random(&mut OsRng);
    let token_id = drk
        .import_mint_authority(mint_authority, token_blind)
        .await
        .map_err(|e| format!("generate token: {e}"))?;
    if let Some(alias) = alias {
        let mut output = Vec::new();
        drk.add_alias(alias.to_string(), token_id, &mut output)
            .await
            .map_err(|e| format!("alias: {e}"))?;
    }
    Ok(token_id.to_string())
}

/// The chain counts up to `u64::MAX`, but balances leave this crate as `i64`, and
/// Moonshine keeps notes as `i64`: a larger note would not be shown.
fn parse_mint_amount(raw: &str) -> Result<u64, String> {
    let amount = parse_positive_amount("amount", raw)?;
    if i64::try_from(amount).is_err() {
        return Err("amount is more than one mint can make".into());
    }
    Ok(amount)
}

pub async fn mint_token(
    drk: &Drk,
    token_id_str: &str,
    amount: &str,
    recipient_address: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    use darkfi_money_contract::MoneyFunction;

    crate::dao_compact::apply_own_freezes(drk).await?;
    let token = drk
        .get_token(token_id_str.trim().to_string())
        .await
        .map_err(|e| format!("token: {e}"))?;
    if recipient_address.trim().is_empty() {
        return Err("recipient is empty".into());
    }
    parse_mint_amount(amount)?;
    let recipient = parse_recipient(drk, recipient_address)?;
    prepare_dao_spend(drk, lwd).await?;
    let tx = drk
        .mint_token(amount, *recipient.public_key(), token, None, None)
        .await
        .map_err(|e| format!("mint token: {e}"))?;
    let minted = crate::lightwallet_client::visible_money_outputs(&tx)
        .await?
        .into_iter()
        .find(|o| o.func_code == MoneyFunction::TokenMintV1 as u8)
        .map(|o| (*recipient.public_key(), o.index));
    broadcast_wallet_tx(drk, &tx, minted, lwd).await?;
    Ok(tx.hash().to_string())
}

pub async fn freeze_token(
    drk: &Drk,
    token_id_str: &str,
    lwd: &LightwalletClient,
) -> Result<String, String> {
    let token = drk
        .get_token(token_id_str.trim().to_string())
        .await
        .map_err(|e| format!("token: {e}"))?;
    prepare_dao_spend(drk, lwd).await?;
    let tx = drk
        .freeze_token(token)
        .await
        .map_err(|e| format!("freeze token: {e}"))?;
    broadcast_wallet_tx(drk, &tx, None, lwd).await?;
    Ok(tx.hash().to_string())
}

/// Mint keys this phone holds.
pub async fn list_mint_authorities(drk: &Drk) -> Result<Vec<crate::DrkMintAuthority>, String> {
    crate::dao_compact::apply_own_freezes(drk).await?;
    let authorities = drk
        .get_mint_authorities()
        .await
        .map_err(|e| e.to_string())?;
    let aliases = drk.get_aliases_mapped_by_token().await.unwrap_or_default();
    Ok(authorities
        .into_iter()
        .map(|(token_id, _, _, frozen, _)| crate::DrkMintAuthority {
            token_id: token_id.to_string(),
            alias: aliases.get(&token_id.to_string()).cloned(),
            frozen,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transactions::MAY_STILL_LAND;

    #[test]
    fn one_mint_makes_no_more_than_the_wallets_can_show() {
        assert_eq!(
            parse_mint_amount("92233720368.54775807"),
            Ok(i64::MAX as u64)
        );
        assert!(parse_mint_amount("92233720368.54775808").is_err());
        assert!(parse_mint_amount("0").is_err());
    }

    async fn empty_wallet(dir: &std::path::Path, ex: &darkfi::system::ExecutorPtr) -> Drk {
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
        drk.initialize_money(&mut Vec::new()).await.unwrap();
        drk
    }

    #[test]
    fn a_payout_is_refused_until_the_network_would_accept_it() {
        let tally = |passing, passing_early, missing: &str| DrkDaoTally {
            yes_display: "1".into(),
            no_display: "1".into(),
            quorum_display: "2".into(),
            missing_display: missing.into(),
            yes_percent: 50.0,
            needed_percent: 67.0,
            turnout_percent: 100.0,
            passing,
            passing_early,
            own_vote: None,
            own_vote_pending: false,
        };
        assert!(payout_allowed(None, false).is_err());
        assert!(payout_allowed(Some(&tally(true, false, "0")), false).is_ok());
        assert!(payout_allowed(Some(&tally(true, true, "0")), true).is_ok());
        let early = payout_allowed(Some(&tally(true, false, "0")), true).unwrap_err();
        assert!(early.contains("early"), "{early}");
        let lost = payout_allowed(Some(&tally(false, false, "0")), false).unwrap_err();
        assert!(lost.contains("50 % voted yes, 67 % are needed"), "{lost}");
        let few = payout_allowed(Some(&tally(false, false, "3.5")), false).unwrap_err();
        assert!(few.contains("3.5 more"), "{few}");
    }

    /// Saving an alias replaces the token that had it. "DRK" is the name every
    /// payment without a token id resolves.
    #[test]
    fn a_new_token_cannot_take_the_name_of_another() {
        let dir = std::env::temp_dir().join(format!("nh-dao-alias-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = empty_wallet(&dir, &ex).await;
            let first = generate_token(&drk, Some(" VOTE ")).await.unwrap();
            let count = drk.get_mint_authorities().await.unwrap().len();
            for bad in ["DRK", "drk", "VOTE", "vote", "TOOLONG", "A B", "A,B"] {
                let err = generate_token(&drk, Some(bad)).await.unwrap_err();
                assert!(err.starts_with("alias:"), "{bad}: {err}");
            }
            // A refused name leaves no nameless token behind.
            assert_eq!(drk.get_mint_authorities().await.unwrap().len(), count);
            let drk_id = crate::transactions::resolve_token(&drk, None)
                .await
                .unwrap();
            assert_eq!(drk_id, *darkfi_money_contract::model::DARK_TOKEN_ID);
            let vote = drk.get_token("VOTE".into()).await.unwrap();
            assert_eq!(vote.to_string(), first);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `tx` with the coin that `other` pays, and still its own note.
    fn with_coin_of(
        mut tx: darkfi::tx::Transaction,
        other: &darkfi::tx::Transaction,
    ) -> darkfi::tx::Transaction {
        use darkfi_money_contract::model::MoneyTransferParamsV1;

        let params = |tx: &darkfi::tx::Transaction| -> MoneyTransferParamsV1 {
            darkfi_serial::deserialize(&tx.calls[0].data.data[1..]).unwrap()
        };
        let mut changed = params(&tx);
        changed.outputs[0].coin = params(other).outputs[0].coin;
        tx.calls[0].data.data.truncate(1);
        tx.calls[0]
            .data
            .data
            .extend(darkfi_serial::serialize(&changed));
        tx
    }

    /// A payment of `value` DRK into the treasury `user_data`.
    fn payment_into_treasury(
        value: u64,
        user_data: pallas::Base,
        to: &darkfi_sdk::crypto::PublicKey,
    ) -> darkfi::tx::Transaction {
        use darkfi_money_contract::{
            client::MoneyNote,
            model::{CoinAttributes, MoneyTransferParamsV1, Output, DARK_TOKEN_ID},
            MoneyFunction,
        };
        use darkfi_sdk::crypto::{
            contract_id::MONEY_CONTRACT_ID, note::AeadEncryptedNote, BaseBlind, ScalarBlind,
        };
        use rand::rngs::OsRng;

        let note = MoneyNote {
            value,
            token_id: *DARK_TOKEN_ID,
            spend_hook: dao_exec_spend_hook(),
            user_data,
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
            user_data,
            blind: note.coin_blind,
        }
        .to_coin();
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        data.extend(darkfi_serial::serialize(&MoneyTransferParamsV1 {
            inputs: vec![],
            outputs: vec![Output {
                value_commit: pallas::Point::default(),
                token_commit: pallas::Base::from(0),
                coin,
                note: AeadEncryptedNote::encrypt(&note, to, &mut OsRng).unwrap(),
                tx_local: false,
            }],
        }));
        darkfi::tx::Transaction {
            calls: vec![darkfi_sdk::dark_tree::DarkLeaf {
                data: darkfi_sdk::ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data,
                },
                parent_index: None,
                children_indexes: vec![],
            }],
            proofs: vec![],
            signatures: vec![],
        }
    }

    /// The apps say that the treasury shows a payment once the network confirms
    /// it. It showed at once, also when the network then never took it.
    #[test]
    fn a_treasury_counts_only_what_the_chain_has() {
        let dir = std::env::temp_dir().join(format!("nh-dao-treasury-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = empty_wallet(&dir, &ex).await;
            drk.initialize_dao().await.unwrap();
            drk.money_keygen(&mut Vec::new()).await.unwrap();
            drk.set_default_address(1).await.unwrap();
            let secret = drk.default_secret().await.unwrap();
            let to = darkfi_sdk::crypto::PublicKey::from_secret(secret);
            let (dao, other) = (pallas::Base::from(7), pallas::Base::from(8));
            let total = async || {
                let tokens = confirmed_treasury(&drk, dao).await.unwrap();
                tokens.values().map(|(_, value)| *value).collect::<Vec<_>>()
            };

            let (first, second) = (
                payment_into_treasury(300, dao, &to),
                payment_into_treasury(50, dao, &to),
            );
            for (tx, height) in [
                (&first, None),
                (&second, Some(11)),
                (&payment_into_treasury(9, other, &to), Some(11)),
            ] {
                crate::sync::remember_own_outputs_from_tx(&drk, tx)
                    .await
                    .unwrap();
                let status = height.map_or("Broadcasted", |_| "Confirmed");
                drk.put_tx_history_record(tx, status, height).await.unwrap();
            }
            assert_eq!(total().await, [50]);
            drk.put_tx_history_record(&first, "Confirmed", Some(12))
                .await
                .unwrap();
            assert_eq!(total().await, [350]);

            // A pay-out takes a coin out when a block holds it, not before.
            let mut own = std::collections::BTreeMap::new();
            let mut spent = Vec::new();
            for (coin, _, _, _, _) in drk.get_coins(false).await.unwrap() {
                if coin.note.value == 300 {
                    spent.push(coin.nullifier());
                    let key = (coin.coin.to_bytes(), coin.leaf_position);
                    own.insert(coin.nullifier().to_bytes(), key);
                }
            }
            for (height, left) in [(None, 350), (Some(13), 50)] {
                drk.mark_spent_coins(None, &own, &spent, &height, "payout")
                    .await
                    .unwrap();
                assert_eq!(total().await, [left]);
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a member can do with the file of a role, and what a second file adds.
    #[test]
    fn a_member_can_do_what_the_shared_file_says() {
        use darkfi_sdk::crypto::{BaseBlind, Keypair};
        use drk::dao::DaoParams;

        let dir = std::env::temp_dir().join(format!("nh-dao-roles-{}", rand::random::<u64>()));
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let mut wallets = Vec::new();
            for name in ["owner", "member"] {
                let dir = dir.join(name);
                std::fs::create_dir_all(&dir).unwrap();
                let drk = empty_wallet(&dir, &ex).await;
                drk.initialize_dao().await.unwrap();
                wallets.push(drk);
            }
            let [owner, member] = wallets.try_into().ok().unwrap();
            let keys = [(); 6].map(|()| Keypair::random(&mut rand::rngs::OsRng));
            let [notes, proposer, proposals, votes, exec, early] = &keys;
            let params = DaoParams::new(
                100,
                100,
                200,
                100,
                51,
                *darkfi_money_contract::model::DARK_TOKEN_ID,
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
                Some(early.secret),
                early.public,
                BaseBlind::random(&mut rand::rngs::OsRng),
            );
            add_dao_keys(&owner, "club", params).await.unwrap();
            let file = async |role| {
                let toml = export_role(&owner, "club", role).await.unwrap();
                DaoParams::from_toml_str(&toml).unwrap()
            };
            let can = async |drk: &Drk| {
                let dao = list_daos(drk).await.unwrap().remove(0);
                (dao.can_propose, dao.can_vote, dao.can_exec)
            };

            add_dao_keys(&member, "club", file("voter").await)
                .await
                .unwrap();
            assert_eq!(can(&member).await, (false, true, false));
            assert_eq!(
                treasury_lines(&member, "club").await.unwrap(),
                "Waiting for the group to be confirmed on chain"
            );
            let bulla = member.get_dao_by_name("club").await.unwrap().bulla();
            let hash = darkfi_sdk::tx::TransactionHash::new([1; 32]);
            member
                .confirm_dao(&bulla, &0u64.into(), &hash, &0, &40)
                .await
                .unwrap();
            assert_eq!(
                treasury_lines(&member, "club").await.unwrap(),
                "No key to see the treasury"
            );

            // drk proposes only what the treasury holds, so a proposer reads it,
            // with the payments from before the file came.
            crate::sync::persist_scanned_height(&member, 90).unwrap();
            crate::sync::set_trial_scan_height(&member, 90).unwrap();
            add_dao_keys(&member, "club", file("proposer").await)
                .await
                .unwrap();
            assert_eq!(can(&member).await, (true, true, false));
            assert_eq!(treasury_lines(&member, "club").await.unwrap(), "0 DRK");
            assert_eq!(crate::sync::trial_scan_height(&member), Some(39));

            add_dao_keys(&owner, "club", file("voter").await)
                .await
                .unwrap();
            assert_eq!(can(&owner).await, (true, true, true));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The server may not learn from the clues which outputs are the wallet's
    /// own, so every output has one. Those of the wallet and of its DAOs are
    /// for its detection key.
    #[test]
    fn every_output_gets_a_clue_but_only_own_ones_are_detected() {
        use darkfi_sdk::crypto::{BaseBlind, Keypair};
        use drk::dao::DaoParams;

        let dir = std::env::temp_dir().join(format!("nh-dao-clue-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = empty_wallet(&dir, &ex).await;
            drk.initialize_dao().await.unwrap();
            drk.money_keygen(&mut Vec::new()).await.unwrap();
            drk.money_keygen(&mut Vec::new()).await.unwrap();
            drk.set_default_address(1).await.unwrap();
            let notes = Keypair::random(&mut rand::rngs::OsRng);
            let other = Keypair::random(&mut rand::rngs::OsRng).public;
            let token = *darkfi_money_contract::model::DARK_TOKEN_ID;
            let blind = BaseBlind::random(&mut rand::rngs::OsRng);
            let secret = Some(notes.secret);
            let params = DaoParams::new(
                1,
                1,
                1,
                100,
                51,
                token,
                secret,
                notes.public,
                None,
                other,
                None,
                other,
                None,
                other,
                None,
                other,
                None,
                other,
                blind,
            );
            add_dao_keys(&drk, "club", params).await.unwrap();

            let detection = crate::clue_keys::detection_secret(&drk).await.unwrap();
            let network = network_byte(&drk);
            let (secret, _) =
                blackhawk_unifomr::clue_keypair_from_wallet(&detection[..], network).unwrap();
            let detected = async |tx: &darkfi::tx::Transaction| {
                let clues = clues_for_other_outputs(&drk, tx, None).await.unwrap();
                assert_eq!(clues.len(), 1);
                assert_eq!(clues[0].output_index, 0);
                assert!(clues_for_other_outputs(&drk, tx, Some(0))
                    .await
                    .unwrap()
                    .is_empty());
                let clue = blackhawk_unifomr::deserialize_clue(&clues[0].omr_clue).unwrap();
                let bound = blackhawk_unifomr::CLUE_ERROR_BOUND;
                let errors = secret.decrypt_error(&clue);
                errors.iter().all(|error| error.abs() <= bound)
            };
            let pay = |to: &darkfi_sdk::crypto::PublicKey| {
                payment_into_treasury(5, pallas::Base::from(7), to)
            };
            assert!(detected(&pay(&notes.public)).await);
            for (_, address, _, _) in drk.addresses().await.unwrap() {
                assert!(detected(&pay(&address)).await);
            }
            assert!(!detected(&pay(&other)).await);

            // A note for the wallet on the coin of someone else is not its output.
            let tx = with_coin_of(pay(&notes.public), &pay(&other));
            assert!(!detected(&tx).await);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The treasury list names tokens the way a proposal can pay them.
    #[test]
    fn a_treasury_token_name_resolves_to_the_token() {
        let dir = std::env::temp_dir().join(format!("nh-dao-names-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let drk = empty_wallet(&dir, &ex).await;
            let named = generate_token(&drk, Some("VOTE")).await.unwrap();
            let nameless = generate_token(&drk, None).await.unwrap();
            let twice = generate_token(&drk, Some("ONE")).await.unwrap();
            let twice_id = drk.get_token(twice.clone()).await.unwrap();
            drk.add_alias("TWO".into(), twice_id, &mut Vec::new())
                .await
                .unwrap();
            let aliases = drk.get_aliases(None, None).await.unwrap();
            for (id, name) in [
                (&named, "VOTE"),
                (&nameless, nameless.as_str()),
                (&twice, "ONE"),
            ] {
                let token = drk.get_token(id.clone()).await.unwrap();
                let reference = token_reference(&token, &aliases);
                assert_eq!(reference, name);
                assert_eq!(drk.get_token(reference).await.unwrap(), token);
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_yes_share_is_a_whole_percent() {
        for (ratio, percent) in [(0.01, 1), (0.51, 51), (0.29, 29), (0.57, 57), (1.0, 100)] {
            assert_eq!(whole_percent(ratio), Ok(percent));
        }
        for ratio in [0.0, -0.5, 0.004, 0.665, 1.01, f64::NAN, f64::INFINITY] {
            assert!(whole_percent(ratio).is_err(), "{ratio}");
        }
    }

    #[test]
    fn a_proposal_whose_send_may_have_landed_is_kept() {
        // Possibly admitted by lightwalletd: keep the local record.
        for err in [
            "SendTransaction via lightwalletd failed (request timed out). No darkfid fallback",
            "SendTransaction via lightwalletd failed (SendTransaction RPC: status: Unavailable)",
            "SendTransaction via lightwalletd failed (connection reset by peer)",
            "Transaction was not confirmed in lightwalletd mempool (transaction not present \
             in lightwalletd mempool). Inputs stay reserved as PendingBroadcast",
        ] {
            assert!(dao_send_may_have_landed(err), "{err}");
        }
        // Refused before broadcast, or never sent: remove it.
        for err in [
            "SendTransaction via lightwalletd failed (SendTransaction pre-broadcast server busy)",
            "dao_transfer_proposal_tx: insufficient funds for fee",
        ] {
            assert!(!dao_send_may_have_landed(err), "{err}");
        }
    }

    /// lightwalletd took the transaction but answered with another hash. The
    /// inputs stay reserved, and the caller must not treat it as never sent.
    #[test]
    fn a_mismatched_send_hash_counts_as_possibly_landed() {
        let dir = std::env::temp_dir().join(format!("nh-dao-hash-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let ex = crate::try_shared_executor().unwrap();
        let (err, history) = smol::block_on(async {
            let drk = empty_wallet(&dir, &ex).await;
            let lwd = LightwalletClient::new("http://127.0.0.1:1");
            let tx = darkfi::tx::Transaction::default();
            let err = send_reserved_and_confirm(&drk, &lwd, &tx, async { Ok(vec![0u8; 32]) })
                .await
                .unwrap_err();
            let history = drk.get_txs_history().await.unwrap();
            (err, (tx.hash().to_string(), history))
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dao_send_may_have_landed(&err), "{err}");
        assert!(err.ends_with(MAY_STILL_LAND), "{err}");
        let (tx_hash, rows) = history;
        assert!(
            rows.iter()
                .any(|(h, status, _)| h == &tx_hash && status == "PendingBroadcast"),
            "expected PendingBroadcast history row for {tx_hash}, got {rows:?}"
        );
    }
}
