//! What the votes on a proposal add up to, as the DAO contract counts them.

use darkfi_dao_contract::{
    model::{Dao, DaoProposalBulla, DaoVoteParams},
    DaoFunction,
};
use darkfi_money_contract::model::Nullifier;
use darkfi_sdk::crypto::{
    note::ElGamalEncryptedNote, pedersen_commitment_u64, util::fp_mod_fv, util::fp_to_u64,
    util::poseidon_hash, Blind, ScalarBlind, SecretKey, DAO_CONTRACT_ID,
};
use darkfi_sdk::pasta::pallas;
use drk::dao::{DaoRecord, VoteRecord};
use drk::money::BALANCE_BASE10_DECIMALS;
use drk::Drk;

use crate::DrkDaoTally;

/// Vote totals of one proposal, in atomic governance tokens.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Votes {
    yes: u128,
    all: u128,
}

impl Votes {
    fn count(records: &[VoteRecord]) -> Self {
        records.iter().fold(Self::default(), |sum, vote| {
            let value = u128::from(vote.all_vote_value);
            Self {
                yes: sum.yes + if vote.vote_option { value } else { 0 },
                all: sum.all + value,
            }
        })
    }

    /// `quorum <= all` and `all * quot <= yes * base`, as `exec.zk` and
    /// `early-exec.zk` constrain them.
    fn passes(self, dao: &Dao, quorum: u64) -> bool {
        let (yes, all) = (self.yes, self.all);
        if all < u128::from(quorum) {
            return false;
        }
        let quot = u128::from(dao.approval_ratio_quot);
        let base = u128::from(dao.approval_ratio_base);
        match (all.checked_mul(quot), yes.checked_mul(base)) {
            (Some(lhs), Some(rhs)) => lhs <= rhs,
            _ => mul_u128(all, quot) <= mul_u128(yes, base),
        }
    }
}

/// Exact 256-bit product `(hi, lo)` of two `u128` values, avoiding overflow and
/// dual saturation when comparing `all * quot <= yes * base`.
fn mul_u128(a: u128, b: u128) -> (u128, u128) {
    let mask = u128::from(u64::MAX);
    let (a_lo, a_hi) = (a & mask, a >> 64);
    let (b_lo, b_hi) = (b & mask, b >> 64);

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 & mask) + (p2 & mask);
    let lo = (p0 & mask) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

/// `part` of `whole` in percent, rounded down to a tenth: 66.6 % must not look
/// like the 67 % a DAO asks for.
fn percent(part: u128, whole: u128) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    (part.saturating_mul(1000) / whole) as f64 / 10.0
}

/// The amount in tokens. The sum of many votes can be larger than a `u64`.
fn tokens(value: u128) -> String {
    let scale = 10u128.pow(BALANCE_BASE10_DECIMALS as u32);
    let (whole, atoms) = (value / scale, value % scale);
    let text = format!("{whole}.{atoms:0width$}", width = BALANCE_BASE10_DECIMALS);
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// What a vote commits to on chain. The proof of the vote covers both.
pub(crate) struct VoteCommits {
    /// The weight if the vote is a yes, otherwise zero.
    pub yes: pallas::Point,
    /// The weight, summed over the inputs of the vote.
    pub all: pallas::Point,
}

pub(crate) struct OpenedVote {
    pub yes: bool,
    pub yes_blind: ScalarBlind,
    pub weight: u64,
    pub weight_blind: ScalarBlind,
}

/// Decrypt a vote and check it against its commitments.
///
/// The note is not authenticated: any key opens it to some numbers, and whoever
/// passes it on can shift them, for example turn a no into a yes.
pub(crate) fn open_vote(
    note: &ElGamalEncryptedNote<4>,
    commits: &VoteCommits,
    secret: &SecretKey,
) -> Option<OpenedVote> {
    let opened = note.decrypt_unsafe(secret).ok()?;
    let choice = fp_to_u64(opened[0]).filter(|choice| *choice <= 1)?;
    let vote = OpenedVote {
        yes: choice == 1,
        yes_blind: Blind(fp_mod_fv(opened[1])),
        weight: fp_to_u64(opened[2])?,
        weight_blind: Blind(fp_mod_fv(opened[3])),
    };
    let yes_weight = if vote.yes { vote.weight } else { 0 };
    let matches = pedersen_commitment_u64(yes_weight, vote.yes_blind) == commits.yes
        && pedersen_commitment_u64(vote.weight, vote.weight_blind) == commits.all;
    matches.then_some(vote)
}

fn tally(dao: &Dao, votes: Votes, own_vote: Option<bool>, pending: Option<bool>) -> DrkDaoTally {
    let quorum = u128::from(dao.quorum);
    DrkDaoTally {
        yes_display: tokens(votes.yes),
        no_display: tokens(votes.all - votes.yes),
        quorum_display: tokens(quorum),
        missing_display: tokens(quorum.saturating_sub(votes.all)),
        yes_percent: percent(votes.yes, votes.all),
        needed_percent: percent(
            u128::from(dao.approval_ratio_quot),
            u128::from(dao.approval_ratio_base),
        ),
        turnout_percent: percent(votes.all.min(quorum), quorum),
        passing: votes.passes(dao, dao.quorum),
        passing_early: votes.passes(dao, dao.early_exec_quorum.max(dao.quorum)),
        own_vote: own_vote.or(pending),
        own_vote_pending: own_vote.is_none() && pending.is_some(),
    }
}

/// This wallet's coins as a vote reveals them: the nullifier and the secret it
/// is derived with.
type VotingCoins = Vec<(pallas::Base, pallas::Base)>;

fn vote_nullifier(coin: &(pallas::Base, pallas::Base), proposal: &DaoProposalBulla) -> Nullifier {
    poseidon_hash([coin.0, coin.1, proposal.inner()]).into()
}

/// A vote this wallet sent that is not in a block yet.
struct SentVote {
    proposal: DaoProposalBulla,
    yes: bool,
}

/// Counts votes for one or more proposals without reading the wallet's coins
/// and history for each of them.
pub(crate) struct Tallies {
    coins: VotingCoins,
    sent: Vec<SentVote>,
}

impl Tallies {
    pub(crate) async fn load(drk: &Drk, daos: &[DaoRecord]) -> Result<Self, String> {
        let coins = drk
            .get_coins(true)
            .await
            .map_err(|e| format!("load wallet coins: {e}"))?
            .iter()
            .filter(|(coin, ..)| {
                daos.iter()
                    .any(|dao| dao.params.dao.gov_token_id == coin.note.token_id)
            })
            .map(|(coin, ..)| {
                let secret = coin.secret.inner();
                (poseidon_hash([secret, coin.coin.inner()]), secret)
            })
            .collect();
        let secrets: Vec<SecretKey> = daos
            .iter()
            .filter_map(|d| d.params.votes_secret_key)
            .collect();
        Ok(Self {
            coins,
            sent: sent_votes(drk, &secrets).await,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_coin(nullifier: pallas::Base, secret: pallas::Base) -> Self {
        Self {
            coins: vec![(nullifier, secret)],
            sent: Vec::new(),
        }
    }

    /// `None` when the wallet does not hold the key that reads this DAO's votes.
    pub(crate) async fn of(
        &self,
        drk: &Drk,
        dao: &DaoRecord,
        proposal: &DaoProposalBulla,
    ) -> Result<Option<DrkDaoTally>, String> {
        if dao.params.votes_secret_key.is_none() {
            return Ok(None);
        }
        let records = drk
            .get_dao_proposal_votes(proposal)
            .await
            .map_err(|e| format!("load votes: {e}"))?;
        let own_vote = if records.is_empty() {
            None
        } else {
            let own: Vec<Nullifier> = self
                .coins
                .iter()
                .map(|coin| vote_nullifier(coin, proposal))
                .collect();
            records
                .iter()
                .find(|vote| vote.nullifiers.iter().any(|n| own.contains(n)))
                .map(|vote| vote.vote_option)
        };
        let pending = self
            .sent
            .iter()
            .find(|vote| vote.proposal == *proposal)
            .map(|vote| vote.yes);
        Ok(Some(tally(
            &dao.params.dao,
            Votes::count(&records),
            own_vote,
            pending,
        )))
    }
}

/// Votes in transactions this wallet sent that no scanned block holds yet.
async fn sent_votes(drk: &Drk, secrets: &[SecretKey]) -> Vec<SentVote> {
    let mut votes = Vec::new();
    for (hash, status, _) in drk.get_txs_history().await.unwrap_or_default() {
        if status != "Broadcasted" {
            continue;
        }
        let Ok((_, _, _, tx)) = drk.get_tx_history_record(&hash).await else {
            continue;
        };
        votes.extend(tx.calls.iter().filter_map(|call| {
            if call.data.contract_id != *DAO_CONTRACT_ID {
                return None;
            }
            read_vote(&call.data.data, secrets)
        }));
    }
    votes
}

fn read_vote(data: &[u8], secrets: &[SecretKey]) -> Option<SentVote> {
    let (function, params) = data.split_first()?;
    if *function != DaoFunction::Vote as u8 {
        return None;
    }
    let params: DaoVoteParams = darkfi_serial::deserialize(params).ok()?;
    if params.inputs.is_empty() {
        return None;
    }
    let commits = VoteCommits {
        yes: params.yes_vote_commit,
        all: params.inputs.iter().map(|input| input.vote_commit).sum(),
    };
    let vote = secrets
        .iter()
        .find_map(|secret| open_vote(&params.note, &commits, secret))?;
    Some(SentVote {
        proposal: params.proposal_bulla,
        yes: vote.yes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_money_contract::model::DARK_TOKEN_ID;
    use darkfi_sdk::crypto::{keypair::Keypair, BaseBlind};
    use rand::rngs::OsRng;

    fn dao(quorum: u64, early: u64, percent: u64) -> Dao {
        let key = Keypair::random(&mut OsRng).public;
        Dao {
            proposer_limit: 1,
            quorum,
            early_exec_quorum: early,
            approval_ratio_base: 100,
            approval_ratio_quot: percent,
            gov_token_id: *DARK_TOKEN_ID,
            notes_public_key: key,
            proposer_public_key: key,
            proposals_public_key: key,
            votes_public_key: key,
            exec_public_key: key,
            early_exec_public_key: key,
            bulla_blind: BaseBlind::random(&mut OsRng),
        }
    }

    fn result(dao: &Dao, yes: u128, all: u128) -> DrkDaoTally {
        tally(dao, Votes { yes, all }, None, None)
    }

    #[test]
    fn a_proposal_passes_exactly_where_the_circuit_accepts_it() {
        let dao = dao(1_000, 2_000, 67);
        assert!(!result(&dao, 0, 0).passing, "no votes");
        assert!(!result(&dao, 999, 999).passing, "one token under quorum");
        assert!(result(&dao, 1_000, 1_000).passing);
        assert!(result(&dao, 670, 1_000).passing, "exactly the share");
        assert!(!result(&dao, 669, 1_000).passing);
        assert!(!result(&dao, 1_999, 1_999).passing_early);
        assert!(result(&dao, 1_340, 2_000).passing_early);
    }

    #[test]
    fn a_share_is_never_rounded_up_to_the_one_that_is_needed() {
        let dao = dao(3, 3, 67);
        let tally = result(&dao, 2, 3);
        assert_eq!(tally.yes_percent, 66.6);
        assert_eq!(tally.needed_percent, 67.0);
        assert!(!tally.passing);
    }

    #[test]
    fn missing_votes_and_turnout_stop_at_the_quorum() {
        let dao = dao(1_000_000_000, 1_000_000_000, 50);
        let few = result(&dao, 250_000_000, 250_000_000);
        assert_eq!(
            (few.missing_display.as_str(), few.turnout_percent),
            ("7.5", 25.0)
        );
        let many = result(&dao, 1_000_000_000, 4_000_000_000);
        assert_eq!(
            (many.missing_display.as_str(), many.turnout_percent),
            ("0", 100.0)
        );
        assert_eq!(many.no_display, "30");
        assert!(!many.passing, "25 % yes");
    }

    #[test]
    fn a_sent_vote_is_read_from_its_transaction() {
        use darkfi_dao_contract::model::DaoVoteParamsInput;
        use darkfi_money_contract::model::Nullifier;
        use darkfi_sdk::pasta::group::Group;
        let votes = Keypair::random(&mut OsRng);
        let proposal = DaoProposalBulla::from(pallas::Base::from(3u64));
        let option = 0u64;
        let yes_blind_fp = pallas::Base::from(5u64);
        let all_val = 40u64;
        let all_blind_fp = pallas::Base::from(6u64);
        let yes_commit = pedersen_commitment_u64(option * all_val, Blind(fp_mod_fv(yes_blind_fp)));
        let all_commit = pedersen_commitment_u64(all_val, Blind(fp_mod_fv(all_blind_fp)));
        let params = DaoVoteParams {
            token_commit: pallas::Base::from(1u64),
            proposal_bulla: proposal,
            yes_vote_commit: yes_commit,
            note: ElGamalEncryptedNote::encrypt_unsafe(
                [
                    pallas::Base::from(option),
                    yes_blind_fp,
                    pallas::Base::from(all_val),
                    all_blind_fp,
                ],
                &SecretKey::random(&mut OsRng),
                &votes.public,
            )
            .unwrap(),
            inputs: vec![DaoVoteParamsInput {
                vote_commit: all_commit,
                vote_nullifier: Nullifier::from(pallas::Base::from(9u64)),
                signature_public: votes.public,
            }],
        };
        let mut data = vec![DaoFunction::Vote as u8];
        data.extend(darkfi_serial::serialize(&params));
        let vote = read_vote(&data, &[votes.secret]).unwrap();
        assert!(vote.proposal == proposal && !vote.yes);
        assert!(read_vote(&data, &[SecretKey::random(&mut OsRng)]).is_none());

        // The note alone proves nothing: its numbers have to match the commitments.
        let mut tampered = params;
        tampered.yes_vote_commit = pallas::Point::generator();
        let mut tampered_data = vec![DaoFunction::Vote as u8];
        tampered_data.extend(darkfi_serial::serialize(&tampered));
        assert!(read_vote(&tampered_data, &[votes.secret]).is_none());

        data[0] = DaoFunction::Propose as u8;
        assert!(read_vote(&data, &[votes.secret]).is_none());
    }

    #[test]
    fn tokens_formats_u128_without_clamping() {
        assert_eq!(tokens(0), "0");
        assert_eq!(tokens(250_000_000), "2.5");
        let large = u128::from(u64::MAX) + 100_000_000;
        assert_eq!(tokens(large), "184467440738.09551615");
    }

    #[test]
    fn a_confirmed_vote_is_not_pending_any_more() {
        let dao = dao(1, 1, 50);
        let votes = Votes { yes: 1, all: 1 };
        let sent = tally(&dao, votes, None, Some(false));
        assert_eq!((sent.own_vote, sent.own_vote_pending), (Some(false), true));
        let confirmed = tally(&dao, votes, Some(true), Some(true));
        assert_eq!(
            (confirmed.own_vote, confirmed.own_vote_pending),
            (Some(true), false)
        );
    }

    #[test]
    fn passes_does_not_saturate_on_large_products() {
        let dao = dao(1, 1, 50);
        // Both `all * 50` and `yes * 100` overflow u128; saturating_mul would
        // yield `u128::MAX <= u128::MAX` and falsely pass at < 50% yes.
        let votes = Votes {
            yes: u128::MAX / 81,
            all: u128::MAX / 40,
        };
        assert!(!votes.passes(&dao, 1));
        assert!(Votes {
            yes: u128::MAX / 80 + 1,
            all: u128::MAX / 40,
        }
        .passes(&dao, 1));
    }
}
