//! Payment notices from encrypted chats (`NHPAY1:`).
//!
//! A sender tells the recipient which payment to look for. That is a claim, so
//! a notice alone never changes a balance and never causes a request. The
//! wallet computes the coin that the notice describes and waits until its own
//! sync, which reads the same ranges with or without a notice, meets that
//! commitment in a block. [`crate::sync::apply_window`] then credits it like any
//! other payment, so the coin has a leaf position, and the nullifiers of the
//! blocks from there on mark it as spent if it is.
//!
//! A record says only that a notice came. Whether the payment is confirmed
//! follows from the wallet's coins, so a rollback or a rescan that removes the
//! coin also takes back the confirmation, and the next scan can credit it again.
//!
//! The wallet table has one row for each coin. A payment that is found twice,
//! by its clue and by its notice, is therefore counted once.

use std::collections::{HashMap, HashSet};

use blackhawk_chat_frames::{PaymentNotice as Notice, NOTICE_LEN};
use darkfi_money_contract::client::MoneyNote;
use darkfi_money_contract::model::{Coin, CoinAttributes, TokenId, DARK_TOKEN_ID};
use darkfi_sdk::crypto::{Blind, FuncId, PublicKey, SecretKey};
use darkfi_sdk::pasta::group::ff::{Field, PrimeField};
use darkfi_sdk::pasta::pallas;
use drk::Drk;

use crate::clue_keys::{index_key, store_read, store_remove, store_write};
use crate::lightwallet_client::unix_now;
use crate::sync::{payment_meta_key, trial_scan_height, unwrap_payment_meta};

const RECEIVED_TREE: &str = "chat_payment_notices";
const SENT_TREE: &str = "chat_sent_payments";

/// Notices of payments that are not on the chain, from one contact and from all.
/// A confirmed one is not counted: each of them cost its sender a network fee.
const MAX_PENDING_PER_PEER: usize = 64;
const MAX_PENDING: usize = 256;

/// How long the wallet looks for a payment. A sender repeats an undelivered
/// notice for as long.
const PENDING_SECS: u64 = 7 * 24 * 60 * 60;

/// What the wallet knows about the payment of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentNoticeStatus {
    /// This wallet made the payment, and its own history does not show it in a
    /// block yet.
    Sent,
    /// Not found in a block yet. Not part of the balance.
    Pending,
    /// Not found, but it may be in a block that this wallet read with UnifOMR
    /// before the notice came. A rescan finds it there.
    MaybeMissed,
    /// The wallet's own sync found the payment in a block.
    Verified,
    /// Not found within a week. The wallet no longer looks for it.
    Expired,
}

/// A payment notice as the apps show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentNotice {
    pub is_outgoing: bool,
    pub value_atomic: u64,
    pub token_id: String,
    pub token_label: Option<String>,
    pub recipient_address: String,
    /// The sender's claim. The wallet cannot check it.
    pub claimed_tx_hash: String,
    pub status: PaymentNoticeStatus,
    /// Block of a [`PaymentNoticeStatus::Verified`] payment.
    pub verified_height: Option<u32>,
}

/// What became of a notice that a contact sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// Remembered now, or before under the same message id. Show it.
    Show,
    /// Another message already told of this payment. Shown again, it would look
    /// like a second one.
    Duplicate,
    /// Not a payment this wallet can receive.
    Refused(&'static str),
    /// Payment notice is for another network; leave unacknowledged so it can be retried.
    WrongNetwork,
    /// No room for more unconfirmed notices. The sender tries again.
    Full,
}

/// The coin that `notice` describes: one without a spend hook, which is the
/// only kind that a wallet address can spend and that counts in its balance.
pub(crate) fn coin_of(notice: &Notice) -> Result<CoinAttributes, &'static str> {
    let blind = Option::<pallas::Base>::from(pallas::Base::from_repr(notice.coin_blind));
    Ok(CoinAttributes {
        public_key: PublicKey::from_bytes(notice.recipient).map_err(|_| "invalid recipient")?,
        value: notice.value,
        token_id: TokenId::from_bytes(notice.token_id).map_err(|_| "invalid token")?,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        blind: Blind(blind.ok_or("invalid blind")?),
    })
}

/// The notice for a payment with these attributes. `None` when an address could
/// not spend the coin, as in a deposit to a DAO treasury.
///
/// The transaction hash is filled in when the payment is broadcast.
pub(crate) fn describe(network: u8, coin: &CoinAttributes) -> Option<Notice> {
    let plain = coin.spend_hook == FuncId::none() && coin.user_data == pallas::Base::ZERO;
    (plain && coin.value > 0).then(|| Notice {
        network,
        tx_hash: [0; 32],
        hint_height: 0,
        recipient: coin.public_key.to_bytes(),
        value: coin.value,
        token_id: coin.token_id.to_bytes(),
        coin_blind: coin.blind.inner().to_repr(),
    })
}

/// A notice from a contact, as it is stored.
struct Record {
    /// The payment was in the wallet at some time. Such a record is kept, so
    /// that a rescan can credit the payment again.
    confirmed: bool,
    /// Chat key of the contact.
    peer: [u8; 32],
    message_id: [u8; 16],
    received_at: u64,
    /// Scan height when the notice came.
    scanned: u32,
    notice: Notice,
}

const RECORD_LEN: usize = 1 + 32 + 16 + 8 + 4 + NOTICE_LEN;

impl Record {
    fn to_bytes(&self) -> Vec<u8> {
        [
            &[u8::from(self.confirmed)][..],
            &self.peer,
            &self.message_id,
            &self.received_at.to_le_bytes(),
            &self.scanned.to_le_bytes(),
            &self.notice.to_bytes(),
        ]
        .concat()
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != RECORD_LEN {
            return None;
        }
        let (confirmed, rest) = raw.split_first()?;
        let (peer, rest) = rest.split_first_chunk()?;
        let (message_id, rest) = rest.split_first_chunk()?;
        let (received_at, rest) = rest.split_first_chunk()?;
        let (scanned, notice) = rest.split_first_chunk()?;
        Some(Self {
            confirmed: *confirmed != 0,
            peer: *peer,
            message_id: *message_id,
            received_at: u64::from_le_bytes(*received_at),
            scanned: u32::from_le_bytes(*scanned),
            notice: Notice::from_bytes(notice).ok()?,
        })
    }

    fn is_expired(&self, now: u64) -> bool {
        !self.confirmed && now.saturating_sub(self.received_at) >= PENDING_SECS
    }
}

fn record_index(coin: &[u8; 32]) -> Result<[u8; 32], String> {
    index_key("nighthawk chat payment notices v1", &[coin])
}

fn load_record(drk: &Drk, coin: &[u8; 32]) -> Result<Option<Record>, String> {
    store_read(drk, RECEIVED_TREE, &record_index(coin)?)?
        .map(|raw| {
            Record::from_bytes(&raw).ok_or_else(|| String::from("payment notice is malformed"))
        })
        .transpose()
}

fn save_record(drk: &Drk, coin: &[u8; 32], record: &Record) -> Result<(), String> {
    store_write(drk, RECEIVED_TREE, &record_index(coin)?, &record.to_bytes())
}

/// Every stored notice with its coin.
///
/// Without the key this is an error, because a sync that went on would pass the
/// payments. A damaged row is only left out: it must not stop the sync for good.
fn records(drk: &Drk) -> Result<Vec<([u8; 32], Record)>, String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(RECEIVED_TREE)
        .map_err(|e| format!("read payment notices: {e}"))?;
    let mut found = Vec::new();
    for row in tree.iter() {
        let (_, blob) = row.map_err(|e| format!("read payment notices: {e}"))?;
        if payment_meta_key().is_none() {
            return Err("payment metadata encryption key unavailable".into());
        }
        let record = unwrap_payment_meta(blob.as_slice())
            .ok()
            .and_then(|raw| Record::from_bytes(&raw));
        let coin = record.and_then(|record| {
            let coin = coin_of(&record.notice).ok()?.to_coin().to_bytes();
            Some((coin, record))
        });
        match coin {
            Some(row) => found.push(row),
            None => tracing::warn!(target: "wallet-sync", "unreadable payment notice left out"),
        }
    }
    Ok(found)
}

/// Height of the block in which the wallet's own sync found each of its coins.
async fn found_coins(drk: &Drk) -> Result<HashMap<[u8; 32], u32>, String> {
    let coins = drk.get_coins(true).await.map_err(|e| e.to_string())?;
    Ok(coins
        .into_iter()
        .map(|(own, height, _, _, _)| (own.coin.to_bytes(), height))
        .collect())
}

/// The secret of the wallet address `recipient`. An address that was in use
/// before the wallet was restored is taken in, as a payment to it would do.
async fn secret_of(drk: &Drk, recipient: &PublicKey) -> Result<Option<SecretKey>, String> {
    let is_recipient = |secret: &SecretKey| {
        // A zero secret has no usable public key.
        secret.inner() != pallas::Base::ZERO && PublicKey::from_secret(*secret) == *recipient
    };
    let known = drk.get_money_secrets().await.map_err(|e| e.to_string())?;
    if let Some(secret) = known.into_iter().find(is_recipient) {
        return Ok(Some(secret));
    }
    let ahead = crate::bootstrap::hd_secrets_ahead(drk).await?;
    let Some((index, secret)) = ahead.into_iter().find(|(_, secret)| is_recipient(secret)) else {
        return Ok(None);
    };
    crate::bootstrap::adopt_hd_keys_through(drk, index).await?;
    Ok(Some(secret))
}

/// Take in a notice that arrived through the Double Ratchet of `peer`. Needs the
/// wallet's write lock.
#[cfg_attr(not(feature = "darkirc"), allow(dead_code))]
pub(crate) async fn receive(
    drk: &Drk,
    peer: &[u8; 32],
    message_id: &[u8; 16],
    notice: &Notice,
    now: u64,
) -> Result<Received, String> {
    if notice.network != crate::transactions::network_byte(drk) {
        return Ok(Received::WrongNetwork);
    }
    let attributes = match coin_of(notice) {
        Ok(attributes) => attributes,
        Err(reason) => return Ok(Received::Refused(reason)),
    };
    if secret_of(drk, &attributes.public_key).await?.is_none() {
        return Ok(Received::Refused("not an address of this wallet"));
    }
    let coin = attributes.to_coin().to_bytes();
    let found = found_coins(drk).await?;
    let pending = pending_peers(drk, &found, now)?;
    if let Some(known) = load_record(drk, &coin)? {
        let same = known.peer == *peer && known.message_id == *message_id;
        return Ok(if same {
            Received::Show
        } else {
            Received::Duplicate
        });
    }
    let confirmed = found.contains_key(&coin);
    let of_peer = pending.iter().filter(|other| *other == peer).count();
    if !confirmed && (pending.len() >= MAX_PENDING || of_peer >= MAX_PENDING_PER_PEER) {
        return Ok(Received::Full);
    }
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    let record = Record {
        confirmed,
        peer: *peer,
        message_id: *message_id,
        received_at: now,
        scanned,
        notice: notice.clone(),
    };
    save_record(drk, &coin, &record)?;
    Ok(Received::Show)
}

/// Forget old notices whose payment never came. Returns the contact of each
/// notice that still waits.
#[cfg_attr(not(feature = "darkirc"), allow(dead_code))]
fn pending_peers(
    drk: &Drk,
    found: &HashMap<[u8; 32], u32>,
    now: u64,
) -> Result<Vec<[u8; 32]>, String> {
    let mut pending = Vec::new();
    for (coin, mut record) in records(drk)? {
        if !record.confirmed && found.contains_key(&coin) {
            record.confirmed = true;
            save_record(drk, &coin, &record)?;
        } else if record.is_expired(now) {
            store_remove(drk, RECEIVED_TREE, &record_index(&coin)?)?;
        } else if !record.confirmed {
            pending.push(record.peer);
        }
    }
    Ok(pending)
}

/// Coins that notices describe, with what is needed to spend them. A coin that
/// `known` holds is left out: the wallet has it already.
pub(crate) async fn expected_coins(
    drk: &Drk,
    known: &HashMap<Vec<u8>, Vec<u8>>,
) -> Result<HashMap<[u8; 32], (MoneyNote, SecretKey)>, String> {
    let mut expected = HashMap::new();
    let now = unix_now();
    for (coin, record) in records(drk)? {
        if known.contains_key(coin.as_slice()) || record.is_expired(now) {
            continue;
        }
        let attributes = coin_of(&record.notice)?;
        let Some(secret) = secret_of(drk, &attributes.public_key).await? else {
            continue;
        };
        let note = MoneyNote {
            value: attributes.value,
            token_id: attributes.token_id,
            spend_hook: attributes.spend_hook,
            user_data: attributes.user_data,
            coin_blind: attributes.blind,
            // Blinds of the output's commitments. Spending makes new ones, and
            // the coin does not cover these, so the notice leaves them out.
            value_blind: Blind(pallas::Scalar::ZERO),
            token_blind: Blind(pallas::Base::ZERO),
            memo: Vec::new(),
        };
        expected.insert(coin, (note, secret));
    }
    Ok(expected)
}

/// Remember that the sync credited `coins`.
pub(crate) fn mark_confirmed(drk: &Drk, coins: &[[u8; 32]]) -> Result<(), String> {
    for coin in coins {
        if let Some(mut record) = load_record(drk, coin)? {
            record.confirmed = true;
            save_record(drk, coin, &record)?;
        }
    }
    Ok(())
}

fn sent_index(tx_hash: &[u8; 32]) -> Result<[u8; 32], String> {
    index_key("nighthawk chat sent payments v1", &[tx_hash])
}

/// Keep the notice of a payment that is about to be broadcast.
pub(crate) fn remember_sent(drk: &Drk, notice: &Notice) -> Result<(), String> {
    store_write(
        drk,
        SENT_TREE,
        &sent_index(&notice.tx_hash)?,
        &notice.to_bytes(),
    )
}

/// The notice of a payment this wallet made.
pub(crate) fn sent(drk: &Drk, tx_hash: &[u8; 32]) -> Result<Option<Notice>, String> {
    store_read(drk, SENT_TREE, &sent_index(tx_hash)?)?
        .map(|raw| Notice::from_bytes(&raw).map_err(|e| format!("sent payment: {e}")))
        .transpose()
}

/// What the wallet knows about the payment in a frame it showed before.
pub(crate) async fn describe_frame(drk: &Drk, frame: &str) -> Result<PaymentNotice, String> {
    let notice = Notice::parse(frame).map_err(|e| format!("payment notice: {e}"))?;
    if notice.network != crate::transactions::network_byte(drk) {
        return Err("payment notice: another network".into());
    }
    let attributes = coin_of(&notice).map_err(|e| format!("payment notice: {e}"))?;
    let token_id = attributes.token_id.to_string();
    let aliases = drk
        .get_aliases_mapped_by_token()
        .await
        .map_err(|e| e.to_string())?;
    let claimed_tx_hash = darkfi_sdk::tx::TransactionHash(notice.tx_hash).to_string();
    let is_outgoing = sent(drk, &notice.tx_hash)?.as_ref() == Some(&notice);
    let (status, verified_height) = if is_outgoing {
        let height = match drk.get_tx_history_record(&claimed_tx_hash).await {
            Ok((_, status, height, _)) if status == "Confirmed" => height,
            _ => None,
        };
        let status = match height {
            Some(_) => PaymentNoticeStatus::Verified,
            None => PaymentNoticeStatus::Sent,
        };
        (status, height)
    } else {
        incoming_status(drk, &attributes.to_coin()).await?
    };
    Ok(PaymentNotice {
        is_outgoing,
        value_atomic: notice.value,
        token_label: aliases.get(&token_id).cloned(),
        token_id,
        recipient_address: crate::encode_address(drk.network, attributes.public_key),
        claimed_tx_hash,
        status,
        verified_height,
    })
}

async fn incoming_status(
    drk: &Drk,
    coin: &Coin,
) -> Result<(PaymentNoticeStatus, Option<u32>), String> {
    let coin = coin.to_bytes();
    if let Some(height) = found_coins(drk).await?.get(&coin) {
        return Ok((PaymentNoticeStatus::Verified, Some(*height)));
    }
    let Some(record) = load_record(drk, &coin)?.filter(|record| !record.is_expired(unix_now()))
    else {
        return Ok((PaymentNoticeStatus::Expired, None));
    };
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    // Trial decryption would have found it. A sender who names a wrong height
    // only changes this text.
    let passed_unseen = record.notice.hint_height < record.scanned
        && record.scanned <= scanned
        && trial_scan_height(drk).is_some_and(|tried| tried < record.scanned);
    Ok(if passed_unseen {
        (PaymentNoticeStatus::MaybeMissed, None)
    } else {
        (PaymentNoticeStatus::Pending, None)
    })
}

/// Prefix of the history id of a payment that only its notice revealed. The
/// block data names no transaction for it, and the notice's claim is unproven.
pub(crate) const NOTICE_HISTORY_PREFIX: &str = "notice:";

/// History rows for credited payments that are in none of the wallet's
/// transactions, `in_history` being the coins that are.
pub(crate) async fn history_rows(
    drk: &Drk,
    in_history: &HashSet<[u8; 32]>,
) -> Result<Vec<crate::DrkTransactionRecord>, String> {
    let stored = records(drk)?;
    if stored.is_empty() {
        return Ok(Vec::new());
    }
    let found = found_coins(drk).await?;
    let mut rows = Vec::new();
    for (coin, record) in stored {
        let Some(&height) = found.get(&coin).filter(|_| !in_history.contains(&coin)) else {
            continue;
        };
        // The history counts DRK only, like for other transactions.
        let is_drk = record.notice.token_id == DARK_TOKEN_ID.to_bytes();
        let value = if is_drk { record.notice.value } else { 0 };
        let hex: String = coin.iter().map(|b| format!("{b:02x}")).collect();
        rows.push(crate::DrkTransactionRecord {
            tx_hash: format!("{NOTICE_HISTORY_PREFIX}{hex}"),
            status: "Confirmed".into(),
            block_height: i64::from(height),
            timestamp_unix: crate::block_times::block_time(height),
            fee_atomic: 0,
            is_sent: false,
            net_value_atomic: i64::try_from(value).unwrap_or(i64::MAX),
            contract_summary: "Payment from chat".into(),
            recipient_address: None,
            sync_method: crate::SyncMethod::Unknown,
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn notice(value: u64, blind: u64) -> Notice {
        let secret = SecretKey::from(pallas::Base::from(blind | 1));
        Notice {
            network: 1,
            tx_hash: [4; 32],
            hint_height: 77,
            recipient: PublicKey::from_secret(secret).to_bytes(),
            value,
            token_id: DARK_TOKEN_ID.to_bytes(),
            coin_blind: pallas::Base::from(blind).to_repr(),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Whatever is changed in the payment of a notice, it no longer
        /// describes the coin that was paid.
        #[test]
        fn a_changed_payment_is_another_coin(
            value in 1..u64::MAX, blind: u64, at in 0..NOTICE_LEN, bit in 0..8u32,
        ) {
            let honest = notice(value, blind);
            let coin = coin_of(&honest).unwrap().to_coin();
            let mut raw = honest.to_bytes();
            raw[at] ^= 1 << bit;
            let claims_only = honest.to_bytes()[..38] != raw[..38];
            let changed = Notice::from_bytes(&raw).ok().and_then(|n| coin_of(&n).ok());
            if let Some(changed) = changed {
                prop_assert_eq!(changed.to_coin() == coin, claims_only);
                prop_assert_eq!(changed.spend_hook, FuncId::none());
                prop_assert_eq!(changed.user_data, pallas::Base::ZERO);
            }
        }
    }

    #[test]
    fn only_a_coin_that_an_address_can_spend_is_described() {
        let honest = notice(5, 6);
        let coin = coin_of(&honest).unwrap();
        let described = describe(1, &coin).unwrap();
        assert_eq!(coin_of(&described).unwrap().to_coin(), coin.to_coin());
        let mut hooked = coin.clone();
        hooked.spend_hook = FuncId::from_bytes([1; 32]).unwrap();
        assert_eq!(describe(1, &hooked), None);
        let mut with_data = coin.clone();
        with_data.user_data = pallas::Base::from(1);
        assert_eq!(describe(1, &with_data), None);
        let mut empty = coin;
        empty.value = 0;
        assert_eq!(describe(1, &empty), None);
    }
}
