//! Coins of a send that never reached a block.
//!
//! A broadcast marks its inputs spent before it runs, and keeps them so when
//! the answer is lost, because the transaction may still be mined. When it
//! never is, nothing else gives those coins back.

use super::*;

const KEY_RESERVATIONS: &[u8] = b"coin_reservations";

/// History status of a send that never reached a block. "Reverted" is not it:
/// a reorg gives that status to payments that the next blocks hold again.
pub(crate) const LOST_SEND: &str = "Failed";

/// Blocks after a send before the wallet asks what became of it.
const FIRST_CHECK_BLOCKS: u32 = 10;

/// Blocks for which the transaction must stay unknown to the server.
///
/// darkfid drops a transaction from its mempool as soon as a block proposal
/// holds it, and serves it again only once that block is confirmed, up to 11
/// blocks later. In between "not found" is normal for a payment that works.
const ABSENT_BLOCKS: u32 = 20;

/// What is known about one transaction that reserves coins.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reservation {
    tx_hash: String,
    /// Tip when the reservation was first seen, or the server last had the
    /// transaction.
    since: u32,
    /// Tip when the server first did not know it. 0 while it does.
    absent_since: u32,
}

fn load(drk: &drk::Drk) -> Vec<Reservation> {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(WALLET_MERKLE_META_TREE) else {
        return Vec::new();
    };
    let Ok(Some(raw)) = tree.get(KEY_RESERVATIONS) else {
        return Vec::new();
    };
    let rows: Vec<(String, u32, u32)> =
        darkfi_serial::deserialize(raw.as_slice()).unwrap_or_default();
    rows.into_iter()
        .map(|(tx_hash, since, absent_since)| Reservation {
            tx_hash,
            since,
            absent_since,
        })
        .collect()
}

fn save(drk: &drk::Drk, rows: &[Reservation]) -> Result<(), String> {
    let rows: Vec<(String, u32, u32)> = rows
        .iter()
        .map(|row| (row.tx_hash.clone(), row.since, row.absent_since))
        .collect();
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    tree.insert(KEY_RESERVATIONS, &darkfi_serial::serialize(&rows))
        .map_err(|e| format!("save coin reservations: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// Coins reserved by a send that no block has spent yet, by transaction hash.
async fn reserved_coins(
    drk: &drk::Drk,
) -> Result<std::collections::BTreeMap<String, Vec<darkfi_money_contract::model::Coin>>, String> {
    let mut by_tx: std::collections::BTreeMap<String, Vec<_>> = std::collections::BTreeMap::new();
    let coins = drk.get_coins(true).await.map_err(|e| e.to_string())?;
    for (own, _, is_spent, spent_height, tx_hash) in coins {
        if is_spent && spent_height.is_none() && !tx_hash.is_empty() && tx_hash != "-" {
            by_tx.entry(tx_hash).or_default().push(own.coin);
        }
    }
    Ok(by_tx)
}

/// Inputs of the sends that wait for a block, by nullifier: the transaction hash.
///
/// A reorg or a rescan deletes coins and the scan finds them again. The send may
/// still be in the mempool, so a coin it spends has to come back reserved.
pub(super) async fn inputs_of_pending_sends(
    drk: &drk::Drk,
    history: &[(String, String, Option<u32>)],
) -> Result<std::collections::HashMap<Vec<u8>, String>, String> {
    use darkfi_money_contract::client::money_call_nullifiers;
    use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;

    let mut inputs = std::collections::HashMap::new();
    for (tx_hash, status, height) in history {
        if height.is_some()
            || !matches!(
                status.as_str(),
                "Broadcasted" | "PendingBroadcast" | "Reverted"
            )
        {
            continue;
        }
        let (_, _, _, tx) = match drk.get_tx_history_record(tx_hash).await {
            Ok(record) => record,
            Err(e @ darkfi::Error::DatabaseError(_)) => {
                return Err(format!("read pending send {tx_hash}: {e}"));
            }
            // A damaged row. Only a rescan repairs it.
            Err(_) => continue,
        };
        for call in &tx.calls {
            if call.data.contract_id != *MONEY_CONTRACT_ID || call.data.data.is_empty() {
                continue;
            }
            for nullifier in money_call_nullifiers(&call.data).await.unwrap_or_default() {
                inputs.insert(nullifier.to_bytes().to_vec(), tx_hash.clone());
            }
        }
    }
    Ok(inputs)
}

/// Give back the coins of sends that the network does not have.
///
/// Call this only when the wallet has scanned up to `tip`: a payment that was
/// mined has marked its coins spent by then. `on_server` says whether
/// lightwalletd knows a transaction; an error leaves the coins reserved.
pub(super) async fn release_lost_sends<F, Fut>(
    drk: &DrkPtr,
    tip: u32,
    mut on_server: F,
) -> Result<usize, String>
where
    F: FnMut([u8; 32]) -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    let (reserved, known) = {
        let wallet = drk.read().await;
        (reserved_coins(&wallet).await?, load(&wallet))
    };
    let mut rows = Vec::with_capacity(reserved.len());
    let mut lost = Vec::new();
    for tx_hash in reserved.into_keys() {
        let mut row = known
            .iter()
            // A tip below the stored heights means the chain was reset.
            .find(|row| row.tx_hash == tx_hash && row.since.max(row.absent_since) <= tip)
            .cloned()
            .unwrap_or(Reservation {
                tx_hash,
                since: tip,
                absent_since: 0,
            });
        let due = match row.absent_since {
            0 => tip - row.since >= FIRST_CHECK_BLOCKS,
            absent => tip - absent >= ABSENT_BLOCKS,
        };
        if due {
            let hash = row.tx_hash.parse::<darkfi_sdk::tx::TransactionHash>();
            match hash {
                Ok(hash) => match on_server(*hash.inner()).await {
                    Ok(true) => (row.since, row.absent_since) = (tip, 0),
                    Ok(false) if row.absent_since == 0 => row.absent_since = tip,
                    Ok(false) => {
                        lost.push(row.tx_hash);
                        continue;
                    }
                    Err(e) => tracing::debug!(
                        target: "wallet-sync",
                        "pending send not checked: {}",
                        redact_sync_error(&e)
                    ),
                },
                Err(e) => tracing::warn!(target: "wallet-sync", "pending send hash: {e}"),
            }
        }
        rows.push(row);
    }
    if lost.is_empty() && rows == known {
        return Ok(0);
    }
    let wallet = drk.write().await;
    let mut released = 0;
    for tx_hash in &lost {
        released += release_send(&wallet, tx_hash).await?;
    }
    save(&wallet, &rows)?;
    Ok(released)
}

/// Undo what the wallet recorded for a transaction that is not on the chain:
/// its inputs are spendable again, and its change never existed.
async fn release_send(drk: &drk::Drk, tx_hash: &str) -> Result<usize, String> {
    // Read again under the write lock: a block may have spent them meanwhile.
    let coins = reserved_coins(drk)
        .await?
        .remove(tx_hash)
        .unwrap_or_default();
    if coins.is_empty() {
        return Ok(0);
    }
    if let Ok((_, _, _, tx)) = drk.get_tx_history_record(tx_hash).await {
        let query = format!(
            "DELETE FROM {} WHERE {} = ?1;",
            *drk::money::MONEY_COINS_TABLE,
            drk::money::MONEY_COINS_COL_COIN
        );
        for output in crate::lightwallet_client::visible_money_outputs(&tx).await? {
            let coin = drk::walletdb::Value::from(output.coin.to_bytes().to_vec());
            drk.wallet
                .exec_sql(&query, vec![coin])
                .await
                .map_err(|e| format!("remove change of a lost send: {e}"))?;
        }
        drk.put_tx_history_record(&tx, LOST_SEND, None)
            .await
            .map_err(|e| format!("mark a lost send: {e}"))?;
    }
    for coin in &coins {
        drk.unspend_coin(coin)
            .await
            .map_err(|e| format!("release a coin of a lost send: {e}"))?;
    }
    tracing::warn!(
        target: "wallet-sync",
        "a send never reached the chain; {} of its coins are spendable again",
        coins.len()
    );
    Ok(coins.len())
}
