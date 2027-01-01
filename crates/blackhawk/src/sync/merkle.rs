use super::*;

/// Persist scan cursor into the wallet cache so `get_last_scanned_block` matches
/// the sync engine (S5).
pub(super) const PAYMENT_MEMOS_TREE: &str = "payment_memos";
pub(super) const PAYMENT_RECIPIENTS_TREE: &str = "payment_recipients";

/// Process-wide wrap key plus the generation that currently owns it.
///
/// `next_owner` is strictly monotonic across clears so dropping an older handle
/// after the slot was cleared and re-acquired can never collide with the new
/// handle's owner token.
pub(super) struct PaymentMetaKeySlot {
    key: Option<[u8; 32]>,
    owner: u64,
    next_owner: u64,
}

pub(super) static PAYMENT_META_KEY: LazyLock<RwLock<PaymentMetaKeySlot>> = LazyLock::new(|| {
    RwLock::new(PaymentMetaKeySlot {
        key: None,
        owner: 0,
        next_owner: 0,
    })
});

/// Next owner token. Zero means no handle owns the slot.
fn next_payment_meta_owner(current: u64) -> u64 {
    let next = current.wrapping_add(1);
    if next == 0 {
        1
    } else {
        next
    }
}

/// Install the XChaCha20-Poly1305 key used for payment memo/recipient blobs.
///
/// Returns the owner token for this install. A later handle that calls this
/// again takes ownership; dropping an older handle must not clear the newer
/// key.
pub(crate) fn set_payment_meta_key(key: [u8; 32]) -> u64 {
    use zeroize::Zeroize;
    if let Ok(mut slot) = PAYMENT_META_KEY.write() {
        if let Some(ref mut prev) = slot.key {
            prev.zeroize();
        }
        slot.key = Some(key);
        slot.next_owner = next_payment_meta_owner(slot.next_owner);
        slot.owner = slot.next_owner;
        slot.owner
    } else {
        0
    }
}

/// Reinstall a wrap key and the owner that held it before a failed open.
pub(crate) fn restore_payment_meta_key_slot(key: [u8; 32], owner: u64) {
    use zeroize::Zeroize;
    if let Ok(mut slot) = PAYMENT_META_KEY.write() {
        if let Some(ref mut prev) = slot.key {
            prev.zeroize();
        }
        slot.key = Some(key);
        slot.owner = owner;
        if owner > slot.next_owner {
            slot.next_owner = owner;
        }
    }
}

/// Tests run in one process and the key is global, so they all install this one
/// and never clear it.
#[cfg(test)]
pub(crate) const TEST_META_KEY: [u8; 32] = [0x5a; 32];

/// Scrub the payment metadata encryption key on wallet close / drop.
pub(crate) fn clear_payment_meta_key() {
    use zeroize::Zeroize;
    if let Ok(mut slot) = PAYMENT_META_KEY.write() {
        if let Some(ref mut prev) = slot.key {
            prev.zeroize();
        }
        slot.key = None;
        slot.owner = 0;
    }
}

/// Clear the wrap key only when `owner` still holds the slot.
///
/// Dropping an older [`crate::DarkfiWalletHandle`] after a newer wallet has
/// opened must leave that newer wrap key installed.
pub(crate) fn clear_payment_meta_key_if_owner(owner: u64) {
    if owner == 0 {
        return;
    }
    use zeroize::Zeroize;
    if let Ok(mut slot) = PAYMENT_META_KEY.write() {
        if slot.owner != owner {
            return;
        }
        if let Some(ref mut prev) = slot.key {
            prev.zeroize();
        }
        slot.key = None;
        slot.owner = 0;
    }
}

pub(crate) fn payment_meta_key() -> Option<[u8; 32]> {
    PAYMENT_META_KEY.read().ok().and_then(|g| g.key)
}

/// Owner token of the wrap key currently installed, or 0 when the slot is empty.
pub(crate) fn payment_meta_key_owner() -> u64 {
    PAYMENT_META_KEY.read().ok().map(|g| g.owner).unwrap_or(0)
}

pub(crate) fn wrap_payment_meta(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let key = payment_meta_key()
        .ok_or_else(|| "payment metadata encryption key unavailable".to_string())?;
    crate::block_cache::wrap_cache_blob(&key, plaintext)
}

pub(crate) fn unwrap_payment_meta(data: &[u8]) -> Result<Vec<u8>, String> {
    let key = payment_meta_key()
        .ok_or_else(|| "payment metadata encryption key unavailable".to_string())?;
    crate::block_cache::unwrap_cache_blob(&key, data)
}
/// Cache flag: Money Merkle tree includes height-0 coins after the dummy ZERO leaf.
pub(super) const WALLET_MERKLE_META_TREE: &str = "wallet_merkle_meta";
pub(super) const KEY_MERKLE_FROM_GENESIS: &[u8] = b"merkle_from_genesis";
/// Highest height passed to a full `0..=height` Money tree rebuild.
/// Checkpoint and trial sync must not set this; spend skips the rebuild only
/// when this is at least the scan cursor. Otherwise darkfid returns
/// `TransferMerkleRootNotFound` (Money Custom(5) / tx.calculate_fee -32111).
pub(super) const KEY_MERKLE_REBUILD_HEIGHT: &[u8] = b"merkle_rebuild_height";

/// True when this wallet's Money tree was built from genesis (not dummy+post-birthday).
pub fn merkle_from_genesis(drk: &drk::Drk) -> bool {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(WALLET_MERKLE_META_TREE) else {
        return false;
    };
    matches!(tree.get(KEY_MERKLE_FROM_GENESIS), Ok(Some(v)) if v.as_slice() == b"1")
}

pub(super) const KEY_MERKLE_TREE_HEIGHT: &[u8] = b"merkle_tree_height";

/// Highest block height whose note commitments are already in the Money tree.
///
/// `None` means this wallet has not recorded a tree position (older wallets,
/// or a tree that was wiped). A snapshot install and every cursor flush set it.
pub(crate) fn merkle_tree_height(drk: &drk::Drk) -> Option<u32> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .ok()?;
    let raw = tree.get(KEY_MERKLE_TREE_HEIGHT).ok()??;
    let bytes: [u8; 4] = raw.as_slice().try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

pub(crate) fn set_merkle_tree_height(drk: &drk::Drk, height: u32) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    tree.insert(KEY_MERKLE_TREE_HEIGHT, &height.to_le_bytes())
        .map_err(|e| format!("set merkle_tree_height: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

const KEY_TRIAL_SCAN_HEIGHT: &[u8] = b"trial_scan_height";

/// Highest block up to which every output was trial-decrypted.
///
/// UnifOMR moves the scan cursor past payments that carry no clue. This height
/// stays behind, so switching UnifOMR off can go back for them.
/// `None` until a sync cycle of 0.4.10 or later has run.
pub(crate) fn trial_scan_height(drk: &drk::Drk) -> Option<u32> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .ok()?;
    let raw = tree.get(KEY_TRIAL_SCAN_HEIGHT).ok()??;
    let bytes: [u8; 4] = raw.as_slice().try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

pub(crate) fn set_trial_scan_height(drk: &drk::Drk, height: u32) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    tree.insert(KEY_TRIAL_SCAN_HEIGHT, &height.to_le_bytes())
        .map_err(|e| format!("set trial_scan_height: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// Where trial decryption goes on, and whether the scan cursor had to move back
/// for it. Coins and history stay: scanning a block again only adds what is missing.
pub(super) fn resume_trial_scan(drk: &drk::Drk) -> Result<(u32, bool), String> {
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    match trial_scan_height(drk) {
        Some(height) if height < scanned => {
            remove_scanned_blocks_above(&drk.cache.scanned_blocks, height)?;
            persist_scanned_height(drk, height)?;
            Ok((height, true))
        }
        Some(_) => Ok((scanned, false)),
        None => {
            set_trial_scan_height(drk, scanned)?;
            Ok((scanned, false))
        }
    }
}

const KEY_UNIFOMR_SCAN_AGAIN: &[u8] = b"unifomr_scan_again_after";

/// Where a UnifOMR scan goes on, and whether [`rescan_from`] moved it back.
/// Trial decryption keeps its own height, which UnifOMR leaves behind for good.
pub(crate) fn resume_unifomr_scan(drk: &drk::Drk) -> Result<(u32, bool), String> {
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    let asked = tree
        .get(KEY_UNIFOMR_SCAN_AGAIN)
        .map_err(|e| format!("read unifomr_scan_again: {e}"))?
        .and_then(|raw| Some(u32::from_le_bytes(raw.as_slice().try_into().ok()?)));
    let Some(after) = asked else {
        return Ok((scanned, false));
    };
    let went_back = after < scanned;
    if went_back {
        remove_scanned_blocks_above(&drk.cache.scanned_blocks, after)?;
        persist_scanned_height(drk, after)?;
    }
    tree.remove(KEY_UNIFOMR_SCAN_AGAIN)
        .map_err(|e| format!("clear unifomr_scan_again: {e}"))?;
    Ok((after.min(scanned), went_back))
}

/// Read the outputs from `height` on once more at the next sync. The wallet got a
/// key it did not have before, so payments it passed may belong to that key.
pub(crate) fn rescan_from(drk: &drk::Drk, height: u32) -> Result<(), String> {
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    let known = trial_scan_height(drk).unwrap_or(scanned).min(scanned);
    let before = height.saturating_sub(1);
    if before < known {
        set_trial_scan_height(drk, before)?;
    }
    if before < scanned {
        let tree = drk
            .cache
            .kvdb
            .open_tree_default(WALLET_MERKLE_META_TREE)
            .map_err(|e| format!("open merkle meta: {e}"))?;
        let existing = tree
            .get(KEY_UNIFOMR_SCAN_AGAIN)
            .map_err(|e| format!("read unifomr_scan_again: {e}"))?
            .and_then(|raw| Some(u32::from_le_bytes(raw.as_slice().try_into().ok()?)));
        let target = existing.map_or(before, |prev| prev.min(before));
        tree.insert(KEY_UNIFOMR_SCAN_AGAIN, &target.to_le_bytes())
            .map_err(|e| format!("set unifomr_scan_again: {e}"))?;
    }
    Ok(())
}

const KEY_BIRTHDAY_DROPPED: &[u8] = b"birthday_dropped";

/// The birthday to scan from.
///
/// A wallet that has to read blocks below its birthday, on a chain that has
/// not reached the birthday, got it from a chain that was restarted. Skipping
/// to it would pass every payment unseen, so it is dropped for good.
pub(super) fn usable_birthday(
    drk: &drk::Drk,
    engine: &SyncEngine,
    scanned: u32,
) -> Result<u32, String> {
    let birthday = engine.birthday_height();
    if birthday == 0 {
        return Ok(0);
    }
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    if tree
        .get(KEY_BIRTHDAY_DROPPED)
        .map_err(|e| format!("read birthday_dropped: {e}"))?
        .is_some()
    {
        return Ok(0);
    }
    let tip = engine.chain_tip();
    if birthday <= tip || scanned >= tip {
        return Ok(birthday);
    }
    tree.insert(KEY_BIRTHDAY_DROPPED, &[1])
        .map_err(|e| format!("set birthday_dropped: {e}"))?;
    tracing::warn!(
        target: "wallet-sync",
        "wallet birthday {birthday} is above the chain tip {tip}; scanning from the start"
    );
    Ok(0)
}

/// First height that can hold a payment to this wallet: its birthday, or the
/// block of the oldest DAO whose treasury it can read when that is earlier.
pub(crate) async fn first_payment_height(drk: &drk::Drk, birthday: u32) -> Result<u32, String> {
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    Ok(daos
        .iter()
        .filter(|dao| dao.params.notes_secret_key.is_some())
        .filter_map(|dao| dao.mint_height)
        .chain(dao_scan_floor(drk))
        .min()
        .map_or(birthday, |height| height.min(birthday)))
}

const KEY_DAO_SCAN_FLOOR: &[u8] = b"dao_scan_floor";

/// Mint height of the oldest DAO the wallet knew when it was last reset.
fn dao_scan_floor(drk: &drk::Drk) -> Option<u32> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .ok()?;
    let raw = tree.get(KEY_DAO_SCAN_FLOOR).ok()??;
    Some(u32::from_le_bytes(raw.as_slice().try_into().ok()?))
}

/// Ensure the DAO scan floor is at or below `height` so migrations that rewind
/// past the wallet birthday are not clamped back up by `first_payment_height`.
pub(crate) fn lower_dao_scan_floor(drk: &drk::Drk, height: u32) -> Result<(), String> {
    let floor = dao_scan_floor(drk).map_or(height, |prev| prev.min(height));
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| {
            tree.insert(KEY_DAO_SCAN_FLOOR, &floor.to_le_bytes())?;
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("save dao_scan_floor: {e}"))
}

const KEY_DAO_VOTES_VERIFIED_V1: &[u8] = b"dao_votes_verified_v1";

/// True once the one-time purge of pre-0.4.13 unverified DAO votes has run.
pub(crate) fn dao_votes_verified_migrated(drk: &drk::Drk) -> Result<bool, String> {
    drk.cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| tree.contains_key(KEY_DAO_VOTES_VERIFIED_V1))
        .map_err(|e| format!("read dao_votes_verified_v1: {e}"))
}

/// Record that stored DAO votes have been migrated to verified 0.4.13+ state.
pub(crate) fn mark_dao_votes_verified_migrated(drk: &drk::Drk) -> Result<(), String> {
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| {
            tree.insert(KEY_DAO_VOTES_VERIFIED_V1, b"1")?;
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("save dao_votes_verified_v1: {e}"))
}

/// Before a reset forgets where the DAOs were minted. A member who joined late
/// has a DAO from before the wallet birthday; a scan from the birthday would
/// never confirm it again.
async fn save_dao_scan_floor(drk: &drk::Drk) -> Result<(), String> {
    let daos = drk.get_daos().await.map_err(|e| e.to_string())?;
    let heights = daos.iter().filter_map(|dao| dao.mint_height);
    let Some(floor) = heights.chain(dao_scan_floor(drk)).min() else {
        return Ok(());
    };
    drk.cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| tree.insert(KEY_DAO_SCAN_FLOOR, &floor.to_le_bytes()))
        .map_err(|e| format!("save dao_scan_floor: {e}"))?;
    Ok(())
}

const KEY_RESCAN_PENDING: &[u8] = b"rescan_pending";

/// Whether a rescan has begun to reset the wallet and did not finish.
pub(super) fn rescan_pending(drk: &drk::Drk) -> Result<bool, String> {
    drk.cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| tree.contains_key(KEY_RESCAN_PENDING))
        .map_err(|e| format!("read rescan_pending: {e}"))
}

pub(super) fn set_rescan_pending(drk: &drk::Drk, pending: bool) -> Result<(), String> {
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(WALLET_MERKLE_META_TREE)
        .and_then(|tree| {
            if pending {
                tree.insert(KEY_RESCAN_PENDING, b"1")?;
            } else {
                tree.remove(KEY_RESCAN_PENDING)?;
            }
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("save rescan_pending: {e}"))
}

/// Before UnifOMR moves the cursor of a wallet whose earlier syncs left no
/// record: nothing from the birthday on is known to be trial-decrypted.
pub(super) fn note_unifomr_scan(drk: &drk::Drk, birthday: u32) -> Result<(), String> {
    if trial_scan_height(drk).is_some() {
        return Ok(());
    }
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    set_trial_scan_height(drk, scanned.min(birthday.saturating_sub(1)))
}

pub(super) fn merkle_rebuild_height(drk: &drk::Drk) -> Option<u32> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .ok()?;
    let raw = tree.get(KEY_MERKLE_REBUILD_HEIGHT).ok()??;
    let bytes: [u8; 4] = raw.as_slice().try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn set_merkle_rebuild_height(drk: &drk::Drk, height: u32) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    tree.insert(KEY_MERKLE_REBUILD_HEIGHT, &height.to_le_bytes())
        .map_err(|e| format!("set merkle_rebuild_height: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

pub(super) fn clear_merkle_rebuild_height(drk: &drk::Drk) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    let _ = tree.remove(KEY_MERKLE_REBUILD_HEIGHT);
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

pub(crate) fn clear_merkle_tree_height(drk: &drk::Drk) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    let _ = tree.remove(KEY_MERKLE_TREE_HEIGHT);
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// Commitments still missing between an installed snapshot and note discovery.
///
/// `scan_start` is the first height note discovery will visit. The snapshot
/// already contains `tree_height`, so the suffix is `(tree_height, scan_start)`.
pub(crate) fn commitment_suffix_after_snapshot(
    tree_height: u32,
    scan_start: u32,
) -> Option<(u32, u32)> {
    if scan_start == 0 {
        return None;
    }
    let start = tree_height.saturating_add(1);
    let end = scan_start.saturating_sub(1);
    if start > end {
        None
    } else {
        Some((start, end))
    }
}

/// Leaf position stored for a coin whose real position is not known yet.
/// The next genesis rebuild rewrites it from the commitment walk.
pub(crate) fn placeholder_leaf_position() -> Result<darkfi_sdk::bridgetree::Position, String> {
    empty_money_tree()
        .mark()
        .ok_or_else(|| "placeholder merkle mark failed".to_string())
}

/// Highest height a spend-time rebuild may cover: the scan cursor, capped by the tip.
///
/// Every block root is on chain, so the scanned height is enough. Rebuilding
/// past it would mark unscanned blocks as applied and their coins would never
/// be recorded.
pub fn spendable_rebuild_height(drk: &drk::Drk, tip: u32) -> Result<u32, String> {
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    Ok(scanned.min(tip))
}

/// One unspent-nullifier lookup. Heights outside the scan window never enter the map.
pub(crate) fn nullifier_map_lookup<'a, T>(
    map: &'a std::collections::HashMap<Vec<u8>, T>,
    nullifier: &[u8],
) -> Option<&'a T> {
    map.get(nullifier)
}

pub(super) static PENDING_COIN_TX_ROLLBACK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(super) struct CoinTxRollbackGuard {
    active: bool,
}

impl CoinTxRollbackGuard {
    pub(super) fn new(active: bool) -> Self {
        Self { active }
    }

    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for CoinTxRollbackGuard {
    fn drop(&mut self) {
        if self.active {
            PENDING_COIN_TX_ROLLBACK.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

pub(super) async fn ensure_no_dangling_coin_tx(drk: &drk::Drk) {
    if PENDING_COIN_TX_ROLLBACK.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = drk.wallet.exec_sql("ROLLBACK", vec![]).await;
    }
}

pub(super) async fn commit_coin_inserts(
    drk: &drk::Drk,
    sql: &str,
    rows: &mut Vec<Vec<drk::walletdb::Value>>,
) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    ensure_no_dangling_coin_tx(drk).await;
    let began = drk.wallet.exec_sql("BEGIN IMMEDIATE", vec![]).await.is_ok();
    let mut guard = CoinTxRollbackGuard::new(began);
    for row in rows.drain(..) {
        if let Err(e) = drk.wallet.exec_sql(sql, row).await {
            if began {
                let _ = drk.wallet.exec_sql("ROLLBACK", vec![]).await;
                guard.disarm();
            }
            return Err(format!("batch coin insert: {e}"));
        }
    }
    if began {
        let res = drk
            .wallet
            .exec_sql("COMMIT", vec![])
            .await
            .map_err(|e| format!("commit coins: {e}"));
        if res.is_err() {
            let _ = drk.wallet.exec_sql("ROLLBACK", vec![]).await;
        }
        guard.disarm();
        res?;
    }
    Ok(())
}

pub(super) fn flush_tree_and_cursor(
    drk: &drk::Drk,
    tree: &darkfi_sdk::crypto::MerkleTree,
    height: u32,
) -> Result<(), String> {
    use drk::money::KVDB_MERKLE_TREES_MONEY;
    drk.cache
        .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, tree)])
        .map_err(|e| format!("Failed to persist Money Merkle tree: {e}"))?;
    persist_scanned_height(drk, height)?;
    // A window that re-walks heights the tree already holds must not lower
    // the recorded height, or the next cycle appends those leaves again.
    let applied = merkle_tree_height(drk).map_or(height, |h| h.max(height));
    set_merkle_tree_height(drk, applied)?;
    Ok(())
}

pub(crate) fn set_merkle_from_genesis(drk: &drk::Drk, complete: bool) -> Result<(), String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    if complete {
        tree.insert(KEY_MERKLE_FROM_GENESIS, b"1")
            .map_err(|e| format!("set merkle_from_genesis: {e}"))?;
    } else {
        let _ = tree.remove(KEY_MERKLE_FROM_GENESIS);
    }
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// If the Money tree is not known to include height 0, either rebuild through
/// `tip` (already caught up) or replay `0..=scan_start-1` before the scan window.
///
/// A snapshot sets `merkle_from_genesis` without covering a later birthday.
/// That gap is appended here with decryption skipped. It is not a replay from 0.
pub(super) async fn ensure_merkle_caught_up(
    drk: &DrkPtr,
    client: &crate::lightwallet_client::LightwalletClient,
    scanned: u32,
    scan_start: u32,
    tip: u32,
) -> Result<(), String> {
    let (from_genesis, tree_height) = {
        let guard = drk.read().await;
        (merkle_from_genesis(&guard), merkle_tree_height(&guard))
    };
    if from_genesis {
        if let Some(tree_height) = tree_height {
            if let Some((start, end)) = commitment_suffix_after_snapshot(tree_height, scan_start) {
                tracing::debug!(
                    target: "wallet-sync",
                    "Appending snapshot suffix {start}..={end} before note discovery at {scan_start}"
                );
                let updates = crate::sync_pipeline::fetch_padded_note_commitments(
                    client,
                    start,
                    end,
                    tip.max(end),
                )
                .await?;
                let guard = drk.write().await;
                append_commitment_suffix(&guard, &updates, start, end).await?;
                let (now, _) = guard.get_last_scanned_block().map_err(|e| e.to_string())?;
                if now < end {
                    persist_scanned_height(&guard, end)?;
                }
            }
        }
        return Ok(());
    }
    if scanned >= tip || scan_start > tip {
        if tip == 0 {
            return Ok(());
        }
        tracing::debug!(
            target: "wallet-sync",
            "Money Merkle tree is missing genesis leaves at tip {tip}; rebuilding 0..={tip}"
        );
        return rebuild_money_tree_from_ptr(drk, client, tip).await;
    }
    let Some((_, end)) = crate::birthday::pre_birthday_commitment_range(scan_start) else {
        return Ok(());
    };
    tracing::debug!(
        target: "wallet-sync",
        "Backfilling Money Merkle tree 0..={end} before scan_start {scan_start}"
    );
    rebuild_money_tree_from_ptr(drk, client, end).await
}

/// Append note commitments for `(tree_height, through]` onto an installed snapshot.
///
/// `through` is inclusive and is normally `birthday - 1`. The snapshot already
/// holds `tree_height`, so that height is not appended again. The scan cursor
/// advances to `through` when it is still behind.
pub(crate) async fn append_commitments_through(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
    tree_height: u32,
    through: u32,
) -> Result<(), String> {
    let Some((start, end)) =
        commitment_suffix_after_snapshot(tree_height, through.saturating_add(1))
    else {
        return Ok(());
    };
    let updates =
        crate::sync_pipeline::fetch_padded_note_commitments(client, start, end, end.max(start))
            .await?;
    append_commitment_suffix(drk, &updates, start, end).await?;
    let (now, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    if now < end {
        persist_scanned_height(drk, end)?;
    }
    Ok(())
}

/// Append `[start, end]` onto the tree already installed by a snapshot.
/// Decryption is intentionally skipped; note discovery begins at `scan_start`.
pub(super) async fn append_commitment_suffix(
    drk: &drk::Drk,
    updates: &[(u32, Vec<Vec<u8>>)],
    start: u32,
    end: u32,
) -> Result<(), String> {
    use std::collections::{BTreeMap, HashMap};

    use darkfi_sdk::pasta::group::ff::PrimeField;
    use darkfi_serial::serialize;
    use drk::money::{
        KVDB_MERKLE_TREES_MONEY, MONEY_COINS_COL_COIN, MONEY_COINS_COL_CREATION_HEIGHT,
        MONEY_COINS_COL_LEAF_POSITION, MONEY_COINS_TABLE,
    };

    let mut own: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    if let Ok(coins) = drk.get_coins(true).await {
        for (oc, _, _, _, _) in &coins {
            own.insert(
                oc.coin.inner().to_repr().to_vec(),
                oc.coin.to_bytes().to_vec(),
            );
        }
    }

    let mut by_h: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
    for (height, coins) in updates {
        if crate::sync_pipeline::in_scan_window(*height, start, end) {
            by_h.entry(*height).or_default().extend(coins.clone());
        }
    }
    let mut tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("Failed to load Money Merkle tree: {e}"))?;
    let floor = merkle_tree_height(drk);
    for height in start..=end {
        if let Some(floor) = floor {
            if height <= floor {
                continue;
            }
        }
        for coin_bytes in by_h.get(&height).map(|v| v.as_slice()).unwrap_or(&[]) {
            let Some(node) = merkle_node_from_coin_bytes(coin_bytes) else {
                return Err(format!(
                    "Invalid note commitment at height {height}: not a canonical pallas::Base"
                ));
            };
            if !tree.append(node) {
                return Err("Money Merkle tree append failed (capacity reached)".into());
            }
            if let Some(sql_key) = own.get(coin_bytes.as_slice()) {
                if let Some(pos) = tree.mark() {
                    let query = format!(
                        "UPDATE {} SET {} = ?1, {} = ?2 WHERE {} = ?3;",
                        *MONEY_COINS_TABLE,
                        MONEY_COINS_COL_LEAF_POSITION,
                        MONEY_COINS_COL_CREATION_HEIGHT,
                        MONEY_COINS_COL_COIN,
                    );
                    let _ = drk
                        .wallet
                        .exec_sql(
                            &query,
                            vec![
                                drk::walletdb::Value::from(serialize(&pos)),
                                drk::walletdb::Value::from(i64::from(height)),
                                drk::walletdb::Value::from(sql_key.clone()),
                            ],
                        )
                        .await;
                }
            }
        }
    }
    drk.cache
        .insert_merkle_trees(&[(KVDB_MERKLE_TREES_MONEY, &tree)])
        .map_err(|e| format!("Failed to persist Money Merkle tree: {e}"))?;
    set_merkle_tree_height(drk, end)?;
    Ok(())
}

pub(super) fn persist_received_memo_from_tx_hash(
    drk: &drk::Drk,
    tx_hash: &[u8],
    memo_bytes: &[u8],
) {
    if memo_bytes.is_empty() || tx_hash.len() != 32 {
        return;
    }
    let b58 = bs58::encode(tx_hash).into_string();
    let hex: String = tx_hash.iter().map(|b| format!("{b:02x}")).collect();
    if let Ok(tree) = drk.cache.kvdb.open_tree_default(PAYMENT_MEMOS_TREE) {
        if let Ok(stored) = wrap_payment_meta(memo_bytes) {
            let _ = tree.insert(b58.as_bytes(), stored.as_slice());
            let _ = tree.insert(hex.as_bytes(), stored.as_slice());
        }
    }
}

pub(crate) fn load_received_memo(drk: &drk::Drk, tx_hash: &str) -> Option<String> {
    let tree = drk.cache.kvdb.open_tree_default(PAYMENT_MEMOS_TREE).ok()?;
    let v = tree.get(tx_hash.as_bytes()).ok()??;
    let plain = unwrap_payment_meta(&v).ok()?;
    String::from_utf8(plain)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn persist_sent_payment_meta(
    drk: &drk::Drk,
    tx_hash: &str,
    memo: Option<&str>,
    recipient: Option<&str>,
) {
    if tx_hash.is_empty() {
        return;
    }
    if let Some(memo) = memo.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(tree) = drk.cache.kvdb.open_tree_default(PAYMENT_MEMOS_TREE) {
            if let Ok(stored) = wrap_payment_meta(memo.as_bytes()) {
                let _ = tree.insert(tx_hash.as_bytes(), stored.as_slice());
            }
        }
    }
    if let Some(recipient) = recipient.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(tree) = drk.cache.kvdb.open_tree_default(PAYMENT_RECIPIENTS_TREE) {
            if let Ok(stored) = wrap_payment_meta(recipient.as_bytes()) {
                let _ = tree.insert(tx_hash.as_bytes(), stored.as_slice());
            }
        }
    }
}

pub(crate) fn load_sent_recipient(drk: &drk::Drk, tx_hash: &str) -> Option<String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(PAYMENT_RECIPIENTS_TREE)
        .ok()?;
    let v = tree.get(tx_hash.as_bytes()).ok()??;
    let plain = unwrap_payment_meta(&v).ok()?;
    String::from_utf8(plain)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn empty_money_tree() -> darkfi_sdk::crypto::MerkleTree {
    use darkfi_sdk::crypto::{MerkleNode, MerkleTree};
    use darkfi_sdk::pasta::group::ff::Field;
    use darkfi_sdk::pasta::pallas;
    let mut tree = MerkleTree::new(u32::MAX as usize);
    assert!(
        tree.append(MerkleNode::from(pallas::Base::ZERO)),
        "an empty Money Merkle tree has room for the first leaf"
    );
    let _ = tree.mark();
    tree
}

pub(crate) fn merkle_node_from_coin_bytes(
    coin_bytes: &[u8],
) -> Option<darkfi_sdk::crypto::MerkleNode> {
    if coin_bytes.len() != 32 {
        return None;
    }
    let mut repr = [0u8; 32];
    repr.copy_from_slice(coin_bytes);
    darkfi_sdk::crypto::MerkleNode::from_bytes(repr)
}

/// Forget what the scan found and read the chain again from the start.
///
/// The transactions this wallet made stay in the history: the chain cannot tell
/// them. Without them a send that waits for a block vanishes and frees the coins
/// it spends, and a token freeze has no token.
///
/// SQLite undoes a reset that fails half way, `kvdb` cannot. The mark tells the
/// next sync to reset again; the caller removes it when the reset is complete.
pub(crate) async fn reset_for_rescan(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<u32, String> {
    let mut own = Vec::new();
    for (hash, _, _) in drk.get_txs_history().await.map_err(|e| e.to_string())? {
        let (status, height, tx) = match drk.get_tx_history_record(&hash).await {
            Ok((_, status, height, tx)) => (status, height, tx),
            Err(e @ darkfi::Error::DatabaseError(_)) => return Err(e.to_string()),
            Err(e) => {
                // Rescan is how a damaged row is repaired.
                tracing::warn!(target: "wallet-sync", "unreadable history row dropped: {e}");
                continue;
            }
        };
        // A row that the scan made up from outputs hashes to something else.
        if tx.hash().to_string() == hash {
            // Like `invalidate_transactions_above`: a send confirmed on the old
            // chain is `Reverted` until the rescanned chain confirms it again.
            let (status, height) = if height.is_some() {
                ("Reverted".to_string(), None)
            } else {
                (status, None)
            };
            own.push((tx, status, height));
        }
    }

    // The reset deletes these rows, so until all are back the app must not be
    // able to stop with only a part of the change on disk.
    ensure_no_dangling_coin_tx(drk).await;
    let sql = async |query: &str| {
        let done = drk.wallet.exec_sql(query, vec![]).await;
        done.map_err(|e| format!("rescan {query}: {e}"))
    };
    set_rescan_pending(drk, true)?;
    sql("BEGIN IMMEDIATE").await?;
    let mut guard = CoinTxRollbackGuard::new(true);
    let reset = async {
        let affected = rewind_wallet_after_reorg(drk, Some(client), 0).await?;
        for (tx, status, height) in own {
            drk.put_tx_history_record(&tx, &status, height)
                .await
                .map_err(|e| format!("keep a sent transaction: {e}"))?;
        }
        sql("COMMIT").await?;
        Ok(affected)
    };
    let affected = reset.await;
    if affected.is_err() {
        let _ = sql("ROLLBACK").await;
    }
    guard.disarm();
    affected
}

/// Rewind coins, Money Merkle tree, scan cursor, and tx history after a reorg.
///
/// Prefers `drk.reset_to_height` (inverse diffs). LWD-only wallets rebuild the
/// tree from `GetNoteCommitments` so spend proofs stay valid.
pub(crate) async fn rewind_wallet_after_reorg(
    drk: &drk::Drk,
    client: Option<&crate::lightwallet_client::LightwalletClient>,
    rollback_height: u32,
) -> Result<u32, String> {
    let coins_table = drk::money::MONEY_COINS_TABLE.as_str();
    drk.wallet
        .exec_sql(
            &format!("DELETE FROM {coins_table} WHERE creation_height > ?1"),
            vec![drk::walletdb::Value::from(i64::from(rollback_height))],
        )
        .await
        .map_err(|e| format!("Failed to delete post-reorg coins: {e}"))?;
    drk.wallet
        .exec_sql(
            &format!(
                "UPDATE {coins_table} SET is_spent = 0, spent_height = NULL, spent_tx_hash = '-' WHERE spent_height > ?1"
            ),
            vec![drk::walletdb::Value::from(i64::from(rollback_height))],
        )
        .await
        .map_err(|e| format!("Failed to un-spend post-reorg coins: {e}"))?;
    if rollback_height == 0 {
        save_dao_scan_floor(drk).await?;
        // This rewind succeeds and leaves an empty Money tree. Marks that stay
        // would pass it as complete, so they go first.
        set_merkle_from_genesis(drk, false)?;
        clear_merkle_tree_height(drk)?;
        clear_merkle_rebuild_height(drk)?;
    }
    crate::dao_compact::rewind_compact_records(drk, rollback_height).await?;

    let mut reset_out = Vec::new();
    let reset_ok = drk
        .reset_to_height(rollback_height, &mut reset_out)
        .await
        .is_ok();
    let scan_height = rollback_height;
    if !reset_ok {
        tracing::warn!(
            target: "wallet-sync",
            "reset_to_height failed (no inverse diffs); clearing Merkle/SMT state to rebuild to {rollback_height}"
        );
        let smt = drk
            .cache
            .kvdb
            .open_tree_default(drk::cache::KVDB_MONEY_SMT_TREE)
            .map_err(|e| format!("open Money SMT tree: {e}"))?;
        smt.clear()
            .map_err(|e| format!("clear Money SMT tree: {e}"))?;
        drk.reset_dao_trees(&mut reset_out)
            .map_err(|e| format!("reset DAO trees: {e}"))?;
        set_merkle_from_genesis(drk, false)?;
        clear_merkle_tree_height(drk)?;
        clear_merkle_rebuild_height(drk)?;
        let _ = client;
    }

    // get_last_scanned_block reads the highest key, so drop the stale tail first.
    remove_scanned_blocks_above(&drk.cache.scanned_blocks, scan_height)?;
    persist_scanned_height(drk, scan_height)?;
    // Block 0 is scanned again too, so an anchor there is no longer known to be
    // on the chain. Kept from a replaced chain, it would look like a reorg for ever.
    let anchors = match scan_height {
        0 => Vec::new(),
        _ => load_block_anchors(drk, scan_height),
    };
    save_block_anchors(drk, &anchors)?;
    if trial_scan_height(drk).is_some_and(|height| height > scan_height) {
        set_trial_scan_height(drk, scan_height)?;
    }
    let txs_affected =
        crate::transactions::invalidate_transactions_above(drk, rollback_height).await?;
    Ok(txs_affected)
}

pub async fn rebuild_money_tree_to_height(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
    rollback_height: u32,
) -> Result<(), String> {
    let updates = fetch_commitment_chunks(client, rollback_height).await?;
    install_prefetched_commitments(drk, updates, rollback_height).await
}

pub(super) async fn install_prefetched_commitments(
    drk: &drk::Drk,
    updates: Vec<(u32, Vec<Vec<u8>>)>,
    rollback_height: u32,
) -> Result<(), String> {
    use std::collections::HashMap;

    use darkfi_serial::serialize;
    use drk::money::{MONEY_COINS_COL_COIN, MONEY_COINS_COL_LEAF_POSITION, MONEY_COINS_TABLE};

    let coins = drk.get_coins(true).await.map_err(|e| e.to_string())?;
    let mut own: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for (oc, _, _, _, _) in &coins {
        own.insert(
            oc.coin.inner().to_repr().to_vec(),
            oc.coin.to_bytes().to_vec(),
        );
    }

    let mut by_h: std::collections::BTreeMap<u32, Vec<Vec<u8>>> = std::collections::BTreeMap::new();
    for (height, coins) in updates {
        if height <= rollback_height {
            by_h.entry(height).or_default().extend(coins);
        }
    }
    let mut tree = empty_money_tree();
    let mut seen = std::collections::HashSet::new();
    for height in 0..=rollback_height {
        for coin_bytes in by_h.get(&height).map(|v| v.as_slice()).unwrap_or(&[]) {
            if !seen.insert(coin_bytes.as_slice()) {
                return Err(format!("Duplicate note commitment at height {height}"));
            }
            let Some(node) = merkle_node_from_coin_bytes(coin_bytes) else {
                return Err(format!(
                    "Invalid note commitment at height {height}: not a canonical pallas::Base"
                ));
            };
            if !tree.append(node) {
                return Err("Money Merkle tree append failed (capacity reached)".into());
            }
            if let Some(sql_key) = own.get(coin_bytes) {
                let pos = tree
                    .mark()
                    .ok_or_else(|| "merkle mark failed".to_string())?;
                let query = format!(
                    "UPDATE {} SET {} = ?1 WHERE {} = ?2;",
                    *MONEY_COINS_TABLE, MONEY_COINS_COL_LEAF_POSITION, MONEY_COINS_COL_COIN,
                );
                drk.wallet
                    .exec_sql(
                        &query,
                        vec![
                            drk::walletdb::Value::from(serialize(&pos)),
                            drk::walletdb::Value::from(sql_key.clone()),
                        ],
                    )
                    .await
                    .map_err(|e| format!("update leaf_position: {e}"))?;
            }
        }
    }

    drk.cache
        .insert_merkle_trees(&[(drk::money::KVDB_MERKLE_TREES_MONEY, &tree)])
        .map_err(|e| format!("Failed to persist rebuilt Money Merkle tree: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    set_merkle_from_genesis(drk, true)?;
    set_merkle_tree_height(drk, rollback_height)?;
    set_merkle_rebuild_height(drk, rollback_height)?;
    Ok(())
}

pub(crate) async fn fetch_commitment_chunks(
    client: &crate::lightwallet_client::LightwalletClient,
    rollback_height: u32,
) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
    fetch_from_genesis(client, rollback_height, |start, end, tip| {
        crate::sync_pipeline::fetch_padded_note_commitments(client, start, end, tip)
    })
    .await
}

/// Every nullifier revealed in `0..=height`, by height.
pub(crate) async fn fetch_nullifier_chunks(
    client: &crate::lightwallet_client::LightwalletClient,
    height: u32,
) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
    fetch_from_genesis(client, height, |start, end, tip| {
        crate::sync_pipeline::fetch_padded_nullifiers(client, start, end, tip)
    })
    .await
}

/// Rebuild Money's nullifier tree from the first block to where the Money tree
/// stands.
///
/// A DAO proposal proves against the roots of both trees. The sync adds the
/// nullifiers of the blocks it scans, and a new wallet starts at its birthday.
/// The root of such a tree was never on chain, and darkfid refuses the
/// proposal (`Custom(5)`).
pub(crate) async fn rebuild_nullifier_tree(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<(), String> {
    let height =
        merkle_tree_height(drk).ok_or("The Money tree is not ready; wait for sync, then retry")?;
    install_nullifiers(drk, &fetch_nullifier_chunks(client, height).await?)
}

/// Replace the nullifier tree by one that holds exactly `updates`.
pub(super) fn install_nullifiers(
    drk: &drk::Drk,
    updates: &[(u32, Vec<Vec<u8>>)],
) -> Result<(), String> {
    let nullifiers = updates
        .iter()
        .flat_map(|(_, list)| list)
        .map(|bytes| {
            let bytes: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| "nullifier must be 32 bytes")?;
            darkfi_money_contract::model::Nullifier::from_bytes(bytes)
                .map_err(|e| format!("invalid nullifier: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    drk.cache
        .money_smt
        .clear()
        .map_err(|e| format!("Failed to clear the nullifier tree: {e}"))?;
    let mut tree = super::open_money_smt(drk)?;
    drk.smt_insert(&mut tree, &nullifiers)
        .map_err(|e| format!("Failed to rebuild the nullifier tree: {e}"))?;
    super::commit_money_smt(&mut tree)
}

/// Run `fetch(start, end, tip)` over `0..=height` in chunks and concatenate.
pub(crate) async fn fetch_from_genesis<T, F, Fut>(
    client: &crate::lightwallet_client::LightwalletClient,
    height: u32,
    fetch: F,
) -> Result<Vec<T>, String>
where
    F: Fn(u32, u32, u32) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, String>>,
{
    const CHUNK: u32 = 4096;
    // A bucket cut at `height` far below the chain tip is refused by
    // lightwalletd, so pad against the real tip.
    let tip = client.get_chain_tip().await?.height.max(height);
    let mut start = 0u32;
    let mut all = Vec::new();
    loop {
        let end = height.min(start.saturating_add(CHUNK - 1));
        all.extend(fetch(start, end, tip).await?);
        if end >= height {
            return Ok(all);
        }
        start = end + 1;
    }
}

/// Same replay as [`rebuild_money_tree_to_height`], but the FFI write lock is
/// taken only while the tree and leaf positions are installed.
pub(super) async fn rebuild_money_tree_from_ptr(
    drk: &DrkPtr,
    client: &crate::lightwallet_client::LightwalletClient,
    rollback_height: u32,
) -> Result<(), String> {
    let updates = fetch_commitment_chunks(client, rollback_height).await?;
    let guard = drk.write().await;
    install_prefetched_commitments(&guard, updates, rollback_height).await
}

/// True only when the Money tree was built from genesis and both the
/// rebuild height and tree height cover `scanned`.
pub(crate) fn is_money_tree_spendable(
    from_genesis: bool,
    rebuilt: Option<u32>,
    tree_height: Option<u32>,
    scanned: u32,
) -> bool {
    from_genesis
        && rebuilt.is_some_and(|h| h >= scanned)
        && tree_height.is_some_and(|h| h >= scanned)
}

/// Birthday/OMR sync only appends the scan window. Spend proofs then use a
/// Merkle root that is not on chain (`tx.calculate_fee` → -32111). Walk every
/// commitment from genesis and rewrite this wallet's leaf positions.
pub(crate) async fn ensure_spendable_money_tree(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<(), String> {
    // A tree not built from genesis has a root darkfid has never seen.
    // Tests set E2E_REBUILD_MERKLE=1 to rebuild before each spend.
    if std::env::var("E2E_REBUILD_MERKLE").ok().as_deref() == Some("1") {
        let _ = set_merkle_from_genesis(drk, false);
        let _ = clear_merkle_rebuild_height(drk);
    }
    // Incremental sync / trial sync / broadcast change notes can leave leaf
    // positions, spendable flags, or tree height behind the scan cursor.
    // Skipping the rebuild then publishes a Money root that is not on chain (`Custom(5)`).
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    if is_money_tree_spendable(
        merkle_from_genesis(drk),
        merkle_rebuild_height(drk),
        merkle_tree_height(drk),
        scanned,
    ) {
        return Ok(());
    }
    rebuild_spendable_money_tree(drk, client).await
}

fn hex_encode_root(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lightwalletd retains Money Merkle tree snapshots on every 1024-block boundary
/// (plus the current chain tip).
pub(super) const RETAINED_SNAPSHOT_STRIDE: u32 = 1024;

pub(super) fn is_not_retained_snapshot_err(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("not a retained snapshot")
        || lower.contains("failed_precondition")
        || lower.contains("failedprecondition")
}

pub(crate) fn clear_spendable_merkle_flags(drk: &drk::Drk) {
    let _ = set_merkle_from_genesis(drk, false);
    let _ = clear_merkle_rebuild_height(drk);
}

/// Locate the greatest retained 1024-block snapshot at or below `height`
/// (excluding `height` itself when `height` is already aligned and just failed).
///
/// Transport or unexpected errors return `Err` immediately and are never
/// treated as missing snapshots.
pub(super) async fn find_greatest_retained_snapshot<T, F, Fut>(
    height: u32,
    mut fetch: F,
) -> Result<Option<(u32, T)>, String>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let aligned = (height / RETAINED_SNAPSHOT_STRIDE) * RETAINED_SNAPSHOT_STRIDE;
    let Some(hi_height) = (if aligned == height {
        aligned.checked_sub(RETAINED_SNAPSHOT_STRIDE)
    } else {
        Some(aligned)
    }) else {
        return Ok(None);
    };
    let hi_k = hi_height / RETAINED_SNAPSHOT_STRIDE;

    // Fast path: most servers retain the immediately preceding 1024-block boundary.
    match fetch(hi_k * RETAINED_SNAPSHOT_STRIDE).await {
        Ok(ts) => return Ok(Some((hi_k * RETAINED_SNAPSHOT_STRIDE, ts))),
        Err(e) if is_not_retained_snapshot_err(&e) => {}
        Err(e) => return Err(e),
    }
    if hi_k == 0 {
        return Ok(None);
    }

    // Check one stride lower in case the latest boundary has not been snapshotted yet.
    let prev_k = hi_k - 1;
    match fetch(prev_k * RETAINED_SNAPSHOT_STRIDE).await {
        Ok(ts) => return Ok(Some((prev_k * RETAINED_SNAPSHOT_STRIDE, ts))),
        Err(e) if is_not_retained_snapshot_err(&e) => {}
        Err(e) => return Err(e),
    }
    if prev_k == 0 {
        return Ok(None);
    }

    // Binary search remaining 1024-block boundaries [0, prev_k - 1].
    let mut lo = 0u32;
    let mut hi = prev_k - 1;
    let mut best: Option<(u32, T)> = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let cand = mid * RETAINED_SNAPSHOT_STRIDE;
        match fetch(cand).await {
            Ok(ts) => {
                best = Some((cand, ts));
                lo = mid + 1;
            }
            Err(e) if is_not_retained_snapshot_err(&e) => {
                let Some(next_hi) = mid.checked_sub(1) else {
                    break;
                };
                hi = next_hi;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(best)
}

async fn fetch_commitment_range(
    client: &crate::lightwallet_client::LightwalletClient,
    start_height: u32,
    end_height: u32,
    tip: u32,
) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
    if start_height > end_height {
        return Ok(Vec::new());
    }
    const CHUNK: u32 = 4096;
    let pad_tip = tip.max(end_height);
    let mut start = start_height;
    let mut all = Vec::new();
    while start <= end_height {
        let chunk_end = end_height.min(start.saturating_add(CHUNK.saturating_sub(1)));
        let updates =
            crate::sync_pipeline::fetch_padded_note_commitments(client, start, chunk_end, pad_tip)
                .await?;
        all.extend(updates);
        let next = chunk_end.saturating_add(1);
        if next <= start {
            break;
        }
        start = next;
    }
    Ok(all)
}

/// One block's note commitment list: `(height, [32-byte commitment, ...])`.
pub(super) type CommitmentUpdate = (u32, Vec<Vec<u8>>);

fn append_commitments_range_to_tree(
    tree: &mut darkfi_sdk::crypto::MerkleTree,
    updates: &[CommitmentUpdate],
    start_height: u32,
    end_height: u32,
) -> Result<(), String> {
    if start_height > end_height {
        return Ok(());
    }
    let mut by_h: std::collections::BTreeMap<u32, Vec<Vec<u8>>> = std::collections::BTreeMap::new();
    for (h, coins) in updates {
        if *h >= start_height && *h <= end_height {
            by_h.entry(*h).or_default().extend(coins.clone());
        }
    }
    for h in start_height..=end_height {
        for coin_bytes in by_h.get(&h).map(|v| v.as_slice()).unwrap_or(&[]) {
            let Some(node) = merkle_node_from_coin_bytes(coin_bytes) else {
                return Err(format!(
                    "Invalid note commitment at height {h}: not a canonical pallas::Base"
                ));
            };
            if !tree.append(node) {
                return Err("Money Merkle tree append failed (capacity reached)".into());
            }
        }
    }
    Ok(())
}

pub(super) async fn verify_money_tree_root_with_fetchers<FT, FutT, FC, FutC>(
    drk: &drk::Drk,
    height: u32,
    tip: u32,
    prefetched_updates: Option<&[CommitmentUpdate]>,
    mut fetch_tree_state: FT,
    mut fetch_commitments: FC,
) -> Result<(), String>
where
    FT: FnMut(u32) -> FutT,
    FutT: std::future::Future<
        Output = Result<crate::lightwallet_client::AuthenticatedTreeState, String>,
    >,
    FC: FnMut(u32, u32) -> FutC,
    FutC: std::future::Future<Output = Result<Vec<CommitmentUpdate>, String>>,
{
    // Only skip verification when chain tip is 0.
    if tip == 0 {
        return Ok(());
    }

    let local_tree = drk
        .get_money_tree()
        .await
        .map_err(|e| format!("Failed to load rebuilt Money Merkle tree: {e}"))?;
    let Some(local_root) = local_tree.root(0) else {
        clear_spendable_merkle_flags(drk);
        return Err("Money root not on chain: local tree has no root".to_string());
    };

    let (snap_height, tree_state) = match fetch_tree_state(height).await {
        Ok(ts) => (height, ts),
        Err(e) if is_not_retained_snapshot_err(&e) => {
            match find_greatest_retained_snapshot(height, &mut fetch_tree_state).await {
                Ok(Some((snap_h, ts))) => (snap_h, ts),
                Ok(None) => {
                    // If still unavailable, verify at chain tip when scanned == tip.
                    if height == tip {
                        match fetch_tree_state(tip).await {
                            Ok(ts) => (tip, ts),
                            Err(tip_err) => {
                                clear_spendable_merkle_flags(drk);
                                return Err(format!(
                                    "Money root not on chain (GetTreeState(tip={tip}) failed: {tip_err})"
                                ));
                            }
                        }
                    } else {
                        clear_spendable_merkle_flags(drk);
                        return Err(format!(
                            "Money root not on chain (no retained snapshot at or below height {height})"
                        ));
                    }
                }
                Err(snap_err) => {
                    // Never treat transport errors as a skip.
                    clear_spendable_merkle_flags(drk);
                    return Err(format!(
                        "Money root not on chain (GetTreeState snapshot lookup failed: {snap_err})"
                    ));
                }
            }
        }
        Err(e) => {
            // Never treat transport errors as a skip.
            clear_spendable_merkle_flags(drk);
            return Err(format!(
                "Money root not on chain (GetTreeState({height}) failed: {e})"
            ));
        }
    };

    let mut server_tree: darkfi_sdk::crypto::MerkleTree =
        match darkfi_serial::deserialize_async(&tree_state.tree_data).await {
            Ok(t) => t,
            Err(e) => {
                clear_spendable_merkle_flags(drk);
                return Err(format!(
                    "Money root not on chain (decode GetTreeState({snap_height}): {e})"
                ));
            }
        };

    if snap_height < height {
        let suffix_start = snap_height.saturating_add(1);
        let fetched_suffix;
        let suffix_updates: &[CommitmentUpdate] = if let Some(updates) = prefetched_updates {
            updates
        } else {
            fetched_suffix = match fetch_commitments(suffix_start, height).await {
                Ok(u) => u,
                Err(e) => {
                    clear_spendable_merkle_flags(drk);
                    return Err(format!(
                        "Money root not on chain (GetNoteCommitments({suffix_start}..={height}) failed: {e})"
                    ));
                }
            };
            &fetched_suffix
        };
        if let Err(e) =
            append_commitments_range_to_tree(&mut server_tree, suffix_updates, suffix_start, height)
        {
            clear_spendable_merkle_flags(drk);
            return Err(format!("Money root not on chain ({e})"));
        }
    }

    let Some(server_root) = server_tree.root(0) else {
        clear_spendable_merkle_flags(drk);
        return Err(format!(
            "Money root not on chain (GetTreeState({snap_height}) tree has no root)"
        ));
    };
    if local_root != server_root {
        clear_spendable_merkle_flags(drk);
        return Err(format!(
            "Money root not on chain at height {height} (verified via snapshot {snap_height}): local={} lwd={}",
            hex_encode_root(&local_root.to_bytes()),
            hex_encode_root(&server_root.to_bytes()),
        ));
    }
    Ok(())
}

pub(crate) async fn verify_money_tree_root_with_lwd(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
    height: u32,
    tip: u32,
    prefetched_updates: Option<&[CommitmentUpdate]>,
) -> Result<(), String> {
    verify_money_tree_root_with_fetchers(
        drk,
        height,
        tip,
        prefetched_updates,
        |h| client.get_authenticated_tree_state(h),
        |start, end| fetch_commitment_range(client, start, end, tip),
    )
    .await
}

pub(crate) async fn rebuild_spendable_money_tree(
    drk: &drk::Drk,
    client: &crate::lightwallet_client::LightwalletClient,
) -> Result<(), String> {
    let info = client.get_light_info().await?;
    if info.chain_tip_height == 0 {
        return Err("LWD tip is 0".into());
    }
    let height = spendable_rebuild_height(drk, info.chain_tip_height)?;
    if height == 0 {
        return Err("Wallet has not synced yet; wait for sync before spending".into());
    }
    tracing::info!(
        target: "wallet-tx",
        "Rebuilding Money Merkle tree 0..={height} for spend proofs"
    );
    let updates = fetch_commitment_chunks(client, height).await?;
    install_prefetched_commitments(drk, updates.clone(), height).await?;
    verify_money_tree_root_with_lwd(drk, client, height, info.chain_tip_height, Some(&updates))
        .await?;
    tracing::info!(target: "wallet-tx", "Money Merkle tree rebuild complete");
    Ok(())
}

/// Remove every scanned-block record above `height` (keys are BE `u32`).
pub fn remove_scanned_blocks_above(
    tree: &kvdb_overlay::Tree,
    height: u32,
) -> Result<usize, String> {
    let Some(first) = height.checked_add(1) else {
        return Ok(0);
    };
    let keys = tree
        .range(first.to_be_bytes()..)
        .map(|r| r.map(|(k, _)| k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to scan scanned blocks: {e}"))?;
    for key in &keys {
        tree.remove(key)
            .map_err(|e| format!("Failed to remove scanned block: {e}"))?;
    }
    Ok(keys.len())
}

pub(crate) fn persist_scanned_height(drk: &drk::Drk, height: u32) -> Result<(), String> {
    use darkfi_serial::serialize;

    let value = serialize(&(String::from("-"), String::from("-")));
    drk.cache
        .scanned_blocks
        .insert(&height.to_be_bytes(), &value)
        .map_err(|e| format!("Failed to persist scanned height: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// Decrypt this wallet's own Money outputs (transfer, fee, token mint) and store them.
///
/// The outgoing UnifOMR clue covers output 0 (the payment), not change or the
/// fee note. Strict sync will not trial-decrypt those, so they have to be
/// recorded at broadcast. Leaf positions are placeholders until the commitment
/// walk rewrites them.
pub async fn remember_own_outputs_from_tx(
    drk: &drk::Drk,
    tx: &darkfi::tx::Transaction,
) -> Result<(), String> {
    let secrets = all_money_note_secrets(drk).await?;
    if secrets.is_empty() {
        return Ok(());
    }
    let (height, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;

    for output in crate::lightwallet_client::visible_money_outputs(tx).await? {
        let own = crate::note_batch::open_own_note(&secrets, &output.note, &output.coin);
        if let Some((note, secret)) = own {
            if let Err(e) = remember_own_output(drk, height, &output.coin, &note, &secret).await {
                tracing::warn!(target: "wallet-tx", "remember own output: {e}");
            }
        }
    }
    // Any coin inserted above used `placeholder_leaf_position()`; `remember_own_output`
    // cleared `merkle_from_genesis` and `merkle_rebuild_height` so the next spend
    // rebuilds from genesis and rewrites real leaf positions.
    Ok(())
}

/// Record a note we already decrypted. Leaf position is a placeholder;
/// the commitment walk rewrites it from the chain.
pub async fn remember_own_output(
    drk: &drk::Drk,
    height: u32,
    coin: &darkfi_money_contract::model::Coin,
    note: &darkfi_money_contract::client::MoneyNote,
    secret: &darkfi_sdk::crypto::SecretKey,
) -> Result<(), String> {
    use darkfi_serial::serialize;
    use drk::money::{
        MONEY_COINS_COL_COIN, MONEY_COINS_COL_COIN_BLIND, MONEY_COINS_COL_CREATION_HEIGHT,
        MONEY_COINS_COL_IS_SPENT, MONEY_COINS_COL_LEAF_POSITION, MONEY_COINS_COL_MEMO,
        MONEY_COINS_COL_SECRET, MONEY_COINS_COL_SPEND_HOOK, MONEY_COINS_COL_SPENT_HEIGHT,
        MONEY_COINS_COL_TOKEN_BLIND, MONEY_COINS_COL_TOKEN_ID, MONEY_COINS_COL_USER_DATA,
        MONEY_COINS_COL_VALUE, MONEY_COINS_COL_VALUE_BLIND, MONEY_COINS_TABLE,
    };

    let leaf_position = placeholder_leaf_position()?;
    let query = format!(
        "INSERT OR IGNORE INTO {} ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);",
        *MONEY_COINS_TABLE,
        MONEY_COINS_COL_COIN,
        MONEY_COINS_COL_VALUE,
        MONEY_COINS_COL_TOKEN_ID,
        MONEY_COINS_COL_SPEND_HOOK,
        MONEY_COINS_COL_USER_DATA,
        MONEY_COINS_COL_COIN_BLIND,
        MONEY_COINS_COL_VALUE_BLIND,
        MONEY_COINS_COL_TOKEN_BLIND,
        MONEY_COINS_COL_SECRET,
        MONEY_COINS_COL_LEAF_POSITION,
        MONEY_COINS_COL_MEMO,
        MONEY_COINS_COL_CREATION_HEIGHT,
        MONEY_COINS_COL_IS_SPENT,
        MONEY_COINS_COL_SPENT_HEIGHT,
    );
    let spent_height: Option<i64> = None;
    let params = vec![
        drk::walletdb::Value::from(coin.to_bytes().to_vec()),
        drk::walletdb::Value::from(serialize(&note.value)),
        drk::walletdb::Value::from(serialize(&note.token_id)),
        drk::walletdb::Value::from(serialize(&note.spend_hook)),
        drk::walletdb::Value::from(serialize(&note.user_data)),
        drk::walletdb::Value::from(serialize(&note.coin_blind)),
        drk::walletdb::Value::from(serialize(&note.value_blind)),
        drk::walletdb::Value::from(serialize(&note.token_blind)),
        drk::walletdb::Value::from(serialize(secret)),
        drk::walletdb::Value::from(serialize(&leaf_position)),
        drk::walletdb::Value::from(serialize(&note.memo)),
        drk::walletdb::Value::from(i64::from(height)),
        drk::walletdb::Value::from(0i64),
        drk::walletdb::Value::from(spent_height),
    ];
    drk.wallet
        .exec_sql(&query, params)
        .await
        .map_err(|e| format!("remember_own_output: {e}"))?;
    // Coin was stored with a placeholder leaf position; force the next spend
    // to rebuild the Money tree and rewrite its real leaf position.
    set_merkle_from_genesis(drk, false)?;
    clear_merkle_rebuild_height(drk)?;
    Ok(())
}
