//! Is the chain the wallet scanned still the chain the server follows?
//!
//! The wallet keeps the hashes of blocks it scanned ("anchors") and compares
//! them with what lightwalletd serves. Comparing only the tip misses a reorg
//! whose replacement chain is already longer, and one that happened while the
//! app was closed.

use super::*;

/// One scanned block: height and hash.
pub(super) type BlockAnchor = (u32, [u8; 32]);

const KEY_BLOCK_ANCHORS: &[u8] = b"block_anchors";

/// Bytes of one stored anchor: big-endian height, then the hash.
const ANCHOR_BYTES: usize = 4 + 32;

/// How far below the tip strict UnifOMR reads block hashes.
///
/// The range depends on the tip alone, so asking for it does not name the
/// wallet's scan cursor.
const TIP_PROBE_BLOCKS: u32 = 32;

/// Anchors saved at or below `scanned`, ascending.
pub(super) fn load_block_anchors(drk: &drk::Drk, scanned: u32) -> Vec<BlockAnchor> {
    let Ok(tree) = drk.cache.kvdb.open_tree_default(WALLET_MERKLE_META_TREE) else {
        return Vec::new();
    };
    let Ok(Some(raw)) = tree.get(KEY_BLOCK_ANCHORS) else {
        return Vec::new();
    };
    let (rows, _) = raw.as_chunks::<ANCHOR_BYTES>();
    rows.iter()
        .filter_map(|row| {
            let (height, hash) = row.split_at(4);
            let height = u32::from_be_bytes(height.try_into().ok()?);
            Some((height, hash.try_into().ok()?))
        })
        .filter(|(height, _)| *height <= scanned)
        .collect()
}

pub(super) fn save_block_anchors(drk: &drk::Drk, anchors: &[BlockAnchor]) -> Result<(), String> {
    let mut raw = Vec::with_capacity(anchors.len() * ANCHOR_BYTES);
    for (height, hash) in anchors {
        raw.extend_from_slice(&height.to_be_bytes());
        raw.extend_from_slice(hash);
    }
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(WALLET_MERKLE_META_TREE)
        .map_err(|e| format!("open merkle meta: {e}"))?;
    tree.insert(KEY_BLOCK_ANCHORS, &raw)
        .map_err(|e| format!("save block anchors: {e}"))?;
    let _ = drk.cache.kvdb.flush_default_mode();
    Ok(())
}

/// Remember the blocks of a window that was just applied to `drk`.
pub(super) fn accept_window(
    drk: &drk::Drk,
    engine: &SyncEngine,
    window: &PreparedOmrWindow,
) -> Result<(), String> {
    let in_window =
        |height| crate::sync_pipeline::in_scan_window(height, window.scan_start, window.scan_end);
    let blocks: Vec<_> = window
        .blocks
        .iter()
        .filter(|block| in_window(block.height))
        .cloned()
        .collect();
    record_window_accepted_block(engine, &blocks);
    // Strict UnifOMR downloads few blocks. The tip hash is known anyway.
    let tip = engine.snapshot();
    let newest = engine.last_accepted_block().map(|(height, _)| height);
    if tip.chain_tip == window.scan_end && newest.is_none_or(|height| height < window.scan_end) {
        engine.record_accepted_block(tip.chain_tip, &tip.chain_tip_hash);
    }
    save_block_anchors(drk, &engine.recent_accepted_blocks())
}

/// Block hashes that a padded output download names: every block in it, and
/// the parent of each.
pub(super) fn hashes_named_by(
    rows: &[crate::lightwallet_client::CompactOutputBodyDto],
) -> std::collections::BTreeMap<u32, [u8; 32]> {
    let mut named = std::collections::BTreeMap::new();
    for row in rows {
        if let (Some(parent), Ok(hash)) = (
            row.height.checked_sub(1),
            <[u8; 32]>::try_from(row.prev_hash.as_slice()),
        ) {
            named.insert(parent, hash);
        }
        if let Ok(hash) = <[u8; 32]>::try_from(row.hash.as_slice()) {
            named.insert(row.height, hash);
        }
    }
    named
}

/// Whether `named` shows another block at the height of an anchor below
/// `scan_start`.
pub(super) fn chain_was_replaced(
    anchors: &[BlockAnchor],
    named: &std::collections::BTreeMap<u32, [u8; 32]>,
    scan_start: u32,
) -> bool {
    anchors
        .iter()
        .filter(|(height, _)| *height < scan_start)
        .any(|(height, hash)| named.get(height).is_some_and(|served| served != hash))
}

/// What strict UnifOMR may ask to check the chain below its cursor. None of
/// these requests names the cursor.
pub(super) trait ChainProbe {
    async fn tip(&self) -> Result<crate::lightwallet_client::ChainTipNotice, String>;
    async fn hashes(&self, heights: &[u32]) -> Result<Vec<(u32, Vec<u8>)>, String>;
    /// Hash at a height where the server keeps a Merkle snapshot.
    async fn snapshot_hash(&self, height: u32) -> Result<Vec<u8>, String>;
}

impl ChainProbe for crate::lightwallet_client::LightwalletClient {
    async fn tip(&self) -> Result<crate::lightwallet_client::ChainTipNotice, String> {
        self.get_chain_tip().await
    }

    async fn hashes(&self, heights: &[u32]) -> Result<Vec<(u32, Vec<u8>)>, String> {
        let blocks = self.get_compact_blocks_at_heights(heights).await?;
        Ok(blocks.into_iter().map(|b| (b.height, b.hash)).collect())
    }

    async fn snapshot_hash(&self, height: u32) -> Result<Vec<u8>, String> {
        let state = self.get_authenticated_tree_state(height).await?;
        Ok(state.block_hash)
    }
}

/// Strict UnifOMR never downloads the blocks around its cursor, so its windows
/// cannot show that the chain below was replaced. Ask separately.
///
/// A wallet more than [`TIP_PROBE_BLOCKS`] behind is checked only at its last
/// snapshot height: anything closer would tell the server where it stopped.
pub(super) async fn strict_chain_was_replaced(
    probe: &impl ChainProbe,
    anchors: &[BlockAnchor],
    tip: u32,
) -> Result<bool, String> {
    let Some(&(height, hash)) = anchors.iter().rev().find(|(height, _)| *height < tip) else {
        return Ok(false);
    };
    if height.checked_add(1) == Some(tip) {
        let notice = probe.tip().await?;
        if notice.height == tip && notice.prev_hash.len() == 32 {
            return Ok(notice.prev_hash.as_slice() != hash.as_slice());
        }
    }
    if tip - height <= TIP_PROBE_BLOCKS {
        let heights: Vec<u32> = (tip.saturating_sub(TIP_PROBE_BLOCKS)..=tip).collect();
        let served = probe.hashes(&heights).await?;
        let Some((_, other)) = served.iter().find(|(served, _)| *served == height) else {
            return Err(format!(
                "lightwalletd omitted anchor height {height} from block-hash response"
            ));
        };
        return Ok(other.as_slice() != hash.as_slice());
    }
    let snapshot = anchors
        .iter()
        .rev()
        .find(|(height, _)| height % crate::lightwallet_sync::BLOCK_ANCHOR_STRIDE == 0);
    let Some(&(height, hash)) = snapshot else {
        return Ok(false);
    };
    match probe.snapshot_hash(height).await {
        Ok(served) => Ok(served.as_slice() != hash.as_slice()),
        Err(e) if is_not_retained_snapshot_err(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// After strict UnifOMR passed a snapshot height, keep that block's hash. It
/// is the only kind of height a wallet that fell far behind can check.
pub(super) async fn anchor_passed_snapshot(
    drk: &DrkPtr,
    engine: &SyncEngine,
    probe: &impl ChainProbe,
    scanned_before: u32,
    scanned: u32,
) -> Result<(), String> {
    let stride = crate::lightwallet_sync::BLOCK_ANCHOR_STRIDE;
    let height = scanned - scanned % stride;
    let known = engine
        .recent_accepted_blocks()
        .iter()
        .any(|(anchored, _)| *anchored == height);
    if height == 0 || height <= scanned_before || known {
        return Ok(());
    }
    let hash = probe.snapshot_hash(height).await?;
    let wallet = drk.write().await;
    engine.insert_accepted_block(height, &hash);
    save_block_anchors(&wallet, &engine.recent_accepted_blocks())
}

/// Whether the server has another block at the newest anchor its chain reaches.
/// Without such an anchor there is nothing to compare, so the answer is no.
pub(super) async fn newest_shared_anchor_differs<F, Fut>(
    anchors: &[BlockAnchor],
    tip: u32,
    mut served_hash: F,
) -> Result<bool, String>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    match anchors.iter().rev().find(|(height, _)| *height <= tip) {
        Some((height, hash)) => Ok(served_hash(*height).await?.as_slice() != hash.as_slice()),
        None => Ok(false),
    }
}

/// Height of the newest anchor that is still on the chain.
///
/// `fallback` is used by a wallet without anchors. When it has some and none
/// is left on the chain, the fork is older than all of them, so everything is
/// scanned again. A request that fails is an error: guessing here would roll
/// back too little and keep coins that no longer exist.
pub(super) async fn newest_anchor_on_chain<F, Fut>(
    anchors: &[BlockAnchor],
    scanned: u32,
    tip: u32,
    fallback: u32,
    mut served_hash: F,
) -> Result<u32, String>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    let mut known = anchors
        .iter()
        .rev()
        .filter(|(height, _)| *height <= scanned)
        .peekable();
    if known.peek().is_none() {
        return Ok(fallback);
    }
    for (height, hash) in known {
        if *height > tip {
            continue;
        }
        match served_hash(*height).await {
            Ok(served) if served.as_slice() == hash.as_slice() => return Ok(*height),
            Ok(_) => {}
            Err(e) if e.to_ascii_lowercase().contains("not found") => {}
            Err(e) => return Err(e),
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubProbe {
        tip_notice: crate::lightwallet_client::ChainTipNotice,
        hashes_resp: Vec<(u32, Vec<u8>)>,
    }

    impl ChainProbe for StubProbe {
        async fn tip(&self) -> Result<crate::lightwallet_client::ChainTipNotice, String> {
            Ok(self.tip_notice.clone())
        }
        async fn hashes(&self, _heights: &[u32]) -> Result<Vec<(u32, Vec<u8>)>, String> {
            Ok(self.hashes_resp.clone())
        }
        async fn snapshot_hash(&self, _height: u32) -> Result<Vec<u8>, String> {
            Err("not retained".into())
        }
    }

    #[test]
    fn strict_chain_check_errors_when_anchor_height_is_omitted_and_handles_u32_max() {
        smol::block_on(async {
            let probe = StubProbe {
                tip_notice: crate::lightwallet_client::ChainTipNotice {
                    height: 100,
                    hash: vec![1u8; 32],
                    prev_hash: vec![],
                    timestamp: 0,
                },
                hashes_resp: vec![(100, vec![1u8; 32])],
            };
            let err = strict_chain_was_replaced(&probe, &[(95, [2u8; 32])], 100)
                .await
                .unwrap_err();
            assert!(err.contains("omitted anchor height 95"), "{err}");

            let max_probe = StubProbe {
                tip_notice: crate::lightwallet_client::ChainTipNotice {
                    height: u32::MAX,
                    hash: vec![1u8; 32],
                    prev_hash: vec![2u8; 32],
                    timestamp: 0,
                },
                hashes_resp: vec![(u32::MAX - 1, vec![2u8; 32])],
            };
            assert!(
                !strict_chain_was_replaced(&max_probe, &[(u32::MAX - 1, [2u8; 32])], u32::MAX)
                    .await
                    .unwrap()
            );
        });
    }
}
