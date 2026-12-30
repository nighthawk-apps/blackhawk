//! Padded downloads of note commitments and nullifiers.

/// True when `height` is inside the inclusive scan window.
///
/// Padded `GetNoteCommitments` / `GetNullifiers` responses include a prefix
/// and suffix outside this window. Those heights must be dropped before
/// `tree.append` or a later cycle double-appends them.
pub fn in_scan_window(height: u32, scan_start: u32, scan_end: u32) -> bool {
    height >= scan_start && height <= scan_end
}

/// Drop commitment or nullifier rows whose height is outside
/// `[scan_start, scan_end]`.
pub fn filter_height_updates(
    updates: Vec<(u32, Vec<Vec<u8>>)>,
    scan_start: u32,
    scan_end: u32,
) -> Vec<(u32, Vec<Vec<u8>>)> {
    updates
        .into_iter()
        .filter(|(height, _)| in_scan_window(*height, scan_start, scan_end))
        .collect()
}

/// Padded note-commitment download. Heights outside `[start, end]` are dropped.
pub async fn fetch_padded_note_commitments(
    client: &crate::lightwallet_client::LightwalletClient,
    start: u32,
    end: u32,
    tip: u32,
) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
    if start > end {
        return Ok(Vec::new());
    }
    let (padded_start, padded_end) =
        crate::lightwallet_client::pad_block_range(start, end, tip.max(end));
    if padded_start > padded_end {
        return Err(format!(
            "padded note-commitment range {padded_start}..={padded_end} is empty"
        ));
    }
    let updates = client
        .get_note_commitments(padded_start, padded_end)
        .await?;
    Ok(filter_height_updates(updates, start, end))
}

/// Padded nullifier download. Heights outside `[start, end]` are dropped.
pub async fn fetch_padded_nullifiers(
    client: &crate::lightwallet_client::LightwalletClient,
    start: u32,
    end: u32,
    tip: u32,
) -> Result<Vec<(u32, Vec<Vec<u8>>)>, String> {
    if start > end {
        return Ok(Vec::new());
    }
    let (padded_start, padded_end) =
        crate::lightwallet_client::pad_block_range(start, end, tip.max(end));
    if padded_start > padded_end {
        return Err(format!(
            "padded nullifier range {padded_start}..={padded_end} is empty"
        ));
    }
    let updates = client.get_nullifiers(padded_start, padded_end).await?;
    Ok(filter_height_updates(updates, start, end))
}

/// Concurrent gRPC fetch of note commitments and nullifiers for one range.
///
/// The wire range is `pad_block_range`. Rows outside `[start, end]` are
/// removed before the caller appends them.
pub async fn fetch_commitments_and_nullifiers(
    client: &crate::lightwallet_client::LightwalletClient,
    start: u32,
    end: u32,
    tip: u32,
) -> Result<(Vec<(u32, Vec<Vec<u8>>)>, Vec<(u32, Vec<Vec<u8>>)>), String> {
    let (commitments_result, nullifiers_result) = tokio::join!(
        fetch_padded_note_commitments(client, start, end, tip),
        fetch_padded_nullifiers(client, start, end, tip),
    );
    Ok((commitments_result?, nullifiers_result?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_heights_outside_scan_window_are_dropped() {
        let (padded_start, padded_end) =
            crate::lightwallet_client::pad_block_range(42000, 42500, u32::MAX);
        assert!(padded_start < 42000);
        assert!(padded_end > 42500);
        let updates = vec![
            (padded_start, vec![vec![1]]),
            (42000, vec![vec![2]]),
            (42500, vec![vec![3]]),
            (padded_end, vec![vec![4]]),
        ];
        let kept = filter_height_updates(updates, 42000, 42500);
        let heights: Vec<u32> = kept.iter().map(|(h, _)| *h).collect();
        assert_eq!(heights, vec![42000, 42500]);
        assert!(kept.iter().all(|(h, _)| in_scan_window(*h, 42000, 42500)));
        assert!(!in_scan_window(padded_start, 42000, 42500));
    }
}
