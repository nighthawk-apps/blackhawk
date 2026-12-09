pub(super) async fn fetch_blocks_via_pir(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
    matching_heights: &[u32],
) -> Result<Vec<crate::lightwallet_client::LightCompactBlock>, String> {
    use prost::Message;

    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let window_size = (window_end - window_start + 1) as usize;
    let indices: Vec<usize> = matching_heights
        .iter()
        .map(|h| (*h - window_start) as usize)
        .collect();
    for &idx in &indices {
        if idx >= window_size {
            return Err(format!("PIR index {idx} outside window {window_size}"));
        }
    }
    let queries = pir.generate_sealpir_queries(&indices, window_size)?;
    let len_resp = client
        .fetch_pir_batch(queries.clone(), window_start, window_end, 0)
        .await?;
    let len_slots = pir.decrypt_sealpir_stripes(&len_resp, window_size)?;
    let mut len_col = vec![0u64; window_size];
    for &idx in &indices {
        len_col[idx] = len_slots.get(idx).copied().unwrap_or(0);
    }

    let mut max_need = 0usize;
    for &idx in &indices {
        if let Some(n) = crate::batch_pir::pir_payload_limb_count(len_col[idx]) {
            max_need = max_need.max(n);
        }
    }
    if max_need == 0 {
        return Err("PIR returned empty payloads for all matching heights".into());
    }
    let total_limbs = crate::batch_pir::padded_limb_count(max_need);
    let mut limb_cols = Vec::with_capacity(total_limbs);
    limb_cols.push(len_col);

    if total_limbs > 1 {
        let body_count = (total_limbs - 1) as u32;
        match client
            .fetch_pir_batch_stream(queries.clone(), window_start, window_end, 1, body_count)
            .await
        {
            Ok(chunks) => {
                if chunks.len() != body_count as usize {
                    return Err(format!(
                        "FetchPirBatchStream returned {} limbs (expected {body_count})",
                        chunks.len()
                    ));
                }
                for (expected_off, (limb_idx, payload_cts)) in chunks.into_iter().enumerate() {
                    if limb_idx != (expected_off + 1) as u32 {
                        return Err(format!(
                            "FetchPirBatchStream out-of-order limb {limb_idx} (expected {})",
                            expected_off + 1
                        ));
                    }
                    let slots = pir.decrypt_sealpir_stripes(&payload_cts, window_size)?;
                    let mut col = vec![0u64; window_size];
                    for &idx in &indices {
                        col[idx] = slots.get(idx).copied().unwrap_or(0);
                    }
                    limb_cols.push(col);
                }
            }
            Err(e) if e.contains("UNIMPLEMENTED") => {
                for limb_index in 1..total_limbs {
                    let resp = client
                        .fetch_pir_batch(
                            queries.clone(),
                            window_start,
                            window_end,
                            limb_index as u32,
                        )
                        .await?;
                    let slots = pir.decrypt_sealpir_stripes(&resp, window_size)?;
                    let mut col = vec![0u64; window_size];
                    for &idx in &indices {
                        col[idx] = slots.get(idx).copied().unwrap_or(0);
                    }
                    limb_cols.push(col);
                }
            }
            Err(e) => return Err(e),
        }
    }

    let payloads = crate::batch_pir::assemble_payloads(&indices, &limb_cols);
    let mut out = Vec::with_capacity(payloads.len());
    for (payload, &height) in payloads.iter().zip(matching_heights.iter()) {
        if payload.is_empty() {
            return Err(format!("PIR returned empty payload for height {height}"));
        }
        let pb =
            crate::lightwallet_client::lightwallet_proto::CompactBlock::decode(payload.as_slice())
                .map_err(|e| format!("PIR protobuf decode at {height}: {e}"))?;
        let block = crate::lightwallet_client::proto_compact_to_light(pb);
        if block.height != height {
            return Err(format!(
                "PIR height mismatch: expected {height}, got {}",
                block.height
            ));
        }
        out.push(block);
    }
    Ok(out)
}

/// Issue a minimal all-zero Round-2 PIR query in strict OMR mode when a window
/// has no matching heights, so lightwalletd cannot distinguish empty vs non-empty
/// match sets by RPC absence alone (best-effort within `unifomr-v2`).
pub(super) async fn fetch_dummy_pir_batch(
    client: &crate::lightwallet_client::LightwalletClient,
    wallet_secret: &[u8; 32],
    network: u8,
    window_start: u32,
    window_end: u32,
) -> Result<(), String> {
    let pir = crate::batch_pir::BatchPirClient::from_wallet(wallet_secret, network)?;
    let window_size = window_end
        .checked_sub(window_start)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| format!("invalid PIR window [{window_start}, {window_end}]"))?
        as usize;
    let queries = pir.generate_dummy_sealpir_queries(window_size)?;
    let resp = client
        .fetch_pir_batch(queries, window_start, window_end, 0)
        .await?;
    let _ = pir.decrypt_sealpir_stripes(&resp, window_size)?;
    Ok(())
}
