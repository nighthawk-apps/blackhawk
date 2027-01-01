use std::sync::Arc;

use darkfi_sdk::crypto::keypair::Network;
use drk::Drk;
use smol::Executor;

use crate::birthday::{seed_birthday_scan_cursor, seed_scan_cursor};
use crate::lightwallet_client::LightwalletClient;
use crate::mnemonic::{
    derivation_seed_from_mnemonic, secret_key_from_mnemonic, secret_key_from_seed_index,
};
use crate::DrkBootstrapConfig;
use crate::DrkPtr;

pub async fn bootstrap_drk(
    config: &DrkBootstrapConfig,
    ex: &Arc<Executor<'static>>,
) -> Result<DrkPtr, String> {
    let (drk, plan, _) = open_local_drk(config, ex).await?;
    seed_from_lightwalletd(&drk, &plan).await;
    Ok(drk.into_ptr())
}

/// The lightwalletd half of bootstrap. It holds no secrets, so it can outlive
/// the zeroized config and run once the Nym or Tor route is up.
#[derive(Clone, Debug)]
pub struct LwdSeedPlan {
    birthday_height: i64,
    lightwallet_server_url: String,
    tls_pins: Vec<[u8; 32]>,
    has_darkfid: bool,
}

/// Key for what this library stores next to the wallet database: compact
/// blocks, payment memos and the UnifOMR state.
pub(crate) fn cache_key(wallet_pass: &str) -> [u8; 32] {
    blake3::derive_key("nighthawk compact-block-cache v1", wallet_pass.as_bytes())
}

/// Open the wallet and money keys without touching the network.
pub async fn open_local_drk(
    config: &DrkBootstrapConfig,
    ex: &Arc<Executor<'static>>,
) -> Result<(Drk, LwdSeedPlan, u64), String> {
    // LWD-first: do not bind a hardcoded darkfid RPC. Broadcast falls back to
    // `drk.broadcast_tx` only when `rpc_client` is Some; leaving it None makes
    // that path fail closed so we never hit the wrong network (e.g. :18345).
    let darkfid_endpoint = config
        .darkfid_rpc_url
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| url::Url::parse(s).map_err(|e| format!("darkfid_rpc_url: {e}")))
        .transpose()?;
    let has_darkfid = darkfid_endpoint.is_some();
    let tls_pins = crate::parse_tls_pins(config.lightwallet_tls_pin_sha256.as_deref())?;

    let drk = Drk::new(
        parse_network(&config.network),
        config.cache_path.clone(),
        config.wallet_db_path.clone(),
        config.wallet_pass.clone(),
        darkfid_endpoint,
        ex,
        false,
    )
    .await
    .map_err(|e| format!("Drk::new: {e}"))?;

    // Best-effort busy timeout so concurrent Turso reads/writes do not immediately
    // fail with SQLITE_BUSY under background sync.
    let _ = drk
        .wallet
        .exec_sql("PRAGMA busy_timeout = 5000", vec![])
        .await;

    drk.initialize_wallet()
        .await
        .map_err(|e| format!("initialize_wallet: {e}"))?;

    let mut output = Vec::new();
    drk.initialize_money(&mut output)
        .await
        .map_err(|e| format!("initialize_money: {e}"))?;

    drk.initialize_dao()
        .await
        .map_err(|e| format!("initialize_dao: {e}"))?;
    drk.initialize_deployooor()
        .await
        .map_err(|e| format!("initialize_deployooor: {e}"))?;

    // HD seed wrapping uses the same process-wide key as payment metadata.
    // Persist needs that key, but a failed open must not leave a live wallet
    // unable to unwrap its seed, so restore whatever key was installed before.
    let previous_meta_key = crate::sync::payment_meta_key();
    let previous_meta_owner = crate::sync::payment_meta_key_owner();
    let meta_owner = crate::sync::set_payment_meta_key(cache_key(&config.wallet_pass));

    if let Err(e) = ensure_default_money_key(&drk, &config.mnemonic, &mut output).await {
        restore_payment_meta_key(previous_meta_key, previous_meta_owner);
        return Err(e);
    }

    if config.birthday_height > 0 {
        if let Err(e) = u32::try_from(config.birthday_height)
            .map_err(|_| format!("birthday_height out of range: {}", config.birthday_height))
        {
            restore_payment_meta_key(previous_meta_key, previous_meta_owner);
            return Err(e);
        }
    }
    let plan = LwdSeedPlan {
        birthday_height: config.birthday_height,
        lightwallet_server_url: config.lightwallet_server_url.clone(),
        tls_pins,
        has_darkfid,
    };
    if let Some(mut key) = previous_meta_key {
        use zeroize::Zeroize;
        key.zeroize();
    }
    Ok((drk, plan, meta_owner))
}

/// Put back the wrap key and owner that were live before a failed wallet open.
fn restore_payment_meta_key(previous: Option<[u8; 32]>, owner: u64) {
    use zeroize::Zeroize;

    match previous {
        Some(mut key) => {
            crate::sync::restore_payment_meta_key_slot(key, owner);
            key.zeroize();
        }
        None => crate::sync::clear_payment_meta_key(),
    }
}

/// Birthday backfill, fresh-wallet tip seed, or genesis tree repair.
///
/// Every failure is non-fatal: the wallet stays usable and the sync loop
/// rebuilds what is missing.
pub async fn seed_from_lightwalletd(drk: &Drk, plan: &LwdSeedPlan) {
    let last_scanned = match drk.get_last_scanned_block() {
        Ok((height, _)) => height,
        Err(e) => {
            tracing::warn!(target: "wallet-bootstrap", "last scanned block unreadable: {e}");
            return;
        }
    };
    let has_darkfid = plan.has_darkfid;
    let client =
        LightwalletClient::from_endpoint_and_pins(&plan.lightwallet_server_url, &plan.tls_pins);

    if plan.birthday_height > 0 {
        let Ok(birthday) = u32::try_from(plan.birthday_height) else {
            return;
        };
        // Backfill genesis..birthday-1 *before* seeding the scan cursor.
        // Seeding first left a truncated tree whenever LWD was unreachable,
        // and later sync only appended birthday..tip (invalid spend roots).
        // Skip tree rewrite when the wallet already scanned past genesis and
        // recorded a genesis-complete tree (every app open used to wipe
        // post-birthday leaves).
        if last_scanned == 0 {
            match backfill_money_tree_to_birthday(drk, birthday, &client).await {
                Ok(()) => {
                    // Prefer a real block hash when darkfid is configured. Seeding
                    // with placeholder "-" makes scan_blocks treat the cursor as a
                    // reorg and fail with RowNotFound while walking missing heights.
                    let cursor = birthday.saturating_sub(1);
                    let real_hash = if cursor > 0 && has_darkfid {
                        match drk.get_block_by_height(cursor).await {
                            Ok(block) => Some(block.hash().to_string()),
                            Err(e) => {
                                tracing::warn!(
                                    target: "wallet-bootstrap",
                                    "birthday block {cursor} hash fetch failed ({e}); using placeholder"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let seeded = if let Some(ref hash) = real_hash {
                        seed_scan_cursor(drk, cursor, Some(hash.as_str()))
                    } else {
                        seed_birthday_scan_cursor(drk, birthday).await
                    };
                    if let Err(e) = seeded {
                        tracing::warn!(
                            target: "wallet-bootstrap",
                            "Birthday scan cursor seed failed: {e}"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        target: "wallet-bootstrap",
                        "Birthday tree backfill failed; leaving scan cursor at genesis \
                         so the next sync rebuilds a valid Money tree: {e}"
                    );
                }
            }
        } else if !crate::sync::merkle_from_genesis(drk) {
            tracing::warn!(
                target: "wallet-bootstrap",
                "Existing wallet at height {last_scanned} is missing genesis Merkle leaves; rebuilding"
            );
            if let Err(e) =
                crate::sync::rebuild_money_tree_to_height(drk, &client, last_scanned).await
            {
                tracing::warn!(
                    target: "wallet-bootstrap",
                    "Existing-wallet genesis Merkle rebuild failed: {e}"
                );
            }
        }
    } else if plan.birthday_height == 0 {
        // Fresh create (birthday 0): jump scan cursor to LWD tip — new wallets
        // have no history; walking genesis → tip only causes trial-decrypt /
        // connection-lost noise.
        // Non-fatal: devices often default to 127.0.0.1:9067 which is unreachable
        // until a remote LWD is configured. Sync can seed the tip later.
        if let Err(e) = seed_fresh_wallet_at_tip(drk, &client).await {
            tracing::warn!(
                target: "wallet-bootstrap",
                "Fresh-wallet tip probe skipped (wallet still opens): {e}"
            );
        }
    }
    // birthday_height < 0 (e.g. -1): unknown restore birthday — full history scan.
}

/// Seed an empty wallet at the current lightwalletd tip (create-at-tip).
///
/// Jumping the scan cursor without filling 0..=tip leaves a dummy-leaf tree.
/// Spend proofs then use a root the Money contract never stored (`Custom(5)`).
async fn seed_fresh_wallet_at_tip(drk: &Drk, client: &LightwalletClient) -> Result<(), String> {
    let (last, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    if last > 0 {
        if !crate::sync::merkle_from_genesis(drk) {
            crate::sync::rebuild_money_tree_to_height(drk, client, last).await?;
        }
        return Ok(());
    }
    // Same transport policy as sync (remote HTTPS requires pin).
    let info = client
        .get_light_info()
        .await
        .map_err(|e| format!("fresh-wallet tip probe: {e}"))?;
    if info.chain_tip_height == 0 {
        return Ok(());
    }
    let tip = info.chain_tip_height;
    // Tip checkpoint is allowed for birthday 0; otherwise replay commitments.
    if crate::checkpoint::download_and_apply_checkpoint(drk, client, 0)
        .await
        .is_err()
    {
        crate::sync::rebuild_money_tree_to_height(drk, client, tip).await?;
    }
    seed_scan_cursor(drk, tip, None)?;
    // A new wallet has no earlier payments that UnifOMR could have missed.
    crate::sync::set_trial_scan_height(drk, tip)?;
    tracing::info!(
        target: "wallet-bootstrap",
        "Fresh wallet seeded at tip {tip} with genesis-complete Money tree"
    );
    Ok(())
}

async fn ensure_default_money_key(
    drk: &Drk,
    mnemonic: &[String],
    output: &mut Vec<String>,
) -> Result<(), String> {
    let derivation_seed = zeroize::Zeroizing::new(derivation_seed_from_mnemonic(mnemonic));
    persist_hd_seed(drk, &derivation_seed).await?;
    if has_readable_default_address(drk).await? {
        restore_hd_extra_keys(drk, mnemonic, output).await?;
        return Ok(());
    }

    let secret = secret_key_from_mnemonic(mnemonic)?;
    drk.import_money_secrets(vec![secret], output)
        .await
        .map_err(|e| format!("import_money_secrets: {e}"))?;

    if let Ok(addrs) = drk.addresses().await {
        if let Some((key_id, _, _, _)) = addrs.last() {
            let idx = u16::try_from(*key_id)
                .map_err(|_| format!("set_default_address: key_id {key_id} out of u16 range"))?;
            drk.set_default_address(idx)
                .await
                .map_err(|e| format!("set_default_address: {e}"))?;
        }
    }

    restore_hd_extra_keys(drk, mnemonic, output).await?;
    Ok(())
}

/// Whether the wallet already has a readable default money address.
///
/// `Ok(false)` is only the empty-wallet case: no default-address row yet.
/// Storage, decrypt, and parse failures are returned so bootstrap does not
/// import a mnemonic key over an unreadable database.
async fn has_readable_default_address(drk: &Drk) -> Result<bool, String> {
    let row = match drk
        .wallet
        .query_single(
            &drk::money::MONEY_KEYS_TABLE,
            &[drk::money::MONEY_KEYS_COL_PUBLIC],
            vec![(
                format!(":{}", drk::money::MONEY_KEYS_COL_IS_DEFAULT),
                drk::walletdb::Value::from(1),
            )],
        )
        .await
    {
        Ok(row) => row,
        Err(drk::error::WalletDbError::RowNotFound) => return Ok(false),
        Err(e) => return Err(format!("default_address: {e}")),
    };
    let Some(drk::walletdb::Value::Blob(key_bytes)) = row.into_iter().next() else {
        return Err("default_address: public key is not a blob".into());
    };
    let _: darkfi_sdk::crypto::PublicKey = darkfi_serial::deserialize_async(&key_bytes)
        .await
        .map_err(|e| format!("default_address: {e}"))?;
    Ok(true)
}

const HD_META_TABLE: &str = "nighthawk_hd_meta";
const HD_KEY_SEED: &str = "derivation_seed";
const HD_KEY_NEXT: &str = "next_index";

async fn ensure_hd_meta_table(drk: &Drk) -> Result<(), String> {
    drk.wallet
        .exec_batch_sql(&format!(
            "CREATE TABLE IF NOT EXISTS {HD_META_TABLE} (k TEXT PRIMARY KEY, v BLOB NOT NULL);"
        ))
        .await
        .map_err(|e| format!("hd meta table: {e}"))
}

fn hd_sql_params(key: &str, value: Vec<u8>) -> Vec<drk::walletdb::Value> {
    vec![
        drk::walletdb::Value::from(key.to_string()),
        drk::walletdb::Value::from(value),
    ]
}

fn hd_lookup_params(key: &str) -> Vec<(String, drk::walletdb::Value)> {
    vec![(
        String::from(":k"),
        drk::walletdb::Value::from(key.to_string()),
    )]
}

/// Persist the HD derivation seed once, wrapped with the payment-meta key.
///
/// An existing seed is left in place when it matches this mnemonic. A mismatch
/// fails closed so a later phrase cannot replace the seed that derived this
/// wallet's extra addresses. Legacy raw 32-byte blobs are upgraded to wrapped
/// storage when the wrap key is available.
pub(crate) async fn persist_hd_seed(drk: &Drk, seed: &[u8; 32]) -> Result<(), String> {
    ensure_hd_meta_table(drk).await?;
    match read_stored_hd_seed(drk).await? {
        Some((existing, legacy)) => {
            if existing.as_slice() != seed.as_slice() {
                return Err("hd seed: stored seed does not match this mnemonic".into());
            }
            if legacy {
                write_wrapped_hd_seed(drk, seed).await?;
            }
        }
        None => write_wrapped_hd_seed(drk, seed).await?,
    }
    if load_hd_next_index(drk).await? == 0 {
        persist_hd_next_index(drk, 1).await?;
    }
    Ok(())
}

/// Write `seed` as a `wrap_payment_meta` blob. Fails closed without a wrap key.
async fn write_wrapped_hd_seed(drk: &Drk, seed: &[u8; 32]) -> Result<(), String> {
    let wrapped =
        crate::sync::wrap_payment_meta(seed).map_err(|e| format!("persist hd seed: {e}"))?;
    let query = format!("INSERT OR REPLACE INTO {HD_META_TABLE} (k, v) VALUES (?1, ?2);");
    drk.wallet
        .exec_sql(&query, hd_sql_params(HD_KEY_SEED, wrapped))
        .await
        .map_err(|e| format!("persist hd seed: {e}"))
}

/// Decode a stored HD seed: legacy raw 32 bytes, or a wrapped blob.
fn decode_stored_hd_seed(bytes: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use zeroize::Zeroize;

    if bytes.len() == 32 {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(bytes);
        return Ok(seed);
    }
    let mut plain = crate::sync::unwrap_payment_meta(bytes).map_err(|e| format!("hd seed: {e}"))?;
    if plain.len() != 32 {
        plain.zeroize();
        return Err("hd seed: unwrapped value is not 32 bytes".into());
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plain);
    plain.zeroize();
    Ok(seed)
}

/// Read one HD metadata blob. `Ok(None)` only when that row is absent.
///
/// `WalletDbError::RowNotFound` is the missing-row case. Any other database
/// error is returned so a failed read is not treated as empty HD state.
async fn load_hd_blob(drk: &Drk, key: &str) -> Result<Option<Vec<u8>>, String> {
    ensure_hd_meta_table(drk).await?;
    match drk
        .wallet
        .query_single(HD_META_TABLE, &["v"], hd_lookup_params(key))
        .await
    {
        Ok(row) => match row.into_iter().next() {
            Some(drk::walletdb::Value::Blob(bytes)) => Ok(Some(bytes)),
            _ => Err(format!("hd meta {key}: stored value is not a blob")),
        },
        Err(drk::error::WalletDbError::RowNotFound) => Ok(None),
        Err(e) => Err(format!("hd meta {key}: {e}")),
    }
}

/// Decode the stored HD seed without rewriting it. The second value is true
/// when the row is a legacy raw 32-byte blob.
async fn read_stored_hd_seed(
    drk: &Drk,
) -> Result<Option<(zeroize::Zeroizing<[u8; 32]>, bool)>, String> {
    use zeroize::Zeroize;

    let Some(mut bytes) = load_hd_blob(drk, HD_KEY_SEED).await? else {
        return Ok(None);
    };
    let legacy = bytes.len() == 32;
    let decoded = decode_stored_hd_seed(&bytes);
    bytes.zeroize();
    Ok(Some((decoded?, legacy)))
}

async fn load_hd_seed(drk: &Drk) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, String> {
    let Some((seed, legacy)) = read_stored_hd_seed(drk).await? else {
        return Ok(None);
    };
    // Upgrade a legacy raw blob on read when the wrap key is already installed.
    if legacy && crate::sync::payment_meta_key().is_some() {
        write_wrapped_hd_seed(drk, &seed).await?;
    }
    Ok(Some(seed))
}

async fn persist_hd_next_index(drk: &Drk, next: u32) -> Result<(), String> {
    ensure_hd_meta_table(drk).await?;
    let query = format!("INSERT OR REPLACE INTO {HD_META_TABLE} (k, v) VALUES (?1, ?2);");
    drk.wallet
        .exec_sql(
            &query,
            hd_sql_params(HD_KEY_NEXT, next.to_le_bytes().to_vec()),
        )
        .await
        .map_err(|e| format!("persist hd next_index: {e}"))
}

async fn load_hd_next_index(drk: &Drk) -> Result<u32, String> {
    let Some(bytes) = load_hd_blob(drk, HD_KEY_NEXT).await? else {
        return Ok(1);
    };
    let Ok(raw) = <[u8; 4]>::try_from(bytes.as_slice()) else {
        return Err("hd next_index: stored value is not 4 bytes".into());
    };
    Ok(u32::from_le_bytes(raw))
}

async fn restore_hd_extra_keys(
    drk: &Drk,
    mnemonic: &[String],
    output: &mut Vec<String>,
) -> Result<(), String> {
    let seed = zeroize::Zeroizing::new(derivation_seed_from_mnemonic(mnemonic));
    persist_hd_seed(drk, &seed).await?;
    let next = load_hd_next_index(drk).await?;
    if next <= 1 {
        return Ok(());
    }
    let mut secrets = Vec::new();
    for index in 1..next {
        secrets.push(secret_key_from_seed_index(&seed, index)?);
    }
    if !secrets.is_empty() {
        drk.import_money_secrets(secrets, output)
            .await
            .map_err(|e| format!("restore hd keys: {e}"))?;
    }
    Ok(())
}

/// How many addresses past the last known one a scan also looks for.
const HD_LOOKAHEAD: u32 = 5;

/// Secrets of the next HD addresses, which this wallet has not made yet. A wallet restored from its
/// phrase does not know how many addresses it had.
pub(crate) async fn hd_secrets_ahead(
    drk: &Drk,
) -> Result<Vec<(u32, darkfi_sdk::crypto::SecretKey)>, String> {
    let Some(seed) = load_hd_seed(drk).await? else {
        return Ok(Vec::new());
    };
    let next = load_hd_next_index(drk).await?;
    (next..next.saturating_add(HD_LOOKAHEAD))
        .map(|index| Ok((index, secret_key_from_seed_index(&seed, index)?)))
        .collect()
}

/// Take in every HD address up to `last`, which was found to be in use.
pub(crate) async fn adopt_hd_keys_through(drk: &Drk, last: u32) -> Result<(), String> {
    let Some(seed) = load_hd_seed(drk).await? else {
        return Ok(());
    };
    let next = load_hd_next_index(drk).await?;
    if last < next {
        return Ok(());
    }
    let secrets = (next..=last)
        .map(|index| secret_key_from_seed_index(&seed, index))
        .collect::<Result<Vec<_>, _>>()?;
    let mut output = Vec::new();
    drk.import_money_secrets(secrets, &mut output)
        .await
        .map_err(|e| format!("import hd keys: {e}"))?;
    persist_hd_next_index(drk, last.saturating_add(1)).await
}

/// Derive the next HD address (index >= 1). Never creates a random key.
pub async fn generate_hd_address(drk: &Drk) -> Result<String, String> {
    use darkfi_sdk::crypto::keypair::{Address, StandardAddress};
    use darkfi_sdk::crypto::PublicKey;

    let Some(seed) = load_hd_seed(drk).await? else {
        tracing::debug!(
            target: "wallet-addr",
            "generate_new_address: no HD seed; returning default address"
        );
        let pubkey = drk.default_address().await.map_err(|e| e.to_string())?;
        let address: Address = StandardAddress::from_public(drk.network, pubkey).into();
        return Ok(address.to_string());
    };
    let index = load_hd_next_index(drk).await?;
    let secret = secret_key_from_seed_index(&seed, index)?;
    let mut output = Vec::new();
    drk.import_money_secrets(vec![secret], &mut output)
        .await
        .map_err(|e| format!("import hd key: {e}"))?;
    persist_hd_next_index(drk, index.saturating_add(1)).await?;
    let pubkey = PublicKey::from_secret(secret);
    let address: Address = StandardAddress::from_public(drk.network, pubkey).into();
    Ok(address.to_string())
}

fn parse_network(network: &str) -> Network {
    match network.trim() {
        "mainnet" => Network::Mainnet,
        _ => Network::Testnet, // testnet + localnet share Testnet address encoding
    }
}

/// Stream note commitments from genesis to `birthday - 1` and append them to
/// the Money Merkle tree without trial decryption.
///
/// This ensures that spend proofs generated after a birthday restore use a
/// Merkle root that includes ALL on-chain commitments, not just the ones
/// from `birthday..tip`. Without this backfill, the local tree root diverges
/// from the on-chain anchor and `tx.calculate_fee` / broadcast fails with
/// an invalid anchor error.
///
/// Starts at height 0 (genesis mint coins). The ZERO sentinel in
/// `empty_money_tree` is a dummy leaf, not block 0.
async fn backfill_money_tree_to_birthday(
    drk: &Drk,
    birthday: u32,
    client: &LightwalletClient,
) -> Result<(), String> {
    let Some((_, end)) = crate::birthday::pre_birthday_commitment_range(birthday) else {
        return Ok(());
    };

    // Instant restore: try checkpoint snapshot first (avoids replaying [0, birthday-1]).
    if let Ok(cp_height) =
        crate::checkpoint::download_and_apply_checkpoint(drk, client, birthday).await
    {
        let gap_end = birthday.saturating_sub(1);
        if cp_height < gap_end {
            if let Err(e) =
                crate::sync::append_commitments_through(drk, client, cp_height, gap_end).await
            {
                tracing::warn!(
                    target: "wallet-bootstrap",
                    "Checkpoint at {cp_height} left ({cp_height}, {gap_end}] unappended ({e}); \
                     sync will append that suffix before note discovery"
                );
            }
        }
        tracing::info!(
            target: "wallet-bootstrap",
            "Instant restore applied checkpoint at height {cp_height}"
        );
        return Ok(());
    }

    crate::sync::rebuild_money_tree_to_height(drk, client, end).await?;
    tracing::info!(
        target: "wallet-bootstrap",
        "Birthday backfill complete: Money tree now includes 0..={end}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::tests::with_test_wallet;

    /// Dummy 22-word phrase; money-key derivation hashes the words as given.
    fn test_mnemonic() -> Vec<String> {
        (1..=22).map(|i| format!("word{i:04}")).collect()
    }

    /// Count money-key rows without decoding public or secret blobs.
    async fn money_key_count(drk: &Drk) -> usize {
        drk.wallet
            .query_multiple(
                &drk::money::MONEY_KEYS_TABLE,
                &[drk::money::MONEY_KEYS_COL_KEY_ID],
                vec![],
            )
            .await
            .unwrap()
            .len()
    }

    /// Temporary wallet paths and a bootstrap config that opens them.
    fn test_bootstrap_config(dir: &std::path::Path) -> DrkBootstrapConfig {
        DrkBootstrapConfig {
            network: "testnet".into(),
            mnemonic: test_mnemonic(),
            wallet_db_path: dir.join("wallet.db").to_string_lossy().into_owned(),
            cache_path: dir.join("cache").to_string_lossy().into_owned(),
            wallet_pass: "test-pass".into(),
            lightwallet_server_url: "tcp://127.0.0.1:9067".into(),
            birthday_height: -1,
            lightwallet_tls_pin_sha256: None,
            use_tor: false,
            tor_socks_port: 9050,
            use_nym: false,
            nym_socks_port: 1080,
            darkfid_rpc_url: None,
            unifomr_v4_enabled: false,
        }
    }

    /// Occupy `name` with an index so a later `CREATE TABLE` of that name fails.
    ///
    /// The index is unquoted so identifier folding matches the wallet schema SQL.
    async fn collide_schema_name(drk: &Drk, name: &str) {
        drk.wallet
            .exec_batch_sql(&format!(
                "CREATE TABLE IF NOT EXISTS bh_schema_block (x INTEGER);\
                 CREATE INDEX {name} ON bh_schema_block(x);"
            ))
            .await
            .unwrap();
    }

    /// Open `config` far enough to plant a schema-name collision, then drop it.
    async fn plant_schema_collision(config: &DrkBootstrapConfig, table: &str, init_dao: bool) {
        let ex = crate::try_shared_executor().unwrap();
        let drk = Drk::new(
            parse_network(&config.network),
            config.cache_path.clone(),
            config.wallet_db_path.clone(),
            config.wallet_pass.clone(),
            None,
            &ex,
            false,
        )
        .await
        .unwrap();
        drk.initialize_wallet().await.unwrap();
        drk.initialize_money(&mut Vec::new()).await.unwrap();
        if init_dao {
            drk.initialize_dao().await.unwrap();
        }
        collide_schema_name(&drk, table).await;
    }

    /// An empty wallet still imports the mnemonic money key.
    #[test]
    fn empty_wallet_imports_the_mnemonic_money_key() {
        with_test_wallet("bh02-empty", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            let mut output = Vec::new();
            ensure_default_money_key(&drk, &test_mnemonic(), &mut output)
                .await
                .unwrap();
            assert!(drk.default_address().await.is_ok());
            assert_eq!(money_key_count(&drk).await, 1);
        });
    }

    /// A default-address row that cannot be decoded must not import a new key.
    #[test]
    fn undecryptable_default_address_does_not_import_a_new_key() {
        with_test_wallet("bh02-corrupt", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            let mut output = Vec::new();
            ensure_default_money_key(&drk, &test_mnemonic(), &mut output)
                .await
                .unwrap();
            assert_eq!(money_key_count(&drk).await, 1);

            let query = format!(
                "UPDATE {} SET {} = ?1;",
                *drk::money::MONEY_KEYS_TABLE,
                drk::money::MONEY_KEYS_COL_PUBLIC
            );
            drk.wallet
                .exec_sql(&query, vec![drk::walletdb::Value::from(vec![0u8, 1, 2])])
                .await
                .unwrap();

            let err = ensure_default_money_key(&drk, &test_mnemonic(), &mut output)
                .await
                .unwrap_err();
            assert!(err.contains("default_address"), "{err}");
            assert_eq!(money_key_count(&drk).await, 1);
        });
    }

    /// A missing money-keys table is a storage error, not an empty wallet.
    #[test]
    fn missing_money_keys_table_does_not_import_a_new_key() {
        with_test_wallet("bh02-missing-table", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            drk.wallet
                .exec_batch_sql(&format!("DROP TABLE {};", *drk::money::MONEY_KEYS_TABLE))
                .await
                .unwrap();
            let err = ensure_default_money_key(&drk, &test_mnemonic(), &mut Vec::new())
                .await
                .unwrap_err();
            assert!(err.contains("default_address"), "{err}");
            assert!(!err.contains("import_money_secrets"), "{err}");
        });
    }

    /// Absent HD rows stay absent; they are not a database failure.
    #[test]
    fn missing_hd_rows_are_absent_not_errors() {
        with_test_wallet("bh03-absent", async |drk, _| {
            ensure_hd_meta_table(&drk).await.unwrap();
            assert!(load_hd_seed(&drk).await.unwrap().is_none());
            assert_eq!(load_hd_next_index(&drk).await.unwrap(), 1);
        });
    }

    /// A broken HD metadata table must surface as an error, not empty state.
    #[test]
    fn hd_meta_read_errors_are_not_treated_as_empty() {
        with_test_wallet("bh03-broken", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            persist_hd_seed(&drk, &[7u8; 32]).await.unwrap();
            persist_hd_next_index(&drk, 4).await.unwrap();
            drk.wallet
                .exec_batch_sql(&format!(
                    "DROP TABLE {HD_META_TABLE};\
                     CREATE TABLE {HD_META_TABLE} (k TEXT PRIMARY KEY);"
                ))
                .await
                .unwrap();

            let seed_err = load_hd_seed(&drk).await.unwrap_err();
            assert!(seed_err.contains("hd meta"), "{seed_err}");
            let next_err = load_hd_next_index(&drk).await.unwrap_err();
            assert!(next_err.contains("hd meta"), "{next_err}");
        });
    }

    /// DAO schema init failure must stop wallet open.
    #[test]
    fn dao_schema_init_error_fails_wallet_open() {
        let dir = std::env::temp_dir().join(format!(
            "nh-bh10-dao-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_bootstrap_config(&dir);
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            plant_schema_collision(&config, &drk::dao::DAO_DAOS_TABLE, false).await;
            let err = open_local_drk(&config, &ex)
                .await
                .err()
                .expect("expected open_local_drk to fail");
            assert!(err.contains("initialize_dao"), "{err}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Deployooor schema init failure must stop wallet open.
    #[test]
    fn deployooor_schema_init_error_fails_wallet_open() {
        let dir = std::env::temp_dir().join(format!(
            "nh-bh10-deploy-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_bootstrap_config(&dir);
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            plant_schema_collision(&config, &drk::deploy::DEPLOY_AUTH_TABLE, true).await;
            let err = open_local_drk(&config, &ex)
                .await
                .err()
                .expect("expected open_local_drk to fail");
            assert!(err.contains("initialize_deployooor"), "{err}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Insert a raw HD metadata blob, bypassing wrap-on-write.
    async fn insert_hd_blob(drk: &Drk, key: &str, value: Vec<u8>) {
        ensure_hd_meta_table(drk).await.unwrap();
        let query = format!("INSERT OR REPLACE INTO {HD_META_TABLE} (k, v) VALUES (?1, ?2);");
        drk.wallet
            .exec_sql(&query, hd_sql_params(key, value))
            .await
            .unwrap();
    }

    /// Re-persisting the same HD seed leaves the stored blob unchanged, and a
    /// different seed fails closed without replacing it.
    #[test]
    fn existing_hd_seed_is_not_overwritten() {
        with_test_wallet("bh05-keep", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            persist_hd_seed(&drk, &[7u8; 32]).await.unwrap();
            let first = load_hd_blob(&drk, HD_KEY_SEED).await.unwrap().unwrap();
            persist_hd_seed(&drk, &[7u8; 32]).await.unwrap();
            let second = load_hd_blob(&drk, HD_KEY_SEED).await.unwrap().unwrap();
            assert_eq!(first, second);

            let err = persist_hd_seed(&drk, &[9u8; 32]).await.unwrap_err();
            assert!(err.contains("hd seed"), "{err}");
            let loaded = load_hd_seed(&drk).await.unwrap().unwrap();
            assert_eq!(loaded.as_slice(), &[7u8; 32]);
            let after = load_hd_blob(&drk, HD_KEY_SEED).await.unwrap().unwrap();
            assert_eq!(after, first);
        });
    }

    /// A newly persisted HD seed is stored wrapped, not as a raw 32-byte blob.
    #[test]
    fn hd_seed_is_stored_wrapped() {
        with_test_wallet("bh05-wrap", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            persist_hd_seed(&drk, &[7u8; 32]).await.unwrap();
            let blob = load_hd_blob(&drk, HD_KEY_SEED).await.unwrap().unwrap();
            assert_ne!(blob.len(), 32);
            assert!(blob.starts_with(b"NHC1"), "wrapped seed must use NHC1");
            let loaded = load_hd_seed(&drk).await.unwrap().unwrap();
            assert_eq!(loaded.as_slice(), &[7u8; 32]);
        });
    }

    /// A legacy raw 32-byte HD seed still loads, then upgrades to wrapped storage.
    #[test]
    fn legacy_raw_hd_seed_still_loads() {
        with_test_wallet("bh05-legacy", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            insert_hd_blob(&drk, HD_KEY_SEED, vec![7u8; 32]).await;
            let loaded = load_hd_seed(&drk).await.unwrap().unwrap();
            assert_eq!(loaded.as_slice(), &[7u8; 32]);
            persist_hd_seed(&drk, &[7u8; 32]).await.unwrap();
            let blob = load_hd_blob(&drk, HD_KEY_SEED).await.unwrap().unwrap();
            assert_ne!(blob.len(), 32);
            assert!(
                blob.starts_with(b"NHC1"),
                "legacy seed must upgrade to NHC1"
            );
            let reloaded = load_hd_seed(&drk).await.unwrap().unwrap();
            assert_eq!(reloaded.as_slice(), &[7u8; 32]);
        });
    }

    /// Temporary directory for a bootstrap open that is not a `with_test_wallet`.
    fn temp_wallet_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nh-{name}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A second mnemonic that cannot match `test_mnemonic`.
    fn other_mnemonic() -> Vec<String> {
        (1..=22).map(|i| format!("other{i:04}")).collect()
    }

    /// A failed open must restore the live wrap key so the first wallet can
    /// still unwrap its HD seed and derive the next address.
    #[test]
    fn failed_open_keeps_hd_seed_unwrapable() {
        let _meta_guard = crate::sync::lock_payment_meta_key_for_test();
        let dir_a = temp_wallet_dir("bh05-open-a");
        let dir_b = temp_wallet_dir("bh05-open-b");
        let mut config_a = test_bootstrap_config(&dir_a);
        config_a.wallet_pass = "pass-a".into();
        let mut config_b = test_bootstrap_config(&dir_b);
        config_b.wallet_pass = "pass-b".into();
        config_b.mnemonic = other_mnemonic();
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let (drk_b, _, _) = open_local_drk(&config_b, &ex)
                .await
                .expect("wallet B opens with its own mnemonic");
            drop(drk_b);

            let (drk_a, _, _) = open_local_drk(&config_a, &ex)
                .await
                .expect("wallet A opens");
            let seed_a = load_hd_seed(&drk_a).await.unwrap().unwrap();

            let mut bad_b = config_b.clone();
            bad_b.mnemonic = test_mnemonic();
            let err = open_local_drk(&bad_b, &ex)
                .await
                .err()
                .expect("mismatched mnemonic must fail wallet B");
            assert!(
                err.contains("hd seed: stored seed does not match this mnemonic"),
                "{err}"
            );

            let loaded = load_hd_seed(&drk_a)
                .await
                .expect("failed open must not clobber wallet A's wrap key");
            assert_eq!(loaded.unwrap().as_slice(), seed_a.as_slice());
            generate_hd_address(&drk_a)
                .await
                .expect("wallet A can still derive an HD address");
        });
        crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// A TLS pin whose length is not a 32-byte multiple must fail wallet open.
    #[test]
    fn malformed_tls_pin_fails_wallet_open() {
        let dir = std::env::temp_dir().join(format!(
            "nh-bh10-pin-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = test_bootstrap_config(&dir);
        config.lightwallet_tls_pin_sha256 = Some(vec![0xABu8; 31]);
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let err = open_local_drk(&config, &ex)
                .await
                .err()
                .expect("expected open_local_drk to fail");
            assert!(err.contains("lightwallet_tls_pin_sha256"), "{err}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
