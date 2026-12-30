//! Clue keys of other wallets, and those of this one.
//!
//! A sender needs the recipient's clue key to attach a clue. It comes from the
//! server's directory or from an encrypted chat: both go through
//! [`accept_clue_key`], which checks the recipient's own signature and remembers
//! the key. A remembered key is never replaced by an older version, nor by
//! another key at the same version. A key from a chat is used without asking
//! the directory.
//!
//! All addresses of a wallet have clue keys for the same detection secret, so
//! one detection key finds the payments to every one of them.

use std::sync::{Arc, Mutex};

use blackhawk_chat_frames::{transfer_id, ClueKeyBundle, TransferId};
use blackhawk_unifomr::{
    check_key_update, clue_keypair_for_address, deserialize_public_key, find_directory_entry,
    serialize_public_key, validate_directory_snapshot, DirectoryEntry, DirectoryMode, KeyUpdate,
    KeyUpdateError, RlwePublicKey, CLUE_KEY_VERSION, CLUE_PK_WIRE_LEN, OWNERSHIP_PROOF_LEN,
};
use darkfi_sdk::crypto::SecretKey;
use darkfi_sdk::pasta::group::ff::PrimeField;
use drk::Drk;
use zeroize::Zeroizing;

use crate::lightwallet_client::{
    unix_now, ClueDirectory, LightwalletClient, OmrErrorKind, OmrRpcError,
};
use crate::sync::{payment_meta_key, unwrap_payment_meta, wrap_payment_meta};
use crate::unifomr::{sign_clue_pk_ownership, verify_clue_pk_ownership};
use crate::DrkPtr;

const CLUE_KEY_TREE: &str = "unifomr_v4_clue_keys";
const REGISTRATION_TREE: &str = "unifomr_v4_registrations";

/// Addresses whose clue keys are published, the default one first. A server
/// accepts this many new ones a day from one source.
const MAX_REGISTERED_ADDRESSES: usize = 16;

/// The server forgets a key that was not registered again for 7 days.
const REFRESH_SECS: u64 = 24 * 60 * 60;
/// Wait after a refusal that will not change soon, such as a full directory.
const REFUSED_WAIT_SECS: u64 = 6 * 60 * 60;
/// Wait after a busy or unreachable server.
const BUSY_WAIT_SECS: u64 = 10 * 60;

/// Whether senders can find this wallet's clue keys in the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClueKeyStatus {
    /// UnifOMR is off, or no attempt was made yet.
    #[default]
    Unknown,
    Registered,
    /// The directory has no room. Keys can still be shared in chat.
    DirectoryFull,
    /// Not registered for another reason. The wallet tries again later.
    Failed,
}

/// Why a clue key was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ClueKeyError {
    #[error("the clue key is not signed by the recipient: {0}")]
    Unverified(String),
    #[error("the clue key is for another network")]
    WrongNetwork,
    #[error(transparent)]
    Update(#[from] KeyUpdateError),
    #[error("{0}")]
    Store(String),
}

/// The secret that this wallet's clue keys and detection key are derived from.
pub(crate) async fn detection_secret(drk: &Drk) -> Result<Zeroizing<[u8; 32]>, String> {
    let secret = drk
        .default_secret()
        .await
        .map_err(|e| format!("wallet secret for UnifOMR: {e}"))?;
    Ok(Zeroizing::new(secret.inner().to_repr()))
}

/// Database key that does not show whom the wallet knows.
pub(crate) fn index_key(domain: &str, parts: &[&[u8]]) -> Result<[u8; 32], String> {
    let key = Zeroizing::new(
        payment_meta_key()
            .ok_or_else(|| String::from("payment metadata encryption key unavailable"))?,
    );
    let mut h = blake3::Hasher::new_keyed(&blake3::derive_key(domain, &*key));
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    Ok(*h.finalize().as_bytes())
}

pub(crate) fn store_read(drk: &Drk, tree: &str, key: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
    drk.cache
        .kvdb
        .open_tree_default(tree)
        .and_then(|tree| tree.get(key))
        .map_err(|e| format!("read clue keys: {e}"))?
        .map(|blob| unwrap_payment_meta(blob.as_slice()))
        .transpose()
}

pub(crate) fn store_write(
    drk: &Drk,
    tree: &str,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<(), String> {
    let blob = wrap_payment_meta(plaintext)?;
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(tree)
        .and_then(|tree| {
            tree.insert(key, &blob)?;
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("save clue keys: {e}"))
}

pub(crate) fn store_remove(drk: &Drk, tree: &str, key: &[u8; 32]) -> Result<(), String> {
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(tree)
        .and_then(|tree| {
            tree.remove(key)?;
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("forget clue keys: {e}"))
}

fn known_key_index(network: u8, payment_pubkey: &[u8; 32]) -> Result<[u8; 32], String> {
    index_key(
        "nighthawk unifomr-v4 known clue keys v1",
        &[&[network], payment_pubkey],
    )
}

/// Where a clue key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySource {
    /// This wallet, or a server's directory.
    Directory,
    /// One or more Double Ratchet chats. `also_directory` keeps the
    /// anti-rollback pin as `Directory` if the last holding contact later
    /// evicts the entry.
    Chat { also_directory: bool },
}

/// A remembered clue key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownKey {
    pub entry: DirectoryEntry,
    pub source: KeySource,
}

const KNOWN_KEY_BYTES: usize = 1 + 32 + 32 + 8 + OWNERSHIP_PROOF_LEN + CLUE_PK_WIRE_LEN;

/// The clue key this wallet remembers for an address.
pub(crate) fn known_clue_key(
    drk: &Drk,
    network: u8,
    payment_pubkey: &[u8; 32],
) -> Result<Option<KnownKey>, String> {
    let index = known_key_index(network, payment_pubkey)?;
    let Some(raw) = store_read(drk, CLUE_KEY_TREE, &index)? else {
        return Ok(None);
    };
    let malformed = || String::from("remembered clue key is malformed");
    if raw.len() != KNOWN_KEY_BYTES || raw[33..65] != payment_pubkey[..] {
        return Err(malformed());
    }
    let source = match raw[0] {
        0 => KeySource::Directory,
        1 => KeySource::Chat {
            also_directory: false,
        },
        2 => KeySource::Chat {
            also_directory: true,
        },
        _ => return Err(malformed()),
    };
    let (version, rest) = raw[65..].split_at(8);
    let (proof, key) = rest.split_at(OWNERSHIP_PROOF_LEN);
    Ok(Some(KnownKey {
        entry: DirectoryEntry {
            payment_pubkey: *payment_pubkey,
            key_version: u64::from_le_bytes(version.try_into().map_err(|_| malformed())?),
            clue_public_key: key.to_vec(),
            ownership_proof: proof.to_vec(),
        },
        source,
    }))
}

fn write_known_key(
    drk: &Drk,
    network: u8,
    entry: &DirectoryEntry,
    source: KeySource,
) -> Result<(), String> {
    let tag = match source {
        KeySource::Directory => 0u8,
        KeySource::Chat {
            also_directory: false,
        } => 1u8,
        KeySource::Chat {
            also_directory: true,
        } => 2u8,
    };
    let mut raw = Vec::with_capacity(KNOWN_KEY_BYTES);
    raw.push(tag);
    // Bytes 1..33 used to hold a single chat peer; keep them zeroed for format compatibility.
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&entry.payment_pubkey);
    raw.extend_from_slice(&entry.key_version.to_le_bytes());
    raw.extend_from_slice(&entry.ownership_proof);
    raw.extend_from_slice(&entry.clue_public_key);
    let index = known_key_index(network, &entry.payment_pubkey)?;
    store_write(drk, CLUE_KEY_TREE, &index, &raw)
}

/// Check a clue key from the directory or from a chat, and remember it.
///
/// An error leaves the remembered key as it was.
pub(crate) fn accept_clue_key(
    drk: &Drk,
    network: u8,
    entry: &DirectoryEntry,
    source: KeySource,
) -> Result<KeyUpdate, ClueKeyError> {
    verify_clue_pk_ownership(
        network,
        entry.key_version,
        &entry.payment_pubkey,
        &entry.clue_public_key,
        &entry.ownership_proof,
    )
    .map_err(ClueKeyError::Unverified)?;
    deserialize_public_key(&entry.clue_public_key).map_err(ClueKeyError::Unverified)?;
    let known = known_clue_key(drk, network, &entry.payment_pubkey).map_err(ClueKeyError::Store)?;
    let update = check_key_update(
        known.as_ref().map(|known| {
            (
                known.entry.key_version,
                known.entry.clue_public_key.as_slice(),
            )
        }),
        entry.key_version,
        &entry.clue_public_key,
    )?;
    let next_source = if update == KeyUpdate::Unchanged {
        match (known.as_ref().map(|known| known.source), source) {
            (Some(KeySource::Directory), KeySource::Chat { .. })
            | (
                Some(KeySource::Chat {
                    also_directory: false,
                }),
                KeySource::Directory,
            ) => Some(KeySource::Chat {
                also_directory: true,
            }),
            _ => None,
        }
    } else {
        let was_dir = known.as_ref().is_some_and(|known| {
            matches!(
                known.source,
                KeySource::Directory
                    | KeySource::Chat {
                        also_directory: true,
                    }
            )
        });
        let was_chat = known
            .as_ref()
            .is_some_and(|known| matches!(known.source, KeySource::Chat { .. }));
        Some(match source {
            KeySource::Directory if was_chat => KeySource::Chat {
                also_directory: true,
            },
            KeySource::Directory => KeySource::Directory,
            KeySource::Chat { .. } => KeySource::Chat {
                also_directory: was_dir,
            },
        })
    };
    if let Some(next_source) = next_source {
        write_known_key(drk, network, entry, next_source).map_err(ClueKeyError::Store)?;
    }
    Ok(update)
}

const CONTACT_TREE: &str = "chat_contact_clue_keys";

/// Addresses whose clue keys one contact can leave here. The oldest one makes
/// room, so that a contact cannot fill the storage.
const MAX_KEYS_PER_CONTACT: usize = 64;

/// Address, first bytes of the bundle hash, and version of a key.
const CONTACT_KEY_BYTES: usize = 32 + 8 + 8;

fn contact_index(network: u8, peer: &[u8; 32]) -> Result<[u8; 32], String> {
    index_key("nighthawk chat contact clue keys v1", &[&[network], peer])
}

fn contact_keys(drk: &Drk, index: &[u8; 32]) -> Result<Vec<[u8; CONTACT_KEY_BYTES]>, String> {
    let raw = store_read(drk, CONTACT_TREE, index)?.unwrap_or_default();
    let (rows, rest) = raw.as_chunks::<CONTACT_KEY_BYTES>();
    if !rest.is_empty() {
        return Err("clue keys of a contact are malformed".into());
    }
    Ok(rows.to_vec())
}

fn other_contact_holds(
    drk: &Drk,
    exclude_index: &[u8; 32],
    address: &[u8; 32],
) -> Result<bool, String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(CONTACT_TREE)
        .map_err(|e| format!("read clue keys: {e}"))?;
    for row in tree.iter() {
        let (key, blob) = row.map_err(|e| format!("read clue keys: {e}"))?;
        if key.as_slice() == exclude_index.as_slice() {
            continue;
        }
        if payment_meta_key().is_none() {
            return Err("payment metadata encryption key unavailable".into());
        }
        let raw = unwrap_payment_meta(blob.as_slice())?;
        let (rows, rest) = raw.as_chunks::<CONTACT_KEY_BYTES>();
        if !rest.is_empty() {
            return Err("clue keys of a contact are malformed".into());
        }
        if rows.iter().any(|entry| entry[..32] == address[..]) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Take in a clue key that the contact with chat key `peer` sent.
///
/// The recipient's signature, not the contact, vouches for the key.
#[cfg_attr(not(feature = "darkirc"), allow(dead_code))]
pub(crate) fn accept_contact_clue_key(
    drk: &Drk,
    peer: &[u8; 32],
    bundle: &ClueKeyBundle,
) -> Result<KeyUpdate, ClueKeyError> {
    let network = crate::transactions::network_byte(drk);
    if bundle.network != network {
        return Err(ClueKeyError::WrongNetwork);
    }
    let entry = &bundle.entry;
    let raw = bundle
        .to_bytes()
        .map_err(|e| ClueKeyError::Unverified(e.to_string()))?;
    let update = accept_clue_key(
        drk,
        network,
        entry,
        KeySource::Chat {
            also_directory: false,
        },
    )?;

    let index = contact_index(network, peer).map_err(ClueKeyError::Store)?;
    let mut keys = contact_keys(drk, &index).map_err(ClueKeyError::Store)?;
    keys.retain(|key| key[..32] != entry.payment_pubkey);
    let mut key = [0; CONTACT_KEY_BYTES];
    key[..32].copy_from_slice(&entry.payment_pubkey);
    key[32..40].copy_from_slice(&transfer_id(&raw));
    key[40..].copy_from_slice(&entry.key_version.to_le_bytes());
    keys.push(key);
    while keys.len() > MAX_KEYS_PER_CONTACT {
        let oldest = keys.remove(0);
        let mut address = [0; 32];
        address.copy_from_slice(&oldest[..32]);
        if other_contact_holds(drk, &index, &address).map_err(ClueKeyError::Store)? {
            continue;
        }
        if let Some(known) = known_clue_key(drk, network, &address).map_err(ClueKeyError::Store)? {
            match known.source {
                KeySource::Chat {
                    also_directory: false,
                } => {
                    known_key_index(network, &address)
                        .and_then(|index| store_remove(drk, CLUE_KEY_TREE, &index))
                        .map_err(ClueKeyError::Store)?;
                }
                KeySource::Chat {
                    also_directory: true,
                } => {
                    write_known_key(drk, network, &known.entry, KeySource::Directory)
                        .map_err(ClueKeyError::Store)?;
                }
                KeySource::Directory => {}
            }
        }
    }
    store_write(drk, CONTACT_TREE, &index, keys.as_flattened()).map_err(ClueKeyError::Store)?;
    Ok(update)
}

/// Whether the contact already sent the bundle with this id, and its key is
/// still here.
#[cfg_attr(not(feature = "darkirc"), allow(dead_code))]
pub(crate) fn has_contact_clue_key(
    drk: &Drk,
    peer: &[u8; 32],
    id: &TransferId,
) -> Result<bool, String> {
    let network = crate::transactions::network_byte(drk);
    let keys = contact_keys(drk, &contact_index(network, peer)?)?;
    let Some(key) = keys.iter().find(|key| key[32..40] == *id) else {
        return Ok(false);
    };
    let mut address = [0; 32];
    address.copy_from_slice(&key[..32]);
    Ok(known_clue_key(drk, network, &address)?
        .is_some_and(|known| known.entry.key_version.to_le_bytes() == key[40..]))
}

/// The clue key to pay `recipient` with. `None` when nobody told this wallet
/// one: the payment then goes out without a clue for them.
///
/// A key from a chat is used as it is, and the server sees no lookup. The server cannot take back a key: when the directory is unreachable or has no
/// entry, or lists something [`accept_clue_key`] refuses, a remembered key is
/// used. For a recipient with no remembered key, an unknown directory mode, an
/// invalid snapshot, or a refused entry returns an error; a transient outage
/// (`Unavailable`) returns `Ok(None)`.
pub(crate) async fn resolve_clue_key(
    drk: &Drk,
    network: u8,
    recipient: &[u8; 32],
    lwd: &LightwalletClient,
) -> Result<Option<RlwePublicKey>, String> {
    let known = match known_clue_key(drk, network, recipient)? {
        Some(known) if matches!(known.source, KeySource::Chat { .. }) => {
            return deserialize_public_key(&known.entry.clue_public_key).map(Some);
        }
        known => known.map(|known| known.entry),
    };
    let listed = match read_directory(lwd, network).await {
        Ok(directory) => find_directory_entry(&directory.entries, recipient).cloned(),
        Err(e) if known.is_none() && e.kind != OmrErrorKind::Unavailable => {
            return Err(format!("clue-key directory refused: {e}"));
        }
        Err(e) => {
            tracing::warn!(target: "wallet-tx", "clue-key directory not read: {e}");
            None
        }
    };
    let entry = match listed {
        None => known,
        Some(listed) => match (
            accept_clue_key(drk, network, &listed, KeySource::Directory),
            known,
        ) {
            (Ok(_), _) => Some(listed),
            (Err(e), Some(known)) => {
                tracing::warn!(
                    target: "wallet-tx",
                    "directory entry refused, using the remembered clue key: {e}"
                );
                Some(known)
            }
            (Err(e), None) => {
                return Err(format!("clue key from the directory refused: {e}"));
            }
        },
    };
    entry
        .map(|entry| deserialize_public_key(&entry.clue_public_key))
        .transpose()
}

/// The last downloaded directory, tagged with its network. It is public, and
/// its id is a hash of its content, so it does not matter which server or
/// wallet it was read for.
static DIRECTORY: Mutex<Option<(u8, Arc<ClueDirectory>)>> = Mutex::new(None);

/// The whole directory, checked. The recipient is looked up in it locally.
async fn read_directory(
    lwd: &LightwalletClient,
    network: u8,
) -> Result<Arc<ClueDirectory>, OmrRpcError> {
    let info = lwd.get_clue_directory_info().await?;
    let DirectoryMode::Snapshot = DirectoryMode::from_wire(info.mode)? else {
        return Err(String::from("unsupported clue-key directory mode").into());
    };
    let cached = DIRECTORY.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some((_, cached)) = cached
        .filter(|(cached_net, cached)| *cached_net == network && cached.epoch_id == info.epoch_id)
    {
        return Ok(cached);
    }
    let snapshot = lwd.get_clue_directory_snapshot().await?;
    validate_directory_snapshot(network, &snapshot.epoch_id, &snapshot.entries)?;
    let snapshot = Arc::new(snapshot);
    *DIRECTORY.lock().unwrap_or_else(|e| e.into_inner()) = Some((network, Arc::clone(&snapshot)));
    Ok(snapshot)
}

/// This wallet's signed clue key for one of its addresses.
pub(crate) fn own_clue_key(
    drk: &Drk,
    network: u8,
    detection_secret: &[u8; 32],
    payment_secret: &SecretKey,
) -> Result<DirectoryEntry, String> {
    let payment_pubkey = darkfi_sdk::crypto::PublicKey::from_secret(*payment_secret).to_bytes();
    let (_, clue_pk) = clue_keypair_for_address(detection_secret, network, &payment_pubkey)?;
    let clue_public_key = serialize_public_key(&clue_pk);
    let key_version = match known_clue_key(drk, network, &payment_pubkey)? {
        Some(known) => version_for(&known.entry, &clue_public_key)?,
        None => CLUE_KEY_VERSION,
    };
    let ownership_proof = sign_clue_pk_ownership(
        payment_secret,
        network,
        key_version,
        &payment_pubkey,
        &clue_public_key,
    );
    Ok(DirectoryEntry {
        payment_pubkey,
        key_version,
        clue_public_key,
        ownership_proof,
    })
}

/// Version to publish `clue_public_key` under when `known` is out there: its
/// own, or the next one after another key.
fn version_for(known: &DirectoryEntry, clue_public_key: &[u8]) -> Result<u64, String> {
    if known.clue_public_key == clue_public_key {
        return Ok(known.key_version);
    }
    known
        .key_version
        .checked_add(1)
        .ok_or_else(|| String::from("clue key versions are used up"))
}

/// Publish the clue keys of this wallet's addresses, once a day. Nothing here
/// stops a sync: a wallet that is not listed still finds payments whose sender
/// got its key in another way.
pub(crate) async fn register_own_clue_keys(drk: &DrkPtr, lwd: &LightwalletClient) -> ClueKeyStatus {
    let secrets = async {
        let wallet = drk.read().await;
        let detection = detection_secret(&wallet).await?;
        let default = wallet.default_secret().await.map_err(|e| e.to_string())?;
        let mut payment = vec![default];
        for secret in wallet
            .get_money_secrets()
            .await
            .map_err(|e| e.to_string())?
        {
            if !payment.contains(&secret) {
                payment.push(secret);
            }
        }
        let network = crate::transactions::network_byte(&wallet);
        Ok::<_, String>((network, detection, payment))
    };
    let (network, detection, mut payment) = match secrets.await {
        Ok(secrets) => secrets,
        Err(e) => {
            tracing::warn!(target: "wallet-sync", "clue keys not registered: {e}");
            return ClueKeyStatus::Failed;
        }
    };
    if payment.len() > MAX_REGISTERED_ADDRESSES {
        tracing::warn!(
            target: "wallet-sync",
            "wallet has {} addresses; the clue keys of the first {MAX_REGISTERED_ADDRESSES} are published",
            payment.len()
        );
        payment.truncate(MAX_REGISTERED_ADDRESSES);
    }
    let mut overall = ClueKeyStatus::Registered;
    for secret in &payment {
        let status = match register_if_due(drk, lwd, network, &detection, secret).await {
            Ok(status) => status,
            Err(e) => {
                tracing::warn!(target: "wallet-sync", "clue key not registered: {e}");
                ClueKeyStatus::Failed
            }
        };
        if status != ClueKeyStatus::Registered && overall != ClueKeyStatus::DirectoryFull {
            overall = status;
        }
    }
    overall
}

/// Register one address, unless the result of the last attempt still stands.
async fn register_if_due(
    drk: &DrkPtr,
    lwd: &LightwalletClient,
    network: u8,
    detection_secret: &[u8; 32],
    payment_secret: &SecretKey,
) -> Result<ClueKeyStatus, String> {
    let entry = own_clue_key(
        &*drk.read().await,
        network,
        detection_secret,
        payment_secret,
    )?;
    let index = index_key(
        "nighthawk unifomr-v4 registrations v1",
        &[
            lwd.endpoint().as_bytes(),
            &[network],
            &entry.payment_pubkey,
            &entry.clue_public_key,
        ],
    )?;
    let now = unix_now();
    let last = store_read(&*drk.read().await, REGISTRATION_TREE, &index)?;
    if let Some((status, next_attempt)) = last.as_deref().and_then(parse_attempt) {
        // A clock that was set back must not stop the refresh for good.
        if now < next_attempt && next_attempt <= now.saturating_add(REFRESH_SECS) {
            return Ok(status);
        }
    }
    let (status, wait) = match register(drk, lwd, network, payment_secret, entry).await {
        Ok(()) => (ClueKeyStatus::Registered, REFRESH_SECS),
        Err(e) => {
            tracing::warn!(
                target: "wallet-sync",
                "clue key not registered: {}",
                crate::sync::redact_sync_error(&e.message)
            );
            match e.kind {
                OmrErrorKind::Refused => (ClueKeyStatus::DirectoryFull, REFUSED_WAIT_SECS),
                OmrErrorKind::Unavailable => (ClueKeyStatus::Failed, BUSY_WAIT_SECS),
                _ => (ClueKeyStatus::Failed, REFUSED_WAIT_SECS),
            }
        }
    };
    let mut raw = vec![attempt_byte(status)];
    raw.extend_from_slice(&now.saturating_add(wait).to_le_bytes());
    store_write(&*drk.read().await, REGISTRATION_TREE, &index, &raw)?;
    Ok(status)
}

fn attempt_byte(status: ClueKeyStatus) -> u8 {
    match status {
        ClueKeyStatus::Unknown => 0,
        ClueKeyStatus::Registered => 1,
        ClueKeyStatus::DirectoryFull => 2,
        ClueKeyStatus::Failed => 3,
    }
}

fn parse_attempt(raw: &[u8]) -> Option<(ClueKeyStatus, u64)> {
    let (&byte, next_attempt) = raw.split_first()?;
    let status = match byte {
        1 => ClueKeyStatus::Registered,
        2 => ClueKeyStatus::DirectoryFull,
        3 => ClueKeyStatus::Failed,
        _ => return None,
    };
    Some((status, u64::from_le_bytes(next_attempt.try_into().ok()?)))
}

/// Send one registration. When the server has another key for the address, for
/// example from a second wallet that holds it, ours takes the next version.
async fn register(
    drk: &DrkPtr,
    lwd: &LightwalletClient,
    network: u8,
    payment_secret: &SecretKey,
    mut entry: DirectoryEntry,
) -> Result<(), OmrRpcError> {
    match lwd.register_clue_public_key(&entry).await {
        Err(e) if e.kind == OmrErrorKind::KeyConflict => {
            let directory = read_directory(lwd, network).await?;
            let listed =
                find_directory_entry(&directory.entries, &entry.payment_pubkey).ok_or(e)?;
            // Only the payment key can have signed a real one. Without this
            // check a server could use up the versions.
            verify_clue_pk_ownership(
                network,
                listed.key_version,
                &listed.payment_pubkey,
                &listed.clue_public_key,
                &listed.ownership_proof,
            )?;
            entry.key_version = version_for(listed, &entry.clue_public_key)?;
            entry.ownership_proof = sign_clue_pk_ownership(
                payment_secret,
                network,
                entry.key_version,
                &entry.payment_pubkey,
                &entry.clue_public_key,
            );
            lwd.register_clue_public_key(&entry).await?;
        }
        result => result?,
    }
    // The version has to survive, or the next registration would go back.
    let wallet = drk.read().await;
    accept_clue_key(&wallet, network, &entry, KeySource::Directory).map_err(|e| e.to_string())?;
    Ok(())
}

/// A clue for the holder of `key`. Without a key it is one that nobody can
/// find, so the server cannot tell that this output's recipient is unknown.
pub(crate) fn clue_for(key: Option<&RlwePublicKey>) -> Result<Vec<u8>, String> {
    if let Some(key) = key {
        return Ok(blackhawk_unifomr::build_omr_clue_from_pk(key));
    }
    let mut seed = Zeroizing::new([0u8; 64]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed[..]);
    let (secret, address) = seed.split_at(32);
    let address = address.try_into().map_err(|_| "random clue seed")?;
    let (_, nobody) = clue_keypair_for_address(secret, 0, address)?;
    Ok(blackhawk_unifomr::build_omr_clue_from_pk(&nobody))
}

/// Clues for the outputs of `tx` except the one at `payment_index`, which has
/// the recipient's. Every output gets one: if only the wallet's own outputs
/// had clues, the server could tell change from payments.
///
/// Outputs that this wallet can open get its own clue, also those paid into
/// the treasury of one of its DAOs. The other members do not detect these.
pub(crate) async fn clues_for_other_outputs(
    drk: &Drk,
    tx: &darkfi::tx::Transaction,
    payment_index: Option<u32>,
) -> Result<Vec<crate::lightwallet_client::lightwallet_proto::OutputOmrClue>, String> {
    let secrets = crate::sync::all_money_note_secrets(drk).await?;
    let detection = detection_secret(drk).await?;
    let network = crate::transactions::network_byte(drk);
    let (_, own_key) = blackhawk_unifomr::clue_keypair_from_wallet(&detection[..], network)?;
    let outputs = crate::lightwallet_client::visible_money_outputs(tx).await?;
    outputs
        .iter()
        .filter(|output| Some(output.index) != payment_index)
        .map(|output| {
            let own = crate::note_batch::open_own_note(&secrets, &output.note, &output.coin);
            Ok(
                crate::lightwallet_client::lightwallet_proto::OutputOmrClue {
                    output_index: output.index,
                    omr_clue: clue_for(own.map(|_| &own_key))?,
                },
            )
        })
        .collect()
}
