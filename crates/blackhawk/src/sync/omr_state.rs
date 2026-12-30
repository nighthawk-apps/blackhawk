//! What UnifOMR keeps between two starts of the wallet: the session, so that a
//! restart does not upload 31 MiB again, and the block at which a window
//! overflowed. Both are encrypted like payment memos.

use blackhawk_unifomr::CompactPirClient;

use super::*;
use crate::lightwallet_client::OmrSessionHandle;

const UNIFOMR_TREE: &str = "unifomr_v4";
const KEY_SESSION: &[u8] = b"session";
const KEY_OVERFLOW: &[u8] = b"overflow";

/// Longest use of one session, whatever expiry the server claims.
const MAX_SESSION_SECS: u64 = 24 * 60 * 60;

/// A session this close to its end is not used for another window.
const SESSION_MARGIN_SECS: u64 = 10 * 60;

fn read(drk: &drk::Drk, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let stored = drk
        .cache
        .kvdb
        .open_tree_default(UNIFOMR_TREE)
        .and_then(|tree| tree.get(key))
        .map_err(|e| format!("read UnifOMR state: {e}"))?;
    stored
        .map(|blob| unwrap_payment_meta(blob.as_slice()))
        .transpose()
}

fn write(drk: &drk::Drk, key: &[u8], plaintext: &[u8]) -> Result<(), String> {
    let blob = wrap_payment_meta(plaintext)?;
    let kvdb = &drk.cache.kvdb;
    kvdb.open_tree_default(UNIFOMR_TREE)
        .and_then(|tree| {
            tree.insert(key, &blob)?;
            kvdb.flush_default_mode()
        })
        .map(|_| ())
        .map_err(|e| format!("save UnifOMR state: {e}"))
}

fn remove(drk: &drk::Drk, key: &[u8]) -> Result<(), String> {
    drk.cache
        .kvdb
        .open_tree_default(UNIFOMR_TREE)
        .and_then(|tree| tree.remove(key))
        .map(|_| ())
        .map_err(|e| format!("clear UnifOMR state: {e}"))
}

/// The server, network and wallet that stored state belongs to.
pub(super) fn state_owner(endpoint: &str, network: u8, wallet_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("nighthawk unifomr-v4 state owner v1");
    h.update(&[network]);
    h.update(wallet_secret);
    h.update(endpoint.as_bytes());
    *h.finalize().as_bytes()
}

/// A registered session, and the salt its Round-2 secret is derived with.
pub(super) struct StoredSession {
    pub handle: OmrSessionHandle,
    pub salt: [u8; 32],
}

impl StoredSession {
    pub(super) fn is_usable(&self, now: u64) -> bool {
        self.handle.expires_unix > now.saturating_add(SESSION_MARGIN_SECS)
    }

    pub(super) fn pir_client(
        &self,
        wallet_secret: &[u8; 32],
        network: u8,
    ) -> Result<CompactPirClient, String> {
        CompactPirClient::from_wallet(wallet_secret, network, &self.salt).map_err(String::from)
    }
}

const SESSION_BYTES: usize = 32 + 32 + 32 + 8;

pub(super) fn save_session(
    drk: &drk::Drk,
    owner: &[u8; 32],
    session: &mut StoredSession,
    now: u64,
) -> Result<(), String> {
    let latest = now.saturating_add(MAX_SESSION_SECS);
    session.handle.expires_unix = session.handle.expires_unix.min(latest);
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(SESSION_BYTES));
    raw.extend_from_slice(owner);
    raw.extend_from_slice(&session.handle.handle);
    raw.extend_from_slice(&session.salt);
    raw.extend_from_slice(&session.handle.expires_unix.to_le_bytes());
    write(drk, KEY_SESSION, &raw)
}

/// The saved session, if it is for `owner` and still usable. One that cannot be
/// read is the same as none: the wallet then registers a new one.
pub(super) fn load_session(drk: &drk::Drk, owner: &[u8; 32], now: u64) -> Option<StoredSession> {
    let raw = zeroize::Zeroizing::new(read(drk, KEY_SESSION).ok()??);
    let raw: &[u8; SESSION_BYTES] = raw.as_slice().try_into().ok()?;
    let field = |at: usize| <[u8; 32]>::try_from(&raw[at..at + 32]).ok();
    if field(0)? != *owner {
        return None;
    }
    let session = StoredSession {
        handle: OmrSessionHandle {
            handle: field(32)?,
            expires_unix: u64::from_le_bytes(raw[96..].try_into().ok()?),
        },
        salt: field(64)?,
    };
    session.is_usable(now).then_some(session)
}

pub(super) fn forget_session(drk: &drk::Drk) -> Result<(), String> {
    remove(drk, KEY_SESSION)
}

/// Remember that `height` holds a payment that did not fit its window. The scan
/// cursor is right below it, or lower when the window began there.
pub(super) fn save_overflow(drk: &drk::Drk, owner: &[u8; 32], height: u32) -> Result<(), String> {
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    let mut raw = owner.to_vec();
    raw.extend_from_slice(&scanned.to_le_bytes());
    raw.extend_from_slice(&height.to_le_bytes());
    write(drk, KEY_OVERFLOW, &raw)
}

/// The block at which UnifOMR had to stop.
///
/// It counts only while the scan cursor is where the stop left it and the
/// server is the same. Trial decryption that went on, a rollback and another
/// server each give UnifOMR a new chance.
pub(super) fn load_overflow(drk: &drk::Drk, owner: &[u8; 32]) -> Result<Option<u32>, String> {
    let Some(raw) = read(drk, KEY_OVERFLOW)? else {
        return Ok(None);
    };
    let (scanned, _) = drk.get_last_scanned_block().map_err(|e| e.to_string())?;
    let mut current = owner.to_vec();
    current.extend_from_slice(&scanned.to_le_bytes());
    match raw.strip_prefix(current.as_slice()) {
        Some(height) => {
            let height = <[u8; 4]>::try_from(height)
                .map_err(|_| String::from("saved UnifOMR overflow height is malformed"))?;
            Ok(Some(u32::from_le_bytes(height)))
        }
        None => {
            clear_overflow(drk)?;
            Ok(None)
        }
    }
}

/// After a rollback the window is another one, also when the cursor did not move.
pub(super) fn clear_overflow(drk: &drk::Drk) -> Result<(), String> {
    remove(drk, KEY_OVERFLOW)
}
