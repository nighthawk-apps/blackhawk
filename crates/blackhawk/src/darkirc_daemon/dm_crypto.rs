use super::*;

/// On-wire IRC PRIVMSG — imported directly from the upstream `darkirc` crate
/// (lib name `irc2`) so the struct is always byte-for-byte compatible with the
/// live network. The fields are: `version`, `msg_type`, `channel`, `nick`, `msg`.
pub use irc2::Privmsg;

/// Current upstream wire version emitted by `darkirc` clients.
pub(super) const PRIVMSG_VERSION: u8 = 0;
/// Plaintext/standard message type emitted by `darkirc` clients.
pub(super) const PRIVMSG_MSG_TYPE: u8 = 0;

// =====================================================================
// DarkIRC consensus parameters (must match bin/darkirc).
// Changing any of these is a hard fork vs the live network.
// =====================================================================

/// Epoch origin for DAG rotation (UTC midnight, 1 March 2025).
pub(super) const DARKIRC_INITIAL_GENESIS: u64 = 1_740_787_200_000;
/// DAG rotation period, in hours.
pub(super) const DARKIRC_HOURS_ROTATION: u64 = 1;
/// Genesis payload embedded in genesis events.
pub(super) const DARKIRC_GENESIS_CONTENTS: &[u8] = b"darkirc-v1";
/// How many rotating DAGs to retain locally (darkirc default).
pub(super) const DARKIRC_MAX_DAGS: usize = 24;

/// Convenience constructor for mobile send — upstream doesn't export one.
pub(super) fn new_privmsg(channel: String, nick: String, msg: String) -> Privmsg {
    Privmsg {
        version: PRIVMSG_VERSION,
        msg_type: PRIVMSG_MSG_TYPE,
        channel,
        nick,
        msg,
    }
}

pub(super) const MAX_PRIVMSG_FIELD_LEN: usize = 512;
pub(super) const MAX_NICK_LEN: usize = 24;

pub(super) static DARKIRC_DAGS_COUNT: AtomicU32 = AtomicU32::new(DARKIRC_MAX_DAGS as u32);
pub(super) static DARKIRC_FAST_MODE: AtomicBool = AtomicBool::new(false);

/// Configure DarkIRC DAG retention/sync parameters without breaking `start_darkirc`.
pub fn configure_darkirc(dags_count: u32, fast_mode: bool) {
    let clamped = if dags_count == 0 {
        DARKIRC_MAX_DAGS as u32
    } else {
        dags_count.min(DARKIRC_MAX_DAGS as u32)
    };
    DARKIRC_DAGS_COUNT.store(clamped, Ordering::Relaxed);
    DARKIRC_FAST_MODE.store(fast_mode, Ordering::Relaxed);
}

/// Contact saltboxes for DM encryption (channel/nick/msg), keyed by contact nick.
pub(super) static DM_CONTACTS: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<String, DmContactBoxes>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

pub(super) static LAST_SELF_NICK: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub(super) struct DmContactBoxes {
    my_secret: Zeroizing<[u8; 32]>,
    their_public: [u8; 32],
    saltbox: crypto_box::ChaChaBox,
    self_saltbox: crypto_box::ChaChaBox,
    ratchet_capable: AtomicBool,
    ratchet: Mutex<Option<crate::ratchet::RatchetSession>>,
}

impl Drop for DmContactBoxes {
    fn drop(&mut self) {
        self.my_secret.zeroize();
    }
}

/// Validate and register a DM contact in memory.
pub(crate) fn register_dm_contact_checked(
    nick: &str,
    my_secret: &[u8],
    their_public: &[u8],
) -> Result<(), String> {
    register_dm_contact_with_ratchet(nick, my_secret, their_public, false)
}

pub(super) fn register_dm_contact_with_ratchet(
    nick: &str,
    my_secret: &[u8],
    their_public: &[u8],
    ratchet_capable: bool,
) -> Result<(), String> {
    let clean_nick = nick.trim();
    if clean_nick.is_empty() {
        return Err("DM contact nick cannot be empty".into());
    }
    if clean_nick.starts_with('#') {
        return Err("DM contact nick cannot start with '#'".into());
    }
    let secret_arr: [u8; 32] = my_secret
        .try_into()
        .map_err(|_| format!("invalid DM secret key length: {}", my_secret.len()))?;
    let their_arr: [u8; 32] = their_public
        .try_into()
        .map_err(|_| format!("invalid DM public key length: {}", their_public.len()))?;
    let mut secret_zero = Zeroizing::new(secret_arr);
    let my_sk = crypto_box::SecretKey::from(*secret_zero);
    let their_pk = crypto_box::PublicKey::from_slice(their_public).map_err(|e| e.to_string())?;
    let my_pk = my_sk.public_key();
    let ratchet_persisted = current_datastore_path().is_some_and(|dir| {
        crate::ratchet::ratchet_state_path(&dir, &secret_zero, &their_arr).exists()
    });
    let mut contacts = DM_CONTACTS.write().map_err(|e| e.to_string())?;
    let existing_key = if contacts.contains_key(clean_nick) {
        Some(clean_nick.to_string())
    } else {
        contacts
            .keys()
            .find(|k| k.eq_ignore_ascii_case(clean_nick))
            .cloned()
    };
    // Preserve active RatchetSession and auto-upgrade flag when re-registering the same contact keys.
    if let Some(ref key) = existing_key {
        if let Some(existing) = contacts.get(key) {
            if *existing.my_secret == *secret_zero && existing.their_public == their_arr {
                if ratchet_capable || ratchet_persisted {
                    existing.ratchet_capable.store(true, Ordering::Release);
                }
                if key != clean_nick {
                    if let Some(moved) = contacts.remove(key) {
                        contacts.insert(clean_nick.to_string(), moved);
                    }
                }
                secret_zero.zeroize();
                return Ok(());
            }
        }
        // Same name ignoring case but other keys: a different person. Replacing it would drop
        // that contact's keys and ratchet echo. Only an exact-name match is a re-key.
        if key != clean_nick {
            secret_zero.zeroize();
            return Err("DM contact name collides with an existing contact (case differs)".into());
        }
        if let Some(replaced) = contacts.remove(key) {
            crate::ratchet::remove_contact_echo(&replaced.my_secret, &replaced.their_public);
        }
    }
    let boxes = DmContactBoxes {
        my_secret: Zeroizing::new(*secret_zero),
        their_public: their_arr,
        saltbox: crypto_box::ChaChaBox::new(&their_pk, &my_sk),
        self_saltbox: crypto_box::ChaChaBox::new(&my_pk, &my_sk),
        ratchet_capable: AtomicBool::new(ratchet_capable || ratchet_persisted),
        ratchet: Mutex::new(None),
    };
    secret_zero.zeroize();
    contacts.insert(clean_nick.to_string(), boxes);
    Ok(())
}

/// Register a DM contact in memory for UniFFI callers (never touches disk).
/// The error names the failure (empty nick, bad key length) and does not include key bytes.
pub fn register_dm_contact(
    nick: String,
    mut my_secret: Vec<u8>,
    their_public: Vec<u8>,
) -> Result<(), crate::DarkfiWalletNativeError> {
    let result = register_dm_contact_with_ratchet(&nick, &my_secret, &their_public, false);
    my_secret.zeroize();
    result.map_err(|e| {
        tracing::warn!(target: "darkirc", "register_dm_contact skipped: {e}");
        crate::DarkfiWalletNativeError::CryptoError(e)
    })
}

/// Register a DM contact with explicit Nighthawk Double Ratchet opt-in (`&dr=1`).
/// Stock upstream `darkirc` contacts keep `ratchet_capable = false` until upgraded by an incoming `NHDR1:` message.
pub fn register_dm_contact_ex(
    nick: String,
    mut my_secret: Vec<u8>,
    their_public: Vec<u8>,
    ratchet_capable: bool,
) -> Result<(), crate::DarkfiWalletNativeError> {
    let result =
        register_dm_contact_with_ratchet(&nick, &my_secret, &their_public, ratchet_capable);
    my_secret.zeroize();
    result.map_err(|e| {
        tracing::warn!(target: "darkirc", "register_dm_contact_ex skipped: {e}");
        crate::DarkfiWalletNativeError::CryptoError(e)
    })
}

/// Unregister a DM contact from memory (zeroizing stored secret on drop).
pub fn unregister_dm_contact(nick: String) {
    let clean = nick.trim();
    if clean.is_empty() {
        return;
    }
    if let Ok(mut contacts) = DM_CONTACTS.write() {
        let key = if contacts.contains_key(clean) {
            Some(clean.to_string())
        } else {
            contacts
                .keys()
                .find(|k| k.eq_ignore_ascii_case(clean))
                .cloned()
        };
        if let Some(k) = key {
            if let Some(removed) = contacts.remove(&k) {
                crate::ratchet::remove_contact_echo(&removed.my_secret, &removed.their_public);
            }
        }
    }
}

/// Clear all registered DM contacts from memory (zeroizing secrets on drop).
pub fn clear_dm_contacts() {
    if let Ok(mut contacts) = DM_CONTACTS.write() {
        contacts.clear();
    }
    if let Ok(mut self_nick) = LAST_SELF_NICK.lock() {
        self_nick.zeroize();
    }
    crate::ratchet::clear_outgoing_echo_cache();
}

pub(super) fn load_dm_contacts_from_datastore(dir: &std::path::Path) {
    DM_LEGACY_BUNDLE_LOADED.store(true, Ordering::Release);
    let path = dir.join("darkirc_crypto_bundle.json");
    let Ok(mut raw) = std::fs::read_to_string(&path) else {
        return;
    };
    for (nick, mut sk, pk) in parse_dm_contacts_json(&raw) {
        let _ = register_dm_contact_checked(&nick, &sk, &pk);
        sk.zeroize();
    }
    // The legacy bundle holds DM private keys. Overwrite, unlink, and keep in memory only.
    let _ = std::fs::write(&path, vec![0u8; raw.len()]);
    let _ = std::fs::remove_file(&path);
    raw.zeroize();
}

pub(super) fn parse_dm_contacts_json(raw: &str) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    // Minimal parse of DarkircCryptoBundle.contacts without a serde_json dep.
    let mut out = Vec::new();
    let Some(arr) = raw.split("\"contacts\"").nth(1) else {
        return out;
    };
    for chunk in arr.split('{').skip(1) {
        let Some(end) = chunk.find('}') else {
            continue;
        };
        let obj = &chunk[..end];
        let nick = json_string_field(obj, "nick");
        let secret = json_string_field(obj, "myDmChachaSecretBase58")
            .or_else(|| json_string_field(obj, "my_dm_chacha_secret_base58"));
        let public = json_string_field(obj, "dmChachaPublicBase58")
            .or_else(|| json_string_field(obj, "dm_chacha_public_base58"));
        if let (Some(nick), Some(secret), Some(public)) = (nick, secret, public) {
            if let (Ok(sk), Ok(pk)) = (
                bs58::decode(secret).into_vec(),
                bs58::decode(public).into_vec(),
            ) {
                if sk.len() == 32 && pk.len() == 32 {
                    out.push((nick.to_string(), sk, pk));
                }
            }
        }
    }
    out
}

pub(super) fn json_string_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let rest = obj.split(&pat).nth(1)?;
    let rest = rest.trim_start_matches([' ', ':', '\t']);
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

pub(super) fn ensure_legacy_dm_contacts_loaded() {
    if DM_LEGACY_BUNDLE_LOADED.load(Ordering::Acquire) {
        return;
    }
    if let Some(dir) = current_datastore_path() {
        load_dm_contacts_from_datastore(&dir);
    }
}

pub(super) struct PresentedPrivmsg {
    pub(super) channel: String,
    pub(super) nick: String,
    pub(super) msg: String,
    pub(super) is_outgoing: bool,
}

/// Attempt to decrypt a DM against in-memory `DM_CONTACTS`.
/// Returns `None` if no registered contact decrypts the payload or if the
/// decrypted channel sentinel does not match `[0x00; MAX_NICK_LEN]`.
pub(super) fn try_decrypt_privmsg(privmsg: &Privmsg) -> Option<PresentedPrivmsg> {
    ensure_legacy_dm_contacts_loaded();
    let contacts = DM_CONTACTS.read().ok()?;
    let channel_ct = bs58::decode(&privmsg.channel).into_vec().ok()?;
    let nick_ct = bs58::decode(&privmsg.nick).into_vec().ok()?;
    let msg_ct = bs58::decode(&privmsg.msg).into_vec().ok()?;
    let self_nick = LAST_SELF_NICK.lock().map(|g| g.clone()).unwrap_or_default();
    for (name, contact) in contacts.iter() {
        let Some(channel_dec) = irc2::crypto::saltbox::try_decrypt(&contact.saltbox, &channel_ct)
        else {
            continue;
        };
        if channel_dec.as_slice() != [0x00; MAX_NICK_LEN] {
            continue;
        }
        let outgoing = irc2::crypto::saltbox::try_decrypt(&contact.self_saltbox, &nick_ct)
            .is_some_and(|n| n.as_slice() == [0x00; MAX_NICK_LEN]);
        let Some(msg_dec) = irc2::crypto::saltbox::try_decrypt(&contact.saltbox, &msg_ct) else {
            continue;
        };
        let outer_text = String::from_utf8_lossy(&msg_dec).into_owned();
        let final_msg = if outer_text.starts_with(crate::ratchet::NHDR_PREFIX) {
            contact.ratchet_capable.store(true, Ordering::Release);
            let dir = current_datastore_path();
            if outgoing {
                match crate::ratchet::lookup_outgoing_echo(
                    dir.as_deref(),
                    &contact.my_secret,
                    &contact.their_public,
                    &outer_text,
                ) {
                    Some(pt) => pt,
                    None => continue,
                }
            } else {
                let mut guard = match contact.ratchet.lock() {
                    Ok(g) => g,
                    Err(_) => continue,
                };
                if guard.is_none() {
                    match crate::ratchet::load_or_init_ratchet_session(
                        dir.as_deref(),
                        &contact.my_secret,
                        &contact.their_public,
                    ) {
                        Ok(s) => *guard = Some(s),
                        Err(_) => continue,
                    }
                }
                let Some(sess) = guard.as_mut() else {
                    continue;
                };
                let pt = match sess.decrypt(&outer_text) {
                    Ok(pt) => pt,
                    Err(_) => continue,
                };
                if let Some(d) = dir.as_deref() {
                    if let Err(e) = crate::ratchet::save_ratchet_session(
                        d,
                        &contact.my_secret,
                        &contact.their_public,
                        sess,
                    ) {
                        tracing::warn!(target: "darkirc", "failed to persist inbound ratchet state: {e}");
                    }
                }
                String::from_utf8_lossy(&pt).into_owned()
            }
        } else if contact.ratchet_capable.load(Ordering::Acquire)
            || current_datastore_path().is_some_and(|d| {
                crate::ratchet::ratchet_state_path(&d, &contact.my_secret, &contact.their_public)
                    .exists()
            })
        {
            // Prevent downgrade to static saltbox once Double Ratchet is active for this contact.
            continue;
        } else {
            outer_text
        };
        return Some(PresentedPrivmsg {
            channel: name.clone(),
            nick: if outgoing && !self_nick.is_empty() {
                self_nick
            } else {
                name.clone()
            },
            msg: final_msg,
            is_outgoing: outgoing,
        });
    }
    None
}

/// Decrypt a DM using in-memory `DM_CONTACTS`, or pass a public `#channel` through.
/// Undecryptable foreign DMs return `None` and are dropped cleanly.
pub(super) fn present_privmsg(privmsg: Privmsg) -> Option<PresentedPrivmsg> {
    if privmsg.channel.starts_with('#') {
        let self_nick = LAST_SELF_NICK
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let is_outgoing = !self_nick.is_empty() && privmsg.nick == self_nick;
        return Some(PresentedPrivmsg {
            channel: privmsg.channel,
            nick: privmsg.nick,
            msg: privmsg.msg,
            is_outgoing,
        });
    }
    try_decrypt_privmsg(&privmsg)
}

/// Encrypt channel, nick, and message for DMs exactly as upstream `try_encrypt`.
///
/// Protocol note (upstream `irc2::crypto::saltbox` wire format): `channel`, `nick`,
/// and `msg` are encrypted as three independent XChaCha20-Poly1305 ciphertexts with
/// no cross-field AAD binding (preserving exact compatibility with upstream `darkirc`
/// nodes and desktop/mobile peers). Do not alter this wire format without an upstream
/// protocol bump.
pub(super) fn try_encrypt_privmsg(privmsg: &mut Privmsg) -> Result<String, String> {
    let trimmed_channel = privmsg.channel.trim();
    if trimmed_channel.starts_with('#') {
        if trimmed_channel.len() != privmsg.channel.len() {
            privmsg.channel = trimmed_channel.to_string();
        }
        return Ok(privmsg.channel.clone());
    }
    ensure_legacy_dm_contacts_loaded();
    let contacts = DM_CONTACTS.read().map_err(|e| e.to_string())?;
    let Some((canonical_name, contact)) = contacts.get_key_value(trimmed_channel).or_else(|| {
        contacts
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(trimmed_channel))
    }) else {
        return Err(
            "DM contact is not registered; refusing plaintext channel/nick on the wire".into(),
        );
    };
    let canonical_channel = canonical_name.clone();
    let dir = current_datastore_path();
    let ratchet_enabled = contact.ratchet_capable.load(Ordering::Acquire)
        || dir.as_deref().is_some_and(|d| {
            let exists =
                crate::ratchet::ratchet_state_path(d, &contact.my_secret, &contact.their_public)
                    .exists();
            if exists {
                contact.ratchet_capable.store(true, Ordering::Release);
            }
            exists
        });
    let payload_for_saltbox = if ratchet_enabled {
        let mut guard = contact
            .ratchet
            .lock()
            .map_err(|_| "ratchet lock poisoned".to_string())?;
        if guard.is_none() {
            let sess = crate::ratchet::load_or_init_ratchet_session(
                dir.as_deref(),
                &contact.my_secret,
                &contact.their_public,
            )?;
            *guard = Some(sess);
        }
        let sess = guard
            .as_mut()
            .ok_or_else(|| "ratchet session missing".to_string())?;
        let mut next_sess = sess.clone();
        let nhdr_wire = next_sess.encrypt(privmsg.msg.as_bytes())?;
        if let Some(d) = dir.as_deref() {
            crate::ratchet::save_ratchet_session(
                d,
                &contact.my_secret,
                &contact.their_public,
                &next_sess,
            )?;
        }
        *sess = next_sess;
        crate::ratchet::store_outgoing_echo(
            dir.as_deref(),
            &contact.my_secret,
            &contact.their_public,
            &nhdr_wire,
            &privmsg.msg,
        );
        nhdr_wire
    } else {
        privmsg.msg.clone()
    };
    privmsg.channel = irc2::crypto::saltbox::encrypt(&contact.saltbox, &[0x00; MAX_NICK_LEN]);
    privmsg.nick = irc2::crypto::saltbox::encrypt(&contact.self_saltbox, &[0x00; MAX_NICK_LEN]);
    privmsg.msg = irc2::crypto::saltbox::encrypt(&contact.saltbox, payload_for_saltbox.as_bytes());
    Ok(canonical_channel)
}
