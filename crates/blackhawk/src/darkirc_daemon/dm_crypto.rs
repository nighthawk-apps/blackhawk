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
    /// ML-KEM-768 key from the contact's signed card. Present: a Nighthawk
    /// contact, and every DM goes through the post-quantum Double Ratchet.
    /// Absent: a stock DarkIRC contact, plain saltbox DMs.
    their_pq: Option<Vec<u8>>,
    ratchet: Mutex<Option<crate::ratchet::RatchetSession>>,
}

impl Drop for DmContactBoxes {
    fn drop(&mut self) {
        self.my_secret.zeroize();
    }
}

/// Validate and register a DM contact in memory.
fn register_dm_contact_inner(
    nick: &str,
    my_secret: &[u8],
    their_public: &[u8],
    their_pq: Option<&[u8]>,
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
    if their_pq.is_some_and(|key| !blackhawk_pq::dm::is_valid_public_key(key)) {
        return Err("invalid ML-KEM-768 contact key".into());
    }
    let mut secret_zero = Zeroizing::new(secret_arr);
    if *secret_zero == [0u8; 32] {
        return Err("the DM secret key is empty".into());
    }
    let my_sk = crypto_box::SecretKey::from(*secret_zero);
    let their_pk = crypto_box::PublicKey::from_slice(their_public).map_err(|e| e.to_string())?;
    // Everyone can compute the shared key of a small-order public key.
    crate::ratchet::dh_shared(&secret_zero, &their_arr)?;
    let my_pk = my_sk.public_key();
    let mut contacts = DM_CONTACTS.write().map_err(|e| e.to_string())?;
    let existing_key = if contacts.contains_key(clean_nick) {
        Some(clean_nick.to_string())
    } else {
        contacts
            .keys()
            .find(|k| k.eq_ignore_ascii_case(clean_nick))
            .cloned()
    };
    // Re-registering the same keys keeps the live ratchet session.
    if let Some(ref key) = existing_key {
        if let Some(existing) = contacts.get(key) {
            if *existing.my_secret == *secret_zero
                && existing.their_public == their_arr
                && existing.their_pq.as_deref() == their_pq
            {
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
        their_pq: their_pq.map(<[u8]>::to_vec),
        ratchet: Mutex::new(None),
    };
    secret_zero.zeroize();
    contacts.insert(clean_nick.to_string(), boxes);
    Ok(())
}

/// Register a DM contact in memory (never touches disk). Pass the ML-KEM-768
/// key from a Nighthawk contact's signed card to use the post-quantum Double
/// Ratchet; pass `None` for a stock DarkIRC contact (plain saltbox DMs).
/// The error names the failure and never includes key bytes.
pub fn register_dm_contact(
    nick: String,
    mut my_secret: Vec<u8>,
    their_public: Vec<u8>,
    their_pq_public: Option<Vec<u8>>,
) -> Result<(), crate::DarkfiWalletNativeError> {
    let result =
        register_dm_contact_inner(&nick, &my_secret, &their_public, their_pq_public.as_deref());
    my_secret.zeroize();
    result.map_err(|e| {
        tracing::warn!(target: "darkirc", "register_dm_contact skipped: {e}");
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

pub(super) struct PresentedPrivmsg {
    /// Chat key of the contact, when the message went through the ratchet.
    pub(super) peer: Option<[u8; 32]>,
    pub(super) channel: String,
    pub(super) nick: String,
    pub(super) msg: String,
    pub(super) is_outgoing: bool,
    /// Delivery id of an enveloped text ([`super::delivery`]).
    pub(super) message_id: Option<String>,
    /// Set when this is an acknowledgement of our message with this id.
    pub(super) ack_for: Option<String>,
}

/// Attempt to decrypt a DM against in-memory `DM_CONTACTS`.
/// Returns `None` if no registered contact decrypts the payload or if the
/// decrypted channel sentinel does not match `[0x00; MAX_NICK_LEN]`.
pub(super) fn try_decrypt_privmsg(privmsg: &Privmsg) -> Option<PresentedPrivmsg> {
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
        // Envelopes count only inside the ratchet, so a plain-saltbox sender
        // cannot fake a delivery acknowledgement.
        let via_ratchet = outer_text.starts_with(crate::ratchet::NHDR_PREFIX);
        let final_msg = if via_ratchet {
            // Only a contact whose card gave us an ML-KEM key has a ratchet.
            let Some(their_pq) = contact.their_pq.as_deref() else {
                continue;
            };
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
                        their_pq,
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
        } else if contact.their_pq.is_some() {
            // A Nighthawk contact only speaks through the ratchet: refuse a
            // downgrade to static saltbox.
            continue;
        } else {
            outer_text
        };
        let (msg, message_id, ack_for) = match via_ratchet {
            true => match super::delivery::parse(&final_msg) {
                super::delivery::Inner::Text { id, text } => {
                    (text.to_string(), Some(id.to_string()), None)
                }
                super::delivery::Inner::Ack { id } => (String::new(), None, Some(id.to_string())),
                super::delivery::Inner::Plain(_) => (final_msg, None, None),
            },
            false => (final_msg, None, None),
        };
        return Some(PresentedPrivmsg {
            peer: via_ratchet.then_some(contact.their_public),
            channel: name.clone(),
            nick: if outgoing && !self_nick.is_empty() {
                self_nick
            } else {
                name.clone()
            },
            msg,
            is_outgoing: outgoing,
            message_id,
            ack_for,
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
            peer: None,
            channel: privmsg.channel,
            nick: privmsg.nick,
            msg: privmsg.msg,
            is_outgoing,
            message_id: None,
            ack_for: None,
        });
    }
    try_decrypt_privmsg(&privmsg)
}

/// True when a DM to `channel` goes through the Double Ratchet, i.e. the
/// contact is a Nighthawk peer and can acknowledge delivery.
pub(super) fn dm_contact_uses_ratchet(channel: &str) -> bool {
    dm_contact_ratchet_key(channel).is_some()
}

/// Chat key and registered name of a contact with a Double Ratchet.
pub(super) fn dm_contact_ratchet_key(channel: &str) -> Option<([u8; 32], String)> {
    let trimmed = channel.trim();
    if trimmed.starts_with('#') {
        return None;
    }
    let contacts = DM_CONTACTS.read().ok()?;
    let (name, contact) = contacts.get_key_value(trimmed).or_else(|| {
        contacts
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
    })?;
    contact.their_pq.as_ref()?;
    Some((contact.their_public, name.clone()))
}

/// Names of all contacts with a Double Ratchet, by chat key.
pub(super) fn ratchet_contacts() -> std::collections::BTreeMap<[u8; 32], String> {
    let Ok(contacts) = DM_CONTACTS.read() else {
        return Default::default();
    };
    contacts
        .iter()
        .filter(|(_, contact)| contact.their_pq.is_some())
        .map(|(name, contact)| (contact.their_public, name.clone()))
        .collect()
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
    let payload_for_saltbox = if let Some(their_pq) = contact.their_pq.as_deref() {
        let mut guard = contact
            .ratchet
            .lock()
            .map_err(|_| "ratchet lock poisoned".to_string())?;
        if guard.is_none() {
            let sess = crate::ratchet::load_or_init_ratchet_session(
                dir.as_deref(),
                &contact.my_secret,
                &contact.their_public,
                their_pq,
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
        // Our own acknowledgements and clue keys are never shown, so they stay
        // out of the bounded echo cache, where they would evict sent texts.
        if !super::delivery::is_hidden(&privmsg.msg) {
            crate::ratchet::store_outgoing_echo(
                &contact.my_secret,
                &contact.their_public,
                &nhdr_wire,
                &privmsg.msg,
            );
        }
        nhdr_wire
    } else {
        privmsg.msg.clone()
    };
    privmsg.channel = irc2::crypto::saltbox::encrypt(&contact.saltbox, &[0x00; MAX_NICK_LEN]);
    privmsg.nick = irc2::crypto::saltbox::encrypt(&contact.self_saltbox, &[0x00; MAX_NICK_LEN]);
    privmsg.msg = irc2::crypto::saltbox::encrypt(&contact.saltbox, payload_for_saltbox.as_bytes());
    Ok(canonical_channel)
}
