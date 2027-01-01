//! Wallet-level Double Ratchet for Nighthawk DarkIRC DMs (`NHDR1:`).
//!
//! Layered *inside* upstream `irc2::crypto::saltbox` (`ChaChaBox`) so the outer
//! DarkIRC EventGraph wire format and relays remain 100% upstream-compatible.
//! Stock upstream `darkirc` peers continue using plain `saltbox` DMs; Nighthawk
//! peers with ratchet capability (via `&dr=1` contact card or automatic upgrade
//! on first `NHDR1:` message) get per-message symmetric and per-turn X25519 DH
//! forward secrecy.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crypto_box::{ChaChaBox, PublicKey, SecretKey};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const NHDR_PREFIX: &str = "NHDR1:";
/// Version 3: every session is post-quantum (ML-KEM-768 + X25519) and every
/// plaintext is padded ([`pad`]). Versions 1 and 2 are rejected.
const HEADER_VERSION: u8 = 3;
const FLAG_INIT: u8 = 0x01;
/// The sender's ML-KEM-768 ciphertext follows the header (and is authenticated
/// with it): on every init message, and on the initiator's messages until it
/// hears from the responder after the first DH step.
const FLAG_PQ_CT: u8 = 0x02;
const PQ_CT_LEN: usize = blackhawk_pq::dm::CIPHERTEXT_LEN;
const PQ_INIT_LABEL: &[u8] = b"NH-DR-PQ-Init-v1";
const PQ_ROOT_LABEL: &[u8] = b"NH-DR-PQ-Root-v1";
const HEADER_LEN: usize = 1 + 1 + 32 + 4 + 4; // ver(1) + flags(1) + dh_pub(32) + pn(4) + n(4)
/// Skipped message keys kept per session, oldest evicted first (libsignal's
/// `MAX_MESSAGE_KEYS`). It must hold a whole [`MAX_FAST_FORWARD`] gap: live relay
/// and history sync deliver DMs out of order, so the keys a gap skips over are
/// needed by the older events that arrive after it. A smaller cache dropped them
/// in the same decrypt, and the saved state made that loss permanent.
const MAX_SKIP: usize = 2000;
/// Largest counter gap a decrypt will walk. Messages sent while the peer was
/// offline can be lost on DarkIRC (never relayed again once the DAG rotates);
/// before this bound a gap above 100 wedged the contact, as every later message
/// failed with "exceed limit". Reaching the ratchet already requires the
/// contact's outer saltbox key, so only the contact can make us walk the chain.
const MAX_FAST_FORWARD: usize = MAX_SKIP;
const _: () = assert!(MAX_FAST_FORWARD <= MAX_SKIP);
const STATE_FILE_MAGIC: &[u8; 6] = b"NHDRST";
/// Every padded plaintext is a multiple of this: a 2-byte length, the
/// 512-byte DarkIRC message cap, and 32 bytes for the delivery envelope
/// (`NHMSG1:<16 hex>:`, 24 bytes). Texts, acknowledgements and call frames
/// all fit one block, so every Nighthawk ratchet message has the same size.
const PAD_BLOCK: usize = 2 + 512 + 32;

/// `len (u16 BE) || plaintext || zeros`, rounded up to whole [`PAD_BLOCK`]s.
fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let len = u16::try_from(plaintext.len()).map_err(|_| "NHDR plaintext too long".to_string())?;
    let blocks = (plaintext.len() + 2).div_ceil(PAD_BLOCK);
    let mut out = Zeroizing::new(vec![0u8; blocks * PAD_BLOCK]);
    out[..2].copy_from_slice(&len.to_be_bytes());
    out[2..2 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Inverse of [`pad`]. Rejects a wrong block size, a length past the end, a
/// spare block of padding, or non-zero padding, so one plaintext has exactly
/// one valid padded form.
fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if padded.is_empty() || !padded.len().is_multiple_of(PAD_BLOCK) {
        return Err("NHDR padding has the wrong size".into());
    }
    let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
    let end = 2 + len;
    // `pad` uses the fewest whole blocks that hold the length and text.
    if end.div_ceil(PAD_BLOCK) * PAD_BLOCK != padded.len() {
        return Err("non-canonical NHDR padding length".into());
    }
    if padded[end..].iter().any(|&b| b != 0) {
        return Err("malformed NHDR padding".into());
    }
    Ok(Zeroizing::new(padded[2..end].to_vec()))
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SkippedEntry {
    dh_pub: [u8; 32],
    n: u32,
    is_init: bool,
    key: [u8; 32],
}

/// Mix a post-quantum shared secret into a chain or root key.
fn pq_mix(key: &[u8; 32], shared: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(label);
    h.update(shared);
    *h.finalize().as_bytes()
}

/// The post-quantum half of a session. Each side encapsulates to the other's
/// ML-KEM-768 card key at init: its secret keys this side's init send chain,
/// and the initiator's also keys the root, so every later key depends on it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct PqState {
    /// Our X25519 DM secret: the ML-KEM decapsulation key is derived from it.
    my_dm_secret: [u8; 32],
    /// The ciphertext we attach until the contact has it.
    my_ct: [u8; PQ_CT_LEN],
    /// We have decapsulated the contact's ciphertext.
    peer_seen: bool,
}

/// Persistent per-contact Double Ratchet session state.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RatchetSession {
    is_initiator: bool,
    root_key: [u8; 32],
    dhs_secret: [u8; 32],
    dhs_public: [u8; 32],
    dhr_public: Option<[u8; 32]>,
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    init_send_ck: Option<[u8; 32]>,
    init_recv_ck: Option<[u8; 32]>,
    init_send_n: u32,
    init_recv_n: u32,
    ns: u32,
    nr: u32,
    pn: u32,
    pq: PqState,
    #[zeroize(skip)]
    skipped: VecDeque<SkippedEntry>,
    #[zeroize(skip)]
    skipped_index: HashMap<([u8; 32], u32, bool), usize>,
}

/// Deterministic X25519 shared secret extraction via `crypto_box::ChaChaBox`
/// (same Curve25519 scalar multiplication + HSalsa20 key schedule used by
/// DarkIRC `saltbox`), domain-separated with BLAKE3, rejecting small-order points.
pub(crate) fn dh_shared(
    my_sk_bytes: &[u8; 32],
    their_pk_bytes: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    if crate::x25519_public_key_is_small_order(their_pk_bytes) {
        return Err("rejected small-order X25519 DH public key".to_string());
    }
    let sk = SecretKey::from(*my_sk_bytes);
    let pk =
        PublicKey::from_slice(their_pk_bytes).map_err(|_| "invalid DH public key".to_string())?;
    let zero_nonce = XNonce::from([0u8; 24]);
    let sealed = ChaChaBox::new(&pk, &sk)
        .encrypt(&zero_nonce, b"NH-DR-X25519-DH-v1".as_ref())
        .map_err(|_| "DH derive failed".to_string())?;
    let mut h = blake3::Hasher::new();
    h.update(b"NH-DR-DH-Extract-v1");
    h.update(&sealed);
    Ok(Zeroizing::new(*h.finalize().as_bytes()))
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h1 = blake3::Hasher::new_keyed(rk);
    h1.update(b"NH-DR-RK-v1");
    h1.update(dh_out);
    let new_rk = *h1.finalize().as_bytes();

    let mut h2 = blake3::Hasher::new_keyed(rk);
    h2.update(b"NH-DR-CK-v1");
    h2.update(dh_out);
    let new_ck = *h2.finalize().as_bytes();
    (new_rk, new_ck)
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h1 = blake3::Hasher::new_keyed(ck);
    h1.update(b"NH-DR-Chain-Next-v1");
    let next_ck = *h1.finalize().as_bytes();

    let mut h2 = blake3::Hasher::new_keyed(ck);
    h2.update(b"NH-DR-MsgKey-v1");
    let msg_key = *h2.finalize().as_bytes();
    (next_ck, msg_key)
}

fn aead_seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "ratchet encrypt failed".to_string())?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn aead_open(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if data.len() < 24 + 16 {
        return Err("ratchet ciphertext truncated".into());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&data[..24]),
            Payload {
                msg: &data[24..],
                aad,
            },
        )
        .map_err(|_| "ratchet decrypt failed".to_string())?;
    Ok(Zeroizing::new(plain))
}

impl RatchetSession {
    /// Initialize a fresh session from a contact's static X25519 key and the
    /// ML-KEM-768 key from their signed card.
    pub fn init(
        my_secret: &[u8; 32],
        their_public: &[u8; 32],
        their_pq_public: &[u8],
    ) -> Result<Self, String> {
        let my_sk = SecretKey::from(*my_secret);
        let my_pub = my_sk.public_key().to_bytes();
        let base = dh_shared(my_secret, their_public)?;

        let (lo_pk, hi_pk) = if my_pub <= *their_public {
            (&my_pub, their_public)
        } else {
            (their_public, &my_pub)
        };
        let mut h_rk = blake3::Hasher::new_keyed(&base);
        h_rk.update(b"NH-DR-Root0-v1");
        h_rk.update(lo_pk);
        h_rk.update(hi_pk);
        let root_key = *h_rk.finalize().as_bytes();

        let mut h_send = blake3::Hasher::new_keyed(&root_key);
        h_send.update(b"NH-DR-InitCK-v1");
        h_send.update(&my_pub);
        h_send.update(their_public);
        let init_send_ck = *h_send.finalize().as_bytes();

        let mut h_recv = blake3::Hasher::new_keyed(&root_key);
        h_recv.update(b"NH-DR-InitCK-v1");
        h_recv.update(their_public);
        h_recv.update(&my_pub);
        let init_recv_ck = *h_recv.finalize().as_bytes();

        // Post-quantum: our encapsulation keys our send chain, and as initiator
        // the root too. The contact mixes the same secret in when our ciphertext
        // arrives.
        let is_initiator = my_pub <= *their_public;
        let (my_ct, pq_shared) = blackhawk_pq::dm::encapsulate(their_pq_public)?;
        let init_send_ck = pq_mix(&init_send_ck, &pq_shared, PQ_INIT_LABEL);
        let root_key = if is_initiator {
            pq_mix(&root_key, &pq_shared, PQ_ROOT_LABEL)
        } else {
            root_key
        };

        let eph = SecretKey::generate(&mut rand::rngs::OsRng);
        let dhs_public = eph.public_key().to_bytes();
        let dhs_secret = eph.to_bytes();

        Ok(Self {
            is_initiator,
            root_key,
            dhs_secret,
            dhs_public,
            dhr_public: None,
            cks: None,
            ckr: None,
            init_send_ck: Some(init_send_ck),
            init_recv_ck: Some(init_recv_ck),
            init_send_n: 0,
            init_recv_n: 0,
            ns: 0,
            nr: 0,
            pn: 0,
            pq: PqState {
                my_dm_secret: *my_secret,
                my_ct,
                peer_seen: false,
            },
            skipped: VecDeque::new(),
            skipped_index: HashMap::new(),
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<String, String> {
        let (flags, dh_pub, pn, n, msg_key) = if self.cks.is_some() {
            let ck = self
                .cks
                .as_mut()
                .ok_or_else(|| "missing send chain".to_string())?;
            let (next_ck, mk) = kdf_ck(ck);
            *ck = next_ck;
            let cur_n = self.ns;
            self.ns = self
                .ns
                .checked_add(1)
                .ok_or_else(|| "ratchet send counter overflow".to_string())?;
            (0u8, self.dhs_public, self.pn, cur_n, Zeroizing::new(mk))
        } else if let Some(dhr) = self
            .dhr_public
            .filter(|_| self.ckr.is_some() || self.is_initiator)
        {
            // Either we already processed a peer `flags == 0` DH step (`ckr.is_some()`),
            // or we are the deterministic initiator taking the first post-init DH step.
            // Keeping the responder on `init_send_ck` until it receives a `flags == 0`
            // message prevents crossed post-init sends from racing on unacknowledged keys.
            let fresh = SecretKey::generate(&mut rand::rngs::OsRng);
            let fresh_pub = fresh.public_key().to_bytes();
            let fresh_sk = Zeroizing::new(fresh.to_bytes());
            let dh_out = dh_shared(&fresh_sk, &dhr)?;
            let (new_rk, mut ck) = kdf_rk(&self.root_key, &dh_out);
            self.root_key = new_rk;
            self.dhs_secret = *fresh_sk;
            self.dhs_public = fresh_pub;
            self.pn = self.ns;
            self.ns = 1;
            if let Some(mut old_init) = self.init_send_ck.take() {
                old_init.zeroize();
            }
            let (next_ck, mk) = kdf_ck(&ck);
            ck.zeroize();
            self.cks = Some(next_ck);
            (0u8, self.dhs_public, self.pn, 0u32, Zeroizing::new(mk))
        } else {
            // Initial pre-reply phase: encrypt under directional init_send_ck
            // while advertising our initial ephemeral `dhs_public`.
            let ck = self
                .init_send_ck
                .as_mut()
                .ok_or_else(|| "missing initial send chain".to_string())?;
            let (next_ck, mk) = kdf_ck(ck);
            *ck = next_ck;
            let cur_n = self.init_send_n;
            self.init_send_n = self
                .init_send_n
                .checked_add(1)
                .ok_or_else(|| "ratchet init send overflow".to_string())?;
            (FLAG_INIT, self.dhs_public, 0u32, cur_n, Zeroizing::new(mk))
        };

        let attach_ct = flags == FLAG_INIT || (self.is_initiator && self.ckr.is_none());
        let flags = if attach_ct { flags | FLAG_PQ_CT } else { flags };
        let mut aad = Vec::with_capacity(HEADER_LEN + PQ_CT_LEN);
        aad.push(HEADER_VERSION);
        aad.push(flags);
        aad.extend_from_slice(&dh_pub);
        aad.extend_from_slice(&pn.to_be_bytes());
        aad.extend_from_slice(&n.to_be_bytes());
        if attach_ct {
            aad.extend_from_slice(&self.pq.my_ct);
        }

        let sealed = aead_seal(&msg_key, &pad(plaintext)?, &aad)?;
        let mut wire = aad;
        wire.extend_from_slice(&sealed);
        Ok(format!(
            "{NHDR_PREFIX}{}",
            bs58::encode(&wire).into_string()
        ))
    }

    pub fn decrypt(&mut self, wire_text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        unpad(&self.decrypt_padded(wire_text)?)
    }

    fn decrypt_padded(&mut self, wire_text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let b58 = wire_text
            .strip_prefix(NHDR_PREFIX)
            .ok_or_else(|| "not an NHDR1 payload".to_string())?;
        let raw = bs58::decode(b58)
            .into_vec()
            .map_err(|_| "invalid NHDR1 base58".to_string())?;
        if raw.len() < HEADER_LEN + 24 + 16 {
            return Err("NHDR1 payload too short".into());
        }
        let header = &raw[..HEADER_LEN];
        if header[0] != HEADER_VERSION {
            return Err(format!("unsupported NHDR version {}", header[0]));
        }
        let flags = header[1];
        if (flags & !(FLAG_INIT | FLAG_PQ_CT)) != 0 {
            return Err(format!("unsupported NHDR flags {flags:#04x}"));
        }
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&header[2..34]);
        let pn = u32::from_be_bytes([header[34], header[35], header[36], header[37]]);
        let n = u32::from_be_bytes([header[38], header[39], header[40], header[41]]);
        let has_ct = (flags & FLAG_PQ_CT) != 0;
        let body_start = HEADER_LEN + if has_ct { PQ_CT_LEN } else { 0 };
        if raw.len() < body_start + 24 + 16 {
            return Err("NHDR1 payload too short".into());
        }
        let aad = &raw[..body_start];
        let body = &raw[body_start..];
        let is_init = (flags & FLAG_INIT) != 0;

        if !self.pq.peer_seen {
            if has_ct {
                // Absorb the contact's ciphertext on a copy, kept only if the
                // message authenticates.
                let mut next = self.clone();
                next.absorb_peer_ct(&raw[HEADER_LEN..body_start])?;
                let pt = next.open_message(is_init, dh_pub, pn, n, body, aad)?;
                *self = next;
                return Ok(pt);
            }
            // Init chains, and the responder's root, need the contact's secret.
            if is_init || !self.is_initiator {
                return Err("missing post-quantum ciphertext".into());
            }
        }
        self.open_message(is_init, dh_pub, pn, n, body, aad)
    }

    /// Decapsulate the contact's ML-KEM ciphertext and mix it into the receive
    /// init chain and, for the responder, the root.
    fn absorb_peer_ct(&mut self, ct: &[u8]) -> Result<(), String> {
        let shared =
            blackhawk_pq::dm::DmKem::from_dm_secret(&self.pq.my_dm_secret).decapsulate(ct)?;
        if let Some(ck) = self.init_recv_ck.as_mut() {
            *ck = pq_mix(ck, &shared, PQ_INIT_LABEL);
        }
        if !self.is_initiator {
            self.root_key = pq_mix(&self.root_key, &shared, PQ_ROOT_LABEL);
        }
        self.pq.peer_seen = true;
        Ok(())
    }

    fn open_message(
        &mut self,
        is_init: bool,
        dh_pub: [u8; 32],
        pn: u32,
        n: u32,
        body: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        // 1. Check bounded skipped-key cache first; consume key only after AEAD succeeds.
        if let Some(mk) = self.peek_skipped(&dh_pub, n, is_init) {
            let pt = aead_open(&mk, body, aad)?;
            let _ = self.take_skipped(&dh_pub, n, is_init);
            return Ok(pt);
        }

        if is_init {
            let mut ck = self
                .init_recv_ck
                .ok_or_else(|| "initial receive chain missing".to_string())?;
            if n < self.init_recv_n {
                return Err("stale or replayed initial message".into());
            }
            if (n - self.init_recv_n) as usize > MAX_FAST_FORWARD {
                return Err("skipped initial messages exceed limit".into());
            }
            let mut cur_n = self.init_recv_n;
            let mut skipped_buf = Vec::new();
            while cur_n < n {
                let (next_ck, mk) = kdf_ck(&ck);
                ck = next_ck;
                skipped_buf.push((cur_n, mk));
                cur_n += 1;
            }
            let (next_ck, mk) = kdf_ck(&ck);
            let pt = aead_open(&mk, body, aad)?;
            // Commit state only after AEAD authentication succeeds.
            self.push_skipped_batch(
                skipped_buf
                    .into_iter()
                    .map(|(sn, sk)| (dh_pub, sn, true, sk)),
            );
            self.init_recv_ck = Some(next_ck);
            self.init_recv_n = cur_n
                .checked_add(1)
                .ok_or_else(|| "ratchet init recv overflow".to_string())?;
            if self.dhr_public.is_none() {
                self.dhr_public = Some(dh_pub);
            }
            return Ok(pt);
        }

        // 2. Standard Double Ratchet message (`flags == 0`).
        let need_dh_step = self.dhr_public != Some(dh_pub) || self.ckr.is_none();
        if need_dh_step {
            let mut prev_ckr = self.ckr;
            let mut prev_nr = self.nr;
            let prev_dhr = self.dhr_public;
            let mut new_skipped = Vec::new();
            if let (Some(ref mut ck), Some(old_dhr)) = (&mut prev_ckr, prev_dhr) {
                if pn < prev_nr {
                    return Err("invalid previous chain length".into());
                }
                if (pn - prev_nr) as usize > MAX_FAST_FORWARD {
                    return Err("skipped prior-chain messages exceed limit".into());
                }
                while prev_nr < pn {
                    let (next_ck, mk) = kdf_ck(ck);
                    *ck = next_ck;
                    new_skipped.push((old_dhr, prev_nr, false, mk));
                    prev_nr += 1;
                }
            }

            let dh_recv = dh_shared(&self.dhs_secret, &dh_pub)?;
            let (rk_after_recv, mut new_ckr) = kdf_rk(&self.root_key, &dh_recv);
            if n as usize > MAX_FAST_FORWARD {
                return Err("skipped messages exceed limit".into());
            }
            let mut cur_n = 0u32;
            while cur_n < n {
                let (next_ck, mk) = kdf_ck(&new_ckr);
                new_ckr = next_ck;
                new_skipped.push((dh_pub, cur_n, false, mk));
                cur_n += 1;
            }
            let (final_ckr, mk) = kdf_ck(&new_ckr);
            let pt = aead_open(&mk, body, aad)?;

            // AEAD verified: commit DH ratchet state.
            let next_nr = cur_n
                .checked_add(1)
                .ok_or_else(|| "ratchet recv overflow".to_string())?;
            self.push_skipped_batch(new_skipped);
            self.root_key = rk_after_recv;
            self.dhr_public = Some(dh_pub);
            self.ckr = Some(final_ckr);
            self.nr = next_nr;
            self.cks = None; // Next send triggers fresh DH keypair + DH ratchet step.
            Ok(pt)
        } else {
            let mut ck = self
                .ckr
                .ok_or_else(|| "missing receive chain".to_string())?;
            if n < self.nr {
                return Err("stale or replayed ratchet message".into());
            }
            if (n - self.nr) as usize > MAX_FAST_FORWARD {
                return Err("skipped messages exceed limit".into());
            }
            let mut cur_n = self.nr;
            let mut new_skipped = Vec::new();
            while cur_n < n {
                let (next_ck, mk) = kdf_ck(&ck);
                ck = next_ck;
                new_skipped.push((dh_pub, cur_n, false, mk));
                cur_n += 1;
            }
            let (next_ck, mk) = kdf_ck(&ck);
            let pt = aead_open(&mk, body, aad)?;
            let next_nr = cur_n
                .checked_add(1)
                .ok_or_else(|| "ratchet recv overflow".to_string())?;
            self.push_skipped_batch(new_skipped);
            self.ckr = Some(next_ck);
            self.nr = next_nr;
            Ok(pt)
        }
    }

    /// Caches skipped keys, evicting the oldest past [`MAX_SKIP`]. Rebuilds the
    /// index once per batch: per-key rebuilds made a 2000-key gap quadratic.
    fn push_skipped_batch(
        &mut self,
        keys: impl IntoIterator<Item = ([u8; 32], u32, bool, [u8; 32])>,
    ) {
        for (dh_pub, n, is_init, key) in keys {
            if self.skipped_index.contains_key(&(dh_pub, n, is_init)) {
                continue;
            }
            while self.skipped.len() >= MAX_SKIP {
                if let Some(evicted) = self.skipped.pop_front() {
                    self.skipped_index
                        .remove(&(evicted.dh_pub, evicted.n, evicted.is_init));
                }
            }
            // Positions are fixed by rebuild_skipped_index below; until then the
            // index is only used to skip duplicates within this batch.
            self.skipped_index.insert((dh_pub, n, is_init), usize::MAX);
            self.skipped.push_back(SkippedEntry {
                dh_pub,
                n,
                is_init,
                key,
            });
        }
        self.rebuild_skipped_index();
    }

    fn peek_skipped(
        &self,
        dh_pub: &[u8; 32],
        n: u32,
        is_init: bool,
    ) -> Option<Zeroizing<[u8; 32]>> {
        let idx = *self.skipped_index.get(&(*dh_pub, n, is_init))?;
        self.skipped.get(idx).map(|e| Zeroizing::new(e.key))
    }

    fn take_skipped(
        &mut self,
        dh_pub: &[u8; 32],
        n: u32,
        is_init: bool,
    ) -> Option<Zeroizing<[u8; 32]>> {
        let map_key = (*dh_pub, n, is_init);
        let idx = self.skipped_index.remove(&map_key)?;
        let entry = self.skipped.remove(idx)?;
        self.rebuild_skipped_index();
        Some(Zeroizing::new(entry.key))
    }

    fn rebuild_skipped_index(&mut self) {
        self.skipped_index.clear();
        for (i, e) in self.skipped.iter().enumerate() {
            self.skipped_index.insert((e.dh_pub, e.n, e.is_init), i);
        }
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut buf = Vec::with_capacity(256 + self.skipped.len() * 41);
        buf.extend_from_slice(STATE_FILE_MAGIC);
        buf.push(HEADER_VERSION);
        buf.push(u8::from(self.is_initiator));
        buf.extend_from_slice(&self.root_key);
        buf.extend_from_slice(&self.dhs_secret);
        buf.extend_from_slice(&self.dhs_public);
        write_opt32(&mut buf, self.dhr_public.as_ref());
        write_opt32(&mut buf, self.cks.as_ref());
        write_opt32(&mut buf, self.ckr.as_ref());
        write_opt32(&mut buf, self.init_send_ck.as_ref());
        write_opt32(&mut buf, self.init_recv_ck.as_ref());
        buf.extend_from_slice(&self.init_send_n.to_be_bytes());
        buf.extend_from_slice(&self.init_recv_n.to_be_bytes());
        buf.extend_from_slice(&self.ns.to_be_bytes());
        buf.extend_from_slice(&self.nr.to_be_bytes());
        buf.extend_from_slice(&self.pn.to_be_bytes());
        buf.extend_from_slice(&self.pq.my_dm_secret);
        buf.extend_from_slice(&self.pq.my_ct);
        buf.push(u8::from(self.pq.peer_seen));
        let sk_len = (self.skipped.len().min(MAX_SKIP)) as u16;
        buf.extend_from_slice(&sk_len.to_be_bytes());
        for entry in self.skipped.iter().take(sk_len as usize) {
            buf.extend_from_slice(&entry.dh_pub);
            buf.extend_from_slice(&entry.n.to_be_bytes());
            buf.push(u8::from(entry.is_init));
            buf.extend_from_slice(&entry.key);
        }
        Zeroizing::new(buf)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut off = 0usize;
        if bytes.len() < 7 || &bytes[..6] != STATE_FILE_MAGIC || bytes[6] != HEADER_VERSION {
            return Err("invalid ratchet state header".into());
        }
        off += 7;
        let is_initiator = read_u8(bytes, &mut off)? != 0;
        let root_key = read_32(bytes, &mut off)?;
        let dhs_secret = read_32(bytes, &mut off)?;
        let dhs_public = read_32(bytes, &mut off)?;
        let dhr_public = read_opt32(bytes, &mut off)?;
        let cks = read_opt32(bytes, &mut off)?;
        let ckr = read_opt32(bytes, &mut off)?;
        let init_send_ck = read_opt32(bytes, &mut off)?;
        let init_recv_ck = read_opt32(bytes, &mut off)?;
        let init_send_n = read_u32(bytes, &mut off)?;
        let init_recv_n = read_u32(bytes, &mut off)?;
        let ns = read_u32(bytes, &mut off)?;
        let nr = read_u32(bytes, &mut off)?;
        let pn = read_u32(bytes, &mut off)?;
        let my_dm_secret = read_32(bytes, &mut off)?;
        let my_ct: [u8; PQ_CT_LEN] = bytes
            .get(off..off + PQ_CT_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or("ratchet state truncated")?;
        off += PQ_CT_LEN;
        let peer_seen = read_u8(bytes, &mut off)? != 0;
        let sk_len = read_u16(bytes, &mut off)? as usize;
        if sk_len > MAX_SKIP {
            return Err("ratchet skipped count exceeds bound".into());
        }
        let mut skipped = VecDeque::with_capacity(sk_len);
        for _ in 0..sk_len {
            let dh_pub = read_32(bytes, &mut off)?;
            let n = read_u32(bytes, &mut off)?;
            let is_init = read_u8(bytes, &mut off)? != 0;
            let key = read_32(bytes, &mut off)?;
            skipped.push_back(SkippedEntry {
                dh_pub,
                n,
                is_init,
                key,
            });
        }
        let mut sess = Self {
            is_initiator,
            root_key,
            dhs_secret,
            dhs_public,
            dhr_public,
            cks,
            ckr,
            init_send_ck,
            init_recv_ck,
            init_send_n,
            init_recv_n,
            ns,
            nr,
            pn,
            pq: PqState {
                my_dm_secret,
                my_ct,
                peer_seen,
            },
            skipped,
            skipped_index: HashMap::new(),
        };
        sess.rebuild_skipped_index();
        Ok(sess)
    }
}

fn write_opt32(buf: &mut Vec<u8>, v: Option<&[u8; 32]>) {
    match v {
        Some(bytes) => {
            buf.push(1);
            buf.extend_from_slice(bytes);
        }
        None => buf.push(0),
    }
}

fn read_u8(bytes: &[u8], off: &mut usize) -> Result<u8, String> {
    let b = *bytes.get(*off).ok_or_else(|| "truncated u8".to_string())?;
    *off += 1;
    Ok(b)
}

fn read_u16(bytes: &[u8], off: &mut usize) -> Result<u16, String> {
    let s = bytes
        .get(*off..*off + 2)
        .ok_or_else(|| "truncated u16".to_string())?;
    *off += 2;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: &mut usize) -> Result<u32, String> {
    let s = bytes
        .get(*off..*off + 4)
        .ok_or_else(|| "truncated u32".to_string())?;
    *off += 4;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_32(bytes: &[u8], off: &mut usize) -> Result<[u8; 32], String> {
    let s = bytes
        .get(*off..*off + 32)
        .ok_or_else(|| "truncated [u8; 32]".to_string())?;
    *off += 32;
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    Ok(out)
}

fn read_opt32(bytes: &[u8], off: &mut usize) -> Result<Option<[u8; 32]>, String> {
    if read_u8(bytes, off)? == 0 {
        Ok(None)
    } else {
        Ok(Some(read_32(bytes, off)?))
    }
}

fn state_file_key(my_secret: &[u8; 32], their_public: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(b"Nighthawk-DR-StateKey-v1");
    h.update(my_secret);
    h.update(their_public);
    Zeroizing::new(*h.finalize().as_bytes())
}

/// Where a contact's session is saved. The name carries [`HEADER_VERSION`], so
/// a file left by an earlier protocol version is never read as this one.
pub fn ratchet_state_path(dir: &Path, my_secret: &[u8; 32], their_public: &[u8; 32]) -> PathBuf {
    let my_pub = SecretKey::from(*my_secret).public_key().to_bytes();
    let mut h = blake3::Hasher::new();
    h.update(b"Nighthawk-DR-ContactId-v1");
    h.update(&my_pub);
    h.update(their_public);
    let hex_id: String = h.finalize().as_bytes()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    dir.join(format!("nh_ratchet_v{HEADER_VERSION}_{hex_id}.enc"))
}

pub fn load_or_init_ratchet_session(
    dir: Option<&Path>,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    their_pq_public: &[u8],
) -> Result<RatchetSession, String> {
    if let Some(dir) = dir {
        let path = ratchet_state_path(dir, my_secret, their_public);
        match std::fs::read(&path) {
            Ok(enc) => {
                let key = state_file_key(my_secret, their_public);
                let aad = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let plain = aead_open(&key, &enc, aad.as_bytes())
                    .map_err(|e| format!("corrupt ratchet state file {}: {e}", path.display()))?;
                return RatchetSession::from_bytes(&plain)
                    .map_err(|e| format!("invalid ratchet state {}: {e}", path.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("read ratchet state {}: {e}", path.display()));
            }
        }
    }
    RatchetSession::init(my_secret, their_public, their_pq_public)
}

pub fn save_ratchet_session(
    dir: &Path,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    session: &RatchetSession,
) -> Result<(), String> {
    let _ = std::fs::create_dir_all(dir);
    let path = ratchet_state_path(dir, my_secret, their_public);
    let key = state_file_key(my_secret, their_public);
    let aad = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let plain = session.to_bytes();
    let sealed = aead_seal(&key, &plain, aad.as_bytes())?;
    let tmp = path.with_extension("enc.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open ratchet state tmp: {e}"))?;
        f.write_all(&sealed)
            .map_err(|e| format!("write ratchet state: {e}"))?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, &sealed).map_err(|e| format!("write ratchet state: {e}"))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("commit ratchet state: {e}"))?;
    Ok(())
}

type EchoRingEntry = (VecDeque<[u8; 32]>, HashMap<[u8; 32], Zeroizing<String>>);

static OUTGOING_ECHO_CACHE: std::sync::LazyLock<
    std::sync::Mutex<HashMap<[u8; 32], EchoRingEntry>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

const MAX_OUTGOING_ECHO: usize = 256;

fn contact_echo_key(my_secret: &[u8; 32], their_public: &[u8; 32]) -> [u8; 32] {
    let my_pub = SecretKey::from(*my_secret).public_key().to_bytes();
    let mut h = blake3::Hasher::new();
    h.update(b"Nighthawk-DR-EchoKey-v1");
    h.update(&my_pub);
    h.update(their_public);
    *h.finalize().as_bytes()
}

fn wire_digest(wire_text: &str) -> [u8; 32] {
    *blake3::hash(wire_text.as_bytes()).as_bytes()
}

/// Cache plaintext *strictly in memory* (`Zeroizing<String>`) for our own
/// outgoing `NHDR1:` ciphertext so DarkIRC EventGraph echo/replay displays
/// the sent message without writing sent DM plaintexts under static keys.
pub fn store_outgoing_echo(
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    wire_text: &str,
    plaintext: &str,
) {
    let cid = contact_echo_key(my_secret, their_public);
    let dig = wire_digest(wire_text);
    if let Ok(mut cache) = OUTGOING_ECHO_CACHE.lock() {
        let entry = cache
            .entry(cid)
            .or_insert_with(|| (VecDeque::new(), HashMap::new()));
        if !entry.1.contains_key(&dig) {
            if entry.0.len() >= MAX_OUTGOING_ECHO {
                if let Some(old) = entry.0.pop_front() {
                    entry.1.remove(&old);
                }
            }
            entry.0.push_back(dig);
        }
        entry.1.insert(dig, Zeroizing::new(plaintext.to_string()));
    }
}

pub fn lookup_outgoing_echo(
    dir: Option<&Path>,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    wire_text: &str,
) -> Option<String> {
    let _ = dir;
    let cid = contact_echo_key(my_secret, their_public);
    let dig = wire_digest(wire_text);
    let cache = OUTGOING_ECHO_CACHE.lock().ok()?;
    let entry = cache.get(&cid)?;
    entry.1.get(&dig).map(|z| (**z).clone())
}

pub fn remove_contact_echo(my_secret: &[u8; 32], their_public: &[u8; 32]) {
    let cid = contact_echo_key(my_secret, their_public);
    if let Ok(mut cache) = OUTGOING_ECHO_CACHE.lock() {
        if let Some((order, mut map)) = cache.remove(&cid) {
            drop(order);
            for (_, v) in map.drain() {
                drop(v);
            }
        }
    }
}

pub fn clear_outgoing_echo_cache() {
    if let Ok(mut cache) = OUTGOING_ECHO_CACHE.lock() {
        for (_, (order, mut map)) in cache.drain() {
            drop(order);
            for (_, v) in map.drain() {
                drop(v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_message_up_to_the_darkirc_cap_has_the_same_wire_size() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let short = alice.encrypt(b"k").unwrap();
        let full = alice.encrypt(&[b'x'; 512]).unwrap();
        let empty = alice.encrypt(b"").unwrap();
        let raw_len = |w: &str| {
            bs58::decode(&w[NHDR_PREFIX.len()..])
                .into_vec()
                .unwrap()
                .len()
        };
        assert_eq!(raw_len(&short), raw_len(&full));
        assert_eq!(raw_len(&short), raw_len(&empty));
        assert_eq!(&*bob.decrypt(&short).unwrap(), b"k");
        assert_eq!(&*bob.decrypt(&full).unwrap(), &[b'x'; 512][..]);
        assert!(bob.decrypt(&empty).unwrap().is_empty());
    }

    #[test]
    fn unpad_accepts_only_canonical_padding() {
        let padded = pad(b"hello").unwrap();
        assert_eq!(padded.len(), PAD_BLOCK);
        assert_eq!(&*unpad(&padded).unwrap(), b"hello");
        assert_eq!(pad(&[0u8; PAD_BLOCK - 1]).unwrap().len(), 2 * PAD_BLOCK);

        let mut dirty = padded.to_vec();
        dirty[PAD_BLOCK - 1] = 1;
        assert!(unpad(&dirty).is_err());
        let mut too_long = padded.to_vec();
        too_long[..2].copy_from_slice(&(PAD_BLOCK as u16).to_be_bytes());
        assert!(unpad(&too_long).is_err());
        assert!(unpad(&padded[..PAD_BLOCK - 1]).is_err());
        assert!(unpad(&[]).is_err());
    }

    #[test]
    fn unpad_rejects_a_spare_padding_block() {
        // One block holds up to PAD_BLOCK - 2 bytes of text; a longer text needs two.
        let full_block = pad(&[b'x'; PAD_BLOCK - 2]).unwrap();
        assert_eq!(full_block.len(), PAD_BLOCK);
        assert_eq!(unpad(&full_block).unwrap().len(), PAD_BLOCK - 2);
        let two_blocks = pad(&[b'x'; PAD_BLOCK - 1]).unwrap();
        assert_eq!(unpad(&two_blocks).unwrap().len(), PAD_BLOCK - 1);

        // The same text followed by a whole extra block of zeros is refused,
        // for a short text, an empty one, and a text that needed two blocks.
        for padded in [pad(b"hello").unwrap(), pad(b"").unwrap(), two_blocks] {
            let mut over = padded.to_vec();
            over.resize(padded.len() + PAD_BLOCK, 0);
            assert!(unpad(&over).is_err(), "{} bytes over-padded", padded.len());
        }
    }

    #[test]
    fn state_file_name_carries_the_protocol_version() {
        let dir =
            std::env::temp_dir().join(format!("nh_ratchet_v3_path_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let path = ratchet_state_path(&dir, &a_sk, &b_pk);
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let hex_id = name
            .strip_prefix("nh_ratchet_v3_")
            .and_then(|rest| rest.strip_suffix(".enc"))
            .expect("v3 state file name");
        assert_eq!(hex_id.len(), 32);
        assert!(hex_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(path, ratchet_state_path(&dir, &a_sk, &b_pk));
        assert_ne!(path, ratchet_state_path(&dir, &b_sk, &a_pk));

        // A file from before v3 at the unversioned name is not read: a fresh
        // session starts instead of failing on the old state.
        let pre_v3 = dir.join(format!("nh_ratchet_{hex_id}.enc"));
        std::fs::write(&pre_v3, b"pre-v3 ratchet state").unwrap();
        let mut alice = load_or_init_ratchet_session(Some(&dir), &a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let w0 = alice.encrypt(b"m0").unwrap();
        assert_eq!(&*bob.decrypt(&w0).unwrap(), b"m0");

        // The session persists at the v3 name and resumes from it.
        save_ratchet_session(&dir, &a_sk, &b_pk, &alice).unwrap();
        assert!(path.exists());
        assert_eq!(std::fs::read(&pre_v3).unwrap(), b"pre-v3 ratchet state");
        let mut alice2 =
            load_or_init_ratchet_session(Some(&dir), &a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let w1 = alice2.encrypt(b"m1").unwrap();
        assert_eq!(&*bob.decrypt(&w1).unwrap(), b"m1");
        let r0 = bob.encrypt(b"reply").unwrap();
        assert_eq!(&*alice2.decrypt(&r0).unwrap(), b"reply");

        // The state is bound to its file name: moved to the old name it fails.
        std::fs::copy(&path, &pre_v3).unwrap();
        let key = state_file_key(&a_sk, &b_pk);
        let sealed = std::fs::read(&pre_v3).unwrap();
        let old_name = pre_v3.file_name().unwrap().to_string_lossy().into_owned();
        assert!(aead_open(&key, &sealed, old_name.as_bytes()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_one_frames_are_rejected() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let wire = alice.encrypt(b"hi").unwrap();
        let mut raw = bs58::decode(&wire[NHDR_PREFIX.len()..]).into_vec().unwrap();
        raw[0] = 1;
        let v1 = format!("{NHDR_PREFIX}{}", bs58::encode(&raw).into_string());
        assert!(bob
            .decrypt(&v1)
            .unwrap_err()
            .contains("unsupported NHDR version"));
    }

    /// The contact's ML-KEM-768 card key, derived like `derive_nh_identity` does.
    fn pq(dm_secret: &[u8; 32]) -> [u8; blackhawk_pq::dm::PUBLIC_KEY_LEN] {
        blackhawk_pq::dm::DmKem::from_dm_secret(dm_secret).public_key()
    }

    fn raw(wire: &str) -> Vec<u8> {
        bs58::decode(&wire[NHDR_PREFIX.len()..]).into_vec().unwrap()
    }

    fn wire(raw: &[u8]) -> String {
        format!("{NHDR_PREFIX}{}", bs58::encode(raw).into_string())
    }

    #[test]
    fn early_messages_carry_the_kem_ciphertext_and_need_it() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let first = alice.encrypt(b"hi").unwrap();
        let first_raw = raw(&first);
        assert_ne!(
            first_raw[1] & FLAG_PQ_CT,
            0,
            "init messages carry the ciphertext"
        );

        // Stripping the ciphertext (and its flag) leaves an init message Bob must refuse.
        let mut stripped = first_raw[..HEADER_LEN].to_vec();
        stripped[1] &= !FLAG_PQ_CT;
        stripped.extend_from_slice(&first_raw[HEADER_LEN + PQ_CT_LEN..]);
        assert!(bob.clone().decrypt(&wire(&stripped)).is_err());

        // A tampered ciphertext fails authentication and leaves Bob's state untouched.
        let mut tampered = first_raw.clone();
        tampered[HEADER_LEN + 5] ^= 1;
        assert!(bob.decrypt(&wire(&tampered)).is_err());
        assert_eq!(&*bob.decrypt(&first).unwrap(), b"hi");

        // After a full round trip neither side attaches its ciphertext any more.
        let reply = bob.encrypt(b"yo").unwrap();
        assert_eq!(&*alice.decrypt(&reply).unwrap(), b"yo");
        for _ in 0..3 {
            let a = alice.encrypt(b"a").unwrap();
            bob.decrypt(&a).unwrap();
            let b = bob.encrypt(b"b").unwrap();
            alice.decrypt(&b).unwrap();
        }
        assert_eq!(raw(&alice.encrypt(b"late").unwrap())[1] & FLAG_PQ_CT, 0);
        assert_eq!(raw(&bob.encrypt(b"late").unwrap())[1] & FLAG_PQ_CT, 0);
    }

    #[test]
    fn a_wrong_card_key_cannot_read_the_session() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let (c_sk, _c_pk, _d_sk, _d_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        // Bob was handed a different ML-KEM key for Alice: his encapsulation is
        // to the wrong key, so Alice cannot open what he sends.
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&c_sk)).unwrap();
        let from_bob = bob.encrypt(b"x").unwrap();
        assert!(alice.decrypt(&from_bob).is_err());
    }

    fn mk_pair() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let a_sk = SecretKey::generate(&mut rand::rngs::OsRng);
        let b_sk = SecretKey::generate(&mut rand::rngs::OsRng);
        (
            a_sk.to_bytes(),
            a_sk.public_key().to_bytes(),
            b_sk.to_bytes(),
            b_sk.public_key().to_bytes(),
        )
    }

    #[test]
    fn multi_turn_ping_pong_and_forward_secrecy() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

        let w0 = alice.encrypt(b"hello bob 0").unwrap();
        assert!(w0.starts_with(NHDR_PREFIX));
        let w1 = alice.encrypt(b"hello bob 1").unwrap();
        assert_eq!(bob.decrypt(&w0).unwrap().as_slice(), b"hello bob 0");
        assert_eq!(bob.decrypt(&w1).unwrap().as_slice(), b"hello bob 1");

        // Bob replies; once Alice sends after receiving r0 and Bob replies with r1,
        // both directions have executed fresh ephemeral DH steps regardless of key ordering.
        let r0 = bob.encrypt(b"hi alice 0").unwrap();
        assert_eq!(alice.decrypt(&r0).unwrap().as_slice(), b"hi alice 0");

        let w2 = alice.encrypt(b"pong alice 2").unwrap();
        assert_eq!(bob.decrypt(&w2).unwrap().as_slice(), b"pong alice 2");
        let r1 = bob.encrypt(b"hi alice 1").unwrap();
        assert_eq!(alice.decrypt(&r1).unwrap().as_slice(), b"hi alice 1");

        // Replay of old ciphertext is rejected after keys advance.
        assert!(bob.decrypt(&w0).is_err());
        assert!(alice.decrypt(&r0).is_err());

        // Forward secrecy: re-initializing from static keys cannot decrypt post-DH messages.
        let mut alice_stale = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        assert!(alice_stale.decrypt(&r1).is_err());
        let mut bob_stale = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        assert!(bob_stale.decrypt(&w2).is_err());
    }

    #[test]
    fn simultaneous_initial_sends_and_out_of_order_delivery() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

        // Both send before receiving the other's first message.
        let a0 = alice.encrypt(b"a0").unwrap();
        let a1 = alice.encrypt(b"a1").unwrap();
        let b0 = bob.encrypt(b"b0").unwrap();
        let b1 = bob.encrypt(b"b1").unwrap();

        // Out of order delivery of initial messages.
        assert_eq!(bob.decrypt(&a1).unwrap().as_slice(), b"a1");
        assert_eq!(bob.decrypt(&a0).unwrap().as_slice(), b"a0");
        assert_eq!(alice.decrypt(&b1).unwrap().as_slice(), b"b1");
        assert_eq!(alice.decrypt(&b0).unwrap().as_slice(), b"b0");

        // Now full DH ratchet ping-pong works seamlessly.
        let a2 = alice.encrypt(b"a2-dh").unwrap();
        let a3 = alice.encrypt(b"a3-dh").unwrap();
        assert_eq!(bob.decrypt(&a3).unwrap().as_slice(), b"a3-dh");
        assert_eq!(bob.decrypt(&a2).unwrap().as_slice(), b"a2-dh");
    }

    #[test]
    fn crossed_post_init_sends_stay_synchronized() {
        for swap in [false, true] {
            let (sk1, pk1, sk2, pk2) = mk_pair();
            let (a_sk, a_pk, b_sk, b_pk) = if swap {
                (sk2, pk2, sk1, pk1)
            } else {
                (sk1, pk1, sk2, pk2)
            };
            let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
            let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

            // Exchange initial messages so both learn peer's initial `dhr_public`.
            let a_init = alice.encrypt(b"a-init").unwrap();
            let b_init = bob.encrypt(b"b-init").unwrap();
            assert_eq!(bob.decrypt(&a_init).unwrap().as_slice(), b"a-init");
            assert_eq!(alice.decrypt(&b_init).unwrap().as_slice(), b"b-init");

            // Both now send simultaneously BEFORE receiving each other's post-init reply.
            let a_cross1 = alice.encrypt(b"a-cross-1").unwrap();
            let a_cross2 = alice.encrypt(b"a-cross-2").unwrap();
            let b_cross1 = bob.encrypt(b"b-cross-1").unwrap();
            let b_cross2 = bob.encrypt(b"b-cross-2").unwrap();

            assert_eq!(bob.decrypt(&a_cross1).unwrap().as_slice(), b"a-cross-1");
            assert_eq!(bob.decrypt(&a_cross2).unwrap().as_slice(), b"a-cross-2");
            assert_eq!(alice.decrypt(&b_cross1).unwrap().as_slice(), b"b-cross-1");
            assert_eq!(alice.decrypt(&b_cross2).unwrap().as_slice(), b"b-cross-2");

            // Continued conversation in both directions must remain synchronized.
            let b_next = bob.encrypt(b"b-next").unwrap();
            assert_eq!(alice.decrypt(&b_next).unwrap().as_slice(), b"b-next");
            let a_next = alice.encrypt(b"a-next").unwrap();
            assert_eq!(bob.decrypt(&a_next).unwrap().as_slice(), b"a-next");
        }
    }

    #[test]
    fn forged_skipped_ciphertext_preserves_skipped_key() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

        let w0 = alice.encrypt(b"skipped-msg").unwrap();
        let w1 = alice.encrypt(b"later-msg").unwrap();
        // Receiving w1 caches skipped key for w0.
        assert_eq!(bob.decrypt(&w1).unwrap().as_slice(), b"later-msg");

        // Tamper ciphertext body of w0 while keeping its valid header intact.
        let mut raw = bs58::decode(w0.strip_prefix(NHDR_PREFIX).unwrap())
            .into_vec()
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let forged = format!("{NHDR_PREFIX}{}", bs58::encode(&raw).into_string());
        assert!(bob.decrypt(&forged).is_err());

        // Genuine skipped message must still decrypt cleanly.
        assert_eq!(bob.decrypt(&w0).unwrap().as_slice(), b"skipped-msg");
        // Second decrypt is a replay and must fail.
        assert!(bob.decrypt(&w0).is_err());
    }

    #[test]
    fn lost_messages_beyond_skip_cache_do_not_wedge_the_contact() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

        // Alice sends while Bob is offline; none of these reach him.
        for i in 0..MAX_FAST_FORWARD {
            let _ = alice.encrypt(format!("lost-{i}").as_bytes()).unwrap();
        }
        let live = alice.encrypt(b"e2e-warm").unwrap();
        assert_eq!(bob.decrypt(&live).unwrap().as_slice(), b"e2e-warm");

        // The conversation keeps working in both directions afterwards.
        let reply = bob.encrypt(b"ack").unwrap();
        assert_eq!(alice.decrypt(&reply).unwrap().as_slice(), b"ack");
        for i in 0..MAX_FAST_FORWARD {
            let _ = alice.encrypt(format!("lost-dh-{i}").as_bytes()).unwrap();
        }
        let after = alice.encrypt(b"NHCALL2:O").unwrap();
        assert_eq!(bob.decrypt(&after).unwrap().as_slice(), b"NHCALL2:O");
        assert!(bob.skipped.len() <= MAX_SKIP);
    }

    #[test]
    fn older_messages_arriving_after_a_large_gap_still_decrypt() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        // Establish the DH chain so the gap below is on a standard (non-init) chain too.
        let hello = alice.encrypt(b"hello").unwrap();
        assert_eq!(bob.decrypt(&hello).unwrap().as_slice(), b"hello");
        let reply = bob.encrypt(b"hi").unwrap();
        assert_eq!(alice.decrypt(&reply).unwrap().as_slice(), b"hi");

        // Bob is offline while Alice sends 300; live relay delivers the newest first,
        // history sync delivers the rest afterwards.
        let backlog: Vec<String> = (0..300)
            .map(|i| alice.encrypt(format!("old-{i}").as_bytes()).unwrap())
            .collect();
        let newest = alice.encrypt(b"newest").unwrap();
        assert_eq!(bob.decrypt(&newest).unwrap().as_slice(), b"newest");

        // Round-trip through the persisted form, as the daemon does between events.
        let mut bob = RatchetSession::from_bytes(&bob.to_bytes()).unwrap();
        for (i, wire) in backlog.iter().enumerate() {
            assert_eq!(
                bob.decrypt(wire).unwrap().as_slice(),
                format!("old-{i}").as_bytes(),
            );
        }
        assert!(bob.skipped.is_empty());
    }

    #[test]
    fn gap_beyond_fast_forward_bound_is_rejected() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        for _ in 0..=MAX_FAST_FORWARD {
            let _ = alice.encrypt(b"x").unwrap();
        }
        let far = alice.encrypt(b"far").unwrap();
        assert!(bob.decrypt(&far).is_err());
    }

    #[test]
    fn corrupt_ratchet_state_file_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("nh_ratchet_corrupt_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a_sk, _a_pk, b_sk, b_pk) = mk_pair();
        let path = ratchet_state_path(&dir, &a_sk, &b_pk);
        std::fs::write(&path, b"corrupted-ratchet-state-blob-minimum-len-padding").unwrap();
        let res = load_or_init_ratchet_session(Some(&dir), &a_sk, &b_pk, &pq(&b_sk));
        assert!(res.is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"corrupted-ratchet-state-blob-minimum-len-padding"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_header_aad_rejected() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let wire = alice.encrypt(b"secret").unwrap();
        let mut raw = bs58::decode(wire.strip_prefix(NHDR_PREFIX).unwrap())
            .into_vec()
            .unwrap();
        raw[40] ^= 0x01; // flip bit in header counter `n`
        let tampered = format!("{NHDR_PREFIX}{}", bs58::encode(&raw).into_string());
        assert!(bob.decrypt(&tampered).is_err());
    }

    #[test]
    fn encrypted_state_persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nh_ratchet_test_{}", rand::random::<u64>()));
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk, &pq(&a_sk)).unwrap();

        let w0 = alice.encrypt(b"m0").unwrap();
        assert_eq!(bob.decrypt(&w0).unwrap().as_slice(), b"m0");
        save_ratchet_session(&dir, &a_sk, &b_pk, &alice).unwrap();
        save_ratchet_session(&dir, &b_sk, &a_pk, &bob).unwrap();

        // State file on disk must not contain plaintext secrets or message.
        let on_disk = std::fs::read(ratchet_state_path(&dir, &a_sk, &b_pk)).unwrap();
        assert!(!on_disk.windows(6).any(|w| w == STATE_FILE_MAGIC));

        let mut alice2 =
            load_or_init_ratchet_session(Some(&dir), &a_sk, &b_pk, &pq(&b_sk)).unwrap();
        let mut bob2 = load_or_init_ratchet_session(Some(&dir), &b_sk, &a_pk, &pq(&a_sk)).unwrap();
        let r0 = bob2.encrypt(b"reply").unwrap();
        assert_eq!(alice2.decrypt(&r0).unwrap().as_slice(), b"reply");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dh_shared_rejects_all_small_order_encodings() {
        for _ in 0..32 {
            let mut sk = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut sk);
            for base in crate::X25519_SMALL_ORDER_ENCODINGS {
                let mut hi = base;
                hi[31] |= 0x80;
                for weak in [base, hi] {
                    let err = dh_shared(&sk, &weak)
                        .expect_err("ratchet::dh_shared must reject small-order key");
                    assert!(err.contains("small-order"), "{err}");
                }
            }
        }
    }
}
