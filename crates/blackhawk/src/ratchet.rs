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
const HEADER_VERSION: u8 = 1;
const FLAG_INIT: u8 = 0x01;
const HEADER_LEN: usize = 1 + 1 + 32 + 4 + 4; // ver(1) + flags(1) + dh_pub(32) + pn(4) + n(4)
const MAX_SKIP: usize = 100;
const STATE_FILE_MAGIC: &[u8; 6] = b"NHDRST";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SkippedEntry {
    dh_pub: [u8; 32],
    n: u32,
    is_init: bool,
    key: [u8; 32],
}

/// Persistent per-contact Double Ratchet session state.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RatchetSession {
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
    #[zeroize(skip)]
    skipped: VecDeque<SkippedEntry>,
    #[zeroize(skip)]
    skipped_index: HashMap<([u8; 32], u32, bool), usize>,
}

/// Deterministic X25519 shared secret extraction via `crypto_box::ChaChaBox`
/// (same Curve25519 scalar multiplication + HSalsa20 key schedule used by
/// DarkIRC `saltbox`), domain-separated with BLAKE3.
fn dh_shared(my_sk_bytes: &[u8; 32], their_pk_bytes: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let sk = SecretKey::from(*my_sk_bytes);
    let pk = PublicKey::from_slice(their_pk_bytes).map_err(|_| "invalid DH public key".to_string())?;
    let cbox = ChaChaBox::new(&pk, &sk);
    let zero_nonce = XNonce::from([0u8; 24]);
    let sealed = cbox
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

fn aead_open(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 24 + 16 {
        return Err("ratchet ciphertext truncated".into());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(&data[..24]),
            Payload {
                msg: &data[24..],
                aad,
            },
        )
        .map_err(|_| "ratchet decrypt failed".to_string())
}

impl RatchetSession {
    /// Initialize a fresh Double Ratchet session from a contact's static X25519 keys.
    pub fn init(my_secret: &[u8; 32], their_public: &[u8; 32]) -> Result<Self, String> {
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

        let eph = SecretKey::generate(&mut rand::rngs::OsRng);
        let dhs_public = eph.public_key().to_bytes();
        let dhs_secret = eph.to_bytes();

        Ok(Self {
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
        } else if let Some(dhr) = self.dhr_public {
            // Peer has sent us at least one fresh DH pubkey: perform DH ratchet step.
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

        let mut header = [0u8; HEADER_LEN];
        header[0] = HEADER_VERSION;
        header[1] = flags;
        header[2..34].copy_from_slice(&dh_pub);
        header[34..38].copy_from_slice(&pn.to_be_bytes());
        header[38..42].copy_from_slice(&n.to_be_bytes());

        let sealed = aead_seal(&msg_key, plaintext, &header)?;
        let mut wire = Vec::with_capacity(HEADER_LEN + sealed.len());
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&sealed);
        Ok(format!("{NHDR_PREFIX}{}", bs58::encode(&wire).into_string()))
    }

    pub fn decrypt(&mut self, wire_text: &str) -> Result<Vec<u8>, String> {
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
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&header[2..34]);
        let pn = u32::from_be_bytes([header[34], header[35], header[36], header[37]]);
        let n = u32::from_be_bytes([header[38], header[39], header[40], header[41]]);
        let body = &raw[HEADER_LEN..];
        let is_init = (flags & FLAG_INIT) != 0;

        // 1. Check bounded skipped-key cache first (handles out-of-order messages).
        if let Some(mk) = self.take_skipped(&dh_pub, n, is_init) {
            return aead_open(&mk, body, header);
        }

        if is_init {
            let mut ck = self
                .init_recv_ck
                .ok_or_else(|| "initial receive chain missing".to_string())?;
            if n < self.init_recv_n {
                return Err("stale or replayed initial message".into());
            }
            if (n - self.init_recv_n) as usize > MAX_SKIP {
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
            let pt = aead_open(&mk, body, header)?;
            // Commit state only after AEAD authentication succeeds.
            for (sn, sk) in skipped_buf {
                self.push_skipped(dh_pub, sn, true, sk);
            }
            self.init_recv_ck = Some(next_ck);
            self.init_recv_n = cur_n + 1;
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
                if (pn - prev_nr) as usize > MAX_SKIP {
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
            if n as usize > MAX_SKIP {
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
            let pt = aead_open(&mk, body, header)?;

            // AEAD verified: commit DH ratchet state.
            for (pk, sn, init_flag, sk) in new_skipped {
                self.push_skipped(pk, sn, init_flag, sk);
            }
            self.root_key = rk_after_recv;
            self.dhr_public = Some(dh_pub);
            self.ckr = Some(final_ckr);
            self.nr = cur_n + 1;
            self.cks = None; // Next send triggers fresh DH keypair + DH ratchet step.
            Ok(pt)
        } else {
            let mut ck = self
                .ckr
                .ok_or_else(|| "missing receive chain".to_string())?;
            if n < self.nr {
                return Err("stale or replayed ratchet message".into());
            }
            if (n - self.nr) as usize > MAX_SKIP {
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
            let pt = aead_open(&mk, body, header)?;
            for (pk, sn, init_flag, sk) in new_skipped {
                self.push_skipped(pk, sn, init_flag, sk);
            }
            self.ckr = Some(next_ck);
            self.nr = cur_n + 1;
            Ok(pt)
        }
    }

    fn push_skipped(&mut self, dh_pub: [u8; 32], n: u32, is_init: bool, key: [u8; 32]) {
        let map_key = (dh_pub, n, is_init);
        if self.skipped_index.contains_key(&map_key) {
            return;
        }
        while self.skipped.len() >= MAX_SKIP {
            if let Some(evicted) = self.skipped.pop_front() {
                self.skipped_index
                    .remove(&(evicted.dh_pub, evicted.n, evicted.is_init));
                // Re-index offsets in HashMap? Simpler: store index-free or rebuild when needed.
            }
        }
        self.skipped.push_back(SkippedEntry {
            dh_pub,
            n,
            is_init,
            key,
        });
        self.rebuild_skipped_index();
    }

    fn take_skipped(&mut self, dh_pub: &[u8; 32], n: u32, is_init: bool) -> Option<Zeroizing<[u8; 32]>> {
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

pub fn ratchet_state_path(
    dir: &Path,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
) -> PathBuf {
    let my_pub = SecretKey::from(*my_secret).public_key().to_bytes();
    let mut h = blake3::Hasher::new();
    h.update(b"Nighthawk-DR-ContactId-v1");
    h.update(&my_pub);
    h.update(their_public);
    let hex_id: String = h.finalize().as_bytes()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    dir.join(format!("nh_ratchet_{hex_id}.enc"))
}

pub fn load_or_init_ratchet_session(
    dir: Option<&Path>,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
) -> Result<RatchetSession, String> {
    if let Some(dir) = dir {
        let path = ratchet_state_path(dir, my_secret, their_public);
        if let Ok(enc) = std::fs::read(&path) {
            let key = state_file_key(my_secret, their_public);
            let aad = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Ok(plain) = aead_open(&key, &enc, aad.as_bytes()) {
                if let Ok(sess) = RatchetSession::from_bytes(&plain) {
                    return Ok(sess);
                }
            }
        }
    }
    RatchetSession::init(my_secret, their_public)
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

static OUTGOING_ECHO_CACHE: std::sync::LazyLock<
    std::sync::Mutex<HashMap<[u8; 32], (VecDeque<[u8; 32]>, HashMap<[u8; 32], String>)>>,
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

fn outgoing_echo_path(dir: &Path, my_secret: &[u8; 32], their_public: &[u8; 32]) -> PathBuf {
    let id = contact_echo_key(my_secret, their_public);
    let hex_id: String = id[..16].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("nh_ratchet_{hex_id}_out.enc"))
}

fn encode_echo_ring(order: &VecDeque<[u8; 32]>, map: &HashMap<[u8; 32], String>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"NHDRE1");
    let count = order.len().min(MAX_OUTGOING_ECHO) as u16;
    out.extend_from_slice(&count.to_be_bytes());
    for digest in order.iter().take(count as usize) {
        if let Some(msg) = map.get(digest) {
            let bytes = msg.as_bytes();
            let len = bytes.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(digest);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&bytes[..len as usize]);
        }
    }
    out
}

fn decode_echo_ring(raw: &[u8]) -> Option<(VecDeque<[u8; 32]>, HashMap<[u8; 32], String>)> {
    if raw.len() < 8 || &raw[..6] != b"NHDRE1" {
        return None;
    }
    let count = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let mut off = 8usize;
    let mut order = VecDeque::with_capacity(count.min(MAX_OUTGOING_ECHO));
    let mut map = HashMap::with_capacity(count.min(MAX_OUTGOING_ECHO));
    for _ in 0..count {
        if off + 34 > raw.len() {
            break;
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw[off..off + 32]);
        let len = u16::from_be_bytes([raw[off + 32], raw[off + 33]]) as usize;
        off += 34;
        if off + len > raw.len() {
            break;
        }
        if let Ok(msg) = std::str::from_utf8(&raw[off..off + len]) {
            if !map.contains_key(&digest) {
                order.push_back(digest);
                map.insert(digest, msg.to_string());
            }
        }
        off += len;
    }
    Some((order, map))
}

/// Cache plaintext for our own outgoing `NHDR1:` ciphertext so DarkIRC EventGraph
/// echo/replay displays the sent message even though the recipient's DH ratchet
/// encrypts under a key we must not retain for decryption.
pub fn store_outgoing_echo(
    dir: Option<&Path>,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    wire_text: &str,
    plaintext: &str,
) {
    let cid = contact_echo_key(my_secret, their_public);
    let dig = wire_digest(wire_text);
    let serialized = if let Ok(mut cache) = OUTGOING_ECHO_CACHE.lock() {
        let entry = cache
            .entry(cid)
            .or_insert_with(|| (VecDeque::new(), HashMap::new()));
        if entry.1.is_empty() {
            if let Some(d) = dir {
                let path = outgoing_echo_path(d, my_secret, their_public);
                if let Ok(enc) = std::fs::read(&path) {
                    let key = state_file_key(my_secret, their_public);
                    let aad = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if let Ok(plain) = aead_open(&key, &enc, aad.as_bytes()) {
                        if let Some((loaded_order, loaded_map)) = decode_echo_ring(&plain) {
                            *entry = (loaded_order, loaded_map);
                        }
                    }
                }
            }
        }
        if !entry.1.contains_key(&dig) {
            if entry.0.len() >= MAX_OUTGOING_ECHO {
                if let Some(old) = entry.0.pop_front() {
                    entry.1.remove(&old);
                }
            }
            entry.0.push_back(dig);
        }
        entry.1.insert(dig, plaintext.to_string());
        dir.map(|_| encode_echo_ring(&entry.0, &entry.1))
    } else {
        None
    };

    if let (Some(d), Some(plain)) = (dir, serialized) {
        let _ = std::fs::create_dir_all(d);
        let path = outgoing_echo_path(d, my_secret, their_public);
        let key = state_file_key(my_secret, their_public);
        let aad = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Ok(sealed) = aead_seal(&key, &plain, aad.as_bytes()) {
            let tmp = path.with_extension("enc.tmp");
            #[cfg(unix)]
            let written = {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp)
                    .and_then(|mut f| f.write_all(&sealed))
                    .is_ok()
            };
            #[cfg(not(unix))]
            let written = std::fs::write(&tmp, &sealed).is_ok();
            if written {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

pub fn lookup_outgoing_echo(
    dir: Option<&Path>,
    my_secret: &[u8; 32],
    their_public: &[u8; 32],
    wire_text: &str,
) -> Option<String> {
    let cid = contact_echo_key(my_secret, their_public);
    let dig = wire_digest(wire_text);
    let mut cache = OUTGOING_ECHO_CACHE.lock().ok()?;
    let entry = cache
        .entry(cid)
        .or_insert_with(|| (VecDeque::new(), HashMap::new()));
    if entry.1.is_empty() {
        if let Some(d) = dir {
            let path = outgoing_echo_path(d, my_secret, their_public);
            if let Ok(enc) = std::fs::read(&path) {
                let key = state_file_key(my_secret, their_public);
                let aad = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Ok(plain) = aead_open(&key, &enc, aad.as_bytes()) {
                    if let Some((loaded_order, loaded_map)) = decode_echo_ring(&plain) {
                        *entry = (loaded_order, loaded_map);
                    }
                }
            }
        }
    }
    entry.1.get(&dig).cloned()
}

pub fn clear_outgoing_echo_cache() {
    if let Ok(mut cache) = OUTGOING_ECHO_CACHE.lock() {
        cache.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut alice = RatchetSession::init(&a_sk, &b_pk).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk).unwrap();

        let w0 = alice.encrypt(b"hello bob 0").unwrap();
        assert!(w0.starts_with(NHDR_PREFIX));
        let w1 = alice.encrypt(b"hello bob 1").unwrap();
        assert_eq!(bob.decrypt(&w0).unwrap(), b"hello bob 0");
        assert_eq!(bob.decrypt(&w1).unwrap(), b"hello bob 1");

        // Bob replies (triggers DH ratchet step).
        let r0 = bob.encrypt(b"hi alice 0").unwrap();
        assert_eq!(alice.decrypt(&r0).unwrap(), b"hi alice 0");

        // Alice replies again (triggers next DH ratchet step).
        let w2 = alice.encrypt(b"pong alice 2").unwrap();
        assert_eq!(bob.decrypt(&w2).unwrap(), b"pong alice 2");

        // Replay of old ciphertext is rejected after keys advance.
        assert!(bob.decrypt(&w0).is_err());
        assert!(alice.decrypt(&r0).is_err());

        // Forward secrecy: re-initializing from static keys or advancing past
        // turn 1 cannot decrypt w2 or r0 because ephemeral DH keys moved.
        let mut alice_stale = RatchetSession::init(&a_sk, &b_pk).unwrap();
        assert!(alice_stale.decrypt(&r0).is_err());
        let mut bob_stale = RatchetSession::init(&b_sk, &a_pk).unwrap();
        assert!(bob_stale.decrypt(&w2).is_err());
    }

    #[test]
    fn simultaneous_initial_sends_and_out_of_order_delivery() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk).unwrap();

        // Both send before receiving the other's first message.
        let a0 = alice.encrypt(b"a0").unwrap();
        let a1 = alice.encrypt(b"a1").unwrap();
        let b0 = bob.encrypt(b"b0").unwrap();
        let b1 = bob.encrypt(b"b1").unwrap();

        // Out of order delivery of initial messages.
        assert_eq!(bob.decrypt(&a1).unwrap(), b"a1");
        assert_eq!(bob.decrypt(&a0).unwrap(), b"a0");
        assert_eq!(alice.decrypt(&b1).unwrap(), b"b1");
        assert_eq!(alice.decrypt(&b0).unwrap(), b"b0");

        // Now full DH ratchet ping-pong works seamlessly.
        let a2 = alice.encrypt(b"a2-dh").unwrap();
        let a3 = alice.encrypt(b"a3-dh").unwrap();
        assert_eq!(bob.decrypt(&a3).unwrap(), b"a3-dh");
        assert_eq!(bob.decrypt(&a2).unwrap(), b"a2-dh");
    }

    #[test]
    fn tampered_header_aad_rejected() {
        let (a_sk, a_pk, b_sk, b_pk) = mk_pair();
        let mut alice = RatchetSession::init(&a_sk, &b_pk).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk).unwrap();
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
        let mut alice = RatchetSession::init(&a_sk, &b_pk).unwrap();
        let mut bob = RatchetSession::init(&b_sk, &a_pk).unwrap();

        let w0 = alice.encrypt(b"m0").unwrap();
        assert_eq!(bob.decrypt(&w0).unwrap(), b"m0");
        save_ratchet_session(&dir, &a_sk, &b_pk, &alice).unwrap();
        save_ratchet_session(&dir, &b_sk, &a_pk, &bob).unwrap();

        // State file on disk must not contain plaintext secrets or message.
        let on_disk = std::fs::read(ratchet_state_path(&dir, &a_sk, &b_pk)).unwrap();
        assert!(!on_disk.windows(6).any(|w| w == STATE_FILE_MAGIC));

        let mut alice2 = load_or_init_ratchet_session(Some(&dir), &a_sk, &b_pk).unwrap();
        let mut bob2 = load_or_init_ratchet_session(Some(&dir), &b_sk, &a_pk).unwrap();
        let r0 = bob2.encrypt(b"reply").unwrap();
        assert_eq!(alice2.decrypt(&r0).unwrap(), b"reply");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
