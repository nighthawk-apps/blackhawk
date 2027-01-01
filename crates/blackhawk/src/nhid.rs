//! Nighthawk Identity (`nhid1…`), signed contact cards, legacy imports,
//! safety numbers, and call-signaling authentication.
//!
//! Cryptographically isolated from money spend keys (`mnemonic.rs` /
//! `"nighthawk-drk-v1"`). Never log mnemonic words, `nhid_root`, or secrets.

use std::collections::HashSet;
use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::DarkfiWalletNativeError;

/// BLAKE3 derive-key context for deriving the 32-byte `nhid_root` from the 22-word mnemonic.
pub const DOMAIN_NHID_ROOT: &str = "nighthawk-nhid-root-v1";

/// BLAKE3 derive-key context for deriving the per-persona Ed25519 signing seed.
pub const DOMAIN_NHID_ED25519: &str = "nighthawk-nhid-ed25519-v1";

/// BLAKE3 derive-key context for deriving the per-persona, per-epoch DM X25519 secret.
pub const DOMAIN_NHID_DM_X25519: &str = "nighthawk-nhid-dm-x25519-v1";

/// Domain separator prefix for signed contact cards.
/// v2 signs the ML-KEM-768 key (`q`) too.
pub const DOMAIN_CARD_SIG: &[u8] = b"nighthawk-card-v2\0";

/// BLAKE3 derive-key context for symmetric safety numbers over NH ID public keys.
pub const DOMAIN_SAFETY_NUMBER: &str = "nighthawk-nhid-safety-number-v1";

/// Bech32m human-readable part for Nighthawk IDs.
pub const NHID_HRP: &str = "nhid";

/// Payload version byte prepended to the 32-byte Ed25519 public key before Bech32m encoding.
pub const NHID_PAYLOAD_VERSION: u8 = 0x01;

/// Capability of a contact whose wallet reads clue keys and payment notices that
/// arrive in the chat.
pub const CAP_WALLET_FRAMES: &str = "omr4";

/// Default capability tokens advertised on exported Nighthawk contact cards.
pub const DEFAULT_CAPABILITIES: &[&str] = &[
    "dm",
    "dr",
    "pq",
    "rtc-audio",
    "rtc-video",
    CAP_WALLET_FRAMES,
];

const EXPECTED_MNEMONIC_WORDS: usize = 22;
const NHID_ROOT_LEN: usize = 32;
const ED25519_PK_LEN: usize = 32;
const NHID_PAYLOAD_LEN: usize = 1 + ED25519_PK_LEN;
const LEGACY_SHARE_PREFIX: &str = "!darkfi-dm-pubkey:";

/// Derived Nighthawk identity and epoch-scoped DM keypair.
#[derive(Clone)]
pub struct NhIdentity {
    pub nhid: String,
    pub ed25519_public: Vec<u8>,
    pub dm_secret_b58: String,
    pub dm_public_b58: String,
    /// ML-KEM-768 public key (base64url), derived from the DM secret.
    pub pq_public_b64: String,
    pub persona_index: u32,
    pub dm_epoch: u64,
}

impl fmt::Debug for NhIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NhIdentity")
            .field("nhid", &self.nhid)
            .field("ed25519_public", &self.ed25519_public)
            .field("dm_secret_b58", &"[REDACTED]")
            .field("dm_public_b58", &self.dm_public_b58)
            .field("pq_public_b64", &self.pq_public_b64)
            .field("persona_index", &self.persona_index)
            .field("dm_epoch", &self.dm_epoch)
            .finish()
    }
}

/// Exported signed Nighthawk contact card (URI + JSON mirror + fields).
#[derive(Debug, Clone)]
pub struct ContactCardExport {
    pub uri: String,
    pub json: String,
    pub nhid: String,
    pub dm_public_b58: String,
    /// ML-KEM-768 public key (base64url) the card signs.
    pub pq_public_b64: String,
    pub dm_epoch: u64,
    pub capabilities: Vec<String>,
    pub timestamp_unix: u64,
    pub signature_b64url: String,
}

/// Parsed contact card or legacy import result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedContactCard {
    pub source_kind: String,
    pub nhid: Option<String>,
    pub dm_public_b58: Option<String>,
    /// ML-KEM-768 public key (base64url): set for signed cards, which always carry it.
    pub pq_public_b64: Option<String>,
    pub dm_epoch: Option<u64>,
    pub nick: Option<String>,
    pub capabilities: Vec<String>,
    pub wallet_address: Option<String>,
    pub timestamp_unix: Option<u64>,
    pub signature_verified: bool,
}

#[derive(Serialize, Deserialize)]
struct ContactCardJson<'a> {
    id: &'a str,
    k: &'a str,
    q: &'a str,
    e: u64,
    cap: Vec<String>,
    ts: u64,
    sig: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JsonCapabilities {
    List(Vec<String>),
    Csv(String),
}

#[derive(Deserialize)]
struct ContactCardJsonOwned {
    id: String,
    k: String,
    q: String,
    e: u64,
    cap: JsonCapabilities,
    ts: u64,
    sig: String,
    #[serde(default)]
    n: Option<String>,
}

fn zeroize_words(words: &mut [String]) {
    for w in words {
        w.zeroize();
    }
}

/// Derive the 32-byte `nhid_root` from a 22-word wallet mnemonic.
///
/// Words are trimmed, NFKD-normalized, lowercased, and NUL-delimited into
/// `blake3::Hasher::new_derive_key(DOMAIN_NHID_ROOT)`. All owned input words
/// and intermediate strings are zeroized.
pub fn nhid_root_from_wallet_mnemonic(
    mut mnemonic: Vec<String>,
) -> Result<Vec<u8>, DarkfiWalletNativeError> {
    if mnemonic.len() != EXPECTED_MNEMONIC_WORDS {
        zeroize_words(&mut mnemonic);
        return Err(DarkfiWalletNativeError::CryptoError(format!(
            "expected {EXPECTED_MNEMONIC_WORDS} mnemonic words"
        )));
    }

    let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_NHID_ROOT);
    for idx in 0..mnemonic.len() {
        let nfkd = Zeroizing::new(mnemonic[idx].trim().nfkd().collect::<String>());
        let normalized = Zeroizing::new(nfkd.trim().to_lowercase());
        mnemonic[idx].zeroize();
        if normalized.is_empty() {
            zeroize_words(&mut mnemonic[idx + 1..]);
            return Err(DarkfiWalletNativeError::CryptoError(
                "mnemonic word must not be empty".into(),
            ));
        }
        hasher.update(normalized.as_bytes());
        hasher.update(&[0u8]);
    }

    Ok(hasher.finalize().as_bytes().to_vec())
}

fn signing_key_from_root(root: &[u8; 32], persona_index: u32) -> SigningKey {
    let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_NHID_ED25519);
    hasher.update(root);
    hasher.update(&persona_index.to_le_bytes());
    let seed = Zeroizing::new(*hasher.finalize().as_bytes());
    SigningKey::from_bytes(&seed)
}

fn validate_nhid_root(nhid_root: Vec<u8>) -> Result<Zeroizing<[u8; 32]>, DarkfiWalletNativeError> {
    let root_vec = Zeroizing::new(nhid_root);
    if root_vec.len() != NHID_ROOT_LEN {
        return Err(DarkfiWalletNativeError::CryptoError(format!(
            "nhid_root must be {NHID_ROOT_LEN} bytes"
        )));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&root_vec);
    Ok(arr)
}

fn encode_nhid(verifying_key: &VerifyingKey) -> Result<String, DarkfiWalletNativeError> {
    let hrp = Hrp::parse(NHID_HRP)
        .map_err(|e| DarkfiWalletNativeError::CryptoError(format!("invalid nhid HRP: {e}")))?;
    let mut payload = [0u8; NHID_PAYLOAD_LEN];
    payload[0] = NHID_PAYLOAD_VERSION;
    payload[1..].copy_from_slice(&verifying_key.to_bytes());
    bech32::encode::<Bech32m>(hrp, &payload)
        .map_err(|e| DarkfiWalletNativeError::CryptoError(format!("bech32m encode failed: {e}")))
}

/// Strictly decode a Bech32m `nhid1…` string into its 32-byte Ed25519 public key.
///
/// Rejects plain Bech32 checksums, mismatched HRPs, wrong payload versions or
/// lengths, and invalid Ed25519 curve points.
pub fn decode_nhid(nhid: &str) -> Result<[u8; 32], DarkfiWalletNativeError> {
    let checked = CheckedHrpstring::new::<Bech32m>(nhid.trim())
        .map_err(|_| DarkfiWalletNativeError::CryptoError("invalid bech32m nhid".into()))?;
    if checked.hrp().as_str() != NHID_HRP {
        return Err(DarkfiWalletNativeError::CryptoError(
            "unexpected nhid HRP".into(),
        ));
    }
    let payload: Vec<u8> = checked.byte_iter().collect();
    if payload.len() != NHID_PAYLOAD_LEN {
        return Err(DarkfiWalletNativeError::CryptoError(
            "invalid nhid payload length".into(),
        ));
    }
    if payload[0] != NHID_PAYLOAD_VERSION {
        return Err(DarkfiWalletNativeError::CryptoError(
            "unsupported nhid payload version".into(),
        ));
    }
    let mut pk = [0u8; ED25519_PK_LEN];
    pk.copy_from_slice(&payload[1..]);
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|_| DarkfiWalletNativeError::CryptoError("invalid ed25519 public key".into()))?;
    if vk.is_weak() {
        return Err(DarkfiWalletNativeError::CryptoError(
            "weak ed25519 public key".into(),
        ));
    }
    Ok(pk)
}

/// Derive a Nighthawk identity (Ed25519 `nhid1…` + epoch-scoped ChaChaBox DM keypair).
pub fn derive_nh_identity(
    nhid_root: Vec<u8>,
    persona_index: u32,
    dm_epoch: u64,
) -> Result<NhIdentity, DarkfiWalletNativeError> {
    let root = validate_nhid_root(nhid_root)?;
    let signing_key = signing_key_from_root(&root, persona_index);
    let verifying_key = signing_key.verifying_key();
    let nhid = encode_nhid(&verifying_key)?;

    let mut dm_hasher = blake3::Hasher::new_derive_key(DOMAIN_NHID_DM_X25519);
    dm_hasher.update(&*root);
    dm_hasher.update(&persona_index.to_le_bytes());
    dm_hasher.update(&dm_epoch.to_le_bytes());
    let dm_seed = Zeroizing::new(*dm_hasher.finalize().as_bytes());
    let dm_secret = crypto_box::SecretKey::from_bytes(*dm_seed);
    let dm_public = dm_secret.public_key();
    let dm_secret_bytes = Zeroizing::new(dm_secret.to_bytes());
    let pq_public = blackhawk_pq::dm::DmKem::from_dm_secret(&dm_secret_bytes).public_key();

    Ok(NhIdentity {
        nhid,
        ed25519_public: verifying_key.to_bytes().to_vec(),
        dm_secret_b58: bs58::encode(&*dm_secret_bytes).into_string(),
        dm_public_b58: bs58::encode(dm_public.to_bytes()).into_string(),
        pq_public_b64: URL_SAFE_NO_PAD.encode(pq_public),
        persona_index,
        dm_epoch,
    })
}

fn normalize_capabilities(
    raw: &[String],
    fallback_defaults: bool,
) -> Result<Vec<String>, DarkfiWalletNativeError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let token = item.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if token.contains(',') || token.contains('\0') {
            return Err(DarkfiWalletNativeError::CryptoError(
                "invalid capability token".into(),
            ));
        }
        if seen.insert(token.clone()) {
            out.push(token);
        }
    }
    if out.is_empty() && fallback_defaults {
        for &cap in DEFAULT_CAPABILITIES {
            out.push(cap.to_string());
        }
    }
    Ok(out)
}

fn clean_nick_opt(nick: Option<&str>) -> Result<Option<String>, DarkfiWalletNativeError> {
    match nick {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.contains('\0') {
                return Err(DarkfiWalletNativeError::CryptoError(
                    "nick contains NUL byte".into(),
                ));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

fn canonical_card_bytes(
    nhid: &str,
    dm_public_b58: &str,
    pq_public_b64: &str,
    dm_epoch: u64,
    cap_csv: &str,
    timestamp_unix: u64,
    clean_nick: Option<&str>,
) -> Vec<u8> {
    let nick_str = clean_nick.unwrap_or("");
    let epoch_str = dm_epoch.to_string();
    let ts_str = timestamp_unix.to_string();
    let mut out = Vec::with_capacity(
        DOMAIN_CARD_SIG.len()
            + nhid.len()
            + dm_public_b58.len()
            + pq_public_b64.len()
            + epoch_str.len()
            + cap_csv.len()
            + ts_str.len()
            + nick_str.len()
            + 7,
    );
    out.extend_from_slice(DOMAIN_CARD_SIG);
    out.extend_from_slice(nhid.as_bytes());
    out.push(0);
    out.extend_from_slice(dm_public_b58.as_bytes());
    out.push(0);
    out.extend_from_slice(pq_public_b64.as_bytes());
    out.push(0);
    out.extend_from_slice(epoch_str.as_bytes());
    out.push(0);
    out.extend_from_slice(cap_csv.as_bytes());
    out.push(0);
    out.extend_from_slice(ts_str.as_bytes());
    out.push(0);
    out.extend_from_slice(nick_str.as_bytes());
    out.push(0);
    out
}

/// RFC 3986 percent-encode arbitrary UTF-8 string keeping unreserved bytes literal.
fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decode a 32-byte bs58 value. Length and alphabet only.
fn decode_bs58_32(candidate: &str) -> Option<[u8; 32]> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = bs58::decode(trimmed).into_vec().ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Decode a contact-card DM public key and reject all-zero / small-order X25519 points.
fn decode_bs58_dm_public(candidate: &str) -> Option<[u8; 32]> {
    let out = decode_bs58_32(candidate)?;
    if crate::x25519_public_key_is_small_order(&out) {
        return None;
    }
    Some(out)
}

/// Format and Ed25519-sign a Nighthawk contact card URI + JSON mirror.
pub fn format_contact_card(
    nhid_root: Vec<u8>,
    persona_index: u32,
    dm_epoch: u64,
    nick: Option<String>,
    capabilities: Vec<String>,
    timestamp_unix: u64,
) -> Result<ContactCardExport, DarkfiWalletNativeError> {
    let root = validate_nhid_root(nhid_root)?;
    let signing_key = signing_key_from_root(&root, persona_index);
    let identity = derive_nh_identity(root.to_vec(), persona_index, dm_epoch)?;
    let caps = normalize_capabilities(&capabilities, true)?;
    let cap_csv = caps.join(",");
    let clean_nick = clean_nick_opt(nick.as_deref())?;

    let msg = canonical_card_bytes(
        &identity.nhid,
        &identity.dm_public_b58,
        &identity.pq_public_b64,
        dm_epoch,
        &cap_csv,
        timestamp_unix,
        clean_nick.as_deref(),
    );
    let sig: Signature = signing_key.sign(&msg);
    let signature_b64url = URL_SAFE_NO_PAD.encode(sig.to_bytes());

    let encoded_caps = caps
        .iter()
        .map(|c| percent_encode_unreserved(c))
        .collect::<Vec<_>>()
        .join(",");
    let mut uri = format!(
        "nighthawk://card?id={}&k={}&q={}&e={}&cap={}&ts={}&sig={}",
        identity.nhid,
        identity.dm_public_b58,
        identity.pq_public_b64,
        dm_epoch,
        encoded_caps,
        timestamp_unix,
        signature_b64url
    );
    if let Some(ref n) = clean_nick {
        uri.push_str("&n=");
        uri.push_str(&percent_encode_unreserved(n));
    }

    let json_payload = ContactCardJson {
        id: &identity.nhid,
        k: &identity.dm_public_b58,
        q: &identity.pq_public_b64,
        e: dm_epoch,
        cap: caps.clone(),
        ts: timestamp_unix,
        sig: &signature_b64url,
        n: clean_nick.as_deref(),
    };
    let json = serde_json::to_string(&json_payload).map_err(|e| {
        DarkfiWalletNativeError::CryptoError(format!("contact card JSON serialize failed: {e}"))
    })?;

    Ok(ContactCardExport {
        uri,
        json,
        nhid: identity.nhid,
        dm_public_b58: identity.dm_public_b58,
        pq_public_b64: identity.pq_public_b64,
        dm_epoch,
        capabilities: caps,
        timestamp_unix,
        signature_b64url,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_and_build_signed_card(
    source_kind: &str,
    nhid: String,
    dm_public_b58: String,
    pq_public_b64: String,
    dm_epoch: u64,
    caps: Vec<String>,
    timestamp_unix: u64,
    sig_b64url: &str,
    nick: Option<String>,
) -> Result<ParsedContactCard, DarkfiWalletNativeError> {
    let pk_bytes = decode_nhid(&nhid)?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| DarkfiWalletNativeError::CryptoError("invalid ed25519 public key".into()))?;
    if decode_bs58_dm_public(&dm_public_b58).is_none() {
        return Err(DarkfiWalletNativeError::CryptoError(
            "invalid or low-order DM public key".into(),
        ));
    }
    let pq_valid = URL_SAFE_NO_PAD
        .decode(pq_public_b64.trim())
        .is_ok_and(|key| blackhawk_pq::dm::is_valid_public_key(&key));
    if !pq_valid {
        return Err(DarkfiWalletNativeError::CryptoError(
            "invalid ML-KEM-768 key in card".into(),
        ));
    }
    let clean_nick = clean_nick_opt(nick.as_deref())?;
    let cap_csv = caps.join(",");

    let sig_raw = URL_SAFE_NO_PAD.decode(sig_b64url.trim()).map_err(|_| {
        DarkfiWalletNativeError::CryptoError("invalid card signature encoding".into())
    })?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| {
        DarkfiWalletNativeError::CryptoError("invalid card signature length".into())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let msg = canonical_card_bytes(
        &nhid,
        &dm_public_b58,
        &pq_public_b64,
        dm_epoch,
        &cap_csv,
        timestamp_unix,
        clean_nick.as_deref(),
    );
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| DarkfiWalletNativeError::CryptoError("invalid card signature".into()))?;

    Ok(ParsedContactCard {
        source_kind: source_kind.to_string(),
        nhid: Some(nhid),
        dm_public_b58: Some(dm_public_b58),
        pq_public_b64: Some(pq_public_b64),
        dm_epoch: Some(dm_epoch),
        nick: clean_nick,
        capabilities: caps,
        wallet_address: None,
        timestamp_unix: Some(timestamp_unix),
        signature_verified: true,
    })
}

fn extract_uri_with_prefix(text: &str, prefix_lower: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find(prefix_lower)?;
    let rest = &text[start..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let token = rest[..end].trim_end_matches(['.', ',', ';', ')', '>', ']', '"', '\'']);
    Some(token.to_string())
}

fn parse_signed_card_uri(raw_uri: &str) -> Result<ParsedContactCard, DarkfiWalletNativeError> {
    let url = url::Url::parse(raw_uri).map_err(|_| {
        DarkfiWalletNativeError::CryptoError("malformed nighthawk://card URI".into())
    })?;
    let mut id: Option<String> = None;
    let mut k: Option<String> = None;
    let mut q: Option<String> = None;
    let mut e: Option<u64> = None;
    let mut cap_raw: Option<String> = None;
    let mut ts: Option<u64> = None;
    let mut sig: Option<String> = None;
    let mut n: Option<String> = None;

    for (key, val) in url.query_pairs() {
        match key.as_ref() {
            "id" => id = Some(val.trim().to_string()),
            "k" => k = Some(val.trim().to_string()),
            "q" => q = Some(val.trim().to_string()),
            "e" => {
                e = Some(val.trim().parse::<u64>().map_err(|_| {
                    DarkfiWalletNativeError::CryptoError("invalid dm_epoch in card URI".into())
                })?);
            }
            "cap" => cap_raw = Some(val.into_owned()),
            "ts" => {
                ts = Some(val.trim().parse::<u64>().map_err(|_| {
                    DarkfiWalletNativeError::CryptoError("invalid timestamp in card URI".into())
                })?);
            }
            "sig" => sig = Some(val.trim().to_string()),
            "n" => n = Some(val.into_owned()),
            _ => {}
        }
    }

    let nhid = id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing id in card URI".into()))?;
    let dm_public_b58 = k
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing k in card URI".into()))?;
    let pq_public_b64 = q
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing q in card URI".into()))?;
    let dm_epoch =
        e.ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing e in card URI".into()))?;
    let cap_csv = cap_raw
        .ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing cap in card URI".into()))?;
    let cap_items: Vec<String> = cap_csv.split(',').map(str::to_string).collect();
    let caps = normalize_capabilities(&cap_items, false)?;
    let timestamp_unix =
        ts.ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing ts in card URI".into()))?;
    let sig_str = sig
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DarkfiWalletNativeError::CryptoError("missing sig in card URI".into()))?;

    verify_and_build_signed_card(
        "card_uri",
        nhid,
        dm_public_b58,
        pq_public_b64,
        dm_epoch,
        caps,
        timestamp_unix,
        &sig_str,
        n,
    )
}

fn parse_signed_card_json(raw_json: &str) -> Result<ParsedContactCard, DarkfiWalletNativeError> {
    let card: ContactCardJsonOwned = serde_json::from_str(raw_json)
        .map_err(|_| DarkfiWalletNativeError::CryptoError("invalid card JSON".into()))?;
    let raw_caps: Vec<String> = match card.cap {
        JsonCapabilities::List(items) => items,
        JsonCapabilities::Csv(csv) => csv.split(',').map(str::to_string).collect(),
    };
    let caps = normalize_capabilities(&raw_caps, false)?;
    if card.sig.trim().is_empty() {
        return Err(DarkfiWalletNativeError::CryptoError(
            "missing sig in card JSON".into(),
        ));
    }
    verify_and_build_signed_card(
        "card_json",
        card.id.trim().to_string(),
        card.k.trim().to_string(),
        card.q.trim().to_string(),
        card.e,
        caps,
        card.ts,
        &card.sig,
        card.n,
    )
}

fn parse_legacy_contact_uri(raw_uri: &str) -> Result<ParsedContactCard, DarkfiWalletNativeError> {
    let url = url::Url::parse(raw_uri).map_err(|_| {
        DarkfiWalletNativeError::CryptoError("malformed nighthawk://contact URI".into())
    })?;
    let mut dm_public_b58: Option<String> = None;
    let mut nick: Option<String> = None;
    let mut wallet_address: Option<String> = None;
    let mut ratchet = false;

    for (key, val) in url.query_pairs() {
        let lower_k = key.to_ascii_lowercase();
        let trimmed_v = val.trim();
        if trimmed_v.is_empty() {
            continue;
        }
        match lower_k.as_str() {
            "dm" | "k" | "pubkey" | "key" | "dm_pubkey" | "dmpublickey" => {
                if decode_bs58_dm_public(trimmed_v).is_some() {
                    dm_public_b58 = Some(trimmed_v.to_string());
                }
            }
            "nick" | "name" | "label" => {
                nick = Some(trimmed_v.to_string());
            }
            "addr" | "address" | "wallet" | "walletaddress" => {
                wallet_address = Some(trimmed_v.to_string());
            }
            "dr" => {
                ratchet = trimmed_v == "1" || trimmed_v.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }

    if dm_public_b58.is_none() && wallet_address.is_none() {
        return Err(DarkfiWalletNativeError::CryptoError(
            "legacy contact URI has neither DM key nor wallet address".into(),
        ));
    }

    let mut capabilities = Vec::new();
    if dm_public_b58.is_some() {
        capabilities.push("dm".to_string());
        if ratchet {
            capabilities.push("dr".to_string());
        }
    }

    Ok(ParsedContactCard {
        source_kind: "legacy_contact_uri".to_string(),
        nhid: None,
        dm_public_b58,
        pq_public_b64: None,
        dm_epoch: None,
        nick,
        capabilities,
        wallet_address,
        timestamp_unix: None,
        signature_verified: false,
    })
}

fn parse_legacy_share_line(
    text: &str,
) -> Option<Result<ParsedContactCard, DarkfiWalletNativeError>> {
    let idx = text.find(LEGACY_SHARE_PREFIX)?;
    let rest = &text[idx + LEGACY_SHARE_PREFIX.len()..];
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect();
    if decode_bs58_dm_public(&token).is_none() {
        return Some(Err(DarkfiWalletNativeError::CryptoError(
            "invalid base58 key after !darkfi-dm-pubkey:".into(),
        )));
    }
    Some(Ok(ParsedContactCard {
        source_kind: "legacy_share_line".to_string(),
        nhid: None,
        dm_public_b58: Some(token),
        pq_public_b64: None,
        dm_epoch: None,
        nick: None,
        capabilities: vec!["dm".to_string()],
        wallet_address: None,
        timestamp_unix: None,
        signature_verified: false,
    }))
}

fn parse_wallet_only(trimmed: &str) -> Option<Result<ParsedContactCard, DarkfiWalletNativeError>> {
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("drk:") {
        &trimmed[4..]
    } else if lower.starts_with("darkfi:") {
        &trimmed[7..]
    } else {
        return None;
    };
    let addr = rest.split('?').next().unwrap_or("").trim();
    if addr.is_empty() {
        return Some(Err(DarkfiWalletNativeError::InvalidAddress(
            "empty wallet address".into(),
        )));
    }
    Some(Ok(ParsedContactCard {
        source_kind: "wallet_only".to_string(),
        nhid: None,
        dm_public_b58: None,
        pq_public_b64: None,
        dm_epoch: None,
        nick: None,
        capabilities: Vec::new(),
        wallet_address: Some(addr.to_string()),
        timestamp_unix: None,
        signature_verified: false,
    }))
}

fn parse_raw_dm_key(trimmed: &str) -> Option<ParsedContactCard> {
    for raw_tok in trimmed.split_whitespace() {
        let candidate = raw_tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if (32..=44).contains(&candidate.len()) && decode_bs58_dm_public(candidate).is_some() {
            return Some(ParsedContactCard {
                source_kind: "raw_dm_key".to_string(),
                nhid: None,
                dm_public_b58: Some(candidate.to_string()),
                pq_public_b64: None,
                dm_epoch: None,
                nick: None,
                capabilities: vec!["dm".to_string()],
                wallet_address: None,
                timestamp_unix: None,
                signature_verified: false,
            });
        }
    }
    None
}

/// Parse a signed Nighthawk contact card (`nighthawk://card?...` or JSON) or
/// legacy import (`nighthawk://contact?...`, `!darkfi-dm-pubkey:`, `drk:`/`darkfi:`,
/// or raw 32-byte bs58 DM public key).
///
/// Signed `card_uri` and `card_json` inputs fail closed with `CryptoError` if the
/// Ed25519 signature is missing or invalid.
pub fn parse_contact_card(raw: String) -> Result<ParsedContactCard, DarkfiWalletNativeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DarkfiWalletNativeError::CryptoError(
            "empty contact card input".into(),
        ));
    }

    if let Some(uri) = extract_uri_with_prefix(trimmed, "nighthawk://card?") {
        return parse_signed_card_uri(&uri);
    }
    if trimmed.to_ascii_lowercase().starts_with("nighthawk://card") {
        return Err(DarkfiWalletNativeError::CryptoError(
            "incomplete nighthawk://card URI".into(),
        ));
    }

    if trimmed.starts_with('{') {
        return parse_signed_card_json(trimmed);
    }

    if let Some(uri) = extract_uri_with_prefix(trimmed, "nighthawk://contact?") {
        return parse_legacy_contact_uri(&uri);
    }

    if let Some(res) = parse_legacy_share_line(trimmed) {
        return res;
    }

    if let Some(res) = parse_wallet_only(trimmed) {
        return res;
    }

    if let Some(card) = parse_raw_dm_key(trimmed) {
        return Ok(card);
    }

    Err(DarkfiWalletNativeError::CryptoError(
        "unrecognized contact card format".into(),
    ))
}

/// Compute a symmetric 50-digit safety number (10 space-separated 5-digit groups)
/// over two Bech32m `nhid1…` public keys.
pub fn safety_number_for_nhids(
    local_nhid: String,
    peer_nhid: String,
) -> Result<String, DarkfiWalletNativeError> {
    let a = decode_nhid(&local_nhid)?;
    let b = decode_nhid(&peer_nhid)?;
    let (first, second) = if a <= b { (a, b) } else { (b, a) };

    let mut hasher = blake3::Hasher::new_derive_key(DOMAIN_SAFETY_NUMBER);
    hasher.update(&first);
    hasher.update(&second);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();

    let mut groups = Vec::with_capacity(10);
    for i in 0..10 {
        let val = u32::from_be_bytes([0, bytes[i * 3], bytes[i * 3 + 1], bytes[i * 3 + 2]]);
        groups.push(format!("{:05}", val % 100_000));
    }
    Ok(groups.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mnemonic_22() -> Vec<String> {
        vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn alt_mnemonic_22() -> Vec<String> {
        vec![
            "zoo", "zone", "zero", "youth", "young", "you", "yellow", "year", "yard", "wrong",
            "write", "wrap", "worth", "worry", "world", "work", "word", "wood", "wonder", "woman",
            "wolf", "witness",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn golden_vectors_and_nfkd_equivalence() {
        let root = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root");
        assert_eq!(
            hex_encode(&root),
            "edaff797f083325bfcddacef47f5c37c793c5ee6b994e8010ef47480b975d361"
        );

        let id = derive_nh_identity(root.clone(), 0, 1).expect("identity");
        assert_eq!(
            id.nhid,
            "nhid1qyupvxfsu2zhgqck7htzn9ast94qllh84capzje2uz9g53p4cy2vuj6z4w9"
        );
        assert_eq!(
            id.dm_public_b58,
            "Edhj23NJGsp7VhWuBWvhr28ALakgFoeyDvPFS4MsyHR6"
        );

        let card = format_contact_card(
            root.clone(),
            0,
            1,
            Some("  Alice  ".to_string()),
            // Written out: the vector must not follow the defaults.
            ["dm", "dr", "pq", "rtc-audio", "rtc-video"]
                .map(str::to_string)
                .to_vec(),
            1_700_000_000,
        )
        .expect("card");
        assert_eq!(
            card.signature_b64url,
            "W8JPTU9ccQZFB9w_zXvoXtkGVgNqSiWP3CApocpyuu5GiVPeIHQJz374nIawLrSBY9rgEhLkmX2VLlu5nV22Ag"
        );

        // NFKD / case / surrounding whitespace equivalence: full-width ASCII + uppercase + spaces.
        let mut noisy = test_mnemonic_22();
        noisy[0] = "  \u{FF21}BANDON  ".to_string(); // full-width 'Ａ' + uppercase
        noisy[5] = "\tAbSeNt\n".to_string();
        let noisy_root = nhid_root_from_wallet_mnemonic(noisy).expect("noisy root");
        assert_eq!(noisy_root, root);

        // Reject wrong word count or empty word.
        let mut short = test_mnemonic_22();
        short.pop();
        assert!(nhid_root_from_wallet_mnemonic(short).is_err());

        let mut with_empty = test_mnemonic_22();
        with_empty[10] = "   ".to_string();
        assert!(nhid_root_from_wallet_mnemonic(with_empty).is_err());

        // Reject non-32-byte nhid_root.
        assert!(derive_nh_identity(vec![0u8; 31], 0, 0).is_err());
    }

    #[test]
    fn domain_isolation_from_money_keys_and_epoch_separation() {
        let words = test_mnemonic_22();
        let money_seed = crate::mnemonic::derivation_seed_from_mnemonic(&words);
        let nhid_root = nhid_root_from_wallet_mnemonic(words.clone()).expect("root");
        assert_ne!(nhid_root.as_slice(), &money_seed[..]);

        let money_sk = crate::mnemonic::secret_key_from_mnemonic(&words).expect("money sk");
        let money_pk = darkfi_sdk::crypto::PublicKey::from_secret(money_sk);
        let money_hd_sk = crate::mnemonic::secret_key_from_seed_index(&money_seed, 0).expect("hd");
        let money_hd_pk = darkfi_sdk::crypto::PublicKey::from_secret(money_hd_sk);

        let id0_e0 = derive_nh_identity(nhid_root.clone(), 0, 0).expect("p0 e0");
        let id0_e1 = derive_nh_identity(nhid_root.clone(), 0, 1).expect("p0 e1");
        let id1_e0 = derive_nh_identity(nhid_root, 1, 0).expect("p1 e0");

        assert_eq!(id0_e0.nhid, id0_e1.nhid);
        assert_eq!(id0_e0.ed25519_public, id0_e1.ed25519_public);
        assert_ne!(id0_e0.dm_public_b58, id0_e1.dm_public_b58);
        assert_ne!(id0_e0.dm_secret_b58, id0_e1.dm_secret_b58);

        assert_ne!(id0_e0.nhid, id1_e0.nhid);
        assert_ne!(id0_e0.dm_public_b58, id1_e0.dm_public_b58);

        let dm_sk_bytes = bs58::decode(&id0_e0.dm_secret_b58).into_vec().expect("b58");
        assert_ne!(dm_sk_bytes.as_slice(), &money_seed[..]);
        assert_ne!(
            id0_e0.ed25519_public.as_slice(),
            money_pk.to_bytes().as_slice()
        );
        assert_ne!(
            id0_e0.ed25519_public.as_slice(),
            money_hd_pk.to_bytes().as_slice()
        );

        let dbg = format!("{id0_e0:?}");
        assert!(!dbg.contains(&id0_e0.dm_secret_b58));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn chacha_dm_encrypt_decrypt_interop() {
        let root_a = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root a");
        let root_b = nhid_root_from_wallet_mnemonic(alt_mnemonic_22()).expect("root b");
        let alice = derive_nh_identity(root_a, 0, 1).expect("alice");
        let bob = derive_nh_identity(root_b, 0, 1).expect("bob");

        let alice_sk = bs58::decode(&alice.dm_secret_b58).into_vec().expect("sk");
        let alice_pk = bs58::decode(&alice.dm_public_b58).into_vec().expect("pk");
        let bob_sk = bs58::decode(&bob.dm_secret_b58).into_vec().expect("sk");
        let bob_pk = bs58::decode(&bob.dm_public_b58).into_vec().expect("pk");

        let ciphertext = crate::chacha_encrypt_dm(alice_sk, bob_pk, "hello nighthawk rtc".into())
            .expect("encrypt");
        let plaintext = crate::chacha_decrypt_dm(bob_sk, alice_pk, ciphertext).expect("decrypt");
        assert_eq!(plaintext, "hello nighthawk rtc");
    }

    #[test]
    fn contact_card_uri_json_roundtrip_and_tamper_rejection() {
        let root = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root");
        let card = format_contact_card(
            root.clone(),
            0,
            7,
            Some(" Alice Smith ".to_string()),
            Vec::new(),
            1_710_000_123,
        )
        .expect("card");

        assert_eq!(
            card.capabilities,
            vec!["dm", "dr", "pq", "rtc-audio", "rtc-video", "omr4"]
        );
        assert!(card.uri.starts_with("nighthawk://card?id=nhid1"));
        assert!(card.uri.contains("cap=dm,dr,pq,rtc-audio,rtc-video,omr4"));
        assert!(card.uri.contains(&format!("&q={}&", card.pq_public_b64)));
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&card.pq_public_b64).unwrap().len(),
            blackhawk_pq::dm::PUBLIC_KEY_LEN
        );
        assert!(card.uri.contains("&n=Alice%20Smith"));
        // A scanner still reads a QR code of this size.
        assert!(card.uri.len() <= 2_000, "{} bytes", card.uri.len());
        assert!(!card.uri.contains("drk:"));
        assert!(!card.json.contains("drk:"));

        let parsed_uri = parse_contact_card(card.uri.clone()).expect("parse uri");
        assert_eq!(parsed_uri.source_kind, "card_uri");
        assert_eq!(parsed_uri.nhid.as_deref(), Some(card.nhid.as_str()));
        assert_eq!(
            parsed_uri.dm_public_b58.as_deref(),
            Some(card.dm_public_b58.as_str())
        );
        assert_eq!(parsed_uri.dm_epoch, Some(7));
        assert_eq!(parsed_uri.nick.as_deref(), Some("Alice Smith"));
        assert_eq!(parsed_uri.capabilities, card.capabilities);
        assert_eq!(parsed_uri.wallet_address, None);
        assert_eq!(parsed_uri.timestamp_unix, Some(1_710_000_123));
        assert_eq!(
            parsed_uri.pq_public_b64.as_deref(),
            Some(card.pq_public_b64.as_str())
        );
        assert!(parsed_uri.signature_verified);

        let embedded = format!("Hey! Add me here -> ({}) thanks", card.uri);
        let parsed_embedded = parse_contact_card(embedded).expect("parse embedded uri");
        assert_eq!(parsed_embedded, parsed_uri);

        let parsed_json = parse_contact_card(card.json.clone()).expect("parse json");
        assert_eq!(parsed_json.source_kind, "card_json");
        assert_eq!(parsed_json.nhid, parsed_uri.nhid);
        assert_eq!(parsed_json.dm_public_b58, parsed_uri.dm_public_b58);
        assert_eq!(parsed_json.dm_epoch, parsed_uri.dm_epoch);
        assert_eq!(parsed_json.pq_public_b64, parsed_uri.pq_public_b64);
        assert_eq!(parsed_json.nick, parsed_uri.nick);
        assert_eq!(parsed_json.capabilities, parsed_uri.capabilities);
        assert_eq!(parsed_json.wallet_address, None);
        assert!(parsed_json.signature_verified);

        // Tamper URI fields (epoch, capabilities, nick, sig, missing sig)
        let tampered_epoch = card.uri.replace("&e=7&", "&e=8&");
        assert!(matches!(
            parse_contact_card(tampered_epoch),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        // A swapped ML-KEM key (another valid key) breaks the signature; a
        // missing one is rejected outright.
        let other = derive_nh_identity(root.to_vec(), 0, 8).expect("other identity");
        let swapped_pq = card.uri.replace(&card.pq_public_b64, &other.pq_public_b64);
        assert!(matches!(
            parse_contact_card(swapped_pq),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));
        let missing_pq = card.uri.replace(&format!("&q={}", card.pq_public_b64), "");
        assert!(matches!(
            parse_contact_card(missing_pq),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        let tampered_cap = card.uri.replace("rtc-video", "rtc-screen");
        assert!(matches!(
            parse_contact_card(tampered_cap),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        let tampered_nick = card.uri.replace("Alice%20Smith", "Mallory");
        assert!(matches!(
            parse_contact_card(tampered_nick),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        let mut sig_bytes = URL_SAFE_NO_PAD.decode(&card.signature_b64url).expect("sig");
        sig_bytes[0] ^= 0xff;
        let bad_sig = URL_SAFE_NO_PAD.encode(sig_bytes);
        let tampered_sig = card.uri.replace(&card.signature_b64url, &bad_sig);
        assert!(matches!(
            parse_contact_card(tampered_sig),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        let missing_sig_uri = card
            .uri
            .replace(&format!("&sig={}", card.signature_b64url), "");
        assert!(matches!(
            parse_contact_card(missing_sig_uri),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        // Tamper JSON field
        let tampered_json = card.json.replace("\"e\":7", "\"e\":9");
        assert!(matches!(
            parse_contact_card(tampered_json),
            Err(DarkfiWalletNativeError::CryptoError(_))
        ));

        // Capability normalization (trim, lowercase, dedup preserving order)
        let custom = format_contact_card(
            root,
            0,
            2,
            None,
            vec![
                " RTC-Audio ".into(),
                "dm".into(),
                "rtc-audio".into(),
                "".into(),
            ],
            1_710_000_999,
        )
        .expect("custom");
        assert_eq!(custom.capabilities, vec!["rtc-audio", "dm"]);
        assert!(!custom.uri.contains("&n="));
        assert!(!custom.json.contains("\"n\""));
    }

    #[test]
    fn bech32_vs_bech32m_and_payload_validation() {
        let root = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root");
        let id = derive_nh_identity(root, 0, 0).expect("id");
        let pk = decode_nhid(&id.nhid).expect("valid nhid");
        assert_eq!(pk.as_slice(), id.ed25519_public.as_slice());

        // Plain Bech32 checksum with same payload & HRP must be rejected.
        let mut payload = vec![NHID_PAYLOAD_VERSION];
        payload.extend_from_slice(&pk);
        let hrp = Hrp::parse(NHID_HRP).expect("hrp");
        let plain_bech32 = bech32::encode::<bech32::Bech32>(hrp, &payload).expect("bech32");
        assert!(decode_nhid(&plain_bech32).is_err());

        // Wrong HRP must be rejected.
        let wrong_hrp =
            bech32::encode::<Bech32m>(Hrp::parse("drk").expect("hrp"), &payload).expect("enc");
        assert!(decode_nhid(&wrong_hrp).is_err());

        // Wrong version byte must be rejected.
        let mut bad_ver = payload.clone();
        bad_ver[0] = 0x02;
        let bad_ver_nhid = bech32::encode::<Bech32m>(hrp, &bad_ver).expect("enc");
        assert!(decode_nhid(&bad_ver_nhid).is_err());

        // Wrong length must be rejected.
        let short_nhid = bech32::encode::<Bech32m>(hrp, &payload[..16]).expect("enc");
        assert!(decode_nhid(&short_nhid).is_err());
    }

    #[test]
    fn legacy_imports_parse_correctly() {
        let root = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root");
        let id = derive_nh_identity(root, 0, 0).expect("id");
        let dm_pub = id.dm_public_b58;

        // 1. !darkfi-dm-pubkey:
        let share = format!("add me !darkfi-dm-pubkey:{dm_pub} in #dev");
        let parsed_share = parse_contact_card(share).expect("share line");
        assert_eq!(parsed_share.source_kind, "legacy_share_line");
        assert_eq!(parsed_share.dm_public_b58.as_deref(), Some(dm_pub.as_str()));
        assert_eq!(parsed_share.capabilities, vec!["dm"]);
        assert!(!parsed_share.signature_verified);

        // 2. nighthawk://contact?
        let contact_uri = format!("nighthawk://contact?k={dm_pub}&name=Bob&dr=1");
        let parsed_contact = parse_contact_card(contact_uri).expect("contact uri");
        assert_eq!(parsed_contact.source_kind, "legacy_contact_uri");
        assert_eq!(
            parsed_contact.dm_public_b58.as_deref(),
            Some(dm_pub.as_str())
        );
        assert_eq!(parsed_contact.nick.as_deref(), Some("Bob"));
        assert_eq!(parsed_contact.capabilities, vec!["dm", "dr"]);
        assert!(!parsed_contact.signature_verified);

        // 3. raw 32-byte bs58 DM key
        let parsed_raw = parse_contact_card(format!("  {dm_pub}  ")).expect("raw key");
        assert_eq!(parsed_raw.source_kind, "raw_dm_key");
        assert_eq!(parsed_raw.dm_public_b58.as_deref(), Some(dm_pub.as_str()));
        assert_eq!(parsed_raw.capabilities, vec!["dm"]);
        assert!(!parsed_raw.signature_verified);

        // 4. drk: wallet-only
        let parsed_wallet =
            parse_contact_card("drk:5J8mWalletAddrExample123?amount=1.25".into()).expect("wallet");
        assert_eq!(parsed_wallet.source_kind, "wallet_only");
        assert_eq!(
            parsed_wallet.wallet_address.as_deref(),
            Some("5J8mWalletAddrExample123")
        );
        assert_eq!(parsed_wallet.dm_public_b58, None);
        assert!(parsed_wallet.capabilities.is_empty());
        assert!(!parsed_wallet.signature_verified);
    }

    #[test]
    fn safety_number_is_symmetric_and_distinct() {
        let root_a = nhid_root_from_wallet_mnemonic(test_mnemonic_22()).expect("root a");
        let root_b = nhid_root_from_wallet_mnemonic(alt_mnemonic_22()).expect("root b");
        let a = derive_nh_identity(root_a.clone(), 0, 0).expect("a");
        let b = derive_nh_identity(root_b, 0, 0).expect("b");
        let c = derive_nh_identity(root_a, 1, 0).expect("c");

        let ab = safety_number_for_nhids(a.nhid.clone(), b.nhid.clone()).expect("ab");
        let ba = safety_number_for_nhids(b.nhid, a.nhid.clone()).expect("ba");
        let ac = safety_number_for_nhids(a.nhid, c.nhid).expect("ac");

        assert_eq!(ab, ba);
        assert_ne!(ab, ac);
        let groups: Vec<&str> = ab.split(' ').collect();
        assert_eq!(groups.len(), 10);
        for g in groups {
            assert_eq!(g.len(), 5);
            assert!(g.chars().all(|ch| ch.is_ascii_digit()));
        }
    }

    #[test]
    fn unsigned_contact_imports_never_claim_omr4_or_pq() {
        let key = bs58::encode([7u8; 32]).into_string();
        for raw in [
            format!("nighthawk://contact?k={key}&nick=Bob&dr=1&cap=omr4,pq"),
            format!("!darkfi-dm-pubkey:{key}"),
            key.clone(),
            "drk:1234567890".to_string(),
        ] {
            let parsed = parse_contact_card(raw).expect("legacy import");
            assert!(!parsed.signature_verified);
            assert_eq!(parsed.nhid, None);
            assert_eq!(parsed.pq_public_b64, None);
            assert!(
                !parsed
                    .capabilities
                    .iter()
                    .any(|cap| cap == CAP_WALLET_FRAMES || cap == "pq"),
                "{parsed:?}"
            );
        }
    }

    /// Base58 encodings of all-zero and identity X25519 public keys.
    fn small_order_dm_public_b58() -> [String; 2] {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        [
            bs58::encode([0u8; 32]).into_string(),
            bs58::encode(identity).into_string(),
        ]
    }

    /// Contact-card parsing rejects all-zero and small-order DM public keys.
    #[test]
    fn contact_card_parser_rejects_small_order_dm_keys() {
        for weak in small_order_dm_public_b58() {
            assert!(
                parse_contact_card(weak.clone()).is_err(),
                "raw small-order key must be rejected"
            );
            assert!(
                parse_contact_card(format!("nighthawk://contact?k={weak}&name=Bob")).is_err(),
                "legacy contact URI with a small-order key must be rejected"
            );
            assert!(
                parse_contact_card(format!("!darkfi-dm-pubkey:{weak}")).is_err(),
                "legacy share line with a small-order key must be rejected"
            );
        }
    }

    /// Contact-card parsing still accepts a valid random 32-byte DM public key.
    #[test]
    fn contact_card_parser_accepts_valid_random_dm_key() {
        let kp = crate::generate_dm_keypair();
        let parsed = parse_contact_card(kp.public_b58.clone()).expect("valid random DM key");
        assert_eq!(parsed.source_kind, "raw_dm_key");
        assert_eq!(
            parsed.dm_public_b58.as_deref(),
            Some(kp.public_b58.as_str())
        );
        let contact = parse_contact_card(format!("nighthawk://contact?k={}", kp.public_b58))
            .expect("valid random DM key in contact URI");
        assert_eq!(
            contact.dm_public_b58.as_deref(),
            Some(kp.public_b58.as_str())
        );
    }

    #[test]
    fn decode_bs58_dm_public_rejects_all_small_order_encodings() {
        for base in crate::X25519_SMALL_ORDER_ENCODINGS {
            let mut hi = base;
            hi[31] |= 0x80;
            for weak in [base, hi] {
                let encoded = bs58::encode(weak).into_string();
                assert!(
                    decode_bs58_dm_public(&encoded).is_none(),
                    "nhid contact card DM key must reject small-order encoding {weak:02x?}"
                );
                let uri = format!("nighthawk://contact?dm={encoded}");
                assert!(
                    parse_contact_card(uri).is_err(),
                    "parse_contact_card must reject small-order DM key {weak:02x?}"
                );
            }
        }
    }
}
