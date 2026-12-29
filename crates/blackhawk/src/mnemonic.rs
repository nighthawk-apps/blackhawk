//! Deterministic money key derivation from DarkFi 22-word mnemonics.

use darkfi_sdk::crypto::SecretKey;

use std::{collections::HashMap, str::FromStr};

use hmac::{Hmac, KeyInit, Mac};
use num_bigint::BigUint;
use num_bigint::RandBigInt;
use num_traits::identities::Zero;
use pbkdf2::pbkdf2;
use rand::rngs::OsRng;
use sha2::Sha512;
use thiserror::Error;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};
use zeroize::{Zeroize, Zeroizing};

const DERIVE_CONTEXT: &str = "nighthawk-drk-v1";

/// Derive a [`SecretKey`] from wallet mnemonic words (deterministic per phrase).
///
/// Intermediate fixed seed arrays and per-word lowercase buffers are scrubbed
/// on a best-effort basis before return (transient `String` reallocations
/// cannot be guaranteed wiped).
pub fn secret_key_from_mnemonic(mnemonic: &[String]) -> Result<SecretKey, String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DERIVE_CONTEXT.as_bytes());
    hasher.update(&[0]);
    for word in mnemonic {
        let lower = Zeroizing::new(word.trim().to_lowercase());
        hasher.update(lower.as_bytes());
        hasher.update(&[0]);
    }
    let seed = hasher.finalize();
    let mut seed_bytes = *seed.as_bytes();

    for counter in 0u8..=255 {
        let mut bytes = seed_bytes;
        bytes[31] ^= counter;
        if let Ok(key) = SecretKey::from_bytes(bytes) {
            bytes.zeroize();
            seed_bytes.zeroize();
            return Ok(key);
        }
        bytes.zeroize();
    }

    seed_bytes.zeroize();
    Err("could not derive canonical SecretKey from mnemonic".into())
}

/// 32-byte HD derivation seed from mnemonic secret material.
pub fn derivation_seed_from_mnemonic(mnemonic: &[String]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DERIVE_CONTEXT.as_bytes());
    hasher.update(&[0]);
    for word in mnemonic {
        let lower = Zeroizing::new(word.trim().to_lowercase());
        hasher.update(lower.as_bytes());
        hasher.update(&[0]);
    }
    *hasher.finalize().as_bytes()
}

/// Derive a [`SecretKey`] from a persisted 32-byte seed and address index.
pub fn secret_key_from_seed_index(seed32: &[u8; 32], index: u32) -> Result<SecretKey, String> {
    let mut hasher = blake3::Hasher::new_derive_key(DERIVE_CONTEXT);
    hasher.update(seed32);
    hasher.update(&index.to_le_bytes());
    let mut seed_bytes = *hasher.finalize().as_bytes();

    for counter in 0u8..=255 {
        let mut bytes = seed_bytes;
        bytes[31] ^= counter;
        if let Ok(key) = SecretKey::from_bytes(bytes) {
            bytes.zeroize();
            seed_bytes.zeroize();
            return Ok(key);
        }
        bytes.zeroize();
    }

    seed_bytes.zeroize();
    Err("could not derive canonical SecretKey from seed index".into())
}

#[derive(Error, Debug)]
pub enum MnemonicError {
    #[error("Unsupported seed type {0}")]
    UnsupportedSeedType(String),
    #[error("Invalid word in mnemonic: {0}")]
    InvalidWord(String),
    #[error("Cannot extract same entropy from mnemonic!")]
    EntropyMismatch,
    #[error("Other error: {0}")]
    Other(String),
}

#[repr(u8)]
#[derive(Copy, Clone)]
enum SeedPrefix {
    Standard = 0x01,
}

impl FromStr for SeedPrefix {
    type Err = MnemonicError;

    fn from_str(seed_type: &str) -> Result<Self, Self::Err> {
        match seed_type {
            "standard" => Ok(Self::Standard),
            _ => Err(MnemonicError::UnsupportedSeedType(seed_type.to_string())),
        }
    }
}

#[derive(Debug)]
pub struct Wordlist {
    index_from_word: HashMap<String, u64>,
    word_from_index: HashMap<u64, String>,
}

impl Wordlist {
    pub fn new(words: Vec<String>) -> Self {
        let mut index_from_word = HashMap::new();
        let mut word_from_index = HashMap::new();
        for (i, word) in words.iter().enumerate() {
            index_from_word.insert(word.clone(), i as u64);
            word_from_index.insert(i as u64, word.clone());
        }
        Self {
            index_from_word,
            word_from_index,
        }
    }

    pub fn index_from_word(&self, word: &str) -> Option<u64> {
        self.index_from_word.get(word).copied()
    }

    pub fn len(&self) -> usize {
        self.index_from_word.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index_from_word.is_empty()
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(content: &str) -> Result<Self, MnemonicError> {
        let s = content.trim();
        let s: String = s.nfkd().collect();
        let lines = s.split('\n');
        let mut words = vec![];

        for line in lines {
            let line = line.split('#').next().unwrap_or("");
            let line = line.trim_matches(&[' ', '\r'][..]);
            if !line.is_empty() {
                words.push(line.to_string());
            }
        }

        Ok(Self::new(words))
    }
}

impl std::ops::Index<u64> for Wordlist {
    type Output = String;

    fn index(&self, index: u64) -> &Self::Output {
        static EMPTY: String = String::new();
        self.word_from_index.get(&index).unwrap_or(&EMPTY)
    }
}

pub struct DarkfiMnemonic {
    wordlist: Wordlist,
}

impl Default for DarkfiMnemonic {
    fn default() -> Self {
        let english = include_str!("english.txt");
        let wordlist = Wordlist::from_str(english).unwrap_or_else(|_| Wordlist::new(Vec::new()));
        Self { wordlist }
    }
}

impl DarkfiMnemonic {
    pub fn mnemonic_to_seed(mnemonic: &str, passphrase: Option<&str>) -> [u8; 64] {
        const PBKDF_ROUNDS: u32 = 2048;
        let mnemonic = normalize_text(mnemonic);
        let passphrase = normalize_text(passphrase.unwrap_or(""));

        let mut salt = Zeroizing::new(String::with_capacity("darkfi".len() + passphrase.len()));
        salt.push_str("darkfi");
        salt.push_str(&passphrase);

        let mut key = [0u8; 64];
        // pbkdf2 returns Result on this crate version; infallible for HMAC-based PRFs.
        let _ =
            pbkdf2::<Hmac<Sha512>>(mnemonic.as_bytes(), salt.as_bytes(), PBKDF_ROUNDS, &mut key);
        key
    }

    pub fn mnemonic_encode(&self, i: &BigUint) -> String {
        let n = BigUint::from(self.wordlist.len());
        let mut words = vec![];
        let mut i = i.clone();
        while i > BigUint::zero() {
            let x = &i % &n;
            i /= &n;
            let idx_u64 = u64::try_from(&x).unwrap_or(0);
            if let Some(w) = self.wordlist.word_from_index.get(&idx_u64) {
                words.push(w.clone());
            }
        }
        words.join(" ")
    }

    pub fn mnemonic_decode(&self, seed: &str) -> Result<BigUint, MnemonicError> {
        let normalized = normalize_text(seed);
        let n = BigUint::from(self.wordlist.len());
        let mut words: Vec<&str> = normalized.split_whitespace().collect();
        let mut i = BigUint::zero();
        while let Some(w) = words.pop() {
            let k = self
                .wordlist
                .index_from_word(w)
                .ok_or_else(|| MnemonicError::InvalidWord(w.to_string()))?;
            i = &i * &n + k;
        }
        Ok(i)
    }

    pub fn make_seed(
        &self,
        seed_type: Option<&str>,
        num_bits: Option<usize>,
    ) -> Result<String, MnemonicError> {
        let num_bits = num_bits.unwrap_or(232);
        let prefix = SeedPrefix::from_str(seed_type.unwrap_or("standard"))?;

        let bpw = (self.wordlist.len() as f64).log2();
        let adj_num_bits = ((num_bits as f64 / bpw).ceil() * bpw) as u32;
        let words_pow = (adj_num_bits / (bpw.round() as u32)).saturating_sub(1);
        let threshold = BigUint::from(self.wordlist.len()).pow(words_pow);
        let max_entropy = BigUint::from(2u32).pow(adj_num_bits);
        if max_entropy <= threshold {
            return Err(MnemonicError::Other(
                "mnemonic entropy range is empty".into(),
            ));
        }
        let span = &max_entropy - &threshold;

        let mut rng_instance = OsRng;
        // Version byte matches ~1/256 phrases; distinct words match ~9/10.
        // Sample fresh entropy on each attempt (rather than incrementing a small
        // nonce that freezes the upper ~20 words) so an initial duplicate word
        // cannot trap all 50,000 attempts, while keeping the iteration cap.
        for _ in 0..50_000 {
            let i = &threshold + rng_instance.gen_biguint_below(&span);

            let seed = self.mnemonic_encode(&i);
            if i != self.mnemonic_decode(&seed)? {
                return Err(MnemonicError::EntropyMismatch);
            }
            // DarkFi's encoder (Electrum-style base-2048 in
            // `script/research/mnemonic`) allows the same word more than once.
            // That is a repeated digit, not a second wordlist entry. Nighthawk
            // resamples so a new 22-word phrase has distinct words; restore of
            // an older phrase that repeats a word stays valid.
            if is_new_seed(&seed, prefix)
                && seed.split_whitespace().count() == 22
                && !has_duplicate_words(&seed)
            {
                return Ok(seed);
            }
        }
        Err(MnemonicError::Other(
            "could not sample a 22-word phrase with distinct words".into(),
        ))
    }
}

/// Validates if a mnemonic seed is a valid DarkFi seed:
/// 1. Exactly 22 whitespace-separated words
/// 2. All words exist in the wordlist
/// 3. Matches the DarkFi standard seed version prefix (HMAC-SHA512("Seed version", seed)[0] == 0x01)
///
/// Intermediate normalized buffers and the fixed HMAC output array are scrubbed
/// on a best-effort basis before return (transient heap reallocations during
/// Unicode normalization and `String` construction cannot be guaranteed wiped).
pub fn is_valid_darkfi_seed(seed: &str) -> bool {
    let normalized = normalize_text(seed);
    let mut word_count = 0usize;
    let mnemonic_engine = DarkfiMnemonic::default();
    for word in normalized.split_whitespace() {
        word_count += 1;
        if mnemonic_engine.wordlist.index_from_word(word).is_none() {
            return false;
        }
    }
    if word_count != 22 {
        return false;
    }
    is_new_seed(&normalized, SeedPrefix::Standard)
}

fn hmac_oneshot(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(msg);
    let mut bytes = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&bytes);
    bytes.as_mut_slice().zeroize();
    out
}

fn has_duplicate_words(seed: &str) -> bool {
    let mut seen = std::collections::HashSet::new();
    seed.split_whitespace().any(|word| !seen.insert(word))
}

fn is_new_seed(seed: &str, prefix: SeedPrefix) -> bool {
    let seed = normalize_text(seed);
    let digest = hmac_oneshot("Seed version".as_bytes(), seed.as_bytes());
    digest.first().copied() == Some(prefix as u8)
}

const CJK_INTERVALS: &[(u32, u32, &str)] = &[
    (0x4E00, 0x9FFF, "CJK Unified Ideographs"),
    (0x3400, 0x4DBF, "CJK Unified Ideographs Extension A"),
    (0x20000, 0x2A6DF, "CJK Unified Ideographs Extension B"),
    (0x2A700, 0x2B73F, "CJK Unified Ideographs Extension C"),
    (0x2B740, 0x2B81F, "CJK Unified Ideographs Extension D"),
    (0xF900, 0xFAFF, "CJK Compatibility Ideographs"),
    (0x2F800, 0x2FA1D, "CJK Compatibility Ideographs Supplement"),
    (0x3190, 0x319F, "Kanbun"),
    (0x2E80, 0x2EFF, "CJK Radicals Supplement"),
    (0x2F00, 0x2FDF, "CJK Radicals"),
    (0x31C0, 0x31EF, "CJK Strokes"),
    (0x2FF0, 0x2FFF, "Ideographic Description Characters"),
    (0xE0100, 0xE01EF, "Variation Selectors Supplement"),
    (0x3100, 0x312F, "Bopomofo"),
    (0x31A0, 0x31BF, "Bopomofo Extended"),
    (0xFF00, 0xFFEF, "Halfwidth and Fullwidth Forms"),
    (0x3040, 0x309F, "Hiragana"),
    (0x30A0, 0x30FF, "Katakana"),
    (0x31F0, 0x31FF, "Katakana Phonetic Extensions"),
    (0x1B000, 0x1B0FF, "Kana Supplement"),
    (0xAC00, 0xD7AF, "Hangul Syllables"),
    (0x1100, 0x11FF, "Hangul Jamo"),
    (0xA960, 0xA97F, "Hangul Jamo Extended A"),
    (0xD7B0, 0xD7FF, "Hangul Jamo Extended B"),
    (0x3130, 0x318F, "Hangul Compatibility Jamo"),
    (0xA4D0, 0xA4FF, "Lisu"),
    (0x16F00, 0x16F9F, "Miao"),
    (0xA000, 0xA48F, "Yi Syllables"),
    (0xA490, 0xA4CF, "Yi Radicals"),
];

fn is_cjk(c: char) -> bool {
    let n = c as u32;
    for (imin, imax, _name) in CJK_INTERVALS {
        if imin <= &n && &n <= imax {
            return true;
        }
    }
    false
}

fn normalize_text(seed: &str) -> Zeroizing<String> {
    let nfkd: Zeroizing<String> = Zeroizing::new(seed.nfkd().collect());
    let lower: Zeroizing<String> = Zeroizing::new(nfkd.to_lowercase());
    let stripped: Zeroizing<String> =
        Zeroizing::new(lower.chars().filter(|&c| !is_combining_mark(c)).collect());
    let joined: Zeroizing<String> =
        Zeroizing::new(stripped.split_whitespace().collect::<Vec<&str>>().join(" "));
    let mut chars: Vec<char> = joined.chars().collect();
    let out: Zeroizing<String> = Zeroizing::new(
        chars
            .iter()
            .enumerate()
            .filter_map(|(i, &c)| {
                if c.is_whitespace() && i > 0 && i < chars.len() - 1 {
                    if is_cjk(chars[i - 1]) && is_cjk(chars[i + 1]) {
                        None
                    } else {
                        Some(c)
                    }
                } else {
                    Some(c)
                }
            })
            .collect(),
    );
    chars.fill('\0');
    std::hint::black_box(&chars);
    out
}

#[cfg(test)]
mod hd_tests {
    use super::{
        derivation_seed_from_mnemonic, has_duplicate_words, is_valid_darkfi_seed,
        secret_key_from_seed_index, DarkfiMnemonic,
    };

    #[test]
    fn generated_phrase_has_22_distinct_words() {
        let phrase = DarkfiMnemonic::default()
            .make_seed(None, None)
            .expect("seed");
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 22);
        assert!(!has_duplicate_words(&phrase));
        assert!(is_valid_darkfi_seed(&phrase));
    }

    #[test]
    fn generated_phrases_succeed_reliably_across_draws() {
        let engine = DarkfiMnemonic::default();
        for _ in 0..24 {
            let phrase = engine.make_seed(None, None).expect("seed");
            assert_eq!(phrase.split_whitespace().count(), 22);
            assert!(!has_duplicate_words(&phrase));
            assert!(is_valid_darkfi_seed(&phrase));
        }
    }

    #[test]
    fn repeated_word_still_decodes() {
        // Upstream rejects a phrase only for length, unknown words, or the
        // Electrum version byte — not for a repeated word.
        let engine = DarkfiMnemonic::default();
        let phrase = engine.make_seed(None, None).expect("seed");
        let mut words: Vec<String> = phrase.split_whitespace().map(str::to_string).collect();
        words[12] = words[6].clone();
        let repeated = words.join(" ");
        assert!(has_duplicate_words(&repeated));
        assert!(engine.mnemonic_decode(&repeated).is_ok());
    }

    #[test]
    fn hd_index_keys_are_stable_and_distinct() {
        let words = ["abandon".to_string(), "ability".to_string()];
        let seed = derivation_seed_from_mnemonic(&words);
        assert_eq!(seed, derivation_seed_from_mnemonic(&words));
        let first = secret_key_from_seed_index(&seed, 1).expect("index 1");
        let second = secret_key_from_seed_index(&seed, 2).expect("index 2");
        assert_ne!(first, second);
        assert_eq!(
            first,
            secret_key_from_seed_index(&seed, 1).expect("index 1 again")
        );
        assert_ne!(seed, derivation_seed_from_mnemonic(&["other".to_string()]));
    }

    /// The same phrase must give the same wallet forever, whatever version of
    /// the crypto crates is built in. Reference values: Python `hashlib`/`hmac`.
    #[test]
    fn seed_matches_an_independent_implementation() {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(&DarkfiMnemonic::mnemonic_to_seed("abandon ability", None)),
            concat!(
                "86be95559dc1dfaf78e8a41da435efb2846ebe4968e4a3fb46b0c1ae8b3b24aa",
                "c09ce080e9185327332ad32aa1b02e64af87650459f36e42ec5ac77c14d92d72"
            )
        );
        assert_eq!(
            hex(&DarkfiMnemonic::mnemonic_to_seed(
                "abandon ability",
                Some("passphrase")
            )),
            concat!(
                "ae0233ecb75618a86853b4daea0abf094cffb3f099e36088d18e6262d8d40339",
                "00c6a2506fab3dec5c614ea6b2875aa6f48a563f6d3bf2b0b98b383380e87fe6"
            )
        );
        assert_eq!(
            hex(super::hmac_oneshot(b"Seed version", b"abandon ability").as_slice()),
            concat!(
                "48084dfc0802505835d11d9de4db7da36b3394bf771d7f6d6abca34ea22719cf",
                "98f938eac907685f4bc28a4afb9a2aecb0e421123f69d74e0e51b3ea6b167edc"
            )
        );
    }
}
