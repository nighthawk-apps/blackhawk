use fhe::bfv::{BfvParameters, BfvParametersBuilder};
use std::sync::{Arc, OnceLock};

/// UnifOMR v4 scheme byte. This crate implements this byte only.
/// Callers must reject any other scheme byte.
pub const SCHEME_UNIFOMR_V4: u8 = 0x06;

/// Scheme identifier advertised to wallets and RPCs.
pub const UNIFOMR_SCHEME_NAME: &str = "unifomr-v4";

/// First byte of a clue and of a clue public key.
pub const CLUE_VERSION: u8 = 0x04;

/// First byte of a detection key.
pub const DET_KEY_VERSION: u8 = 0x04;

/// First byte of a Round-1 digest.
pub const DIGEST_FORMAT_VERSION: u8 = 0x04;

/// First byte of a Round-2 evaluation key.
pub const PIR_EVAL_KEY_VERSION: u8 = 0x04;

/// Domain separation for clue-key derivation from the wallet secret.
pub const UNIFOMR_CLUE_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-ClueKey";

/// Domain separation for the detection-key BFV secret.
pub const UNIFOMR_DET_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-DetKey";

/// Domain separation for the Round-2 BFV secret.
pub const UNIFOMR_PIR_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-PirKey";

/// Domain separation for the message-to-bucket hash.
pub const UNIFOMR_PBC_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-PBC\0";

/// Domain separation for the clue-key directory epoch id.
pub const UNIFOMR_DIRECTORY_DOMAIN: &[u8] = b"DarkFi-UnifOMR-v4-DirectoryEpoch";

/// RLWE clue dimension — paper Param2 `n=1024`.
pub const CLUE_N: usize = 1024;

/// RLWE ciphertext modulus — paper Param2 `q=1032193` (also BFV plaintext `t`).
pub const CLUE_Q: u64 = 1_032_193;

/// Hamming weight bound — paper Param2 `h=80`.
pub const CLUE_H: usize = 80;

/// Fresh-clue noise tail bound — paper Param2 `r=84`.
pub const CLUE_ERROR_BOUND: i64 = 84;

/// Discrete Gaussian standard deviation for RLWE errors — paper Param2 `sigma=0.5`.
pub const CLUE_ERROR_SIGMA: f64 = 0.5;

/// Number of RLWE plaintext slots checked per message — paper Param2 `ell=2`.
pub const CLUE_ELL: usize = 2;

/// Sparse ternary BFV secret key Hamming weight `h_BFV=128` (`{-1, 0, +1}`).
pub const BFV_SK_HAMMING_WEIGHT: usize = 128;

/// Client range-check radius after digest decrypt — paper Param2 `r'=149`.
pub const R_PRIME: u64 = 149;

/// Most clue bytes a parser looks at (a clue is 2,573 bytes).
pub const UNIFOMR_MAX_CLUE_SIZE: usize = 4_096;

/// Max messages (clue outputs) in one window: eight detector chunks.
pub const MAX_OMR_MESSAGES: usize = 8 * BFV_DEGREE;

/// Round-2 ring degree.
pub const PIR_DEGREE: usize = 4096;

/// Round-2 plaintext modulus: 16 payload bits per coefficient.
pub const PIR_PLAINTEXT_MODULUS: u64 = 65_537;

/// Round-2 ciphertext moduli: 36, 36 and 37 bits. The last one is the
/// key-switching modulus. Queries use the first two, responses the first.
/// 109 bits at degree 4096 with a ternary secret is the 128-bit row of the
/// Homomorphic Encryption Standard.
pub const PIR_MODULI: [u64; 3] = [68_719_403_009, 68_719_230_977, 137_438_822_401];

/// Round-2 error variance.
pub const PIR_ERROR_VARIANCE: usize = 10;

/// Expansion depth of a query: one ciphertext selects among `2^10` positions.
pub const PIR_EXPANSION_LEVEL: usize = 10;

/// Positions covered by one query ciphertext.
pub const PIR_POSITIONS_PER_QUERY: usize = 1 << PIR_EXPANSION_LEVEL;

/// Bytes of one message slot: `u16` length, the encoded message, zero padding.
pub const PIR_SLOT_BYTES: usize = 1_170;

/// Message slots in one plaintext of `2 * PIR_DEGREE` bytes.
pub const PIR_SLOTS_PER_PLAINTEXT: usize = 7;

/// Buckets of the batch code, and response ciphertexts per window.
pub const PIR_BUCKETS: usize = 24;

/// Distinct buckets that hold a copy of each message.
pub const PIR_HASH_COUNT: usize = 4;

/// Most messages one window request retrieves. More matches are an overflow.
pub const PIR_MATCH_CAP: usize = 20;

/// UnifOMR Param2 BFV packing degree `D=4096`.
pub const BFV_DEGREE: usize = 4096;

/// Minimal note view for UnifOMR detection (clue bytes only).
#[derive(Clone, Debug)]
pub struct ClueNote {
    pub omr_clue: Vec<u8>,
}

/// Error from UnifOMR parameter setup, clue parsing, detection, or retrieval.
///
/// The message is the whole error. Variants can be added before the first
/// crates.io publish without preserving a `String` alias.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct OmrError(pub String);

impl From<String> for OmrError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<&str> for OmrError {
    fn from(message: &str) -> Self {
        Self(message.to_string())
    }
}

impl From<OmrError> for String {
    fn from(error: OmrError) -> Self {
        error.0
    }
}

static UNIFOMR_BFV_PARAMS: OnceLock<Arc<BfvParameters>> = OnceLock::new();
static UNIFOMR_PIR_BFV_PARAMS: OnceLock<Arc<BfvParameters>> = OnceLock::new();

/// BFV params for UnifOMR partial decryption — paper Param2 `D=4096`, plaintext `t=q`, single 60-bit `Q_0`.
pub fn bfv_params() -> Result<Arc<BfvParameters>, OmrError> {
    if let Some(p) = UNIFOMR_BFV_PARAMS.get() {
        return Ok(Arc::clone(p));
    }
    let built = BfvParametersBuilder::new()
        .set_degree(BFV_DEGREE)
        .set_plaintext_modulus(CLUE_Q)
        .set_moduli_sizes(&[60])
        .build()
        .map(Arc::new)
        .map_err(|e| format!("UnifOMR Param2 BFV parameters: {e}"))?;
    let _ = UNIFOMR_BFV_PARAMS.set(Arc::clone(&built));
    Ok(UNIFOMR_BFV_PARAMS.get().map(Arc::clone).unwrap_or(built))
}

/// BFV parameters of Round 2 ([`crate::compact_pir`]).
pub fn pir_bfv_params() -> Result<Arc<BfvParameters>, OmrError> {
    if let Some(p) = UNIFOMR_PIR_BFV_PARAMS.get() {
        return Ok(Arc::clone(p));
    }
    let built = BfvParametersBuilder::new()
        .set_degree(PIR_DEGREE)
        .set_plaintext_modulus(PIR_PLAINTEXT_MODULUS)
        .set_moduli(&PIR_MODULI)
        .set_variance(PIR_ERROR_VARIANCE)
        .build()
        .map(Arc::new)
        .map_err(|e| format!("UnifOMR Round-2 BFV parameters: {e}"))?;
    Ok(Arc::clone(UNIFOMR_PIR_BFV_PARAMS.get_or_init(|| built)))
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "offset overflow".to_string())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| "truncated u16".to_string())?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| "invalid u16 slice".to_string())?;
    Ok(u16::from_le_bytes(arr))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset overflow".to_string())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| "truncated u32".to_string())?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| "invalid u32 slice".to_string())?;
    Ok(u32::from_le_bytes(arr))
}
