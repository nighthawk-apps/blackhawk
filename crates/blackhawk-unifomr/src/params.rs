use fhe::bfv::{BfvParameters, BfvParametersBuilder};
use std::sync::{Arc, OnceLock};

/// UnifOMR v2 scheme byte. This crate implements this byte only.
/// Callers must reject any other scheme byte.
pub const SCHEME_UNIFOMR: u8 = 0x05;

/// Human-readable scheme identifier advertised to wallets and RPCs.
pub const UNIFOMR_SCHEME_NAME: &str = "unifomr-v2";

/// Clue wire magic / version (`0x02` = NTT truncated UnifOMR v2 clue).
pub const CLUE_VERSION: u8 = 0x02;

/// Detection key wire magic / version (`0x03` = seeded raw-NTT coeff BFV keys).
pub const DET_KEY_VERSION: u8 = 0x03;

/// Domain separation for clue-key derivation from wallet seed.
pub const UNIFOMR_CLUE_DOMAIN: &[u8] = b"DarkFi-UnifOMR-ClueKey-v1";

/// Domain separation for detection-key BFV seed.
pub const UNIFOMR_DET_DOMAIN: &[u8] = b"DarkFi-UnifOMR-DetKey-v1";

/// Domain separation for clue-key directory buckets.
pub const UNIFOMR_CLUE_BUCKET_DOMAIN: &[u8] = b"DarkFi-UnifOMR-ClueBucket-v1";

/// Clue-key directory bucket width. A sender fetches the whole bucket its
/// recipient hashes to, so the server learns one of `2^CLUE_BUCKET_BITS`
/// buckets, not the recipient.
pub const CLUE_BUCKET_BITS: u32 = 8;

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

/// Alias kept for callers referencing `CLUE_PLAINTEXT_BITS`.
pub const CLUE_PLAINTEXT_BITS: usize = CLUE_ELL;

/// Sparse ternary BFV secret key Hamming weight `h_BFV=128` (`{-1, 0, +1}`).
pub const BFV_SK_HAMMING_WEIGHT: usize = 128;

/// Client range-check radius after digest decrypt — paper Param2 `r'=149`.
pub const R_PRIME: u64 = 149;

/// Max serialized clue bytes (`v2` clue = 2,573 B; cap at 4,096 B).
pub const UNIFOMR_MAX_CLUE_SIZE: usize = 4_096;

/// Digest wire-format version (`0x02` = compact mod-switched to q = 1_032_193).
pub const DIGEST_FORMAT_VERSION: u8 = 0x02;

/// Max SealPIR stripes (`BFV_DEGREE` messages each) in one Round-2 request.
pub const MAX_PIR_STRIPES: usize = 8;

/// Max messages (clues) in one digest window. Round-2 PIR runs over the same
/// messages, so the window must fit in [`MAX_PIR_STRIPES`] stripes.
pub const MAX_OMR_MESSAGES: usize = MAX_PIR_STRIPES * BFV_DEGREE;

/// UnifOMR Param2 BFV packing degree `D=4096`.
pub const BFV_DEGREE: usize = 4096;

/// Minimal note view for UnifOMR detection (clue bytes only).
#[derive(Clone, Debug)]
pub struct ClueNote {
    pub omr_clue: Vec<u8>,
}

/// Error from UnifOMR parameter setup, clue parsing, detection, or Batch PIR.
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

/// BFV params for UnifOMR Round-2 Batch PIR — `D=4096`, `t=q`, `[32, 28]` for level-1 ModSW.
pub fn pir_bfv_params() -> Result<Arc<BfvParameters>, OmrError> {
    if let Some(p) = UNIFOMR_PIR_BFV_PARAMS.get() {
        return Ok(Arc::clone(p));
    }
    let built = BfvParametersBuilder::new()
        .set_degree(BFV_DEGREE)
        .set_plaintext_modulus(CLUE_Q)
        .set_moduli_sizes(&[32, 28])
        .build()
        .map(Arc::new)
        .map_err(|e| format!("UnifOMR PIR BFV parameters: {e}"))?;
    let _ = UNIFOMR_PIR_BFV_PARAMS.set(Arc::clone(&built));
    Ok(UNIFOMR_PIR_BFV_PARAMS
        .get()
        .map(Arc::clone)
        .unwrap_or(built))
}

pub fn packing_degree() -> Result<usize, OmrError> {
    Ok(bfv_params()?.degree())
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
