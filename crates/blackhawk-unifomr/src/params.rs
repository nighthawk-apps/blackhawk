use fhe::bfv::{BfvParameters, BfvParametersBuilder};
use std::sync::{Arc, OnceLock};

/// UnifOMR scheme byte — distinct from BFV-OMR (0x03) and PerfOMR (0x02).
pub const SCHEME_UNIFOMR: u8 = 0x05;

/// Clue wire magic / version.
pub const CLUE_VERSION: u8 = 0x01;

/// Domain separation for clue-key derivation from wallet seed.
pub const UNIFOMR_CLUE_DOMAIN: &[u8] = b"DarkFi-UnifOMR-ClueKey-v1";

/// Domain separation for detection-key BFV seed.
pub const UNIFOMR_DET_DOMAIN: &[u8] = b"DarkFi-UnifOMR-DetKey-v1";

/// Domain separation for directory decoy PKs (hides registration bit).
pub const UNIFOMR_CLUE_DIR_DECOY: &[u8] = b"DarkFi-UnifOMR-ClueDirDecoy-v1";

/// RLWE clue dimension — paper Param2 `n=1024`.
pub const CLUE_N: usize = 1024;

/// RLWE ciphertext modulus — paper Param2 `q=1032193` (also BFV plaintext `t`).
pub const CLUE_Q: u64 = 1_032_193;

/// Hamming weight bound — paper Param2 `h=80`.
pub const CLUE_H: usize = 80;

/// Fresh-clue noise tail bound — paper Param2 `r=84`.
pub const CLUE_ERROR_BOUND: i64 = 84;

/// Discrete Gaussian standard deviation for RLWE errors — paper Param2 `σ=0.5`.
pub const CLUE_ERROR_SIGMA: f64 = 0.5;

/// Number of RLWE plaintext bits — paper Param2 `ℓ=2`.
pub const CLUE_PLAINTEXT_BITS: usize = 2;

/// Client range-check radius after digest decrypt — paper Param2 `r′=149`.
pub const R_PRIME: u64 = 149;

/// Max clue bytes after LWEmongrass raise (a||b + header).
pub const UNIFOMR_MAX_CLUE_SIZE: usize = 32_768;

/// Digest wire-format version (paper-faithful per-message packing).
pub const DIGEST_FORMAT_VERSION: u8 = 0x01;

/// DoS bound on the total messages (clues) packed into one digest (`64 × D`).
pub const MAX_OMR_MESSAGES: usize = 262_144;

/// Minimal note view for UnifOMR detection (clue bytes only).
#[derive(Clone, Debug)]
pub struct ClueNote {
    pub omr_clue: Vec<u8>,
}

pub type OmrError = String;

static UNIFOMR_BFV_PARAMS: OnceLock<Arc<BfvParameters>> = OnceLock::new();

/// BFV params for UnifOMR AHE — paper Param2 `D=4096`, plaintext `t=q`.
pub fn bfv_params() -> Result<Arc<BfvParameters>, OmrError> {
    if let Some(p) = UNIFOMR_BFV_PARAMS.get() {
        return Ok(Arc::clone(p));
    }
    let built = BfvParametersBuilder::new()
        .set_degree(4096)
        .set_plaintext_modulus(CLUE_Q)
        .set_moduli_sizes(&[40, 40, 40])
        .build()
        .map(Arc::new)
        .map_err(|e| format!("UnifOMR Param2 BFV parameters: {e}"))?;
    let _ = UNIFOMR_BFV_PARAMS.set(Arc::clone(&built));
    Ok(UNIFOMR_BFV_PARAMS.get().map(Arc::clone).unwrap_or(built))
}

pub fn packing_degree() -> Result<usize, OmrError> {
    Ok(bfv_params()?.degree())
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let end = off.checked_add(2).ok_or_else(|| "offset overflow".to_string())?;
    let slice = bytes.get(off..end).ok_or_else(|| "truncated u16".to_string())?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| "invalid u16 slice".to_string())?;
    Ok(u16::from_le_bytes(arr))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let end = off.checked_add(4).ok_or_else(|| "offset overflow".to_string())?;
    let slice = bytes.get(off..end).ok_or_else(|| "truncated u32".to_string())?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| "invalid u32 slice".to_string())?;
    Ok(u32::from_le_bytes(arr))
}

pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, String> {
    let end = off.checked_add(8).ok_or_else(|| "offset overflow".to_string())?;
    let slice = bytes.get(off..end).ok_or_else(|| "truncated u64".to_string())?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| "invalid u64 slice".to_string())?;
    Ok(u64::from_le_bytes(arr))
}
