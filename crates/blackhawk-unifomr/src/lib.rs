/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR v2 (ePrint 2026/910 Param2) — pure-Rust RLWE clue cryptography,
 * BFV partial-decryption detector, SealPIR batch PIR, and directory helpers.
 */

pub mod batch_pir;
pub mod clue;
pub mod decoy;
pub mod detector;
pub mod ntt;
pub mod params;

pub use batch_pir::{
    assemble_payloads, bytes_to_limbs, decode_length_prefixed_limbs, derive_pir_seed, limb_column,
    limbs_to_bytes, padded_limb_count, pir_payload_limb_count, sealpir_stripe_count,
    BatchPirClient, BatchPirServer, MAX_PIR_LIMBS, MAX_PIR_PAYLOAD_BYTES, MAX_PIR_STRIPES,
    PIR_LIMB_BYTES, UNIFOMR_PIR_DOMAIN,
};
pub use clue::{
    build_omr_clue_from_pk, clue_keypair_for_address, clue_keypair_from_wallet, derive_clue_seed,
    derive_det_seed, deserialize_clue, deserialize_public_key, expand_a_from_seed,
    parse_and_validate_clue, sample_gaussian_sigma_half, serialize_clue, serialize_public_key,
    validate_unifomr_clue, RlweCiphertext, RlwePublicKey, RlweSecretKey, CLUE_PK_WIRE_LEN,
    CLUE_WIRE_LEN,
};
pub use decoy::{
    clue_pk_ownership_message, clue_public_key_wire_len, decoy_clue_public_key, decoy_key_version,
    directory_attest_message, pad_ownership_proof, unpad_ownership_proof, CLUE_KEY_VERSION,
    CLUE_PK_OWNERSHIP_DOMAIN, DIRECTORY_ATTEST_DOMAIN, OWNERSHIP_PROOF_WIRE_LEN,
};
pub use detector::{
    cap_messages_to_whole_heights, check_fresh_ciphertext, encode_messages_padded, evaluate_padded,
    flatten_messages, pack_slot_heights, parse_detection_key, unpack_slot_heights,
    validate_slot_heights, ParsedDetectionKey, PreparedClueChunk, PreparedClueWindow,
    UnifOmrClient, UnifOmrDetector,
};
pub use params::{
    bfv_params, packing_degree, pir_bfv_params, ClueNote, OmrError, BFV_DEGREE,
    BFV_SK_HAMMING_WEIGHT, CLUE_ELL, CLUE_ERROR_BOUND, CLUE_ERROR_SIGMA, CLUE_H, CLUE_N,
    CLUE_PLAINTEXT_BITS, CLUE_Q, CLUE_VERSION, DET_KEY_VERSION, DIGEST_FORMAT_VERSION,
    MAX_OMR_MESSAGES, R_PRIME, SCHEME_UNIFOMR, UNIFOMR_CLUE_DIR_DECOY, UNIFOMR_CLUE_DOMAIN,
    UNIFOMR_DET_DOMAIN, UNIFOMR_MAX_CLUE_SIZE, UNIFOMR_SCHEME_NAME,
};
