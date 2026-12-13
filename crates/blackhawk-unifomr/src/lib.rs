/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 *
 * UnifOMR v2 (ePrint 2026/910 Param2) — pure-Rust RLWE clue cryptography,
 * BFV partial-decryption detector, fixed-shape message PIR, and the clue-key
 * directory (recipient-signed entries, bucketed lookup).
 */

pub mod batch_pir;
pub mod clue;
pub mod detector;
pub mod directory;
pub mod ntt;
pub mod params;
pub mod pir_message;

pub use batch_pir::{
    assemble_payloads, bytes_to_limbs, decode_length_prefixed_limbs, derive_pir_seed, limb_column,
    limbs_to_bytes, pir_payload_limb_count, sealpir_stripe_count, BatchPirClient, BatchPirServer,
    MAX_PIR_LIMBS, MAX_PIR_PAYLOAD_BYTES, PIR_LIMB_BYTES, UNIFOMR_PIR_DOMAIN,
};
pub use clue::{
    build_omr_clue_from_pk, clue_keypair_for_address, clue_keypair_from_wallet, derive_clue_seed,
    derive_det_seed, deserialize_clue, deserialize_public_key, expand_a_from_seed,
    parse_and_validate_clue, sample_gaussian_sigma_half, serialize_clue, serialize_public_key,
    validate_unifomr_clue, RlweCiphertext, RlwePublicKey, RlweSecretKey, CLUE_PK_WIRE_LEN,
    CLUE_WIRE_LEN,
};
pub use detector::{
    cap_messages_to_whole_heights, check_fresh_ciphertext, encode_messages_padded, evaluate_padded,
    flatten_messages, flatten_messages_with, pack_slot_heights, parse_detection_key,
    unpack_slot_heights, validate_slot_heights, ParsedDetectionKey, PreparedClueChunk,
    PreparedClueWindow, UnifOmrClient, UnifOmrDetector,
};
pub use directory::{
    clue_key_bucket, clue_pk_ownership_message, clue_public_key_wire_len, CLUE_BUCKET_COUNT,
    CLUE_KEY_VERSION, CLUE_PK_OWNERSHIP_DOMAIN, MAX_CLUE_BUCKET_ENTRIES,
};
pub use params::{
    bfv_params, packing_degree, pir_bfv_params, ClueNote, OmrError, BFV_DEGREE,
    BFV_SK_HAMMING_WEIGHT, CLUE_BUCKET_BITS, CLUE_ELL, CLUE_ERROR_BOUND, CLUE_ERROR_SIGMA, CLUE_H,
    CLUE_N, CLUE_PLAINTEXT_BITS, CLUE_Q, CLUE_VERSION, DET_KEY_VERSION, DIGEST_FORMAT_VERSION,
    MAX_OMR_MESSAGES, MAX_PIR_STRIPES, R_PRIME, SCHEME_UNIFOMR, UNIFOMR_CLUE_BUCKET_DOMAIN,
    UNIFOMR_CLUE_DOMAIN, UNIFOMR_DET_DOMAIN, UNIFOMR_MAX_CLUE_SIZE, UNIFOMR_SCHEME_NAME,
};
pub use pir_message::{
    message_limb_columns, message_stripes, PirMessage, MAX_PIR_METADATA_BYTES, MAX_PIR_NOTE_BYTES,
    MAX_PIR_OUTPUT_INDEX, MAX_PIR_RESPONSE_CIPHERTEXT_BYTES, PIR_MESSAGE_LIMBS,
    PIR_MESSAGE_MAX_BYTES,
};
