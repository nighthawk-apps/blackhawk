/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 * Licensed under the MIT License.
 */

//! UnifOMR v4: private detection and retrieval of DarkFi payments.
//!
//! - [`clue`]: RLWE clues that senders attach to outputs (ePrint 2026/910,
//!   Param2).
//! - [`window`]: which blocks are read with UnifOMR, from public counts.
//! - [`detector`]: Round 1. The server evaluates a wallet's encrypted
//!   detection key over a window, and the wallet learns which messages match.
//! - [`slot_heights`]: which block each message of a window belongs to.
//! - [`pbc`] and [`compact_pir`]: Round 2. The wallet fetches up to 20
//!   matching messages with a request and response of fixed size.
//! - [`directory`]: the recipient-signed clue-key directory.

pub mod clue;
pub mod compact_pir;
pub mod detector;
pub mod directory;
mod ntt;
pub mod params;
pub mod pbc;
pub mod pir_message;
pub mod slot_heights;
pub mod window;

pub use clue::{
    build_omr_clue_from_pk, clue_keypair_for_address, clue_keypair_from_wallet, derive_clue_seed,
    derive_det_seed, deserialize_clue, deserialize_public_key, expand_a_from_seed,
    parse_and_validate_clue, sample_gaussian_sigma_half, serialize_clue, serialize_public_key,
    validate_unifomr_clue, RlweCiphertext, RlwePublicKey, RlweSecretKey, CLUE_PK_WIRE_LEN,
    CLUE_WIRE_LEN,
};
pub use compact_pir::{
    CompactPirClient, CompactPirDatabase, CompactPirEvalKey, CompactPirQuery, CompactPirRequest,
    PIR_EVAL_KEY_WIRE_LEN, PIR_QUERY_CIPHERTEXT_BYTES, PIR_RESPONSE_CIPHERTEXT_BYTES,
};
pub use detector::{
    flatten_messages, flatten_messages_with, parse_detection_key, ParsedDetectionKey,
    PreparedClueChunk, PreparedClueWindow, UnifOmrClient, UnifOmrDetector, DETECTION_KEY_WIRE_LEN,
};
pub use directory::{
    check_directory_space, check_key_update, clue_pk_ownership_message, clue_public_key_wire_len,
    directory_epoch_id, find_directory_entry, validate_directory_snapshot, DirectoryEntry,
    DirectoryEpochId, DirectoryMode, KeyUpdate, KeyUpdateError, CLUE_KEY_VERSION,
    CLUE_PK_OWNERSHIP_DOMAIN, MAX_DIRECTORY_ENTRIES, OWNERSHIP_PROOF_LEN,
};
pub use params::*;
pub use pbc::{BucketLayout, Schedule};
pub use pir_message::{
    decode_fixed_slot, encode_fixed_slot, PirMessage, MAX_PIR_METADATA_BYTES, MAX_PIR_NOTE_BYTES,
    MAX_PIR_OUTPUT_INDEX, PIR_MESSAGE_MAX_BYTES,
};
pub use slot_heights::SlotHeights;
pub use window::{
    closed_range_count, group_first_range, needs_block_counts, plan_sync, RangeCount, Retrieval,
    Segment, MAX_WINDOW_BLOCKS, MIN_WINDOW_MESSAGES, RANGE_BLOCKS,
};
