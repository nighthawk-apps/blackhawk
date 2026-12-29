use super::*;

/// Client proto version used for major-version lockstep with lightwalletd.
pub const CLIENT_PROTO_VERSION: &str = "3.0.0";

/// True when both sides parse as semver and the major versions differ.
/// True when the server version is missing or its major differs from this wallet.
pub fn proto_major_mismatch(server: &str, client: &str) -> bool {
    let Ok(server_semver) = semver::Version::parse(server) else {
        return true;
    };
    let Ok(client_semver) = semver::Version::parse(client) else {
        return true;
    };
    server_semver.major != client_semver.major
}

/// Semantic classification of gRPC errors.
///
/// The server returns Unavailable for transient failures and
/// InvalidArgument for permanent ones. The client uses that to decide
/// whether to retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcErrorKind {
    /// Server or backend node is temporarily unreachable.
    /// Safe to retry with backoff.
    Unavailable,
    /// Request is malformed or uses an unsupported feature.
    /// Do NOT retry — fix the request first.
    InvalidArgument,
    /// Requested resource (block, tx) was not found.
    /// May be transient (block not yet mined) or permanent.
    NotFound,
    /// Server-side bug or unexpected internal error.
    /// Retry with longer backoff.
    Internal,
    /// Client cancelled the request (e.g. wallet closed).
    Cancelled,
    /// Any other error code not specifically handled.
    Other,
}

impl GrpcErrorKind {
    /// Classify a tonic Status code into a semantic error kind.
    pub fn from_tonic_code(code: tonic::Code) -> Self {
        match code {
            tonic::Code::Unavailable | tonic::Code::ResourceExhausted => Self::Unavailable,
            tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition => Self::InvalidArgument,
            tonic::Code::NotFound => Self::NotFound,
            tonic::Code::Internal | tonic::Code::DataLoss | tonic::Code::Unknown => Self::Internal,
            tonic::Code::Cancelled | tonic::Code::DeadlineExceeded => Self::Cancelled,
            tonic::Code::Unimplemented => Self::InvalidArgument,
            _ => Self::Other,
        }
    }

    /// Whether this error kind is safe to retry.
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Unavailable | Self::Internal | Self::Other)
    }

    /// Whether the sync loop should immediately stop retrying.
    pub fn is_permanent(self) -> bool {
        matches!(self, Self::InvalidArgument | Self::Cancelled)
    }
}

/// An error from a lightwallet gRPC call, with semantic classification.
#[derive(Debug, Clone)]
pub struct LightwalletError {
    pub kind: GrpcErrorKind,
    pub method: String,
    pub message: String,
}

impl std::fmt::Display for LightwalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.method,
            self.kind_label(),
            self.message
        )
    }
}

impl LightwalletError {
    fn kind_label(&self) -> &'static str {
        match self.kind {
            GrpcErrorKind::Unavailable => "unavailable",
            GrpcErrorKind::InvalidArgument => "invalid-argument",
            GrpcErrorKind::NotFound => "not-found",
            GrpcErrorKind::Internal => "internal",
            GrpcErrorKind::Cancelled => "cancelled",
            GrpcErrorKind::Other => "other",
        }
    }

    /// Build from a tonic Status and the method name.
    pub fn from_tonic(method: &str, status: tonic::Status) -> Self {
        Self {
            kind: GrpcErrorKind::from_tonic_code(status.code()),
            method: method.to_string(),
            message: status.message().to_string(),
        }
    }
}

/// Generated protobuf types + gRPC client stubs from `lightwallet.proto`.
#[allow(clippy::all)]
pub mod lightwallet_proto {
    include!("../proto_gen/darkfi.lightwallet.rs");
}

/// Compact block representation received from the lightwallet server.
/// Mirrors the protobuf `CompactBlock` message in `lightwallet.proto`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightCompactBlock {
    pub height: u32,
    /// 32-byte blake3 header hash
    pub hash: Vec<u8>,
    /// 32-byte blake3 previous header hash
    pub prev_hash: Vec<u8>,
    pub timestamp: u64,
    /// Compact transactions in this block.
    pub txs: Vec<LightCompactTx>,
}

/// A compact transaction within a compact block.
/// Mirrors the protobuf `CompactTx` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightCompactTx {
    /// 32-byte blake3 transaction hash
    pub tx_hash: Vec<u8>,
    /// Money contract outputs (coins + encrypted notes)
    pub outputs: Vec<LightCompactOutput>,
    /// Revealed nullifiers (each 32 bytes)
    pub nullifiers: Vec<Vec<u8>>,
    /// Fee paid by this transaction
    pub fee: u64,
}

/// A compact output within a compact transaction.
/// Mirrors the protobuf `CompactOutput` message in `lightwallet.proto`.
///
/// Field names match the proto exactly to avoid serialization confusion:
/// - `coin`: Poseidon hash of CoinAttributes (32 bytes, pallas::Base)
/// - `encrypted_note`: Serialized AeadEncryptedNote (ephem_public + ciphertext)
/// - `value_commit`: Pedersen commitment for value (33 bytes, compressed pallas::Point)
/// - `token_commit`: Commitment for token ID (32 bytes, pallas::Base)
///
/// Clients trial-decrypt `encrypted_note` using DH (with `ephem_public` inside
/// the encrypted note) + ChaCha20Poly1305.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightCompactOutput {
    /// Coin commitment (32 bytes)
    pub coin: Vec<u8>,
    /// AeadEncryptedNote: serialized (ephem_public + ciphertext).
    /// Clients trial-decrypt this with their secret key.
    pub encrypted_note: Vec<u8>,
    /// Pedersen commitment for value (33 bytes, compressed point)
    pub value_commit: Vec<u8>,
    /// Commitment for token ID (32 bytes)
    pub token_commit: Vec<u8>,
    /// UnifOMR clue attached to this output (may be empty).
    pub omr_clue: Vec<u8>,
    /// Recipient-encrypted OMR metadata (scheme + clue seed + user memo).
    pub omr_metadata_enc: Vec<u8>,
    /// `MoneyFunction` discriminant. Zero when the server did not record one.
    pub func_code: u32,
}

/// Server info returned by GetLightInfo.
#[derive(Debug, Clone)]
pub struct LightServerInfo {
    pub server_version: String,
    pub chain_name: String,
    pub chain_tip_height: u32,
    /// Seconds per block, as darkfid reports it (0 when unknown).
    pub block_target: u32,
    pub omr_supported: bool,
    /// Best block hash at chain_tip_height (finding 5.3).
    /// May be empty if the server hasn't been updated with field 7.
    pub best_block_hash: Vec<u8>,
    /// Backend node (darkfid) version (finding 5.9).
    /// Empty string if server doesn't report it.
    pub backend_version: String,
    /// Monotonic proto version string (e.g. "2.0.0").
    pub proto_version: String,
    /// Whether server proto version is incompatible with client.
    pub proto_version_mismatch: bool,
    /// Unix seconds of the server's last successful darkfid tip poll. 0 if unknown.
    pub tip_fetched_unix: u64,
    /// True when the server includes yes and weight Pedersen commitments in
    /// `CompactDaoCall` vote payloads (darkfi-lightwalletd >= 0.3.27).
    pub dao_vote_commitments: bool,
}

/// Authenticated Merkle tree state returned by GetTreeState.
#[derive(Debug, Clone)]
pub struct AuthenticatedTreeState {
    pub height: u32,
    pub tree_data: Vec<u8>,
    pub block_hash: Vec<u8>,
    pub state_root: Vec<u8>,
    pub is_checkpoint: bool,
}

/// Checkpoint snapshot downloaded for instant restore.
#[derive(Debug, Clone)]
pub struct CheckpointSnapshotDto {
    pub height: u32,
    pub block_hash: Vec<u8>,
    pub state_root: Vec<u8>,
    pub tree_data: Vec<u8>,
    pub nullifier_index: Vec<u8>,
    pub scan_cursor: u32,
    pub snapshot_hash: Vec<u8>,
}

/// RPC request metrics for metering and monitoring.
#[derive(Debug, Default)]
pub struct RpcMetrics {
    pub chain_tip_requests: AtomicU64,
    pub omr_requests: AtomicU64,
    pub pir_requests: AtomicU64,
    pub block_requests: AtomicU64,
}

/// Round-1 UnifOMR digest for one pooled detection key over a padded window.
#[derive(Debug, Clone)]
pub struct OmrDigest {
    /// FHE digest (length-prefixed frames when the handle holds several keys).
    pub encrypted_digest: Vec<u8>,
    /// Packed little-endian u32 slot → block-height map.
    pub slot_heights: Vec<u8>,
    /// `false` when the server truncated the window at a whole height.
    pub complete: bool,
    /// Hash of the block at the window's end height, when the server sends
    /// it. Round 2 echoes it so lightwalletd refuses to answer from a
    /// different chain.
    pub window_end_hash: Option<[u8; 32]>,
}

/// OMR capabilities returned by GetOmrCapabilities.
/// Mirrors the protobuf `OmrCapabilities` message in `lightwallet.proto`.
#[derive(Debug, Clone)]
pub struct OmrServerCapabilities {
    /// Whether OMR is currently enabled and operational
    pub enabled: bool,
    /// Advertised OMR scheme; sync accepts only `UNIFOMR_SCHEME_NAME`.
    pub scheme: String,
    /// Server-side false positive rate (informational)
    pub false_positive_rate: f64,
    /// Maximum block range per digest request
    pub max_range_per_request: u32,
}
