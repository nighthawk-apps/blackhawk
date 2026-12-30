//! UnifOMR v4 calls: range counts, session, both rounds and the clue-key
//! directory.
//!
//! Every call returns an [`OmrRpcError`] whose kind says what the wallet does
//! next. None of the kinds leads to a full download or to another route.

use super::*;
use blackhawk_unifomr::{
    CompactPirRequest, DirectoryEntry, RangeCount, Segment, DETECTION_KEY_WIRE_LEN,
    MAX_DIRECTORY_ENTRIES, PIR_EVAL_KEY_WIRE_LEN, RANGE_BLOCKS,
};

/// What went wrong with a UnifOMR request, by what the wallet does about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmrErrorKind {
    /// `NOT_FOUND`: the session is unknown or expired. Register again.
    SessionLost,
    /// `ABORTED`: the window's blocks changed. Start again with Round 1.
    WindowChanged,
    /// `FAILED_PRECONDITION`: not a published window, or the directory is full.
    Refused,
    /// `ALREADY_EXISTS`: another clue key, or a newer version, is stored.
    KeyConflict,
    /// The server is busy, limits the rate or cannot be reached. Try later.
    Unavailable,
    /// Anything else, including a malformed answer.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmrRpcError {
    pub kind: OmrErrorKind,
    pub message: String,
}

impl OmrRpcError {
    pub(crate) fn new(kind: OmrErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn from_status(label: &str, status: &tonic::Status) -> Self {
        use tonic::Code;
        let kind = match status.code() {
            Code::NotFound => OmrErrorKind::SessionLost,
            Code::Aborted => OmrErrorKind::WindowChanged,
            Code::FailedPrecondition => OmrErrorKind::Refused,
            Code::AlreadyExists => OmrErrorKind::KeyConflict,
            Code::ResourceExhausted => OmrErrorKind::Unavailable,
            _ if LightwalletClient::is_transport_error_status(status) => OmrErrorKind::Unavailable,
            _ => OmrErrorKind::Failed,
        };
        Self::new(kind, format!("{label}: {status}"))
    }
}

impl std::fmt::Display for OmrRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Errors that did not come from a UnifOMR call, such as a failed database
/// write or a response that does not check out.
impl From<blackhawk_unifomr::OmrError> for OmrRpcError {
    fn from(error: blackhawk_unifomr::OmrError) -> Self {
        Self::new(OmrErrorKind::Failed, error)
    }
}

impl From<String> for OmrRpcError {
    fn from(message: String) -> Self {
        Self::new(OmrErrorKind::Failed, message)
    }
}

/// Bytes a session upload holds: the detection key, then the evaluation key.
pub const SESSION_KEYS_LEN: usize = DETECTION_KEY_WIRE_LEN + PIR_EVAL_KEY_WIRE_LEN;

/// Recommended size of one upload message.
const SESSION_CHUNK_BYTES: usize = 1024 * 1024;

/// The server closes an upload after 300 seconds.
const SESSION_UPLOAD_TIMEOUT: Duration = Duration::from_secs(330);

/// Workers can keep a request waiting for 30 seconds before they start on it.
const ROUND_TIMEOUT: Duration = Duration::from_secs(300);

/// A digest of 32,768 messages is 327,685 bytes. Slot heights add 8,196.
const MAX_DIGEST_RESPONSE_BYTES: usize = 1024 * 1024;

/// 24 ciphertexts of 36,896 bytes, and their framing.
const MAX_PIR_RESPONSE_BYTES: usize = 1024 * 1024;

/// Most ranges in one answer.
pub(crate) const MAX_RANGE_COUNTS: usize = 512;

/// 512 ranges that all list their 1,024 blocks, at 5 bytes for each number.
const MAX_RANGE_COUNTS_BYTES: usize = 4 * 1024 * 1024;

/// An entry takes about 2,750 bytes.
const MAX_DIRECTORY_BYTES: usize = MAX_DIRECTORY_ENTRIES * 4 * 1024;

/// Waits before a request is sent again unchanged. The server's rate limits
/// are per minute, and together the waits are a little longer than that.
const RETRY_DELAYS_SECS: [u64; 4] = if cfg!(test) { [0; 4] } else { [1, 5, 20, 40] };

/// A session on the server.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct OmrSessionHandle {
    pub handle: [u8; 32],
    /// Unix seconds when the server drops it.
    pub expires_unix: u64,
}

/// Round 1 of one window.
#[derive(Debug, Clone)]
pub struct OmrDigest {
    pub encrypted_digest: Vec<u8>,
    /// Encoded [`blackhawk_unifomr::SlotHeights`].
    pub slot_heights: Vec<u8>,
    pub window_end_hash: [u8; 32],
}

/// `GetOmrCapabilities`.
#[derive(Debug, Clone)]
pub struct OmrServerCapabilities {
    pub enabled: bool,
    /// Sync accepts only [`blackhawk_unifomr::UNIFOMR_SCHEME_NAME`].
    pub scheme: String,
}

/// `GetClueDirectoryInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClueDirectoryInfo {
    pub mode: u32,
    pub epoch_id: [u8; 32],
}

/// A downloaded directory. The caller checks it.
#[derive(Debug, Clone)]
pub struct ClueDirectory {
    pub epoch_id: [u8; 32],
    pub entries: Vec<DirectoryEntry>,
}

fn bytes32(what: &str, bytes: &[u8]) -> Result<[u8; 32], OmrRpcError> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} is {} bytes (expected 32)", bytes.len()).into())
}

/// The counts of one answer. `plan_sync` checks their content.
pub(crate) fn range_counts_from_wire(
    ranges: Vec<lightwallet_proto::OmrRangeCount>,
) -> Result<Vec<RangeCount>, OmrRpcError> {
    if ranges.len() > MAX_RANGE_COUNTS {
        return Err(format!(
            "GetOmrRangeCounts returned {} ranges (max {MAX_RANGE_COUNTS})",
            ranges.len()
        )
        .into());
    }
    ranges
        .into_iter()
        .map(|range| {
            let blocks = match range.blocks.len() {
                0 => None,
                n if n == RANGE_BLOCKS as usize => Some(range.blocks),
                n => return Err(format!("GetOmrRangeCounts lists {n} blocks in a range").into()),
            };
            Ok(RangeCount {
                total: range.total,
                blocks,
            })
        })
        .collect()
}

pub(crate) fn directory_entries_from_wire(
    entries: Vec<lightwallet_proto::ClueKeyEntry>,
) -> Result<Vec<DirectoryEntry>, OmrRpcError> {
    if entries.len() > MAX_DIRECTORY_ENTRIES {
        return Err(format!(
            "GetClueDirectorySnapshot returned {} entries (max {MAX_DIRECTORY_ENTRIES})",
            entries.len()
        )
        .into());
    }
    entries
        .into_iter()
        .map(|entry| {
            Ok(DirectoryEntry {
                payment_pubkey: bytes32("payment_pubkey", &entry.payment_pubkey)?,
                key_version: entry.key_version,
                clue_public_key: entry.clue_public_key,
                ownership_proof: entry.ownership_proof,
            })
        })
        .collect()
}

impl LightwalletClient {
    /// One UnifOMR request. A busy server gets the identical request again.
    async fn omr_unary<Req, Resp>(
        &self,
        label: &str,
        timeout: Duration,
        max_response: usize,
        request: Req,
        call: impl AsyncFn(
            LwdGrpcClient,
            tonic::Request<Req>,
        ) -> Result<tonic::Response<Resp>, tonic::Status>,
    ) -> Result<Resp, OmrRpcError>
    where
        Req: Clone,
    {
        let mut delays = RETRY_DELAYS_SECS.iter();
        loop {
            let attempt = async_compat::Compat::new(async {
                let channel = self
                    .connect_channel()
                    .await
                    .map_err(|e| (false, OmrRpcError::new(OmrErrorKind::Unavailable, e)))?;
                let client = lwd_client(channel).max_decoding_message_size(max_response);
                match call(client, self.timed_request(request.clone(), timeout)).await {
                    Ok(response) => Ok(response.into_inner()),
                    Err(status) => {
                        if Self::is_transport_error_status(&status)
                            && !Self::is_server_capacity_unavailable(&status)
                        {
                            self.evict_channel().await;
                        }
                        let again = matches!(
                            status.code(),
                            tonic::Code::Unavailable | tonic::Code::ResourceExhausted
                        );
                        Err((again, OmrRpcError::from_status(label, &status)))
                    }
                }
            })
            .await;
            let error = match attempt {
                Ok(response) => return Ok(response),
                Err((true, error)) => error,
                Err((false, error)) => return Err(error),
            };
            let Some(&secs) = delays.next() else {
                return Err(error);
            };
            tracing::debug!(target: "lightwallet-client", "{label} is busy; next try in {secs} s");
            let jitter = rand::random::<u64>() % 500;
            smol::Timer::after(Duration::from_millis(secs * 1000 + jitter)).await;
        }
    }

    /// Whether the server offers UnifOMR, and which scheme.
    pub async fn get_omr_capabilities(&self) -> Result<OmrServerCapabilities, OmrRpcError> {
        let caps = self
            .omr_unary(
                "GetOmrCapabilities",
                self.fast_rpc_timeout(),
                64 * 1024,
                lightwallet_proto::Empty {},
                async |mut client, request| client.get_omr_capabilities(request).await,
            )
            .await?;
        Ok(OmrServerCapabilities {
            enabled: caps.enabled,
            scheme: caps.scheme,
        })
    }

    /// The tip the counts belong to, and the published message counts of up to
    /// [`MAX_RANGE_COUNTS`] closed ranges from `first_range` on.
    pub async fn get_omr_range_counts(
        &self,
        first_range: u32,
    ) -> Result<(u32, Vec<RangeCount>), OmrRpcError> {
        let counts = self
            .omr_unary(
                "GetOmrRangeCounts",
                self.fast_rpc_timeout(),
                MAX_RANGE_COUNTS_BYTES,
                lightwallet_proto::OmrRangeCountsRequest { first_range },
                async |mut client, request| client.get_omr_range_counts(request).await,
            )
            .await?;
        Ok((counts.tip_height, range_counts_from_wire(counts.ranges)?))
    }

    /// Upload the keys of a new session. The handle is not logged. A busy
    /// server gets a new session in a later cycle, not the same upload again.
    pub async fn register_omr_session(
        &self,
        keys: Vec<u8>,
    ) -> Result<OmrSessionHandle, OmrRpcError> {
        if keys.len() != SESSION_KEYS_LEN {
            return Err(format!("session keys are {} bytes", keys.len()).into());
        }
        self.omr_limiter.acquire().await?;
        self.metrics.omr_requests.fetch_add(1, Ordering::Relaxed);
        let stream = async_stream::stream! {
            for chunk in keys.chunks(SESSION_CHUNK_BYTES) {
                yield lightwallet_proto::OmrSessionKeyChunk { data: chunk.to_vec() };
            }
        };
        let session = async_compat::Compat::new(async {
            let channel = self
                .connect_channel()
                .await
                .map_err(|e| OmrRpcError::new(OmrErrorKind::Unavailable, e))?;
            match lwd_client(channel)
                .register_omr_session(self.timed_request(stream, SESSION_UPLOAD_TIMEOUT))
                .await
            {
                Ok(response) => Ok(response.into_inner()),
                Err(status) => {
                    let error = OmrRpcError::from_status("RegisterOmrSession", &status);
                    self.handle_rpc_status("RegisterOmrSession", status).await;
                    Err(error)
                }
            }
        })
        .await?;
        if session.expires_unix == 0 {
            return Err(String::from("RegisterOmrSession returned no expiry time").into());
        }
        Ok(OmrSessionHandle {
            handle: bytes32("session handle", &session.handle)?,
            expires_unix: session.expires_unix,
        })
    }

    /// Round 1 of one published window.
    pub async fn get_omr_digest(
        &self,
        handle: &[u8; 32],
        window: &Segment,
    ) -> Result<OmrDigest, OmrRpcError> {
        self.omr_limiter.acquire().await?;
        self.metrics.omr_requests.fetch_add(1, Ordering::Relaxed);
        let digest = self
            .omr_unary(
                "GetOmrDigest",
                ROUND_TIMEOUT,
                MAX_DIGEST_RESPONSE_BYTES,
                lightwallet_proto::OmrDigestRequest {
                    handle: handle.to_vec(),
                    start_height: window.start_height,
                    end_height: window.end_height,
                },
                async |mut client, request| client.get_omr_digest(request).await,
            )
            .await?;
        Ok(OmrDigest {
            window_end_hash: bytes32("window_end_hash", &digest.window_end_hash)?,
            encrypted_digest: digest.encrypted_digest,
            slot_heights: digest.slot_heights,
        })
    }

    /// Round 2 of the same window. `end_hash` is the hash from Round 1.
    pub async fn fetch_compact_pir(
        &self,
        handle: &[u8; 32],
        window: &Segment,
        end_hash: &[u8; 32],
        request: &CompactPirRequest,
    ) -> Result<Vec<Vec<u8>>, OmrRpcError> {
        self.metrics.pir_requests.fetch_add(1, Ordering::Relaxed);
        let response = self
            .omr_unary(
                "FetchCompactPir",
                ROUND_TIMEOUT,
                MAX_PIR_RESPONSE_BYTES,
                lightwallet_proto::CompactPirRequest {
                    handle: handle.to_vec(),
                    start_height: window.start_height,
                    end_height: window.end_height,
                    expected_end_hash: end_hash.to_vec(),
                    query_ciphertexts: request.ciphertexts().to_vec(),
                },
                async |mut client, request| client.fetch_compact_pir(request).await,
            )
            .await?;
        Ok(response.bucket_ciphertexts)
    }

    /// Publish the clue key of one payment address.
    pub async fn register_clue_public_key(
        &self,
        entry: &DirectoryEntry,
    ) -> Result<(), OmrRpcError> {
        let registration = lightwallet_proto::CluePublicKeyRegistration {
            payment_pubkey: entry.payment_pubkey.to_vec(),
            clue_public_key: entry.clue_public_key.clone(),
            ownership_proof: entry.ownership_proof.clone(),
            key_version: entry.key_version,
        };
        let timeout = self.fast_rpc_timeout();
        async_compat::Compat::new(async {
            // One connection is one Tor circuit. Addresses registered over the
            // same one could be linked to each other.
            let channel = if self.has_socks5_proxy() {
                self.dial_fresh_channel().await
            } else {
                self.connect_channel().await
            }
            .map_err(|e| OmrRpcError::new(OmrErrorKind::Unavailable, e))?;
            lwd_client(channel)
                .register_clue_public_key(self.timed_request(registration, timeout))
                .await
                .map(|_| ())
                .map_err(|status| OmrRpcError::from_status("RegisterCluePublicKey", &status))
        })
        .await
    }

    pub async fn get_clue_directory_info(&self) -> Result<ClueDirectoryInfo, OmrRpcError> {
        let info = self
            .omr_unary(
                "GetClueDirectoryInfo",
                self.fast_rpc_timeout(),
                64 * 1024,
                lightwallet_proto::Empty {},
                async |mut client, request| client.get_clue_directory_info(request).await,
            )
            .await?;
        Ok(ClueDirectoryInfo {
            mode: info.mode,
            epoch_id: bytes32("directory epoch_id", &info.epoch_id)?,
        })
    }

    pub async fn get_clue_directory_snapshot(&self) -> Result<ClueDirectory, OmrRpcError> {
        let snapshot = self
            .omr_unary(
                "GetClueDirectorySnapshot",
                Duration::from_secs(60),
                MAX_DIRECTORY_BYTES,
                lightwallet_proto::Empty {},
                async |mut client, request| client.get_clue_directory_snapshot(request).await,
            )
            .await?;
        Ok(ClueDirectory {
            epoch_id: bytes32("directory epoch_id", &snapshot.epoch_id)?,
            entries: directory_entries_from_wire(snapshot.entries)?,
        })
    }
}
