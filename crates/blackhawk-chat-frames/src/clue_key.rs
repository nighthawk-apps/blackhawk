//! `NHCLUE1:` clue keys, split into nine frames.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use blackhawk_unifomr::{DirectoryEntry, CLUE_PK_WIRE_LEN, OWNERSHIP_PROOF_LEN};

use crate::{check_network, take, FrameError};

pub const CLUE_KEY_PREFIX: &str = "NHCLUE1:";
/// The clue key format of UnifOMR v4.
pub const CLUE_KEY_BUNDLE_VERSION: u8 = 0x04;
/// Decoded length of a bundle.
pub const CLUE_KEY_BUNDLE_LEN: usize = 1 + 1 + 32 + 8 + CLUE_PK_WIRE_LEN + OWNERSHIP_PROOF_LEN;
/// Frames of one bundle.
pub const CLUE_KEY_FRAMES: usize = 9;
/// Base64url characters in every frame but the last, which has the rest.
pub const CLUE_KEY_FRAME_CHARS: usize = 401;
/// Base64url length of a bundle, without padding.
const BUNDLE_CHARS: usize = (CLUE_KEY_BUNDLE_LEN * 4).div_ceil(3);
const _: () = assert!(BUNDLE_CHARS.div_ceil(CLUE_KEY_FRAME_CHARS) == CLUE_KEY_FRAMES);

/// Unfinished transfers kept for one peer, and for all of them.
pub const MAX_TRANSFERS_PER_PEER: usize = 4;
pub const MAX_TRANSFERS: usize = 16;
/// How long an unfinished transfer is kept.
pub const TRANSFER_TTL_SECS: u64 = 10 * 60;

/// First eight bytes of the BLAKE3 hash of a bundle.
pub type TransferId = [u8; 8];

pub fn transfer_id(bundle: &[u8]) -> TransferId {
    let mut id = TransferId::default();
    id.copy_from_slice(&blake3::hash(bundle).as_bytes()[..8]);
    id
}

/// A clue key with the recipient's signature. The signature covers all of it,
/// in the form `blackhawk-unifomr` defines for the directory; this crate does
/// not check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClueKeyBundle {
    pub network: u8,
    pub entry: DirectoryEntry,
}

impl ClueKeyBundle {
    /// An error when the key or the signature has the wrong length.
    pub fn to_bytes(&self) -> Result<Vec<u8>, FrameError> {
        let entry = &self.entry;
        if entry.clue_public_key.len() != CLUE_PK_WIRE_LEN
            || entry.ownership_proof.len() != OWNERSHIP_PROOF_LEN
        {
            return Err(FrameError::Length);
        }
        let mut out = Vec::with_capacity(CLUE_KEY_BUNDLE_LEN);
        out.push(CLUE_KEY_BUNDLE_VERSION);
        out.push(check_network(self.network)?);
        out.extend_from_slice(&entry.payment_pubkey);
        out.extend_from_slice(&entry.key_version.to_le_bytes());
        out.extend_from_slice(&entry.clue_public_key);
        out.extend_from_slice(&entry.ownership_proof);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() != CLUE_KEY_BUNDLE_LEN {
            return Err(FrameError::Length);
        }
        let mut rest = bytes;
        let [version] = take(&mut rest)?;
        if version != CLUE_KEY_BUNDLE_VERSION {
            return Err(FrameError::Version);
        }
        let [network] = take(&mut rest)?;
        let network = check_network(network)?;
        let payment_pubkey = take(&mut rest)?;
        let key_version = u64::from_le_bytes(take(&mut rest)?);
        let (key, proof) = rest.split_at(CLUE_PK_WIRE_LEN);
        Ok(Self {
            network,
            entry: DirectoryEntry {
                payment_pubkey,
                key_version,
                clue_public_key: key.to_vec(),
                ownership_proof: proof.to_vec(),
            },
        })
    }

    /// The nine chat messages that carry this bundle, in order.
    pub fn to_frames(&self) -> Result<Vec<String>, FrameError> {
        let bytes = self.to_bytes()?;
        let id = hex(&transfer_id(&bytes));
        let text = URL_SAFE_NO_PAD.encode(&bytes);
        Ok(text
            .as_bytes()
            .chunks(CLUE_KEY_FRAME_CHARS)
            .enumerate()
            .map(|(index, slice)| {
                let slice = String::from_utf8_lossy(slice);
                format!("{CLUE_KEY_PREFIX}{id}:{index}/{CLUE_KEY_FRAMES}:{slice}")
            })
            .collect())
    }
}

/// One parsed frame. `slice` has the right length and alphabet for its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClueKeyFrame<'a> {
    pub id: TransferId,
    pub index: usize,
    pub slice: &'a str,
}

impl<'a> ClueKeyFrame<'a> {
    pub fn parse(message: &'a str) -> Result<Self, FrameError> {
        let rest = message
            .trim()
            .strip_prefix(CLUE_KEY_PREFIX)
            .ok_or(FrameError::Prefix)?;
        let (id, rest) = rest.split_once(':').ok_or(FrameError::Malformed)?;
        let (place, slice) = rest.split_once(':').ok_or(FrameError::Malformed)?;
        let id = unhex(id).ok_or(FrameError::Malformed)?;
        let &[index @ b'0'..=b'8', b'/', b'9'] = place.as_bytes() else {
            return Err(FrameError::Malformed);
        };
        let index = usize::from(index - b'0');
        if slice.len() != slice_len(index) {
            return Err(FrameError::Length);
        }
        let in_alphabet = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if !slice.bytes().all(in_alphabet) {
            return Err(FrameError::Encoding);
        }
        Ok(Self { id, index, slice })
    }
}

fn slice_len(index: usize) -> usize {
    BUNDLE_CHARS
        .saturating_sub(index * CLUE_KEY_FRAME_CHARS)
        .min(CLUE_KEY_FRAME_CHARS)
}

/// A bundle whose nine frames have all arrived.
#[derive(Debug, PartialEq, Eq)]
pub struct Completed<T> {
    /// The bundle, or why the joined frames are none.
    pub bundle: Result<ClueKeyBundle, FrameError>,
    /// The tags of all frames that were added, for example their message ids.
    pub tags: Vec<T>,
}

struct Transfer<T> {
    peer: [u8; 32],
    id: TransferId,
    started: u64,
    slices: [Option<String>; CLUE_KEY_FRAMES],
    tags: Vec<T>,
}

/// Collects frames, in any order, until a bundle is complete.
///
/// Memory is bounded by [`MAX_TRANSFERS`]. A peer that starts too many
/// transfers loses its own oldest one, and only then the oldest of all.
pub struct ClueKeyAssembler<T> {
    transfers: Vec<Transfer<T>>,
}

impl<T> Default for ClueKeyAssembler<T> {
    fn default() -> Self {
        Self {
            transfers: Vec::new(),
        }
    }
}

impl<T: PartialEq> ClueKeyAssembler<T> {
    /// Add a frame that `peer` sent. `None` while frames are missing.
    ///
    /// A frame that contradicts an earlier one for the same place ends the
    /// transfer with [`FrameError::Mismatch`].
    pub fn add(
        &mut self,
        peer: &[u8; 32],
        frame: &ClueKeyFrame<'_>,
        tag: T,
        now: u64,
    ) -> Option<Completed<T>> {
        // A clock that was set back must not keep a transfer for good.
        self.transfers
            .retain(|t| t.started <= now && now - t.started < TRANSFER_TTL_SECS);
        let known = self
            .transfers
            .iter()
            .position(|t| t.peer == *peer && t.id == frame.id);
        let at = known.unwrap_or_else(|| {
            self.make_room(peer);
            self.transfers.push(Transfer {
                peer: *peer,
                id: frame.id,
                started: now,
                slices: Default::default(),
                tags: Vec::new(),
            });
            self.transfers.len() - 1
        });
        let transfer = &mut self.transfers[at];
        // Two tags for each place are enough for a frame that was sent twice.
        if transfer.tags.len() < 2 * CLUE_KEY_FRAMES && !transfer.tags.contains(&tag) {
            transfer.tags.push(tag);
        }
        let slice = transfer.slices[frame.index].get_or_insert_with(|| frame.slice.to_string());
        let contradicts = slice != frame.slice;
        if !contradicts && transfer.slices.iter().any(Option::is_none) {
            return None;
        }
        let transfer = self.transfers.remove(at);
        Some(Completed {
            bundle: if contradicts {
                Err(FrameError::Mismatch)
            } else {
                join(&transfer.slices, &transfer.id)
            },
            tags: transfer.tags,
        })
    }

    /// Unfinished transfers.
    pub fn len(&self) -> usize {
        self.transfers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty()
    }

    fn make_room(&mut self, peer: &[u8; 32]) {
        // Transfers are in the order they were started.
        let of_peer = self.transfers.iter().filter(|t| t.peer == *peer).count();
        if of_peer >= MAX_TRANSFERS_PER_PEER {
            if let Some(at) = self.transfers.iter().position(|t| t.peer == *peer) {
                self.transfers.remove(at);
            }
        } else if self.transfers.len() >= MAX_TRANSFERS {
            self.transfers.remove(0);
        }
    }
}

fn join(
    slices: &[Option<String>; CLUE_KEY_FRAMES],
    id: &TransferId,
) -> Result<ClueKeyBundle, FrameError> {
    let text: String = slices.iter().flatten().map(String::as_str).collect();
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| FrameError::Encoding)?;
    if transfer_id(&bytes) != *id {
        return Err(FrameError::Mismatch);
    }
    ClueKeyBundle::from_bytes(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 16 lowercase hex characters.
fn unhex(text: &str) -> Option<TransferId> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let text: &[u8; 16] = text.as_bytes().try_into().ok()?;
    let mut id = TransferId::default();
    let (pairs, _) = text.as_chunks::<2>();
    for (byte, pair) in id.iter_mut().zip(pairs) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(id)
}
