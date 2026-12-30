//! Wire format of the wallet frames that Nighthawk clients exchange in
//! encrypted chats. `README.md` has the byte layouts.
//!
//! - `NHCLUE1:` carries a signed UnifOMR clue key in nine frames.
//! - `NHPAY1:` tells a recipient which payment to look for on the chain.
//!
//! This crate only encodes, parses and puts together. It has no DarkFi types:
//! the client checks the signature of a clue key, and recomputes the coin of a
//! notice, with its own DarkFi version. Until then both are claims.
#![forbid(unsafe_code)]

mod clue_key;
mod notice;

pub use clue_key::{
    transfer_id, ClueKeyAssembler, ClueKeyBundle, ClueKeyFrame, Completed, TransferId,
    CLUE_KEY_BUNDLE_LEN, CLUE_KEY_BUNDLE_VERSION, CLUE_KEY_FRAMES, CLUE_KEY_FRAME_CHARS,
    CLUE_KEY_PREFIX, MAX_TRANSFERS, MAX_TRANSFERS_PER_PEER, TRANSFER_TTL_SECS,
};
pub use notice::{PaymentNotice, NOTICE_LEN, NOTICE_PREFIX, NOTICE_VERSION};

/// Longest frame. DarkIRC takes messages of up to 512 bytes, and the delivery
/// envelope around a frame needs 24 of them.
pub const MAX_FRAME_LEN: usize = 480;

/// Network bytes, the same as in UnifOMR key signatures.
pub const NETWORK_MAINNET: u8 = 0x00;
pub const NETWORK_TESTNET: u8 = 0x01;

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("not a frame of this kind")]
    Prefix,
    #[error("the frame is malformed")]
    Malformed,
    #[error("the frame is not valid base64url")]
    Encoding,
    #[error("the frame has the wrong length")]
    Length,
    #[error("the frame has an unknown version")]
    Version,
    #[error("the frame names an unknown network")]
    Network,
    #[error("the parts do not belong together")]
    Mismatch,
}

/// The kind of wallet frame in a chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    ClueKey,
    PaymentNotice,
}

/// Whether `message` is a wallet frame, valid or not. Clients never show one as
/// text, and never let a user type one.
pub fn frame_kind(message: &str) -> Option<FrameKind> {
    let message = message.trim_start();
    if message.starts_with(CLUE_KEY_PREFIX) {
        Some(FrameKind::ClueKey)
    } else if message.starts_with(NOTICE_PREFIX) {
        Some(FrameKind::PaymentNotice)
    } else {
        None
    }
}

fn check_network(network: u8) -> Result<u8, FrameError> {
    match network {
        NETWORK_MAINNET | NETWORK_TESTNET => Ok(network),
        _ => Err(FrameError::Network),
    }
}

/// Split `N` bytes off the front of `rest`.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], FrameError> {
    let (head, tail) = rest.split_first_chunk::<N>().ok_or(FrameError::Length)?;
    *rest = tail;
    Ok(*head)
}
