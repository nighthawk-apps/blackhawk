//! `NHPAY1:` payment notices.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::{check_network, take, FrameError};

pub const NOTICE_PREFIX: &str = "NHPAY1:";
pub const NOTICE_VERSION: u8 = 0x01;
/// Decoded length of a notice.
pub const NOTICE_LEN: usize = 1 + 1 + 32 + 4 + 32 + 8 + 32 + 32;
/// Its base64url length, without padding.
const NOTICE_CHARS: usize = (NOTICE_LEN * 4).div_ceil(3);

/// What the sender of a payment says about it.
///
/// The coin is not sent. The recipient computes it from `recipient`, `value`,
/// `token_id` and `coin_blind`, with no spend hook and zero user data, and
/// credits it only when that commitment is on the chain.
///
/// `tx_hash` and `hint_height` are not part of the coin, so nothing proves
/// them. The value and token blinds of the on-chain note are left out for the
/// same reason: the coin does not commit to them, and spending it does not
/// need them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentNotice {
    pub network: u8,
    /// Claimed transaction. Never show it as verified.
    pub tx_hash: [u8; 32],
    /// The sender's scanned height at the broadcast. The payment is in a later
    /// block, if the claim is true.
    pub hint_height: u32,
    /// Payment public key of the recipient.
    pub recipient: [u8; 32],
    /// Atomic units.
    pub value: u64,
    pub token_id: [u8; 32],
    pub coin_blind: [u8; 32],
}

impl PaymentNotice {
    pub fn to_bytes(&self) -> [u8; NOTICE_LEN] {
        let mut out = [0u8; NOTICE_LEN];
        let parts: [&[u8]; 8] = [
            &[NOTICE_VERSION],
            &[self.network],
            &self.tx_hash,
            &self.hint_height.to_le_bytes(),
            &self.recipient,
            &self.value.to_le_bytes(),
            &self.token_id,
            &self.coin_blind,
        ];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() != NOTICE_LEN {
            return Err(FrameError::Length);
        }
        let mut rest = bytes;
        let [version] = take(&mut rest)?;
        if version != NOTICE_VERSION {
            return Err(FrameError::Version);
        }
        let [network] = take(&mut rest)?;
        let notice = Self {
            network: check_network(network)?,
            tx_hash: take(&mut rest)?,
            hint_height: u32::from_le_bytes(take(&mut rest)?),
            recipient: take(&mut rest)?,
            value: u64::from_le_bytes(take(&mut rest)?),
            token_id: take(&mut rest)?,
            coin_blind: take(&mut rest)?,
        };
        if notice.value == 0 {
            return Err(FrameError::Malformed);
        }
        Ok(notice)
    }

    /// The chat message for this notice.
    pub fn to_frame(&self) -> String {
        format!("{NOTICE_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.to_bytes()))
    }

    pub fn parse(message: &str) -> Result<Self, FrameError> {
        let body = message
            .trim()
            .strip_prefix(NOTICE_PREFIX)
            .ok_or(FrameError::Prefix)?;
        // Before decoding, so that the length bounds the allocation.
        if body.len() != NOTICE_CHARS {
            return Err(FrameError::Length);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| FrameError::Encoding)?;
        Self::from_bytes(&bytes)
    }
}
