//! A built transaction with what `broadcast_transfer` needs to know about it.
//!
//! The app holds these bytes between `build_transfer` and `broadcast_transfer`.
//! They are never sent as they are: the clue and metadata travel in fields of
//! their own, and the transaction alone reaches darkfid. The payment stays in
//! the wallet, for a notice to the recipient.
//!
//! ```text
//! "nhTxEnv1" || payment (142) || 0 || transaction
//! "nhTxEnv1" || payment (142) || 1 || metadata length u16 LE || clue || metadata || transaction
//! ```
//!
//! Without the tag the bytes are a plain transaction.

use blackhawk_chat_frames::{PaymentNotice, NOTICE_LEN};
use blackhawk_unifomr::{CLUE_WIRE_LEN, MAX_PIR_METADATA_BYTES};

const TAG: &[u8; 8] = b"nhTxEnv1";

/// What [`open`] finds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Envelope<'a> {
    /// The payment, still without transaction hash and height.
    pub payment: Option<PaymentNotice>,
    /// Clue and encrypted metadata of the payment, with UnifOMR on.
    pub omr: Option<(&'a [u8], &'a [u8])>,
    pub tx: &'a [u8],
}

pub(crate) fn seal(
    payment: &PaymentNotice,
    omr: Option<(&[u8], &[u8])>,
    tx: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = [TAG.as_slice(), &payment.to_bytes()].concat();
    out.push(u8::from(omr.is_some()));
    if let Some((clue, metadata)) = omr {
        if clue.len() != CLUE_WIRE_LEN {
            return Err(format!("UnifOMR clue is {} bytes", clue.len()));
        }
        if metadata.len() > MAX_PIR_METADATA_BYTES {
            return Err(format!(
                "UnifOMR metadata is {} bytes (max {MAX_PIR_METADATA_BYTES})",
                metadata.len()
            ));
        }
        out.extend_from_slice(&(metadata.len() as u16).to_le_bytes());
        out.extend_from_slice(clue);
        out.extend_from_slice(metadata);
    }
    out.extend_from_slice(tx);
    Ok(out)
}

pub(crate) fn open(bytes: &[u8]) -> Result<Envelope<'_>, String> {
    let Some(rest) = bytes.strip_prefix(TAG) else {
        return Ok(Envelope {
            payment: None,
            omr: None,
            tx: bytes,
        });
    };
    let parts = || {
        let (payment, rest) = rest.split_at_checked(NOTICE_LEN)?;
        let payment = Some(PaymentNotice::from_bytes(payment).ok()?);
        let (has_omr, rest) = rest.split_first()?;
        if *has_omr == 0 {
            return Some(Envelope {
                payment,
                omr: None,
                tx: rest,
            });
        }
        let (length, rest) = rest.split_first_chunk::<2>()?;
        let (clue, rest) = rest.split_at_checked(CLUE_WIRE_LEN)?;
        let length = usize::from(u16::from_le_bytes(*length));
        let (metadata, tx) = rest.split_at_checked(length)?;
        (*has_omr == 1 && length <= MAX_PIR_METADATA_BYTES).then_some(Envelope {
            payment,
            omr: Some((clue, metadata)),
            tx,
        })
    };
    parts().ok_or_else(|| String::from("transaction envelope is malformed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payment() -> PaymentNotice {
        PaymentNotice {
            network: 1,
            tx_hash: [0; 32],
            hint_height: 0,
            recipient: [3; 32],
            value: 5,
            token_id: [4; 32],
            coin_blind: [5; 32],
        }
    }

    #[test]
    fn an_envelope_gives_back_its_parts() {
        let clue = vec![7u8; CLUE_WIRE_LEN];
        let largest = vec![9u8; MAX_PIR_METADATA_BYTES];
        for omr in [None, Some((&clue[..], &[][..])), Some((&clue, &largest))] {
            let sealed = seal(&payment(), omr, b"tx").unwrap();
            let expected = Envelope {
                payment: Some(payment()),
                omr,
                tx: b"tx",
            };
            assert_eq!(open(&sealed).unwrap(), expected);
        }
    }

    #[test]
    fn a_plain_transaction_passes_unchanged() {
        for tx in [&b""[..], b"nhTxEnv", b"\x02transaction"] {
            let opened = open(tx).unwrap();
            assert_eq!((opened.payment, opened.omr, opened.tx), (None, None, tx));
        }
    }

    #[test]
    fn malformed_envelopes_are_refused() {
        let clue = vec![7u8; CLUE_WIRE_LEN];
        assert!(seal(&payment(), Some((&clue[1..], &[])), b"tx").is_err());
        let too_long = [0; MAX_PIR_METADATA_BYTES + 1];
        assert!(seal(&payment(), Some((&clue, &too_long)), b"tx").is_err());
        let sealed = seal(&payment(), Some((&clue, &[1; 40])), &[]).unwrap();
        for length in TAG.len()..sealed.len() {
            assert!(open(&sealed[..length]).is_err(), "{length} bytes");
        }
        let flag = TAG.len() + NOTICE_LEN;
        let mut bad = sealed.clone();
        bad[flag] = 2;
        assert!(open(&bad).is_err());
        let mut long = [sealed.as_slice(), &[0; 1000]].concat();
        long[flag + 1..flag + 3].copy_from_slice(&500u16.to_le_bytes());
        assert!(open(&long).is_err());
    }
}
