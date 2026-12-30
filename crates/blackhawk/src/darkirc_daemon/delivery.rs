//! End-to-end delivery acknowledgements for Nighthawk DMs.
//!
//! DarkIRC keeps events for about a day, so a DM to a contact who stays offline
//! longer is lost. Inside the Double Ratchet (Nighthawk contacts only) a text is
//! sent as `NHMSG1:<id>:<text>`; the recipient answers every copy it sees with
//! `NHACK1:<id>`. The app keeps the text in its encrypted outgoing queue and
//! resends it with the same id ([`super::resend_chat_message`]) on the
//! [`dm_retry_delay_secs`] schedule until `on_delivered` fires. Every copy
//! reaches the app as event id `nhmsg:<id>`, so resends and history replays
//! show one message.
//!
//! Plain-saltbox contacts (stock darkirc) and call frames are sent unwrapped:
//! stock clients would show the envelope, and call frames expire in seconds.

use rand::RngCore;

pub(super) const MSG_PREFIX: &str = "NHMSG1:";
pub(super) const ACK_PREFIX: &str = "NHACK1:";
/// Event-id prefix the app sees for every copy of an acknowledged message.
pub(super) const EVENT_ID_PREFIX: &str = "nhmsg:";
const ID_HEX_LEN: usize = 16;

/// What a decrypted ratchet plaintext carries.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Inner<'a> {
    /// A text to show, with its message id.
    Text { id: &'a str, text: &'a str },
    /// The contact received our message `id`.
    Ack { id: &'a str },
    /// No envelope: call frames, or texts from a peer without acks.
    Plain(&'a str),
}

pub(super) fn parse(plaintext: &str) -> Inner<'_> {
    if let Some(rest) = plaintext.strip_prefix(MSG_PREFIX) {
        if let Some((id, text)) = rest.split_once(':') {
            if is_message_id(id) {
                return Inner::Text { id, text };
            }
        }
    } else if let Some(id) = plaintext.strip_prefix(ACK_PREFIX) {
        if is_message_id(id) {
            return Inner::Ack { id };
        }
    }
    Inner::Plain(plaintext)
}

pub(super) fn wrap(id: &str, text: &str) -> String {
    format!("{MSG_PREFIX}{id}:{text}")
}

pub(super) fn ack(id: &str) -> String {
    format!("{ACK_PREFIX}{id}")
}

/// True for payloads that the sender's own chat never shows: acknowledgements
/// (`NHACK1:<id>`) and clue keys.
pub(super) fn is_hidden(plaintext: &str) -> bool {
    use blackhawk_chat_frames::{frame_kind, FrameKind};
    match parse(plaintext) {
        Inner::Ack { .. } => true,
        Inner::Text { text, .. } => frame_kind(text) == Some(FrameKind::ClueKey),
        Inner::Plain(_) => false,
    }
}

pub(super) fn new_message_id() -> String {
    let mut bytes = [0u8; ID_HEX_LEN / 2];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 16 lowercase hex characters.
pub(super) fn is_message_id(id: &str) -> bool {
    id.len() == ID_HEX_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Envelope only texts to ratchet contacts; call frames keep their own expiry.
pub(super) fn wants_ack(message: &str, ratchet: bool) -> bool {
    ratchet && !is_call_frame(message)
}

/// `blackhawk_rtc::signaling::is_call_frame`; a test keeps the two in step.
fn is_call_frame(message: &str) -> bool {
    message
        .trim_start()
        .strip_prefix("NHCALL")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(version, _)| {
            !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
        })
}

/// How long to wait before resend number `attempt` (0 = the first resend).
/// Backs off from 30 s to an hour, then keeps trying hourly; `None` once a
/// week has passed, when the app should mark the message failed.
pub fn dm_retry_delay_secs(attempt: u32) -> Option<u64> {
    const STEPS: [u64; 7] = [30, 60, 120, 300, 600, 1800, 3600];
    const GIVE_UP_AFTER_SECS: u64 = 7 * 24 * 3600;
    let mut elapsed = 0u64;
    for n in 0..=attempt {
        let step = STEPS[(n as usize).min(STEPS.len() - 1)];
        elapsed += step;
        if elapsed > GIVE_UP_AFTER_SECS {
            return None;
        }
        if n == attempt {
            return Some(step);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trips_and_rejects_bad_ids() {
        let id = new_message_id();
        assert!(is_message_id(&id));
        assert_eq!(
            parse(&wrap(&id, "hi: there")),
            Inner::Text {
                id: &id,
                text: "hi: there"
            }
        );
        assert_eq!(parse(&ack(&id)), Inner::Ack { id: &id });
        assert!(is_hidden(&ack(&id)));
        assert!(is_hidden(&wrap(&id, "NHCLUE1:")));
        assert!(!is_hidden(&wrap(&id, "NHPAY1:")));
        assert!(!is_hidden(&wrap(&id, "hi")));
        assert!(!is_hidden("NHACK1:0123"));
        assert_eq!(parse("NHMSG1:XYZ:hi"), Inner::Plain("NHMSG1:XYZ:hi"));
        assert_eq!(parse("NHACK1:0123"), Inner::Plain("NHACK1:0123"));
        assert_eq!(parse("hello"), Inner::Plain("hello"));
    }

    #[test]
    fn call_frames_are_the_ones_of_blackhawk_rtc() {
        for message in [
            blackhawk_rtc::signaling::PREFIX,
            "NHCALL1:X|aabbccddeeff0011|1700000000|0|-|-",
            "NHCALL10:O",
            "NHCALL: later?",
            "NHCALLx:O",
            "hello",
        ] {
            assert_eq!(
                is_call_frame(message),
                blackhawk_rtc::signaling::is_call_frame(message),
                "{message}"
            );
        }
        // Desktop declines calls of older apps in their own version.
        assert!(!wants_ack(
            "NHCALL1:X|aabbccddeeff0011|1700000000|0|-|-",
            true
        ));
    }

    #[test]
    fn call_frames_and_plain_contacts_are_not_enveloped() {
        assert!(wants_ack("hello", true));
        assert!(!wants_ack("hello", false));
        assert!(!wants_ack(
            &format!("{}O...", blackhawk_rtc::signaling::PREFIX),
            true
        ));
    }

    #[test]
    fn retry_schedule_backs_off_then_gives_up_after_a_week() {
        assert_eq!(dm_retry_delay_secs(0), Some(30));
        assert_eq!(dm_retry_delay_secs(6), Some(3600));
        assert_eq!(dm_retry_delay_secs(50), Some(3600));
        assert_eq!(dm_retry_delay_secs(500), None);
        let total: u64 = (0..).map_while(dm_retry_delay_secs).sum();
        assert!(total <= 7 * 24 * 3600 && total > 6 * 24 * 3600);
    }
}
