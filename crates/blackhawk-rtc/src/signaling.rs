//! Compact `NHCALL1:` call signaling carried inside a DarkIRC direct message.
//!
//! Frames stay well under the 512-byte privmsg cap. Media (DTLS-SRTP) is not
//! in this module; peers still use these frames to agree on a call.

use thiserror::Error;

pub const PREFIX: &str = "NHCALL1:";

const OFFER_TTL_S: u64 = 45;
const ANSWER_TTL_S: u64 = 30;
const CONTROL_TTL_S: u64 = 120;
const CLOCK_SKEW_S: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Offer,
    Answer,
    Ringing,
    Hangup,
    Reject,
}

impl CallKind {
    fn wire(self) -> char {
        match self {
            Self::Offer => 'O',
            Self::Answer => 'A',
            Self::Ringing => 'R',
            Self::Hangup => 'H',
            Self::Reject => 'X',
        }
    }

    fn parse(ch: char) -> Option<Self> {
        match ch {
            'O' => Some(Self::Offer),
            'A' => Some(Self::Answer),
            'R' => Some(Self::Ringing),
            'H' => Some(Self::Hangup),
            'X' => Some(Self::Reject),
            _ => None,
        }
    }

    fn ttl(self) -> u64 {
        match self {
            Self::Offer => OFFER_TTL_S,
            Self::Answer => ANSWER_TTL_S,
            Self::Ringing | Self::Hangup | Self::Reject => CONTROL_TTL_S,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFrame {
    pub kind: CallKind,
    pub call_id: String,
    pub unix_s: u64,
    pub video: bool,
    pub ice_ufrag: String,
    pub dtls_fp_hex: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignalError {
    #[error("not an NHCALL1 frame")]
    NotCall,
    #[error("malformed NHCALL1 frame")]
    Malformed,
    #[error("call frame expired or clock-skewed")]
    Expired,
}

impl CallFrame {
    pub fn encode(&self) -> Result<String, SignalError> {
        if !valid_call_id(&self.call_id) {
            return Err(SignalError::Malformed);
        }
        if !self.ice_ufrag.is_empty() && !valid_ufrag(&self.ice_ufrag) {
            return Err(SignalError::Malformed);
        }
        if !self.dtls_fp_hex.is_empty() && !valid_fp(&self.dtls_fp_hex) {
            return Err(SignalError::Malformed);
        }
        let video = if self.video { '1' } else { '0' };
        let ufrag = if self.ice_ufrag.is_empty() {
            "-"
        } else {
            self.ice_ufrag.as_str()
        };
        let fp = if self.dtls_fp_hex.is_empty() {
            "-"
        } else {
            self.dtls_fp_hex.as_str()
        };
        Ok(format!(
            "{PREFIX}{}|{}|{}|{video}|{ufrag}|{fp}",
            self.kind.wire(),
            self.call_id,
            self.unix_s
        ))
    }
}

pub fn decode(raw: &str, now_unix_s: u64) -> Result<CallFrame, SignalError> {
    let rest = raw
        .trim()
        .strip_prefix(PREFIX)
        .ok_or(SignalError::NotCall)?;
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 6 || parts[0].len() != 1 {
        return Err(SignalError::Malformed);
    }
    let kind = CallKind::parse(parts[0].chars().next().unwrap()).ok_or(SignalError::Malformed)?;
    if !valid_call_id(parts[1]) {
        return Err(SignalError::Malformed);
    }
    let unix_s: u64 = parts[2].parse().map_err(|_| SignalError::Malformed)?;
    let video = match parts[3] {
        "0" => false,
        "1" => true,
        _ => return Err(SignalError::Malformed),
    };
    let ice_ufrag = if parts[4] == "-" {
        String::new()
    } else if valid_ufrag(parts[4]) {
        parts[4].to_string()
    } else {
        return Err(SignalError::Malformed);
    };
    let dtls_fp_hex = if parts[5] == "-" {
        String::new()
    } else if valid_fp(parts[5]) {
        parts[5].to_string()
    } else {
        return Err(SignalError::Malformed);
    };
    if unix_s > now_unix_s.saturating_add(CLOCK_SKEW_S) {
        return Err(SignalError::Expired);
    }
    if now_unix_s.saturating_sub(unix_s) > kind.ttl() {
        return Err(SignalError::Expired);
    }
    Ok(CallFrame {
        kind,
        call_id: parts[1].to_string(),
        unix_s,
        video,
        ice_ufrag,
        dtls_fp_hex,
    })
}

fn valid_call_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_ufrag(s: &str) -> bool {
    (4..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_fp(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CallFrame {
        CallFrame {
            kind: CallKind::Offer,
            call_id: "aabbccddeeff0011".into(),
            unix_s: 1_700_000_000,
            video: true,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "ab".repeat(32),
        }
    }

    #[test]
    fn golden_offer_roundtrip() {
        let frame = sample();
        let wire = frame.encode().unwrap();
        assert_eq!(
            wire,
            "NHCALL1:O|aabbccddeeff0011|1700000000|1|Ab12cd34|abababababababababababababababababababababababababababababababab"
        );
        assert!(wire.len() < 512);
        let back = decode(&wire, 1_700_000_010).unwrap();
        assert_eq!(back, frame);
    }

    #[test]
    fn offer_expires() {
        let wire = sample().encode().unwrap();
        assert_eq!(
            decode(&wire, 1_700_000_100),
            Err(SignalError::Expired)
        );
    }

    #[test]
    fn hangup_allows_empty_media_fields() {
        let frame = CallFrame {
            kind: CallKind::Hangup,
            call_id: "aabbccddeeff0011".into(),
            unix_s: 1_700_000_000,
            video: false,
            ice_ufrag: String::new(),
            dtls_fp_hex: String::new(),
        };
        let wire = frame.encode().unwrap();
        assert_eq!(wire, "NHCALL1:H|aabbccddeeff0011|1700000000|0|-|-");
        assert_eq!(decode(&wire, 1_700_000_050).unwrap().kind, CallKind::Hangup);
    }
}
