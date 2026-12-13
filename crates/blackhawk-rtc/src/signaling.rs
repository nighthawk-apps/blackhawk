//! Compact `NHCALL1:` call signaling carried inside a DarkIRC direct message.
//!
//! Frames stay well under the 512-byte privmsg cap (`O`/`A`/`R`/`H`/`X` call
//! setup frames and `C` ICE trickle candidate frames).

use std::net::IpAddr;

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Prefix for call-signaling payloads carried inside DarkIRC NHDR1 DMs.
pub const PREFIX: &str = "NHCALL1:";

const OFFER_TTL_S: u64 = 45;
const ANSWER_TTL_S: u64 = 30;
const CONTROL_TTL_S: u64 = 120;
pub(crate) const CANDIDATE_TTL_S: u64 = 120;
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

/// ICE candidate category for trickle signaling (`NHCALL1:C|...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceCandidateType {
    /// TURN relay candidate (privacy-preserving default).
    Relay,
    /// Server-reflexive candidate (NAT-mapped public IP).
    ServerReflexive,
    /// Direct host interface address.
    Host,
}

impl IceCandidateType {
    fn wire(self) -> char {
        match self {
            Self::Relay => 'r',
            Self::ServerReflexive => 's',
            Self::Host => 'h',
        }
    }

    fn parse(ch: char) -> Option<Self> {
        match ch {
            'r' => Some(Self::Relay),
            's' => Some(Self::ServerReflexive),
            'h' => Some(Self::Host),
            _ => None,
        }
    }
}

/// Transport protocol for an ICE candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceTransport {
    Udp,
    Tcp,
}

impl IceTransport {
    fn wire(self) -> char {
        match self {
            Self::Udp => 'u',
            Self::Tcp => 't',
        }
    }

    fn parse(ch: char) -> Option<Self> {
        match ch {
            'u' => Some(Self::Udp),
            't' => Some(Self::Tcp),
            _ => None,
        }
    }
}

/// Compact ICE trickle candidate frame carried over DarkIRC DM (`NHCALL1:C|...`).
///
/// Format: `NHCALL1:C|<call_id>|<unix_s>|<r|s|h>|<u|t>|<ip>|<port>|<ufrag_or_->|<pwd_or_->`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCandidateFrame {
    pub call_id: String,
    pub unix_s: u64,
    pub candidate_type: IceCandidateType,
    pub transport: IceTransport,
    pub address: IpAddr,
    pub port: u16,
    pub ice_ufrag: String,
    pub ice_pwd: String,
}

/// Decoded `NHCALL1:` signal (either call lifecycle frame or ICE trickle candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallSignal {
    Frame(CallFrame),
    Candidate(IceCandidateFrame),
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

/// Returns true if `raw` begins with the `NHCALL1:` prefix (regardless of expiry or validity).
/// Callers MUST drop all `NHCALL1:` lines before rendering chat bubbles or history.
pub fn is_call_frame(raw: &str) -> bool {
    raw.trim().starts_with(PREFIX)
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

impl IceCandidateFrame {
    pub fn encode(&self) -> Result<String, SignalError> {
        if !valid_call_id(&self.call_id) || self.port == 0 {
            return Err(SignalError::Malformed);
        }
        if !self.ice_ufrag.is_empty() && !valid_ufrag(&self.ice_ufrag) {
            return Err(SignalError::Malformed);
        }
        if !self.ice_pwd.is_empty() && !valid_ice_pwd(&self.ice_pwd) {
            return Err(SignalError::Malformed);
        }
        let ufrag = if self.ice_ufrag.is_empty() {
            "-"
        } else {
            self.ice_ufrag.as_str()
        };
        let pwd = if self.ice_pwd.is_empty() {
            "-"
        } else {
            self.ice_pwd.as_str()
        };
        Ok(format!(
            "{PREFIX}C|{}|{}|{}|{}|{}|{}|{ufrag}|{pwd}",
            self.call_id,
            self.unix_s,
            self.candidate_type.wire(),
            self.transport.wire(),
            self.address,
            self.port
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
    check_freshness(unix_s, now_unix_s, kind.ttl())?;
    Ok(CallFrame {
        kind,
        call_id: parts[1].to_string(),
        unix_s,
        video,
        ice_ufrag,
        dtls_fp_hex,
    })
}

pub fn decode_candidate(raw: &str, now_unix_s: u64) -> Result<IceCandidateFrame, SignalError> {
    let rest = raw
        .trim()
        .strip_prefix(PREFIX)
        .ok_or(SignalError::NotCall)?;
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 9 || parts[0] != "C" {
        return Err(SignalError::Malformed);
    }
    if !valid_call_id(parts[1]) {
        return Err(SignalError::Malformed);
    }
    let unix_s: u64 = parts[2].parse().map_err(|_| SignalError::Malformed)?;
    if parts[3].len() != 1 || parts[4].len() != 1 {
        return Err(SignalError::Malformed);
    }
    let candidate_type =
        IceCandidateType::parse(parts[3].chars().next().unwrap()).ok_or(SignalError::Malformed)?;
    let transport =
        IceTransport::parse(parts[4].chars().next().unwrap()).ok_or(SignalError::Malformed)?;
    let address: IpAddr = parts[5].parse().map_err(|_| SignalError::Malformed)?;
    let port: u16 = parts[6].parse().map_err(|_| SignalError::Malformed)?;
    if port == 0 {
        return Err(SignalError::Malformed);
    }
    let ice_ufrag = if parts[7] == "-" {
        String::new()
    } else if valid_ufrag(parts[7]) {
        parts[7].to_string()
    } else {
        return Err(SignalError::Malformed);
    };
    let ice_pwd = if parts[8] == "-" {
        String::new()
    } else if valid_ice_pwd(parts[8]) {
        parts[8].to_string()
    } else {
        return Err(SignalError::Malformed);
    };
    check_freshness(unix_s, now_unix_s, CANDIDATE_TTL_S)?;
    Ok(IceCandidateFrame {
        call_id: parts[1].to_string(),
        unix_s,
        candidate_type,
        transport,
        address,
        port,
        ice_ufrag,
        ice_pwd,
    })
}

/// Decode either a call lifecycle frame (`O`/`A`/`R`/`H`/`X`) or an ICE candidate frame (`C`).
pub fn decode_any(raw: &str, now_unix_s: u64) -> Result<CallSignal, SignalError> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix(PREFIX).ok_or(SignalError::NotCall)?;
    if rest.starts_with("C|") {
        decode_candidate(trimmed, now_unix_s).map(CallSignal::Candidate)
    } else {
        decode(trimmed, now_unix_s).map(CallSignal::Frame)
    }
}

/// Derive a symmetric 6-digit Short Authentication String (`"123 456"`) bound to
/// `call_id` and both peers' SHA-256 DTLS certificate fingerprints.
///
/// Returns `None` if either fingerprint is missing, invalid, or an all-zero placeholder.
pub fn derive_call_sas(call_id: &str, fp_a: &str, fp_b: &str) -> Option<String> {
    if !valid_call_id(call_id) || !valid_fp(fp_a) || !valid_fp(fp_b) {
        return None;
    }
    if is_zero_placeholder_fp(fp_a) || is_zero_placeholder_fp(fp_b) {
        return None;
    }
    let (first, second) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"nh-call-sas-v1|");
    hasher.update(call_id.as_bytes());
    hasher.update(b"|");
    hasher.update(first.as_bytes());
    hasher.update(b"|");
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();
    let code = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    Some(format!("{:03} {:03}", code / 1_000, code % 1_000))
}

fn check_freshness(unix_s: u64, now_unix_s: u64, ttl_s: u64) -> Result<(), SignalError> {
    if unix_s > now_unix_s.saturating_add(CLOCK_SKEW_S) {
        return Err(SignalError::Expired);
    }
    if now_unix_s.saturating_sub(unix_s) > ttl_s {
        return Err(SignalError::Expired);
    }
    Ok(())
}

pub(crate) fn valid_call_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) fn valid_ufrag(s: &str) -> bool {
    (4..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(crate) fn valid_fp(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_ice_pwd(s: &str) -> bool {
    (16..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_zero_placeholder_fp(fp: &str) -> bool {
    fp.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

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
        assert_eq!(decode(&wire, 1_700_000_100), Err(SignalError::Expired));
    }

    #[test]
    fn future_clock_skew_rejected() {
        let wire = sample().encode().unwrap();
        assert_eq!(decode(&wire, 1_699_999_980), Err(SignalError::Expired));
        assert!(decode(&wire, 1_699_999_990).is_ok());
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

    #[test]
    fn golden_ice_candidate_roundtrip_and_ipv6() {
        let cand = IceCandidateFrame {
            call_id: "aabbccddeeff0011".into(),
            unix_s: 1_700_000_000,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port: 3478,
            ice_ufrag: "Ab12cd34".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        };
        let wire = cand.encode().unwrap();
        assert_eq!(
            wire,
            "NHCALL1:C|aabbccddeeff0011|1700000000|r|u|203.0.113.10|3478|Ab12cd34|PwdToken1234567890abcd"
        );
        assert!(wire.len() < 512);
        assert_eq!(decode_candidate(&wire, 1_700_000_010), Ok(cand.clone()));
        assert_eq!(
            decode_any(&wire, 1_700_000_010),
            Ok(CallSignal::Candidate(cand))
        );
        assert_eq!(
            decode_candidate(&wire, 1_700_000_200),
            Err(SignalError::Expired)
        );

        let v6 = IceCandidateFrame {
            call_id: "aabbccddeeff0011".into(),
            unix_s: 1_700_000_000,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Tcp,
            address: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            port: 443,
            ice_ufrag: "Ab12cd34".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        };
        let v6_wire = v6.encode().unwrap();
        assert!(v6_wire.len() < 512);
        assert_eq!(decode_candidate(&v6_wire, 1_700_000_005), Ok(v6));
    }

    const NOW: u64 = 1_700_000_010;
    const FP: &str = "abababababababababababababababababababababababababababababababab";

    fn offer_with(field: usize, value: &str) -> String {
        let mut parts = ["O", "aabbccddeeff0011", "1700000000", "1", "Ab12cd34", FP];
        parts[field] = value;
        format!("{PREFIX}{}", parts.join("|"))
    }

    fn candidate_with(field: usize, value: &str) -> String {
        let mut parts = vec![
            "C",
            "aabbccddeeff0011",
            "1700000000",
            "r",
            "u",
            "203.0.113.10",
            "3478",
            "Ab12cd34",
            "PwdToken1234567890abcd",
        ];
        parts[field] = value;
        format!("{PREFIX}{}", parts.join("|"))
    }

    #[test]
    fn malformed_call_frames_are_rejected() {
        assert!(decode(&offer_with(0, "O"), NOW).is_ok());
        assert_eq!(decode("", NOW), Err(SignalError::NotCall));
        assert_eq!(decode("NHCALL2:O|x", NOW), Err(SignalError::NotCall));
        assert_eq!(decode("nhcall1:O|x", NOW), Err(SignalError::NotCall));
        assert_eq!(decode(PREFIX, NOW), Err(SignalError::Malformed));

        let bad_fields: &[(usize, &str)] = &[
            // kind
            (0, ""),
            (0, "Z"),
            (0, "OO"),
            (0, "o"),
            (0, "C"),
            // call id: 16 lowercase hex only
            (1, ""),
            (1, "aabbccddeeff001"),
            (1, "aabbccddeeff00112"),
            (1, "AABBCCDDEEFF0011"),
            (1, "aabbccddeeff001g"),
            (1, "aabbccddeeff00 1"),
            // timestamp
            (2, ""),
            (2, "-1"),
            (2, "17e8"),
            (2, "99999999999999999999999"),
            (2, " 1700000000"),
            // video flag
            (3, ""),
            (3, "2"),
            (3, "true"),
            (3, "01"),
            // ICE ufrag: 4..=16 alphanumerics, or "-"
            (4, ""),
            (4, "abc"),
            (4, "abcdefghijklmnopq"),
            (4, "Ab12cd3!"),
            (4, "Ab12 cd34"),
            (4, "--"),
            // DTLS fingerprint: 64 lowercase hex, or "-"
            (5, ""),
            (5, &FP[..63]),
            (
                5,
                "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
            ),
            (
                5,
                "zbababababababababababababababababababababababababababababababab",
            ),
        ];
        for &(field, value) in bad_fields {
            let wire = offer_with(field, value);
            assert_eq!(
                decode(&wire, NOW),
                Err(SignalError::Malformed),
                "field {field} = {value:?} must be rejected: {wire}"
            );
        }

        // Too few / too many fields, and a smuggled extra field.
        let ok = offer_with(0, "O");
        let (short, _) = ok.rsplit_once('|').unwrap();
        assert_eq!(decode(short, NOW), Err(SignalError::Malformed));
        assert_eq!(
            decode(&format!("{ok}|extra"), NOW),
            Err(SignalError::Malformed)
        );
        assert_eq!(
            decode(&ok.replace('|', ";"), NOW),
            Err(SignalError::Malformed)
        );
    }

    #[test]
    fn malformed_candidate_frames_are_rejected() {
        assert!(decode_candidate(&candidate_with(0, "C"), NOW).is_ok());
        let bad_fields: &[(usize, &str)] = &[
            (0, "O"),
            (0, "CC"),
            (1, "AABBCCDDEEFF0011"),
            (1, "short"),
            (2, "x"),
            (2, ""),
            // candidate type
            (3, ""),
            (3, "x"),
            (3, "R"),
            (3, "rr"),
            // transport
            (4, ""),
            (4, "q"),
            (4, "U"),
            (4, "ut"),
            // address
            (5, ""),
            (5, "turn.example.org"),
            (5, "203.0.113"),
            (5, "203.0.113.256"),
            (5, "[2001:db8::1]"),
            // port: 1..=65535
            (6, ""),
            (6, "0"),
            (6, "65536"),
            (6, "-1"),
            (6, "3478a"),
            // ufrag
            (7, "abc"),
            (7, "Ab12cd3!"),
            // ICE password: 16..=64 of [A-Za-z0-9+/], or "-"
            (8, ""),
            (8, "PwdToken12345"),
            (8, "PwdToken1234567890abc-"),
            (8, "PwdToken1234567890abc="),
            (8, &"a".repeat(65)),
        ];
        for &(field, value) in bad_fields {
            let wire = candidate_with(field, value);
            assert_eq!(
                decode_candidate(&wire, NOW),
                Err(SignalError::Malformed),
                "field {field} = {value:?} must be rejected: {wire}"
            );
            if field != 0 {
                assert_eq!(
                    decode_any(&wire, NOW),
                    Err(SignalError::Malformed),
                    "{wire}"
                );
            }
        }
        let ok = candidate_with(0, "C");
        assert_eq!(
            decode_candidate(&format!("{ok}|extra"), NOW),
            Err(SignalError::Malformed)
        );
        let (short, _) = ok.rsplit_once('|').unwrap();
        assert_eq!(decode_candidate(short, NOW), Err(SignalError::Malformed));
        // A candidate wire is not a call frame, and vice versa.
        assert_eq!(decode(&ok, NOW), Err(SignalError::Malformed));
        assert_eq!(
            decode_candidate(&offer_with(0, "O"), NOW),
            Err(SignalError::Malformed)
        );
    }

    #[test]
    fn encode_refuses_malformed_fields() {
        let mut frame = sample();
        frame.call_id = "AABBCCDDEEFF0011".into();
        assert_eq!(frame.encode(), Err(SignalError::Malformed));
        let mut frame = sample();
        frame.ice_ufrag = "a|b|c|d".into();
        assert_eq!(frame.encode(), Err(SignalError::Malformed));
        let mut frame = sample();
        frame.dtls_fp_hex = "ab".repeat(31);
        assert_eq!(frame.encode(), Err(SignalError::Malformed));

        let cand = IceCandidateFrame {
            call_id: "aabbccddeeff0011".into(),
            unix_s: 1_700_000_000,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port: 3478,
            ice_ufrag: "Ab12cd34".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        };
        assert!(cand.encode().is_ok());
        let zero_port = IceCandidateFrame {
            port: 0,
            ..cand.clone()
        };
        assert_eq!(zero_port.encode(), Err(SignalError::Malformed));
        let bad_pwd = IceCandidateFrame {
            ice_pwd: "short|pwd".into(),
            ..cand.clone()
        };
        assert_eq!(bad_pwd.encode(), Err(SignalError::Malformed));
        let bad_ufrag = IceCandidateFrame {
            ice_ufrag: "x".into(),
            ..cand
        };
        assert_eq!(bad_ufrag.encode(), Err(SignalError::Malformed));
    }

    #[test]
    fn sas_rejects_malformed_inputs() {
        let fp_b = "cd".repeat(32);
        assert!(derive_call_sas("AABBCCDDEEFF0011", FP, &fp_b).is_none());
        assert!(derive_call_sas("aabbccddeeff001", FP, &fp_b).is_none());
        assert!(derive_call_sas("aabbccddeeff0011", &FP[..62], &fp_b).is_none());
        assert!(derive_call_sas("aabbccddeeff0011", FP, &fp_b.to_uppercase()).is_none());
        assert!(derive_call_sas("aabbccddeeff0011", "", "").is_none());
        assert!(derive_call_sas("aabbccddeeff0011", FP, &fp_b).is_some());
    }

    #[test]
    fn sas_is_symmetric_and_rejects_zero_placeholder() {
        let fp_a = "ab".repeat(32);
        let fp_b = "cd".repeat(32);
        let sas_ab = derive_call_sas("aabbccddeeff0011", &fp_a, &fp_b).unwrap();
        let sas_ba = derive_call_sas("aabbccddeeff0011", &fp_b, &fp_a).unwrap();
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.len(), 7);
        assert_eq!(&sas_ab[3..4], " ");
        assert!(derive_call_sas("aabbccddeeff0011", &"00".repeat(32), &fp_b).is_none());
    }
}
