//! Compact `NHCALL2:` call signaling carried inside a DarkIRC direct message.
//!
//! Every frame is `NHCALL2:<kind>|<call_id>|<unix_s>` plus what its kind needs:
//!
//! | Kind | Meaning | Further fields |
//! |---|---|---|
//! | `O` | offer | `video|ice_ufrag|ice_pwd|dtls_fp|sas_commitment` |
//! | `A` | answer | `video|ice_ufrag|ice_pwd|dtls_fp|sas_nonce` |
//! | `R` `H` `X` | ringing, hangup, reject | none |
//! | `C` | trickled ICE candidate | `r|s|h`, address, port |
//!
//! Frames stay well under the 512-byte privmsg cap.
//!
//! # Safety code
//!
//! The six digits both people read out are short, so whoever chooses its part
//! last could try values until the digits match. The offer therefore carries
//! only a hash of the caller's nonce, the answer carries the callee's nonce,
//! and the caller reveals its own over the encrypted call afterwards
//! ([`SasNonce::matches`]). A relay in the middle has to commit on both legs
//! before it learns either code, which leaves it one guess in a million.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use rand::RngExt;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Prefix for call-signaling payloads carried inside DarkIRC NHDR1 DMs.
pub const PREFIX: &str = "NHCALL2:";

const OFFER_TTL_S: u64 = 45;
const ANSWER_TTL_S: u64 = 30;
const CONTROL_TTL_S: u64 = 120;
const CLOCK_SKEW_S: u64 = 10;

/// What one side needs to know to set up media with the other.
#[derive(Clone, PartialEq, Eq)]
pub struct MediaParams {
    /// The caller offers video, or the callee takes the call with video.
    pub video: bool,
    pub ice_ufrag: String,
    pub ice_pwd: String,
    /// SHA-256 of the sender's DTLS certificate.
    pub dtls_fp: [u8; 32],
}

impl fmt::Debug for MediaParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaParams")
            .field("video", &self.video)
            .field("ice_ufrag", &self.ice_ufrag)
            .field("ice_pwd", &crate::turn_stream::REDACTED)
            .field("dtls_fp", &hex(&self.dtls_fp))
            .finish()
    }
}

/// ICE candidate category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceCandidateType {
    /// TURN relay candidate (privacy-preserving default).
    Relay,
    /// Server-reflexive candidate (the public address a NAT maps us to).
    ServerReflexive,
    /// Direct host interface address.
    Host,
}

/// A UDP address the sender can be reached at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IceCandidate {
    pub kind: IceCandidateType,
    pub addr: SocketAddr,
}

/// What a frame says, with the fields of its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallBody {
    Offer {
        media: MediaParams,
        commitment: [u8; 32],
    },
    Answer {
        media: MediaParams,
        nonce: SasNonce,
    },
    Ringing,
    Hangup,
    Reject,
    Candidate(IceCandidate),
}

/// One decoded `NHCALL2:` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFrame {
    /// 16 lowercase hex characters chosen by the caller.
    pub call_id: String,
    pub unix_s: u64,
    pub body: CallBody,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignalError {
    #[error("not an NHCALL2 frame")]
    NotCall,
    #[error("malformed NHCALL2 frame")]
    Malformed,
    #[error("call frame expired or clock-skewed")]
    Expired,
}

/// Whether `raw` is a call frame of any version (`NHCALL<n>:`), however old or broken.
/// Callers MUST NOT show those as chat: candidates hold IP addresses.
pub fn is_call_frame(raw: &str) -> bool {
    raw.trim_start()
        .strip_prefix("NHCALL")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(version, _)| {
            !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
        })
}

impl CallFrame {
    pub fn encode(&self) -> Result<String, SignalError> {
        if !valid_call_id(&self.call_id) {
            return Err(SignalError::Malformed);
        }
        let (kind, fields) = match &self.body {
            CallBody::Offer { media, commitment } => ('O', encode_media(media, commitment)?),
            CallBody::Answer { media, nonce } => ('A', encode_media(media, &nonce.0)?),
            CallBody::Ringing => ('R', String::new()),
            CallBody::Hangup => ('H', String::new()),
            CallBody::Reject => ('X', String::new()),
            CallBody::Candidate(c) if c.addr.port() == 0 => return Err(SignalError::Malformed),
            CallBody::Candidate(c) => {
                let kind = match c.kind {
                    IceCandidateType::Relay => 'r',
                    IceCandidateType::ServerReflexive => 's',
                    IceCandidateType::Host => 'h',
                };
                ('C', format!("|{kind}|{}|{}", c.addr.ip(), c.addr.port()))
            }
        };
        Ok(format!(
            "{PREFIX}{kind}|{}|{}{fields}",
            self.call_id, self.unix_s
        ))
    }

    /// Parse any call frame and check that it is still fresh at `now_unix_s`.
    pub fn decode(raw: &str, now_unix_s: u64) -> Result<Self, SignalError> {
        let rest = raw
            .trim()
            .strip_prefix(PREFIX)
            .ok_or(SignalError::NotCall)?;
        let parts: Vec<&str> = rest.split('|').collect();
        let [kind, call_id, unix_s, fields @ ..] = parts.as_slice() else {
            return Err(SignalError::Malformed);
        };
        if !valid_call_id(call_id) {
            return Err(SignalError::Malformed);
        }
        let (body, ttl_s) = match (*kind, fields) {
            ("O", [media @ .., commitment]) => (
                CallBody::Offer {
                    media: decode_media(media)?,
                    commitment: unhex(commitment)?,
                },
                OFFER_TTL_S,
            ),
            ("A", [media @ .., nonce]) => (
                CallBody::Answer {
                    media: decode_media(media)?,
                    nonce: SasNonce(unhex(nonce)?),
                },
                ANSWER_TTL_S,
            ),
            ("R", []) => (CallBody::Ringing, CONTROL_TTL_S),
            ("H", []) => (CallBody::Hangup, CONTROL_TTL_S),
            ("X", []) => (CallBody::Reject, CONTROL_TTL_S),
            ("C", [kind, ip, port]) => (
                CallBody::Candidate(decode_candidate(kind, ip, port)?),
                CONTROL_TTL_S,
            ),
            _ => return Err(SignalError::Malformed),
        };
        let unix_s = parse_decimal(unix_s)?;
        if unix_s > now_unix_s.saturating_add(CLOCK_SKEW_S)
            || now_unix_s.saturating_sub(unix_s) > ttl_s
        {
            return Err(SignalError::Expired);
        }
        Ok(Self {
            call_id: (*call_id).to_string(),
            unix_s,
            body,
        })
    }
}

fn encode_media(media: &MediaParams, sas: &[u8]) -> Result<String, SignalError> {
    if !valid_ufrag(&media.ice_ufrag) || !valid_ice_pwd(&media.ice_pwd) {
        return Err(SignalError::Malformed);
    }
    Ok(format!(
        "|{}|{}|{}|{}|{}",
        u8::from(media.video),
        media.ice_ufrag,
        media.ice_pwd,
        hex(&media.dtls_fp),
        hex(sas)
    ))
}

fn decode_media(fields: &[&str]) -> Result<MediaParams, SignalError> {
    let [video, ufrag, pwd, fp] = fields else {
        return Err(SignalError::Malformed);
    };
    let video = match *video {
        "0" => false,
        "1" => true,
        _ => return Err(SignalError::Malformed),
    };
    if !valid_ufrag(ufrag) || !valid_ice_pwd(pwd) {
        return Err(SignalError::Malformed);
    }
    Ok(MediaParams {
        video,
        ice_ufrag: (*ufrag).to_string(),
        ice_pwd: (*pwd).to_string(),
        dtls_fp: unhex(fp)?,
    })
}

fn decode_candidate(kind: &str, ip: &str, port: &str) -> Result<IceCandidate, SignalError> {
    let kind = match kind {
        "r" => IceCandidateType::Relay,
        "s" => IceCandidateType::ServerReflexive,
        "h" => IceCandidateType::Host,
        _ => return Err(SignalError::Malformed),
    };
    let ip: IpAddr = ip.parse().map_err(|_| SignalError::Malformed)?;
    let port = u16::try_from(parse_decimal(port)?).map_err(|_| SignalError::Malformed)?;
    if port == 0 {
        return Err(SignalError::Malformed);
    }
    Ok(IceCandidate {
        kind,
        addr: SocketAddr::new(ip, port),
    })
}

/// One side's random share of the safety code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SasNonce([u8; 16]);

impl fmt::Debug for SasNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SasNonce({})", crate::turn_stream::REDACTED)
    }
}

impl SasNonce {
    pub fn random() -> Self {
        Self(rand::rng().random())
    }

    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The hash an offer carries in place of the nonce.
    pub fn commitment(&self, call_id: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"nh-call-sas-commit-v2|");
        h.update(call_id.as_bytes());
        h.update(self.0);
        h.finalize().into()
    }

    /// True when this revealed nonce is the one the offer committed to.
    pub fn matches(&self, call_id: &str, commitment: &[u8; 32]) -> bool {
        self.commitment(call_id) == *commitment
    }
}

/// The caller's or the callee's part of the safety code.
#[derive(Debug, Clone, Copy)]
pub struct SasShare {
    pub dtls_fp: [u8; 32],
    pub nonce: SasNonce,
}

/// The six digits (`"123 456"`) both people compare. They match only when both
/// phones saw the same call ID, certificates and nonces.
pub fn derive_call_sas(call_id: &str, caller: &SasShare, callee: &SasShare) -> String {
    let mut h = Sha256::new();
    h.update(b"nh-call-sas-v2|");
    h.update(call_id.as_bytes());
    for side in [caller, callee] {
        h.update(side.dtls_fp);
        h.update(side.nonce.0);
    }
    let digest = h.finalize();
    let code = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03} {:03}", code / 1_000, code % 1_000)
}

/// Digits only: `str::parse` alone would also take a leading `+`.
fn parse_decimal(raw: &str) -> Result<u64, SignalError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SignalError::Malformed);
    }
    raw.parse().map_err(|_| SignalError::Malformed)
}

fn valid_call_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(is_lower_hex)
}

fn valid_ufrag(s: &str) -> bool {
    (4..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_ice_pwd(s: &str) -> bool {
    (22..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex<const N: usize>(raw: &str) -> Result<[u8; N], SignalError> {
    if raw.len() != N * 2 || !raw.bytes().all(is_lower_hex) {
        return Err(SignalError::Malformed);
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(|_| SignalError::Malformed)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_010;
    const ID: &str = "aabbccddeeff0011";
    const FP: &str = "abababababababababababababababababababababababababababababababab";
    const COMMIT: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const NONCE: &str = "000102030405060708090a0b0c0d0e0f";
    const PWD: &str = "PwdToken1234567890abcd";

    fn media(video: bool) -> MediaParams {
        MediaParams {
            video,
            ice_ufrag: "Ab12cd34".into(),
            ice_pwd: PWD.into(),
            dtls_fp: [0xab; 32],
        }
    }

    fn frame(body: CallBody) -> CallFrame {
        CallFrame {
            call_id: ID.into(),
            unix_s: 1_700_000_000,
            body,
        }
    }

    fn candidate(kind: IceCandidateType, addr: &str) -> CallBody {
        CallBody::Candidate(IceCandidate {
            kind,
            addr: addr.parse().unwrap(),
        })
    }

    /// The exact wire strings the Android and iOS tests check too.
    fn goldens() -> Vec<(CallFrame, String)> {
        let nonce = SasNonce(unhex(NONCE).unwrap());
        vec![
            (
                frame(CallBody::Offer {
                    media: media(true),
                    commitment: [0xcd; 32],
                }),
                format!("NHCALL2:O|{ID}|1700000000|1|Ab12cd34|{PWD}|{FP}|{COMMIT}"),
            ),
            (
                frame(CallBody::Answer {
                    media: media(false),
                    nonce,
                }),
                format!("NHCALL2:A|{ID}|1700000000|0|Ab12cd34|{PWD}|{FP}|{NONCE}"),
            ),
            (
                frame(CallBody::Ringing),
                format!("NHCALL2:R|{ID}|1700000000"),
            ),
            (
                frame(CallBody::Hangup),
                format!("NHCALL2:H|{ID}|1700000000"),
            ),
            (
                frame(CallBody::Reject),
                format!("NHCALL2:X|{ID}|1700000000"),
            ),
            (
                frame(candidate(IceCandidateType::Relay, "203.0.113.10:3478")),
                format!("NHCALL2:C|{ID}|1700000000|r|203.0.113.10|3478"),
            ),
            (
                frame(candidate(
                    IceCandidateType::ServerReflexive,
                    "[2001:db8::1]:443",
                )),
                format!("NHCALL2:C|{ID}|1700000000|s|2001:db8::1|443"),
            ),
            (
                frame(candidate(IceCandidateType::Host, "192.168.1.20:50000")),
                format!("NHCALL2:C|{ID}|1700000000|h|192.168.1.20|50000"),
            ),
        ]
    }

    #[test]
    fn frames_of_every_version_are_kept_out_of_chat() {
        for frame in [
            "NHCALL2:",
            " NHCALL2:H|x",
            "NHCALL1:C|0011|1|r|u|203.0.113.10|9",
            "NHCALL10:O",
        ] {
            assert!(is_call_frame(frame), "{frame}");
        }
        for chat in ["", "NHCALL", "NHCALL: later?", "NHCALLx:O", "see NHCALL2:O"] {
            assert!(!is_call_frame(chat), "{chat}");
        }
    }

    #[test]
    fn golden_frames_roundtrip() {
        for (frame, wire) in goldens() {
            assert_eq!(frame.encode().as_deref(), Ok(wire.as_str()));
            assert!(wire.len() < 512, "{} bytes: {wire}", wire.len());
            assert!(is_call_frame(&wire));
            assert_eq!(CallFrame::decode(&wire, NOW), Ok(frame));
        }
    }

    #[test]
    fn stale_and_future_frames_are_rejected() {
        let at = 1_700_000_000;
        for (frame, wire) in goldens() {
            let ttl = match frame.body {
                CallBody::Offer { .. } => 45,
                CallBody::Answer { .. } => 30,
                _ => 120,
            };
            assert!(CallFrame::decode(&wire, at + ttl).is_ok(), "{wire}");
            assert_eq!(
                CallFrame::decode(&wire, at + ttl + 1),
                Err(SignalError::Expired),
                "{wire}"
            );
            assert!(CallFrame::decode(&wire, at - 10).is_ok(), "{wire}");
            assert_eq!(
                CallFrame::decode(&wire, at - 11),
                Err(SignalError::Expired),
                "{wire}"
            );
        }
    }

    /// `wire` with its `|`-separated field `index` replaced.
    fn with_field(wire: &str, index: usize, value: &str) -> String {
        let rest = wire.strip_prefix(PREFIX).unwrap();
        let mut parts: Vec<&str> = rest.split('|').collect();
        parts[index] = value;
        format!("{PREFIX}{}", parts.join("|"))
    }

    fn assert_malformed(wire: &str) {
        assert_eq!(
            CallFrame::decode(wire, NOW),
            Err(SignalError::Malformed),
            "{wire}"
        );
    }

    #[test]
    fn malformed_headers_are_rejected() {
        for wire in ["", "hello", "NHCALL1:R|x", "nhcall2:R|x"] {
            assert_eq!(CallFrame::decode(wire, NOW), Err(SignalError::NotCall));
        }
        assert_malformed(PREFIX);
        for (_, wire) in goldens() {
            for kind in ["", "Z", "OO", "o"] {
                assert_malformed(&with_field(&wire, 0, kind));
            }
            for id in [
                "",
                "aabbccddeeff001",
                "aabbccddeeff00112",
                "AABBCCDDEEFF0011",
                "aabbccddeeff001g",
                "aabbccddeeff00 1",
            ] {
                assert_malformed(&with_field(&wire, 1, id));
            }
            for time in ["", "-1", "+1700000000", "17e8", "99999999999999999999999"] {
                assert_malformed(&with_field(&wire, 2, time));
            }
            assert_malformed(&format!("{wire}|extra"));
            let (short, _) = wire.rsplit_once('|').unwrap();
            assert_malformed(short);
        }
    }

    #[test]
    fn malformed_offer_and_answer_fields_are_rejected() {
        let upper_fp = FP.to_uppercase();
        for (_, wire) in &goldens()[..2] {
            for (field, values) in [
                (3, vec!["", "2", "true", "01"]),
                (4, vec!["", "abc", "abcdefghijklmnopq", "Ab12cd3!", "-"]),
                (
                    5,
                    vec!["", "PwdToken1234567890abc", "PwdToken1234567890abc-"],
                ),
                (6, vec!["", "-", &FP[..63], upper_fp.as_str()]),
                (7, vec!["", "-", "zz", &NONCE[..31]]),
            ] {
                for value in values {
                    assert_malformed(&with_field(wire, field, value));
                }
            }
        }
        // A nonce does not pass for a commitment, nor the other way round.
        let wires = goldens();
        assert_malformed(&with_field(&wires[0].1, 7, NONCE));
        assert_malformed(&with_field(&wires[1].1, 7, COMMIT));
    }

    #[test]
    fn malformed_candidate_fields_are_rejected() {
        let wire = &goldens()[5].1;
        for (field, values) in [
            (3, vec!["", "x", "R", "rr"]),
            (
                4,
                vec!["", "turn.example.org", "203.0.113.256", "[2001:db8::1]"],
            ),
            (5, vec!["", "0", "65536", "-1", "+3478", "3478a"]),
        ] {
            for value in values {
                assert_malformed(&with_field(wire, field, value));
            }
        }
    }

    #[test]
    fn encode_refuses_malformed_fields() {
        let mut bad_id = frame(CallBody::Ringing);
        bad_id.call_id = "AABBCCDDEEFF0011".into();
        assert_eq!(bad_id.encode(), Err(SignalError::Malformed));
        assert_eq!(
            frame(candidate(IceCandidateType::Relay, "203.0.113.10:0")).encode(),
            Err(SignalError::Malformed)
        );
        for (ufrag, pwd) in [("a|b|c|d", PWD), ("Ab12cd34", "short|pwd")] {
            let offer = frame(CallBody::Offer {
                media: MediaParams {
                    ice_ufrag: ufrag.into(),
                    ice_pwd: pwd.into(),
                    ..media(false)
                },
                commitment: [1; 32],
            });
            assert_eq!(offer.encode(), Err(SignalError::Malformed));
        }
    }

    #[test]
    fn debug_output_hides_the_ice_password_and_nonce() {
        let shown = format!("{:?}", goldens());
        let (frames, _) = shown.split_once("NHCALL2").unwrap();
        assert!(!frames.contains(PWD));
        let nonce = format!("{:?}", SasNonce(unhex(NONCE).unwrap()));
        assert!(!nonce.contains("0001"));
    }

    #[test]
    fn commitment_binds_the_nonce_and_the_call() {
        let nonce = SasNonce(unhex(NONCE).unwrap());
        let commitment = nonce.commitment(ID);
        assert!(nonce.matches(ID, &commitment));
        assert!(!nonce.matches("aabbccddeeff0012", &commitment));
        assert!(!SasNonce::random().matches(ID, &commitment));
        assert_ne!(SasNonce::random(), SasNonce::random());
    }

    #[test]
    fn sas_covers_every_input() {
        let share = |fp: u8, nonce: u8| SasShare {
            dtls_fp: [fp; 32],
            nonce: SasNonce([nonce; 16]),
        };
        let sas = derive_call_sas(ID, &share(1, 2), &share(3, 4));
        assert_eq!(sas.len(), 7);
        assert_eq!(&sas[3..4], " ");
        for other in [
            derive_call_sas("aabbccddeeff0012", &share(1, 2), &share(3, 4)),
            derive_call_sas(ID, &share(9, 2), &share(3, 4)),
            derive_call_sas(ID, &share(1, 9), &share(3, 4)),
            derive_call_sas(ID, &share(1, 2), &share(9, 4)),
            derive_call_sas(ID, &share(1, 2), &share(3, 9)),
            derive_call_sas(ID, &share(3, 4), &share(1, 2)),
        ] {
            assert_ne!(sas, other);
        }
    }
}
