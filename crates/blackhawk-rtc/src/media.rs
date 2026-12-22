//! Media types shared with the apps, in-call control messages, and TURN credentials.
//!
//! Video is encoded and decoded by the phone (`MediaCodec` on Android,
//! `VideoToolbox` on iOS). Audio is 48 kHz mono PCM in 20 ms frames, coded to
//! Opus here.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::signaling::SasNonce;

/// Default PCM sample rate for Nighthawk voice calls (Opus native rate).
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;

/// Samples per 20 ms frame at 48 kHz mono.
pub const AUDIO_FRAME_SAMPLES_20MS: usize = 960;

/// What each side repeats to the other over the encrypted call: mute, camera,
/// goodbye. Repeating the whole state makes a lost packet harmless without
/// acknowledgements, and the news arrives in one network round trip where a
/// DarkIRC message takes seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallBeacon {
    /// Counts changes. A beacon overtaken by a newer one is ignored.
    pub(crate) revision: u32,
    pub(crate) muted: bool,
    pub(crate) camera_on: bool,
    pub(crate) ended: bool,
    /// The caller reveals the nonce its offer committed to.
    pub(crate) nonce: Option<SasNonce>,
}

impl CallBeacon {
    const MAGIC: [u8; 4] = *b"NHC2";
    pub(crate) const LEN: usize = 28;

    /// `NHC2 | revision (4, BE) | flags (1) | 0 0 0 | nonce (16)`
    pub(crate) fn encode(&self) -> [u8; Self::LEN] {
        let flags = u8::from(self.muted)
            | u8::from(self.camera_on) << 1
            | u8::from(self.ended) << 2
            | u8::from(self.nonce.is_some()) << 3;
        let mut out = [0u8; Self::LEN];
        out[..4].copy_from_slice(&Self::MAGIC);
        out[4..8].copy_from_slice(&self.revision.to_be_bytes());
        out[8] = flags;
        if let Some(nonce) = &self.nonce {
            out[12..].copy_from_slice(nonce.as_bytes());
        }
        out
    }

    pub(crate) fn decode(raw: &[u8]) -> Option<Self> {
        let raw: &[u8; Self::LEN] = raw.try_into().ok()?;
        let (head, nonce) = raw.split_at(12);
        let flags = head[8];
        if head[..4] != Self::MAGIC || flags & 0xf0 != 0 || head[9..] != [0; 3] {
            return None;
        }
        Some(Self {
            revision: u32::from_be_bytes(head[4..8].try_into().ok()?),
            muted: flags & 1 != 0,
            camera_on: flags & 2 != 0,
            ended: flags & 4 != 0,
            nonce: match flags & 8 {
                0 => None,
                _ => Some(SasNonce::from_bytes(nonce.try_into().ok()?)),
            },
        })
    }
}

/// Clockwise turn that puts a video frame upright.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoRotation {
    #[default]
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

/// One H.264 Annex-B access unit, as `MediaCodec` and `VideoToolbox` exchange
/// it. H.264 is the one codec both encode in hardware everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedVideoFrame {
    pub keyframe: bool,
    /// Capture time in microseconds, on any clock that only moves forward.
    pub timestamp_us: u64,
    pub rotation: VideoRotation,
    pub payload: Vec<u8>,
}

/// Short-lived Coturn REST HMAC credentials (`use-auth-secret` format).
/// Wiped from memory on drop; `Debug` never prints them.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TurnCredentials {
    pub username: String,
    pub credential: String,
}

impl fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("username", &crate::turn_stream::REDACTED)
            .field("credential", &crate::turn_stream::REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_roundtrip() {
        for flags in 0..16u8 {
            let beacon = CallBeacon {
                revision: 0x0102_0304 + u32::from(flags),
                muted: flags & 1 != 0,
                camera_on: flags & 2 != 0,
                ended: flags & 4 != 0,
                nonce: (flags & 8 != 0).then(SasNonce::random),
            };
            let wire = beacon.encode();
            assert_eq!(CallBeacon::decode(&wire), Some(beacon));
            for (at, bad) in [(0, b'X'), (8, 0x10), (9, 1), (11, 1)] {
                let mut wire = wire;
                wire[at] = bad;
                assert_eq!(CallBeacon::decode(&wire), None, "byte {at}");
            }
            assert_eq!(CallBeacon::decode(&wire[..27]), None);
            assert_eq!(CallBeacon::decode(&[&wire[..], &[0; 4]].concat()), None);
        }
        assert_eq!(CallBeacon::decode(&[]), None);
    }

    #[test]
    fn turn_credentials_debug_is_redacted() {
        let creds = TurnCredentials {
            username: "1700003600:nhuser".into(),
            credential: "base64HmacDigest==".into(),
        };
        let shown = format!("{creds:?}");
        assert!(!shown.contains("nhuser"));
        assert!(!shown.contains("base64HmacDigest"));
    }
}
