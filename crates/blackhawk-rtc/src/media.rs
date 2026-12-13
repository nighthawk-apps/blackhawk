//! Pure-Rust media bridge types, SCTP control framing, and Coturn credential helpers.
//!
//! Hardware video encoding/decoding delegates to OS codecs (`MediaCodec` on Android,
//! `VideoToolbox` on iOS). Audio PCM frames target 48 kHz mono 20 ms Opus packets
//! (source-compiled `libopus`, no proprietary WebRTC binaries).

use std::fmt;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default PCM sample rate for Nighthawk voice calls (Opus native rate).
pub const AUDIO_SAMPLE_RATE_HZ: u32 = 48_000;

/// Default mono channel count for voice calls.
pub const AUDIO_CHANNELS: u8 = 1;

/// Samples per 20 ms frame at 48 kHz mono.
pub const AUDIO_FRAME_SAMPLES_20MS: usize = 960;

/// In-call control messages exchanged over SCTP DataChannel `nh-call-ctrl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMessage {
    Mute { muted: bool },
    Camera { enabled: bool },
    RequestKeyframe,
    DowngradeAudioOnly,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ControlMessageError {
    #[error("malformed nh-call-ctrl message")]
    Malformed,
}

impl ControlMessage {
    /// Compact ASCII wire encoding for the `nh-call-ctrl` DataChannel.
    pub fn encode(self) -> &'static str {
        match self {
            Self::Mute { muted: true } => "M:1",
            Self::Mute { muted: false } => "M:0",
            Self::Camera { enabled: true } => "V:1",
            Self::Camera { enabled: false } => "V:0",
            Self::RequestKeyframe => "KF",
            Self::DowngradeAudioOnly => "AO",
        }
    }

    pub fn decode(raw: &str) -> Result<Self, ControlMessageError> {
        match raw.trim() {
            "M:1" => Ok(Self::Mute { muted: true }),
            "M:0" => Ok(Self::Mute { muted: false }),
            "V:1" => Ok(Self::Camera { enabled: true }),
            "V:0" => Ok(Self::Camera { enabled: false }),
            "KF" => Ok(Self::RequestKeyframe),
            "AO" => Ok(Self::DowngradeAudioOnly),
            _ => Err(ControlMessageError::Malformed),
        }
    }
}

/// Raw 16-bit signed PCM audio frame handed between OS audio capture/playback and Opus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFramePcm {
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub timestamp_ms: u64,
    pub samples: Vec<i16>,
}

impl AudioFramePcm {
    pub fn is_valid_20ms_opus_input(&self) -> bool {
        self.sample_rate_hz == AUDIO_SAMPLE_RATE_HZ
            && self.channels == AUDIO_CHANNELS
            && self.samples.len() == AUDIO_FRAME_SAMPLES_20MS
    }
}

/// Video codec of an encoded access unit. Only H.264 (Annex-B) is negotiated;
/// it is the one codec every MediaCodec and VideoToolbox target encodes in
/// hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
}

/// Encoded video access unit handed between OS hardware codec and RTP packetizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFrameEncoded {
    pub codec: VideoCodec,
    pub keyframe: bool,
    pub timestamp_90khz: u32,
    pub payload: Vec<u8>,
}

/// Short-lived Coturn REST HMAC credentials (`use-auth-secret` format).
/// Wiped from memory on drop; `Debug` never prints them.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TurnCredentials {
    pub username: String,
    pub credential: String,
    pub ttl_s: u64,
}

impl fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("username", &crate::turn_stream::REDACTED)
            .field("credential", &crate::turn_stream::REDACTED)
            .field("ttl_s", &self.ttl_s)
            .finish()
    }
}

impl TurnCredentials {
    /// Parse the Coturn `<expiry_unix>:<opaque>` username prefix and check freshness.
    pub fn is_valid_at(&self, now_unix_s: u64) -> bool {
        if self.username.trim().is_empty() || self.credential.trim().is_empty() || self.ttl_s == 0 {
            return false;
        }
        let Some((ts_part, rest)) = self.username.split_once(':') else {
            return false;
        };
        if rest.trim().is_empty() {
            return false;
        }
        let Ok(expires_at) = ts_part.parse::<u64>() else {
            return false;
        };
        expires_at > now_unix_s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_message_roundtrip() {
        for msg in [
            ControlMessage::Mute { muted: true },
            ControlMessage::Mute { muted: false },
            ControlMessage::Camera { enabled: true },
            ControlMessage::Camera { enabled: false },
            ControlMessage::RequestKeyframe,
            ControlMessage::DowngradeAudioOnly,
        ] {
            let wire = msg.encode();
            assert_eq!(ControlMessage::decode(wire), Ok(msg));
        }
        assert_eq!(
            ControlMessage::decode("UNKNOWN"),
            Err(ControlMessageError::Malformed)
        );
    }

    #[test]
    fn turn_credentials_expiry_validation() {
        let creds = TurnCredentials {
            username: "1700003600:nhuser".into(),
            credential: "base64HmacDigest==".into(),
            ttl_s: 3600,
        };
        assert!(creds.is_valid_at(1_700_000_000));
        assert!(!creds.is_valid_at(1_700_003_600));
        assert!(!TurnCredentials {
            username: "no_timestamp".into(),
            credential: "x".into(),
            ttl_s: 60,
        }
        .is_valid_at(1_700_000_000));
    }

    #[test]
    fn turn_credentials_debug_is_redacted() {
        let creds = TurnCredentials {
            username: "1700003600:nhuser".into(),
            credential: "base64HmacDigest==".into(),
            ttl_s: 3600,
        };
        let shown = format!("{creds:?}");
        assert!(!shown.contains("nhuser"));
        assert!(!shown.contains("base64HmacDigest"));
        assert!(shown.contains("3600"));
    }

    #[test]
    fn audio_frame_validates_20ms_48khz_mono() {
        let ok = AudioFramePcm {
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            channels: AUDIO_CHANNELS,
            timestamp_ms: 20,
            samples: vec![0i16; AUDIO_FRAME_SAMPLES_20MS],
        };
        assert!(ok.is_valid_20ms_opus_input());
        let bad = AudioFramePcm {
            samples: vec![0i16; 480],
            ..ok
        };
        assert!(!bad.is_valid_20ms_opus_input());
    }
}
