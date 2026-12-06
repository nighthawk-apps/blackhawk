//! Source-reproducible 1:1 audio+video WebRTC core scaffold for Nighthawk.
//!
//! Signaling travels inside DarkIRC NHDR1 DMs using the `NHCALL1:` prefix, and
//! media sessions default to TURN-relay-only ICE without Google STUN or
//! proprietary prebuilt WebRTC binaries.

mod signaling;

pub use signaling::{decode as decode_call_signal, CallFrame, CallKind, SignalError, PREFIX as SIGNALING_PREFIX_WIRE};

use thiserror::Error;

/// Prefix for call-signaling payloads carried inside DarkIRC NHDR1 DMs.
pub const SIGNALING_PREFIX: &str = "NHCALL1:";

/// Maximum compact binary TLV size (bytes) for an offer/answer before chunking.
pub const MAX_OFFER_TLV_BYTES: usize = 512;

/// Contact card capability token for 1:1 encrypted audio calls.
pub const CAPABILITY_AUDIO: &str = "rtc-audio";

/// Contact card capability token for 1:1 encrypted video calls.
pub const CAPABILITY_VIDEO: &str = "rtc-video";

/// SCTP DataChannel label for in-call control messages (mute, camera, keyframe).
pub const DATA_CHANNEL_LABEL: &str = "nh-call-ctrl";

/// Media tracks negotiated for a 1:1 call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RtcMediaKind {
    #[default]
    AudioOnly,
    AudioVideo,
}

/// ICE transport privacy policy for media paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RtcIcePolicy {
    /// Default privacy-preserving policy: force media through configured TURN relays.
    #[default]
    TurnRelayOnly,
    /// Opt-in P2P ICE candidates after explicit user warning (IP address exposed to peer).
    AllowDirectWithWarning,
}

/// Lifecycle state of a 1:1 call session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RtcCallState {
    #[default]
    Idle,
    Offering,
    Ringing,
    Connecting,
    Active,
    Ended,
}

/// Validation errors for [`RtcCallConfig`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RtcConfigError {
    #[error("ICE server URI cannot be empty")]
    EmptyIceServer,
    #[error("Google STUN/TURN hosts are prohibited: {0}")]
    ProhibitedGoogleStun(String),
    #[error("STUN-only server {0} is not allowed under TurnRelayOnly policy")]
    StunDisallowedInRelayPolicy(String),
}

/// Configuration for initializing an [`RtcCallHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtcCallConfig {
    pub media_kind: RtcMediaKind,
    pub ice_policy: RtcIcePolicy,
    pub ice_servers: Vec<String>,
}

impl RtcCallConfig {
    /// Validate ICE server URLs and privacy policy constraints.
    pub fn validate(&self) -> Result<(), RtcConfigError> {
        for raw in &self.ice_servers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(RtcConfigError::EmptyIceServer);
            }
            let lower = trimmed.to_ascii_lowercase();
            let host = extract_ice_host(&lower);
            if is_prohibited_google_host(host) {
                return Err(RtcConfigError::ProhibitedGoogleStun(trimmed.to_string()));
            }
            if self.ice_policy == RtcIcePolicy::TurnRelayOnly
                && (lower.starts_with("stun:") || lower.starts_with("stuns:"))
            {
                return Err(RtcConfigError::StunDisallowedInRelayPolicy(
                    trimmed.to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn extract_ice_host(uri_lower: &str) -> &str {
    let without_scheme = match uri_lower.find(':') {
        Some(idx) => &uri_lower[idx + 1..],
        None => uri_lower,
    };
    let without_slashes = without_scheme.strip_prefix("//").unwrap_or(without_scheme);
    let without_userinfo = match without_slashes.rsplit_once('@') {
        Some((_user, rest)) => rest,
        None => without_slashes,
    };
    let authority = without_userinfo
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_userinfo);
    // Strip optional `:port`, handling bracketed IPv6 literals.
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

fn is_prohibited_google_host(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    h == "google.com"
        || h.ends_with(".google.com")
        || h == "googleusercontent.com"
        || h.ends_with(".googleusercontent.com")
}

/// Stub handle for a 1:1 Nighthawk RTC call session.
#[derive(Debug, Clone)]
pub struct RtcCallHandle {
    config: RtcCallConfig,
    state: RtcCallState,
}

impl RtcCallHandle {
    /// Construct a new call handle after validating `config`.
    pub fn new(config: RtcCallConfig) -> Result<Self, RtcConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            state: RtcCallState::Idle,
        })
    }

    /// Current call lifecycle state.
    pub fn state(&self) -> RtcCallState {
        self.state
    }

    /// Negotiated media tracks (`AudioOnly` or `AudioVideo`).
    pub fn media_kind(&self) -> RtcMediaKind {
        self.config.media_kind
    }

    /// Active ICE privacy policy.
    pub fn ice_policy(&self) -> RtcIcePolicy {
        self.config.ice_policy
    }

    /// Transition the call to [`RtcCallState::Ended`].
    pub fn hangup(&mut self) {
        self.state = RtcCallState::Ended;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(SIGNALING_PREFIX, "NHCALL1:");
        assert_eq!(MAX_OFFER_TLV_BYTES, 512);
        assert_eq!(CAPABILITY_AUDIO, "rtc-audio");
        assert_eq!(CAPABILITY_VIDEO, "rtc-video");
        assert_eq!(DATA_CHANNEL_LABEL, "nh-call-ctrl");
    }

    #[test]
    fn default_policy_is_turn_relay_only() {
        assert_eq!(RtcIcePolicy::default(), RtcIcePolicy::TurnRelayOnly);
        let cfg = RtcCallConfig::default();
        assert_eq!(cfg.ice_policy, RtcIcePolicy::TurnRelayOnly);
        assert_eq!(cfg.media_kind, RtcMediaKind::AudioOnly);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_google_stun_in_any_policy() {
        for policy in [
            RtcIcePolicy::TurnRelayOnly,
            RtcIcePolicy::AllowDirectWithWarning,
        ] {
            for url in [
                "stun:stun.l.google.com:19302",
                "stun:stun1.l.google.com:19302",
                "STUN://STUN2.L.GOOGLE.COM:19302",
                "turns:relay.google.com:443?transport=tcp",
            ] {
                let cfg = RtcCallConfig {
                    media_kind: RtcMediaKind::AudioVideo,
                    ice_policy: policy,
                    ice_servers: vec![url.to_string()],
                };
                assert!(
                    matches!(cfg.validate(), Err(RtcConfigError::ProhibitedGoogleStun(_))),
                    "expected ProhibitedGoogleStun for {url} under {policy:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_stun_when_turn_relay_only_and_allows_turn() {
        let stun_cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["stun:turn.nighthawkapps.com:3478".to_string()],
        };
        assert!(matches!(
            stun_cfg.validate(),
            Err(RtcConfigError::StunDisallowedInRelayPolicy(_))
        ));

        let turn_cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec![
                "turn:turn.nighthawkapps.com:3478?transport=udp".to_string(),
                "turns:turn.nighthawkapps.com:443?transport=tcp".to_string(),
            ],
        };
        assert!(turn_cfg.validate().is_ok());
    }

    #[test]
    fn handle_lifecycle_and_hangup() {
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.nighthawkapps.com:443?transport=tcp".to_string()],
        };
        let mut handle = RtcCallHandle::new(cfg).expect("valid config");
        assert_eq!(handle.state(), RtcCallState::Idle);
        assert_eq!(handle.media_kind(), RtcMediaKind::AudioVideo);
        assert_eq!(handle.ice_policy(), RtcIcePolicy::TurnRelayOnly);

        handle.hangup();
        assert_eq!(handle.state(), RtcCallState::Ended);
    }
}
