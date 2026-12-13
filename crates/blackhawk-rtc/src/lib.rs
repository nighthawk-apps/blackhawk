//! Source-reproducible 1:1 audio+video WebRTC signaling & ICE/TURN core for Nighthawk.
//!
//! Signaling travels inside DarkIRC NHDR1 DMs using the `NHCALL1:` prefix, and
//! media sessions default to TURN-relay-only ICE without Google STUN or
//! proprietary prebuilt WebRTC binaries.

mod media;
mod session;
mod signaling;
mod turn;
mod turn_stream;
mod video_rtp;

pub use media::{
    AudioFramePcm, ControlMessage, ControlMessageError, TurnCredentials, VideoCodec,
    VideoFrameEncoded, AUDIO_CHANNELS, AUDIO_FRAME_SAMPLES_20MS, AUDIO_SAMPLE_RATE_HZ,
};
pub use session::{LiveCallSession, LivePollResult, LiveSessionError};
pub use signaling::{
    decode as decode_call_signal, decode_any as decode_call_any,
    decode_candidate as decode_ice_candidate, derive_call_sas, is_call_frame, CallFrame, CallKind,
    CallSignal, IceCandidateFrame, IceCandidateType, IceTransport, SignalError,
    PREFIX as SIGNALING_PREFIX,
};
pub use turn_stream::RelayProxy;

/// libFuzzer entry points for the `fuzz/` targets: crate-private parsers that
/// take network input. Only with the `fuzzing` feature; not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::turn::fuzz_handle_packets as turn_handle_packets;
    pub use crate::video_rtp::fuzz_depacketize as h264_depacketize;
}

use std::collections::{HashSet, VecDeque};

use thiserror::Error;

/// Maximum compact binary TLV / wire size (bytes) for an offer/answer before chunking.
pub const MAX_OFFER_TLV_BYTES: usize = 512;

/// Contact card capability token for 1:1 encrypted audio calls.
pub const CAPABILITY_AUDIO: &str = "rtc-audio";

/// Contact card capability token for 1:1 encrypted video calls.
pub const CAPABILITY_VIDEO: &str = "rtc-video";

/// SCTP DataChannel label for in-call control messages (mute, camera, keyframe).
pub const DATA_CHANNEL_LABEL: &str = "nh-call-ctrl";

/// Maximum terminated call IDs tracked for EventGraph replay protection.
const MAX_TERMINATED_CALL_IDS: usize = 256;

/// Most remote ICE candidates kept per call. A 1:1 call needs a handful; the
/// cap stops a peer (or a replayed DAG) trickling candidates without bound.
pub const MAX_REMOTE_CANDIDATES: usize = 64;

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
    #[error("unsupported ICE server URI scheme: {0}")]
    UnsupportedIceScheme(String),
    #[error("Google STUN/TURN hosts are prohibited: {0}")]
    ProhibitedGoogleStun(String),
    #[error("STUN-only server {0} is not allowed under TurnRelayOnly or disable_direct_connection policy")]
    StunDisallowedInRelayPolicy(String),
    #[error("relay over Tor/Nym needs the TurnRelayOnly policy or disable_direct_connection")]
    RelayProxyNeedsRelayOnly,
    /// Cleartext `turn:?transport=tcp` would show the Tor/Nym exit the TURN
    /// credentials, so relay-proxy mode only dials `turns:`.
    #[error("relay over Tor/Nym needs a turns: (TLS) TURN server")]
    RelayProxyNeedsTlsTurn,
    #[error("relay proxy SOCKS5 credentials need both a username and a password of 1..=255 bytes")]
    RelayProxyBadSocksAuth,
    /// Without a relay proxy, TURN is spoken over the call's UDP socket, which
    /// cannot reach a `turns:`/TCP-only server: the call could never connect.
    #[error("TurnRelayOnly without a Tor/Nym relay proxy needs a plain UDP turn: server")]
    RelayOnlyNeedsUdpTurn,
    /// No configured TURN server could be used (for example, its host name
    /// did not resolve), so a relay-only call cannot start.
    #[error("no usable TURN server for a relay-only call")]
    NoUsableTurnServer,
}

/// Candidate ingestion errors for [`RtcCallHandle`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RtcCandidateError {
    #[error("candidate call_id does not match active call")]
    CallIdMismatch,
    #[error("candidate type {0:?} is blocked by active ICE privacy policy")]
    BlockedByIcePolicy(IceCandidateType),
    #[error("cannot add ICE candidate in state {0:?}")]
    InvalidState(RtcCallState),
    #[error("too many remote ICE candidates (max {MAX_REMOTE_CANDIDATES})")]
    TooManyCandidates,
}

/// Outcome of applying a remote signaling frame to [`RtcCallHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallTransition {
    IncomingOffer,
    RemoteRinging,
    Answered,
    EndedByPeer,
    RejectedByPeer,
    Ignored,
}

/// Configuration for initializing an [`RtcCallHandle`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtcCallConfig {
    pub media_kind: RtcMediaKind,
    pub ice_policy: RtcIcePolicy,
    pub ice_servers: Vec<String>,
    /// Honors the global wallet/chat `disableDirectConnection` setting.
    /// When true, direct P2P ICE candidates are blocked even if `AllowDirectWithWarning` is set.
    pub disable_direct_connection: bool,
    /// Reach the TURN server over TLS through this local SOCKS5 proxy (Tor or
    /// Nym), so the relay operator never sees the device's IP. Relay-only; needs a
    /// `turns:` server. No local UDP socket is opened. Costs latency, most on Nym.
    pub relay_proxy: Option<RelayProxy>,
}

impl RtcCallConfig {
    /// Validate ICE server URLs and privacy policy constraints.
    pub fn validate(&self) -> Result<(), RtcConfigError> {
        let relay_only = self.requires_turn_relay();
        for raw in &self.ice_servers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(RtcConfigError::EmptyIceServer);
            }
            let lower = trimmed.to_ascii_lowercase();
            let is_turn = lower.starts_with("turn:") || lower.starts_with("turns:");
            let is_stun = lower.starts_with("stun:") || lower.starts_with("stuns:");
            if !is_turn && !is_stun {
                return Err(RtcConfigError::UnsupportedIceScheme(trimmed.to_string()));
            }
            let host = extract_ice_host(&lower);
            if is_prohibited_google_host(host) {
                return Err(RtcConfigError::ProhibitedGoogleStun(trimmed.to_string()));
            }
            if relay_only && is_stun {
                return Err(RtcConfigError::StunDisallowedInRelayPolicy(
                    trimmed.to_string(),
                ));
            }
        }
        match &self.relay_proxy {
            Some(proxy) => {
                if !relay_only {
                    return Err(RtcConfigError::RelayProxyNeedsRelayOnly);
                }
                if !proxy.has_valid_auth() {
                    return Err(RtcConfigError::RelayProxyBadSocksAuth);
                }
                if !self.has_tls_turn_server() {
                    return Err(RtcConfigError::RelayProxyNeedsTlsTurn);
                }
            }
            // Fail closed: relay-only with no TURN the UDP socket can reach would
            // build a session that silently never connects.
            None if relay_only && !self.has_plain_udp_turn_server() => {
                return Err(RtcConfigError::RelayOnlyNeedsUdpTurn);
            }
            None => {}
        }
        Ok(())
    }

    /// True when a `turns:` (TURN over TLS) server is configured: what
    /// relay-proxy mode dials through Tor or Nym.
    pub fn has_tls_turn_server(&self) -> bool {
        self.ice_servers
            .iter()
            .filter_map(|raw| crate::turn::ParsedTurnUri::parse(raw))
            .any(|p| p.is_tls)
    }

    /// True when a plain UDP `turn:` server is configured: what the call's UDP
    /// socket uses without a relay proxy.
    pub fn has_plain_udp_turn_server(&self) -> bool {
        self.ice_servers
            .iter()
            .filter_map(|raw| crate::turn::ParsedTurnUri::parse(raw))
            .any(|p| p.is_plain_udp())
    }

    /// True when direct P2P media candidates must be blocked and TURN relay is mandatory.
    pub fn requires_turn_relay(&self) -> bool {
        self.ice_policy == RtcIcePolicy::TurnRelayOnly || self.disable_direct_connection
    }

    /// True when TURN relay should be preferred over direct P2P.
    /// Always true when `TurnRelayOnly`, `disable_direct_connection`, or any `turn:`/`turns:` URL is configured.
    pub fn prefers_turn_relay(&self) -> bool {
        self.requires_turn_relay() || self.has_turn_server()
    }

    /// True when at least one `turn:` or `turns:` relay URI is present.
    pub fn has_turn_server(&self) -> bool {
        self.ice_servers.iter().any(|raw| {
            let lower = raw.trim().to_ascii_lowercase();
            lower.starts_with("turn:") || lower.starts_with("turns:")
        })
    }

    /// Return configured ICE servers ordered with TURN relays first (`turns:` -> `turn:` -> `stuns:` -> `stun:`),
    /// stripping STUN servers when relay-only privacy policy applies.
    pub fn preferred_ice_servers(&self) -> Vec<String> {
        let relay_only = self.requires_turn_relay();
        let mut items: Vec<(u8, String)> = self
            .ice_servers
            .iter()
            .filter_map(|raw| {
                let trimmed = raw.trim();
                let lower = trimmed.to_ascii_lowercase();
                if trimmed.is_empty() || is_prohibited_google_host(extract_ice_host(&lower)) {
                    return None;
                }
                let prio = if lower.starts_with("turns:") {
                    0
                } else if lower.starts_with("turn:") {
                    1
                } else if lower.starts_with("stuns:") {
                    if relay_only {
                        return None;
                    }
                    2
                } else if lower.starts_with("stun:") {
                    if relay_only {
                        return None;
                    }
                    3
                } else {
                    return None;
                };
                Some((prio, trimmed.to_string()))
            })
            .collect();
        items.sort_by_key(|(prio, _)| *prio);
        items.into_iter().map(|(_, uri)| uri).collect()
    }

    /// Returns whether an ICE candidate type is permitted under this config.
    pub fn allows_candidate(&self, candidate_type: IceCandidateType) -> bool {
        if self.requires_turn_relay() {
            candidate_type == IceCandidateType::Relay
        } else {
            true
        }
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

/// Pure-Rust call signaling & ICE session state machine for 1:1 Nighthawk calls.
///
/// Tracks Offer/Answer/Ringing/Hangup/Reject transitions, EventGraph replay
/// protection (`terminated_call_ids`), ICE candidate policy enforcement, and
/// symmetric DTLS fingerprint SAS derivation. Media RTP/DTLS transport (`str0m`,
/// source `libopus`, and OS hardware video) plugs into the negotiated credentials
/// exposed by this handle.
#[derive(Debug, Clone)]
pub struct RtcCallHandle {
    config: RtcCallConfig,
    state: RtcCallState,
    call_id: Option<String>,
    is_incoming: bool,
    peer_ringing: bool,
    muted: bool,
    video_enabled: bool,
    local_ufrag: String,
    local_dtls_fp_hex: String,
    remote_ufrag: String,
    remote_dtls_fp_hex: String,
    remote_candidates: Vec<IceCandidateFrame>,
    terminated_set: HashSet<String>,
    terminated_order: VecDeque<String>,
}

impl RtcCallHandle {
    /// Construct a new call handle after validating `config`.
    pub fn new(config: RtcCallConfig) -> Result<Self, RtcConfigError> {
        config.validate()?;
        let video_enabled = config.media_kind == RtcMediaKind::AudioVideo;
        Ok(Self {
            config,
            state: RtcCallState::Idle,
            call_id: None,
            is_incoming: false,
            peer_ringing: false,
            muted: false,
            video_enabled,
            local_ufrag: String::new(),
            local_dtls_fp_hex: String::new(),
            remote_ufrag: String::new(),
            remote_dtls_fp_hex: String::new(),
            remote_candidates: Vec::new(),
            terminated_set: HashSet::new(),
            terminated_order: VecDeque::new(),
        })
    }

    /// Current call lifecycle state.
    pub fn state(&self) -> RtcCallState {
        self.state
    }

    /// Active call identifier, if any.
    pub fn call_id(&self) -> Option<&str> {
        self.call_id.as_deref()
    }

    /// Active call configuration.
    pub fn config(&self) -> &RtcCallConfig {
        &self.config
    }

    /// Negotiated media tracks (`AudioOnly` or `AudioVideo`).
    pub fn media_kind(&self) -> RtcMediaKind {
        self.config.media_kind
    }

    /// Active ICE privacy policy.
    pub fn ice_policy(&self) -> RtcIcePolicy {
        self.config.ice_policy
    }

    pub fn is_peer_ringing(&self) -> bool {
        self.peer_ringing
    }

    pub fn is_muted(&self) -> bool {
        self.muted
    }

    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    pub fn is_video_enabled(&self) -> bool {
        self.video_enabled
    }

    pub fn set_video_enabled(&mut self, enabled: bool) {
        self.video_enabled = enabled;
    }

    pub fn remote_ufrag(&self) -> &str {
        &self.remote_ufrag
    }

    pub fn remote_dtls_fp_hex(&self) -> &str {
        &self.remote_dtls_fp_hex
    }

    pub fn remote_candidates(&self) -> &[IceCandidateFrame] {
        &self.remote_candidates
    }

    pub fn is_call_terminated(&self, call_id: &str) -> bool {
        self.terminated_set.contains(call_id)
    }

    /// Symmetric 6-digit Short Authentication String once both real DTLS fingerprints are present.
    pub fn sas_code(&self) -> Option<String> {
        let id = self.call_id.as_deref()?;
        derive_call_sas(id, &self.local_dtls_fp_hex, &self.remote_dtls_fp_hex)
    }

    /// Start an outgoing call and emit the `NHCALL1:O|...` Offer frame.
    pub fn start_outgoing(
        &mut self,
        call_id: String,
        now_unix_s: u64,
        video: bool,
        local_ufrag: String,
        local_dtls_fp_hex: String,
    ) -> Result<CallFrame, SignalError> {
        let frame = CallFrame {
            kind: CallKind::Offer,
            call_id: call_id.clone(),
            unix_s: now_unix_s,
            video,
            ice_ufrag: local_ufrag.clone(),
            dtls_fp_hex: local_dtls_fp_hex.clone(),
        };
        // Validate frame invariants before mutating state.
        let _ = frame.encode()?;

        self.config.media_kind = if video {
            RtcMediaKind::AudioVideo
        } else {
            RtcMediaKind::AudioOnly
        };
        self.state = RtcCallState::Offering;
        self.call_id = Some(call_id);
        self.is_incoming = false;
        self.peer_ringing = false;
        self.muted = false;
        self.video_enabled = video;
        self.local_ufrag = local_ufrag;
        self.local_dtls_fp_hex = local_dtls_fp_hex;
        self.remote_ufrag.clear();
        self.remote_dtls_fp_hex.clear();
        self.remote_candidates.clear();
        Ok(frame)
    }

    /// Apply a decoded remote `NHCALL1:` call frame (`is_outgoing = false`).
    pub fn apply_remote_frame(&mut self, frame: &CallFrame) -> CallTransition {
        match frame.kind {
            CallKind::Offer => {
                if self.terminated_set.contains(&frame.call_id) {
                    return CallTransition::Ignored;
                }
                if self.state != RtcCallState::Idle && self.state != RtcCallState::Ended {
                    return CallTransition::Ignored;
                }
                self.config.media_kind = if frame.video {
                    RtcMediaKind::AudioVideo
                } else {
                    RtcMediaKind::AudioOnly
                };
                self.state = RtcCallState::Ringing;
                self.call_id = Some(frame.call_id.clone());
                self.is_incoming = true;
                self.peer_ringing = false;
                self.muted = false;
                self.video_enabled = frame.video;
                self.local_ufrag.clear();
                self.local_dtls_fp_hex.clear();
                self.remote_ufrag = frame.ice_ufrag.clone();
                self.remote_dtls_fp_hex = frame.dtls_fp_hex.clone();
                self.remote_candidates.clear();
                CallTransition::IncomingOffer
            }
            CallKind::Ringing => {
                if self.call_id.as_deref() == Some(frame.call_id.as_str())
                    && self.state == RtcCallState::Offering
                {
                    self.peer_ringing = true;
                    CallTransition::RemoteRinging
                } else {
                    CallTransition::Ignored
                }
            }
            CallKind::Answer => {
                if self.call_id.as_deref() == Some(frame.call_id.as_str())
                    && self.state == RtcCallState::Offering
                {
                    self.remote_ufrag = frame.ice_ufrag.clone();
                    self.remote_dtls_fp_hex = frame.dtls_fp_hex.clone();
                    self.video_enabled = self.video_enabled && frame.video;
                    self.state = RtcCallState::Connecting;
                    CallTransition::Answered
                } else {
                    CallTransition::Ignored
                }
            }
            CallKind::Hangup => {
                self.remember_terminated(&frame.call_id);
                if self.call_id.as_deref() == Some(frame.call_id.as_str())
                    && self.state != RtcCallState::Ended
                    && self.state != RtcCallState::Idle
                {
                    self.state = RtcCallState::Ended;
                    CallTransition::EndedByPeer
                } else {
                    CallTransition::Ignored
                }
            }
            CallKind::Reject => {
                self.remember_terminated(&frame.call_id);
                if self.call_id.as_deref() == Some(frame.call_id.as_str())
                    && self.state != RtcCallState::Ended
                    && self.state != RtcCallState::Idle
                {
                    self.state = RtcCallState::Ended;
                    CallTransition::RejectedByPeer
                } else {
                    CallTransition::Ignored
                }
            }
        }
    }

    /// Build a `Ringing` (`R`) acknowledgement for an incoming call in [`RtcCallState::Ringing`].
    pub fn build_ringing(&self, now_unix_s: u64) -> Option<CallFrame> {
        if self.state != RtcCallState::Ringing || !self.is_incoming {
            return None;
        }
        let call_id = self.call_id.clone()?;
        Some(CallFrame {
            kind: CallKind::Ringing,
            call_id,
            unix_s: now_unix_s,
            video: self.video_enabled,
            ice_ufrag: String::new(),
            dtls_fp_hex: String::new(),
        })
    }

    /// Accept an incoming call, transitioning `Ringing -> Connecting` and returning the `Answer` frame.
    pub fn accept_incoming(
        &mut self,
        now_unix_s: u64,
        accept_video: bool,
        local_ufrag: String,
        local_dtls_fp_hex: String,
    ) -> Result<CallFrame, SignalError> {
        if self.state != RtcCallState::Ringing || !self.is_incoming {
            return Err(SignalError::Malformed);
        }
        let Some(call_id) = self.call_id.clone() else {
            return Err(SignalError::Malformed);
        };
        let negotiated_video = self.video_enabled && accept_video;
        let frame = CallFrame {
            kind: CallKind::Answer,
            call_id,
            unix_s: now_unix_s,
            video: negotiated_video,
            ice_ufrag: local_ufrag.clone(),
            dtls_fp_hex: local_dtls_fp_hex.clone(),
        };
        let _ = frame.encode()?;

        self.video_enabled = negotiated_video;
        self.config.media_kind = if negotiated_video {
            RtcMediaKind::AudioVideo
        } else {
            RtcMediaKind::AudioOnly
        };
        self.local_ufrag = local_ufrag;
        self.local_dtls_fp_hex = local_dtls_fp_hex;
        self.state = RtcCallState::Connecting;
        Ok(frame)
    }

    /// Record a remote ICE trickle candidate while enforcing `RtcCallConfig` privacy policy.
    /// Returns `Ok(true)` if the candidate was added (new), `Ok(false)` if duplicate.
    /// At most [`MAX_REMOTE_CANDIDATES`] are kept; further new ones are refused.
    pub fn add_remote_candidate(
        &mut self,
        candidate: IceCandidateFrame,
    ) -> Result<bool, RtcCandidateError> {
        if matches!(self.state, RtcCallState::Idle | RtcCallState::Ended) {
            return Err(RtcCandidateError::InvalidState(self.state));
        }
        if self.call_id.as_deref() != Some(candidate.call_id.as_str()) {
            return Err(RtcCandidateError::CallIdMismatch);
        }
        if !self.config.allows_candidate(candidate.candidate_type) {
            return Err(RtcCandidateError::BlockedByIcePolicy(
                candidate.candidate_type,
            ));
        }
        let dup = self.remote_candidates.iter().any(|existing| {
            existing.address == candidate.address
                && existing.port == candidate.port
                && existing.transport == candidate.transport
                && existing.candidate_type == candidate.candidate_type
        });
        if dup {
            return Ok(false);
        }
        if self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES {
            return Err(RtcCandidateError::TooManyCandidates);
        }
        // Keep relay candidates prioritized at the front when preferred.
        if self.config.prefers_turn_relay() && candidate.candidate_type == IceCandidateType::Relay {
            self.remote_candidates.insert(0, candidate);
        } else {
            self.remote_candidates.push(candidate);
        }
        Ok(true)
    }

    /// Mark the DTLS-SRTP media transport connected (`Connecting -> Active`).
    pub fn mark_media_connected(&mut self) {
        if self.state == RtcCallState::Connecting {
            self.state = RtcCallState::Active;
        }
    }

    /// End or decline the active call, recording `call_id` in `terminated_call_ids`
    /// and emitting `Reject` (if declining an incoming ring) or `Hangup`.
    pub fn end_or_reject(&mut self, now_unix_s: u64) -> Option<CallFrame> {
        let call_id = self.call_id.clone()?;
        let kind = if self.state == RtcCallState::Ringing && self.is_incoming {
            CallKind::Reject
        } else {
            CallKind::Hangup
        };
        self.remember_terminated(&call_id);
        self.state = RtcCallState::Ended;
        Some(CallFrame {
            kind,
            call_id,
            unix_s: now_unix_s,
            video: self.video_enabled,
            ice_ufrag: String::new(),
            dtls_fp_hex: String::new(),
        })
    }

    /// Transition the call to [`RtcCallState::Ended`].
    pub fn hangup(&mut self) {
        if let Some(id) = self.call_id.clone() {
            self.remember_terminated(&id);
        }
        self.state = RtcCallState::Ended;
    }

    fn remember_terminated(&mut self, call_id: &str) {
        if self.terminated_set.contains(call_id) {
            return;
        }
        while self.terminated_set.len() >= MAX_TERMINATED_CALL_IDS {
            if let Some(oldest) = self.terminated_order.pop_front() {
                self.terminated_set.remove(&oldest);
            } else {
                break;
            }
        }
        let owned = call_id.to_string();
        self.terminated_order.push_back(owned.clone());
        self.terminated_set.insert(owned);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// A relay-only config without a proxy: one plain UDP TURN server.
    fn udp_relay_cfg() -> RtcCallConfig {
        RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turn:turn.nighthawkapps.com:3478".to_string()],
            disable_direct_connection: false,
            relay_proxy: None,
        }
    }

    fn relay_cand(call_id: &str, last_octet: u8, port: u16) -> IceCandidateFrame {
        IceCandidateFrame {
            call_id: call_id.into(),
            unix_s: 1_700_000_005,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last_octet)),
            port,
            ice_ufrag: "Bobb5678".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        }
    }

    #[test]
    fn relay_proxy_needs_relay_only_and_a_tls_turn_server() {
        let proxy = Some(RelayProxy::with_auth(
            "127.0.0.1:9050".parse().unwrap(),
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef",
        ));
        let ok = RtcCallConfig {
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.example.org:443?transport=tcp".into()],
            relay_proxy: proxy.clone(),
            ..Default::default()
        };
        assert_eq!(ok.validate(), Ok(()));
        // Credentials are optional (a proxy that does not check them).
        let no_auth = RtcCallConfig {
            relay_proxy: Some(RelayProxy::new("127.0.0.1:9050".parse().unwrap())),
            ..ok.clone()
        };
        assert_eq!(no_auth.validate(), Ok(()));

        let direct = RtcCallConfig {
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ..ok.clone()
        };
        assert_eq!(
            direct.validate(),
            Err(RtcConfigError::RelayProxyNeedsRelayOnly)
        );

        let udp_only = RtcCallConfig {
            ice_servers: vec!["turn:turn.example.org:3478".into()],
            ..ok.clone()
        };
        assert_eq!(
            udp_only.validate(),
            Err(RtcConfigError::RelayProxyNeedsTlsTurn)
        );

        // Cleartext TURN over TCP through a Tor/Nym exit is refused.
        let tcp_only = RtcCallConfig {
            ice_servers: vec!["turn:turn.example.org:3478?transport=tcp".into()],
            ..ok.clone()
        };
        assert_eq!(
            tcp_only.validate(),
            Err(RtcConfigError::RelayProxyNeedsTlsTurn)
        );

        for bad in [
            RelayProxy {
                socks_addr: "127.0.0.1:9050".parse().unwrap(),
                socks_username: Some("user".into()),
                socks_password: None,
            },
            RelayProxy::with_auth("127.0.0.1:9050".parse().unwrap(), "", "pass"),
            RelayProxy::with_auth("127.0.0.1:9050".parse().unwrap(), "u", "p".repeat(256)),
        ] {
            let cfg = RtcCallConfig {
                relay_proxy: Some(bad),
                ..ok.clone()
            };
            assert_eq!(cfg.validate(), Err(RtcConfigError::RelayProxyBadSocksAuth));
        }

        // The SOCKS password never shows up in the config's Debug output.
        let shown = format!("{ok:?}");
        assert!(!shown.contains("0123456789abcdef0123456789abcdef"));
    }

    /// Without a relay proxy, relay-only needs a UDP `turn:` server: a
    /// `turns:`-only list would silently build a session with no TURN client.
    #[test]
    fn relay_only_without_proxy_needs_a_udp_turn_server() {
        assert_eq!(udp_relay_cfg().validate(), Ok(()));
        for servers in [
            vec![],
            vec!["turns:turn.example.org:443?transport=tcp".to_string()],
            vec!["turn:turn.example.org:3478?transport=tcp".to_string()],
        ] {
            let cfg = RtcCallConfig {
                ice_servers: servers.clone(),
                ..udp_relay_cfg()
            };
            assert_eq!(
                cfg.validate(),
                Err(RtcConfigError::RelayOnlyNeedsUdpTurn),
                "{servers:?}"
            );
            let direct_disabled = RtcCallConfig {
                ice_policy: RtcIcePolicy::AllowDirectWithWarning,
                disable_direct_connection: true,
                ..cfg.clone()
            };
            assert_eq!(
                direct_disabled.validate(),
                Err(RtcConfigError::RelayOnlyNeedsUdpTurn)
            );
            // P2P is allowed, so no TURN is fine.
            let p2p = RtcCallConfig {
                ice_policy: RtcIcePolicy::AllowDirectWithWarning,
                ..cfg
            };
            assert_eq!(p2p.validate(), Ok(()));
        }
        let mixed = RtcCallConfig {
            ice_servers: vec![
                "turns:turn.example.org:443?transport=tcp".to_string(),
                "turn:turn.example.org:3478".to_string(),
            ],
            ..udp_relay_cfg()
        };
        assert_eq!(mixed.validate(), Ok(()));
    }

    #[test]
    fn remote_candidates_are_capped() {
        let mut alice = RtcCallHandle::new(udp_relay_cfg()).unwrap();
        let call_id = "aabbccddeeff0011";
        alice
            .start_outgoing(
                call_id.into(),
                1_700_000_000,
                false,
                "Alic1234".into(),
                "ab".repeat(32),
            )
            .unwrap();
        for i in 0..MAX_REMOTE_CANDIDATES {
            let port = 40_000 + u16::try_from(i).unwrap();
            assert_eq!(
                alice.add_remote_candidate(relay_cand(call_id, 10, port)),
                Ok(true)
            );
        }
        assert_eq!(
            alice.add_remote_candidate(relay_cand(call_id, 11, 50_000)),
            Err(RtcCandidateError::TooManyCandidates)
        );
        // Duplicates of kept candidates still report as duplicates.
        assert_eq!(
            alice.add_remote_candidate(relay_cand(call_id, 10, 40_000)),
            Ok(false)
        );
        assert_eq!(alice.remote_candidates().len(), MAX_REMOTE_CANDIDATES);
    }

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
        assert!(cfg.prefers_turn_relay());
        // Relay-only with no TURN server at all fails closed.
        assert_eq!(cfg.validate(), Err(RtcConfigError::RelayOnlyNeedsUdpTurn));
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
                    disable_direct_connection: false,
                    relay_proxy: None,
                };
                assert!(
                    matches!(cfg.validate(), Err(RtcConfigError::ProhibitedGoogleStun(_))),
                    "expected ProhibitedGoogleStun for {url} under {policy:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_stun_when_turn_relay_only_or_direct_disabled_and_prefers_turn() {
        let stun_cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["stun:turn.nighthawkapps.com:3478".to_string()],
            disable_direct_connection: false,
            relay_proxy: None,
        };
        assert!(matches!(
            stun_cfg.validate(),
            Err(RtcConfigError::StunDisallowedInRelayPolicy(_))
        ));

        let direct_disabled_cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: vec!["stun:turn.nighthawkapps.com:3478".to_string()],
            disable_direct_connection: true,
            relay_proxy: None,
        };
        assert!(matches!(
            direct_disabled_cfg.validate(),
            Err(RtcConfigError::StunDisallowedInRelayPolicy(_))
        ));
        assert!(!direct_disabled_cfg.allows_candidate(IceCandidateType::Host));
        assert!(direct_disabled_cfg.allows_candidate(IceCandidateType::Relay));

        // When AllowDirectWithWarning has both STUN and TURN, TURN relays sort first and are preferred.
        let mixed_cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: vec![
                "stun:stun.nighthawkapps.com:3478".to_string(),
                "turn:turn.nighthawkapps.com:3478?transport=udp".to_string(),
                "turns:turn.nighthawkapps.com:443?transport=tcp".to_string(),
            ],
            disable_direct_connection: false,
            relay_proxy: None,
        };
        assert!(mixed_cfg.validate().is_ok());
        assert!(mixed_cfg.prefers_turn_relay());
        assert_eq!(
            mixed_cfg.preferred_ice_servers(),
            vec![
                "turns:turn.nighthawkapps.com:443?transport=tcp".to_string(),
                "turn:turn.nighthawkapps.com:3478?transport=udp".to_string(),
                "stun:stun.nighthawkapps.com:3478".to_string(),
            ]
        );
    }

    #[test]
    fn handle_lifecycle_and_hangup() {
        let mut handle = RtcCallHandle::new(udp_relay_cfg()).expect("valid config");
        assert_eq!(handle.state(), RtcCallState::Idle);
        assert_eq!(handle.media_kind(), RtcMediaKind::AudioVideo);
        assert_eq!(handle.ice_policy(), RtcIcePolicy::TurnRelayOnly);

        handle.hangup();
        assert_eq!(handle.state(), RtcCallState::Ended);
    }

    #[test]
    fn caller_callee_signaling_ice_exchange_and_replay_guard() {
        let cfg = udp_relay_cfg();
        let mut alice = RtcCallHandle::new(cfg.clone()).unwrap();
        let mut bob = RtcCallHandle::new(cfg).unwrap();

        let call_id = "aabbccddeeff0011".to_string();
        let fp_a = "ab".repeat(32);
        let fp_b = "cd".repeat(32);

        // 1. Alice places video call
        let offer = alice
            .start_outgoing(
                call_id.clone(),
                1_700_000_000,
                true,
                "Alic1234".into(),
                fp_a.clone(),
            )
            .unwrap();
        assert_eq!(alice.state(), RtcCallState::Offering);

        // 2. Bob receives offer and emits Ringing
        let offer_wire = offer.encode().unwrap();
        let decoded_offer = decode_call_signal(&offer_wire, 1_700_000_002).unwrap();
        assert_eq!(
            bob.apply_remote_frame(&decoded_offer),
            CallTransition::IncomingOffer
        );
        assert_eq!(bob.state(), RtcCallState::Ringing);

        let ringing = bob.build_ringing(1_700_000_003).unwrap();
        assert_eq!(
            alice.apply_remote_frame(&ringing),
            CallTransition::RemoteRinging
        );
        assert!(alice.is_peer_ringing());

        // 3. Bob accepts audio-only
        let answer = bob
            .accept_incoming(1_700_000_004, false, "Bobb5678".into(), fp_b.clone())
            .unwrap();
        assert_eq!(bob.state(), RtcCallState::Connecting);
        assert!(!bob.is_video_enabled());

        // 4. Alice receives Answer -> Connecting; both derive identical SAS
        assert_eq!(alice.apply_remote_frame(&answer), CallTransition::Answered);
        assert_eq!(alice.state(), RtcCallState::Connecting);
        assert!(!alice.is_video_enabled());
        assert_eq!(alice.sas_code(), bob.sas_code());
        assert!(alice.sas_code().is_some());

        // 5. ICE candidate policy enforcement: host candidate blocked under TurnRelayOnly, relay accepted
        let host_cand = IceCandidateFrame {
            call_id: call_id.clone(),
            unix_s: 1_700_000_005,
            candidate_type: IceCandidateType::Host,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            port: 50000,
            ice_ufrag: "Bobb5678".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        };
        assert_eq!(
            alice.add_remote_candidate(host_cand),
            Err(RtcCandidateError::BlockedByIcePolicy(
                IceCandidateType::Host
            ))
        );

        let relay_cand = IceCandidateFrame {
            call_id: call_id.clone(),
            unix_s: 1_700_000_005,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port: 3478,
            ice_ufrag: "Bobb5678".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        };
        assert_eq!(alice.add_remote_candidate(relay_cand.clone()), Ok(true));
        assert_eq!(alice.add_remote_candidate(relay_cand), Ok(false));
        assert_eq!(alice.remote_candidates().len(), 1);

        alice.mark_media_connected();
        bob.mark_media_connected();
        assert_eq!(alice.state(), RtcCallState::Active);
        assert_eq!(bob.state(), RtcCallState::Active);

        // 6. Alice hangs up -> Bob transitions to Ended; EventGraph replay of Offer is ignored!
        let hangup = alice.end_or_reject(1_700_000_020).unwrap();
        assert_eq!(hangup.kind, CallKind::Hangup);
        assert_eq!(bob.apply_remote_frame(&hangup), CallTransition::EndedByPeer);
        assert_eq!(bob.state(), RtcCallState::Ended);
        assert!(bob.is_call_terminated(&call_id));
        assert_eq!(
            bob.apply_remote_frame(&decoded_offer),
            CallTransition::Ignored
        );
        assert_eq!(bob.state(), RtcCallState::Ended);
    }

    #[test]
    fn declining_incoming_call_emits_reject() {
        let mut bob = RtcCallHandle::new(udp_relay_cfg()).unwrap();
        let offer = CallFrame {
            kind: CallKind::Offer,
            call_id: "1122334455667788".into(),
            unix_s: 1_700_000_000,
            video: false,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "ab".repeat(32),
        };
        assert_eq!(
            bob.apply_remote_frame(&offer),
            CallTransition::IncomingOffer
        );
        let rej = bob.end_or_reject(1_700_000_002).unwrap();
        assert_eq!(rej.kind, CallKind::Reject);
        assert_eq!(bob.state(), RtcCallState::Ended);
    }
}
