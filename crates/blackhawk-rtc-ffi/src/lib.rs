//! Isolated UniFFI bindings for [`blackhawk_rtc::CallEngine`].
//!
//! Kept in a standalone cdylib/staticlib crate so wallet FFI (`crates/blackhawk`)
//! does not pull in WebRTC/DTLS/Opus symbols unless a mobile client links `blackhawk_rtc`.

#![allow(clippy::large_const_arrays)]

use std::fmt;

use blackhawk_rtc::{
    CallEndReason, CallError, CallStatus, EncodedVideoFrame, RelayProxy, RtcCallConfig,
    RtcCallState, RtcIcePolicy, TurnCredentials, VideoRotation,
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Shown by `Debug` in place of a credential.
const REDACTED: &str = "<redacted>";

/// A UniFFI `string` (a plain `String` in Kotlin and Swift) that is wiped from
/// memory when dropped and never printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Move the value out (into a type that wipes it in turn), leaving this empty.
    fn take(&mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

uniffi::custom_type!(SecretString, String, {
    lower: |secret| secret.expose().to_owned(),
    try_lift: |value| Ok(SecretString(value)),
});

/// `turn:user:pass@host` is shown as `turn:<redacted>@host`. A password may
/// hold any character, so the last `@` ends it, wherever it is.
fn redact_uri_userinfo(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return uri.to_string();
    };
    match rest.rfind('@') {
        Some(at) => format!("{scheme}:{REDACTED}{}", &rest[at..]),
        None => uri.to_string(),
    }
}

#[derive(Debug, Error)]
pub enum RtcEngineError {
    #[error("configuration error: {0}")]
    ConfigError(String),
    #[error("signaling error: {0}")]
    SignalError(String),
    #[error("invalid call state: {0}")]
    InvalidState(String),
    #[error("media error: {0}")]
    MediaError(String),
    #[error("transport error: {0}")]
    TransportError(String),
}

impl From<CallError> for RtcEngineError {
    fn from(err: CallError) -> Self {
        match err {
            CallError::Config(e) => Self::ConfigError(e.to_string()),
            CallError::Signal(e) => Self::SignalError(e.to_string()),
            CallError::InvalidState(s) => Self::InvalidState(format!("{s:?}")),
            CallError::InvalidPcmFrame => Self::MediaError(err.to_string()),
            CallError::Opus(e) => Self::MediaError(e.to_string()),
            CallError::Io(e) => Self::TransportError(e.to_string()),
            CallError::Rtc(e) => Self::TransportError(e.to_string()),
        }
    }
}

/// An enum of the UDL file that mirrors one of the core crate.
macro_rules! mirror_enum {
    ($ffi:ident <=> $core:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $ffi {
            $($variant),+
        }

        impl From<$core> for $ffi {
            fn from(value: $core) -> Self {
                match value {
                    $($core::$variant => Self::$variant),+
                }
            }
        }

        impl From<$ffi> for $core {
            fn from(value: $ffi) -> Self {
                match value {
                    $($ffi::$variant => Self::$variant),+
                }
            }
        }
    };
}

mirror_enum!(RtcEngineIcePolicy <=> RtcIcePolicy {
    TurnRelayOnly,
    AllowDirectWithWarning,
});
mirror_enum!(RtcEngineCallState <=> RtcCallState {
    Idle,
    Offering,
    Ringing,
    Connecting,
    Active,
    Ended,
});
mirror_enum!(RtcCallEndReason <=> CallEndReason {
    Local,
    PeerHungUp,
    PeerRejected,
    ConnectionLost,
    VerificationFailed,
});
mirror_enum!(RtcVideoRotation <=> VideoRotation {
    Deg0,
    Deg90,
    Deg180,
    Deg270,
});

/// Coturn REST credentials. Both are a [`SecretString`], so the record is
/// wiped on drop and `Debug` hides them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcTurnCredentials {
    pub username: SecretString,
    pub credential: SecretString,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RtcEngineConfig {
    pub ice_policy: RtcEngineIcePolicy,
    pub ice_servers: Vec<String>,
    pub disable_direct_connection: bool,
    pub turn_credentials: Option<RtcTurnCredentials>,
    /// Local Tor or Nym SOCKS5 port: reach TURN over TLS (`turns:`) through it.
    pub relay_socks_port: Option<u16>,
    /// RFC 1929 username for that proxy. Blackhawk's in-process Tor and Nym
    /// proxies require it (`current_socks_auth()`); set both or neither.
    pub relay_socks_username: Option<SecretString>,
    /// RFC 1929 password for that proxy.
    pub relay_socks_password: Option<SecretString>,
}

impl fmt::Debug for RtcEngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ice_servers: Vec<String> = self
            .ice_servers
            .iter()
            .map(|uri| redact_uri_userinfo(uri))
            .collect();
        f.debug_struct("RtcEngineConfig")
            .field("ice_policy", &self.ice_policy)
            .field("ice_servers", &ice_servers)
            .field("disable_direct_connection", &self.disable_direct_connection)
            .field("turn_credentials", &self.turn_credentials)
            .field("relay_socks_port", &self.relay_socks_port)
            .field("relay_socks_username", &self.relay_socks_username)
            .field("relay_socks_password", &self.relay_socks_password)
            .finish()
    }
}

impl RtcEngineConfig {
    /// The core call config and TURN credentials. Secrets are moved, not
    /// copied, into core types that wipe them on drop.
    fn into_call_config(self) -> (RtcCallConfig, Option<TurnCredentials>) {
        let username = self.relay_socks_username.map(|mut s| s.take());
        let password = self.relay_socks_password.map(|mut s| s.take());
        let proxy = RelayProxy {
            socks_addr: ([127, 0, 0, 1], self.relay_socks_port.unwrap_or(0)).into(),
            socks_username: username,
            socks_password: password,
        };
        let turn_credentials = self.turn_credentials.map(|mut c| TurnCredentials {
            username: c.username.take(),
            credential: c.credential.take(),
        });
        let config = RtcCallConfig {
            ice_policy: self.ice_policy.into(),
            ice_servers: self.ice_servers,
            disable_direct_connection: self.disable_direct_connection,
            relay_proxy: self.relay_socks_port.is_some().then_some(proxy),
        };
        (config, turn_credentials)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcVideoFrame {
    pub keyframe: bool,
    pub timestamp_us: u64,
    pub rotation: RtcVideoRotation,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcCallStatus {
    pub state: RtcEngineCallState,
    pub end_reason: Option<RtcCallEndReason>,
    pub media_linked: bool,
    pub sas_code: Option<String>,
    pub peer_muted: bool,
    pub peer_camera_on: bool,
    pub keyframe_wanted: bool,
    pub video_bitrate_bps: u32,
    pub outgoing_signals: Vec<String>,
}

impl From<CallStatus> for RtcCallStatus {
    fn from(status: CallStatus) -> Self {
        Self {
            state: status.state.into(),
            end_reason: status.end_reason.map(Into::into),
            media_linked: status.media_linked,
            sas_code: status.sas_code,
            peer_muted: status.peer_muted,
            peer_camera_on: status.peer_camera_on,
            keyframe_wanted: status.keyframe_wanted,
            video_bitrate_bps: status.video_bitrate_bps,
            outgoing_signals: status.outgoing_signals,
        }
    }
}

/// See [`blackhawk_rtc::CallEngine`].
pub struct CallEngine(blackhawk_rtc::CallEngine);

impl CallEngine {
    pub fn new(config: RtcEngineConfig) -> Result<Self, RtcEngineError> {
        let (config, turn) = config.into_call_config();
        Ok(Self(blackhawk_rtc::CallEngine::new(config, turn.as_ref())?))
    }

    pub fn start_outgoing(&self, call_id: String, video: bool) -> Result<(), RtcEngineError> {
        Ok(self.0.start_outgoing(&call_id, video)?)
    }

    pub fn accept_incoming(&self, video: bool) -> Result<(), RtcEngineError> {
        Ok(self.0.accept_incoming(video)?)
    }

    pub fn apply_signal(&self, wire: String) -> Result<(), RtcEngineError> {
        Ok(self.0.apply_signal(&wire)?)
    }

    pub fn poll(&self) -> RtcCallStatus {
        self.0.poll().into()
    }

    pub fn push_audio(&self, pcm: Vec<u8>) -> Result<(), RtcEngineError> {
        let (samples, odd) = pcm.as_chunks::<2>();
        if !odd.is_empty() {
            return Err(CallError::InvalidPcmFrame.into());
        }
        let samples: Vec<i16> = samples.iter().map(|s| i16::from_le_bytes(*s)).collect();
        Ok(self.0.push_audio(&samples)?)
    }

    pub fn pull_audio(&self) -> Option<Vec<u8>> {
        let samples = self.0.pull_audio()?;
        Some(samples.iter().flat_map(|s| s.to_le_bytes()).collect())
    }

    pub fn push_video(&self, frame: RtcVideoFrame) -> Result<(), RtcEngineError> {
        Ok(self.0.push_video(EncodedVideoFrame {
            keyframe: frame.keyframe,
            timestamp_us: frame.timestamp_us,
            rotation: frame.rotation.into(),
            payload: frame.payload,
        })?)
    }

    pub fn pop_video(&self) -> Option<RtcVideoFrame> {
        self.0.pop_video().map(|frame| RtcVideoFrame {
            keyframe: frame.keyframe,
            timestamp_us: frame.timestamp_us,
            rotation: frame.rotation.into(),
            payload: frame.payload,
        })
    }

    pub fn set_muted(&self, muted: bool) {
        self.0.set_muted(muted);
    }

    pub fn set_camera_on(&self, on: bool) {
        self.0.set_camera_on(on);
    }

    pub fn regather_ice(&self) {
        self.0.regather_ice();
    }

    pub fn end(&self) -> Option<String> {
        self.0.end()
    }
}

pub fn rtc_engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

uniffi::include_scaffolding!("blackhawk_rtc");

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Two engines on loopback, driven only through the bindings' own types.
    #[test]
    fn ffi_call_carries_speech_and_video() {
        let engine = || {
            let config = RtcCallConfig {
                ice_policy: RtcIcePolicy::AllowDirectWithWarning,
                ..RtcCallConfig::default()
            };
            let localhost = std::net::Ipv4Addr::LOCALHOST.into();
            CallEngine(blackhawk_rtc::CallEngine::with_bind_ip(config, None, localhost).unwrap())
        };
        let (caller, callee) = (engine(), engine());
        caller
            .start_outgoing("fedcba9876543210".into(), true)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut at_caller, mut at_callee) = (caller.poll(), callee.poll());
        while !(at_caller.media_linked && at_callee.sas_code.is_some()) {
            assert!(Instant::now() < deadline, "{at_caller:?} {at_callee:?}");
            for wire in at_caller.outgoing_signals {
                callee.apply_signal(wire).unwrap();
            }
            for wire in at_callee.outgoing_signals {
                caller.apply_signal(wire).unwrap();
            }
            if at_callee.state == RtcEngineCallState::Ringing {
                callee.accept_incoming(true).unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
            (at_caller, at_callee) = (caller.poll(), callee.poll());
        }
        assert_eq!(at_caller.sas_code, at_callee.sas_code);
        assert!(at_callee.video_bitrate_bps > 0);

        // A 1 kHz square wave, as the apps' audio code hands it over.
        let pcm: Vec<u8> = (0..960)
            .flat_map(|i| (if i / 24 % 2 == 0 { 8_000i16 } else { -8_000 }).to_le_bytes())
            .collect();
        let sent = RtcVideoFrame {
            keyframe: true,
            timestamp_us: 1_000_000,
            rotation: RtcVideoRotation::Deg270,
            payload: vec![
                0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, 0, 0, 0, 1,
                0x65, 0x88, 0x84, 0x21,
            ],
        };
        caller.push_video(sent.clone()).unwrap();
        let mut loudest = 0;
        for _ in 0..30 {
            caller.push_audio(pcm.clone()).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let heard = callee.pull_audio().unwrap();
            assert_eq!(heard.len(), pcm.len());
            let peak = heard
                .as_chunks::<2>()
                .0
                .iter()
                .map(|s| i16::from_le_bytes(*s).unsigned_abs());
            loudest = loudest.max(peak.max().unwrap());
        }
        assert!(loudest > 4_000, "heard only {loudest}");
        let got = callee.pop_video().expect("the picture");
        assert_eq!(
            (got.keyframe, got.rotation, got.payload),
            (true, sent.rotation, sent.payload)
        );

        for bad in [vec![0u8; 1919], vec![0; 1918], Vec::new()] {
            assert!(matches!(
                caller.push_audio(bad),
                Err(RtcEngineError::MediaError(_))
            ));
        }

        assert!(caller.end().is_some());
        while callee.poll().state != RtcEngineCallState::Ended {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(callee.poll().end_reason, Some(RtcCallEndReason::PeerHungUp));
        assert_eq!(callee.pull_audio(), None);
    }

    fn relay_cfg(port: u16, user: Option<&str>, pass: Option<&str>) -> RtcEngineConfig {
        RtcEngineConfig {
            ice_policy: RtcEngineIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            disable_direct_connection: false,
            turn_credentials: Some(RtcTurnCredentials {
                username: "1700003600:nhuser".into(),
                credential: "c29tZS1obWFjLXNlY3JldA==".into(),
            }),
            relay_socks_port: Some(port),
            relay_socks_username: user.map(SecretString::from),
            relay_socks_password: pass.map(SecretString::from),
        }
    }

    #[test]
    fn ffi_relay_socks_credentials_reach_the_relay_proxy() {
        let cfg = relay_cfg(9150, Some("0123456789abcdef"), Some("socks-pass-0123"));
        let (rtc_cfg, turn) = cfg.into_call_config();
        assert_eq!(
            rtc_cfg.relay_proxy,
            Some(RelayProxy::with_auth(
                "127.0.0.1:9150".parse().unwrap(),
                "0123456789abcdef",
                "socks-pass-0123",
            ))
        );
        let turn = turn.unwrap();
        assert_eq!(turn.username, "1700003600:nhuser");
        assert_eq!(turn.credential, "c29tZS1obWFjLXNlY3JldA==");
        assert_eq!(rtc_cfg.validate(), Ok(()));

        // Without a port there is no proxy, whatever credentials were given.
        let mut no_port = relay_cfg(9150, Some("u"), Some("p"));
        no_port.relay_socks_port = None;
        assert_eq!(no_port.into_call_config().0.relay_proxy, None);
    }

    #[test]
    fn ffi_relay_engine_with_socks_credentials_constructs() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let engine = CallEngine::new(relay_cfg(port, Some("user"), Some("pass")));
        assert!(engine.is_ok(), "{:?}", engine.err());
    }

    #[test]
    fn ffi_half_or_oversized_socks_credentials_are_config_errors() {
        for (user, pass) in [
            (Some("user"), None),
            (None, Some("pass")),
            (Some(""), Some("pass")),
        ] {
            let res = CallEngine::new(relay_cfg(9, user, pass));
            assert!(
                matches!(res, Err(RtcEngineError::ConfigError(_))),
                "{user:?}/{pass:?}"
            );
        }
        let long = "p".repeat(256);
        let res = CallEngine::new(relay_cfg(9, Some("u"), Some(&long)));
        assert!(matches!(res, Err(RtcEngineError::ConfigError(_))));
    }

    #[test]
    fn ffi_debug_output_never_contains_secrets() {
        let mut cfg = relay_cfg(9150, Some("socks-user-77"), Some("socks-pass-88"));
        cfg.ice_servers
            .push("turn:uriuser:uri?pass/9@x@turn.test:3478".into());
        let shown = format!("{cfg:?}");
        for secret in [
            "socks-user-77",
            "socks-pass-88",
            "nhuser",
            "c29tZS1obWFjLXNlY3JldA",
            "uriuser",
            "uri?pass",
            "pass/9",
        ] {
            assert!(!shown.contains(secret), "{secret} leaked: {shown}");
        }
        assert!(shown.contains("turn:<redacted>@turn.test:3478"));
        assert!(shown.contains("9150"));
        assert_eq!(format!("{:?}", SecretString::from("hunter2")), REDACTED);
    }

    #[test]
    fn ffi_secret_string_and_config_cross_the_ffi_unchanged() {
        use uniffi::{Lift, Lower};
        let buf = <SecretString as Lower<crate::UniFfiTag>>::lower(SecretString::from("s3cr3t"));
        let back = <SecretString as Lift<crate::UniFfiTag>>::try_lift(buf).unwrap();
        assert_eq!(back.expose(), "s3cr3t");

        let cfg = relay_cfg(9150, Some("user"), Some("pass"));
        let buf = <RtcEngineConfig as Lower<crate::UniFfiTag>>::lower(cfg.clone());
        let back = <RtcEngineConfig as Lift<crate::UniFfiTag>>::try_lift(buf).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn redact_uri_userinfo_keeps_the_host() {
        assert_eq!(
            redact_uri_userinfo("turns:a:b@turn.test:443?transport=tcp"),
            "turns:<redacted>@turn.test:443?transport=tcp"
        );
        assert_eq!(
            redact_uri_userinfo("turn:a:p?q@r/s@turn.test"),
            "turn:<redacted>@turn.test"
        );
        assert_eq!(
            redact_uri_userinfo("turn:turn.test:3478"),
            "turn:turn.test:3478"
        );
    }
}
