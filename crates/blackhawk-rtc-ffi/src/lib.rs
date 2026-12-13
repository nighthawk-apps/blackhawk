//! Isolated UniFFI bindings for [`blackhawk_rtc::LiveCallSession`].
//!
//! Kept in a standalone cdylib/staticlib crate so wallet FFI (`crates/blackhawk`)
//! does not pull in WebRTC/DTLS/Opus symbols unless a mobile client links `blackhawk_rtc`.

#![allow(clippy::large_const_arrays)]

use std::fmt;
use std::sync::Mutex;

use blackhawk_rtc::{
    derive_call_sas as core_derive_call_sas, LiveCallSession, LiveSessionError, RelayProxy,
    RtcCallConfig, RtcCallState, RtcIcePolicy, RtcMediaKind, TurnCredentials, VideoCodec,
    VideoFrameEncoded,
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

/// `turn:user:pass@host` is shown as `turn:<redacted>@host`.
fn redact_uri_userinfo(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return uri.to_string();
    };
    let slashes = if rest.starts_with("//") { "//" } else { "" };
    let rest = &rest[slashes.len()..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}:{slashes}{REDACTED}{}", &rest[at..]),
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

impl From<LiveSessionError> for RtcEngineError {
    fn from(err: LiveSessionError) -> Self {
        match err {
            LiveSessionError::Config(e) => Self::ConfigError(e.to_string()),
            LiveSessionError::Signal(e) => Self::SignalError(e.to_string()),
            LiveSessionError::InvalidState(s) => Self::InvalidState(format!("{s:?}")),
            LiveSessionError::InvalidPcmFrame | LiveSessionError::InvalidVideoFrame => {
                Self::MediaError(err.to_string())
            }
            LiveSessionError::Opus(msg) => Self::MediaError(msg),
            LiveSessionError::Io(e) => Self::TransportError(e.to_string()),
            LiveSessionError::Rtc(e) => Self::TransportError(e.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcEngineIcePolicy {
    TurnRelayOnly,
    AllowDirectWithWarning,
}

impl From<RtcEngineIcePolicy> for RtcIcePolicy {
    fn from(value: RtcEngineIcePolicy) -> Self {
        match value {
            RtcEngineIcePolicy::TurnRelayOnly => Self::TurnRelayOnly,
            RtcEngineIcePolicy::AllowDirectWithWarning => Self::AllowDirectWithWarning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcEngineCallState {
    Idle,
    Offering,
    Ringing,
    Connecting,
    Active,
    Ended,
}

impl From<RtcCallState> for RtcEngineCallState {
    fn from(value: RtcCallState) -> Self {
        match value {
            RtcCallState::Idle => Self::Idle,
            RtcCallState::Offering => Self::Offering,
            RtcCallState::Ringing => Self::Ringing,
            RtcCallState::Connecting => Self::Connecting,
            RtcCallState::Active => Self::Active,
            RtcCallState::Ended => Self::Ended,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcVideoCodec {
    H264,
}

impl From<RtcVideoCodec> for VideoCodec {
    fn from(value: RtcVideoCodec) -> Self {
        match value {
            RtcVideoCodec::H264 => Self::H264,
        }
    }
}

impl From<VideoCodec> for RtcVideoCodec {
    fn from(value: VideoCodec) -> Self {
        match value {
            VideoCodec::H264 => Self::H264,
        }
    }
}

/// Coturn REST credentials. Every field that holds a secret is a
/// [`SecretString`], so the record is wiped on drop and `Debug` hides them.
#[derive(Clone, PartialEq, Eq)]
pub struct RtcTurnCredentials {
    pub username: SecretString,
    pub credential: SecretString,
    pub ttl_s: u64,
}

impl ZeroizeOnDrop for RtcTurnCredentials {}

impl fmt::Debug for RtcTurnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtcTurnCredentials")
            .field("username", &REDACTED)
            .field("credential", &REDACTED)
            .field("ttl_s", &self.ttl_s)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RtcEngineConfig {
    pub video: bool,
    pub ice_policy: RtcEngineIcePolicy,
    pub ice_servers: Vec<String>,
    pub disable_direct_connection: bool,
    pub turn_credentials: Option<RtcTurnCredentials>,
    /// Local Tor or Nym SOCKS5 port: reach TURN over TLS (`turns:`) through it.
    pub relay_socks_port: Option<u16>,
    /// RFC 1929 username for that proxy. Blackhawk's in-process Tor and Nym
    /// proxies require it (`current_socks_auth()`); set both or neither.
    pub relay_socks_username: Option<String>,
    /// RFC 1929 password for that proxy. Moved into a [`RelayProxy`], which
    /// wipes it on drop; never printed by `Debug`.
    pub relay_socks_password: Option<String>,
}

impl fmt::Debug for RtcEngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ice_servers: Vec<String> = self
            .ice_servers
            .iter()
            .map(|uri| redact_uri_userinfo(uri))
            .collect();
        f.debug_struct("RtcEngineConfig")
            .field("video", &self.video)
            .field("ice_policy", &self.ice_policy)
            .field("ice_servers", &ice_servers)
            .field("disable_direct_connection", &self.disable_direct_connection)
            .field("turn_credentials", &self.turn_credentials)
            .field("relay_socks_port", &self.relay_socks_port)
            .field(
                "relay_socks_username",
                &self.relay_socks_username.as_ref().map(|_| REDACTED),
            )
            .field(
                "relay_socks_password",
                &self.relay_socks_password.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

impl RtcEngineConfig {
    /// The core session config and TURN credentials. Secrets are moved, not
    /// copied, into core types that wipe them on drop.
    fn into_call_config(mut self) -> (RtcCallConfig, Option<TurnCredentials>) {
        let mut socks_username = self.relay_socks_username.take();
        let mut socks_password = self.relay_socks_password.take();
        let relay_proxy = self.relay_socks_port.map(|port| RelayProxy {
            socks_addr: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            socks_username: socks_username.take(),
            socks_password: socks_password.take(),
        });
        // Credentials without a port are unused: wipe them now.
        socks_username.zeroize();
        socks_password.zeroize();
        let turn_credentials = self.turn_credentials.take().map(|mut c| TurnCredentials {
            username: c.username.take(),
            credential: c.credential.take(),
            ttl_s: c.ttl_s,
        });
        let rtc_cfg = RtcCallConfig {
            media_kind: if self.video {
                RtcMediaKind::AudioVideo
            } else {
                RtcMediaKind::AudioOnly
            },
            ice_policy: self.ice_policy.into(),
            ice_servers: self.ice_servers,
            disable_direct_connection: self.disable_direct_connection,
            relay_proxy,
        };
        (rtc_cfg, turn_credentials)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcVideoFrame {
    pub codec: RtcVideoCodec,
    pub keyframe: bool,
    pub timestamp_90khz: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcPollResult {
    pub state: RtcEngineCallState,
    pub media_linked: bool,
    pub outgoing_signals: Vec<String>,
    pub sas_code: Option<String>,
    pub remote_ufrag: String,
    pub remote_dtls_fp_hex: String,
    pub remote_candidate_count: u32,
    pub audio_tx_frames: u64,
    pub audio_rx_frames: u64,
    pub video_tx_frames: u64,
    pub video_rx_frames: u64,
}

pub struct CallEngine {
    inner: Mutex<LiveCallSession>,
}

impl CallEngine {
    pub fn new(config: RtcEngineConfig) -> Result<Self, RtcEngineError> {
        let (rtc_cfg, turn_creds) = config.into_call_config();
        let session = LiveCallSession::new(rtc_cfg, turn_creds)?;
        Ok(Self {
            inner: Mutex::new(session),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_loopback(config: RtcEngineConfig) -> Result<Self, RtcEngineError> {
        let (mut rtc_cfg, _) = config.into_call_config();
        rtc_cfg.relay_proxy = None;
        let session = LiveCallSession::new_with_bind_ip(
            rtc_cfg,
            None,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )?;
        Ok(Self {
            inner: Mutex::new(session),
        })
    }

    pub fn local_dtls_fingerprint_hex(&self) -> String {
        self.lock_inner().local_dtls_fingerprint_hex().to_string()
    }

    pub fn local_ice_ufrag(&self) -> String {
        self.lock_inner().local_ice_ufrag().to_string()
    }

    pub fn start_outgoing(
        &self,
        call_id: String,
        now_unix_s: u64,
        video: bool,
    ) -> Result<String, RtcEngineError> {
        Ok(self
            .lock_inner()
            .start_outgoing(call_id, now_unix_s, video)?)
    }

    pub fn accept_incoming(
        &self,
        now_unix_s: u64,
        accept_video: bool,
    ) -> Result<Option<String>, RtcEngineError> {
        match self.lock_inner().accept_incoming(now_unix_s, accept_video) {
            Ok(answer) => Ok(Some(answer)),
            Err(LiveSessionError::Signal(blackhawk_rtc::SignalError::Malformed)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn apply_signal(
        &self,
        wire: String,
        now_unix_s: u64,
    ) -> Result<Vec<String>, RtcEngineError> {
        Ok(self.lock_inner().apply_signal(&wire, now_unix_s)?)
    }

    pub fn set_muted(&self, muted: bool) {
        self.lock_inner().set_muted(muted);
    }

    pub fn set_video_enabled(&self, enabled: bool) {
        self.lock_inner().set_video_enabled(enabled);
    }

    pub fn push_pcm_20ms(
        &self,
        samples: Vec<i16>,
        timestamp_ms: u64,
    ) -> Result<(), RtcEngineError> {
        Ok(self.lock_inner().push_pcm_20ms(&samples, timestamp_ms)?)
    }

    pub fn pop_pcm_20ms(&self) -> Option<Vec<i16>> {
        self.lock_inner().pop_pcm_20ms()
    }

    pub fn push_encoded_video(&self, frame: RtcVideoFrame) -> Result<(), RtcEngineError> {
        Ok(self.lock_inner().push_encoded_video(VideoFrameEncoded {
            codec: frame.codec.into(),
            keyframe: frame.keyframe,
            timestamp_90khz: frame.timestamp_90khz,
            payload: frame.payload,
        })?)
    }

    pub fn pop_encoded_video(&self) -> Option<RtcVideoFrame> {
        self.lock_inner()
            .pop_encoded_video()
            .map(|f| RtcVideoFrame {
                codec: f.codec.into(),
                keyframe: f.keyframe,
                timestamp_90khz: f.timestamp_90khz,
                payload: f.payload,
            })
    }

    pub fn poll(&self, now_unix_s: u64) -> RtcPollResult {
        let res = self.lock_inner().poll(now_unix_s);
        RtcPollResult {
            state: res.state.into(),
            media_linked: res.media_linked,
            outgoing_signals: res.outgoing_signals,
            sas_code: res.sas_code,
            remote_ufrag: res.remote_ufrag,
            remote_dtls_fp_hex: res.remote_dtls_fp_hex,
            remote_candidate_count: res.remote_candidate_count as u32,
            audio_tx_frames: res.audio_tx_frames,
            audio_rx_frames: res.audio_rx_frames,
            video_tx_frames: res.video_tx_frames,
            video_rx_frames: res.video_rx_frames,
        }
    }

    pub fn end(&self, now_unix_s: u64) -> Option<String> {
        self.lock_inner().end(now_unix_s)
    }

    pub fn regather_ice(&self, now_unix_s: u64) -> Vec<String> {
        self.lock_inner().regather_ice(now_unix_s)
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, LiveCallSession> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub fn rtc_engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub fn derive_call_sas(call_id: String, fp_a: String, fp_b: String) -> Option<String> {
    core_derive_call_sas(&call_id, &fp_a, &fp_b)
}

uniffi::include_scaffolding!("blackhawk_rtc");

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn ffi_call_engine_default_constructor_produces_real_dtls_fingerprint() {
        let cfg = RtcEngineConfig {
            video: false,
            ice_policy: RtcEngineIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            turn_credentials: None,
            relay_socks_port: None,
            relay_socks_username: None,
            relay_socks_password: None,
        };
        let engine = CallEngine::new(cfg).unwrap();
        let fp = engine.local_dtls_fingerprint_hex();
        assert_eq!(fp.len(), 64);
        assert_ne!(fp, "00".repeat(32));
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let offer = engine
            .start_outgoing("0123456789abcdef".into(), now_s, false)
            .unwrap();
        assert!(offer.starts_with("NHCALL1:O|0123456789abcdef|"));
        let res = engine.poll(now_s);
        assert_eq!(res.outgoing_signals.len(), 1);
        assert!(res.outgoing_signals[0].starts_with("NHCALL1:C|0123456789abcdef|"));
    }

    #[test]
    fn ffi_call_engine_end_to_end_audio_and_video() {
        let cfg = RtcEngineConfig {
            video: true,
            ice_policy: RtcEngineIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            turn_credentials: None,
            relay_socks_port: None,
            relay_socks_username: None,
            relay_socks_password: None,
        };
        let caller = CallEngine::new_loopback(cfg.clone()).unwrap();
        let callee = CallEngine::new_loopback(cfg).unwrap();

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let offer = caller
            .start_outgoing("fedcba9876543210".into(), now_s, true)
            .unwrap();
        let p_c = caller.poll(now_s);
        assert_eq!(p_c.outgoing_signals.len(), 1);

        let ringing = callee.apply_signal(offer, now_s).unwrap();
        assert_eq!(ringing.len(), 1);
        let _ = callee
            .apply_signal(p_c.outgoing_signals[0].clone(), now_s)
            .unwrap();
        let answer = callee.accept_incoming(now_s, true).unwrap().unwrap();
        let p_b = callee.poll(now_s);
        assert_eq!(p_b.outgoing_signals.len(), 1);

        let _ = caller.apply_signal(ringing[0].clone(), now_s).unwrap();
        let _ = caller.apply_signal(answer, now_s).unwrap();
        let _ = caller
            .apply_signal(p_b.outgoing_signals[0].clone(), now_s)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let r1 = caller.poll(now_s);
            let r2 = callee.poll(now_s);
            if r1.media_linked && r2.media_linked {
                assert_eq!(r1.sas_code, r2.sas_code);
                assert!(r1.sas_code.is_some());
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        assert!(caller.poll(now_s).media_linked);
        assert!(callee.poll(now_s).media_linked);

        let pcm = vec![1200i16; 960];
        for i in 0..5u64 {
            caller.push_pcm_20ms(pcm.clone(), i * 20).unwrap();
            let _ = caller.poll(now_s);
            let _ = callee.poll(now_s);
        }
        assert!(caller.poll(now_s).audio_tx_frames >= 5);

        let idr = RtcVideoFrame {
            codec: RtcVideoCodec::H264,
            keyframe: true,
            timestamp_90khz: 90_000,
            payload: vec![0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21],
        };
        caller.push_encoded_video(idr.clone()).unwrap();
        let mut rx_vid = None;
        for _ in 0..40 {
            let _ = caller.poll(now_s);
            let _ = callee.poll(now_s);
            if let Some(v) = callee.pop_encoded_video() {
                rx_vid = Some(v);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(rx_vid.unwrap().payload, idr.payload);
        let initial_sas = caller.poll(now_s).sas_code;
        let regathered = caller.regather_ice(now_s + 2);
        assert!(!regathered.is_empty());
        assert!(regathered[0].starts_with("NHCALL1:C|"));
        assert!(caller.poll(now_s + 2).media_linked);
        assert_eq!(caller.poll(now_s + 2).sas_code, initial_sas);
        assert!(caller.end(now_s).is_some());
    }

    fn relay_cfg(port: u16, user: Option<&str>, pass: Option<&str>) -> RtcEngineConfig {
        RtcEngineConfig {
            video: false,
            ice_policy: RtcEngineIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            disable_direct_connection: false,
            turn_credentials: Some(RtcTurnCredentials {
                username: "1700003600:nhuser".into(),
                credential: "c29tZS1obWFjLXNlY3JldA==".into(),
                ttl_s: 600,
            }),
            relay_socks_port: Some(port),
            relay_socks_username: user.map(str::to_owned),
            relay_socks_password: pass.map(str::to_owned),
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
            .push("turn:uriuser:uripass@turn.test:3478".into());
        let shown = format!("{cfg:?}");
        for secret in [
            "socks-user-77",
            "socks-pass-88",
            "nhuser",
            "c29tZS1obWFjLXNlY3JldA",
            "uriuser",
            "uripass",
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
            redact_uri_userinfo("turn://a@turn.test"),
            "turn://<redacted>@turn.test"
        );
        assert_eq!(
            redact_uri_userinfo("turn:turn.test:3478"),
            "turn:turn.test:3478"
        );
        assert_eq!(
            redact_uri_userinfo("turn:turn.test/path@x"),
            "turn:turn.test/path@x"
        );
    }
}
