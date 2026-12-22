//! Source-reproducible 1:1 voice and video calls for Nighthawk.
//!
//! [`CallEngine`] runs one call. Signaling travels inside DarkIRC NHDR1 DMs as
//! `NHCALL2:` frames ([`signaling`]), media is DTLS-SRTP over ICE, and the
//! default policy sends it through a TURN relay only, without Google STUN or
//! proprietary prebuilt WebRTC binaries.

mod audio;
mod engine;
mod media;
mod session;
pub mod signaling;
mod turn;
mod turn_stream;

pub use engine::CallEngine;
pub use media::{
    EncodedVideoFrame, TurnCredentials, VideoRotation, AUDIO_FRAME_SAMPLES_20MS,
    AUDIO_SAMPLE_RATE_HZ,
};
pub use session::{CallEndReason, CallError, CallStatus};
pub use turn_stream::RelayProxy;

/// libFuzzer entry points for the `fuzz/` targets: crate-private parsers that
/// take network input. Only with the `fuzzing` feature; not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::audio::fuzz_playout as audio_playout;
    pub use crate::turn::fuzz_handle_packets as turn_handle_packets;
}

use thiserror::Error;

use crate::signaling::IceCandidateType;
use crate::turn::ParsedTurnUri;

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

/// How a [`CallEngine`] may reach the peer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtcCallConfig {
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
    fn has_tls_turn_server(&self) -> bool {
        self.turn_servers().any(|p| p.is_tls)
    }

    /// True when a plain UDP `turn:` server is configured: what the call's UDP
    /// socket uses without a relay proxy.
    fn has_plain_udp_turn_server(&self) -> bool {
        self.turn_servers().any(|p| p.is_plain_udp())
    }

    fn turn_servers(&self) -> impl Iterator<Item = ParsedTurnUri> + '_ {
        self.ice_servers
            .iter()
            .filter_map(|raw| ParsedTurnUri::parse(raw))
            .filter(|p| p.is_relay)
    }

    /// True when direct P2P media candidates must be blocked and TURN relay is mandatory.
    pub fn requires_turn_relay(&self) -> bool {
        self.ice_policy == RtcIcePolicy::TurnRelayOnly || self.disable_direct_connection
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

    /// Whether a peer's candidate can be used. Relay-only packets always leave
    /// through our TURN server, so a peer that chose to show its public address
    /// can be reached there. Its private one means nothing to the server.
    fn accepts_remote_candidate(&self, kind: IceCandidateType) -> bool {
        !self.requires_turn_relay() || kind != IceCandidateType::Host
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay-only config without a proxy: one plain UDP TURN server.
    fn udp_relay_cfg() -> RtcCallConfig {
        RtcCallConfig {
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turn:turn.nighthawkapps.com:3478".to_string()],
            disable_direct_connection: false,
            relay_proxy: None,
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
    fn default_policy_is_turn_relay_only() {
        assert_eq!(RtcIcePolicy::default(), RtcIcePolicy::TurnRelayOnly);
        let cfg = RtcCallConfig::default();
        assert_eq!(cfg.ice_policy, RtcIcePolicy::TurnRelayOnly);
        assert!(cfg.requires_turn_relay());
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
    fn rejects_stun_when_relay_only_and_sorts_turn_first() {
        let stun_cfg = RtcCallConfig {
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
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: vec!["stun:turn.nighthawkapps.com:3478".to_string()],
            disable_direct_connection: true,
            relay_proxy: None,
        };
        assert!(matches!(
            direct_disabled_cfg.validate(),
            Err(RtcConfigError::StunDisallowedInRelayPolicy(_))
        ));
        assert!(!direct_disabled_cfg.accepts_remote_candidate(IceCandidateType::Host));
        assert!(direct_disabled_cfg.accepts_remote_candidate(IceCandidateType::Relay));

        // When AllowDirectWithWarning has both STUN and TURN, TURN relays sort first and are preferred.
        let mixed_cfg = RtcCallConfig {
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
        assert_eq!(
            mixed_cfg.preferred_ice_servers(),
            vec![
                "turns:turn.nighthawkapps.com:443?transport=tcp".to_string(),
                "turn:turn.nighthawkapps.com:3478?transport=udp".to_string(),
                "stun:stun.nighthawkapps.com:3478".to_string(),
            ]
        );
    }
}
