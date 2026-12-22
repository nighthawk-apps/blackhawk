//! One live 1:1 call: signaling state, ICE and DTLS-SRTP (`str0m`), TURN,
//! speech and H.264 video. [`CallSession`] does no waiting of its own;
//! [`crate::engine`] feeds it packets and time.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use sha2::{Digest, Sha256};
use str0m::bwe::{Bitrate, BweKind};
use str0m::crypto::Fingerprint;
use str0m::format::Codec;
use str0m::media::{Frequency, KeyframeRequestKind, MediaData, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{Protocol, Receive, Transmit};
use str0m::rtp::{Ssrc, VideoOrientation};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig, RtcError};
use thiserror::Error;

use crate::audio::{silence, PlayoutBuffer, SpeechEncoder};
use crate::media::{
    CallBeacon, EncodedVideoFrame, TurnCredentials, VideoRotation, AUDIO_FRAME_SAMPLES_20MS,
};
use crate::signaling::{
    derive_call_sas, CallBody, CallFrame, IceCandidate, IceCandidateType, MediaParams, SasNonce,
    SasShare, SignalError,
};
use crate::turn::{any_ip, source_ip, StunBinding, TurnClient};
use crate::turn_stream::TurnStream;
use crate::{RtcCallConfig, RtcCallState, RtcConfigError};

/// Most remote ICE candidates kept per call. A 1:1 call needs a handful; the
/// cap stops a peer (or a replayed DAG) trickling candidates without bound.
const MAX_REMOTE_CANDIDATES: usize = 64;
/// Received video frames waiting for the app (one second at 30 fps).
const MAX_VIDEO_QUEUE: usize = 30;

const PT_H264: u8 = 100;
const PT_H264_RESEND: u8 = 101;

/// Rate assumed until the network has been measured.
const START_BITRATE_BPS: u64 = 400_000;
/// Speech with its packet headers, set aside before video gets its share.
const AUDIO_BITRATE_BPS: u64 = 60_000;
const MIN_VIDEO_BITRATE_BPS: u64 = 100_000;
const MAX_VIDEO_BITRATE_BPS: u64 = 1_500_000;
/// Tor and Nym routes stall when pushed harder.
const MAX_PROXIED_VIDEO_BITRATE_BPS: u64 = 400_000;

/// Gap between requests for a fresh video frame.
const KEYFRAME_RETRY: Duration = Duration::from_millis(500);
/// An answered call that has not connected by then never will.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
/// A connected call without a working path for this long is over.
const LOST_TIMEOUT: Duration = Duration::from_secs(30);
/// A changed [`CallBeacon`] is repeated after 50 ms, 100 ms, 200 ms and so on,
/// then once a second.
const BEACON_FIRST_REPEAT: Duration = Duration::from_millis(50);
const BEACON_INTERVAL: Duration = Duration::from_secs(1);
/// How long a caller may take to reveal its safety-code nonce once the call is
/// encrypted. It normally arrives with the first packets.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the transport outlives the call: enough to say goodbye four times.
const GOODBYE_LINGER: Duration = Duration::from_millis(500);
/// Minimum gap between redials of a dropped relay-proxy stream.
const TURN_STREAM_REDIAL: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum CallError {
    #[error("invalid RTC configuration: {0}")]
    Config(#[from] RtcConfigError),
    #[error("signaling error: {0}")]
    Signal(#[from] SignalError),
    #[error("invalid call state for operation: {0:?}")]
    InvalidState(RtcCallState),
    #[error("UDP socket bind/IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WebRTC engine error: {0}")]
    Rtc(#[from] RtcError),
    #[error("Opus codec error: {0}")]
    Opus(#[from] opus_pure::Error),
    #[error("invalid PCM frame (expected 48 kHz mono 960 samples)")]
    InvalidPcmFrame,
}

/// Why a call is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEndReason {
    /// This side hung up or declined.
    Local,
    PeerHungUp,
    PeerRejected,
    /// The media path never came up, or was lost for too long.
    ConnectionLost,
    /// The caller did not reveal the safety-code nonce it had committed to:
    /// somebody is tampering with the call.
    VerificationFailed,
}

/// What the app shows and does, read at a leisurely pace with
/// [`crate::CallEngine::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallStatus {
    pub state: RtcCallState,
    pub end_reason: Option<CallEndReason>,
    pub media_linked: bool,
    /// Six digits to compare by voice. An active call always has them.
    pub sas_code: Option<String>,
    pub peer_muted: bool,
    pub peer_camera_on: bool,
    /// The peer cannot decode our video until it gets a keyframe.
    pub keyframe_wanted: bool,
    /// What the video encoder should aim for right now.
    pub video_bitrate_bps: u32,
    /// `NHCALL2:` frames to send to the peer over DarkIRC, in order.
    pub outgoing_signals: Vec<String>,
}

struct CallInfo {
    id: String,
    incoming: bool,
}

/// One call, from its offer to its end. A session is never reused: its DTLS
/// certificate, ICE credentials and safety-code nonce belong to this call.
pub(crate) struct CallSession {
    config: RtcCallConfig,
    state: RtcCallState,
    end_reason: Option<CallEndReason>,
    call: Option<CallInfo>,
    local: MediaParams,
    remote: Option<MediaParams>,
    nonce: SasNonce,
    /// Callee only: what the caller's nonce must hash to.
    remote_commitment: Option<[u8; 32]>,
    sas_code: Option<String>,
    muted: bool,
    camera_on: bool,
    peer_muted: bool,
    peer_camera_on: bool,

    rtc: Rtc,
    /// The call's UDP socket. `None` in relay-proxy mode: TURN then runs over
    /// the Tor/Nym stream and nothing on the device listens for UDP.
    socket: Option<Arc<UdpSocket>>,
    local_addr: SocketAddr,
    turn: Option<TurnClient>,
    /// Relay-proxy mode: the TURN connection over Tor/Nym. `None` uses `socket`.
    turn_stream: Option<TurnStream>,
    /// Last time a dropped relay-proxy stream was redialled.
    turn_stream_redial_at: Option<Instant>,
    /// Our relay address as `str0m` knows it.
    relay_candidate: Option<Candidate>,
    /// Direct mode: looks up our public address.
    stun: Option<StunBinding>,
    /// Our candidates the peer has been told about.
    announced: Vec<IceCandidate>,
    remote_candidates: Vec<IceCandidate>,
    outgoing_signals: VecDeque<String>,
    next_timeout: Instant,

    dtls_connected: bool,
    media_linked: bool,
    /// Since when an answered call has been without a working path.
    unlinked_since: Option<Instant>,
    /// When the call ended and `str0m` can be shut down.
    close_at: Option<Instant>,
    closed: bool,
    /// Our and the peer's stream ids, once the call is answered.
    ssrcs: Option<[Ssrcs; 2]>,
    /// Counts changes of our mute, camera and end state.
    revision: u32,
    beacon_repeat: Duration,
    beacon_due: Option<Instant>,
    peer_revision: Option<u32>,

    audio_mid: Mid,
    video_mid: Mid,
    pt_opus: Pt,
    encoder: SpeechEncoder,
    playout: PlayoutBuffer,
    audio_samples_sent: u64,
    video_queue: VecDeque<EncodedVideoFrame>,
    /// Received video cannot be decoded before the next keyframe.
    video_broken: bool,
    keyframe_asked_at: Option<Instant>,
    keyframe_wanted: bool,
    video_bitrate_bps: u64,
    /// UDP packets dropped under relay-only because they did not come from
    /// the TURN server.
    dropped_unsolicited: u64,
}

impl CallSession {
    /// A session on an ephemeral UDP port of `bind_ip`, or without it of any
    /// address that reaches the server. In relay-proxy mode no UDP socket is
    /// bound.
    pub(crate) fn new(
        config: RtcCallConfig,
        turn_credentials: Option<&TurnCredentials>,
        bind_ip: Option<IpAddr>,
    ) -> Result<Self, CallError> {
        config.validate()?;
        let relay_only = config.requires_turn_relay();
        let ice_servers = config.preferred_ice_servers();
        let turn = match config.relay_proxy {
            Some(_) => TurnClient::from_config_for_stream(&ice_servers, turn_credentials),
            None => TurnClient::from_config(&ice_servers, turn_credentials),
        };
        // Fail closed: a relay-only call without a TURN client could never connect.
        if relay_only && turn.is_none() {
            return Err(RtcConfigError::NoUsableTurnServer.into());
        }
        // Relay-only never asks for our public address, let alone sends it.
        let stun = if relay_only {
            None
        } else {
            StunBinding::from_config(&ice_servers)
        };
        let turn_stream = match (
            &config.relay_proxy,
            turn.as_ref().and_then(TurnClient::stream_target),
        ) {
            (Some(proxy), Some(target)) => Some(TurnStream::connect(proxy, target.clone())),
            _ => None,
        };

        let (socket, local_addr) = if config.relay_proxy.is_some() {
            (None, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        } else {
            // One socket speaks one address family, and it has to be the server's.
            let server = turn.as_ref().map(TurnClient::server_addr);
            let server = server.or_else(|| stun.as_ref().map(StunBinding::server_addr));
            let bind_ip = bind_ip.unwrap_or_else(|| any_ip(server.is_some_and(|s| s.is_ipv6())));
            let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
            let bound = socket.local_addr()?;
            let ip = if bound.ip().is_unspecified() {
                discover_local_ip(bound.is_ipv6())
            } else {
                bound.ip()
            };
            (Some(Arc::new(socket)), SocketAddr::new(ip, bound.port()))
        };

        let now = Instant::now();
        let ice_ufrag = random_alnum(8);
        let ice_pwd = random_alnum(24);
        let mut rtc_config = RtcConfig::new()
            .set_local_ice_credentials(str0m::ice::IceCreds {
                ufrag: ice_ufrag.clone(),
                pass: ice_pwd.clone(),
            })
            // PlayoutBuffer does its own reordering.
            .set_reordering_size_audio(0)
            .enable_bwe(Some(Bitrate::bps(START_BITRATE_BPS)));
        let codecs = rtc_config.codec_config();
        codecs.clear();
        codecs.enable_opus(true, false);
        codecs.add_h264(PT_H264.into(), Some(PT_H264_RESEND.into()), true, 0x42e01f);
        let pt_opus = codecs
            .find(|p| p.spec().codec == Codec::Opus)
            .map_or(111.into(), |p| p.pt());
        let mut rtc = rtc_config.build(now);
        let dtls_fp = rtc
            .direct_api()
            .local_dtls_fingerprint()
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| RtcError::RemoteSdp("DTLS fingerprint is not SHA-256".into()))?;
        if !relay_only {
            rtc.add_local_candidate(Candidate::host(local_addr, "udp").map_err(RtcError::Ice)?);
        }

        let mut session = Self {
            config,
            state: RtcCallState::Idle,
            end_reason: None,
            call: None,
            local: MediaParams {
                video: false,
                ice_ufrag,
                ice_pwd,
                dtls_fp,
            },
            remote: None,
            nonce: SasNonce::random(),
            remote_commitment: None,
            sas_code: None,
            muted: false,
            camera_on: false,
            peer_muted: false,
            peer_camera_on: false,
            rtc,
            socket,
            local_addr,
            turn,
            turn_stream,
            turn_stream_redial_at: None,
            relay_candidate: None,
            stun,
            announced: Vec::new(),
            remote_candidates: Vec::new(),
            outgoing_signals: VecDeque::new(),
            next_timeout: now,
            dtls_connected: false,
            media_linked: false,
            unlinked_since: None,
            close_at: None,
            closed: false,
            ssrcs: None,
            revision: 0,
            beacon_repeat: BEACON_FIRST_REPEAT,
            beacon_due: None,
            peer_revision: None,
            audio_mid: Mid::from("aud"),
            video_mid: Mid::from("vid"),
            pt_opus,
            encoder: SpeechEncoder::new()?,
            playout: PlayoutBuffer::new()?,
            audio_samples_sent: 0,
            video_queue: VecDeque::new(),
            video_broken: true,
            keyframe_asked_at: None,
            keyframe_wanted: false,
            video_bitrate_bps: START_BITRATE_BPS - AUDIO_BITRATE_BPS,
            dropped_unsolicited: 0,
        };
        session.flush(now);
        Ok(session)
    }

    // --- Signaling -------------------------------------------------------

    /// Place a call: the offer and our candidates go to `outgoing_signals`.
    pub(crate) fn start_outgoing(&mut self, call_id: &str, video: bool) -> Result<(), CallError> {
        if self.state != RtcCallState::Idle {
            return Err(CallError::InvalidState(self.state));
        }
        self.local.video = video;
        self.send_signal(
            call_id,
            CallBody::Offer {
                media: self.local.clone(),
                commitment: self.nonce.commitment(call_id),
            },
        )?;
        self.call = Some(CallInfo {
            id: call_id.to_string(),
            incoming: false,
        });
        self.camera_on = video;
        self.state = RtcCallState::Offering;
        self.announce_candidates();
        Ok(())
    }

    /// Take the ringing call. Video needs the caller to have offered it.
    pub(crate) fn accept_incoming(&mut self, video: bool) -> Result<(), CallError> {
        let (RtcCallState::Ringing, Some(call), Some(remote)) =
            (self.state, &self.call, &self.remote)
        else {
            return Err(CallError::InvalidState(self.state));
        };
        self.local.video = video && remote.video;
        let call_id = call.id.clone();
        self.send_signal(
            &call_id,
            CallBody::Answer {
                media: self.local.clone(),
                nonce: self.nonce,
            },
        )?;
        self.connect(self.local.video)
    }

    /// Apply an `NHCALL2:` frame from the peer. Frames for another call, or
    /// that make no sense in the current state, are ignored.
    pub(crate) fn apply_signal(&mut self, wire: &str) -> Result<(), CallError> {
        let frame = CallFrame::decode(wire, unix_now())?;
        if let CallBody::Offer { media, commitment } = frame.body {
            if self.state == RtcCallState::Idle {
                self.send_signal(&frame.call_id, CallBody::Ringing)?;
                self.call = Some(CallInfo {
                    id: frame.call_id,
                    incoming: true,
                });
                self.remote = Some(media);
                self.remote_commitment = Some(commitment);
                self.state = RtcCallState::Ringing;
            }
            return Ok(());
        }
        let ours = self.call.as_ref().is_some_and(|c| c.id == frame.call_id);
        if !ours || self.state == RtcCallState::Ended {
            return Ok(());
        }
        match frame.body {
            CallBody::Answer { media, nonce } if self.state == RtcCallState::Offering => {
                let caller = SasShare {
                    dtls_fp: self.local.dtls_fp,
                    nonce: self.nonce,
                };
                let callee = SasShare {
                    dtls_fp: media.dtls_fp,
                    nonce,
                };
                self.sas_code = Some(derive_call_sas(&frame.call_id, &caller, &callee));
                let video = self.camera_on && media.video;
                self.remote = Some(media);
                self.connect(video)?;
            }
            CallBody::Candidate(candidate) => self.add_remote_candidate(candidate),
            CallBody::Hangup => self.finish(CallEndReason::PeerHungUp, Instant::now()),
            CallBody::Reject => self.finish(CallEndReason::PeerRejected, Instant::now()),
            CallBody::Offer { .. } | CallBody::Answer { .. } | CallBody::Ringing => {}
        }
        Ok(())
    }

    /// Hang up or decline. The returned frame must also go out by DarkIRC, for
    /// a peer the encrypted goodbye cannot reach.
    pub(crate) fn end(&mut self) -> Option<String> {
        let body = match self.state {
            RtcCallState::Idle | RtcCallState::Ended => return None,
            RtcCallState::Ringing => CallBody::Reject,
            _ => CallBody::Hangup,
        };
        let call_id = self.call.as_ref()?.id.clone();
        self.finish(CallEndReason::Local, Instant::now());
        self.send_signal(&call_id, body).ok()?;
        self.outgoing_signals.pop_back()
    }

    fn send_signal(&mut self, call_id: &str, body: CallBody) -> Result<(), SignalError> {
        let wire = CallFrame {
            call_id: call_id.to_string(),
            unix_s: unix_now(),
            body,
        }
        .encode()?;
        self.outgoing_signals.push_back(wire);
        Ok(())
    }

    /// End the call. The transport stays up briefly to deliver the goodbye.
    fn finish(&mut self, reason: CallEndReason, now: Instant) {
        if self.state == RtcCallState::Ended {
            return;
        }
        self.state = RtcCallState::Ended;
        self.end_reason = Some(reason);
        self.media_linked = false;
        self.video_queue.clear();
        let peer_knows = matches!(
            reason,
            CallEndReason::PeerHungUp | CallEndReason::PeerRejected
        );
        if self.dtls_connected && !peer_knows {
            self.close_at = Some(now + GOODBYE_LINGER);
            self.send_changed_beacon(now);
        } else {
            self.close_at = Some(now);
        }
    }

    /// End the call because of something the peer has not noticed yet.
    fn abort(&mut self, reason: CallEndReason, now: Instant) {
        if self.state == RtcCallState::Ended {
            return;
        }
        if let Some(call_id) = self.call.as_ref().map(|c| c.id.clone()) {
            let _ = self.send_signal(&call_id, CallBody::Hangup);
        }
        self.finish(reason, now);
    }

    // --- Transport -------------------------------------------------------

    /// Our own addresses the policy lets the peer learn.
    fn local_candidates(&self) -> impl Iterator<Item = IceCandidate> {
        let host = (!self.config.requires_turn_relay()).then_some(IceCandidate {
            kind: IceCandidateType::Host,
            addr: self.local_addr,
        });
        let public = self.stun.as_ref().and_then(StunBinding::mapped_addr);
        let public = public
            .filter(|addr| *addr != self.local_addr)
            .map(|addr| IceCandidate {
                kind: IceCandidateType::ServerReflexive,
                addr,
            });
        let relay = self.turn.as_ref().and_then(TurnClient::relayed_addr);
        let relay = relay.map(|addr| IceCandidate {
            kind: IceCandidateType::Relay,
            addr,
        });
        [host, public, relay].into_iter().flatten()
    }

    /// Tell the peer about candidates it has not heard of. A callee's
    /// addresses stay private until it takes the call.
    fn announce_candidates(&mut self) {
        if !matches!(
            self.state,
            RtcCallState::Offering | RtcCallState::Connecting | RtcCallState::Active
        ) {
            return;
        }
        let Some(call_id) = self.call.as_ref().map(|c| c.id.clone()) else {
            return;
        };
        let new: Vec<IceCandidate> = self
            .local_candidates()
            .filter(|c| !self.announced.contains(c))
            .collect();
        for candidate in new {
            if self
                .send_signal(&call_id, CallBody::Candidate(candidate))
                .is_ok()
            {
                self.announced.push(candidate);
            }
        }
    }

    /// Both sides are known: declare media and start ICE and DTLS.
    fn connect(&mut self, video: bool) -> Result<(), CallError> {
        let (Some(call), Some(remote)) = (&self.call, &self.remote) else {
            return Err(CallError::InvalidState(self.state));
        };
        let is_caller = !call.incoming;
        let ssrcs = derive_ssrcs(&call.id, is_caller);
        let [mine, theirs] = &ssrcs;
        let mut api = self.rtc.direct_api();
        api.set_ice_controlling(is_caller);
        api.set_remote_ice_credentials(str0m::ice::IceCreds {
            ufrag: remote.ice_ufrag.clone(),
            pass: remote.ice_pwd.clone(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".to_string(),
            bytes: remote.dtls_fp.to_vec(),
        });
        api.start_dtls(is_caller)?;
        api.declare_media(self.audio_mid, MediaKind::Audio);
        api.declare_stream_tx(mine.audio, None, self.audio_mid, None);
        api.expect_stream_rx(theirs.audio, None, self.audio_mid, None);
        api.declare_media(self.video_mid, MediaKind::Video);
        api.declare_stream_tx(mine.video, Some(mine.resend), self.video_mid, None);
        api.expect_stream_rx(theirs.video, Some(theirs.resend), self.video_mid, None);
        api.enable_twcc_feedback();
        self.ssrcs = Some(ssrcs);

        let now = Instant::now();
        self.state = RtcCallState::Connecting;
        self.unlinked_since = Some(now);
        self.camera_on = video;
        self.peer_camera_on = video;
        self.update_wanted_bitrate();
        for candidate in self.remote_candidates.clone() {
            self.use_remote_candidate(candidate);
        }
        // Send our candidates again: DarkIRC may have lost the first ones.
        self.announced.clear();
        self.announce_candidates();
        self.advance(now);
        Ok(())
    }

    /// Keep a candidate the policy allows. Duplicates are dropped, and the
    /// list stops at [`MAX_REMOTE_CANDIDATES`].
    fn add_remote_candidate(&mut self, candidate: IceCandidate) {
        if !self.config.accepts_remote_candidate(candidate.kind)
            || self.remote_candidates.contains(&candidate)
            || self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES
        {
            return;
        }
        self.remote_candidates.push(candidate);
        // Until the call is answered there is nothing to connect with.
        if matches!(self.state, RtcCallState::Connecting | RtcCallState::Active) {
            self.use_remote_candidate(candidate);
            self.advance(Instant::now());
        }
    }

    fn use_remote_candidate(&mut self, IceCandidate { kind, addr }: IceCandidate) {
        self.permit_relay_peer(addr);
        let candidate = match kind {
            IceCandidateType::Host => Candidate::host(addr, "udp"),
            IceCandidateType::ServerReflexive => Candidate::server_reflexive(addr, addr, "udp"),
            IceCandidateType::Relay => Candidate::relayed(addr, addr, "udp"),
        };
        if let Ok(candidate) = candidate {
            self.rtc.add_remote_candidate(candidate);
        }
    }

    /// Let `addr` reach us through the TURN server, once there is an allocation.
    fn permit_relay_peer(&mut self, addr: SocketAddr) {
        let packet = self
            .turn
            .as_mut()
            .and_then(|turn| turn.build_create_permission(addr));
        if let Some(packet) = packet {
            self.send_turn(&packet);
        }
    }

    /// Run when an allocation appears (candidates that arrived earlier could
    /// not be permitted yet) and after a regather cleared the permissions.
    fn permit_remote_candidates(&mut self) {
        for candidate in self.remote_candidates.clone() {
            self.permit_relay_peer(candidate.addr);
        }
    }

    /// Send a TURN message over the relay-proxy stream when there is one, else
    /// over the call's UDP socket. Relay-proxy mode has no socket, so a TURN
    /// message is never sent in the clear if its stream is missing.
    fn send_turn(&self, packet: &[u8]) {
        let Some(turn) = &self.turn else { return };
        if let Some(stream) = &self.turn_stream {
            stream.send(packet);
        } else if let Some(socket) = &self.socket {
            let _ = socket.send_to(packet, turn.server_addr());
        }
    }

    /// Tor circuits and Nym routes drop. Redial a closed relay-proxy stream (at
    /// most every [`TURN_STREAM_REDIAL`]) and allocate again on the new one.
    fn redial_dropped_turn_stream(&mut self, now: Instant) {
        let closed = self.turn_stream.as_ref().is_some_and(TurnStream::is_closed);
        let due = self
            .turn_stream_redial_at
            .is_none_or(|at| now.duration_since(at) >= TURN_STREAM_REDIAL);
        if !closed || !due {
            return;
        }
        let (Some(proxy), Some(turn)) = (&self.config.relay_proxy, self.turn.as_mut()) else {
            return;
        };
        let Some(target) = turn.stream_target().cloned() else {
            return;
        };
        self.turn_stream = Some(TurnStream::connect(proxy, target));
        self.turn_stream_redial_at = Some(now);
        turn.reset_allocation();
    }

    /// Our TURN server gave us a relay address.
    fn use_relay_address(&mut self, relayed: SocketAddr, now: Instant) {
        if let Some(old) = self.relay_candidate.take() {
            self.rtc.direct_api().invalidate_candidate(&old);
        }
        if let Ok(candidate) = Candidate::relayed(relayed, self.local_addr, "udp") {
            self.rtc.add_local_candidate(candidate.clone());
            self.relay_candidate = Some(candidate);
        }
        self.permit_remote_candidates();
        self.announce_candidates();
        self.flush(now);
    }

    /// Feed one packet from the TURN server to the TURN client and, for relayed
    /// data, to `str0m`. False when it is not TURN traffic.
    fn handle_turn_packet(&mut self, source: SocketAddr, packet: &[u8], now: Instant) -> bool {
        let Some(turn) = self.turn.as_mut() else {
            return false;
        };
        match turn.handle_packet(source, packet) {
            Some(Ok((peer, inner))) => {
                let relayed = turn.relayed_addr().unwrap_or(self.local_addr);
                self.receive(peer, relayed, &inner, now);
                true
            }
            Some(Err(new_relay)) => {
                if let Some(relayed) = turn.relayed_addr().filter(|_| new_relay) {
                    self.use_relay_address(relayed, now);
                }
                true
            }
            None => false,
        }
    }

    /// One packet from the call's UDP socket.
    pub(crate) fn handle_datagram(&mut self, source: SocketAddr, packet: &[u8]) {
        if self.closed {
            return;
        }
        let now = Instant::now();
        if let Some(stun) = self.stun.as_mut() {
            if stun.handle_packet(source, packet) {
                self.announce_candidates();
                return;
            }
        }
        if self.handle_turn_packet(source, packet, now) {
            return;
        }
        // Relay-only: everything arrives wrapped by the TURN server. A packet
        // from anyone else (a scan, a forged ICE check) must never reach
        // str0m, where it could open a direct path.
        if self.config.requires_turn_relay() {
            self.dropped_unsolicited += 1;
            return;
        }
        self.receive(source, self.local_addr, packet, now);
    }

    fn receive(&mut self, source: SocketAddr, destination: SocketAddr, data: &[u8], now: Instant) {
        let Ok(contents) = data.try_into() else {
            return;
        };
        let input = Input::Receive(
            now,
            Receive {
                proto: Protocol::Udp,
                source,
                destination,
                contents,
            },
        );
        // A packet str0m rejects says nothing about the call itself.
        let _ = self.rtc.handle_input(input);
        self.flush(now);
    }

    /// Do whatever is due at `now`. Call often; [`Self::next_wait`] says when.
    pub(crate) fn drive(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        self.redial_dropped_turn_stream(now);
        // Relay-proxy mode: TURN messages that arrived over the Tor/Nym stream.
        if let (Some(stream), Some(turn)) = (&self.turn_stream, &self.turn) {
            let server = turn.server_addr();
            for packet in stream.drain() {
                self.handle_turn_packet(server, &packet, now);
            }
        }
        let control = self.turn.as_mut().map(|turn| turn.poll_control(now));
        for packet in control.into_iter().flatten() {
            self.send_turn(&packet);
        }
        if let (Some(stun), Some(socket)) = (self.stun.as_mut(), &self.socket) {
            if let Some(packet) = stun.poll(now) {
                let _ = socket.send_to(&packet, stun.server_addr());
            }
        }
        if now >= self.next_timeout {
            self.advance(now);
        }
        self.ask_for_keyframe(now);
        if self.beacon_due.is_some_and(|due| now >= due) {
            self.send_beacon(now);
        }
        if let Some(since) = self.unlinked_since {
            let (limit, reason) = if self.state == RtcCallState::Active {
                (LOST_TIMEOUT, CallEndReason::ConnectionLost)
            } else if self.dtls_connected {
                (VERIFY_TIMEOUT, CallEndReason::VerificationFailed)
            } else {
                (CONNECT_TIMEOUT, CallEndReason::ConnectionLost)
            };
            if now.duration_since(since) >= limit {
                self.abort(reason, now);
            }
        }
        if self.close_at.is_some_and(|at| now >= at) {
            self.close();
        }
    }

    /// How long [`Self::drive`] can wait, at most `cap`.
    pub(crate) fn next_wait(&self, now: Instant, cap: Duration) -> Duration {
        self.next_timeout.saturating_duration_since(now).min(cap)
    }

    /// Shut the transport down and hand the relay port back.
    pub(crate) fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.rtc.disconnect();
        if let Some(packet) = self.turn.as_mut().and_then(TurnClient::release) {
            self.send_turn(&packet);
        }
    }

    /// The app let go of the call: hang up if it has not, then close.
    pub(crate) fn shut_down(&mut self) {
        if self.state == RtcCallState::Idle {
            self.close();
        } else {
            self.end();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn socket(&self) -> Option<Arc<UdpSocket>> {
        self.socket.clone()
    }

    /// The network changed: look for our addresses again and tell the peer,
    /// without disturbing the encrypted session.
    pub(crate) fn regather_ice(&mut self) {
        if matches!(self.state, RtcCallState::Idle | RtcCallState::Ended) {
            return;
        }
        if !self.config.requires_turn_relay() && !self.local_addr.ip().is_loopback() {
            let ip = discover_local_ip(self.local_addr.is_ipv6());
            if !ip.is_loopback() && ip != self.local_addr.ip() {
                self.local_addr = SocketAddr::new(ip, self.local_addr.port());
                if let Ok(candidate) = Candidate::host(self.local_addr, "udp") {
                    self.rtc.add_local_candidate(candidate);
                }
            }
        }
        if let Some(turn) = self.turn.as_mut() {
            turn.trigger_regather();
        }
        if let Some(stun) = self.stun.as_mut() {
            stun.restart();
        }
        self.permit_remote_candidates();
        self.announced.clear();
        self.announce_candidates();
        self.advance(Instant::now());
    }

    // --- str0m -----------------------------------------------------------

    /// Move `str0m`'s clock and act on the result.
    fn advance(&mut self, now: Instant) {
        if self.rtc.handle_input(Input::Timeout(now)).is_err() {
            self.abort(CallEndReason::ConnectionLost, now);
            return;
        }
        self.flush(now);
    }

    /// Send what `str0m` has queued and handle its events.
    fn flush(&mut self, now: Instant) {
        while self.rtc.is_alive() {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(at)) => {
                    self.next_timeout = at;
                    return;
                }
                Ok(Output::Transmit(transmit)) => self.transmit(&transmit),
                Ok(Output::Event(event)) => self.handle_event(event, now),
                Err(_) => {
                    // DTLS or SRTP failed for good, for example because the
                    // peer's certificate is not the one it signalled.
                    self.rtc.disconnect();
                    self.abort(CallEndReason::ConnectionLost, now);
                }
            }
        }
    }

    fn transmit(&self, transmit: &Transmit) {
        let relay_only = self.config.requires_turn_relay();
        if let Some(turn) = &self.turn {
            let relayed = turn.relayed_addr();
            if relayed.is_some() && (relay_only || relayed == Some(transmit.source)) {
                if let Some(packet) =
                    turn.wrap_send_indication(transmit.destination, &transmit.contents)
                {
                    self.send_turn(&packet);
                }
                return;
            }
        }
        // Relay-only must never reach the peer from our own address, even if a
        // transmit shows up before (or without) a TURN allocation.
        if relay_only {
            return;
        }
        if let Some(socket) = &self.socket {
            let _ = socket.send_to(&transmit.contents, transmit.destination);
        }
    }

    fn handle_event(&mut self, event: Event, now: Instant) {
        match event {
            Event::Connected => {
                self.dtls_connected = true;
                self.unlinked_since = Some(now);
                self.set_linked();
                self.beacon_due = Some(now);
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                self.media_linked = false;
                self.unlinked_since.get_or_insert(now);
            }
            Event::IceConnectionStateChange(
                IceConnectionState::Connected | IceConnectionState::Completed,
            ) if self.dtls_connected => self.set_linked(),
            // Nothing is heard or seen before the safety code is there.
            Event::MediaData(_) if self.sas_code.is_none() => {}
            Event::MediaData(data) if data.mid == self.audio_mid => {
                self.playout.push(**data.seq_range.end(), data.data);
            }
            Event::MediaData(data) if data.mid == self.video_mid => self.receive_video(&data),
            Event::KeyframeRequest(_) => self.keyframe_wanted = true,
            Event::EgressBitrateEstimate(BweKind::Twcc { estimate, .. }) => {
                self.video_bitrate_bps = estimate
                    .as_u64()
                    .saturating_sub(AUDIO_BITRATE_BPS)
                    .clamp(MIN_VIDEO_BITRATE_BPS, self.max_video_bitrate_bps());
            }
            Event::AppSpecificFeedback(feedback) => {
                if let Some(beacon) = CallBeacon::decode(&feedback.payload) {
                    self.handle_beacon(beacon, now);
                }
            }
            _ => {}
        }
    }

    /// The path works. The call starts once the safety code is there as well:
    /// otherwise a man in the middle could just keep the caller's nonce back.
    fn set_linked(&mut self) {
        if self.state == RtcCallState::Connecting && self.sas_code.is_some() {
            self.state = RtcCallState::Active;
        }
        if self.state == RtcCallState::Active {
            self.media_linked = true;
            self.unlinked_since = None;
        }
    }

    // --- Beacons -----------------------------------------------------------

    /// Our state changed: tell the peer now, then repeat it quickly at first.
    fn send_changed_beacon(&mut self, now: Instant) {
        self.revision += 1;
        self.beacon_repeat = BEACON_FIRST_REPEAT;
        if self.dtls_connected {
            self.send_beacon(now);
        }
    }

    fn send_beacon(&mut self, now: Instant) {
        let (Some([mine, theirs]), Some(call)) = (&self.ssrcs, &self.call) else {
            return;
        };
        let beacon = CallBeacon {
            revision: self.revision,
            muted: self.muted,
            camera_on: self.camera_on,
            ended: self.state == RtcCallState::Ended,
            nonce: (!call.incoming).then_some(self.nonce),
        };
        self.rtc
            .direct_api()
            .send_app_specific_feedback(mine.audio, theirs.audio, beacon.encode());
        self.beacon_due = Some(now + self.beacon_repeat);
        self.beacon_repeat = (self.beacon_repeat * 2).min(BEACON_INTERVAL);
        self.flush(now);
    }

    fn handle_beacon(&mut self, beacon: CallBeacon, now: Instant) {
        if self.state == RtcCallState::Ended {
            return;
        }
        if let (Some(nonce), None) = (beacon.nonce, &self.sas_code) {
            self.verify_caller(nonce, now);
        }
        if self
            .peer_revision
            .is_some_and(|seen| beacon.revision < seen)
        {
            return;
        }
        self.peer_revision = Some(beacon.revision);
        self.peer_muted = beacon.muted;
        if beacon.camera_on && !self.peer_camera_on {
            // Whatever was queued before the pause does not lead up to this.
            self.video_broken = true;
        }
        self.peer_camera_on = beacon.camera_on;
        if beacon.ended {
            self.finish(CallEndReason::PeerHungUp, now);
        }
    }

    /// Callee: the caller revealed the nonce its offer committed to.
    fn verify_caller(&mut self, nonce: SasNonce, now: Instant) {
        let (Some(call), Some(remote), Some(commitment)) =
            (&self.call, &self.remote, &self.remote_commitment)
        else {
            return;
        };
        if !nonce.matches(&call.id, commitment) {
            self.abort(CallEndReason::VerificationFailed, now);
            return;
        }
        let caller = SasShare {
            dtls_fp: remote.dtls_fp,
            nonce,
        };
        let callee = SasShare {
            dtls_fp: self.local.dtls_fp,
            nonce: self.nonce,
        };
        self.sas_code = Some(derive_call_sas(&call.id, &caller, &callee));
        self.set_linked();
    }

    // --- Media -------------------------------------------------------------

    pub(crate) fn set_muted(&mut self, muted: bool) {
        if self.muted != muted {
            self.muted = muted;
            self.send_changed_beacon(Instant::now());
        }
    }

    pub(crate) fn set_camera_on(&mut self, on: bool) {
        if self.camera_on != on {
            self.camera_on = on;
            self.update_wanted_bitrate();
            self.send_changed_beacon(Instant::now());
        }
    }

    /// Send 20 ms of captured speech. Silence goes out while muted, so an
    /// observer cannot tell.
    pub(crate) fn push_audio(&mut self, pcm: &[i16]) -> Result<(), CallError> {
        if pcm.len() != AUDIO_FRAME_SAMPLES_20MS {
            return Err(CallError::InvalidPcmFrame);
        }
        if !self.media_linked {
            return Ok(());
        }
        let quiet;
        let pcm = if self.muted {
            quiet = silence();
            quiet.as_slice()
        } else {
            pcm
        };
        let packet: Arc<[u8]> = self.encoder.encode(pcm)?.into();
        let now = Instant::now();
        let time = MediaTime::new(self.audio_samples_sent, Frequency::FORTY_EIGHT_KHZ);
        self.audio_samples_sent += AUDIO_FRAME_SAMPLES_20MS as u64;
        if let Some(writer) = self.rtc.writer(self.audio_mid) {
            writer.write(self.pt_opus, now, time, packet)?;
        }
        self.advance(now);
        Ok(())
    }

    /// The next 20 ms to play: always a frame while the call lasts, so the
    /// audio hardware alone sets the pace. `None` once it is over.
    pub(crate) fn pull_audio(&mut self) -> Option<Vec<i16>> {
        (self.state != RtcCallState::Ended).then(|| self.playout.pull())
    }

    /// Send one encoded frame from the camera.
    pub(crate) fn push_video(&mut self, frame: EncodedVideoFrame) -> Result<(), CallError> {
        if !self.media_linked || !self.camera_on || frame.payload.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let time = MediaTime::from_micros(frame.timestamp_us);
        if let Some(writer) = self.rtc.writer(self.video_mid) {
            writer
                .video_orientation(orientation(frame.rotation))
                .write(PT_H264.into(), now, time, frame.payload)?;
        }
        self.advance(now);
        Ok(())
    }

    pub(crate) fn pop_video(&mut self) -> Option<EncodedVideoFrame> {
        self.video_queue.pop_front()
    }

    fn receive_video(&mut self, data: &MediaData) {
        if self.state == RtcCallState::Ended || !self.peer_camera_on {
            return;
        }
        // H.264 frames build on the ones before. After a gap, showing them
        // would smear the picture until the next keyframe.
        if !data.contiguous || self.video_queue.len() >= MAX_VIDEO_QUEUE {
            self.video_broken = true;
        }
        // Nobody notices when the very first packet of the stream is lost: the
        // keyframe then lacks the parameter sets a decoder starts from.
        let keyframe = data.is_keyframe() && starts_with_parameter_sets(&data.data);
        if self.video_broken && !keyframe {
            return;
        }
        if keyframe {
            // Nothing queued before a keyframe is needed to decode it.
            if self.video_broken {
                self.video_queue.clear();
            }
            self.video_broken = false;
        }
        self.video_queue.push_back(EncodedVideoFrame {
            keyframe,
            timestamp_us: data.time.as_micros(),
            rotation: rotation(data.ext_vals.video_orientation),
            payload: data.data.to_vec(),
        });
    }

    /// While received video is unusable, ask the peer for a keyframe.
    fn ask_for_keyframe(&mut self, now: Instant) {
        let due = self
            .keyframe_asked_at
            .is_none_or(|at| now.duration_since(at) >= KEYFRAME_RETRY);
        if !self.video_broken || !self.peer_camera_on || !self.media_linked || !due {
            return;
        }
        if let Some(mut writer) = self.rtc.writer(self.video_mid) {
            let _ = writer.request_keyframe(None, KeyframeRequestKind::Pli);
        }
        self.keyframe_asked_at = Some(now);
        self.advance(now);
    }

    fn max_video_bitrate_bps(&self) -> u64 {
        if self.config.relay_proxy.is_some() {
            MAX_PROXIED_VIDEO_BITRATE_BPS
        } else {
            MAX_VIDEO_BITRATE_BPS
        }
    }

    /// Tell the bandwidth estimator how much we could use. An audio call needs
    /// no probing.
    fn update_wanted_bitrate(&mut self) {
        let video = if self.camera_on {
            self.max_video_bitrate_bps()
        } else {
            0
        };
        self.rtc
            .bwe()
            .set_bitrate(Bitrate::ZERO, Bitrate::bps(AUDIO_BITRATE_BPS + video));
    }

    /// Current status. Hands over the outgoing frames and the keyframe wish,
    /// so each is reported once.
    pub(crate) fn take_status(&mut self) -> CallStatus {
        CallStatus {
            state: self.state,
            end_reason: self.end_reason,
            media_linked: self.media_linked,
            sas_code: self.sas_code.clone(),
            peer_muted: self.peer_muted,
            peer_camera_on: self.peer_camera_on,
            keyframe_wanted: std::mem::take(&mut self.keyframe_wanted),
            video_bitrate_bps: u32::try_from(self.video_bitrate_bps).unwrap_or(u32::MAX),
            outgoing_signals: self.outgoing_signals.drain(..).collect(),
        }
    }
}

/// True when an Annex-B access unit begins with a sequence parameter set.
fn starts_with_parameter_sets(access_unit: &[u8]) -> bool {
    const NAL_SPS: u8 = 7;
    let nal = access_unit
        .strip_prefix(&[0, 0, 0, 1])
        .or_else(|| access_unit.strip_prefix(&[0, 0, 1]));
    nal.and_then(<[u8]>::first)
        .is_some_and(|header| header & 0x1f == NAL_SPS)
}

fn orientation(rotation: VideoRotation) -> VideoOrientation {
    match rotation {
        VideoRotation::Deg0 => VideoOrientation::Deg0,
        VideoRotation::Deg90 => VideoOrientation::Deg90,
        VideoRotation::Deg180 => VideoOrientation::Deg180,
        VideoRotation::Deg270 => VideoOrientation::Deg270,
    }
}

fn rotation(orientation: Option<VideoOrientation>) -> VideoRotation {
    match orientation {
        Some(VideoOrientation::Deg90) => VideoRotation::Deg90,
        Some(VideoOrientation::Deg180) => VideoRotation::Deg180,
        Some(VideoOrientation::Deg270) => VideoRotation::Deg270,
        _ => VideoRotation::Deg0,
    }
}

/// RTP stream ids of one side.
struct Ssrcs {
    audio: Ssrc,
    video: Ssrc,
    resend: Ssrc,
}

/// Our stream ids and the peer's. Both sides derive the same six from the call
/// ID, so none has to be signalled. The low bits keep them apart.
fn derive_ssrcs(call_id: &str, is_caller: bool) -> [Ssrcs; 2] {
    let digest = Sha256::digest(format!("nh-call-ssrc-v2|{call_id}"));
    let ssrc = |i: u8| -> Ssrc {
        let at = usize::from(i) * 4;
        let [a, b, c, d] = [digest[at], digest[at + 1], digest[at + 2], digest[at + 3]];
        u32::from_be_bytes([a, b, c, (d & !7) | (i + 1)]).into()
    };
    let side = |first: u8| Ssrcs {
        audio: ssrc(first),
        video: ssrc(first + 1),
        resend: ssrc(first + 2),
    };
    if is_caller {
        [side(0), side(3)]
    } else {
        [side(3), side(0)]
    }
}

/// The address this device has on the internet, loopback when offline.
fn discover_local_ip(v6: bool) -> IpAddr {
    // Addresses reserved for documentation: outside every local network.
    let (outside, loopback): (IpAddr, IpAddr) = if v6 {
        let outside = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        (outside.into(), Ipv6Addr::LOCALHOST.into())
    } else {
        (
            Ipv4Addr::new(192, 0, 2, 1).into(),
            Ipv4Addr::LOCALHOST.into(),
        )
    };
    source_ip(SocketAddr::new(outside, 80)).unwrap_or(loopback)
}

fn random_alnum(len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| char::from(rng.sample(rand::distr::Alphanumeric)))
        .collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::tests::{rms, tone};
    use crate::turn::test_support::{
        answer_allocate, answer_binding, data_indication, unwrap_send_indication,
    };
    use crate::{RelayProxy, RtcIcePolicy};

    const CALL_ID: &str = "0011223344556677";
    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn turn_creds() -> TurnCredentials {
        TurnCredentials {
            username: "u".into(),
            credential: "p".into(),
        }
    }

    /// Relay-only over the UDP socket, TURN at `turn`.
    fn relay_cfg(turn: SocketAddr) -> RtcCallConfig {
        RtcCallConfig {
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec![format!("turn:{turn}")],
            disable_direct_connection: false,
            relay_proxy: None,
        }
    }

    fn direct_cfg(ice_servers: Vec<String>) -> RtcCallConfig {
        RtcCallConfig {
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers,
            ..RtcCallConfig::default()
        }
    }

    fn session(config: RtcCallConfig) -> CallSession {
        let session = CallSession::new(config, Some(&turn_creds()), Some(LOCALHOST)).unwrap();
        if let Some(socket) = session.socket() {
            socket.set_nonblocking(true).unwrap();
        }
        session
    }

    /// What the engine thread does, without its waiting.
    fn pump(session: &mut CallSession) {
        let mut buf = [0u8; 2048];
        if let Some(socket) = session.socket() {
            while let Ok((len, source)) = socket.recv_from(&mut buf) {
                session.handle_datagram(source, &buf[..len]);
            }
        }
        session.drive(Instant::now());
    }

    fn frame(body: CallBody) -> String {
        CallFrame {
            call_id: CALL_ID.into(),
            unix_s: unix_now(),
            body,
        }
        .encode()
        .unwrap()
    }

    fn candidate(kind: IceCandidateType, last_octet: u8, port: u16) -> IceCandidate {
        IceCandidate {
            kind,
            addr: SocketAddr::from(([198, 51, 100, last_octet], port)),
        }
    }

    /// The frames of `signals`, decoded.
    fn bodies(signals: &[String]) -> Vec<CallBody> {
        signals
            .iter()
            .map(|wire| CallFrame::decode(wire, unix_now()).unwrap().body)
            .collect()
    }

    fn announced(signals: &[String]) -> Vec<IceCandidate> {
        bodies(signals)
            .into_iter()
            .filter_map(|body| match body {
                CallBody::Candidate(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    /// How a [`Relay`] treats the packets it forwards.
    #[derive(Clone, Copy, Default)]
    struct Link {
        loss_percent: u32,
        delay_ms: u32,
        jitter_ms: u32,
    }

    /// A TURN server on loopback that also plays a bad network: packets
    /// between its clients are lost, delayed and overtaken, repeatably.
    struct Relay {
        socket: UdpSocket,
        link: Link,
        clients: Vec<SocketAddr>,
        in_flight: Vec<(Instant, SocketAddr, Vec<u8>)>,
        random: u32,
    }

    impl Relay {
        fn new(link: Link) -> Self {
            Self {
                link,
                ..Self::at("127.0.0.1:0")
            }
        }

        fn at(address: &str) -> Self {
            let socket = UdpSocket::bind(address).unwrap();
            socket.set_nonblocking(true).unwrap();
            Self {
                socket,
                link: Link::default(),
                clients: Vec::new(),
                in_flight: Vec::new(),
                random: 0x2545_f491,
            }
        }

        fn addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }

        /// 0..bound, from a xorshift generator.
        fn random(&mut self, bound: u32) -> u32 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 17;
            self.random ^= self.random << 5;
            self.random % bound.max(1)
        }

        fn relayed(index: usize) -> SocketAddr {
            SocketAddr::from(([198, 51, 100, 9], 40_000 + index as u16))
        }

        fn pump(&mut self) {
            let mut buf = [0u8; 2048];
            while let Ok((len, from)) = self.socket.recv_from(&mut buf) {
                let packet = &buf[..len];
                let sender = self.clients.iter().position(|c| *c == from);
                let sender = sender.unwrap_or_else(|| {
                    self.clients.push(from);
                    self.clients.len() - 1
                });
                if let Some(reply) = answer_allocate(packet, Self::relayed(sender), "u", "p") {
                    self.socket.send_to(&reply, from).unwrap();
                }
                let Some((peer, data)) = unwrap_send_indication(packet) else {
                    continue;
                };
                let to = (0..self.clients.len()).find(|i| Self::relayed(*i) == peer);
                let lost = self.random(100) < self.link.loss_percent;
                let (Some(to), false) = (to, lost) else {
                    continue;
                };
                let delay = self.link.delay_ms + self.random(self.link.jitter_ms + 1);
                self.in_flight.push((
                    Instant::now() + Duration::from_millis(delay.into()),
                    self.clients[to],
                    data_indication(Self::relayed(sender), &data),
                ));
            }
            let now = Instant::now();
            for (_, to, packet) in self.in_flight.extract_if(.., |(due, ..)| *due <= now) {
                let _ = self.socket.send_to(&packet, to);
            }
        }
    }

    /// Two people on a call, and the DMs between them.
    struct Pair {
        relay: Relay,
        caller: CallSession,
        callee: CallSession,
        /// Latest status of each.
        at_caller: CallStatus,
        at_callee: CallStatus,
        /// Rewrites the caller's frames on their way, like a man in the middle.
        tamper: fn(CallBody) -> CallBody,
    }

    impl Pair {
        /// Both relay-only, through a TURN server with this `link`.
        fn relayed(link: Link) -> Self {
            let relay = Relay::new(link);
            let cfg = relay_cfg(relay.addr());
            Self::new(relay, cfg.clone(), cfg)
        }

        fn new(relay: Relay, caller: RtcCallConfig, callee: RtcCallConfig) -> Self {
            let mut caller = session(caller);
            let mut callee = session(callee);
            Self {
                relay,
                at_caller: caller.take_status(),
                at_callee: callee.take_status(),
                caller,
                callee,
                tamper: |body| body,
            }
        }

        fn step(&mut self) {
            self.relay.pump();
            pump(&mut self.caller);
            pump(&mut self.callee);
            self.at_caller = self.caller.take_status();
            self.at_callee = self.callee.take_status();
            for wire in &self.at_caller.outgoing_signals {
                let mut signal = CallFrame::decode(wire, unix_now()).unwrap();
                signal.body = (self.tamper)(signal.body);
                self.callee.apply_signal(&signal.encode().unwrap()).unwrap();
            }
            for wire in &self.at_callee.outgoing_signals {
                self.caller.apply_signal(wire).unwrap();
            }
        }

        /// Step until `done`, for at most ten seconds.
        fn run_until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                self.step();
                if done(self) {
                    return;
                }
                assert!(Instant::now() < deadline, "timed out: {what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        fn run_for(&mut self, time: Duration) {
            let end = Instant::now() + time;
            self.run_until("run_for", |_| Instant::now() >= end);
        }

        fn connect(&mut self, video: bool) {
            self.caller.start_outgoing(CALL_ID, video).unwrap();
            self.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
            self.callee.accept_incoming(video).unwrap();
            self.run_until("connected", |p| {
                p.at_caller.media_linked && p.at_callee.sas_code.is_some()
            });
        }
    }

    #[test]
    fn relayed_call_connects_and_both_sides_get_the_same_code() {
        let mut call = Pair::relayed(Link::default());
        call.connect(true);
        assert_eq!(call.at_caller.state, RtcCallState::Active);
        assert_eq!(call.at_callee.state, RtcCallState::Active);
        assert_eq!(call.at_caller.sas_code, call.at_callee.sas_code);
        assert!(call.at_caller.peer_camera_on && call.at_callee.peer_camera_on);
        // Both phones talked to the relay only.
        assert_eq!(call.relay.clients.len(), 2);
        assert_eq!(call.caller.dropped_unsolicited, 0);
    }

    #[test]
    fn direct_call_connects_without_any_server() {
        let mut call = Pair::new(
            Relay::new(Link::default()),
            direct_cfg(Vec::new()),
            direct_cfg(Vec::new()),
        );
        call.connect(false);
        assert_eq!(call.at_caller.sas_code, call.at_callee.sas_code);
        assert!(call.relay.clients.is_empty());
    }

    /// A relay-only phone can call one that shows its public address.
    #[test]
    fn relay_only_and_direct_phones_can_call_each_other() {
        let relay = Relay::new(Link::default());
        let relay_only = relay_cfg(relay.addr());
        let direct = RtcCallConfig {
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ..relay_only.clone()
        };
        let mut call = Pair::new(relay, relay_only, direct);
        call.connect(false);
        assert!(call
            .caller
            .remote_candidates
            .iter()
            .all(|c| c.kind != IceCandidateType::Host));
    }

    /// Speech stays intelligible at 5 % loss with 40 ms of jitter.
    #[test]
    fn speech_survives_a_lossy_jittery_network() {
        let mut call = Pair::relayed(Link {
            loss_percent: 5,
            delay_ms: 30,
            jitter_ms: 40,
        });
        call.connect(false);
        let mut next = Instant::now();
        let mut heard = Vec::new();
        for i in 0..250 {
            call.caller.push_audio(&tone(i, 300.0)).unwrap();
            call.callee.push_audio(&tone(i, 300.0)).unwrap();
            let _ = call.caller.pull_audio().unwrap();
            heard.push(rms(&call.callee.pull_audio().unwrap()));
            next += Duration::from_millis(20);
            call.run_until("20 ms", |_| Instant::now() >= next);
        }
        // Allow a second to connect the audio and settle the delay. The tone
        // has an RMS of 8,485.
        let steady = &heard[50..];
        let gaps = steady.iter().filter(|level| **level < 2_000.0).count();
        assert!(gaps <= 4, "{gaps} of {} frames were lost", steady.len());
    }

    /// An access unit with parameter sets on keyframes, unique per `index`.
    fn video_frame(index: usize, keyframe: bool, len: usize) -> EncodedVideoFrame {
        let mut payload = Vec::new();
        if keyframe {
            payload.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0x8c, 0x8d]);
            payload.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80]);
        }
        payload.extend_from_slice(&[0, 0, 0, 1, if keyframe { 0x65 } else { 0x41 }]);
        // Never three zero bytes in a row, which would read as a start code.
        payload.extend((0..len).map(|i| ((i * 31 + index * 7) % 255 + 1) as u8));
        EncodedVideoFrame {
            keyframe,
            timestamp_us: index as u64 * 33_333,
            rotation: VideoRotation::Deg90,
            payload,
        }
    }

    /// Lost video packets are sent again. Whatever is given up on, the app only
    /// ever sees intact frames that follow each other from a keyframe.
    #[test]
    fn video_is_repaired_and_never_shown_damaged() {
        let mut call = Pair::relayed(Link {
            loss_percent: 5,
            delay_ms: 20,
            jitter_ms: 15,
        });
        call.connect(true);
        let mut next = Instant::now();
        let mut sent = Vec::new();
        let mut received = Vec::new();
        let mut keyframe_due = true;
        for i in 0..150 {
            keyframe_due |= call.at_caller.keyframe_wanted;
            let len = if keyframe_due { 6_000 } else { 1_800 };
            let frame = video_frame(i, keyframe_due, len);
            keyframe_due = false;
            sent.push(frame.clone());
            call.caller.push_video(frame).unwrap();
            next += Duration::from_millis(33);
            call.run_until("33 ms", |p| {
                keyframe_due |= p.at_caller.keyframe_wanted;
                received.extend(std::iter::from_fn(|| p.callee.pop_video()));
                Instant::now() >= next
            });
        }
        call.run_for(Duration::from_millis(500));
        received.extend(std::iter::from_fn(|| call.callee.pop_video()));

        let indices: Vec<usize> = received
            .iter()
            .map(|got| {
                sent.iter()
                    .position(|f| f.payload == got.payload)
                    .expect("a damaged frame reached the app")
            })
            .collect();
        assert!(received[0].keyframe);
        for (pair, frame) in indices.windows(2).zip(&received[1..]) {
            assert!(pair[0] < pair[1], "out of order: {pair:?}");
            assert!(
                pair[0] + 1 == pair[1] || frame.keyframe,
                "frame {} needs a lost one",
                pair[1]
            );
        }
        for (index, got) in indices.iter().zip(&received) {
            assert_eq!(got.keyframe, sent[*index].keyframe);
            assert_eq!(got.rotation, VideoRotation::Deg90);
        }
        // Timestamps keep their distances (within the 90 kHz RTP clock).
        let span = received.last().unwrap().timestamp_us - received[0].timestamp_us;
        let expected = (indices[indices.len() - 1] - indices[0]) as u64 * 33_333;
        assert!(span.abs_diff(expected) < 100, "{span} != {expected}");
        // About 15 of the 300 packets are lost. Nearly all are sent again in
        // time; without that, every loss would cost a new keyframe.
        let keyframes = sent.iter().filter(|f| f.keyframe).count();
        assert!(received.len() > 100, "only {} of 150", received.len());
        assert!(keyframes <= 5, "{keyframes} keyframes for 150 frames");
    }

    /// The bitrate target follows what the network can carry.
    #[test]
    fn video_bitrate_rises_on_a_good_network() {
        let mut call = Pair::relayed(Link {
            delay_ms: 10,
            ..Link::default()
        });
        call.connect(true);
        let start = call.at_caller.video_bitrate_bps;
        let mut next = Instant::now();
        for i in 0..150 {
            // Use the budget, as a real encoder does.
            let len = (call.at_caller.video_bitrate_bps / 8 / 30) as usize;
            call.caller.push_video(video_frame(i, i == 0, len)).unwrap();
            next += Duration::from_millis(33);
            call.run_until("33 ms", |p| {
                while p.callee.pop_video().is_some() {}
                Instant::now() >= next
            });
        }
        let end = call.at_caller.video_bitrate_bps;
        assert!(end > start, "stayed at {end} bps");
        assert!(u64::from(end) <= MAX_VIDEO_BITRATE_BPS);
    }

    #[test]
    fn mute_camera_and_goodbye_arrive_without_darkirc() {
        let mut call = Pair::relayed(Link::default());
        call.connect(true);
        call.caller.set_muted(true);
        call.callee.set_camera_on(false);
        call.run_until("mute and camera", |p| {
            p.at_callee.peer_muted && !p.at_caller.peer_camera_on
        });
        // Muted speech is replaced by silence, not left out.
        for i in 0..20 {
            call.caller.push_audio(&tone(i, 300.0)).unwrap();
            call.run_for(Duration::from_millis(5));
        }
        for _ in 0..15 {
            assert!(rms(&call.callee.pull_audio().unwrap()) < 10.0);
        }

        let wire = call.caller.end().expect("a hangup frame for DarkIRC");
        assert_eq!(bodies(&[wire]), [CallBody::Hangup]);
        assert_eq!(call.caller.end(), None);
        // `wire` is never delivered here.
        call.run_until("goodbye", |p| p.at_callee.state == RtcCallState::Ended);
        assert_eq!(call.at_callee.end_reason, Some(CallEndReason::PeerHungUp));
        assert_eq!(call.at_caller.end_reason, Some(CallEndReason::Local));
        assert_eq!(call.callee.pull_audio(), None);
        call.run_until("both closed", |p| {
            p.caller.is_closed() && p.callee.is_closed()
        });
    }

    /// Somebody in the middle must not get a call without a safety code by
    /// keeping the caller's nonce to themselves.
    #[test]
    fn without_the_callers_nonce_there_is_no_call() {
        let mut call = Pair::relayed(Link::default());
        call.caller.start_outgoing(CALL_ID, true).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        call.callee.accept_incoming(true).unwrap();
        call.run_until("answered", |p| p.caller.state != RtcCallState::Offering);
        // Only the caller's beacons carry its nonce; these no longer do.
        call.caller.call.as_mut().unwrap().incoming = true;
        call.run_until("encrypted", |p| {
            p.callee.dtls_connected && p.caller.dtls_connected
        });
        let speech = tone(0, 300.0);
        for _ in 0..30 {
            call.caller.push_audio(&speech).unwrap();
            call.step();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(call.at_callee.sas_code, None);
        assert_eq!(call.at_callee.state, RtcCallState::Connecting);
        assert!(!call.at_callee.media_linked);
        for _ in 0..15 {
            assert!(rms(&call.callee.pull_audio().unwrap()) < 10.0);
        }

        let end = Instant::now() + VERIFY_TIMEOUT;
        call.callee.drive(end);
        assert_eq!(
            call.callee.take_status().end_reason,
            Some(CallEndReason::VerificationFailed)
        );
    }

    /// Without an IPv4 address the server is still reached.
    #[test]
    fn a_turn_server_on_ipv6_works() {
        let mut relay = Relay::at("[::1]:0");
        let config = relay_cfg(relay.addr());
        let mut session = CallSession::new(config, Some(&turn_creds()), None).unwrap();
        session.socket().unwrap().set_nonblocking(true).unwrap();
        session.start_outgoing(CALL_ID, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.relay_candidate.is_none() && Instant::now() < deadline {
            relay.pump();
            pump(&mut session);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            announced(&session.take_status().outgoing_signals),
            [candidate(IceCandidateType::Relay, 9, 40_000)]
        );
    }

    /// A relay in the middle cannot look for matching digits after it has seen
    /// the callee's nonce: the caller's side is fixed by the offer.
    #[test]
    fn a_nonce_that_breaks_its_commitment_ends_the_call() {
        let mut call = Pair::relayed(Link::default());
        call.tamper = |body| match body {
            CallBody::Offer { media, .. } => CallBody::Offer {
                media,
                commitment: SasNonce::random().commitment(CALL_ID),
            },
            other => other,
        };
        call.caller.start_outgoing(CALL_ID, false).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        call.callee.accept_incoming(false).unwrap();
        call.run_until("refused", |p| p.at_callee.state == RtcCallState::Ended);
        assert_eq!(
            call.at_callee.end_reason,
            Some(CallEndReason::VerificationFailed)
        );
        assert_eq!(call.at_callee.sas_code, None);
    }

    /// Media keys come only from the certificates named in the encrypted DMs.
    #[test]
    fn a_swapped_certificate_never_connects() {
        let mut call = Pair::relayed(Link::default());
        call.tamper = |body| match body {
            CallBody::Offer {
                mut media,
                commitment,
            } => {
                media.dtls_fp[0] ^= 1;
                CallBody::Offer { media, commitment }
            }
            other => other,
        };
        call.caller.start_outgoing(CALL_ID, false).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        call.callee.accept_incoming(false).unwrap();
        call.run_until("refused", |p| p.at_callee.state == RtcCallState::Ended);
        assert_eq!(
            call.at_callee.end_reason,
            Some(CallEndReason::ConnectionLost)
        );
        assert!(!call.at_callee.media_linked);
    }

    #[test]
    fn declining_sends_a_reject() {
        let mut call = Pair::relayed(Link::default());
        call.caller.start_outgoing(CALL_ID, false).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        let wire = call.callee.end().unwrap();
        assert_eq!(bodies(std::slice::from_ref(&wire)), [CallBody::Reject]);
        call.caller.apply_signal(&wire).unwrap();
        assert_eq!(call.caller.state, RtcCallState::Ended);
        assert_eq!(call.caller.end_reason, Some(CallEndReason::PeerRejected));
    }

    #[test]
    fn a_callee_who_declines_video_gets_an_audio_call() {
        let mut call = Pair::relayed(Link::default());
        call.caller.start_outgoing(CALL_ID, true).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        call.callee.accept_incoming(false).unwrap();
        call.run_until("answered", |p| p.caller.state != RtcCallState::Offering);
        assert!(!call.caller.camera_on && !call.callee.camera_on);
        assert!(!call.caller.peer_camera_on && !call.callee.peer_camera_on);
    }

    #[test]
    fn frames_out_of_turn_are_ignored() {
        let relay = Relay::new(Link::default());
        let mut callee = session(relay_cfg(relay.addr()));
        let media = callee.local.clone();
        let offer = |id: &str| {
            CallFrame {
                call_id: id.into(),
                unix_s: unix_now(),
                body: CallBody::Offer {
                    media: media.clone(),
                    commitment: [1; 32],
                },
            }
            .encode()
            .unwrap()
        };
        for early in [CallBody::Ringing, CallBody::Hangup, CallBody::Reject] {
            callee.apply_signal(&frame(early)).unwrap();
            assert_eq!(callee.state, RtcCallState::Idle);
        }
        callee.apply_signal(&offer(CALL_ID)).unwrap();
        assert_eq!(callee.state, RtcCallState::Ringing);
        assert_eq!(
            bodies(&callee.take_status().outgoing_signals),
            [CallBody::Ringing]
        );
        // A second offer, an answer to a call we did not place, another call's hangup.
        callee.apply_signal(&offer("ffffffffffffffff")).unwrap();
        callee
            .apply_signal(&frame(CallBody::Answer {
                media: media.clone(),
                nonce: SasNonce::random(),
            }))
            .unwrap();
        let other_hangup = frame(CallBody::Hangup).replace(CALL_ID, "ffffffffffffffff");
        callee.apply_signal(&other_hangup).unwrap();
        assert_eq!(callee.state, RtcCallState::Ringing);
        assert_eq!(callee.call.as_ref().unwrap().id, CALL_ID);
        assert!(callee.take_status().outgoing_signals.is_empty());

        assert!(matches!(
            callee.start_outgoing(CALL_ID, false),
            Err(CallError::InvalidState(RtcCallState::Ringing))
        ));
        callee.apply_signal(&frame(CallBody::Hangup)).unwrap();
        assert_eq!(callee.end_reason, Some(CallEndReason::PeerHungUp));
        // Over means over: a replayed offer does not ring again.
        callee.apply_signal(&offer(CALL_ID)).unwrap();
        assert_eq!(callee.state, RtcCallState::Ended);
        assert!(matches!(
            callee.accept_incoming(false),
            Err(CallError::InvalidState(RtcCallState::Ended))
        ));
    }

    #[test]
    fn a_callee_keeps_its_addresses_private_until_it_answers() {
        let mut call = Pair::new(
            Relay::new(Link::default()),
            direct_cfg(Vec::new()),
            direct_cfg(Vec::new()),
        );
        call.caller.start_outgoing(CALL_ID, false).unwrap();
        let offer = call.caller.take_status().outgoing_signals.remove(0);
        call.callee.apply_signal(&offer).unwrap();
        for _ in 0..20 {
            pump(&mut call.callee);
        }
        call.callee.regather_ice();
        let signals = call.callee.take_status().outgoing_signals;
        assert_eq!(bodies(&signals), [CallBody::Ringing]);
        call.callee.accept_incoming(false).unwrap();
        let signals = call.callee.take_status().outgoing_signals;
        assert!(matches!(bodies(&signals)[0], CallBody::Answer { .. }));
        assert_eq!(announced(&signals).len(), 1);
    }

    /// Direct calls need the public address a STUN or TURN server sees.
    /// Relay-only calls must not even ask for it.
    #[test]
    fn the_public_address_is_announced_in_direct_mode_only() {
        let mapped: SocketAddr = "203.0.113.77:61000".parse().unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let addr = server.local_addr().unwrap();
        for (config, expected) in [
            (direct_cfg(vec![format!("stun:{addr}")]), true),
            (relay_cfg(addr), false),
        ] {
            let mut caller = session(config);
            caller.start_outgoing(CALL_ID, false).unwrap();
            let mut found = Vec::new();
            let mut asked = false;
            for _ in 0..40 {
                pump(&mut caller);
                let mut buf = [0u8; 2048];
                if let Ok((len, from)) = server.recv_from(&mut buf) {
                    if let Some(reply) = answer_binding(&buf[..len], mapped) {
                        asked = true;
                        server.send_to(&reply, from).unwrap();
                    }
                }
                found.extend(announced(&caller.take_status().outgoing_signals));
            }
            let public = IceCandidate {
                kind: IceCandidateType::ServerReflexive,
                addr: mapped,
            };
            assert_eq!(asked, expected);
            assert_eq!(found.contains(&public), expected);
        }
    }

    /// TURN over Tor/Nym binds no UDP socket at all: nothing on the device
    /// answers UDP, and TURN can only go out through the proxy stream.
    #[test]
    fn relay_proxy_session_binds_no_udp_socket() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut session = session(proxied_cfg(proxy.local_addr().unwrap()));
        assert!(session.socket.is_none());
        assert!(session.turn_stream.is_some());
        assert!(session.stun.is_none());
        session.start_outgoing(CALL_ID, false).unwrap();
        pump(&mut session);
        // No candidate is ever offered but a relay one, once there is one.
        let signals = session.take_status().outgoing_signals;
        assert!(matches!(bodies(&signals)[..], [CallBody::Offer { .. }]));
    }

    fn proxied_cfg(proxy: SocketAddr) -> RtcCallConfig {
        RtcCallConfig {
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            disable_direct_connection: false,
            relay_proxy: Some(RelayProxy::with_auth(
                proxy,
                "0123456789abcdef",
                "0123456789abcdef0123456789abcdef",
            )),
        }
    }

    /// Relay-only must fail closed when its TURN server is unusable over UDP,
    /// instead of building a session that never connects.
    #[test]
    fn relay_only_session_without_udp_turn_fails_closed() {
        let config = RtcCallConfig {
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            ..relay_cfg("127.0.0.1:3478".parse().unwrap())
        };
        assert!(matches!(
            CallSession::new(config, Some(&turn_creds()), Some(LOCALHOST)),
            Err(CallError::Config(RtcConfigError::RelayOnlyNeedsUdpTurn))
        ));
    }

    /// Under relay-only, UDP from anyone but the TURN server is dropped before
    /// it reaches `str0m`, while the TURN exchange itself still allocates.
    #[test]
    fn relay_only_drops_udp_not_from_the_turn_server() {
        let mut relay = Relay::new(Link::default());
        let mut session = session(relay_cfg(relay.addr()));
        session.start_outgoing(CALL_ID, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut candidates = Vec::new();
        while candidates.is_empty() && Instant::now() < deadline {
            relay.pump();
            pump(&mut session);
            candidates = announced(&session.take_status().outgoing_signals);
        }
        assert_eq!(
            candidates,
            [candidate(IceCandidateType::Relay, 9, 40_000)],
            "allocation over UDP TURN"
        );
        assert_eq!(session.dropped_unsolicited, 0);

        // An unsolicited sender: a forged STUN Binding request and junk.
        let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut binding = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        binding.extend_from_slice(&[7u8; 12]);
        attacker.send_to(&binding, session.local_addr).unwrap();
        attacker
            .send_to(b"not-a-stun-packet", session.local_addr)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.dropped_unsolicited < 2 && Instant::now() < deadline {
            pump(&mut session);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(session.dropped_unsolicited, 2);
        // Nothing was answered toward the attacker.
        attacker
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(attacker.recv_from(&mut [0u8; 2048]).is_err());
    }

    /// A peer trickling candidates cannot grow the list without bound, and
    /// candidates the policy refuses take no place in it.
    #[test]
    fn remote_candidate_flood_is_capped() {
        let relay = Relay::new(Link::default());
        let mut caller = session(relay_cfg(relay.addr()));
        caller.start_outgoing(CALL_ID, false).unwrap();
        for i in 0..200 {
            for body in [
                candidate(IceCandidateType::Host, 10, 50_000 + i),
                candidate(IceCandidateType::Relay, 9, 40_000),
            ] {
                caller
                    .apply_signal(&frame(CallBody::Candidate(body)))
                    .unwrap();
            }
        }
        assert_eq!(caller.remote_candidates.len(), 1);
        for i in 0..200 {
            let body = CallBody::Candidate(candidate(IceCandidateType::Relay, 8, 41_000 + i));
            caller.apply_signal(&frame(body)).unwrap();
        }
        assert_eq!(caller.remote_candidates.len(), MAX_REMOTE_CANDIDATES);
    }

    #[test]
    fn a_call_that_cannot_connect_or_loses_its_path_ends_by_itself() {
        let mut call = Pair::relayed(Link::default());
        call.caller.start_outgoing(CALL_ID, false).unwrap();
        call.run_until("ringing", |p| p.callee.state == RtcCallState::Ringing);
        // Ringing has no time limit here; the app decides how long to let it ring.
        call.callee.drive(Instant::now() + Duration::from_secs(600));
        assert_eq!(call.callee.state, RtcCallState::Ringing);
        call.callee.accept_incoming(false).unwrap();
        let answered = Instant::now();
        call.callee.drive(answered + Duration::from_secs(80));
        assert_eq!(call.callee.state, RtcCallState::Connecting);
        call.callee.drive(answered + Duration::from_secs(91));
        let status = call.callee.take_status();
        assert_eq!(status.end_reason, Some(CallEndReason::ConnectionLost));
        assert_eq!(
            bodies(&status.outgoing_signals).last(),
            Some(&CallBody::Hangup),
            "the peer must hear of it"
        );
        assert!(call.callee.is_closed());

        let mut call = Pair::relayed(Link::default());
        call.connect(false);
        call.relay.link.loss_percent = 100;
        let lost = Instant::now();
        for second in 1..=60 {
            call.callee.drive(lost + Duration::from_secs(second));
        }
        assert_eq!(call.callee.end_reason, Some(CallEndReason::ConnectionLost));
    }

    #[test]
    fn a_new_network_reannounces_candidates_and_keeps_the_call() {
        let mut call = Pair::relayed(Link::default());
        call.connect(false);
        let code = call.at_caller.sas_code.clone();
        call.caller.regather_ice();
        let signals = call.caller.take_status().outgoing_signals;
        assert_eq!(
            announced(&signals),
            [candidate(IceCandidateType::Relay, 9, 40_000)]
        );
        call.run_for(Duration::from_millis(300));
        assert_eq!(call.at_caller.state, RtcCallState::Active);
        assert!(call.at_caller.media_linked && call.at_callee.media_linked);
        assert_eq!(call.at_caller.sas_code, code);
    }

    /// When the Tor/Nym stream to the TURN server drops, the redial must
    /// Allocate again on the new stream (the old allocation died with the old
    /// connection), announce the new relay address and permit peers again.
    #[test]
    fn turn_stream_redial_allocates_again_and_repermits_peers() {
        // Nothing listens: every stream to this "proxy" closes at once.
        let proxy = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let mut session = session(proxied_cfg(proxy));
        session.start_outgoing(CALL_ID, false).unwrap();
        let mut media = session.local.clone();
        media.dtls_fp = [0xef; 32];
        session
            .apply_signal(&frame(CallBody::Answer {
                media,
                nonce: SasNonce::random(),
            }))
            .unwrap();
        let peer = candidate(IceCandidateType::Relay, 88, 52_000);
        session
            .apply_signal(&frame(CallBody::Candidate(peer)))
            .unwrap();

        let permitted = |session: &mut CallSession| {
            let turn = session.turn.as_mut().unwrap();
            turn.build_create_permission(peer.addr).is_none()
        };
        allocate_through_session(&mut session, "198.51.100.1:41000".parse().unwrap());
        // The candidate that came before the allocation is permitted now.
        assert!(permitted(&mut session));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !session.turn_stream.as_ref().unwrap().is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        session.turn_stream_redial_at = None;
        session.redial_dropped_turn_stream(Instant::now());
        assert_eq!(session.turn.as_ref().unwrap().relayed_addr(), None);

        session.take_status();
        allocate_through_session(&mut session, "198.51.100.1:41002".parse().unwrap());
        assert_eq!(
            announced(&session.take_status().outgoing_signals),
            [candidate(IceCandidateType::Relay, 1, 41_002)]
        );
        assert!(permitted(&mut session));
    }

    /// Complete the 401 -> signed Allocate exchange through the session.
    fn allocate_through_session(session: &mut CallSession, relayed: SocketAddr) {
        let server = session.turn.as_ref().unwrap().server_addr();
        let t0 = Instant::now();
        for step in 0..2u64 {
            let at = t0 + Duration::from_secs(step);
            let ctrl = session.turn.as_mut().unwrap().poll_control(at);
            assert_eq!(ctrl.len(), 1);
            let reply = answer_allocate(&ctrl[0], relayed, "u", "p").unwrap();
            assert!(session.handle_turn_packet(server, &reply, at));
        }
        assert_eq!(session.turn.as_ref().unwrap().relayed_addr(), Some(relayed));
    }

    #[test]
    fn stream_ids_match_across_sides_and_never_clash() {
        for i in 0..200u64 {
            let id = format!("{i:016x}");
            let [mine, theirs] = derive_ssrcs(&id, true);
            let [callee, caller] = derive_ssrcs(&id, false);
            let ids = |s: &Ssrcs| [*s.audio, *s.video, *s.resend];
            assert_eq!(ids(&mine), ids(&caller));
            assert_eq!(ids(&theirs), ids(&callee));
            let mut all = [ids(&mine), ids(&theirs)].concat();
            all.sort_unstable();
            all.dedup();
            assert_eq!(all.len(), 6);
            assert!(!all.contains(&0));
        }
    }
}
