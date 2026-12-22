//! Live 1:1 WebRTC media session powered by `str0m` (pure-Rust DTLS-SRTP + ICE)
//! and `opus-pure` (pure-Rust RFC 6716 Opus codec), plus RFC 6184 H.264 RTP bridging.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use opus_pure::{Application, OpusDecoder, OpusEncoder, MAX_PACKET_BYTES};
use rand::Rng;
use str0m::crypto::Fingerprint;
use str0m::format::Codec;
use str0m::media::{MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{RtpWrite, SeqNo, Ssrc};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig, RtcError};
use thiserror::Error;

use crate::media::{
    AudioFramePcm, TurnCredentials, VideoCodec, VideoFrameEncoded, AUDIO_CHANNELS,
    AUDIO_FRAME_SAMPLES_20MS, AUDIO_SAMPLE_RATE_HZ,
};
use crate::signaling::{
    decode_any, CallSignal, IceCandidateFrame, IceCandidateType, IceTransport, SignalError,
};
use crate::turn::TurnClient;
use crate::turn_stream::TurnStream;
use crate::video_rtp::{packetize_h264_annex_b, H264Depacketizer};
use crate::{
    CallTransition, RtcCallConfig, RtcCallHandle, RtcCallState, RtcConfigError,
    MAX_REMOTE_CANDIDATES,
};

const PT_H264_DYNAMIC: u8 = 100;
const MAX_RX_AUDIO_FRAMES: usize = 25;
const MAX_RX_VIDEO_FRAMES: usize = 15;
const OPUS_TARGET_BITRATE_BPS: i32 = 32_000;
/// Candidates held while no call exists yet. DarkIRC delivers events in DAG
/// order, not send order, so a trickled candidate can land before its offer.
const MAX_EARLY_CANDIDATES: usize = 32;

#[derive(Debug, Error)]
pub enum LiveSessionError {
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
    Opus(String),
    #[error("invalid PCM frame (expected 48 kHz mono 960 samples)")]
    InvalidPcmFrame,
    #[error("invalid video frame payload")]
    InvalidVideoFrame,
}

/// Snapshot returned by [`LiveCallSession::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePollResult {
    pub state: RtcCallState,
    pub media_linked: bool,
    pub outgoing_signals: Vec<String>,
    pub sas_code: Option<String>,
    pub remote_ufrag: String,
    pub remote_dtls_fp_hex: String,
    pub remote_candidate_count: usize,
    pub audio_tx_frames: u64,
    pub audio_rx_frames: u64,
    pub video_tx_frames: u64,
    pub video_rx_frames: u64,
}

/// Live 1:1 WebRTC media + signaling session combining [`RtcCallHandle`],
/// `str0m::Rtc` (Direct API), non-blocking UDP/TURN transport, pure-Rust Opus,
/// and RFC 6184 H.264 RTP packetization.
pub struct LiveCallSession {
    handle: RtcCallHandle,
    rtc: Rtc,
    /// The call's UDP socket. `None` in relay-proxy mode: TURN then runs over
    /// the Tor/Nym stream and nothing on the device listens for UDP.
    socket: Option<UdpSocket>,
    local_addr: SocketAddr,
    local_ufrag: String,
    local_pwd: String,
    local_dtls_fp_hex: String,
    turn_client: Option<TurnClient>,
    /// Relay-proxy mode: the TURN connection over Tor/Nym. `None` uses `socket`.
    turn_stream: Option<TurnStream>,
    /// Last time a dropped relay-proxy stream was redialled.
    turn_stream_redial_at: Option<Instant>,
    relay_proxy: Option<crate::RelayProxy>,
    is_caller: Option<bool>,
    dtls_configured: bool,
    dtls_connected: bool,
    media_declared: bool,
    media_linked: bool,
    local_host_candidate_emitted: bool,
    local_relay_candidate_emitted: bool,
    pending_outgoing_signals: VecDeque<String>,
    pending_remote_candidates: Vec<IceCandidateFrame>,
    early_candidates: VecDeque<IceCandidateFrame>,
    /// UDP packets dropped under relay-only because they did not come from
    /// the TURN server.
    dropped_unsolicited: u64,
    next_timeout: Option<Instant>,
    opus_encoder: OpusEncoder,
    opus_decoder: OpusDecoder,
    h264_depacketizer: H264Depacketizer,
    rx_audio_queue: VecDeque<Vec<i16>>,
    rx_video_queue: VecDeque<VideoFrameEncoded>,
    audio_mid: Mid,
    video_mid: Mid,
    pt_opus: Pt,
    pt_h264: Pt,
    audio_tx_ssrc: Option<Ssrc>,
    video_tx_ssrc: Option<Ssrc>,
    audio_seq: u64,
    audio_rtp_ts: u32,
    video_seq: u64,
    audio_tx_frames: u64,
    audio_rx_frames: u64,
    video_tx_frames: u64,
    video_rx_frames: u64,
}

impl LiveCallSession {
    /// Construct a new live session bound to an ephemeral UDP port on the discovered local IP
    /// (or `127.0.0.1` when no non-loopback route exists).
    pub fn new(
        config: RtcCallConfig,
        turn_credentials: Option<TurnCredentials>,
    ) -> Result<Self, LiveSessionError> {
        Self::new_with_bind_ip(config, turn_credentials, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// Construct a new live session bound to an explicit local IP (useful for loopback tests).
    /// In relay-proxy mode no UDP socket is bound and `bind_ip` is unused.
    pub fn new_with_bind_ip(
        config: RtcCallConfig,
        turn_credentials: Option<TurnCredentials>,
        bind_ip: IpAddr,
    ) -> Result<Self, LiveSessionError> {
        let handle = RtcCallHandle::new(config.clone())?;

        let ice_servers = config.preferred_ice_servers();
        let turn_client = match config.relay_proxy {
            Some(_) => TurnClient::from_config_for_stream(&ice_servers, turn_credentials.as_ref()),
            None => TurnClient::from_config(&ice_servers, turn_credentials.as_ref()),
        };
        // Fail closed: a relay-only call without a TURN client could never connect.
        if config.requires_turn_relay() && turn_client.is_none() {
            return Err(RtcConfigError::NoUsableTurnServer.into());
        }

        let (socket, local_addr) = if config.relay_proxy.is_some() {
            (None, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        } else {
            let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
            socket.set_nonblocking(true)?;
            let bound_addr = socket.local_addr()?;
            let effective_ip = if bound_addr.ip().is_unspecified() {
                discover_local_ipv4()
            } else {
                bound_addr.ip()
            };
            (
                Some(socket),
                SocketAddr::new(effective_ip, bound_addr.port()),
            )
        };

        let local_ufrag = random_alnum(8);
        let local_pwd = random_alnum(24);

        let mut rtc_cfg = RtcConfig::new()
            .set_local_ice_credentials(str0m::ice::IceCreds {
                ufrag: local_ufrag.clone(),
                pass: local_pwd.clone(),
            })
            .set_rtp_mode(true);
        rtc_cfg.codec_config().clear();
        rtc_cfg.codec_config().enable_opus(true, false);
        rtc_cfg
            .codec_config()
            .add_h264(Pt::new_with_value(PT_H264_DYNAMIC), None, true, 0x42e01f);

        let mut rtc = rtc_cfg.build(Instant::now());
        let fp_bytes = rtc.direct_api().local_dtls_fingerprint().bytes.clone();
        let local_dtls_fp_hex = hex_lower(&fp_bytes);

        if !config.requires_turn_relay() {
            let host_cand = Candidate::host(local_addr, "udp").map_err(RtcError::Ice)?;
            rtc.add_local_candidate(host_cand);
        }

        let turn_stream = match (
            &config.relay_proxy,
            turn_client.as_ref().and_then(TurnClient::stream_target),
        ) {
            (Some(proxy), Some(target)) => Some(TurnStream::connect(proxy, target.clone())),
            _ => None,
        };

        let mut opus_encoder = OpusEncoder::new(
            AUDIO_SAMPLE_RATE_HZ as i32,
            AUDIO_CHANNELS as usize,
            Application::Voip,
        )
        .map_err(|e| LiveSessionError::Opus(format!("encoder init: {e}")))?;
        opus_encoder.bitrate_bps = OPUS_TARGET_BITRATE_BPS;

        let opus_decoder = OpusDecoder::new(AUDIO_SAMPLE_RATE_HZ as i32, AUDIO_CHANNELS as usize)
            .map_err(|e| LiveSessionError::Opus(format!("decoder init: {e}")))?;

        let pt_opus = rtc
            .codec_config()
            .params()
            .iter()
            .find(|p| p.spec().codec == Codec::Opus)
            .map(|p| p.pt())
            .unwrap_or_else(|| Pt::new_with_value(111));
        let pt_h264 = Pt::new_with_value(PT_H264_DYNAMIC);

        let mut session = Self {
            handle,
            rtc,
            socket,
            local_addr,
            local_ufrag,
            local_pwd,
            local_dtls_fp_hex,
            turn_client,
            turn_stream,
            turn_stream_redial_at: None,
            relay_proxy: config.relay_proxy.clone(),
            is_caller: None,
            dtls_configured: false,
            dtls_connected: false,
            media_declared: false,
            media_linked: false,
            local_host_candidate_emitted: false,
            local_relay_candidate_emitted: false,
            pending_outgoing_signals: VecDeque::new(),
            pending_remote_candidates: Vec::new(),
            early_candidates: VecDeque::new(),
            dropped_unsolicited: 0,
            next_timeout: None,
            opus_encoder,
            opus_decoder,
            h264_depacketizer: H264Depacketizer::default(),
            rx_audio_queue: VecDeque::with_capacity(MAX_RX_AUDIO_FRAMES),
            rx_video_queue: VecDeque::with_capacity(MAX_RX_VIDEO_FRAMES),
            audio_mid: Mid::from("aud"),
            video_mid: Mid::from("vid"),
            pt_opus,
            pt_h264,
            audio_tx_ssrc: None,
            video_tx_ssrc: None,
            audio_seq: 1,
            audio_rtp_ts: 0,
            video_seq: 1,
            audio_tx_frames: 0,
            audio_rx_frames: 0,
            video_tx_frames: 0,
            video_rx_frames: 0,
        };
        session.drain_rtc(Instant::now());
        Ok(session)
    }

    pub fn local_dtls_fingerprint_hex(&self) -> &str {
        &self.local_dtls_fp_hex
    }

    pub fn local_ice_ufrag(&self) -> &str {
        &self.local_ufrag
    }

    pub fn local_ice_pwd(&self) -> &str {
        &self.local_pwd
    }

    /// The call's UDP address; `0.0.0.0:0` in relay-proxy mode, which has no
    /// UDP socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn state(&self) -> RtcCallState {
        self.handle.state()
    }

    pub fn is_media_linked(&self) -> bool {
        self.media_linked
    }

    pub fn sas_code(&self) -> Option<String> {
        self.handle.sas_code()
    }

    pub fn set_muted(&mut self, muted: bool) {
        self.handle.set_muted(muted);
    }

    pub fn set_video_enabled(&mut self, enabled: bool) {
        self.handle.set_video_enabled(enabled);
    }

    pub fn is_muted(&self) -> bool {
        self.handle.is_muted()
    }

    pub fn is_video_enabled(&self) -> bool {
        self.handle.is_video_enabled()
    }

    /// Initiate an outgoing call and return the encoded `NHCALL1:O|...` wire string.
    pub fn start_outgoing(
        &mut self,
        call_id: String,
        now_unix_s: u64,
        video: bool,
    ) -> Result<String, LiveSessionError> {
        let offer = self.handle.start_outgoing(
            call_id,
            now_unix_s,
            video,
            self.local_ufrag.clone(),
            self.local_dtls_fp_hex.clone(),
        )?;
        self.is_caller = Some(true);
        let wire = offer.encode()?;
        self.queue_local_candidates(now_unix_s);
        Ok(wire)
    }

    /// Accept an incoming call currently in [`RtcCallState::Ringing`], returning the `NHCALL1:A|...` wire string.
    pub fn accept_incoming(
        &mut self,
        now_unix_s: u64,
        accept_video: bool,
    ) -> Result<String, LiveSessionError> {
        let answer = self.handle.accept_incoming(
            now_unix_s,
            accept_video,
            self.local_ufrag.clone(),
            self.local_dtls_fp_hex.clone(),
        )?;
        self.is_caller = Some(false);
        let wire = answer.encode()?;
        self.queue_local_candidates(now_unix_s);
        self.try_configure_transport(Instant::now());
        Ok(wire)
    }

    /// Apply a remote `NHCALL1:` frame or ICE candidate wire string.
    /// Returns any immediate signaling responses (such as `Ringing` or queued `NHCALL1:C|` candidates).
    pub fn apply_signal(
        &mut self,
        wire: &str,
        now_unix_s: u64,
    ) -> Result<Vec<String>, LiveSessionError> {
        let signal = decode_any(wire, now_unix_s)?;
        match signal {
            CallSignal::Frame(frame) => {
                let transition = self.handle.apply_remote_frame(&frame);
                match transition {
                    CallTransition::IncomingOffer => {
                        self.is_caller = Some(false);
                        if let Some(ringing) = self.handle.build_ringing(now_unix_s) {
                            if let Ok(r_wire) = ringing.encode() {
                                self.pending_outgoing_signals.push_back(r_wire);
                            }
                        }
                        self.replay_early_candidates(&frame.call_id, now_unix_s);
                    }
                    CallTransition::Answered => {
                        // Re-emit local candidates once upon Answer so DarkIRC ordering
                        // races prior to Answer cannot strand the callee without a candidate.
                        self.local_host_candidate_emitted = false;
                        self.local_relay_candidate_emitted = false;
                        self.queue_local_candidates(now_unix_s);
                        self.try_configure_transport(Instant::now());
                    }
                    CallTransition::EndedByPeer | CallTransition::RejectedByPeer => {
                        self.media_linked = false;
                    }
                    CallTransition::RemoteRinging | CallTransition::Ignored => {}
                }
            }
            CallSignal::Candidate(cand) => {
                if matches!(
                    self.handle.state(),
                    RtcCallState::Idle | RtcCallState::Ended
                ) {
                    self.hold_early_candidate(cand);
                } else {
                    self.add_remote_candidate(cand);
                }
            }
        }
        Ok(self.take_outgoing_signals())
    }

    /// Push a 20 ms 48 kHz mono PCM frame (960 `i16` samples) for Opus encoding & SRTP transmission.
    pub fn push_pcm_20ms(
        &mut self,
        samples: &[i16],
        _timestamp_ms: u64,
    ) -> Result<(), LiveSessionError> {
        let frame = AudioFramePcm {
            sample_rate_hz: AUDIO_SAMPLE_RATE_HZ,
            channels: AUDIO_CHANNELS,
            timestamp_ms: 0,
            samples: samples.to_vec(),
        };
        if !frame.is_valid_20ms_opus_input() {
            return Err(LiveSessionError::InvalidPcmFrame);
        }
        if !self.media_linked {
            return Ok(());
        }
        let ssrc = match self.audio_tx_ssrc {
            Some(s) => s,
            None => return Ok(()),
        };

        let pcm_to_encode: Vec<i16>;
        let pcm_slice: &[i16] = if self.handle.is_muted() {
            pcm_to_encode = vec![0i16; AUDIO_FRAME_SAMPLES_20MS];
            &pcm_to_encode
        } else {
            samples
        };

        let mut packet = vec![0u8; MAX_PACKET_BYTES];
        let n = self
            .opus_encoder
            .encode_s16(pcm_slice, AUDIO_FRAME_SAMPLES_20MS, &mut packet)
            .map_err(|e| LiveSessionError::Opus(format!("encode: {e}")))?;
        packet.truncate(n);

        let now = Instant::now();
        let seq = SeqNo::from(self.audio_seq);
        self.audio_seq = self.audio_seq.wrapping_add(1);
        let ts = self.audio_rtp_ts;
        self.audio_rtp_ts = self
            .audio_rtp_ts
            .wrapping_add(AUDIO_FRAME_SAMPLES_20MS as u32);

        {
            let mut direct = self.rtc.direct_api();
            if let Some(stream) = direct.stream_tx(&ssrc) {
                stream.write_rtp(RtpWrite::new(self.pt_opus, seq, ts, now, packet));
                self.audio_tx_frames += 1;
            }
        }
        self.drain_rtc(now);
        Ok(())
    }

    /// Pop the next decoded 20 ms 48 kHz mono PCM frame (960 `i16` samples), if any.
    pub fn pop_pcm_20ms(&mut self) -> Option<Vec<i16>> {
        self.rx_audio_queue.pop_front()
    }

    /// Push an encoded H.264 Annex-B access unit for RFC 6184 RTP packetization & SRTP send.
    pub fn push_encoded_video(&mut self, frame: VideoFrameEncoded) -> Result<(), LiveSessionError> {
        if frame.codec != VideoCodec::H264 || frame.payload.is_empty() {
            return Err(LiveSessionError::InvalidVideoFrame);
        }
        if !self.media_linked || !self.handle.is_video_enabled() {
            return Ok(());
        }
        let ssrc = match self.video_tx_ssrc {
            Some(s) => s,
            None => return Ok(()),
        };
        let chunks = packetize_h264_annex_b(&frame.payload);
        if chunks.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        for chunk in chunks {
            let seq = SeqNo::from(self.video_seq);
            self.video_seq = self.video_seq.wrapping_add(1);
            let mut direct = self.rtc.direct_api();
            if let Some(stream) = direct.stream_tx(&ssrc) {
                stream.write_rtp(
                    RtpWrite::new(self.pt_h264, seq, frame.timestamp_90khz, now, chunk.payload)
                        .marker(chunk.marker),
                );
            }
        }
        self.video_tx_frames += 1;
        self.drain_rtc(now);
        Ok(())
    }

    /// Pop the next reconstructed remote H.264 Annex-B access unit, if any.
    pub fn pop_encoded_video(&mut self) -> Option<VideoFrameEncoded> {
        self.rx_video_queue.pop_front()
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
        let (Some(proxy), Some(turn)) = (self.relay_proxy.as_ref(), self.turn_client.as_mut())
        else {
            return;
        };
        let Some(target) = turn.stream_target().cloned() else {
            return;
        };
        self.turn_stream = Some(TurnStream::connect(proxy, target));
        self.turn_stream_redial_at = Some(now);
        // The new relayed address must be advertised again once allocated.
        self.local_relay_candidate_emitted = false;
        turn.reset_allocation();
    }

    /// Send CreatePermission for every remote candidate the call knows. Run
    /// when an allocation appears (candidates that arrived earlier could not
    /// be permitted yet) and after a regather cleared the permissions.
    fn permit_remote_candidates(&mut self) {
        let Some(turn) = self.turn_client.as_mut() else {
            return;
        };
        let peer_addrs: Vec<SocketAddr> = self
            .handle
            .remote_candidates()
            .iter()
            .map(|c| SocketAddr::new(c.address, c.port))
            .collect();
        for addr in peer_addrs {
            if let Some(perm) = turn.build_create_permission(addr) {
                send_turn(
                    self.socket.as_ref(),
                    self.turn_stream.as_ref(),
                    turn.server_addr(),
                    &perm,
                );
            }
        }
    }

    /// Feed one packet from the TURN server to the TURN client and, for relayed
    /// data, to `str0m`. False when it is not TURN traffic.
    fn handle_turn_packet(
        &mut self,
        source: SocketAddr,
        pkt: &[u8],
        now: Instant,
        now_unix_s: u64,
    ) -> bool {
        let Some(turn) = self.turn_client.as_mut() else {
            return false;
        };
        match turn.handle_packet(source, pkt) {
            Some(Ok((peer, inner))) => {
                let dest = turn.relayed_addr().unwrap_or(self.local_addr);
                if let Ok(contents) = inner.as_slice().try_into() {
                    let _ = self.rtc.handle_input(Input::Receive(
                        now,
                        Receive {
                            proto: Protocol::Udp,
                            source: peer,
                            destination: dest,
                            contents,
                        },
                    ));
                    self.drain_rtc(now);
                }
                true
            }
            Some(Err(new_relay)) => {
                if new_relay {
                    self.local_relay_candidate_emitted = false;
                    if let Some(relayed) = turn.relayed_addr() {
                        if let Ok(cand) = Candidate::relayed(relayed, self.local_addr, "udp") {
                            self.rtc.add_local_candidate(cand);
                            self.drain_rtc(now);
                        }
                        self.queue_local_candidates(now_unix_s);
                    }
                    self.permit_remote_candidates();
                }
                true
            }
            None => false,
        }
    }

    /// Drive UDP receive, TURN control/indications, and `str0m` timeouts/events.
    pub fn poll(&mut self, now_unix_s: u64) -> LivePollResult {
        let now = Instant::now();
        let relay_only = self.handle.config().requires_turn_relay();
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            let Some(socket) = self.socket.as_ref() else {
                break;
            };
            match socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    let pkt = &buf[..n];
                    // Relay-only: everything arrives wrapped by the TURN server.
                    // A packet from anyone else (a scan, a forged ICE check) must
                    // never reach str0m, where it could open a direct path.
                    let from_turn_server = self
                        .turn_client
                        .as_ref()
                        .is_some_and(|turn| turn.server_addr() == source);
                    if relay_only && !from_turn_server {
                        self.dropped_unsolicited += 1;
                        continue;
                    }
                    let handled_by_turn = self.handle_turn_packet(source, pkt, now, now_unix_s);
                    if !handled_by_turn && relay_only {
                        self.dropped_unsolicited += 1;
                        continue;
                    }

                    if !handled_by_turn {
                        if let Ok(contents) = pkt.try_into() {
                            let _ = self.rtc.handle_input(Input::Receive(
                                now,
                                Receive {
                                    proto: Protocol::Udp,
                                    source,
                                    destination: self.local_addr,
                                    contents,
                                },
                            ));
                            self.drain_rtc(now);
                        }
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    break;
                }
                Err(_) => break,
            }
        }

        self.redial_dropped_turn_stream(now);

        // Relay-proxy mode: TURN messages that arrived over the Tor/Nym stream.
        if let (Some(stream), Some(server)) = (
            self.turn_stream.as_ref(),
            self.turn_client.as_ref().map(TurnClient::server_addr),
        ) {
            for pkt in stream.drain() {
                self.handle_turn_packet(server, &pkt, now, now_unix_s);
            }
        }

        if let Some(turn) = self.turn_client.as_mut() {
            let server = turn.server_addr();
            for ctrl in turn.poll_control(now) {
                send_turn(
                    self.socket.as_ref(),
                    self.turn_stream.as_ref(),
                    server,
                    &ctrl,
                );
            }
        }

        if self.next_timeout.is_some_and(|t| now >= t) {
            let _ = self.rtc.handle_input(Input::Timeout(now));
            self.drain_rtc(now);
        }

        LivePollResult {
            state: self.handle.state(),
            media_linked: self.media_linked,
            outgoing_signals: self.take_outgoing_signals(),
            sas_code: self.handle.sas_code(),
            remote_ufrag: self.handle.remote_ufrag().to_string(),
            remote_dtls_fp_hex: self.handle.remote_dtls_fp_hex().to_string(),
            remote_candidate_count: self.handle.remote_candidates().len(),
            audio_tx_frames: self.audio_tx_frames,
            audio_rx_frames: self.audio_rx_frames,
            video_tx_frames: self.video_tx_frames,
            video_rx_frames: self.video_rx_frames,
        }
    }

    /// Re-emit local ICE/TURN candidates and refresh TURN permissions after a brief
    /// network or DarkIRC interruption without resetting the active call or DTLS state.
    pub fn regather_ice(&mut self, now_unix_s: u64) -> Vec<String> {
        if !matches!(
            self.handle.state(),
            RtcCallState::Offering
                | RtcCallState::Ringing
                | RtcCallState::Connecting
                | RtcCallState::Active
        ) {
            return Vec::new();
        }
        if !self.handle.config().requires_turn_relay() && !self.local_addr.ip().is_loopback() {
            let new_ip = discover_local_ipv4();
            if !new_ip.is_loopback() && new_ip != self.local_addr.ip() {
                self.local_addr = SocketAddr::new(new_ip, self.local_addr.port());
                if let Ok(cand) = Candidate::host(self.local_addr, "udp") {
                    self.rtc.add_local_candidate(cand);
                }
            }
        }
        if let Some(turn) = self.turn_client.as_mut() {
            turn.trigger_regather();
        }
        self.permit_remote_candidates();
        self.local_host_candidate_emitted = false;
        self.local_relay_candidate_emitted = false;
        self.queue_local_candidates(now_unix_s);
        self.try_configure_transport(Instant::now());
        self.take_outgoing_signals()
    }

    /// End or decline the call and emit `NHCALL1:H|...` or `NHCALL1:X|...`.
    pub fn end(&mut self, now_unix_s: u64) -> Option<String> {
        self.media_linked = false;
        self.rtc.disconnect();
        self.handle
            .end_or_reject(now_unix_s)
            .and_then(|frame| frame.encode().ok())
    }

    fn take_outgoing_signals(&mut self) -> Vec<String> {
        self.pending_outgoing_signals.drain(..).collect()
    }

    /// Queue a new, policy-allowed candidate for `str0m`. Duplicates are not
    /// queued again, and both lists stop at [`MAX_REMOTE_CANDIDATES`].
    fn add_remote_candidate(&mut self, cand: IceCandidateFrame) {
        if self.handle.add_remote_candidate(cand.clone()) == Ok(true) {
            if self.pending_remote_candidates.len() < MAX_REMOTE_CANDIDATES {
                self.pending_remote_candidates.push(cand);
            }
            self.try_configure_transport(Instant::now());
        }
    }

    /// Keep a candidate for a call that has not been offered yet. Bounded and
    /// deduplicated; candidates for an ended call ID are dropped, and so are
    /// ones the ICE policy blocks, before they can evict usable relay
    /// candidates from the FIFO.
    fn hold_early_candidate(&mut self, cand: IceCandidateFrame) {
        if !self.handle.config().allows_candidate(cand.candidate_type)
            || self.handle.is_call_terminated(&cand.call_id)
            || self.early_candidates.contains(&cand)
        {
            return;
        }
        if self.early_candidates.len() >= MAX_EARLY_CANDIDATES {
            self.early_candidates.pop_front();
        }
        self.early_candidates.push_back(cand);
    }

    /// Apply the still-fresh held candidates for `call_id` once its offer
    /// arrives, and forget the rest.
    fn replay_early_candidates(&mut self, call_id: &str, now_unix_s: u64) {
        let held = std::mem::take(&mut self.early_candidates);
        for cand in held {
            let fresh = now_unix_s.saturating_sub(cand.unix_s) <= crate::signaling::CANDIDATE_TTL_S;
            if cand.call_id == call_id && fresh {
                self.add_remote_candidate(cand);
            }
        }
    }

    fn queue_local_candidates(&mut self, now_unix_s: u64) {
        let Some(call_id) = self.handle.call_id().map(str::to_string) else {
            return;
        };
        let state = self.handle.state();
        if !matches!(
            state,
            RtcCallState::Offering | RtcCallState::Connecting | RtcCallState::Active
        ) {
            return;
        }
        if !self.local_host_candidate_emitted && !self.handle.config().requires_turn_relay() {
            let frame = IceCandidateFrame {
                call_id: call_id.clone(),
                unix_s: now_unix_s,
                candidate_type: IceCandidateType::Host,
                transport: IceTransport::Udp,
                address: self.local_addr.ip(),
                port: self.local_addr.port(),
                ice_ufrag: self.local_ufrag.clone(),
                ice_pwd: self.local_pwd.clone(),
            };
            if let Ok(wire) = frame.encode() {
                self.pending_outgoing_signals.push_back(wire);
                self.local_host_candidate_emitted = true;
            }
        }
        if !self.local_relay_candidate_emitted {
            if let Some(turn) = self.turn_client.as_ref() {
                if let Some(relay_frame) = turn.build_relay_candidate(
                    &call_id,
                    now_unix_s,
                    &self.local_ufrag,
                    &self.local_pwd,
                ) {
                    if let Ok(wire) = relay_frame.encode() {
                        self.pending_outgoing_signals.push_back(wire);
                        self.local_relay_candidate_emitted = true;
                    }
                }
            }
        }
    }

    fn try_configure_transport(&mut self, now: Instant) {
        let Some(is_caller) = self.is_caller else {
            return;
        };
        if !matches!(
            self.handle.state(),
            RtcCallState::Connecting | RtcCallState::Active
        ) {
            return;
        }

        // Add any queued remote ICE candidates into str0m.
        let mut remote_creds: Option<(String, String)> = None;
        for cand in self.pending_remote_candidates.drain(..) {
            if !cand.ice_ufrag.is_empty() && !cand.ice_pwd.is_empty() {
                remote_creds = Some((cand.ice_ufrag.clone(), cand.ice_pwd.clone()));
            }
            let addr = SocketAddr::new(cand.address, cand.port);
            if let Some(turn) = self.turn_client.as_mut() {
                if let Some(perm) = turn.build_create_permission(addr) {
                    send_turn(
                        self.socket.as_ref(),
                        self.turn_stream.as_ref(),
                        turn.server_addr(),
                        &perm,
                    );
                }
            }
            let str0m_cand = match cand.candidate_type {
                IceCandidateType::Host => Candidate::host(addr, "udp"),
                IceCandidateType::ServerReflexive => Candidate::server_reflexive(addr, addr, "udp"),
                IceCandidateType::Relay => Candidate::relayed(addr, addr, "udp"),
            };
            if let Ok(c) = str0m_cand {
                self.rtc.add_remote_candidate(c);
            }
        }

        if !self.media_declared {
            if let Some(call_id) = self.handle.call_id() {
                let (c_aud, r_aud, c_vid, r_vid) = derive_ssrcs(call_id);
                let (tx_aud, rx_aud, tx_vid, rx_vid) = if is_caller {
                    (c_aud, r_aud, c_vid, r_vid)
                } else {
                    (r_aud, c_aud, r_vid, c_vid)
                };
                {
                    let mut direct = self.rtc.direct_api();
                    direct.declare_media(self.audio_mid, MediaKind::Audio);
                    direct.declare_stream_tx(tx_aud, None, self.audio_mid, None);
                    direct.expect_stream_rx(rx_aud, None, self.audio_mid, None);

                    direct.declare_media(self.video_mid, MediaKind::Video);
                    direct.declare_stream_tx(tx_vid, None, self.video_mid, None);
                    direct.expect_stream_rx(rx_vid, None, self.video_mid, None);
                }
                self.audio_tx_ssrc = Some(tx_aud);
                self.video_tx_ssrc = Some(tx_vid);
                self.media_declared = true;
            }
        }

        if !self.dtls_configured {
            let remote_fp_hex = self.handle.remote_dtls_fp_hex().to_string();
            let remote_ufrag = self.handle.remote_ufrag().to_string();
            // Look up creds from any stored remote candidate with ice_pwd.
            let stored_creds = remote_creds.or_else(|| {
                self.handle
                    .remote_candidates()
                    .iter()
                    .find(|c| !c.ice_ufrag.is_empty() && !c.ice_pwd.is_empty())
                    .map(|c| (c.ice_ufrag.clone(), c.ice_pwd.clone()))
            });
            if let (Some(fp_bytes), Some((ufrag, pass))) =
                (parse_hex_32(&remote_fp_hex), stored_creds)
            {
                let effective_ufrag = if remote_ufrag.is_empty() {
                    ufrag
                } else {
                    remote_ufrag
                };
                let mut direct = self.rtc.direct_api();
                direct.set_ice_lite(false);
                direct.set_ice_controlling(is_caller);
                direct.set_remote_ice_credentials(str0m::ice::IceCreds {
                    ufrag: effective_ufrag,
                    pass,
                });
                direct.set_remote_fingerprint(Fingerprint {
                    hash_func: "sha-256".to_string(),
                    bytes: fp_bytes,
                });
                if direct.start_dtls(is_caller).is_ok() {
                    self.dtls_configured = true;
                }
            }
        }

        let _ = self.rtc.handle_input(Input::Timeout(now));
        self.drain_rtc(now);
    }

    fn drain_rtc(&mut self, _now: Instant) {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next_timeout = Some(t);
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    let sent_via_turn = if let Some(turn) = self.turn_client.as_ref() {
                        if let Some(relayed) = turn.relayed_addr() {
                            if tx.source == relayed || self.handle.config().requires_turn_relay() {
                                if let Some(ind) =
                                    turn.wrap_send_indication(tx.destination, &tx.contents)
                                {
                                    send_turn(
                                        self.socket.as_ref(),
                                        self.turn_stream.as_ref(),
                                        turn.server_addr(),
                                        &ind,
                                    );
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    // Relay-only must never reach the peer from our own address, even if
                    // a transmit shows up before (or without) a TURN allocation.
                    if !sent_via_turn && !self.handle.config().requires_turn_relay() {
                        if let Some(socket) = &self.socket {
                            let _ = socket.send_to(&tx.contents, tx.destination);
                        }
                    }
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::Connected => {
                        self.dtls_connected = true;
                        self.media_linked = true;
                        self.handle.mark_media_connected();
                    }
                    Event::IceConnectionStateChange(ice_state) => match ice_state {
                        IceConnectionState::Disconnected => {
                            self.media_linked = false;
                        }
                        IceConnectionState::Connected | IceConnectionState::Completed
                            if self.dtls_connected =>
                        {
                            self.media_linked = true;
                        }
                        _ => {}
                    },
                    Event::RtpPacket(pkt) => {
                        if pkt.header.payload_type == self.pt_opus {
                            let mut pcm = vec![0i16; AUDIO_FRAME_SAMPLES_20MS];
                            if let Ok(samples) = self.opus_decoder.decode_s16(
                                &pkt.payload,
                                AUDIO_FRAME_SAMPLES_20MS,
                                &mut pcm,
                            ) {
                                if samples > 0 {
                                    pcm.truncate(samples);
                                    if self.rx_audio_queue.len() >= MAX_RX_AUDIO_FRAMES {
                                        self.rx_audio_queue.pop_front();
                                    }
                                    self.rx_audio_queue.push_back(pcm);
                                    self.audio_rx_frames += 1;
                                }
                            }
                        } else if pkt.header.payload_type == self.pt_h264 {
                            if let Some(frame) = self.h264_depacketizer.push_rtp(
                                pkt.header.timestamp,
                                pkt.header.marker,
                                &pkt.payload,
                            ) {
                                if self.rx_video_queue.len() >= MAX_RX_VIDEO_FRAMES {
                                    self.rx_video_queue.pop_front();
                                }
                                self.rx_video_queue.push_back(frame);
                                self.video_rx_frames += 1;
                            }
                        }
                    }
                    _ => {}
                },
                Err(_) => break,
            }
        }
    }
}

fn derive_ssrcs(call_id: &str) -> (Ssrc, Ssrc, Ssrc, Ssrc) {
    let bytes = call_id.as_bytes();
    let mut a = [0u8; 4];
    let mut b = [0u8; 4];
    for i in 0..4 {
        a[i] = bytes.get(i).copied().unwrap_or(0x11);
        b[i] = bytes.get(i + 4).copied().unwrap_or(0x22);
    }
    let c_aud = u32::from_be_bytes(a) | 1;
    let mut r_aud = u32::from_be_bytes(b) | 1;
    if r_aud == c_aud {
        r_aud ^= 0x0101_0100;
    }
    let c_vid = c_aud.wrapping_add(0x1111_1110) | 1;
    let r_vid = r_aud.wrapping_add(0x2222_2220) | 1;
    (c_aud.into(), r_aud.into(), c_vid.into(), r_vid.into())
}

fn discover_local_ipv4() -> IpAddr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        // Non-sending UDP connect lets the OS select the outbound LAN interface IP.
        if sock.connect("192.0.2.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if !addr.ip().is_unspecified() {
                    return addr.ip();
                }
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            CHARS[idx] as char
        })
        .collect()
}

/// Minimum gap between redials of a dropped relay-proxy stream.
const TURN_STREAM_REDIAL: Duration = Duration::from_secs(5);

/// Send a TURN message over the relay-proxy stream when there is one, else
/// over the call's UDP socket. Relay-proxy mode has no socket, so a TURN
/// message is never sent in the clear if its stream is missing.
fn send_turn(
    socket: Option<&UdpSocket>,
    stream: Option<&TurnStream>,
    server: SocketAddr,
    pkt: &[u8],
) {
    match (stream, socket) {
        (Some(stream), _) => stream.send(pkt),
        (None, Some(socket)) => {
            let _ = socket.send_to(pkt, server);
        }
        (None, None) => {}
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_hex_32(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 64 || hex.bytes().all(|b| b == b'0') {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    let bytes = hex.as_bytes();
    for i in (0..64).step_by(2) {
        let s = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signaling::CallFrame;
    use crate::turn::test_support::answer_allocate;
    use crate::{CallKind, RelayProxy, RtcIcePolicy, RtcMediaKind};
    use std::time::Duration;

    fn now_s() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn turn_creds() -> TurnCredentials {
        TurnCredentials {
            username: "u".into(),
            credential: "p".into(),
            ttl_s: 600,
        }
    }

    /// Relay-only over the UDP socket, TURN at `turn`.
    fn udp_relay_cfg(turn: SocketAddr) -> RtcCallConfig {
        RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec![format!("turn:{turn}")],
            disable_direct_connection: false,
            relay_proxy: None,
        }
    }

    fn candidate_wire(
        call_id: &str,
        unix_s: u64,
        kind: IceCandidateType,
        last_octet: u8,
        port: u16,
    ) -> String {
        IceCandidateFrame {
            call_id: call_id.into(),
            unix_s,
            candidate_type: kind,
            transport: IceTransport::Udp,
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, last_octet)),
            port,
            ice_ufrag: "Ab12cd34".into(),
            ice_pwd: "PwdToken1234567890abcd".into(),
        }
        .encode()
        .unwrap()
    }

    fn offer_wire(call_id: &str, unix_s: u64) -> String {
        CallFrame {
            kind: CallKind::Offer,
            call_id: call_id.into(),
            unix_s,
            video: false,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "ab".repeat(32),
        }
        .encode()
        .unwrap()
    }

    /// TURN over Tor/Nym binds no UDP socket at all: nothing on the device
    /// answers UDP, and TURN can only go out through the proxy stream.
    #[test]
    fn relay_proxy_session_binds_no_udp_socket() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            disable_direct_connection: false,
            relay_proxy: Some(RelayProxy::with_auth(
                proxy.local_addr().unwrap(),
                "0123456789abcdef",
                "0123456789abcdef0123456789abcdef",
            )),
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut session = LiveCallSession::new_with_bind_ip(cfg, Some(turn_creds()), localhost)
            .expect("relay-proxy session");
        assert!(session.socket.is_none());
        assert!(session.turn_stream.is_some());
        assert!(session.local_addr().ip().is_unspecified());
        assert_eq!(session.local_addr().port(), 0);

        let now = now_s();
        let offer = session
            .start_outgoing("0011223344556677".into(), now, false)
            .unwrap();
        assert!(offer.starts_with("NHCALL1:O|"));
        // No host candidate is ever offered, and polling needs no socket.
        assert!(session.poll(now).outgoing_signals.is_empty());
        assert_eq!(session.dropped_unsolicited, 0);
    }

    /// Relay-only must fail closed when its TURN server is unusable over UDP,
    /// instead of building a session that never connects.
    #[test]
    fn relay_only_session_without_udp_turn_fails_closed() {
        let cfg = RtcCallConfig {
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            ..udp_relay_cfg("127.0.0.1:3478".parse().unwrap())
        };
        let err = LiveCallSession::new_with_bind_ip(
            cfg,
            Some(turn_creds()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .err()
        .expect("turns:-only relay without a proxy is refused");
        assert!(matches!(
            err,
            LiveSessionError::Config(RtcConfigError::RelayOnlyNeedsUdpTurn)
        ));
    }

    /// Under relay-only, UDP from anyone but the TURN server is dropped before
    /// it reaches `str0m`, while the TURN exchange itself still allocates.
    #[test]
    fn relay_only_drops_udp_not_from_the_turn_server() {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let turn = UdpSocket::bind("127.0.0.1:0").unwrap();
        turn.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let turn_addr = turn.local_addr().unwrap();
        let mut session = LiveCallSession::new_with_bind_ip(
            udp_relay_cfg(turn_addr),
            Some(turn_creds()),
            localhost,
        )
        .unwrap();
        let now = now_s();
        session
            .start_outgoing("0011223344556677".into(), now, false)
            .unwrap();

        // Fake TURN server: 401 challenge, then a signed Allocate success.
        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let mut relay_candidate = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 2048];
        while relay_candidate.is_none() && Instant::now() < deadline {
            let polled = session.poll(now);
            relay_candidate = polled
                .outgoing_signals
                .into_iter()
                .find(|s| s.starts_with("NHCALL1:C|"));
            if let Ok((n, from)) = turn.recv_from(&mut buf) {
                if let Some(reply) = answer_allocate(&buf[..n], relayed, "u", "p") {
                    turn.send_to(&reply, from).unwrap();
                }
            }
        }
        let relay_candidate = relay_candidate.expect("allocation over UDP TURN");
        assert!(relay_candidate.contains("|r|u|198.51.100.9|40000|"));
        assert_eq!(session.dropped_unsolicited, 0);

        // An unsolicited sender: a forged STUN Binding request and junk.
        let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut binding = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        binding.extend_from_slice(&[7u8; 12]);
        attacker.send_to(&binding, session.local_addr()).unwrap();
        attacker
            .send_to(b"not-a-stun-packet", session.local_addr())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.dropped_unsolicited < 2 && Instant::now() < deadline {
            let _ = session.poll(now);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(session.dropped_unsolicited, 2);
        // Nothing was answered toward the attacker.
        attacker
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(attacker.recv_from(&mut buf).is_err());
    }

    /// A peer trickling candidates cannot grow the pending queue: duplicates
    /// are not re-queued and unique ones stop at the cap.
    #[test]
    fn remote_candidate_flood_is_capped() {
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            relay_proxy: None,
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut caller = LiveCallSession::new_with_bind_ip(cfg, None, localhost).unwrap();
        let now = now_s();
        let call_id = "8899aabbccddeeff";
        // While Offering, candidates wait in `pending_remote_candidates`.
        caller.start_outgoing(call_id.into(), now, false).unwrap();

        let dup = candidate_wire(call_id, now, IceCandidateType::Host, 7, 40_000);
        for _ in 0..500 {
            caller.apply_signal(&dup, now).unwrap();
        }
        assert_eq!(caller.pending_remote_candidates.len(), 1);

        for i in 0..500u16 {
            let wire = candidate_wire(call_id, now, IceCandidateType::Host, 8, 41_000 + i);
            caller.apply_signal(&wire, now).unwrap();
        }
        assert_eq!(
            caller.pending_remote_candidates.len(),
            MAX_REMOTE_CANDIDATES
        );
        assert_eq!(
            caller.handle.remote_candidates().len(),
            MAX_REMOTE_CANDIDATES
        );
    }

    /// Host candidates blocked by relay-only must not take early-candidate
    /// slots, or a burst of them would evict the relay candidate the call needs.
    #[test]
    fn policy_blocked_early_candidates_cannot_evict_relay_ones() {
        let turn = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut callee = LiveCallSession::new_with_bind_ip(
            udp_relay_cfg(turn.local_addr().unwrap()),
            Some(turn_creds()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .unwrap();
        let now = now_s();
        let call_id = "aabbccddeeff0011";
        let relay = candidate_wire(call_id, now, IceCandidateType::Relay, 9, 40_000);
        assert!(callee.apply_signal(&relay, now).unwrap().is_empty());
        for i in 0..(MAX_EARLY_CANDIDATES as u16 * 2) {
            let host = candidate_wire(call_id, now, IceCandidateType::Host, 10, 50_000 + i);
            let srflx = candidate_wire(
                call_id,
                now,
                IceCandidateType::ServerReflexive,
                11,
                50_000 + i,
            );
            callee.apply_signal(&host, now).unwrap();
            callee.apply_signal(&srflx, now).unwrap();
        }
        assert_eq!(callee.early_candidates.len(), 1);

        let replies = callee.apply_signal(&offer_wire(call_id, now), now).unwrap();
        assert!(replies[0].starts_with("NHCALL1:R|"));
        assert_eq!(callee.poll(now).remote_candidate_count, 1);
        assert_eq!(
            callee.handle.remote_candidates()[0].candidate_type,
            IceCandidateType::Relay
        );
    }

    #[test]
    fn opus_pure_48khz_mono_20ms_sine_roundtrip() {
        let mut enc = OpusEncoder::new(48_000, 1, Application::Voip).unwrap();
        enc.bitrate_bps = 32_000;
        let mut dec = OpusDecoder::new(48_000, 1).unwrap();

        // Warm up 5 frames of 440 Hz sine wave at 48 kHz mono.
        let mut last_energy = 0.0f64;
        for frame_idx in 0..5 {
            let mut pcm = Vec::with_capacity(AUDIO_FRAME_SAMPLES_20MS);
            for i in 0..AUDIO_FRAME_SAMPLES_20MS {
                let sample_idx = frame_idx * AUDIO_FRAME_SAMPLES_20MS + i;
                let t = sample_idx as f64 / 48_000.0;
                let val = (2.0 * std::f64::consts::PI * 440.0 * t).sin() * 12_000.0;
                pcm.push(val as i16);
            }
            let mut pkt = vec![0u8; MAX_PACKET_BYTES];
            let n = enc
                .encode_s16(&pcm, AUDIO_FRAME_SAMPLES_20MS, &mut pkt)
                .unwrap();
            assert!(n > 2);
            let mut out = vec![0i16; AUDIO_FRAME_SAMPLES_20MS];
            let decoded_samples = dec
                .decode_s16(&pkt[..n], AUDIO_FRAME_SAMPLES_20MS, &mut out)
                .unwrap();
            assert_eq!(decoded_samples, AUDIO_FRAME_SAMPLES_20MS);
            last_energy = out.iter().map(|&s| (s as f64) * (s as f64)).sum::<f64>()
                / AUDIO_FRAME_SAMPLES_20MS as f64;
        }
        assert!(
            last_energy > 1000.0,
            "expected audible sine energy, got {last_energy}"
        );
    }

    #[test]
    fn two_live_sessions_connect_and_exchange_audio_and_video() {
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioVideo,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            relay_proxy: None,
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut caller = LiveCallSession::new_with_bind_ip(cfg.clone(), None, localhost).unwrap();
        let mut callee = LiveCallSession::new_with_bind_ip(cfg, None, localhost).unwrap();

        assert_eq!(caller.local_dtls_fingerprint_hex().len(), 64);
        assert_ne!(caller.local_dtls_fingerprint_hex(), "00".repeat(32));

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Caller creates Offer + Host ICE candidate
        let offer_wire = caller
            .start_outgoing("0011223344556677".into(), now_s, true)
            .unwrap();
        let caller_poll = caller.poll(now_s);
        assert_eq!(caller_poll.outgoing_signals.len(), 1);
        let caller_cand_wire = caller_poll.outgoing_signals[0].clone();

        // 2. Callee receives Offer + Candidate, accepts with video, sends Answer + Host ICE candidate
        let ringing_sigs = callee.apply_signal(&offer_wire, now_s).unwrap();
        assert_eq!(ringing_sigs.len(), 1);
        assert!(ringing_sigs[0].starts_with("NHCALL1:R|"));
        let _ = callee.apply_signal(&caller_cand_wire, now_s).unwrap();

        let answer_wire = callee.accept_incoming(now_s, true).unwrap();
        let callee_poll = callee.poll(now_s);
        assert_eq!(callee_poll.outgoing_signals.len(), 1);
        let callee_cand_wire = callee_poll.outgoing_signals[0].clone();

        // 3. Caller applies Answer + Candidate
        let _ = caller.apply_signal(&ringing_sigs[0], now_s).unwrap();
        let _ = caller.apply_signal(&answer_wire, now_s).unwrap();
        let _ = caller.apply_signal(&callee_cand_wire, now_s).unwrap();

        // 4. Drive ICE + DTLS-SRTP handshake to Connected on both peers
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let p1 = caller.poll(now_s);
            let p2 = callee.poll(now_s);
            if p1.media_linked && p2.media_linked {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        assert!(caller.is_media_linked(), "caller media must link");
        assert!(callee.is_media_linked(), "callee media must link");
        assert!(caller.sas_code().is_some());
        assert_eq!(caller.sas_code(), callee.sas_code());

        // 5. Exchange 48 kHz mono 20 ms Opus audio frames
        for idx in 0..8u64 {
            let mut pcm = Vec::with_capacity(AUDIO_FRAME_SAMPLES_20MS);
            for i in 0..AUDIO_FRAME_SAMPLES_20MS {
                let t = ((idx as usize * AUDIO_FRAME_SAMPLES_20MS) + i) as f64 / 48_000.0;
                pcm.push(((2.0 * std::f64::consts::PI * 520.0 * t).sin() * 14_000.0) as i16);
            }
            caller.push_pcm_20ms(&pcm, idx * 20).unwrap();
            let _ = caller.poll(now_s);
            let _ = callee.poll(now_s);
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut rx_pcm_frames = Vec::new();
        for _ in 0..40 {
            let _ = caller.poll(now_s);
            let _ = callee.poll(now_s);
            while let Some(frame) = callee.pop_pcm_20ms() {
                rx_pcm_frames.push(frame);
            }
            if rx_pcm_frames.len() >= 4 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !rx_pcm_frames.is_empty(),
            "callee should decode received Opus audio frames"
        );
        let last_rx = rx_pcm_frames.last().unwrap();
        assert_eq!(last_rx.len(), AUDIO_FRAME_SAMPLES_20MS);
        let energy: f64 = last_rx
            .iter()
            .map(|&s| (s as f64) * (s as f64))
            .sum::<f64>()
            / AUDIO_FRAME_SAMPLES_20MS as f64;
        assert!(
            energy > 100.0,
            "expected non-silent decoded audio, energy={energy}"
        );

        // 6. Exchange H.264 IDR frame > 2500 bytes (FU-A fragmented)
        let mut big_idr = vec![
            0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80, 0, 0, 0, 1,
            0x65,
        ];
        for i in 0..3000u32 {
            big_idr.push(((i * 7 + 3) & 0xFF) as u8);
        }
        let tx_video = VideoFrameEncoded {
            codec: VideoCodec::H264,
            keyframe: true,
            timestamp_90khz: 90_000,
            payload: big_idr.clone(),
        };
        caller.push_encoded_video(tx_video).unwrap();
        let mut rx_video = None;
        for _ in 0..60 {
            let _ = caller.poll(now_s);
            let _ = callee.poll(now_s);
            if let Some(vf) = callee.pop_encoded_video() {
                rx_video = Some(vf);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let rx_video = rx_video.expect("callee should receive fragmented H.264 IDR");
        assert!(rx_video.keyframe);
        assert_eq!(rx_video.codec, VideoCodec::H264);
        assert_eq!(rx_video.payload, big_idr);

        // 7. End call cleanly
        let hangup = caller.end(now_s).unwrap();
        let _ = callee.apply_signal(&hangup, now_s).unwrap();
        assert_eq!(caller.state(), RtcCallState::Ended);
        assert_eq!(callee.state(), RtcCallState::Ended);
    }

    #[test]
    fn candidate_that_arrives_before_its_offer_is_applied() {
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            relay_proxy: None,
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut caller = LiveCallSession::new_with_bind_ip(cfg.clone(), None, localhost).unwrap();
        let mut callee = LiveCallSession::new_with_bind_ip(cfg, None, localhost).unwrap();
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let offer = caller
            .start_outgoing("8899aabbccddeeff".into(), now_s, false)
            .unwrap();
        let candidate = caller.poll(now_s).outgoing_signals[0].clone();
        assert!(candidate.starts_with("NHCALL1:C|"));

        // A stray candidate for another call is held, then discarded.
        let stray = candidate.replacen("8899aabbccddeeff", "0000000000000001", 1);

        assert!(callee.apply_signal(&stray, now_s).unwrap().is_empty());
        assert!(callee.apply_signal(&candidate, now_s).unwrap().is_empty());
        assert_eq!(callee.poll(now_s).remote_candidate_count, 0);

        let replies = callee.apply_signal(&offer, now_s).unwrap();
        assert!(replies[0].starts_with("NHCALL1:R|"));
        assert_eq!(callee.poll(now_s).remote_candidate_count, 1);
        assert!(callee.early_candidates.is_empty());
    }

    #[test]
    fn regather_ice_reemits_candidates_without_resetting_active_call() {
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ice_servers: Vec::new(),
            disable_direct_connection: false,
            relay_proxy: None,
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut caller = LiveCallSession::new_with_bind_ip(cfg.clone(), None, localhost).unwrap();
        let mut callee = LiveCallSession::new_with_bind_ip(cfg, None, localhost).unwrap();

        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let offer_wire = caller
            .start_outgoing("0011223344556688".into(), now_s, false)
            .unwrap();
        let caller_cand = caller
            .poll(now_s)
            .outgoing_signals
            .into_iter()
            .next()
            .unwrap();

        let _ = callee.apply_signal(&offer_wire, now_s).unwrap();
        let _ = callee.apply_signal(&caller_cand, now_s).unwrap();
        let answer_wire = callee.accept_incoming(now_s, false).unwrap();
        let callee_cand = callee
            .poll(now_s)
            .outgoing_signals
            .into_iter()
            .next()
            .unwrap();

        let _ = caller.apply_signal(&answer_wire, now_s).unwrap();
        let _ = caller.apply_signal(&callee_cand, now_s).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let p1 = caller.poll(now_s);
            let p2 = callee.poll(now_s);
            if p1.media_linked && p2.media_linked {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(caller.is_media_linked());
        assert!(callee.is_media_linked());
        let initial_sas = caller.sas_code();
        assert!(initial_sas.is_some());

        let regathered = caller.regather_ice(now_s + 5);
        assert!(!regathered.is_empty());
        assert!(regathered[0].starts_with("NHCALL1:C|"));
        assert_eq!(caller.state(), RtcCallState::Active);
        assert_eq!(caller.sas_code(), initial_sas);
        let _ = callee.apply_signal(&regathered[0], now_s + 5).unwrap();

        let pcm = vec![900i16; AUDIO_FRAME_SAMPLES_20MS];
        caller.push_pcm_20ms(&pcm, 0).unwrap();
        let mut got_audio = false;
        for _ in 0..40 {
            let _ = caller.poll(now_s + 5);
            let _ = callee.poll(now_s + 5);
            if callee.pop_pcm_20ms().is_some() {
                got_audio = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(got_audio);
    }

    /// H2: Remote candidates arriving before TURN Allocate completes must be
    /// remembered and receive CreatePermission as soon as Allocate succeeds.
    #[test]
    fn remote_candidate_before_allocate_gets_create_permission_on_allocate() {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let turn = UdpSocket::bind("127.0.0.1:0").unwrap();
        turn.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let turn_addr = turn.local_addr().unwrap();
        let mut session = LiveCallSession::new_with_bind_ip(
            udp_relay_cfg(turn_addr),
            Some(turn_creds()),
            localhost,
        )
        .unwrap();
        let now = now_s();
        let call_id = "1122334455667788";
        session.start_outgoing(call_id.into(), now, false).unwrap();
        let answer_wire = CallFrame {
            kind: CallKind::Answer,
            call_id: call_id.into(),
            unix_s: now,
            video: false,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "cd".repeat(32),
        }
        .encode()
        .unwrap();
        let remote_cand = candidate_wire(call_id, now, IceCandidateType::Relay, 77, 51000);
        let _ = session.apply_signal(&answer_wire, now).unwrap();
        let _ = session.apply_signal(&remote_cand, now).unwrap();

        // Drain the pending candidate before answering Allocate.
        let _ = session.poll(now);
        assert!(session.pending_remote_candidates.is_empty());
        assert_eq!(session.turn_client.as_ref().unwrap().relayed_addr(), None);

        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let mut saw_create_perm = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut buf = [0u8; 2048];
        while !saw_create_perm && Instant::now() < deadline {
            let _ = session.poll(now);
            if let Ok((n, from)) = turn.recv_from(&mut buf) {
                if n >= 20 {
                    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
                    if msg_type == 0x0008 {
                        saw_create_perm = true;
                        break;
                    }
                }
                if let Some(reply) = answer_allocate(&buf[..n], relayed, "u", "p") {
                    turn.send_to(&reply, from).unwrap();
                }
            }
        }
        assert!(
            saw_create_perm,
            "expected CreatePermission (0x0008) after Allocate completed"
        );
    }

    /// Complete the 401 -> signed Allocate exchange through the session.
    fn allocate_through_session(session: &mut LiveCallSession, relayed: SocketAddr, now_s: u64) {
        let server = session.turn_client.as_ref().unwrap().server_addr();
        let t0 = Instant::now();
        for step in 0..2u64 {
            let at = t0 + Duration::from_secs(step);
            let ctrl = session.turn_client.as_mut().unwrap().poll_control(at);
            assert_eq!(ctrl.len(), 1);
            assert_eq!(u16::from_be_bytes([ctrl[0][0], ctrl[0][1]]), 0x0003);
            let reply = answer_allocate(&ctrl[0], relayed, "u", "p").unwrap();
            assert!(session.handle_turn_packet(server, &reply, at, now_s));
        }
        assert_eq!(
            session.turn_client.as_ref().unwrap().relayed_addr(),
            Some(relayed)
        );
    }

    /// H1: when the Tor/Nym stream to the TURN server drops, the redial must
    /// Allocate again on the new stream (the old allocation died with the old
    /// connection), advertise the new relay candidate and re-permit peers.
    #[test]
    fn turn_stream_redial_allocates_again_and_repermits_peers() {
        // Nothing listens: every stream to this "proxy" closes at once.
        let proxy_addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let cfg = RtcCallConfig {
            media_kind: RtcMediaKind::AudioOnly,
            ice_policy: RtcIcePolicy::TurnRelayOnly,
            ice_servers: vec!["turns:turn.test:5349?transport=tcp".into()],
            disable_direct_connection: false,
            relay_proxy: Some(RelayProxy::with_auth(
                proxy_addr,
                "0123456789abcdef",
                "0123456789abcdef0123456789abcdef",
            )),
        };
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut session = LiveCallSession::new_with_bind_ip(cfg, Some(turn_creds()), localhost)
            .expect("relay-proxy session");
        let now = now_s();
        let call_id = "deadbeefcafebabe";
        session.start_outgoing(call_id.into(), now, false).unwrap();
        let answer_wire = CallFrame {
            kind: CallKind::Answer,
            call_id: call_id.into(),
            unix_s: now,
            video: false,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "ef".repeat(32),
        }
        .encode()
        .unwrap();
        let remote_cand = candidate_wire(call_id, now, IceCandidateType::Relay, 88, 52000);
        let _ = session.apply_signal(&answer_wire, now).unwrap();
        let _ = session.apply_signal(&remote_cand, now).unwrap();
        let remote_addr: SocketAddr = "198.51.100.88:52000".parse().unwrap();

        let old_relay: SocketAddr = "198.51.100.1:41000".parse().unwrap();
        allocate_through_session(&mut session, old_relay, now);
        assert!(session.local_relay_candidate_emitted);
        let _ = session.take_outgoing_signals();
        // The candidate that came before the allocation is permitted now.
        assert!(session
            .turn_client
            .as_mut()
            .unwrap()
            .build_create_permission(remote_addr)
            .is_none());

        let deadline = Instant::now() + Duration::from_secs(5);
        while !session.turn_stream.as_ref().unwrap().is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(session.turn_stream.as_ref().unwrap().is_closed());
        session.turn_stream_redial_at = None;
        session.redial_dropped_turn_stream(Instant::now());

        assert_eq!(session.turn_client.as_ref().unwrap().relayed_addr(), None);
        assert!(!session.local_relay_candidate_emitted);
        let new_relay: SocketAddr = "198.51.100.1:41002".parse().unwrap();
        allocate_through_session(&mut session, new_relay, now);
        assert!(session.local_relay_candidate_emitted);
        assert!(
            session
                .pending_outgoing_signals
                .iter()
                .any(|s| s.starts_with("NHCALL1:C|") && s.contains("|198.51.100.1|41002|")),
            "expected the new relay candidate after re-Allocate"
        );
        assert!(
            session
                .turn_client
                .as_mut()
                .unwrap()
                .build_create_permission(remote_addr)
                .is_none(),
            "remote candidate should be permitted on the new allocation"
        );
    }

    /// An ICE regather over plain UDP TURN keeps the allocation (same
    /// 5-tuple: Refresh, not Allocate) and re-permits known peers at once.
    #[test]
    fn regather_ice_keeps_udp_turn_allocation_and_repermits() {
        let turn = UdpSocket::bind("127.0.0.1:0").unwrap();
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut session = LiveCallSession::new_with_bind_ip(
            udp_relay_cfg(turn.local_addr().unwrap()),
            Some(turn_creds()),
            localhost,
        )
        .unwrap();
        let now = now_s();
        let call_id = "a1b2c3d4e5f60718";
        session.start_outgoing(call_id.into(), now, false).unwrap();
        let answer_wire = CallFrame {
            kind: CallKind::Answer,
            call_id: call_id.into(),
            unix_s: now,
            video: false,
            ice_ufrag: "Ab12cd34".into(),
            dtls_fp_hex: "ab".repeat(32),
        }
        .encode()
        .unwrap();
        let _ = session.apply_signal(&answer_wire, now).unwrap();
        let cand = candidate_wire(call_id, now, IceCandidateType::Relay, 66, 53000);
        let _ = session.apply_signal(&cand, now).unwrap();
        let relayed: SocketAddr = "198.51.100.2:42000".parse().unwrap();
        allocate_through_session(&mut session, relayed, now);

        let _ = session.regather_ice(now + 5);
        let client = session.turn_client.as_mut().unwrap();
        assert_eq!(client.relayed_addr(), Some(relayed));
        let remote_addr: SocketAddr = "198.51.100.66:53000".parse().unwrap();
        assert!(
            client.build_create_permission(remote_addr).is_none(),
            "regather must re-permit known peers itself"
        );
        let ctrl = client.poll_control(Instant::now());
        assert!(ctrl
            .iter()
            .all(|p| u16::from_be_bytes([p[0], p[1]]) != 0x0003));
    }
}
