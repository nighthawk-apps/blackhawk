//! [`CallEngine`]: a call with its own network thread.
//!
//! The thread reads the call's socket and keeps `str0m` on time, so media does
//! not depend on how punctually an app's timers run. The app only moves speech
//! and video in and out, and reads [`CallEngine::poll`] now and then.

use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::media::{EncodedVideoFrame, TurnCredentials};
use crate::session::{CallError, CallSession, CallStatus};
use crate::RtcCallConfig;

/// Longest the thread waits for a packet before it looks at timers again. New
/// video is paced out over several of these rounds.
const MAX_WAIT: Duration = Duration::from_millis(10);
const MIN_WAIT: Duration = Duration::from_millis(1);
/// How often packets from the Tor/Nym stream are collected.
const STREAM_POLL: Duration = Duration::from_millis(5);
/// Larger than any packet a call or its TURN server sends.
const MAX_DATAGRAM: usize = 2048;

/// One 1:1 call. Create an engine per call: it cannot be reused. Dropping it
/// hangs up.
pub struct CallEngine {
    shared: Arc<Shared>,
}

struct Shared {
    session: Mutex<CallSession>,
    dropped: AtomicBool,
}

impl Shared {
    fn session(&self) -> MutexGuard<'_, CallSession> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run(&self) {
        let socket = self.session().socket();
        let mut buf = [0u8; MAX_DATAGRAM];
        loop {
            let wait = {
                let mut session = self.session();
                if self.dropped.load(Ordering::Acquire) {
                    session.shut_down();
                }
                let now = Instant::now();
                session.drive(now);
                if session.is_closed() {
                    return;
                }
                session.next_wait(now, MAX_WAIT).max(MIN_WAIT)
            };
            let Some(socket) = &socket else {
                thread::sleep(wait.min(STREAM_POLL));
                continue;
            };
            let received = socket
                .set_read_timeout(Some(wait))
                .and_then(|()| socket.recv_from(&mut buf));
            match received {
                Ok((len, source)) => self.session().handle_datagram(source, &buf[..len]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                // The OS took the socket away, for example while suspended.
                Err(_) => thread::sleep(wait),
            }
        }
    }
}

impl CallEngine {
    /// Prepare a call. Resolves the TURN server's name, so do not call this on
    /// a UI thread.
    pub fn new(
        config: RtcCallConfig,
        turn_credentials: Option<&TurnCredentials>,
    ) -> Result<Self, CallError> {
        Self::start(config, turn_credentials, None)
    }

    /// [`Self::new`] on one local address (loopback tests).
    pub fn with_bind_ip(
        config: RtcCallConfig,
        turn_credentials: Option<&TurnCredentials>,
        bind_ip: IpAddr,
    ) -> Result<Self, CallError> {
        Self::start(config, turn_credentials, Some(bind_ip))
    }

    fn start(
        config: RtcCallConfig,
        turn_credentials: Option<&TurnCredentials>,
        bind_ip: Option<IpAddr>,
    ) -> Result<Self, CallError> {
        let shared = Arc::new(Shared {
            session: Mutex::new(CallSession::new(config, turn_credentials, bind_ip)?),
            dropped: AtomicBool::new(false),
        });
        let worker = Arc::clone(&shared);
        thread::Builder::new()
            .name("nh-call".into())
            .spawn(move || worker.run())?;
        Ok(Self { shared })
    }

    /// Place a call. The offer appears in [`CallStatus::outgoing_signals`].
    /// `call_id` is 16 random lowercase hex characters.
    pub fn start_outgoing(&self, call_id: &str, video: bool) -> Result<(), CallError> {
        self.shared.session().start_outgoing(call_id, video)
    }

    /// Take the ringing call, with video if both sides want it.
    pub fn accept_incoming(&self, video: bool) -> Result<(), CallError> {
        self.shared.session().accept_incoming(video)
    }

    /// Hand over an `NHCALL2:` frame received from the peer.
    pub fn apply_signal(&self, wire: &str) -> Result<(), CallError> {
        self.shared.session().apply_signal(wire)
    }

    /// Current status and the frames to send to the peer. Every 100 ms is
    /// plenty; media does not wait for it.
    pub fn poll(&self) -> CallStatus {
        self.shared.session().take_status()
    }

    /// Send 20 ms of captured 48 kHz mono speech ([`crate::AUDIO_FRAME_SAMPLES_20MS`]).
    pub fn push_audio(&self, pcm: &[i16]) -> Result<(), CallError> {
        self.shared.session().push_audio(pcm)
    }

    /// The next 20 ms to play: a full frame every time, silence included, so
    /// the audio hardware sets the pace. `None` once the call is over.
    pub fn pull_audio(&self) -> Option<Vec<i16>> {
        self.shared.session().pull_audio()
    }

    /// Send one encoded camera frame.
    pub fn push_video(&self, frame: EncodedVideoFrame) -> Result<(), CallError> {
        self.shared.session().push_video(frame)
    }

    /// The next received video frame, if any. Always decodable: frames that
    /// depend on lost ones are left out.
    pub fn pop_video(&self) -> Option<EncodedVideoFrame> {
        self.shared.session().pop_video()
    }

    pub fn set_muted(&self, muted: bool) {
        self.shared.session().set_muted(muted);
    }

    pub fn set_camera_on(&self, on: bool) {
        self.shared.session().set_camera_on(on);
    }

    /// The device changed networks: find our addresses again.
    pub fn regather_ice(&self) {
        self.shared.session().regather_ice();
    }

    /// Hang up or decline. The peer hears of it over the encrypted call; also
    /// send it the returned frame by DarkIRC, in case that path is down.
    pub fn end(&self) -> Option<String> {
        self.shared.session().end()
    }
}

impl Drop for CallEngine {
    fn drop(&mut self) {
        self.shared.dropped.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::tests::{rms, tone};
    use crate::{CallEndReason, RtcCallState, RtcIcePolicy};
    use std::net::Ipv4Addr;

    fn engine() -> CallEngine {
        let config = RtcCallConfig {
            ice_policy: RtcIcePolicy::AllowDirectWithWarning,
            ..RtcCallConfig::default()
        };
        CallEngine::with_bind_ip(config, None, Ipv4Addr::LOCALHOST.into()).unwrap()
    }

    /// Carry signals between two engines until `done`.
    fn run_until(
        a: &CallEngine,
        b: &CallEngine,
        what: &str,
        done: impl Fn(&CallStatus, &CallStatus) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (at_a, at_b) = (a.poll(), b.poll());
            for wire in &at_a.outgoing_signals {
                b.apply_signal(wire).unwrap();
            }
            for wire in &at_b.outgoing_signals {
                a.apply_signal(wire).unwrap();
            }
            if done(&at_a, &at_b) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn thread_ended(shared: &std::sync::Weak<Shared>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while shared.strong_count() > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        shared.strong_count() == 0
    }

    /// The media path runs on its own: nobody polls while audio flows.
    #[test]
    fn two_engines_talk_and_dropping_one_hangs_up() {
        let (caller, callee) = (engine(), engine());
        caller.start_outgoing("00112233aabbccdd", false).unwrap();
        run_until(&caller, &callee, "ringing", |_, b| {
            b.state == RtcCallState::Ringing
        });
        callee.accept_incoming(false).unwrap();
        run_until(&caller, &callee, "linked", |a, b| {
            a.media_linked && a.sas_code.is_some() && a.sas_code == b.sas_code
        });

        let mut loudest = 0.0f64;
        for i in 0..40 {
            caller.push_audio(&tone(i, 300.0)).unwrap();
            thread::sleep(Duration::from_millis(20));
            loudest = loudest.max(rms(&callee.pull_audio().unwrap()));
        }
        assert!(loudest > 5_000.0, "heard only {loudest}");

        let worker = Arc::downgrade(&caller.shared);
        drop(caller);
        let deadline = Instant::now() + Duration::from_secs(5);
        while callee.poll().state != RtcCallState::Ended && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(callee.poll().end_reason, Some(CallEndReason::PeerHungUp));
        assert_eq!(callee.pull_audio(), None);
        assert!(thread_ended(&worker), "the network thread leaked");
    }

    #[test]
    fn dropping_an_unused_engine_ends_its_thread() {
        let engine = engine();
        let worker = Arc::downgrade(&engine.shared);
        drop(engine);
        assert!(thread_ended(&worker));
    }
}
