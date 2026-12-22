//! Opus coding and the playout buffer for received speech.
//!
//! Packets cross the network with uneven delay, out of order, or not at all.
//! [`PlayoutBuffer`] holds a few of them back so that the phone's audio
//! hardware can take one 20 ms frame at a steady pace, and rebuilds the
//! missing ones from the copy Opus puts in the next packet.

use std::collections::BTreeMap;
use std::sync::Arc;

use opus_pure::{Application, OpusDecoder, OpusEncoder, RateControl, MAX_PACKET_BYTES};

use crate::media::{AUDIO_FRAME_SAMPLES_20MS, AUDIO_SAMPLE_RATE_HZ};

const BITRATE_BPS: i32 = 32_000;
/// Loss the encoder prepares for. It pays for the spare copy in each packet.
const EXPECTED_LOSS_PERCENT: i32 = 10;

/// Frames collected before playout starts: 60 ms of cover against jitter.
const START_FRAMES: usize = 3;
/// Most frames held (1 s). Older ones are dropped, so a flood cannot use up memory.
const MAX_FRAMES: usize = 50;
/// Missing frames concealed in a row. Longer than 100 ms sounds robotic, so
/// playout goes silent and starts over.
const MAX_CONCEALED: u64 = 5;
/// Frames that must stay in reserve for a whole [`SHRINK_WINDOW`] before one is dropped.
const SPARE_FRAMES: u64 = 2;
/// How often the reserve is checked (2 s).
const SHRINK_WINDOW: u32 = 100;

/// One 20 ms frame of silence.
pub(crate) fn silence() -> Vec<i16> {
    vec![0; AUDIO_FRAME_SAMPLES_20MS]
}

/// Encodes captured speech.
pub(crate) struct SpeechEncoder {
    opus: OpusEncoder,
    packet: Vec<u8>,
}

impl SpeechEncoder {
    pub(crate) fn new() -> Result<Self, opus_pure::Error> {
        let mut opus = OpusEncoder::new(AUDIO_SAMPLE_RATE_HZ as i32, 1, Application::Voip)?;
        opus.bitrate_bps = BITRATE_BPS;
        opus.use_inband_fec = true;
        opus.packet_loss_perc = EXPECTED_LOSS_PERCENT;
        // Encryption does not hide packet sizes, and with a variable bitrate
        // they follow the speech closely enough to recognise phrases.
        opus.rate_control = RateControl::Cbr;
        Ok(Self {
            opus,
            packet: vec![0; MAX_PACKET_BYTES],
        })
    }

    /// `pcm` must hold [`AUDIO_FRAME_SAMPLES_20MS`] samples.
    pub(crate) fn encode(&mut self, pcm: &[i16]) -> Result<&[u8], opus_pure::Error> {
        let len = self
            .opus
            .encode_s16(pcm, AUDIO_FRAME_SAMPLES_20MS, &mut self.packet)?;
        Ok(&self.packet[..len])
    }
}

/// Reorders, repairs and decodes received speech. The delay follows the
/// network: it grows by a frame each time playout runs dry and shrinks again
/// once frames stay in reserve.
pub(crate) struct PlayoutBuffer {
    opus: OpusDecoder,
    packets: BTreeMap<u64, Arc<[u8]>>,
    /// Sequence number to play next. Anything older has come too late.
    next: u64,
    /// Collecting [`START_FRAMES`], at the start and after an outage.
    filling: bool,
    concealed: u64,
    /// Fewest frames in reserve since the last check, and requests since then.
    reserve: u64,
    requests: u32,
}

impl PlayoutBuffer {
    pub(crate) fn new() -> Result<Self, opus_pure::Error> {
        Ok(Self {
            opus: OpusDecoder::new(AUDIO_SAMPLE_RATE_HZ as i32, 1)?,
            packets: BTreeMap::new(),
            next: 0,
            filling: true,
            concealed: 0,
            reserve: u64::MAX,
            requests: 0,
        })
    }

    /// Store a received packet under its extended RTP sequence number.
    pub(crate) fn push(&mut self, seq: u64, packet: Arc<[u8]>) {
        if seq < self.next {
            return;
        }
        self.packets.insert(seq, packet);
        if self.packets.len() > MAX_FRAMES {
            self.packets.pop_first();
        }
    }

    /// The next 20 ms to play. Always a full frame: silence when there is
    /// nothing to play, so the caller can hand it straight to the hardware.
    pub(crate) fn pull(&mut self) -> Vec<i16> {
        if self.filling && !self.start() {
            return silence();
        }
        let Some((&first, _)) = self.packets.first_key_value() else {
            return self.run_dry();
        };
        self.concealed = 0;
        if first.saturating_sub(self.next) > MAX_CONCEALED {
            // Too much is gone to conceal.
            self.next = first;
        }
        let skip = self.has_spare_frame();
        let pcm = self.play_next();
        if skip {
            crossfade(&pcm, &self.play_next())
        } else {
            pcm
        }
    }

    /// Leave the filling state once enough is queued. After an outage the
    /// backlog arrives at once; only its newest frames are played.
    fn start(&mut self) -> bool {
        let Some(surplus) = self.packets.len().checked_sub(START_FRAMES) else {
            return false;
        };
        for _ in 0..surplus {
            self.packets.pop_first();
        }
        if let Some((&first, _)) = self.packets.first_key_value() {
            self.next = first;
        }
        self.filling = false;
        self.reset_reserve();
        true
    }

    /// Nothing is queued. The playout position stays put, so a late packet is
    /// still played, 20 ms later than planned.
    fn run_dry(&mut self) -> Vec<i16> {
        self.reset_reserve();
        self.concealed += 1;
        if self.concealed > MAX_CONCEALED {
            self.filling = true;
            return silence();
        }
        self.decode(|opus, pcm| opus.decode_s16(&[], AUDIO_FRAME_SAMPLES_20MS, pcm))
    }

    /// Decode the frame at `next`, or rebuild it if its packet is missing.
    fn play_next(&mut self) -> Vec<i16> {
        let seq = self.next;
        self.next = self.next.saturating_add(1);
        if let Some(packet) = self.packets.remove(&seq) {
            return self
                .decode(|opus, pcm| opus.decode_s16(&packet, AUDIO_FRAME_SAMPLES_20MS, pcm));
        }
        // The packet after a lost one carries a coarse copy of it.
        let following = self.packets.get(&self.next).cloned();
        self.decode(|opus, pcm| match &following {
            Some(packet) => opus.decode_fec_s16(packet, AUDIO_FRAME_SAMPLES_20MS, pcm),
            None => opus.decode_s16(&[], AUDIO_FRAME_SAMPLES_20MS, pcm),
        })
    }

    fn decode(
        &mut self,
        run: impl FnOnce(&mut OpusDecoder, &mut [i16]) -> Result<usize, opus_pure::Error>,
    ) -> Vec<i16> {
        let mut pcm = silence();
        // A frame the peer sent damaged, or of another length, ends in silence.
        let decoded = run(&mut self.opus, &mut pcm).unwrap_or(0);
        pcm[decoded.min(AUDIO_FRAME_SAMPLES_20MS)..].fill(0);
        pcm
    }

    /// True once per [`SHRINK_WINDOW`] if frames sat in reserve throughout:
    /// the delay is longer than the network needs.
    fn has_spare_frame(&mut self) -> bool {
        let last = self.packets.last_key_value().map_or(self.next, |(&s, _)| s);
        self.reserve = self.reserve.min(last.saturating_sub(self.next));
        self.requests += 1;
        if self.requests < SHRINK_WINDOW {
            return false;
        }
        let spare = self.reserve > SPARE_FRAMES;
        self.reset_reserve();
        spare
    }

    fn reset_reserve(&mut self) {
        self.reserve = u64::MAX;
        self.requests = 0;
    }
}

/// Fade from `from` into `to`, which hides the join when a frame is dropped.
fn crossfade(from: &[i16], to: &[i16]) -> Vec<i16> {
    let len = from.len() as i32;
    from.iter()
        .zip(to)
        .zip(0i32..)
        .map(|((&a, &b), i)| ((i32::from(a) * (len - i) + i32::from(b) * i) / len) as i16)
        .collect()
}

/// libFuzzer driver ([`crate::fuzzing`]): `data` is a run of packets from the
/// peer, each `gap (1) || len (1) || bytes`. `gap` moves the sequence number
/// by -8..=247, and every packet is followed by one playout request.
#[cfg(feature = "fuzzing")]
pub fn fuzz_playout(data: &[u8]) {
    let Ok(mut buffer) = PlayoutBuffer::new() else {
        return;
    };
    let mut seq = 0u64;
    let mut rest = data;
    while let [gap, len, tail @ ..] = rest {
        let (packet, next) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = next;
        seq = (seq + u64::from(*gap)).saturating_sub(8);
        buffer.push(seq, Arc::from(packet));
        assert!(buffer.packets.len() <= MAX_FRAMES);
        assert_eq!(buffer.pull().len(), AUDIO_FRAME_SAMPLES_20MS);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// 20 ms of a sine, continuing at frame `index`.
    pub(crate) fn tone(index: usize, hz: f64) -> Vec<i16> {
        (0..AUDIO_FRAME_SAMPLES_20MS)
            .map(|i| {
                let t = (index * AUDIO_FRAME_SAMPLES_20MS + i) as f64 / 48_000.0;
                ((2.0 * std::f64::consts::PI * hz * t).sin() * 12_000.0) as i16
            })
            .collect()
    }

    pub(crate) fn rms(pcm: &[i16]) -> f64 {
        let sum: f64 = pcm.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
        (sum / pcm.len() as f64).sqrt()
    }

    /// Encoded packets of a steady tone.
    fn packets(count: usize) -> Vec<Arc<[u8]>> {
        let mut encoder = SpeechEncoder::new().unwrap();
        (0..count)
            .map(|i| Arc::from(encoder.encode(&tone(i, 300.0)).unwrap()))
            .collect()
    }

    fn is_silent(pcm: &[i16]) -> bool {
        pcm.iter().all(|&s| s == 0)
    }

    #[test]
    fn every_packet_has_the_same_size() {
        let mut encoder = SpeechEncoder::new().unwrap();
        let mut sizes = std::collections::BTreeSet::new();
        for i in 0..100 {
            let pcm = match i % 4 {
                0 => silence(),
                1 => tone(i, 150.0),
                2 => tone(i, 3_000.0),
                _ => (0..960).map(|s| ((s * 7919) % 20_000) as i16).collect(),
            };
            sizes.insert(encoder.encode(&pcm).unwrap().len());
        }
        assert_eq!(sizes.len(), 1, "packet sizes follow the speech: {sizes:?}");
    }

    #[test]
    fn playout_waits_for_its_start_depth_and_always_returns_a_frame() {
        let mut buffer = PlayoutBuffer::new().unwrap();
        for (seq, packet) in packets(START_FRAMES).into_iter().enumerate() {
            let pcm = buffer.pull();
            assert_eq!(pcm.len(), AUDIO_FRAME_SAMPLES_20MS);
            assert!(is_silent(&pcm));
            buffer.push(seq as u64, packet);
        }
        for _ in 0..START_FRAMES {
            assert_eq!(buffer.pull().len(), AUDIO_FRAME_SAMPLES_20MS);
        }
        assert!(rms(&buffer.pull()) > 1_000.0, "concealed, not silent");
    }

    #[test]
    fn reordered_and_duplicated_packets_play_in_order() {
        let packets = packets(30);
        let mut in_order = PlayoutBuffer::new().unwrap();
        let mut shuffled = PlayoutBuffer::new().unwrap();
        for (seq, packet) in packets.iter().enumerate() {
            in_order.push(seq as u64, packet.clone());
            // Swap each pair, and send every packet twice.
            let swapped = seq ^ 1;
            shuffled.push(swapped as u64, packets[swapped].clone());
            shuffled.push(swapped as u64, packets[swapped].clone());
            if seq % 2 == 1 {
                assert_eq!(in_order.pull(), shuffled.pull());
                assert_eq!(in_order.pull(), shuffled.pull());
            }
        }
    }

    #[test]
    fn single_losses_are_repaired() {
        let packets = packets(100);
        let mut buffer = PlayoutBuffer::new().unwrap();
        let mut quietest = f64::MAX;
        for (seq, packet) in packets.into_iter().enumerate() {
            if seq % 7 != 3 {
                buffer.push(seq as u64, packet);
            }
            let pcm = buffer.pull();
            if seq > 20 {
                quietest = quietest.min(rms(&pcm));
            }
        }
        // The tone has an RMS of 8,485.
        assert!(quietest > 5_000.0, "a lost packet left a gap: {quietest}");
    }

    #[test]
    fn a_long_outage_goes_silent_then_resumes_near_the_newest_frame() {
        let packets = packets(80);
        let mut buffer = PlayoutBuffer::new().unwrap();
        for (seq, packet) in packets[..10].iter().enumerate() {
            buffer.push(seq as u64, packet.clone());
        }
        let mut played = 0;
        while !is_silent(&buffer.pull()) || played == 0 {
            played += 1;
            assert!(played < 30, "never went silent");
        }
        // The network returns and delivers a second of backlog in one burst.
        for (seq, packet) in packets.iter().enumerate().skip(10) {
            buffer.push(seq as u64, packet.clone());
        }
        assert!(!is_silent(&buffer.pull()));
        assert_eq!(buffer.next, 80 - START_FRAMES as u64 + 1);
    }

    #[test]
    fn delay_grows_when_playout_runs_dry_and_shrinks_when_the_network_calms() {
        let packets = packets(1_200);
        let mut buffer = PlayoutBuffer::new().unwrap();
        let mut feed = packets.into_iter().enumerate();
        let mut push = |buffer: &mut PlayoutBuffer, count: usize| {
            for (seq, packet) in feed.by_ref().take(count) {
                buffer.push(seq as u64, packet);
            }
        };
        push(&mut buffer, START_FRAMES);
        for _ in 0..20 {
            buffer.pull();
            push(&mut buffer, 1);
        }
        // An 80 ms stall, then its packets arrive together.
        for _ in 0..START_FRAMES + 4 {
            buffer.pull();
        }
        push(&mut buffer, START_FRAMES + 4);
        let after_stall = buffer.packets.len();
        assert_eq!(after_stall, START_FRAMES + 4);
        for _ in 0..1_000 {
            buffer.pull();
            push(&mut buffer, 1);
        }
        let settled = buffer.packets.len() as u64;
        assert!(settled < after_stall as u64, "{settled} frames still held");
        assert!(settled > SPARE_FRAMES, "shrank below its reserve");
    }

    #[test]
    fn hostile_sequences_stay_bounded() {
        let mut buffer = PlayoutBuffer::new().unwrap();
        for i in 0..10_000u64 {
            buffer.push(i * 1_000_003, Arc::from([0xffu8; 4]));
            assert!(buffer.packets.len() <= MAX_FRAMES);
        }
        buffer.push(u64::MAX - 1, Arc::from([]));
        for _ in 0..200 {
            assert_eq!(buffer.pull().len(), AUDIO_FRAME_SAMPLES_20MS);
        }
    }
}
