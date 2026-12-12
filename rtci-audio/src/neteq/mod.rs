//! Sans-I/O NetEQ-class adaptive audio jitter buffer, PLC, WSOLA time-stretching, RFC 3389 /
//! Opus DTX comfort noise generation, in-band FEC recovery, and W3C audio statistics.
//!
//! All time inputs are caller-supplied monotonic [`Duration`] values — no ambient wall-clock
//! reads occur anywhere in this module.

pub mod cng;
pub mod decoder;
pub mod delay_manager;
pub mod packet_buffer;
pub mod stats;
pub mod time_stretch;

#[cfg(test)]
mod neteq_test;

use std::collections::VecDeque;
use std::time::Duration;

pub use cng::{ComfortNoiseGenerator, DEFAULT_CNG_SEED, SILENT_RMS_THRESHOLD};
#[cfg(feature = "opus")]
pub use decoder::OpusNetEqDecoder;
pub use decoder::{AudioDecoder, G711Codec, G711Decoder, Pcm16Decoder};
pub use delay_manager::{DelayManager, DelayManagerConfig};
pub use packet_buffer::{COMFORT_NOISE_PT, InsertStatus, NetEqPacket, PacketBuffer};
pub use stats::NetEqStats;
pub use time_stretch::TimeStretchResult;

/// Configuration for [`NetEq`].
#[derive(Debug, Clone)]
pub struct NetEqConfig {
    /// Adaptive delay manager parameters (`min_delay`, `max_delay`, quantile, forgetting factor).
    pub delay: DelayManagerConfig,
    /// Maximum number of encoded packets retained in the packet buffer (default: `200`).
    pub max_packets: usize,
    /// RTP payload types recognized as RFC 3389 Comfort Noise (default: `[13]`).
    pub cn_payload_types: Vec<u8>,
    /// Deterministic PRNG seed for comfort noise generation (default: [`DEFAULT_CNG_SEED`]).
    pub cng_seed: u64,
    /// Enable pitch-synchronous WSOLA time-stretching (`Accelerate` / `PreemptiveExpand`).
    pub enable_time_stretch: bool,
    /// Enable in-band FEC lookahead recovery when the decoder supports it.
    pub enable_fec: bool,
    /// Maximum consecutive 10 ms `Expand` frames before resynchronizing to a future buffered
    /// packet after a large timestamp gap (default: `10`, i.e., 100 ms).
    pub max_expand_before_resync: usize,
}

impl Default for NetEqConfig {
    fn default() -> Self {
        Self {
            delay: DelayManagerConfig::default(),
            max_packets: 200,
            cn_payload_types: vec![COMFORT_NOISE_PT],
            cng_seed: DEFAULT_CNG_SEED,
            enable_time_stretch: true,
            enable_fec: true,
            max_expand_before_resync: 10,
        }
    }
}

/// Playout mode selected by [`NetEq::get_audio`] for a 10 ms output frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlayoutDecision {
    /// Normal decoded speech playout at nominal speed.
    Normal,
    /// Buffer exceeded high-water mark: shortened decoded speech via WSOLA Accelerate.
    Accelerate,
    /// Buffer fell below low-water mark: lengthened decoded speech via WSOLA Preemptive Expand.
    PreemptiveExpand,
    /// Missing packet recovered from the successor packet's in-band FEC (LBRR).
    Fec,
    /// Packet Loss Concealment (PLC) synthesized because the expected packet was unavailable.
    Expand,
    /// Comfort Noise Generation (CNG) during RFC 3389 CN or codec-native DTX silence.
    Cng,
    /// Smooth crossfade transition from PLC (`Expand`) or `Cng` back into decoded speech.
    Merge,
}

/// A decoded or synthesized PCM segment sitting in the NetEQ sync buffer awaiting 10 ms playout
/// pulls.
#[derive(Debug, Clone)]
struct SyncSegment {
    /// Interleaved `f32` PCM samples.
    samples: Vec<f32>,
    /// Next unread frame index (in samples per channel).
    read_frame: usize,
    /// Arrival timestamp of the RTP packet that produced this segment (`None` for synthesized
    /// PLC/CNG segments).
    arrival_time: Option<Duration>,
    /// Decision tag reported for the first 10 ms pull from this segment.
    first_decision: PlayoutDecision,
    /// Decision tag reported for subsequent 10 ms pulls from this segment.
    rest_decision: PlayoutDecision,
    /// Whether the first 10 ms chunk of this segment has already been pulled.
    pulled_first: bool,
}

impl SyncSegment {
    fn remaining_frames(&self, channels: usize) -> usize {
        (self.samples.len() / channels).saturating_sub(self.read_frame)
    }
}

/// Sans-I/O NetEQ-class adaptive audio jitter buffer and playout controller.
pub struct NetEq<D: AudioDecoder> {
    decoder: D,
    config: NetEqConfig,
    packet_buffer: PacketBuffer,
    delay_manager: DelayManager,
    cng: ComfortNoiseGenerator,
    stats: NetEqStats,
    /// Decoded PCM awaiting 10 ms playout pulls.
    sync_buffer: VecDeque<SyncSegment>,
    /// Rolling ~25 ms history of recently played PCM for smooth `Merge` continuations.
    last_played_tail: Vec<f32>,
    /// Expected next extended RTP timestamp to decode.
    playout_ts: Option<u64>,
    /// Whether at least one media packet has ever entered playout.
    stream_started: bool,
    /// Arrival time of the very first packet (used for optional initial pre-buffer wait).
    first_packet_at: Option<Duration>,
    /// Whether the stream is currently in RFC 3389 CN or DTX comfort-noise mode.
    cng_active: bool,
    /// Whether the previous 10 ms frame was concealed (`Expand` or `Cng`).
    in_concealment: bool,
    /// Consecutive 10 ms `Expand` frames since the last decoded/FEC/CNG frame.
    expand_streak: usize,
    /// Total PLC frames synthesized while holding `playout_ts` waiting for a delayed/lost packet.
    expand_frames_at_ts: u64,
    /// Whether any received packet has carried in-band FEC on this stream.
    stream_uses_fec: bool,
    /// Reusable scratch buffer for codec decode calls.
    decode_scratch: Vec<f32>,
}

impl<D: AudioDecoder> NetEq<D> {
    /// Creates a new [`NetEq`] instance driving `decoder` with `config`.
    #[must_use]
    pub fn new(decoder: D, config: NetEqConfig) -> Self {
        let sample_rate = decoder.sample_rate().max(1);
        let frame_samples = decoder.frame_samples().max(1);
        let channels = usize::from(decoder.channels().max(1));
        let packet_buffer = PacketBuffer::new(config.max_packets, config.cn_payload_types.clone());
        let delay_manager = DelayManager::new(sample_rate, frame_samples, config.delay.clone());
        let cng = ComfortNoiseGenerator::new(config.cng_seed);
        let tail_cap = ((sample_rate as usize) * 25 / 1000).max(64) * channels;
        Self {
            decoder,
            config,
            packet_buffer,
            delay_manager,
            cng,
            stats: NetEqStats::default(),
            sync_buffer: VecDeque::new(),
            last_played_tail: Vec::with_capacity(tail_cap),
            playout_ts: None,
            stream_started: false,
            first_packet_at: None,
            cng_active: false,
            in_concealment: false,
            expand_streak: 0,
            expand_frames_at_ts: 0,
            stream_uses_fec: false,
            decode_scratch: Vec::with_capacity(frame_samples * channels),
        }
    }

    /// Returns the number of interleaved `f32` samples in one 10 ms playout frame
    /// (`(sample_rate / 100) * channels`).
    #[must_use]
    pub fn frame_10ms(&self) -> usize {
        let frames = ((self.decoder.sample_rate() as usize) / 100).max(1);
        frames * usize::from(self.decoder.channels().max(1))
    }

    /// Returns the codec output sample rate in Hz.
    #[must_use]
    pub fn sample_rate(&self) -> u32 {
        self.decoder.sample_rate()
    }

    /// Returns the codec output channel count.
    #[must_use]
    pub fn channels(&self) -> u16 {
        self.decoder.channels()
    }

    /// Borrows the underlying audio decoder.
    #[must_use]
    pub fn decoder(&self) -> &D {
        &self.decoder
    }

    /// Mutably borrows the underlying audio decoder.
    pub fn decoder_mut(&mut self) -> &mut D {
        &mut self.decoder
    }

    /// Returns the current adaptive target jitter buffer delay.
    #[must_use]
    pub fn target_delay(&self) -> Duration {
        self.delay_manager.target_delay()
    }

    /// Returns the effective minimum jitter buffer delay (`jitterBufferTarget` clamped to
    /// `[min_delay, max_delay]`).
    #[must_use]
    pub fn minimum_delay(&self) -> Duration {
        self.delay_manager.minimum_delay()
    }

    /// Sets the W3C `RTCRtpReceiver.jitterBufferTarget` minimum delay floor.
    pub fn set_minimum_delay(&mut self, min_delay: Duration) {
        self.delay_manager.set_minimum_delay(min_delay);
    }

    /// Returns cumulative NetEQ W3C statistics.
    #[must_use]
    pub fn stats(&self) -> &NetEqStats {
        &self.stats
    }

    /// Returns the number of encoded packets currently queued in the packet buffer.
    #[must_use]
    pub fn queued_packets(&self) -> usize {
        self.packet_buffer.len()
    }

    /// Returns the total buffered audio duration across the decoded sync buffer and the
    /// encoded packet buffer.
    #[must_use]
    pub fn buffered_duration(&self) -> Duration {
        let total_frames = self.sync_buffered_frames()
            + self
                .packet_buffer
                .buffered_samples(self.decoder.frame_samples());
        Duration::from_secs_f64(total_frames as f64 / f64::from(self.decoder.sample_rate().max(1)))
    }

    /// Re-anchors the delay manager after an ICE candidate-pair switch (RFC 8445 §12.2) so a
    /// path-latency change is measured fresh instead of inflating jitter estimates.
    pub fn rebase(&mut self, _now: Duration) {
        self.delay_manager.rebase();
    }

    /// Inserts an encoded packet arriving at monotonic timestamp `now`.
    pub fn push_packet(&mut self, now: Duration, packet: NetEqPacket) -> InsertStatus {
        self.stats.packets_received = self.stats.packets_received.saturating_add(1);
        if self.first_packet_at.is_none() {
            self.first_packet_at = Some(now);
        }

        let is_cn = self.packet_buffer.is_cn_payload_type(packet.payload_type);
        let is_dtx =
            !is_cn && (self.decoder.is_dtx_packet(&packet.payload) || packet.payload.len() == 1);
        let has_fec = self.config.enable_fec
            && !is_cn
            && !is_dtx
            && self.decoder.packet_has_fec(&packet.payload);

        if has_fec {
            self.stream_uses_fec = true;
            self.stats.in_band_fec_packets_received =
                self.stats.in_band_fec_packets_received.saturating_add(1);
            self.stats.in_band_fec_bytes_received = self
                .stats
                .in_band_fec_bytes_received
                .saturating_add(packet.payload.len() as u64);
        }

        let (status, ext_ts) =
            self.packet_buffer
                .insert(now, packet, self.playout_ts, has_fec, is_dtx);

        match status {
            InsertStatus::Inserted => {
                if !is_cn && !is_dtx {
                    self.delay_manager.update(now, ext_ts);
                }
            }
            InsertStatus::FlushedOldest {
                evicted,
                evicted_unused_fec,
            } => {
                self.stats.late_packets_discarded = self
                    .stats
                    .late_packets_discarded
                    .saturating_add(evicted as u64);
                self.stats.fec_packets_discarded = self
                    .stats
                    .fec_packets_discarded
                    .saturating_add(evicted_unused_fec as u64);
                if !is_cn && !is_dtx {
                    self.delay_manager.update(now, ext_ts);
                }
            }
            InsertStatus::Late => {
                self.stats.late_packets_discarded =
                    self.stats.late_packets_discarded.saturating_add(1);
                if has_fec {
                    self.stats.fec_packets_discarded =
                        self.stats.fec_packets_discarded.saturating_add(1);
                }
                // Still observe relative arrival delay so DelayManager can adapt upward if
                // packets are arriving late due to increased jitter!
                if !is_cn && !is_dtx {
                    self.delay_manager.update(now, ext_ts);
                }
            }
            InsertStatus::Duplicate => {
                self.stats.duplicate_packets_discarded =
                    self.stats.duplicate_packets_discarded.saturating_add(1);
                if has_fec {
                    self.stats.fec_packets_discarded =
                        self.stats.fec_packets_discarded.saturating_add(1);
                }
            }
        }

        status
    }

    /// Convenience wrapper that converts an [`rtci_rtp::Packet`] into a [`NetEqPacket`] and
    /// calls [`Self::push_packet`].
    pub fn push_rtp(&mut self, now: Duration, packet: &rtci_rtp::Packet) -> InsertStatus {
        self.push_packet(now, NetEqPacket::from(packet))
    }

    /// Pulls one playout frame (typically 10 ms, [`Self::frame_10ms`] interleaved samples) into
    /// `out` at monotonic time `now` and returns the [`PlayoutDecision`] taken.
    pub fn get_audio(&mut self, now: Duration, out: &mut [f32]) -> PlayoutDecision {
        let ch = usize::from(self.decoder.channels().max(1));
        let need_frames = out.len() / ch;
        if need_frames == 0 {
            return PlayoutDecision::Normal;
        }
        // Clear any trailing odd samples if `out.len()` is not a multiple of `ch`.
        out.fill(0.0);
        let out_slice = &mut out[..need_frames * ch];

        // Before the very first packet has arrived, emit digital silence without tripping
        // packet-loss concealment counters.
        if !self.stream_started {
            if self.packet_buffer.is_empty() {
                self.record_output_level(out_slice, need_frames);
                return PlayoutDecision::Cng;
            }

            // Respect configured minimum pre-buffer delay on startup so streams with an
            // explicit `jitterBufferTarget` begin at the requested buffer depth.
            let min_start = self.delay_manager.minimum_delay();
            let packet_dur = Duration::from_secs_f64(
                self.decoder.frame_samples() as f64 / f64::from(self.decoder.sample_rate().max(1)),
            );
            if min_start > packet_dur {
                let waited = self
                    .first_packet_at
                    .map_or(Duration::ZERO, |t0| now.saturating_sub(t0));
                if self.buffered_duration() < min_start && waited < min_start {
                    self.record_output_level(out_slice, need_frames);
                    return PlayoutDecision::Cng;
                }
            }

            if let Some(first) = self.packet_buffer.peek_next() {
                self.playout_ts = Some(first.ext_timestamp);
                self.stream_started = true;
            }
        }

        // Update exponentially smoothed buffer level estimate.
        let buffered_before = self.buffered_duration();
        self.delay_manager.update_buffer_level(buffered_before);

        // If sync_buffer already has enough audio, check whether we should time-stretch or play.
        if self.sync_buffered_frames() >= need_frames {
            if let Some(decision) = self.maybe_time_stretch(need_frames) {
                self.pull_from_sync(now, out_slice, need_frames, Some(decision));
                self.record_output_level(out_slice, need_frames);
                return decision;
            }
            let decision = self.pull_from_sync(now, out_slice, need_frames, None);
            self.record_output_level(out_slice, need_frames);
            return decision;
        }

        // Sync buffer needs more decoded samples: discard any packets older than playout_ts.
        let target_ts = self.playout_ts.unwrap_or(0);
        let (late_n, late_fec) = self.packet_buffer.discard_old_packets(target_ts);
        self.stats.late_packets_discarded = self
            .stats
            .late_packets_discarded
            .saturating_add(late_n as u64);
        self.stats.fec_packets_discarded = self
            .stats
            .fec_packets_discarded
            .saturating_add(late_fec as u64);

        // Decide based on the earliest remaining packet in packet_buffer.
        let next_ts = self.packet_buffer.peek_next().map(|p| p.ext_timestamp);
        match next_ts {
            Some(pkt_ts) if pkt_ts == target_ts => {
                self.expand_frames_at_ts = 0;
                self.play_ready_packet(now, out_slice, need_frames)
            }
            Some(pkt_ts) if pkt_ts > target_ts && pkt_ts < target_ts + need_frames as u64 => {
                // Packet starts within the current 10 ms window (e.g., non-10ms-aligned
                // talkspurt start after DTX/CNG): snap playout_ts to avoid overshooting it.
                self.playout_ts = Some(pkt_ts);
                self.expand_frames_at_ts = 0;
                self.play_ready_packet(now, out_slice, need_frames)
            }
            Some(pkt_ts) if pkt_ts > target_ts => {
                // If we are in DTX/CNG silence, stay in CNG smoothly until `playout_ts` catches up.
                if self.cng_active {
                    return self.play_cng(now, out_slice, need_frames);
                }

                let gap_ticks = pkt_ts - target_ts;
                let packet_dur = Duration::from_secs_f64(
                    self.decoder.frame_samples() as f64
                        / f64::from(self.decoder.sample_rate().max(1)),
                );
                let target_delay = self.delay_manager.target_delay();

                // If we have already synthesized enough PLC while waiting to cover the entire
                // gap to `pkt_ts`, advance straight to `pkt_ts` and Merge cleanly.
                if self.expand_frames_at_ts >= gap_ticks {
                    self.playout_ts = Some(pkt_ts);
                    self.expand_frames_at_ts = 0;
                    return self.play_ready_packet(now, out_slice, need_frames);
                }

                // We declare the missing packet overdue/lost once either:
                // - we already have ~target_delay worth of audio buffered behind the gap, OR
                // - we have waited at least `max_expand_before_resync` 10 ms frames.
                let buffered_now = self.buffered_duration();
                let ready_to_skip_gap = buffered_now >= target_delay.saturating_sub(packet_dur)
                    || self.expand_streak >= self.config.max_expand_before_resync;

                if ready_to_skip_gap {
                    // Try in-band FEC lookahead recovery first.
                    let frame_samples = self.decoder.frame_samples() as u64;
                    if self.config.enable_fec
                        && let Some(fec_pkt) = self
                            .packet_buffer
                            .peek_next_for_fec(target_ts, frame_samples)
                            .cloned()
                    {
                        let gap_frames = (fec_pkt.ext_timestamp - target_ts) as usize;
                        let fec_len = gap_frames.max(self.decoder.frame_samples());
                        if let Ok(Some(recovered)) = self.decoder.decode_fec(
                            &fec_pkt.packet.payload,
                            fec_len,
                            &mut self.decode_scratch,
                        ) && recovered > 0
                        {
                            self.packet_buffer.mark_fec_used(fec_pkt.ext_timestamp);
                            self.stats.fec_packets_recovered =
                                self.stats.fec_packets_recovered.saturating_add(1);
                            self.playout_ts = Some(target_ts + recovered as u64);
                            self.expand_frames_at_ts = 0;

                            let pcm = if self.in_concealment {
                                let cont = time_stretch::extrapolate_tail(
                                    &self.last_played_tail,
                                    need_frames,
                                    self.decoder.sample_rate(),
                                    self.decoder.channels(),
                                );
                                time_stretch::merge(
                                    &cont,
                                    &self.decode_scratch,
                                    self.decoder.sample_rate(),
                                    self.decoder.channels(),
                                )
                            } else {
                                self.decode_scratch.clone()
                            };

                            self.in_concealment = false;
                            self.expand_streak = 0;
                            self.push_sync_segment(
                                pcm,
                                Some(fec_pkt.arrival_time),
                                PlayoutDecision::Fec,
                                PlayoutDecision::Fec,
                            );
                            self.pull_from_sync(
                                now,
                                out_slice,
                                need_frames,
                                Some(PlayoutDecision::Fec),
                            );
                            self.record_output_level(out_slice, need_frames);
                            return PlayoutDecision::Fec;
                        }
                    }

                    // If we waited for the max resync threshold across a huge gap, jump to `pkt_ts`.
                    if self.expand_streak >= self.config.max_expand_before_resync {
                        self.playout_ts = Some(pkt_ts);
                        self.expand_frames_at_ts = 0;
                        return self.play_ready_packet(now, out_slice, need_frames);
                    }

                    // Otherwise consume one 10 ms slot of the lost packet via PLC Expand,
                    // advancing `playout_ts` toward `pkt_ts`.
                    if self.stream_uses_fec {
                        self.delay_manager.on_fec_stream_loss();
                    }
                    return self.play_expand(now, out_slice, need_frames, true);
                }

                // Buffer is still below target delay: hold `playout_ts` while expanding so a
                // merely delayed/reordered packet can still arrive and grow our jitter cushion!
                if self.stream_uses_fec {
                    self.delay_manager.on_fec_stream_loss();
                }
                self.play_expand(now, out_slice, need_frames, false)
            }
            _ => {
                // Packet buffer is empty.
                if self.cng_active {
                    self.play_cng(now, out_slice, need_frames)
                } else {
                    if self.stream_uses_fec {
                        self.delay_manager.on_fec_stream_loss();
                    }
                    // Hold `playout_ts` on empty-buffer underrun (WebRTC NetEQ Expand):
                    // lets jitter spikes and ICE path latency shifts settle without discarding
                    // delayed packets as late!
                    self.play_expand(now, out_slice, need_frames, false)
                }
            }
        }
    }

    fn play_ready_packet(
        &mut self,
        now: Duration,
        out_slice: &mut [f32],
        need_frames: usize,
    ) -> PlayoutDecision {
        let Some(pkt) = self.packet_buffer.pop_next() else {
            return self.play_expand(now, out_slice, need_frames, false);
        };

        // RFC 3389 Comfort Noise (SID) packet.
        if pkt.is_cn {
            self.cng.update_sid(&pkt.packet.payload);
            self.cng_active = true;
            return self.play_cng(now, out_slice, need_frames);
        }

        // 1-byte Opus / codec-native DTX packet.
        if pkt.is_dtx {
            self.cng.use_background_level();
            self.cng_active = true;
            return self.play_cng(now, out_slice, need_frames);
        }

        // Normal speech packet: count unused in-band FEC as discarded per W3C spec.
        if pkt.has_fec && !pkt.fec_used {
            self.stats.fec_packets_discarded = self.stats.fec_packets_discarded.saturating_add(1);
        }

        // Prepare continuation tail BEFORE decoding the new packet (never mutate decoder state
        // after decoding).
        let was_concealing = self.in_concealment;
        let continuation_tail = if was_concealing {
            let fade_frames = ((self.decoder.sample_rate() as usize) * 5 / 1000)
                .max(4)
                .min(need_frames);
            if self.cng_active {
                let ch = usize::from(self.decoder.channels().max(1));
                let mut tail = vec![0.0f32; fade_frames * ch];
                self.cng.generate(&mut tail, self.decoder.channels());
                Some(tail)
            } else {
                Some(time_stretch::extrapolate_tail(
                    &self.last_played_tail,
                    fade_frames,
                    self.decoder.sample_rate(),
                    self.decoder.channels(),
                ))
            }
        } else {
            None
        };

        let decoded_frames = match self
            .decoder
            .decode(&pkt.packet.payload, &mut self.decode_scratch)
        {
            Ok(n) if n > 0 => n,
            _ => {
                // Corrupt payload fallback: conceal this frame and advance past it.
                return self.play_expand(now, out_slice, need_frames, true);
            }
        };

        self.cng.observe_background(&self.decode_scratch);
        self.cng_active = false;
        self.expand_streak = 0;
        self.expand_frames_at_ts = 0;
        self.playout_ts = Some(pkt.ext_timestamp + decoded_frames as u64);

        if let Some(tail) = continuation_tail {
            let merged = time_stretch::merge(
                &tail,
                &self.decode_scratch,
                self.decoder.sample_rate(),
                self.decoder.channels(),
            );
            self.in_concealment = false;
            self.push_sync_segment(
                merged,
                Some(pkt.arrival_time),
                PlayoutDecision::Merge,
                PlayoutDecision::Normal,
            );
            self.pull_from_sync(now, out_slice, need_frames, Some(PlayoutDecision::Merge));
            self.record_output_level(out_slice, need_frames);
            return PlayoutDecision::Merge;
        }

        self.in_concealment = false;
        self.push_sync_segment(
            self.decode_scratch.clone(),
            Some(pkt.arrival_time),
            PlayoutDecision::Normal,
            PlayoutDecision::Normal,
        );

        // Now that we have freshly decoded speech in sync_buffer, evaluate WSOLA time-stretch.
        if let Some(decision) = self.maybe_time_stretch(need_frames) {
            self.pull_from_sync(now, out_slice, need_frames, Some(decision));
            self.record_output_level(out_slice, need_frames);
            return decision;
        }

        let decision = self.pull_from_sync(now, out_slice, need_frames, None);
        self.record_output_level(out_slice, need_frames);
        decision
    }

    fn play_expand(
        &mut self,
        now: Duration,
        out_slice: &mut [f32],
        need_frames: usize,
        advance_ts: bool,
    ) -> PlayoutDecision {
        let ch = usize::from(self.decoder.channels().max(1));
        if !self.in_concealment {
            self.stats.concealment_events = self.stats.concealment_events.saturating_add(1);
            self.in_concealment = true;
        }
        self.expand_streak = self.expand_streak.saturating_add(1);

        let plc_frames = match self
            .decoder
            .decode_plc(need_frames, &mut self.decode_scratch)
        {
            Ok(n) if n > 0 => n.min(need_frames),
            _ => {
                self.decode_scratch.clear();
                self.decode_scratch.resize(need_frames * ch, 0.0);
                need_frames
            }
        };
        let plc_samples =
            self.decode_scratch[..(plc_frames * ch).min(self.decode_scratch.len())].to_vec();

        if advance_ts {
            if let Some(ts) = self.playout_ts {
                self.playout_ts = Some(ts + plc_frames as u64);
            }
            self.expand_frames_at_ts = 0;
        } else {
            self.expand_frames_at_ts = self.expand_frames_at_ts.saturating_add(plc_frames as u64);
        }

        self.stats.concealed_samples = self
            .stats
            .concealed_samples
            .saturating_add(plc_frames as u64);
        if cng::is_silent_frame(&plc_samples) {
            self.stats.silent_concealed_samples = self
                .stats
                .silent_concealed_samples
                .saturating_add(plc_frames as u64);
        }

        self.push_sync_segment(
            plc_samples,
            None,
            PlayoutDecision::Expand,
            PlayoutDecision::Expand,
        );
        self.pull_from_sync(now, out_slice, need_frames, Some(PlayoutDecision::Expand));
        self.record_output_level(out_slice, need_frames);
        PlayoutDecision::Expand
    }

    fn play_cng(
        &mut self,
        now: Duration,
        out_slice: &mut [f32],
        need_frames: usize,
    ) -> PlayoutDecision {
        let ch = usize::from(self.decoder.channels().max(1));
        if !self.in_concealment {
            self.stats.concealment_events = self.stats.concealment_events.saturating_add(1);
            self.in_concealment = true;
        }
        self.expand_streak = 0;

        let mut cng_samples = vec![0.0f32; need_frames * ch];
        let is_silent = self.cng.generate(&mut cng_samples, self.decoder.channels());
        if let Some(ts) = self.playout_ts {
            self.playout_ts = Some(ts + need_frames as u64);
        }

        self.stats.concealed_samples = self
            .stats
            .concealed_samples
            .saturating_add(need_frames as u64);
        if is_silent {
            self.stats.silent_concealed_samples = self
                .stats
                .silent_concealed_samples
                .saturating_add(need_frames as u64);
        }

        self.push_sync_segment(
            cng_samples,
            None,
            PlayoutDecision::Cng,
            PlayoutDecision::Cng,
        );
        self.pull_from_sync(now, out_slice, need_frames, Some(PlayoutDecision::Cng));
        self.record_output_level(out_slice, need_frames);
        PlayoutDecision::Cng
    }

    /// Evaluates whether WSOLA `Accelerate` or `PreemptiveExpand` should operate on the front of
    /// `sync_buffer`.
    fn maybe_time_stretch(&mut self, need_frames: usize) -> Option<PlayoutDecision> {
        if !self.config.enable_time_stretch || self.cng_active || self.in_concealment {
            return None;
        }

        let ch = usize::from(self.decoder.channels().max(1));
        let sr = self.decoder.sample_rate().max(1);
        let min_stretch_frames = ((sr as usize) * 20 / 1000).max(need_frames * 2);

        let target = self.delay_manager.target_delay();
        let filtered = self.delay_manager.filtered_buffer_level();
        let current = self.buffered_duration();

        // High-water mark for Accelerate: buffer exceeds target by >= 20 ms (or 25% of target).
        let high_margin = Duration::from_millis(20).max(target / 4);
        let high_water = target + high_margin;
        let want_accelerate = (filtered > high_water
            && current > target + Duration::from_millis(15))
            || current > target + Duration::from_millis(60);

        // Low-water mark for PreemptiveExpand: buffer is well below target while packets are
        // scarce, so stretching speech builds headroom before an underrun occurs.
        let low_water = target.saturating_sub(Duration::from_millis(15));
        let want_expand = !want_accelerate
            && target > Duration::from_millis(25)
            && current < low_water
            && filtered < target;

        if !want_accelerate && !want_expand {
            return None;
        }

        // Ensure we have at least `min_stretch_frames` (20 ms) of speech in `sync_buffer`.
        if self.sync_buffered_frames() < min_stretch_frames {
            // Try decoding one more consecutive ready packet if accelerating, so WSOLA has a
            // full 20 ms window.
            if want_accelerate {
                self.try_decode_one_more_into_sync();
            }
            if self.sync_buffered_frames() < min_stretch_frames {
                return None;
            }
        }

        // Extract a contiguous ~20-30 ms working block from the front of sync_buffer.
        let take_frames = self
            .sync_buffered_frames()
            .min(((sr as usize) * 30 / 1000).max(min_stretch_frames));
        let (chunk, arrival_time) = self.take_front_frames(take_frames, ch);

        if want_accelerate {
            let res = time_stretch::accelerate(&chunk, sr, self.decoder.channels());
            if res.samples_changed > 0 && res.output.len() / ch >= need_frames {
                self.stats.removed_samples_for_acceleration = self
                    .stats
                    .removed_samples_for_acceleration
                    .saturating_add(res.samples_changed as u64);
                self.push_front_sync_segment(
                    res.output,
                    arrival_time,
                    PlayoutDecision::Accelerate,
                    PlayoutDecision::Normal,
                );
                return Some(PlayoutDecision::Accelerate);
            }
            // Could not shorten enough: put chunk back untouched.
            self.push_front_sync_segment(
                chunk,
                arrival_time,
                PlayoutDecision::Normal,
                PlayoutDecision::Normal,
            );
            return None;
        }

        // PreemptiveExpand.
        let res = time_stretch::preemptive_expand(&chunk, sr, self.decoder.channels());
        if res.samples_changed > 0 {
            self.stats.inserted_samples_for_deceleration = self
                .stats
                .inserted_samples_for_deceleration
                .saturating_add(res.samples_changed as u64);
            self.push_front_sync_segment(
                res.output,
                arrival_time,
                PlayoutDecision::PreemptiveExpand,
                PlayoutDecision::Normal,
            );
            return Some(PlayoutDecision::PreemptiveExpand);
        }
        self.push_front_sync_segment(
            chunk,
            arrival_time,
            PlayoutDecision::Normal,
            PlayoutDecision::Normal,
        );
        None
    }

    fn try_decode_one_more_into_sync(&mut self) {
        let Some(target_ts) = self.playout_ts else {
            return;
        };
        let is_ready_speech = self
            .packet_buffer
            .peek_next()
            .is_some_and(|p| p.ext_timestamp == target_ts && !p.is_cn && !p.is_dtx);
        if !is_ready_speech {
            return;
        }
        let Some(pkt) = self.packet_buffer.pop_next() else {
            return;
        };
        if pkt.has_fec && !pkt.fec_used {
            self.stats.fec_packets_discarded = self.stats.fec_packets_discarded.saturating_add(1);
        }
        if let Ok(n) = self
            .decoder
            .decode(&pkt.packet.payload, &mut self.decode_scratch)
            && n > 0
        {
            self.cng.observe_background(&self.decode_scratch);
            self.playout_ts = Some(pkt.ext_timestamp + n as u64);
            self.push_sync_segment(
                self.decode_scratch.clone(),
                Some(pkt.arrival_time),
                PlayoutDecision::Normal,
                PlayoutDecision::Normal,
            );
        }
    }

    fn sync_buffered_frames(&self) -> usize {
        let ch = usize::from(self.decoder.channels().max(1));
        self.sync_buffer
            .iter()
            .map(|seg| seg.remaining_frames(ch))
            .sum()
    }

    fn push_sync_segment(
        &mut self,
        samples: Vec<f32>,
        arrival_time: Option<Duration>,
        first_decision: PlayoutDecision,
        rest_decision: PlayoutDecision,
    ) {
        if samples.is_empty() {
            return;
        }
        self.sync_buffer.push_back(SyncSegment {
            samples,
            read_frame: 0,
            arrival_time,
            first_decision,
            rest_decision,
            pulled_first: false,
        });
    }

    fn push_front_sync_segment(
        &mut self,
        samples: Vec<f32>,
        arrival_time: Option<Duration>,
        first_decision: PlayoutDecision,
        rest_decision: PlayoutDecision,
    ) {
        if samples.is_empty() {
            return;
        }
        self.sync_buffer.push_front(SyncSegment {
            samples,
            read_frame: 0,
            arrival_time,
            first_decision,
            rest_decision,
            pulled_first: false,
        });
    }

    fn take_front_frames(&mut self, frames: usize, ch: usize) -> (Vec<f32>, Option<Duration>) {
        let mut out = Vec::with_capacity(frames * ch);
        let mut arrival = None;
        let mut remaining = frames;

        while remaining > 0 {
            let Some(seg) = self.sync_buffer.front_mut() else {
                break;
            };
            if arrival.is_none() {
                arrival = seg.arrival_time;
            }
            let avail = seg.remaining_frames(ch);
            if avail == 0 {
                self.sync_buffer.pop_front();
                continue;
            }
            let take = avail.min(remaining);
            let start = seg.read_frame * ch;
            let end = (seg.read_frame + take) * ch;
            out.extend_from_slice(&seg.samples[start..end]);
            seg.read_frame += take;
            remaining -= take;
            if seg.remaining_frames(ch) == 0 {
                self.sync_buffer.pop_front();
            }
        }
        (out, arrival)
    }

    fn pull_from_sync(
        &mut self,
        now: Duration,
        out_slice: &mut [f32],
        need_frames: usize,
        override_decision: Option<PlayoutDecision>,
    ) -> PlayoutDecision {
        let ch = usize::from(self.decoder.channels().max(1));
        let mut written_frames = 0usize;
        let mut chosen_decision = override_decision;
        let target_sec = self.delay_manager.target_delay().as_secs_f64();
        let min_sec = self.delay_manager.minimum_delay().as_secs_f64();

        while written_frames < need_frames {
            let Some(seg) = self.sync_buffer.front_mut() else {
                break;
            };
            let avail = seg.remaining_frames(ch);
            if avail == 0 {
                self.sync_buffer.pop_front();
                continue;
            }

            if chosen_decision.is_none() {
                chosen_decision = Some(if !seg.pulled_first {
                    seg.first_decision
                } else {
                    seg.rest_decision
                });
            }
            seg.pulled_first = true;

            let take = avail.min(need_frames - written_frames);
            let src_start = seg.read_frame * ch;
            let src_end = (seg.read_frame + take) * ch;
            let dst_start = written_frames * ch;
            let dst_end = (written_frames + take) * ch;
            out_slice[dst_start..dst_end].copy_from_slice(&seg.samples[src_start..src_end]);

            if let Some(arrival_time) = seg.arrival_time {
                let residency_sec = now.saturating_sub(arrival_time).as_secs_f64();
                self.stats.jitter_buffer_delay += residency_sec * take as f64;
                self.stats.jitter_buffer_target_delay += target_sec * take as f64;
                self.stats.jitter_buffer_minimum_delay += min_sec * take as f64;
                self.stats.jitter_buffer_emitted_count = self
                    .stats
                    .jitter_buffer_emitted_count
                    .saturating_add(take as u64);
            }

            seg.read_frame += take;
            written_frames += take;
            if seg.remaining_frames(ch) == 0 {
                self.sync_buffer.pop_front();
            }
        }

        self.push_played_tail(out_slice);
        chosen_decision.unwrap_or(PlayoutDecision::Normal)
    }

    fn push_played_tail(&mut self, samples: &[f32]) {
        let ch = usize::from(self.decoder.channels().max(1));
        let max_tail = ((self.decoder.sample_rate() as usize) * 25 / 1000).max(64) * ch;
        if samples.len() >= max_tail {
            self.last_played_tail.clear();
            self.last_played_tail
                .extend_from_slice(&samples[samples.len() - max_tail..]);
        } else {
            let overflow = (self.last_played_tail.len() + samples.len()).saturating_sub(max_tail);
            if overflow > 0 {
                self.last_played_tail.drain(..overflow);
            }
            self.last_played_tail.extend_from_slice(samples);
        }
    }

    fn record_output_level(&mut self, samples: &[f32], frames: usize) {
        let sr = f64::from(self.decoder.sample_rate().max(1));
        let dur_sec = frames as f64 / sr;
        let level = cng::frame_rms(samples);
        self.stats.total_samples_received = self
            .stats
            .total_samples_received
            .saturating_add(frames as u64);
        self.stats.total_samples_duration += dur_sec;
        self.stats.audio_level = level;
        self.stats.total_audio_energy += level * level * dur_sec;
    }
}
