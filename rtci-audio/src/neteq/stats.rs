//! W3C WebRTC `RTCInboundRtpStreamStats` audio / jitter-buffer counters tracked by
//! [`NetEq`](super::NetEq).

use std::time::Duration;

/// Cumulative NetEQ audio playout, concealment, time-stretch, jitter-buffer, and in-band FEC
/// statistics matching W3C `webrtc-stats` (`RTCInboundRtpStreamStats`).
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct NetEqStats {
    /// Total audio samples per channel emitted from NetEQ (`totalSamplesReceived`).
    pub total_samples_received: u64,
    /// Total duration of emitted samples, in seconds (`totalSamplesDuration`).
    pub total_samples_duration: f64,
    /// Linear RMS audio level (`0.0..=1.0`) of the most recent output frame (`audioLevel`).
    pub audio_level: f64,
    /// Cumulative `sum(audio_level^2 * frame_duration_sec)` (`totalAudioEnergy`).
    pub total_audio_energy: f64,
    /// Total samples per channel synthesized by PLC or CNG (`concealedSamples`).
    pub concealed_samples: u64,
    /// Subset of `concealed_samples` that were silent or comfort noise (`silentConcealedSamples`).
    pub silent_concealed_samples: u64,
    /// Number of contiguous concealment episodes (`concealmentEvents`).
    pub concealment_events: u64,
    /// Samples per channel inserted by `PreemptiveExpand` (`insertedSamplesForDeceleration`).
    pub inserted_samples_for_deceleration: u64,
    /// Samples per channel removed by `Accelerate` (`removedSamplesForAcceleration`).
    pub removed_samples_for_acceleration: u64,
    /// Cumulative jitter buffer residency delay in sample-seconds (`jitterBufferDelay`).
    ///
    /// Divide by [`Self::jitter_buffer_emitted_count`] to obtain the mean jitter buffer delay
    /// in seconds (or call [`Self::mean_jitter_buffer_delay`]).
    pub jitter_buffer_delay: f64,
    /// Cumulative target jitter buffer delay in sample-seconds (`jitterBufferTargetDelay`).
    pub jitter_buffer_target_delay: f64,
    /// Cumulative minimum jitter buffer delay in sample-seconds (`jitterBufferMinimumDelay`).
    pub jitter_buffer_minimum_delay: f64,
    /// Total samples per channel emitted from received packets (`jitterBufferEmittedCount`).
    pub jitter_buffer_emitted_count: u64,
    /// In-band FEC packets whose redundancy was unused (`fecPacketsDiscarded`).
    pub fec_packets_discarded: u64,
    /// Received packets carrying in-band FEC (`inBandFecPacketsReceived`).
    pub in_band_fec_packets_received: u64,
    /// Total payload bytes of received packets carrying in-band FEC (`inBandFecBytesReceived`).
    pub in_band_fec_bytes_received: u64,
    /// Total packets pushed into NetEQ (diagnostic counter).
    pub packets_received: u64,
    /// Packets discarded because they arrived behind the playout horizon.
    pub late_packets_discarded: u64,
    /// Duplicate packets discarded.
    pub duplicate_packets_discarded: u64,
    /// Lost packets successfully recovered via in-band FEC.
    pub fec_packets_recovered: u64,
}

impl NetEqStats {
    /// Returns the mean jitter buffer residency delay across all emitted samples.
    #[must_use]
    pub fn mean_jitter_buffer_delay(&self) -> Duration {
        if self.jitter_buffer_emitted_count == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(
            (self.jitter_buffer_delay / self.jitter_buffer_emitted_count as f64).max(0.0),
        )
    }

    /// Returns the mean jitter buffer target delay across all emitted samples.
    #[must_use]
    pub fn mean_jitter_buffer_target_delay(&self) -> Duration {
        if self.jitter_buffer_emitted_count == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(
            (self.jitter_buffer_target_delay / self.jitter_buffer_emitted_count as f64).max(0.0),
        )
    }

    /// Returns the mean jitter buffer minimum delay across all emitted samples.
    #[must_use]
    pub fn mean_jitter_buffer_minimum_delay(&self) -> Duration {
        if self.jitter_buffer_emitted_count == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(
            (self.jitter_buffer_minimum_delay / self.jitter_buffer_emitted_count as f64).max(0.0),
        )
    }

    /// Returns the fraction of played-out samples that were concealed (`0.0..=1.0`).
    #[must_use]
    pub fn concealment_ratio(&self) -> f64 {
        if self.total_samples_received == 0 {
            return 0.0;
        }
        self.concealed_samples as f64 / self.total_samples_received as f64
    }

    /// Converts these NetEQ counters into an `rtci`
    /// [`AudioReceiverStatsUpdate`](rtci::statistics::AudioReceiverStatsUpdate) suitable for
    /// [`RTCPeerConnection::update_audio_receiver_stats`](rtci::peer_connection::RTCPeerConnection::update_audio_receiver_stats).
    #[cfg(feature = "engine")]
    #[must_use]
    pub fn to_stats_update(&self) -> rtci::statistics::AudioReceiverStatsUpdate {
        rtci::statistics::AudioReceiverStatsUpdate {
            total_samples_received: Some(self.total_samples_received),
            concealed_samples: Some(self.concealed_samples),
            silent_concealed_samples: Some(self.silent_concealed_samples),
            concealment_events: Some(self.concealment_events),
            inserted_samples_for_deceleration: Some(self.inserted_samples_for_deceleration),
            removed_samples_for_acceleration: Some(self.removed_samples_for_acceleration),
            audio_level: Some(self.audio_level),
            total_audio_energy: Some(self.total_audio_energy),
            total_samples_duration: Some(self.total_samples_duration),
            jitter_buffer_delay: Some(self.jitter_buffer_delay),
            jitter_buffer_target_delay: Some(self.jitter_buffer_target_delay),
            jitter_buffer_minimum_delay: Some(self.jitter_buffer_minimum_delay),
            jitter_buffer_emitted_count: Some(self.jitter_buffer_emitted_count),
            estimated_playout_timestamp: None,
            fec_packets_discarded: Some(self.fec_packets_discarded),
            in_band_fec_packets_received: Some(self.in_band_fec_packets_received),
            in_band_fec_bytes_received: Some(self.in_band_fec_bytes_received),
        }
    }
}
