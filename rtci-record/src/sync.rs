//! A/V RTP timeline synchronization across independent media clocks.
//!
//! WebRTC video tracks typically use a 90 kHz RTP clock while Opus audio tracks use
//! a 48 kHz RTP clock, each starting from an independent random 32-bit initial offset
//! (RFC 3550). [`RtpClock`] unwraps 32-bit RTP timestamps across `u32::MAX -> 0`
//! boundaries into monotonic 64-bit tick counters, and [`TimelineSync`] maps multiple
//! tracks onto a shared, non-negative nanosecond/millisecond recording timeline.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::error::{RecordError, Result};

/// Standard RTP clock rate for WebRTC video codecs (VP8, VP9, AV1, H.264, H.265).
pub const VIDEO_RTP_CLOCK_RATE: u32 = 90_000;

/// Standard RTP clock rate for Opus audio (RFC 7587).
pub const AUDIO_RTP_CLOCK_RATE: u32 = 48_000;

/// Nanoseconds per second.
const NS_PER_SEC: u128 = 1_000_000_000;

/// Milliseconds per second.
const MS_PER_SEC: u128 = 1_000;

/// Unwraps 32-bit RTP timestamps for a single media clock into monotonic 64-bit ticks.
///
/// Handles 32-bit wraparound (`u32::MAX -> 0`) using RFC 3550 serial-number arithmetic
/// (`new.wrapping_sub(last) as i32`) and preserves non-negative monotonic offsets even
/// when packets arrive slightly out of order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpClock {
    clock_rate: u32,
    highest_rtp: Option<u32>,
    highest_unwrapped: u64,
}

impl RtpClock {
    /// Creates a new RTP clock with the given tick rate in Hz.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::InvalidClockRate`] if `clock_rate == 0`.
    pub fn new(clock_rate: u32) -> Result<Self> {
        if clock_rate == 0 {
            return Err(RecordError::InvalidClockRate(0));
        }
        Ok(Self {
            clock_rate,
            highest_rtp: None,
            highest_unwrapped: 0,
        })
    }

    /// Creates a standard 90 kHz video RTP clock.
    #[must_use]
    pub fn video_90khz() -> Self {
        Self {
            clock_rate: VIDEO_RTP_CLOCK_RATE,
            highest_rtp: None,
            highest_unwrapped: 0,
        }
    }

    /// Creates a standard 48 kHz Opus audio RTP clock.
    #[must_use]
    pub fn audio_48khz() -> Self {
        Self {
            clock_rate: AUDIO_RTP_CLOCK_RATE,
            highest_rtp: None,
            highest_unwrapped: 0,
        }
    }

    /// Returns the clock rate in Hz.
    #[must_use]
    pub fn clock_rate(&self) -> u32 {
        self.clock_rate
    }

    /// Returns the highest unwrapped 64-bit tick count observed so far, if any.
    #[must_use]
    pub fn highest_unwrapped_ticks(&self) -> Option<u64> {
        self.highest_rtp.map(|_| self.highest_unwrapped)
    }

    /// Observes a 32-bit RTP timestamp and returns its unwrapped 64-bit tick offset
    /// relative to the first timestamp observed by this clock.
    ///
    /// Wraparounds from `u32::MAX` to `0` advance the unwrapped counter smoothly.
    /// Slightly out-of-order timestamps (within `2^31` ticks behind the highest seen
    /// timestamp) map to their exact earlier position clamped at `0`, without moving
    /// the high-water mark backwards.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] if the unwrapped 64-bit counter
    /// would overflow `u64::MAX`.
    pub fn update(&mut self, rtp_timestamp: u32) -> Result<u64> {
        match self.highest_rtp {
            None => {
                self.highest_rtp = Some(rtp_timestamp);
                self.highest_unwrapped = 0;
                Ok(0)
            }
            Some(highest) => {
                let delta = rtp_timestamp.wrapping_sub(highest) as i32;
                if delta >= 0 {
                    let unwrapped = self
                        .highest_unwrapped
                        .checked_add(delta as u64)
                        .ok_or(RecordError::TimestampOverflow)?;
                    self.highest_rtp = Some(rtp_timestamp);
                    self.highest_unwrapped = unwrapped;
                    Ok(unwrapped)
                } else {
                    let behind = i64::from(delta).unsigned_abs();
                    Ok(self.highest_unwrapped.saturating_sub(behind))
                }
            }
        }
    }

    /// Observes a 32-bit RTP timestamp and converts the unwrapped offset to nanoseconds.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] on 64-bit overflow.
    pub fn update_ns(&mut self, rtp_timestamp: u32) -> Result<u64> {
        let ticks = self.update(rtp_timestamp)?;
        self.ticks_to_ns(ticks)
    }

    /// Observes a 32-bit RTP timestamp and converts the unwrapped offset to milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] on 64-bit overflow.
    pub fn update_ms(&mut self, rtp_timestamp: u32) -> Result<u64> {
        let ticks = self.update(rtp_timestamp)?;
        self.ticks_to_ms(ticks)
    }

    /// Converts an unwrapped tick count into nanoseconds using 128-bit intermediate arithmetic.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] if the result does not fit in `u64`.
    pub fn ticks_to_ns(&self, ticks: u64) -> Result<u64> {
        let ns = (u128::from(ticks) * NS_PER_SEC) / u128::from(self.clock_rate);
        u64::try_from(ns).map_err(|_| RecordError::TimestampOverflow)
    }

    /// Converts an unwrapped tick count into milliseconds using 128-bit intermediate arithmetic.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] if the result does not fit in `u64`.
    pub fn ticks_to_ms(&self, ticks: u64) -> Result<u64> {
        let ms = (u128::from(ticks) * MS_PER_SEC) / u128::from(self.clock_rate);
        u64::try_from(ms).map_err(|_| RecordError::TimestampOverflow)
    }

    /// Converts a nanosecond offset into ticks at this clock's rate.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::TimestampOverflow`] if the result does not fit in `u64`.
    pub fn ns_to_ticks(&self, ns: u64) -> Result<u64> {
        let ticks = (u128::from(ns) * u128::from(self.clock_rate)) / NS_PER_SEC;
        u64::try_from(ticks).map_err(|_| RecordError::TimestampOverflow)
    }
}

/// Synchronized timestamp on the unified recording timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncedTimestamp {
    /// Unified presentation timestamp in nanoseconds since recording start.
    pub pts_ns: u64,
    /// Unified presentation timestamp in milliseconds since recording start.
    pub pts_ms: u64,
    /// Unified timestamp converted into the track's own RTP clock ticks.
    pub track_ticks: u64,
    /// Raw unwrapped RTP ticks relative to this track's first observed packet.
    pub rtp_ticks: u64,
}

#[derive(Debug, Clone)]
struct TrackClockState {
    clock: RtpClock,
    epoch_offset_ns: Option<u64>,
}

/// Synchronizes multiple independent RTP tracks onto a unified monotonic timeline.
///
/// Each registered track maintains its own [`RtpClock`]. The first media packet on any
/// track establishes the common recording epoch (`0 ns`). Late-joining tracks are
/// anchored either to their caller-supplied arrival offset relative to the recording
/// epoch (via [`TimelineSync::observe_at`]) or to the current timeline high-water mark
/// (via [`TimelineSync::observe`]), guaranteeing non-negative timestamps without sudden
/// jumps or negative offsets.
#[derive(Debug, Clone, Default)]
pub struct TimelineSync {
    tracks: BTreeMap<u32, TrackClockState>,
    epoch_arrival_ns: Option<u64>,
    max_timeline_ns: u64,
}

impl TimelineSync {
    /// Creates an empty timeline synchronizer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a track with the given RTP clock rate in Hz.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::DuplicateTrack`] if `track_id` is already registered, or
    /// [`RecordError::InvalidClockRate`] if `clock_rate == 0`.
    pub fn add_track(&mut self, track_id: u32, clock_rate: u32) -> Result<()> {
        if self.tracks.contains_key(&track_id) {
            return Err(RecordError::DuplicateTrack(track_id));
        }
        let clock = RtpClock::new(clock_rate)?;
        self.tracks.insert(
            track_id,
            TrackClockState {
                clock,
                epoch_offset_ns: None,
            },
        );
        Ok(())
    }

    /// Returns the highest unified timeline timestamp observed across all tracks, in nanoseconds.
    #[must_use]
    pub fn max_timeline_ns(&self) -> u64 {
        self.max_timeline_ns
    }

    /// Returns the highest unified timeline timestamp observed across all tracks, in milliseconds.
    #[must_use]
    pub fn max_timeline_ms(&self) -> u64 {
        self.max_timeline_ns / 1_000_000
    }

    /// Observes an RTP timestamp for `track_id` without an external arrival clock.
    ///
    /// If `track_id` is joining after another track has already started, it is anchored
    /// at the current timeline high-water mark so timestamps never jump backward or go
    /// negative.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::UnknownTrack`] if `track_id` was not registered, or
    /// [`RecordError::TimestampOverflow`] on arithmetic overflow.
    pub fn observe(&mut self, track_id: u32, rtp_timestamp: u32) -> Result<SyncedTimestamp> {
        self.observe_inner(track_id, rtp_timestamp, None)
    }

    /// Observes an RTP timestamp for `track_id` along with a deterministic caller-supplied
    /// arrival time (for example, elapsed duration from a virtual or monotonic session clock).
    ///
    /// The first frame on any track sets the recording start epoch to `arrival`. A
    /// late-joining track is anchored at `arrival.saturating_sub(epoch)`, keeping A/V
    /// lip-sync accurate without ever producing negative timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::UnknownTrack`] if `track_id` was not registered, or
    /// [`RecordError::TimestampOverflow`] on arithmetic overflow.
    pub fn observe_at(
        &mut self,
        track_id: u32,
        rtp_timestamp: u32,
        arrival: Duration,
    ) -> Result<SyncedTimestamp> {
        let arrival_ns =
            u64::try_from(arrival.as_nanos()).map_err(|_| RecordError::TimestampOverflow)?;
        self.observe_inner(track_id, rtp_timestamp, Some(arrival_ns))
    }

    fn observe_inner(
        &mut self,
        track_id: u32,
        rtp_timestamp: u32,
        arrival_ns: Option<u64>,
    ) -> Result<SyncedTimestamp> {
        let state = self
            .tracks
            .get_mut(&track_id)
            .ok_or(RecordError::UnknownTrack(track_id))?;

        let epoch_offset_ns = match state.epoch_offset_ns {
            Some(offset) => offset,
            None => {
                let offset = match (arrival_ns, self.epoch_arrival_ns) {
                    (Some(arr), None) => {
                        self.epoch_arrival_ns = Some(arr);
                        0
                    }
                    (Some(arr), Some(epoch)) => arr.saturating_sub(epoch),
                    (None, _) => self.max_timeline_ns,
                };
                state.epoch_offset_ns = Some(offset);
                offset
            }
        };

        let rtp_ticks = state.clock.update(rtp_timestamp)?;
        let rel_ns = state.clock.ticks_to_ns(rtp_ticks)?;
        let pts_ns = epoch_offset_ns
            .checked_add(rel_ns)
            .ok_or(RecordError::TimestampOverflow)?;
        let track_ticks = state.clock.ns_to_ticks(pts_ns)?;

        if pts_ns > self.max_timeline_ns {
            self.max_timeline_ns = pts_ns;
        }

        Ok(SyncedTimestamp {
            pts_ns,
            pts_ms: pts_ns / 1_000_000,
            track_ticks,
            rtp_ticks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtp_clock_rejects_zero_rate() {
        assert!(matches!(
            RtpClock::new(0),
            Err(RecordError::InvalidClockRate(0))
        ));
    }

    #[test]
    fn rtp_clock_handles_32bit_wraparound_90khz_and_48khz() {
        let mut video = RtpClock::video_90khz();
        let mut audio = RtpClock::audio_48khz();

        // Video wraps cleanly across u32::MAX: 0xFFFF_F000 -> 0x0000_1000 (+8192 ticks).
        assert_eq!(video.update(0xFFFF_F000).unwrap(), 0);
        assert_eq!(video.update(0xFFFF_FBB8).unwrap(), 3000); // 33.33 ms
        let wrapped_ticks = video.update(0x0000_1000).unwrap();
        assert_eq!(wrapped_ticks, 0x2000);
        assert_eq!(video.ticks_to_ms(wrapped_ticks).unwrap(), 91);
        assert_eq!(video.ticks_to_ns(wrapped_ticks).unwrap(), 91_022_222);

        // Next frame after wrap continues monotonically.
        assert_eq!(video.update(0x0000_1BB8).unwrap(), 0x2000 + 3000);

        // Audio (48 kHz) wraps cleanly across u32::MAX: 0xFFFF_FC40 -> 0x0000_03C0 (+1920 ticks = 40 ms).
        assert_eq!(audio.update(0xFFFF_FC40).unwrap(), 0);
        assert_eq!(audio.update_ms(0x0000_0000).unwrap(), 20);
        assert_eq!(audio.update_ms(0x0000_03C0).unwrap(), 40);
    }

    #[test]
    fn rtp_clock_handles_minor_reordering_without_negative_or_double_wrap() {
        let mut video = RtpClock::video_90khz();
        assert_eq!(video.update(0xFFFF_F000).unwrap(), 0);
        // Jump across wraparound
        assert_eq!(video.update(0x0000_1000).unwrap(), 0x2000);
        // Reordered frame from just before wraparound
        assert_eq!(video.update(0xFFFF_FFE0).unwrap(), 0x0FE0);
        // Subsequent forward frame stays anchored to highest (0x0000_1000)
        assert_eq!(video.update(0x0000_2000).unwrap(), 0x3000);
    }

    #[test]
    fn timeline_sync_av_wraparound_and_late_joining_track() {
        let mut sync = TimelineSync::new();
        sync.add_track(1, VIDEO_RTP_CLOCK_RATE).unwrap();
        sync.add_track(2, AUDIO_RTP_CLOCK_RATE).unwrap();

        // Video starts at arrival = 1000 ms, near u32::MAX wraparound.
        let v0 = sync
            .observe_at(1, 0xFFFF_F000, Duration::from_millis(1000))
            .unwrap();
        assert_eq!(v0.pts_ms, 0);
        assert_eq!(v0.pts_ns, 0);

        // Video advances 500 ms (45_000 ticks at 90 kHz), crossing u32::MAX!
        let v1_rtp = 0xFFFF_F000u32.wrapping_add(45_000);
        let v1 = sync
            .observe_at(1, v1_rtp, Duration::from_millis(1500))
            .unwrap();
        assert_eq!(v1.pts_ms, 500);
        assert_eq!(v1.pts_ns, 500_000_000);

        // Audio joins late at arrival = 1500 ms with its own random RTP near wraparound.
        let a0 = sync
            .observe_at(2, 0xFFFF_FE00, Duration::from_millis(1500))
            .unwrap();
        assert_eq!(a0.pts_ms, 500);
        assert_eq!(a0.pts_ns, 500_000_000);
        assert_eq!(a0.track_ticks, 24_000); // 500 ms * 48 kHz

        // Audio advances 20 ms (960 ticks), wrapping past u32::MAX.
        let a1_rtp = 0xFFFF_FE00u32.wrapping_add(960);
        let a1 = sync
            .observe_at(2, a1_rtp, Duration::from_millis(1520))
            .unwrap();
        assert_eq!(a1.pts_ms, 520);
        assert_eq!(a1.pts_ns, 520_000_000);
        assert_eq!(a1.track_ticks, 24_960);
    }

    #[test]
    fn timeline_sync_late_join_without_arrival_clock_and_jitter_guard() {
        // Pure RTP-driven late join anchors to current timeline high-water mark.
        let mut sync = TimelineSync::new();
        sync.add_track(1, VIDEO_RTP_CLOCK_RATE).unwrap();
        sync.add_track(2, AUDIO_RTP_CLOCK_RATE).unwrap();

        assert_eq!(sync.observe(1, 1000).unwrap().pts_ms, 0);
        assert_eq!(sync.observe(1, 1000 + 90_000).unwrap().pts_ms, 1000);

        // Audio joins without arrival timestamp -> anchored at 1000 ms, never negative.
        let a0 = sync.observe(2, 500_000).unwrap();
        assert_eq!(a0.pts_ms, 1000);
        let a1 = sync.observe(2, 500_960).unwrap();
        assert_eq!(a1.pts_ms, 1020);

        // Arrival clock earlier than epoch saturates safely at 0 (no negative jump).
        let mut jitter_sync = TimelineSync::new();
        jitter_sync.add_track(1, VIDEO_RTP_CLOCK_RATE).unwrap();
        jitter_sync.add_track(2, AUDIO_RTP_CLOCK_RATE).unwrap();
        assert_eq!(
            jitter_sync
                .observe_at(1, 0, Duration::from_millis(500))
                .unwrap()
                .pts_ms,
            0
        );
        assert_eq!(
            jitter_sync
                .observe_at(2, 0, Duration::from_millis(450))
                .unwrap()
                .pts_ms,
            0
        );
    }

    #[test]
    fn timeline_sync_rejects_unknown_and_duplicate_tracks() {
        let mut sync = TimelineSync::new();
        sync.add_track(1, VIDEO_RTP_CLOCK_RATE).unwrap();
        assert!(matches!(
            sync.add_track(1, VIDEO_RTP_CLOCK_RATE),
            Err(RecordError::DuplicateTrack(1))
        ));
        assert!(matches!(
            sync.observe(99, 0),
            Err(RecordError::UnknownTrack(99))
        ));
    }

    #[test]
    fn rtp_clock_handles_multiple_32bit_wraparounds_and_late_video() {
        let mut clock = RtpClock::video_90khz();
        let mut rtp = 0u32;
        assert_eq!(clock.update(rtp).unwrap(), 0);
        // Advance 10 steps of 2^30 ticks = 2.5 full 32-bit wraparounds.
        let step = 1u32 << 30;
        for i in 1..=10u64 {
            rtp = rtp.wrapping_add(step);
            assert_eq!(clock.update(rtp).unwrap(), i * u64::from(step));
        }

        // Video joining late after audio has already been running.
        let mut sync = TimelineSync::new();
        sync.add_track(1, VIDEO_RTP_CLOCK_RATE).unwrap();
        sync.add_track(2, AUDIO_RTP_CLOCK_RATE).unwrap();
        assert_eq!(
            sync.observe_at(2, 1000, Duration::from_millis(200))
                .unwrap()
                .pts_ms,
            0
        );
        assert_eq!(
            sync.observe_at(2, 1000 + 24_000, Duration::from_millis(700))
                .unwrap()
                .pts_ms,
            500
        );
        let v0 = sync
            .observe_at(1, 0xFFFF_FFF0, Duration::from_millis(750))
            .unwrap();
        assert_eq!(v0.pts_ms, 550);
        let v1 = sync
            .observe_at(1, 0x0000_0BA8, Duration::from_millis(783))
            .unwrap();
        assert_eq!(v1.pts_ms, 583);
    }
}
