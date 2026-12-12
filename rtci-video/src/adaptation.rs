//! Send-side video adaptation: encoder bitrate overshoot adjustment, cadence/screenshare
//! frame pacing, QP quality scaling, CPU overuse detection, and zero-allocation frame pooling.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::picture::I420Buffer;

/// Resolution/framerate adaptation recommendation emitted by [`QualityScaler`] or
/// [`OveruseFrameDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScaleAction {
    /// Keep current resolution and frame rate.
    Hold,
    /// Step resolution or frame rate down (congestion, high QP, or CPU overload).
    ScaleDown,
    /// Step resolution or frame rate up (low QP or ample CPU headroom).
    ScaleUp,
}

/// Compensates for encoder rate-control overshoot/undershoot by measuring actual encoded
/// bitrate over a sliding window and scaling the target given to the encoder.
#[derive(Debug, Clone)]
pub struct EncoderBitrateAdjuster {
    window: Duration,
    samples: VecDeque<(Instant, usize)>,
    target_bps: u32,
    min_scale: f64,
    max_scale: f64,
    scale: f64,
}

impl EncoderBitrateAdjuster {
    /// Creates an adjuster with a sliding measurement `window` (typical: 1–2 s).
    #[must_use]
    pub fn new(window: Duration) -> Self {
        Self {
            window: window.max(Duration::from_millis(200)),
            samples: VecDeque::new(),
            target_bps: 0,
            min_scale: 0.5,
            max_scale: 1.0,
            scale: 1.0,
        }
    }

    /// Sets the link/allocator target bitrate (`bps`) and returns the adjusted bitrate to hand
    /// to the underlying video encoder.
    #[must_use]
    pub fn set_target_bitrate(&mut self, target_bps: u32) -> u32 {
        self.target_bps = target_bps;
        self.adjusted_bitrate()
    }

    /// Records an encoded frame of `encoded_bytes` produced at `now` and returns the updated
    /// adjusted encoder target bitrate.
    pub fn on_encoded_frame(&mut self, now: Instant, encoded_bytes: usize) -> u32 {
        self.samples.push_back((now, encoded_bytes));
        let cutoff = now.checked_sub(self.window);
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| cutoff.is_some_and(|c| *at < c))
        {
            self.samples.pop_front();
        }
        if self.target_bps > 0
            && self.samples.len() >= 5
            && let (Some((first, _)), Some((last, _))) = (self.samples.front(), self.samples.back())
        {
            let span = last.saturating_duration_since(*first);
            if span >= self.window / 2 {
                let total_bytes: usize = self.samples.iter().map(|(_, b)| *b).sum();
                let actual_bps = total_bytes as f64 * 8.0 / span.as_secs_f64();
                let ratio = actual_bps / f64::from(self.target_bps);
                if ratio > 1.10 {
                    // Overshooting: pull encoder target down smoothly.
                    let desired = (self.scale / ratio).clamp(self.min_scale, self.max_scale);
                    self.scale = 0.7 * self.scale + 0.3 * desired;
                } else if ratio < 0.95 && self.scale < self.max_scale {
                    // Back within budget: recover slowly toward 1.0.
                    self.scale = (self.scale + 0.05).min(self.max_scale);
                }
            }
        }
        self.adjusted_bitrate()
    }

    /// Current adjusted bitrate to configure on the encoder.
    #[must_use]
    pub fn adjusted_bitrate(&self) -> u32 {
        (f64::from(self.target_bps) * self.scale).round() as u32
    }

    /// Current scale factor (`min_scale..=max_scale`).
    #[must_use]
    pub fn scale(&self) -> f64 {
        self.scale
    }
}

/// Frame cadence & zero-Hz screenshare adapter: suppresses duplicate frames during static
/// screen content while emitting periodic refresh frames so decoders stay crisp.
#[derive(Debug, Clone)]
pub struct CadenceAdapter {
    target_interval: Duration,
    max_idle_interval: Duration,
    last_sent: Option<Instant>,
    last_hash: Option<u64>,
    zero_hz: bool,
}

impl CadenceAdapter {
    /// Creates a cadence adapter targeting `max_fps` with optional `zero_hz` static-frame
    /// suppression and `max_idle_interval` periodic refresh.
    #[must_use]
    pub fn new(max_fps: f64, zero_hz: bool, max_idle_interval: Duration) -> Self {
        let interval = Duration::from_secs_f64(1.0 / max_fps.max(1.0));
        Self {
            target_interval: interval,
            max_idle_interval: max_idle_interval.max(interval),
            last_sent: None,
            last_hash: None,
            zero_hz,
        }
    }

    /// Updates the target maximum frame rate.
    pub fn set_max_fps(&mut self, max_fps: f64) {
        self.target_interval = Duration::from_secs_f64(1.0 / max_fps.max(1.0));
    }

    /// Decides whether a frame arriving at `now` with content fingerprint `content_hash`
    /// should be encoded (`true`) or dropped (`false`).
    pub fn should_encode(&mut self, now: Instant, content_hash: Option<u64>) -> bool {
        let Some(last) = self.last_sent else {
            self.last_sent = Some(now);
            self.last_hash = content_hash;
            return true;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed < self.target_interval {
            return false;
        }
        if self.zero_hz
            && content_hash.is_some()
            && content_hash == self.last_hash
            && elapsed < self.max_idle_interval
        {
            return false;
        }
        self.last_sent = Some(now);
        self.last_hash = content_hash;
        true
    }
}

/// QP-based resolution quality scaler (following libwebrtc `QualityScaler`).
#[derive(Debug, Clone)]
pub struct QualityScaler {
    low_qp: u32,
    high_qp: u32,
    min_samples: usize,
    window: VecDeque<u32>,
    cooldown: Duration,
    last_action: Option<Instant>,
}

impl QualityScaler {
    /// Creates a quality scaler with codec-specific `(low_qp, high_qp)` thresholds
    /// (for example VP8: `(29, 95)`, H.264: `(24, 37)`, AV1: `(40, 180)`).
    #[must_use]
    pub fn new(low_qp: u32, high_qp: u32, min_samples: usize, cooldown: Duration) -> Self {
        Self {
            low_qp,
            high_qp,
            min_samples: min_samples.max(5),
            window: VecDeque::with_capacity(min_samples.max(5)),
            cooldown,
            last_action: None,
        }
    }

    /// Records the encoded frame's quantizer `qp` at `now` and returns a [`ScaleAction`].
    pub fn observe_qp(&mut self, now: Instant, qp: u32) -> ScaleAction {
        if self.window.len() == self.min_samples {
            self.window.pop_front();
        }
        self.window.push_back(qp);
        if self.window.len() < self.min_samples {
            return ScaleAction::Hold;
        }
        if self
            .last_action
            .is_some_and(|at| now.saturating_duration_since(at) < self.cooldown)
        {
            return ScaleAction::Hold;
        }
        let avg = self.window.iter().map(|&q| u64::from(q)).sum::<u64>() / self.window.len() as u64;
        if avg >= u64::from(self.high_qp) {
            self.window.clear();
            self.last_action = Some(now);
            ScaleAction::ScaleDown
        } else if avg <= u64::from(self.low_qp) {
            self.window.clear();
            self.last_action = Some(now);
            ScaleAction::ScaleUp
        } else {
            ScaleAction::Hold
        }
    }
}

/// CPU overuse detector comparing encoder processing time against inter-frame capture
/// interval (following libwebrtc `OveruseFrameDetector`).
#[derive(Debug, Clone)]
pub struct OveruseFrameDetector {
    low_usage_ratio: f64,
    high_usage_ratio: f64,
    ema_alpha: f64,
    usage_ema: f64,
    overuse_streak: u32,
    underuse_streak: u32,
    trigger_count: u32,
}

impl OveruseFrameDetector {
    /// Creates an overuse detector with `(low_usage_ratio, high_usage_ratio)` (libwebrtc
    /// defaults: `0.425` / `0.85`).
    #[must_use]
    pub fn new(low_usage_ratio: f64, high_usage_ratio: f64, trigger_count: u32) -> Self {
        Self {
            low_usage_ratio,
            high_usage_ratio,
            ema_alpha: 0.2,
            usage_ema: 0.5,
            overuse_streak: 0,
            underuse_streak: 0,
            trigger_count: trigger_count.max(1),
        }
    }

    /// Default libwebrtc thresholds (`0.425` low, `0.85` high, 5 consecutive frames).
    #[must_use]
    pub fn default_config() -> Self {
        Self::new(0.425, 0.85, 5)
    }

    /// Observes one frame whose encoding took `encode_time` for a `frame_interval` cadence.
    pub fn observe(&mut self, encode_time: Duration, frame_interval: Duration) -> ScaleAction {
        let denom = frame_interval.as_secs_f64().max(1e-6);
        let ratio = (encode_time.as_secs_f64() / denom).clamp(0.0, 2.0);
        self.usage_ema = self.ema_alpha * ratio + (1.0 - self.ema_alpha) * self.usage_ema;
        if self.usage_ema >= self.high_usage_ratio {
            self.overuse_streak += 1;
            self.underuse_streak = 0;
            if self.overuse_streak >= self.trigger_count {
                self.overuse_streak = 0;
                return ScaleAction::ScaleDown;
            }
        } else if self.usage_ema <= self.low_usage_ratio {
            self.underuse_streak += 1;
            self.overuse_streak = 0;
            if self.underuse_streak >= self.trigger_count {
                self.underuse_streak = 0;
                return ScaleAction::ScaleUp;
            }
        } else {
            self.overuse_streak = 0;
            self.underuse_streak = 0;
        }
        ScaleAction::Hold
    }

    /// Current smoothed CPU usage ratio (`encode_time / frame_interval`).
    #[must_use]
    pub fn usage_ratio(&self) -> f64 {
        self.usage_ema
    }
}

/// Bounded reusable pool of [`I420Buffer`]s avoiding steady-state per-frame heap allocations.
#[derive(Debug, Default)]
pub struct FramePool {
    max_buffers: usize,
    free: Vec<I420Buffer>,
}

impl FramePool {
    /// Creates a pool retaining at most `max_buffers` recycled buffers.
    #[must_use]
    pub fn new(max_buffers: usize) -> Self {
        Self {
            max_buffers,
            free: Vec::with_capacity(max_buffers),
        }
    }

    /// Borrows a buffer (reusing an existing allocation if available) sized for `width x height`.
    pub fn acquire(&mut self, width: u32, height: u32) -> I420Buffer {
        if let Some(pos) = self
            .free
            .iter()
            .position(|b| b.width == width && b.height == height)
        {
            return self.free.swap_remove(pos);
        }
        let mut buf = self.free.pop().unwrap_or_default();
        buf.resize(width, height);
        buf
    }

    /// Returns a buffer to the pool for reuse (dropping it if the pool is already full).
    pub fn release(&mut self, buf: I420Buffer) {
        if self.free.len() < self.max_buffers {
            self.free.push(buf);
        }
    }

    /// Number of buffers currently parked in the pool.
    #[must_use]
    pub fn pooled_len(&self) -> usize {
        self.free.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitrate_adjuster_pulls_down_overshooting_encoder() {
        let mut adj = EncoderBitrateAdjuster::new(Duration::from_secs(1));
        let _ = adj.set_target_bitrate(1_000_000);
        let t0 = Instant::now();
        let mut adjusted = 1_000_000;
        // Feed 2 Mbps (2x target) over 1 second (30 frames of ~8333 bytes each).
        for i in 0..30 {
            adjusted = adj.on_encoded_frame(t0 + Duration::from_millis(i * 33), 8_333);
        }
        assert!(adjusted < 900_000, "expected pull-down, got {adjusted}");
    }

    #[test]
    fn cadence_adapter_suppresses_static_frames_until_idle_refresh() {
        let mut cad = CadenceAdapter::new(30.0, true, Duration::from_millis(500));
        let t0 = Instant::now();
        assert!(cad.should_encode(t0, Some(0x1234)));
        assert!(!cad.should_encode(t0 + Duration::from_millis(40), Some(0x1234)));
        assert!(cad.should_encode(t0 + Duration::from_millis(80), Some(0x9999)));
        assert!(cad.should_encode(t0 + Duration::from_millis(600), Some(0x9999)));
    }

    #[test]
    fn quality_scaler_and_overuse_detector_trigger_scale_down() {
        let t0 = Instant::now();
        let mut qs = QualityScaler::new(25, 90, 5, Duration::from_secs(2));
        let mut action = ScaleAction::Hold;
        for i in 0..5 {
            action = qs.observe_qp(t0 + Duration::from_millis(i * 33), 100);
        }
        assert_eq!(action, ScaleAction::ScaleDown);

        let mut ov = OveruseFrameDetector::new(0.4, 0.85, 3);
        let mut ov_action = ScaleAction::Hold;
        for _ in 0..20 {
            ov_action = ov.observe(Duration::from_millis(32), Duration::from_millis(33));
            if ov_action == ScaleAction::ScaleDown {
                break;
            }
        }
        assert_eq!(ov_action, ScaleAction::ScaleDown);
    }

    #[test]
    fn frame_pool_reuses_buffers_without_exceeding_capacity() {
        let mut pool = FramePool::new(2);
        let b1 = pool.acquire(640, 360);
        let b2 = pool.acquire(640, 360);
        let b3 = pool.acquire(640, 360);
        pool.release(b1);
        pool.release(b2);
        pool.release(b3);
        assert_eq!(pool.pooled_len(), 2);
        let reused = pool.acquire(640, 360);
        assert_eq!((reused.width, reused.height), (640, 360));
        assert_eq!(pool.pooled_len(), 1);
    }
}
