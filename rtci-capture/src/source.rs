//! Video capture traits (`VideoSource`, `VideoFormat`, `DeviceInfo`), thread-safe
//! `LatestSlot`, and synthetic test-pattern source (`PatternSource`).

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::MediaError;
use crate::frame::VideoFrame;
#[cfg(feature = "synthetic")]
use crate::pattern::TestPattern;

/// A capture device, for device selection menus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Stable identifier to pass back to open this device.
    pub id: String,
    /// Human-readable device name.
    pub name: String,
}

/// A picture size and frame rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoFormat {
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Target frames per second.
    pub fps: u32,
}

impl VideoFormat {
    /// 640x360 at 30 fps.
    pub const P360: Self = Self {
        width: 640,
        height: 360,
        fps: 30,
    };
    /// 1280x720 at 30 fps.
    pub const P720: Self = Self {
        width: 1280,
        height: 720,
        fps: 30,
    };

    /// The time between two consecutive frames.
    #[must_use]
    pub fn frame_interval(&self) -> Duration {
        Duration::from_secs(1) / self.fps.max(1)
    }
}

/// A camera or synthetic video producer.
pub trait VideoSource: Send {
    /// Format delivered by this source after negotiation with the device.
    fn format(&self) -> VideoFormat;

    /// Returns the newest picture, waiting up to `timeout` for one not returned before, or
    /// `Ok(None)` if none arrived in time. Stale frames are dropped rather than queued.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Device`] if the underlying device failed or disconnected.
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<VideoFrame>, MediaError>;

    /// Human-readable label for logs and UI.
    fn label(&self) -> String;
}

/// A latest-value slot between a producer thread and a consumer: the producer overwrites,
/// the consumer takes, and any unconsumed value is counted as dropped.
pub struct LatestSlot<T> {
    inner: Mutex<SlotState<T>>,
    ready: Condvar,
}

struct SlotState<T> {
    value: Option<T>,
    closed: Option<String>,
    dropped: u64,
}

impl<T> Default for LatestSlot<T> {
    fn default() -> Self {
        Self {
            inner: Mutex::new(SlotState {
                value: None,
                closed: None,
                dropped: 0,
            }),
            ready: Condvar::new(),
        }
    }
}

impl<T> LatestSlot<T> {
    /// Creates an empty shared [`LatestSlot`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Stores `value`, replacing (and counting as dropped) any unread prior value.
    pub fn put(&self, value: T) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if s.value.replace(value).is_some() {
            s.dropped += 1;
        }
        self.ready.notify_one();
    }

    /// Marks the slot closed with `reason` so waiting consumers wake immediately.
    pub fn close(&self, reason: impl Into<String>) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = Some(reason.into());
        self.ready.notify_all();
    }

    /// Total values overwritten before being taken.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).dropped
    }

    /// Waits up to `timeout` for a value. Returns `Err(MediaError::Device)` if closed.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Device`] once closed with no pending value.
    pub fn take(&self, timeout: Duration) -> Result<Option<T>, MediaError> {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(v) = s.value.take() {
                return Ok(Some(v));
            }
            if let Some(ref reason) = s.closed {
                return Err(MediaError::Device(reason.clone()));
            }
            if timeout.is_zero() {
                return Ok(None);
            }
            let (guard, res) = self
                .ready
                .wait_timeout(s, timeout)
                .unwrap_or_else(|e| e.into_inner());
            s = guard;
            if res.timed_out() {
                if let Some(v) = s.value.take() {
                    return Ok(Some(v));
                }
                if let Some(ref reason) = s.closed {
                    return Err(MediaError::Device(reason.clone()));
                }
                return Ok(None);
            }
        }
    }
}

/// Output pixel format for [`PatternSource`].
#[cfg(feature = "synthetic")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatternPixel {
    /// Planar 4:2:0 I420.
    I420,
    /// Semi-planar 4:2:0 NV12.
    Nv12,
    /// Packed 4:2:2 YUYV.
    Yuyv,
}

/// Synthetic moving color-bar video source implementing [`VideoSource`].
///
/// By default produces frames immediately with zero wall-clock reads (deterministic for CI and
/// tests). Set [`PatternSource::with_pacing`] to sleep `frame_interval` between frames for
/// real-time callers.
#[cfg(feature = "synthetic")]
pub struct PatternSource {
    format: VideoFormat,
    pixel: PatternPixel,
    pattern: TestPattern,
    paced: bool,
    emitted: u64,
}

#[cfg(feature = "synthetic")]
impl PatternSource {
    /// Creates an I420 moving test pattern at `format`.
    #[must_use]
    pub fn new(format: VideoFormat) -> Self {
        Self::with_pixel(format, PatternPixel::I420)
    }

    /// Creates a moving test pattern at `format` emitting `pixel`.
    #[must_use]
    pub fn with_pixel(format: VideoFormat, pixel: PatternPixel) -> Self {
        Self {
            format,
            pixel,
            pattern: TestPattern::new(format.width, format.height),
            paced: false,
            emitted: 0,
        }
    }

    /// Enables or disables real-time sleep pacing (`frame_interval` per frame).
    #[must_use]
    pub fn with_pacing(mut self, paced: bool) -> Self {
        self.paced = paced;
        self
    }
}

#[cfg(feature = "synthetic")]
impl VideoSource for PatternSource {
    fn format(&self) -> VideoFormat {
        self.format
    }

    fn next_frame(&mut self, timeout: Duration) -> Result<Option<VideoFrame>, MediaError> {
        if self.paced && self.emitted > 0 {
            let interval = self.format.frame_interval();
            if timeout < interval {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout);
                }
                return Ok(None);
            }
            std::thread::sleep(interval);
        }
        self.emitted += 1;
        let i420 = self.pattern.next_frame();
        let frame = match self.pixel {
            PatternPixel::I420 => VideoFrame::I420(i420),
            PatternPixel::Nv12 => i420.to_nv12(),
            PatternPixel::Yuyv => i420.to_yuyv(),
        };
        Ok(Some(frame))
    }

    fn label(&self) -> String {
        "Test pattern".to_owned()
    }
}
