//! Cross-platform screen capture (`CaptureSession`, `Frame`, `DisplayInfo`, `MonitorRect`)
//! plus a deterministic [`SyntheticScreen`] for headless tests.

use std::sync::Arc;
#[cfg(feature = "synthetic")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
#[cfg(feature = "synthetic")]
use std::thread::JoinHandle;
#[cfg(feature = "synthetic")]
use std::time::Duration;

use bytes::Bytes;

#[cfg(not(all(feature = "screen", target_os = "macos")))]
use crate::CaptureError;

#[cfg(all(feature = "screen", target_os = "linux"))]
pub mod linux;
#[cfg(all(feature = "screen", target_os = "macos"))]
pub mod mac;
#[cfg(all(feature = "screen", target_os = "linux"))]
pub mod mutter;
#[cfg(all(feature = "screen", target_os = "linux"))]
pub mod wayland;
#[cfg(all(feature = "screen", target_os = "linux"))]
pub mod x11_session;

/// Pixel layout of a captured screen [`Frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PixelFormat {
    /// 32-bit BGRA, 8 bits per channel (`kCVPixelFormatType_32BGRA` on macOS).
    Bgra,
}

/// A capturable display, as enumerated by [`list_displays`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    /// 0-based enumeration order; pass to [`start_capture`] as `display_index`.
    pub index: usize,
    /// Pixel width of the display.
    pub width: u32,
    /// Pixel height of the display.
    pub height: u32,
}

/// Captured output placement within the full desktop bounding box (logical pixels), used for
/// multi-monitor absolute pointer coordinate translation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MonitorRect {
    /// Captured output origin X within the desktop bounding box.
    pub ox: f64,
    /// Captured output origin Y within the desktop bounding box.
    pub oy: f64,
    /// Captured output width.
    pub mw: f64,
    /// Captured output height.
    pub mh: f64,
    /// Full desktop bounding-box width.
    pub dw: f64,
    /// Full desktop bounding-box height.
    pub dh: f64,
}

/// Which Wayland desktop-portal source to capture. Ignored on X11 and macOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CaptureSource {
    /// Capture the real physical monitor.
    #[default]
    Monitor,
    /// Ask the compositor for a virtual headless monitor.
    Virtual,
}

/// Optional caller-injected monotonic microsecond clock for screen capture timestamps.
pub type TimestampClock = Arc<dyn Fn() -> u64 + Send + Sync>;

#[cfg(all(feature = "screen", any(target_os = "macos", target_os = "linux")))]
pub(crate) fn ts_micros(clock: Option<&TimestampClock>, frame_index: u64, fps: u32) -> u64 {
    if let Some(clk) = clock {
        clk()
    } else {
        frame_index.saturating_mul(1_000_000) / u64::from(fps.max(1))
    }
}

/// Screen capture configuration.
#[derive(Clone)]
pub struct CaptureConfig {
    /// Output frame width in pixels.
    pub width: u32,
    /// Output frame height in pixels.
    pub height: u32,
    /// Target capture frame rate in FPS.
    pub fps: u32,
    /// Whether to include the mouse cursor in captured frames.
    pub show_cursor: bool,
    /// Wayland capture source; ignored on X11 and macOS.
    pub capture_source: CaptureSource,
    /// Optional xdg-desktop-portal restore token from a previous Wayland session.
    pub restore_token: Option<String>,
    /// Optional monotonic microsecond clock callback; when `None`, backends use hardware
    /// presentation timestamps (macOS) or deterministic frame-interval timestamps.
    pub clock: Option<TimestampClock>,
}

impl std::fmt::Debug for CaptureConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureConfig")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("show_cursor", &self.show_cursor)
            .field("capture_source", &self.capture_source)
            .field("restore_token", &self.restore_token.as_ref().map(|_| "..."))
            .field("clock", &self.clock.is_some())
            .finish()
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            fps: 30,
            show_cursor: true,
            capture_source: CaptureSource::Monitor,
            restore_token: None,
            clock: None,
        }
    }
}

impl CaptureConfig {
    /// Attaches a monotonic microsecond timestamp clock callback.
    #[must_use]
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Some(Arc::new(clock));
        self
    }
}

/// One captured screen frame: tightly-or-padded BGRA bytes plus geometry and capture timestamp.
pub struct Frame {
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Row stride in bytes (`>= width * 4`).
    pub bytes_per_row: u32,
    /// Pixel layout.
    pub format: PixelFormat,
    /// Raw pixel bytes (`data.len() == bytes_per_row * height`).
    pub data: Bytes,
    /// Monotonic capture timestamp in microseconds.
    pub capture_ts_micros: u64,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes_per_row", &self.bytes_per_row)
            .field("format", &self.format)
            .field("data_len", &self.data.len())
            .field("capture_ts_micros", &self.capture_ts_micros)
            .finish()
    }
}

/// Channel sink receiving captured video [`Frame`]s.
pub type FrameSink = Sender<Frame>;

/// Channel sink receiving captured desktop/system audio (mono 48 kHz `i16` PCM chunks).
pub type AudioSink = Sender<Vec<i16>>;

/// A running screen capture session. Dropping or calling [`CaptureSession::stop`] ends capture.
pub trait CaptureSession {
    /// Stops capture and releases underlying OS resources.
    fn stop(self: Box<Self>);

    /// Portal restore token issued for this session (Wayland only).
    fn restore_token(&self) -> Option<String> {
        None
    }
}

#[cfg(all(feature = "screen", target_os = "linux"))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SessionKind {
    X11,
    GnomeWayland,
    OtherWayland,
}

#[cfg(all(feature = "screen", target_os = "linux"))]
fn session_kind() -> SessionKind {
    if std::env::var_os("RTCI_CAPTURE_FORCE_X11").is_some_and(|v| v == "1")
        || std::env::var_os("RMD_FORCE_X11").is_some_and(|v| v == "1")
    {
        return SessionKind::X11;
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return SessionKind::X11;
    }
    let override_val = std::env::var("RTCI_CAPTURE_WAYLAND_BACKEND")
        .or_else(|_| std::env::var("RMD_WAYLAND_BACKEND"))
        .ok();
    match override_val.as_deref() {
        Some("portal") => return SessionKind::OtherWayland,
        Some("mutter") => return SessionKind::GnomeWayland,
        _ => {}
    }
    let is_gnome = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .any(|d| d.eq_ignore_ascii_case("GNOME"));
    if is_gnome {
        SessionKind::GnomeWayland
    } else {
        SessionKind::OtherWayland
    }
}

/// Returns the captured output's placement within the desktop bounding box, if available
/// (currently GNOME/mutter Wayland via `DisplayConfig.GetCurrentState`).
#[must_use]
pub fn primary_monitor_rect() -> Option<MonitorRect> {
    #[cfg(all(feature = "screen", target_os = "linux"))]
    {
        if session_kind() == SessionKind::GnomeWayland {
            return mutter::primary_monitor_rect_blocking();
        }
        None
    }
    #[cfg(not(all(feature = "screen", target_os = "linux")))]
    {
        None
    }
}

/// Enumerates capturable OS displays (requires the `screen` feature).
///
/// # Errors
///
/// Returns [`CaptureError::Unsupported`] when `screen` is disabled or on unsupported platforms.
pub fn list_displays() -> anyhow::Result<Vec<DisplayInfo>> {
    #[cfg(all(feature = "screen", target_os = "macos"))]
    {
        mac::list_displays()
    }
    #[cfg(all(feature = "screen", target_os = "linux"))]
    {
        match session_kind() {
            SessionKind::X11 => linux::list_displays(),
            SessionKind::GnomeWayland => mutter::list_displays(),
            SessionKind::OtherWayland => wayland::list_displays(),
        }
    }
    #[cfg(not(all(feature = "screen", any(target_os = "macos", target_os = "linux"))))]
    {
        Err(CaptureError::Unsupported.into())
    }
}

/// Starts capturing `display_index` per `config`, delivering BGRA [`Frame`]s to `sink`.
///
/// # Errors
///
/// Returns [`CaptureError::Unsupported`] when `screen` is disabled or on unsupported platforms.
pub fn start_capture(
    config: CaptureConfig,
    display_index: usize,
    sink: FrameSink,
) -> anyhow::Result<Box<dyn CaptureSession>> {
    #[cfg(all(feature = "screen", target_os = "macos"))]
    {
        mac::start_capture(config, display_index, sink)
    }
    #[cfg(all(feature = "screen", target_os = "linux"))]
    {
        match session_kind() {
            SessionKind::X11 => linux::start_capture(config, display_index, sink),
            SessionKind::GnomeWayland => {
                if mutter::screencast_available() {
                    mutter::start_capture(config, display_index, sink)
                } else {
                    log::warn!(
                        "org.gnome.Mutter.ScreenCast unavailable; falling back to \
                         xdg-desktop-portal capture"
                    );
                    wayland::start_capture(config, display_index, sink)
                }
            }
            SessionKind::OtherWayland => wayland::start_capture(config, display_index, sink),
        }
    }
    #[cfg(not(all(feature = "screen", any(target_os = "macos", target_os = "linux"))))]
    {
        let _ = (config, display_index, sink);
        Err(CaptureError::Unsupported.into())
    }
}

/// Starts capturing desktop/system audio (mono 48 kHz `i16` PCM) to `sink`.
///
/// On macOS uses ScreenCaptureKit system audio; other platforms return
/// [`CaptureError::Unsupported`].
///
/// # Errors
///
/// Returns [`CaptureError::Unsupported`] on platforms without system-audio capture or when the
/// `screen` feature is disabled.
pub fn start_audio_capture(
    display_index: usize,
    sink: AudioSink,
) -> anyhow::Result<Box<dyn CaptureSession>> {
    #[cfg(all(feature = "screen", target_os = "macos"))]
    {
        mac::start_audio_capture(display_index, sink)
    }
    #[cfg(not(all(feature = "screen", target_os = "macos")))]
    {
        let _ = (display_index, sink);
        Err(CaptureError::Unsupported.into())
    }
}

/// Deterministic headless BGRA screen capture session (feature `synthetic`), generating
/// animated color-gradient frames into a [`FrameSink`] without any OS display server.
#[cfg(feature = "synthetic")]
pub struct SyntheticScreen {
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

#[cfg(feature = "synthetic")]
impl SyntheticScreen {
    /// Spawns a background thread delivering animated BGRA [`Frame`]s at `config.fps` into
    /// `sink` until stopped or `sink` closes.
    #[must_use]
    pub fn start(config: CaptureConfig, sink: FrameSink) -> Box<dyn CaptureSession> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop_flag);
        let worker = std::thread::Builder::new()
            .name("rtci-synthetic-screen".into())
            .spawn(move || {
                let w = config.width.max(2);
                let h = config.height.max(2);
                let fps = config.fps.max(1);
                let interval = Duration::from_micros(1_000_000 / u64::from(fps));
                let bpr = w * 4;
                let mut frame_idx: u64 = 0;
                while !flag.load(Ordering::Relaxed) {
                    let mut buf = vec![0u8; (bpr * h) as usize];
                    let shift = (frame_idx * 4) as u8;
                    for y in 0..h {
                        let row = (y * bpr) as usize;
                        for x in 0..w {
                            let off = row + (x * 4) as usize;
                            buf[off] = (x as u8).wrapping_add(shift); // B
                            buf[off + 1] = (y as u8).wrapping_add(shift); // G
                            buf[off + 2] = 0x80; // R
                            buf[off + 3] = 0xFF; // A
                        }
                    }
                    let ts = config
                        .clock
                        .as_ref()
                        .map_or_else(|| frame_idx * 1_000_000 / u64::from(fps), |clk| clk());
                    let frame = Frame {
                        width: w,
                        height: h,
                        bytes_per_row: bpr,
                        format: PixelFormat::Bgra,
                        data: Bytes::from(buf),
                        capture_ts_micros: ts,
                    };
                    if sink.send(frame).is_err() {
                        break;
                    }
                    frame_idx += 1;
                    std::thread::sleep(interval);
                }
            })
            .ok();
        Box::new(Self { stop_flag, worker })
    }
}

#[cfg(feature = "synthetic")]
impl CaptureSession for SyntheticScreen {
    fn stop(mut self: Box<Self>) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "synthetic")]
impl Drop for SyntheticScreen {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

#[cfg(all(test, feature = "synthetic"))]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn synthetic_screen_delivers_bgra_frames_and_stops_cleanly() {
        let (tx, rx) = mpsc::channel();
        let cfg = CaptureConfig {
            width: 32,
            height: 16,
            fps: 120,
            ..Default::default()
        };
        let session = SyntheticScreen::start(cfg, tx);
        let f0 = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let f1 = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(f0.width, 32);
        assert_eq!(f0.height, 16);
        assert_eq!(f0.bytes_per_row, 32 * 4);
        assert_eq!(f0.data.len(), 32 * 16 * 4);
        assert!(f1.capture_ts_micros > f0.capture_ts_micros);
        session.stop();
    }
}
