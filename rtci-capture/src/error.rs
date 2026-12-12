//! Error types for video, camera, and screen capture.

/// What can go wrong with video frames, pixel conversion, cameras, and capture devices.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MediaError {
    /// A capture or playback device failed or went away.
    #[error("device: {0}")]
    Device(String),
    /// No device of the kind asked for (or not the one asked for).
    #[error("no such device")]
    NoDevice,
    /// The operating system refused access to the device (camera or screen recording permission).
    #[error("access to the device was refused")]
    PermissionDenied,
    /// A frame's size or pixel format is not what the operation takes.
    #[error("format: {0}")]
    Format(String),
}

/// Errors from screen capture setup.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    /// Screen capture is not supported on this platform or the `screen` feature is disabled.
    #[error("screen capture is not supported on this platform or feature configuration")]
    Unsupported,
    /// Requested display index is out of range.
    #[error("no display at index {0}")]
    NoSuchDisplay(usize),
    /// Platform backend returned an error.
    #[error("capture backend error: {0}")]
    Backend(String),
}
