#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

//! Server-side A/V synchronized WebM/Matroska and fMP4 muxed recorder with
//! keyframe-aligned segmentation for WebRTC.
//!
//! # Architecture
//!
//! * [`sync`] — [`RtpClock`] and [`TimelineSync`] map independent 90 kHz video and 48 kHz
//!   audio 32-bit RTP timestamps (with proper `u32::MAX -> 0` wraparound and late-joining
//!   track alignment) onto a unified monotonic recording timeline.
//! * [`ebml`] — Pure-Rust EBML VINT encoder/decoder supporting element IDs, minimal and
//!   fixed-width patchable sizes, and streaming unknown-size markers.
//! * [`webm`] — Spec-compliant [`WebmMuxer`] supporting VP8, VP9, AV1, H.264, H.265 video
//!   and Opus audio (with standard RFC 7845 19-byte `OpusHead` `CodecPrivate`), rotating
//!   `Cluster` elements automatically on video keyframes or `i16::MAX` timestamp boundaries.
//! * [`fmp4`] — Spec-compliant [`Fmp4Muxer`] producing CMAF/ISO BMFF initialization
//!   segments (`ftyp` + `moov`) and per-GOP media fragments (`moof` + `mdat`) for H.264,
//!   H.265, AV1, VP9, and Opus.
//! * [`recorder`] — [`Recorder`] combines timeline sync, muxing, and keyframe-aligned
//!   duration/size segmentation to emit self-contained [`RecordedSegment`] buffers ready
//!   for local disk ([`FileSegmentSink`]) or object-store upload.
//!
//! # Example
//!
//! ```
//! use rtci_record::{
//!     AudioTrackConfig, ContainerFormat, Recorder, RecorderConfig, SegmentPolicy, VideoCodec,
//!     VideoTrackConfig,
//! };
//!
//! let config = RecorderConfig::new(
//!     ContainerFormat::Webm,
//!     Some(VideoTrackConfig::new(VideoCodec::Vp9, 1280, 720)),
//!     Some(AudioTrackConfig::opus(48_000, 2)),
//! )
//! .with_segment_policy(
//!     SegmentPolicy::default()
//!         .with_max_duration_ms(4_000)
//!         .with_align_to_keyframe(true),
//! );
//!
//! let mut recorder = Recorder::new(config).unwrap();
//! recorder.push_video_rtp(90_000, true, b"vp9-keyframe").unwrap();
//! recorder.push_audio_rtp(48_000, b"opus-frame").unwrap();
//! let segment = recorder.finish().unwrap().expect("final segment");
//! assert_eq!(&segment.data[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);
//! ```

pub mod ebml;
pub mod error;
pub mod fmp4;
#[cfg(test)]
mod lean_oracle_test;
pub mod recorder;
pub mod sync;
pub mod webm;

pub use error::{RecordError, Result};
pub use fmp4::{Fmp4Config, Fmp4Muxer};
pub use recorder::{
    ContainerFormat, FileSegmentSink, RecordedSegment, Recorder, RecorderConfig, SegmentPolicy,
};
pub use sync::{
    AUDIO_RTP_CLOCK_RATE, RtpClock, SyncedTimestamp, TimelineSync, VIDEO_RTP_CLOCK_RATE,
};
pub use webm::{WebmConfig, WebmMuxer};

/// Supported video codecs for server-side recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    /// VP8 video (supported in WebM/Matroska).
    Vp8,
    /// VP9 video (supported in WebM/Matroska and fMP4).
    Vp9,
    /// AV1 video (supported in WebM/Matroska and fMP4).
    Av1,
    /// H.264 / AVC video (supported in WebM/Matroska and fMP4).
    H264,
    /// H.265 / HEVC video (supported in WebM/Matroska and fMP4).
    H265,
}

/// Supported audio codecs for server-side recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AudioCodec {
    /// Opus audio (RFC 6716 / RFC 7845, supported in WebM/Matroska and fMP4).
    Opus,
}

/// Configuration describing a recorded video track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoTrackConfig {
    /// Video codec carried by this track.
    pub codec: VideoCodec,
    /// Encoded frame width in pixels.
    pub width: u32,
    /// Encoded frame height in pixels.
    pub height: u32,
    /// RTP clock rate in Hz (defaults to `90_000`).
    pub clock_rate: u32,
    /// Optional codec-specific initialization payload (`avcC`, `hvcC`, `av1C`, `vpcC`,
    /// or Matroska `CodecPrivate`).
    pub codec_private: Vec<u8>,
}

impl VideoTrackConfig {
    /// Creates a new video track configuration with the standard 90 kHz RTP clock rate.
    #[must_use]
    pub fn new(codec: VideoCodec, width: u32, height: u32) -> Self {
        Self {
            codec,
            width,
            height,
            clock_rate: VIDEO_RTP_CLOCK_RATE,
            codec_private: Vec::new(),
        }
    }

    /// Sets the RTP clock rate in Hz.
    #[must_use]
    pub fn with_clock_rate(mut self, clock_rate: u32) -> Self {
        self.clock_rate = clock_rate;
        self
    }

    /// Sets the codec-specific initialization bytes (`CodecPrivate` / `avcC` / `hvcC` / `av1C` / `vpcC`).
    #[must_use]
    pub fn with_codec_private(mut self, codec_private: Vec<u8>) -> Self {
        self.codec_private = codec_private;
        self
    }
}

/// Configuration describing a recorded audio track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioTrackConfig {
    /// Audio codec carried by this track.
    pub codec: AudioCodec,
    /// Audio sampling rate in Hz (typically `48_000` for Opus).
    pub sample_rate: u32,
    /// Number of output audio channels (`1` = mono, `2` = stereo).
    pub channels: u16,
    /// RTP clock rate in Hz (typically `48_000` for Opus).
    pub clock_rate: u32,
    /// Opus encoder pre-skip sample count at 48 kHz (RFC 7845, defaults to `312`).
    pub pre_skip: u16,
    /// Opus output gain in Q7.8 dB (RFC 7845, defaults to `0`).
    pub output_gain: i16,
}

impl AudioTrackConfig {
    /// Default Opus pre-skip in 48 kHz samples (6.5 ms).
    pub const DEFAULT_OPUS_PRE_SKIP: u16 = 312;

    /// Creates a new Opus audio track configuration with a 48 kHz RTP clock.
    #[must_use]
    pub fn opus(sample_rate: u32, channels: u16) -> Self {
        Self {
            codec: AudioCodec::Opus,
            sample_rate,
            channels,
            clock_rate: AUDIO_RTP_CLOCK_RATE,
            pre_skip: Self::DEFAULT_OPUS_PRE_SKIP,
            output_gain: 0,
        }
    }

    /// Sets the RTP clock rate in Hz.
    #[must_use]
    pub fn with_clock_rate(mut self, clock_rate: u32) -> Self {
        self.clock_rate = clock_rate;
        self
    }

    /// Sets the Opus pre-skip value in 48 kHz samples.
    #[must_use]
    pub fn with_pre_skip(mut self, pre_skip: u16) -> Self {
        self.pre_skip = pre_skip;
        self
    }

    /// Sets the Opus output gain in Q7.8 dB.
    #[must_use]
    pub fn with_output_gain(mut self, output_gain: i16) -> Self {
        self.output_gain = output_gain;
        self
    }
}
