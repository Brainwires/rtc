#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

//! Pure-Rust sans-I/O RTSP, RTMP, and SRT/MPEG-TS ingest bridge for WebRTC RTP.
//!
//! `rtci-ingest` converts broadcast and IP-camera ingest protocols directly into
//! [`rtp::packet::Packet`] instances without transcoding:
//!
//! - [`h264`] — RFC 6184 H.264 RTP packetizer (Annex-B and AVCC, Single NALU + FU-A,
//!   SPS/PPS caching and injection before IDR keyframes).
//! - [`rtsp`] — Sans-I/O RTSP 1.0 client (RFC 2326) with TCP interleaved `$` RTP/RTCP demuxing.
//! - [`rtmp`] — Sans-I/O RTMP 1.0 ingest server with C0/C1/C2 handshake, chunk stream demuxing,
//!   AMF0 command handling, and FLV/Enhanced-RTMP media demuxing.
//! - [`mpegts`] — Sans-I/O 188-byte MPEG-TS PAT/PMT/PES demuxer with 33-bit 90 kHz PTS/DTS
//!   extraction.
//! - [`srt`] — Sans-I/O SRT ingest receiver with Induction/Conclusion handshake, `SRT_CMD_SID`
//!   stream ID extraction, ordered delivery, and integrated MPEG-TS demuxing.

pub mod error;
pub mod h264;
pub mod mpegts;
pub mod rtmp;
pub mod rtsp;
pub mod srt;

pub use error::{IngestError, Result};

/// Media codec identified on an ingested track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IngestCodec {
    /// ITU-T H.264 / AVC video (RFC 6184).
    H264,
    /// ITU-T H.265 / HEVC video (RFC 7798).
    H265,
    /// VP8 video (RFC 7741).
    Vp8,
    /// VP9 video (draft-ietf-payload-vp9).
    Vp9,
    /// AV1 video (RTP Payload Format for AV1).
    Av1,
    /// Opus audio (RFC 7587).
    Opus,
    /// MPEG-4 AAC audio (RFC 3640).
    Aac,
}

impl IngestCodec {
    /// Returns the conventional RTP clock rate in Hz for this codec.
    pub const fn default_clock_rate(self) -> u32 {
        match self {
            Self::H264 | Self::H265 | Self::Vp8 | Self::Vp9 | Self::Av1 => 90_000,
            Self::Opus | Self::Aac => 48_000,
        }
    }

    /// Returns a conventional dynamic RTP payload type for this codec.
    pub const fn default_payload_type(self) -> u8 {
        match self {
            Self::H264 => 96,
            Self::H265 => 98,
            Self::Vp8 => 97,
            Self::Vp9 => 99,
            Self::Av1 => 100,
            Self::Opus => 111,
            Self::Aac => 102,
        }
    }

    /// Returns the MIME type string (e.g. `"video/H264"`, `"audio/opus"`).
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::H264 => "video/H264",
            Self::H265 => "video/H265",
            Self::Vp8 => "video/VP8",
            Self::Vp9 => "video/VP9",
            Self::Av1 => "video/AV1",
            Self::Opus => "audio/opus",
            Self::Aac => "audio/mpeg4-generic",
        }
    }

    /// Returns `true` for video codecs.
    pub const fn is_video(self) -> bool {
        matches!(
            self,
            Self::H264 | Self::H265 | Self::Vp8 | Self::Vp9 | Self::Av1
        )
    }

    /// Returns `true` for audio codecs.
    pub const fn is_audio(self) -> bool {
        matches!(self, Self::Opus | Self::Aac)
    }

    /// Maps an SDP `a=rtpmap` encoding name (case-insensitive) to an [`IngestCodec`].
    pub fn from_sdp_name(name: &str) -> Option<Self> {
        let upper = name.trim().to_ascii_uppercase();
        match upper.as_str() {
            "H264" | "AVC" => Some(Self::H264),
            "H265" | "HEVC" => Some(Self::H265),
            "VP8" => Some(Self::Vp8),
            "VP9" => Some(Self::Vp9),
            "AV1" | "AV1X" => Some(Self::Av1),
            "OPUS" => Some(Self::Opus),
            "MPEG4-GENERIC" | "MP4A-LATM" | "AAC" => Some(Self::Aac),
            _ => None,
        }
    }
}

/// Metadata describing an audio or video track discovered during ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestTrack {
    /// Zero-based track identifier within the ingest session.
    pub track_id: u8,
    /// Codec carried by this track.
    pub codec: IngestCodec,
    /// RTP timestamp clock rate in Hz (e.g. `90_000` for video, `48_000` for Opus).
    pub clock_rate: u32,
    /// RTP payload type used on emitted packets.
    pub payload_type: u8,
    /// Synchronization source identifier (SSRC) for emitted RTP packets.
    pub ssrc: u32,
    /// Optional SDP `a=fmtp` parameter string (e.g. `profile-level-id` / `sprop-parameter-sets`).
    pub fmtp: Option<String>,
}

/// Events produced by any `rtci-ingest` protocol engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestEvent {
    /// A new media track was discovered in the incoming stream.
    TrackDiscovered(IngestTrack),
    /// A ready-to-forward WebRTC RTP packet for a discovered track.
    RtpPacket {
        /// Identifier of the track this packet belongs to.
        track_id: u8,
        /// The RTP packet.
        packet: rtp::packet::Packet,
    },
    /// A publisher announced an application and stream key (RTMP `publish` or SRT Stream ID).
    StreamPublished {
        /// Application or namespace name.
        app: String,
        /// Stream key or resource identifier.
        stream_key: String,
    },
    /// The ingest session closed cleanly.
    Closed,
}
