//! Typed errors for `rtci-ingest`.

use thiserror::Error;

/// Errors returned by `rtci-ingest` parsers, packetizers, and protocol state machines.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum IngestError {
    /// Input buffer ended before the expected number of bytes were available.
    #[error("buffer too short: expected at least {expected} bytes, got {actual}")]
    BufferTooShort {
        /// Minimum number of bytes required.
        expected: usize,
        /// Actual number of bytes available.
        actual: usize,
    },

    /// Operation is invalid in the current protocol state.
    #[error("invalid protocol state: expected {expected}, actual {actual}")]
    InvalidState {
        /// Human-readable description of the expected state.
        expected: &'static str,
        /// Human-readable description of the current state.
        actual: &'static str,
    },

    /// Failed to marshal or unmarshal an RTP packet.
    #[error("RTP packet error: {0}")]
    RtpMarshal(#[from] rtp::Error),

    /// Failed to parse an SDP session description.
    #[error("SDP parse error: {0}")]
    SdpParse(#[from] sdp::Error),

    /// Protocol text contained invalid UTF-8.
    #[error("invalid UTF-8 in protocol text: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    /// A supplied ingest URL could not be validated.
    #[error("invalid ingest URL `{url}`: {reason}")]
    InvalidUrl {
        /// The malformed URL string.
        url: String,
        /// Why the URL was rejected.
        reason: &'static str,
    },

    /// An RTSP response was syntactically invalid.
    #[error("malformed RTSP response: {reason}")]
    RtspMalformedResponse {
        /// Description of the syntax error.
        reason: &'static str,
    },

    /// The RTSP server returned a non-success status code.
    #[error("RTSP error status {status_code}: {reason}")]
    RtspErrorStatus {
        /// Numeric RTSP status code (e.g. 401, 404, 500).
        status_code: u16,
        /// Reason phrase returned by the server.
        reason: String,
    },

    /// A required RTSP response header was absent.
    #[error("missing required RTSP header `{header}`")]
    RtspMissingHeader {
        /// Name of the missing header.
        header: &'static str,
    },

    /// An RTSP header value could not be parsed.
    #[error("invalid RTSP `{header}` header value `{value}`")]
    RtspHeaderParse {
        /// Name of the header.
        header: &'static str,
        /// Raw header value that failed to parse.
        value: String,
    },

    /// RTSP `DESCRIBE` SDP contained no supported audio or video tracks.
    #[error("RTSP SDP contained no supported media tracks")]
    RtspNoSupportedTracks,

    /// An RFC 2326 interleaved frame exceeded the configured maximum length.
    #[error("RTSP interleaved frame length {length} exceeds maximum {max}")]
    RtspInterleavedFrameTooLarge {
        /// Declared length of the interleaved frame.
        length: usize,
        /// Maximum allowed interleaved frame length.
        max: usize,
    },

    /// RTMP client requested an unsupported protocol version in C0.
    #[error("unsupported RTMP version {version} (expected 3)")]
    RtmpUnsupportedVersion {
        /// Version byte sent in C0.
        version: u8,
    },

    /// RTMP handshake payload did not meet protocol requirements.
    #[error("invalid RTMP handshake payload")]
    RtmpHandshakeMismatch,

    /// An RTMP chunk header or stream reference was malformed.
    #[error("malformed RTMP chunk: {reason}")]
    RtmpMalformedChunk {
        /// Description of the framing error.
        reason: &'static str,
    },

    /// Peer requested an out-of-range RTMP chunk size.
    #[error("RTMP chunk size {size} is out of valid range")]
    RtmpChunkSizeOutOfRange {
        /// The invalid chunk size value.
        size: u32,
    },

    /// AMF0 data could not be decoded.
    #[error("AMF0 decode error: {reason}")]
    RtmpAmfDecode {
        /// Description of the AMF0 error.
        reason: &'static str,
    },

    /// An FLV audio or video tag payload inside RTMP was malformed.
    #[error("malformed FLV tag: {reason}")]
    RtmpMalformedFlvTag {
        /// Description of the FLV tag error.
        reason: &'static str,
    },

    /// An FLV video or audio tag used an unsupported codec identifier or FourCC.
    #[error("unsupported FLV/RTMP codec identifier 0x{codec_id:08X}")]
    RtmpUnsupportedCodec {
        /// Numeric FLV codec ID or 32-bit Enhanced-RTMP FourCC.
        codec_id: u32,
    },

    /// An SRT datagram or handshake extension was malformed.
    #[error("malformed SRT packet: {reason}")]
    SrtMalformedPacket {
        /// Description of the SRT framing error.
        reason: &'static str,
    },

    /// An SRT handshake used an unsupported protocol version.
    #[error("unsupported SRT handshake version {version}")]
    SrtUnsupportedVersion {
        /// Handshake version field.
        version: u32,
    },

    /// An SRT handshake failed validation (e.g. cookie mismatch or invalid type).
    #[error("SRT handshake rejected: {reason}")]
    SrtHandshakeRejected {
        /// Why the handshake was rejected.
        reason: &'static str,
    },

    /// MPEG-TS stream did not begin with the `0x47` sync byte.
    #[error("MPEG-TS sync byte mismatch: expected 0x47, got 0x{byte:02X}")]
    MpegTsSyncLost {
        /// First byte encountered where `0x47` was expected.
        byte: u8,
    },

    /// An MPEG-TS packet, PSI section, or PES header was malformed.
    #[error("malformed MPEG-TS packet: {reason}")]
    MpegTsMalformedPacket {
        /// Description of the MPEG-TS structure error.
        reason: &'static str,
    },

    /// H.264 NAL unit framing or AVCC decoder configuration was invalid.
    #[error("invalid H.264 NALU data: {reason}")]
    H264InvalidNalu {
        /// Description of the NALU/AVCC error.
        reason: &'static str,
    },

    /// Configured RTP MTU is too small to carry an RTP header and fragmented payload.
    #[error("RTP MTU {mtu} is below the minimum of {minimum} bytes")]
    MtuTooSmall {
        /// Requested MTU.
        mtu: usize,
        /// Minimum supported MTU.
        minimum: usize,
    },

    /// Incoming message or media frame exceeded internal safety bounds.
    #[error("frame or message size {size} exceeds limit {limit}")]
    FrameTooLarge {
        /// Observed size in bytes.
        size: usize,
        /// Configured upper bound in bytes.
        limit: usize,
    },
}

/// Convenience result alias using [`IngestError`].
pub type Result<T> = std::result::Result<T, IngestError>;
