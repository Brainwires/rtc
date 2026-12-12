//! Typed errors for media container readers/writers, RTP sample building, frame packetization,
//! and audio buffers.

use std::io;
use thiserror::Error;

/// Convenience result alias for `rtci-media` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by `rtci-media` readers, writers, packetizers, and audio buffer conversions.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying RTP packetization or codec error.
    #[error("RTP error: {0}")]
    Rtp(#[from] rtp::Error),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// The byte slice was too short to hold the expected number of bytes or samples.
    #[error("Unexpected end of buffer: (expected: {expected}, actual: {actual})")]
    UnexpectedEndOfBuffer {
        /// Bytes required.
        expected: usize,
        /// Bytes available.
        actual: usize,
    },
    /// Unexpected end of input stream.
    #[error("unexpected EOF")]
    ErrIoEOF,
    /// Buffer is full.
    #[error("buffer full")]
    ErrBufferFull,
    /// Packet exceeds the configured maximum size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// IVF header signature mismatch (expected `DKIF`).
    #[error("IVF signature mismatch")]
    ErrSignatureMismatch,
    /// Unsupported IVF format version.
    #[error("unknown IVF version")]
    ErrUnknownIVFVersion,
    /// Input data is not a valid H.264 Annex B stream.
    #[error("data is not an H.264 stream")]
    ErrDataIsNotH264Stream,
    /// Input data is not a valid H.265 Annex B stream.
    #[error("data is not an H.265 stream")]
    ErrDataIsNotH265Stream,
    /// Ogg page header signature mismatch (expected `OggS`).
    #[error("Ogg bad ID page signature")]
    ErrBadIDPageSignature,
    /// Ogg ID page header type is invalid.
    #[error("Ogg bad ID page type")]
    ErrBadIDPageType,
    /// Ogg ID page payload length is invalid.
    #[error("Ogg bad ID page length")]
    ErrBadIDPageLength,
    /// Ogg ID page payload signature mismatch (expected `OpusHead`).
    #[error("Ogg bad ID page payload signature")]
    ErrBadIDPagePayloadSignature,
    /// Ogg OpusTags page signature mismatch.
    #[error("Ogg bad OpusTags signature")]
    ErrBadOpusTagsSignature,
    /// Ogg page CRC checksum mismatch.
    #[error("Ogg checksum mismatch")]
    ErrChecksumMismatch,
    /// Unsupported Opus channel mapping family.
    #[error("unsupported Opus channel mapping family")]
    ErrUnsupportedChannelMappingFamily,
    /// Configured scalability mode is not supported by the selected video codec.
    #[error("{codec} cannot carry scalability mode {mode}")]
    UnsupportedScalabilityMode {
        /// Video codec name.
        codec: String,
        /// Requested scalability mode.
        mode: String,
    },
    /// Layered video stream requires `FrameInfo::layer` to be set.
    #[error("a frame of a {mode} stream needs its layer (FrameInfo::layer)")]
    MissingFrameLayer {
        /// Configured scalability mode.
        mode: String,
    },
    /// Configured MTU leaves no room for an RTP payload after headers/extensions.
    #[error("an MTU of {mtu} leaves no room for a payload")]
    MtuTooSmall {
        /// Configured MTU in bytes.
        mtu: usize,
    },
    /// Attempted to configure Dependency Descriptor decode targets on a stream that does not write one.
    #[error("this stream writes no Dependency Descriptor")]
    DependencyDescriptorNotEnabled,
}
