//! Core wire, buffer, framing, address, time, and I/O errors for `rtci-shared`.
//!
//! Protocol-specific errors live in their respective protocol crates (`rtci-rtp`, `rtci-rtcp`,
//! `rtci-sdp`, `rtci-stun`, `rtci-turn`, `rtci-ice`, `rtci-dtls`, `rtci-sctp`, `rtci-srtp`,
//! `rtci-datachannel`, `rtci-interceptor`, `rtci-media`, `rtci-mdns`, `rtci-sframe`, `rtci-crypto`)
//! and are aggregated at the top level in `rtci::Error`.

use std::io;
use std::net;
use std::num::ParseIntError;
use std::string::FromUtf8Error;
use std::time::SystemTimeError;
use thiserror::Error;

/// A type alias for `std::result::Result` with this crate's [`enum@Error`] type.
pub type Result<T> = std::result::Result<T, Error>;

/// Core errors returned by `rtci-shared` wire, buffer, framing, and utility primitives.
///
/// The enum is `#[non_exhaustive]`: new variants may be added in future
/// releases without a semver-breaking change.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Buffer is full.
    #[error("buffer: full")]
    ErrBufferFull,
    /// Buffer is too small for the requested operation.
    #[error("too short buffer")]
    ErrShortBuffer,
    /// Packet exceeds the maximum allowed size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// Marshalling wrote a different number of bytes than `MarshalSize::marshal_size` predicted.
    #[error("marshal_to wrote {written} bytes, expected {expected}")]
    MarshalSizeMismatch {
        /// Bytes written.
        written: usize,
        /// Bytes expected.
        expected: usize,
    },
    /// Failed to resolve or parse a network address.
    #[error("failed to parse address")]
    ErrAddressParseFailed,
    /// Failed to parse an IP address.
    #[error("parse ip: {0}")]
    ParseIp(#[from] net::AddrParseError),
    /// Failed to parse an integer.
    #[error("parse int: {0}")]
    ParseInt(#[from] ParseIntError),
    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// System clock / timestamp calculation error.
    #[error("system time error: {0}")]
    SystemTime(#[from] SystemTimeError),
    /// Stream framing or transport layer error.
    #[error("stream error: {0}")]
    Stream(#[from] crate::stream::StreamError),
    /// Invalid UTF-8 bytes.
    #[error("utf8: {0}")]
    Utf8(#[from] FromUtf8Error),
    /// URL parse error.
    #[error("url parse: {0}")]
    Url(#[from] url::ParseError),
}

#[cfg(feature = "marshal")]
impl From<crate::marshal::MarshalError> for Error {
    fn from(e: crate::marshal::MarshalError) -> Self {
        match e {
            crate::marshal::MarshalError::SizeMismatch { written, expected } => {
                Error::MarshalSizeMismatch { written, expected }
            }
        }
    }
}
