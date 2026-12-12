//! Typed errors for WebRTC data channels and DCEP message encoding/decoding.

use shared::marshal::MarshalError;
use thiserror::Error;

/// Convenience result alias for `rtci-datachannel` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by DCEP codecs and WebRTC data channel state machines.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Underlying SCTP association or stream error.
    #[error("SCTP error: {0}")]
    Sctp(#[from] sctp::Error),
    /// Marshaling wrote a different byte count than predicted by `marshal_size`.
    #[error(transparent)]
    Marshal(#[from] MarshalError),
    /// Input or output buffer ended before all required bytes could be read or written.
    #[error("unexpected end of buffer: expected {expected} bytes, got {actual}")]
    UnexpectedEndOfBuffer {
        /// Minimum number of bytes required.
        expected: usize,
        /// Actual number of bytes available.
        actual: usize,
    },
    /// Received an unsupported or unexpected SCTP payload protocol identifier.
    #[error("invalid payload protocol identifier: {0}")]
    InvalidPayloadProtocolIdentifier(u8),
    /// Received an unknown or disallowed DCEP message type.
    #[error("invalid message type: {0}")]
    InvalidMessageType(u8),
    /// Received an unknown DCEP channel type byte.
    #[error("invalid channel type: {0}")]
    InvalidChannelType(u8),
    /// Referenced SCTP association does not exist.
    #[error("association does not exist")]
    ErrAssociationNotExisted,
    /// Referenced SCTP stream does not exist.
    #[error("stream does not exist")]
    ErrStreamNotExisted,
    /// Attempted to open a stream that is already open.
    #[error("stream already exists")]
    ErrStreamAlreadyExist,
    /// DCEP `label` exceeds the 65,535-byte RFC 8832 wire limit.
    #[error("label exceeds maximum length of 65535 bytes")]
    ErrLabelTooLarge,
    /// DCEP `protocol` exceeds the 65,535-byte RFC 8832 wire limit.
    #[error("protocol exceeds maximum length of 65535 bytes")]
    ErrProtocolTooLarge,
    /// DCEP label or protocol bytes are not valid UTF-8.
    #[error("invalid UTF-8 in DCEP field: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}
