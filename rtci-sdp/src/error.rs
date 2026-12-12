//! Typed errors for SDP parsing and serialization.

use std::io;
use std::num::ParseIntError;
use std::str::Utf8Error;
use thiserror::Error;

/// Convenience result alias for `rtci-sdp` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned while parsing, validating, or serializing SDP descriptions and attributes.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Input does not conform to SDP syntax (RFC 8866 / WebRTC attribute ABNF).
    #[error("SDP invalid syntax: {0}")]
    SdpInvalidSyntax(String),
    /// Input is syntactically well-formed but carries an out-of-range or invalid value.
    #[error("SDP invalid value: {0}")]
    SdpInvalidValue(String),
    /// Session description has an empty time description.
    #[error("SDP empty time description")]
    SdpEmptyTimeDescription,
    /// Failed to parse an `a=extmap` attribute.
    #[error("failed to parse extmap: {0}")]
    ParseExtMap(String),
    /// Requested payload type was not found in the session description.
    #[error("payload type not found")]
    PayloadTypeNotFound,
    /// Requested codec was not found in the session description.
    #[error("codec not found")]
    CodecNotFound,
    /// Failed to parse an integer field.
    #[error("failed to parse integer: {0}")]
    ParseInt(#[from] ParseIntError),
    /// Input bytes are not valid UTF-8.
    #[error("SDP is not valid UTF-8: {0}")]
    Utf8(#[from] Utf8Error),
    /// Underlying I/O error while reading an SDP stream.
    #[error("SDP I/O error: {0}")]
    Io(#[from] io::Error),
    /// Failed to parse a URL inside an SDP attribute.
    #[error("SDP URL parse error: {0}")]
    Url(#[from] url::ParseError),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::SdpInvalidSyntax(s) => shared::error::Error::SdpInvalidSyntax(s),
            Error::SdpInvalidValue(s) => shared::error::Error::SdpInvalidValue(s),
            Error::Utf8(e) => {
                shared::error::Error::SdpInvalidSyntax(format!("the description is not UTF-8: {e}"))
            }
            Error::ParseInt(e) => shared::error::Error::ParseInt(e),
            Error::Io(e) => shared::error::Error::Io(shared::error::IoError(e)),
            Error::Url(e) => shared::error::Error::Url(e),
            other => shared::error::Error::Sdp(shared::error::StdError(Box::new(other))),
        }
    }
}
