//! Typed errors for mDNS message parsing, packing, and protocol operations.

use thiserror::Error;

/// Convenience result alias for `rtci-mdns` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by mDNS message encoding/decoding and protocol state machine operations.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Insufficient data for base length type.
    #[error("mDNS: insufficient data for base length type")]
    ErrBaseLen,
    /// Insufficient data for calculated length type.
    #[error("mDNS: insufficient data for calculated length type")]
    ErrCalcLen,
    /// Compressed name in SRV resource data.
    #[error("mDNS: compressed name in SRV resource data")]
    ErrCompressedSrv,
    /// Connection has already been closed.
    #[error("mDNS: connection closed")]
    ErrConnectionClosed,
    /// Empty builder message.
    #[error("mDNS: empty builder msg")]
    ErrEmptyBuilderMsg,
    /// Invalid DNS compression pointer.
    #[error("mDNS: invalid pointer")]
    ErrInvalidPtr,
    /// Nil resource body.
    #[error("mDNS: nil resource body")]
    ErrNilResourceBody,
    /// Name is not in canonical format (must end with a trailing `.`).
    #[error("mDNS: name is not in canonical format (it must end with a .)")]
    ErrNonCanonicalName,
    /// Parsing/packing of this section has not started yet.
    #[error("mDNS: parsing/packing of this type isn't available yet")]
    ErrNotStarted,
    /// Resource length exceeds the maximum allowed.
    #[error("mDNS: resource length too long")]
    ErrResTooLong,
    /// Segment prefix bits are reserved.
    #[error("mDNS: segment prefix is reserved")]
    ErrReserved,
    /// Insufficient data for resource body length.
    #[error("mDNS: insufficient data for resource body length")]
    ErrResourceLen,
    /// Parsing/packing of this section has already completed.
    #[error("mDNS: parsing/packing of this section has completed")]
    ErrSectionDone,
    /// Parsing/packing is currently at the header section.
    #[error("mDNS: parsing/packing of this section is header")]
    ErrSectionHeader,
    /// DNS label segment length exceeds 63 bytes.
    #[error("mDNS: segment length too long")]
    ErrSegTooLong,
    /// Character string exceeds maximum length (255 bytes).
    #[error("mDNS: character string exceeds maximum length (255)")]
    ErrStringTooLong,
    /// Too many Additional records to pack (>65535).
    #[error("mDNS: too many Additionals to pack (>65535)")]
    ErrTooManyAdditionals,
    /// Too many Answer records to pack (>65535).
    #[error("mDNS: too many Answers to pack (>65535)")]
    ErrTooManyAnswers,
    /// Too many Authority records to pack (>65535).
    #[error("mDNS: too many Authorities to pack (>65535)")]
    ErrTooManyAuthorities,
    /// Too many DNS compression pointers followed (>10).
    #[error("mDNS: too many pointers (>10)")]
    ErrTooManyPtr,
    /// Too many Question records to pack (>65535).
    #[error("mDNS: too many Questions to pack (>65535)")]
    ErrTooManyQuestions,
    /// Zero-length label segment.
    #[error("mDNS: zero length segment")]
    ErrZeroSegLen,
    /// Invalid UTF-8 in DNS character string.
    #[error("mDNS: invalid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ErrConnectionClosed => shared::error::Error::ErrConnectionClosed,
            Error::Utf8(e) => shared::error::Error::Utf8(e),
            other => shared::error::Error::Mdns(shared::error::StdError(Box::new(other))),
        }
    }
}
