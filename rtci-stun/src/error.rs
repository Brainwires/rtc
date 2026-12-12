//! Typed errors for STUN message encoding, decoding, authentication, and client/server operations.

use crate::attributes::AttrType;
use crypto::CryptoError;
use std::io;
use std::net::SocketAddr;
use std::str::Utf8Error;
use std::string::FromUtf8Error;
use thiserror::Error;

/// Convenience result alias for `rtci-stun` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by STUN message codecs, authentication, long-term challenges, stream framing,
/// and client/agent state machines.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// STUN transaction agent has been closed.
    #[error("agent is closed")]
    ErrAgentClosed,
    /// Requested STUN attribute was not found in the message.
    #[error("attribute not found")]
    ErrAttributeNotFound,
    /// STUN attribute value length does not match the expected size.
    #[error("attribute size is invalid")]
    ErrAttributeSizeInvalid,
    /// STUN attribute value exceeds its RFC maximum size.
    #[error("attribute size overflow")]
    ErrAttributeSizeOverflow,
    /// `UNKNOWN-ATTRIBUTES` value length is not a multiple of 2 bytes.
    #[error("bad UNKNOWN-ATTRIBUTES size")]
    ErrBadUnknownAttrsSize,
    /// STUN client has been closed.
    #[error("client is closed")]
    ErrClientClosed,
    /// `FINGERPRINT` appeared before `MESSAGE-INTEGRITY` (RFC 8489 §14.7).
    #[error("FINGERPRINT before MESSAGE-INTEGRITY attribute")]
    ErrFingerprintBeforeIntegrity,
    /// `FINGERPRINT` CRC-32 check failed.
    #[error("fingerprint check failed")]
    ErrFingerprintMismatch,
    /// Invalid STUN URI hostname.
    #[error("invalid hostname")]
    ErrHost,
    /// `MESSAGE-INTEGRITY` / `MESSAGE-INTEGRITY-SHA256` HMAC check failed.
    #[error("integrity check failed")]
    ErrIntegrityMismatch,
    /// Invalid STUN URI.
    #[error("invalid url")]
    ErrInvalidUrl,
    /// No default reason phrase exists for the given STUN error code.
    #[error("no default reason for ErrorCode")]
    ErrNoDefaultReason,
    /// Packet exceeds the maximum allowed size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// Unknown STUN URI scheme.
    #[error("unknown scheme type")]
    ErrSchemeType,
    /// A transaction with the same transaction ID already exists.
    #[error("transaction exists with same id")]
    ErrTransactionExists,
    /// No transaction exists for the given transaction ID.
    #[error("transaction not exists")]
    ErrTransactionNotExists,
    /// Unexpected STUN message class.
    #[error("unexpected class")]
    ErrUnexpectedClass,
    /// Unexpected end of buffer while reading a STUN value.
    #[error("unexpected EOF")]
    ErrUnexpectedEof,
    /// Unexpected end of buffer while reading the 20-byte STUN header.
    #[error("unexpected EOF: not enough bytes to read header")]
    ErrUnexpectedHeaderEof,

    // Long-term credential challenge errors (absorbed from ChallengeError)
    /// The response is not a 401 or 438 error response.
    #[error("not a 401 or 438 error response")]
    NotAChallenge,
    /// The challenge response is missing `REALM` or `NONCE`, or one is not valid text.
    #[error("the challenge has no REALM or no NONCE")]
    Incomplete,
    /// Nonce cookie announces `PASSWORD-ALGORITHMS` but the response carries none (bid-down).
    #[error("the nonce cookie announces PASSWORD-ALGORITHMS and the response has none")]
    BidDown,
    /// Server's `PASSWORD-ALGORITHMS` lists no algorithm supported by this client.
    #[error("the server offers no supported password algorithm")]
    NoSupportedAlgorithm,
    /// Server rejected credentials already used with the same username, realm, and algorithm.
    #[error("the credentials were rejected")]
    CredentialsRejected,
    /// Credentials cannot be used (e.g. invalid OpaqueString or provider failure).
    #[error("the credentials cannot be used: {0}")]
    Unusable(String),

    // STUN stream framing errors (absorbed from server::StreamError)
    /// Next bytes on a STUN-only TCP/TLS stream are not a valid STUN header.
    #[error("the stream does not carry STUN messages")]
    NotStun,
    /// Framed STUN message exceeds the reader's configured maximum length.
    #[error("the STUN message is longer than accepted")]
    TooLong,

    // Wire-format & attribute validation errors
    /// Address attribute carries an unsupported address family value.
    #[error("invalid STUN address family {0:#06x}")]
    InvalidAddressFamily(u16),
    /// Client reached the RFC 8489 §6.2 limit on outstanding transactions to `remote`.
    #[error("{count} transactions are outstanding to {remote}, the limit of RFC 8489 section 6.2")]
    TooManyOutstandingTransactions {
        /// Number of currently outstanding transactions.
        count: usize,
        /// Remote STUN server address.
        remote: SocketAddr,
    },
    /// STUN error code is outside the valid 300..=699 range.
    #[error("error code {0} is outside 300 to 699")]
    ErrorCodeOutOfRange(u16),
    /// STUN `ERROR-CODE` reason phrase is not valid UTF-8.
    #[error("the reason phrase is not UTF-8: {0}")]
    ReasonNotUtf8(#[source] Utf8Error),
    /// Decoded `ERROR-CODE` class (not 3..=6) or number (>= 100) is invalid.
    #[error("error class {class} and number {number} are not an error code")]
    InvalidErrorCode {
        /// Decoded error class (hundreds digit).
        class: u16,
        /// Decoded error number (0..=99).
        number: u16,
    },
    /// Unsupported `PASSWORD-ALGORITHM` codepoint.
    #[error("password algorithm {0:#06x} is not supported")]
    UnsupportedPasswordAlgorithm(u16),
    /// Password bytes are not valid UTF-8.
    #[error("the password is not UTF-8: {0}")]
    PasswordNotUtf8(#[source] Utf8Error),
    /// First two bits of a STUN message must be zero.
    #[error("the first two bits of a STUN message are zero, got first byte {0:#04x}")]
    InvalidLeadingBits(u8),
    /// STUN magic cookie did not match `0x2112A442`.
    #[error("{0:x} is invalid magic cookie (should be 2112a442)")]
    InvalidMagicCookie(u32),
    /// Declared STUN message length is not a multiple of 4 bytes.
    #[error("message length {0} is not a multiple of 4")]
    MessageLengthNotPadded(usize),
    /// Input buffer is shorter than the message length declared in the STUN header.
    #[error("buffer length {actual} is less than {expected} (expected message size)")]
    BufferTooShortForMessage {
        /// Available buffer length.
        actual: usize,
        /// Expected total message size.
        expected: usize,
    },
    /// Input buffer has trailing bytes beyond the declared STUN message length.
    #[error("buffer length {actual} is more than {expected} (expected message size)")]
    TrailingBytesAfterMessage {
        /// Actual buffer length.
        actual: usize,
        /// Expected total message size.
        expected: usize,
    },
    /// Remaining buffer is shorter than the 4-byte STUN attribute header.
    #[error("buffer length {actual} is less than {expected} (expected header size)")]
    BufferTooShortForAttributeHeader {
        /// Available bytes.
        actual: usize,
        /// Required header size (4).
        expected: usize,
    },
    /// Remaining buffer is shorter than the declared STUN attribute value length.
    #[error("buffer length {actual} is less than {expected} (expected value size for {attr})")]
    BufferTooShortForAttributeValue {
        /// Available bytes.
        actual: usize,
        /// Required padded attribute value length.
        expected: usize,
        /// Offending attribute type.
        attr: AttrType,
    },
    /// Input string violates the RFC 8265 §4.2 OpaqueString profile.
    #[error("not an OpaqueString (RFC 8265 section 4.2)")]
    InvalidOpaqueString,
    /// `TextAttribute` was used with an unsupported attribute type.
    #[error("unsupported text attribute type {0}")]
    UnsupportedTextAttribute(AttrType),
    /// `ALTERNATE-DOMAIN` attribute does not contain a valid DNS name.
    #[error("ALTERNATE-DOMAIN {0:?} is not a DNS name")]
    InvalidAlternateDomain(String),

    /// An extension attribute value is invalid or out of range.
    #[error("invalid STUN attribute value: {0}")]
    InvalidAttributeValue(String),
    /// Provider returned a hash digest of unexpected length.
    #[error("provider returned an invalid digest length: got {actual}, expected {expected}")]
    InvalidDigestLength {
        /// Digest length returned by the crypto provider.
        actual: usize,
        /// Expected digest length in bytes.
        expected: usize,
    },
    // Wrapped external errors
    /// Cryptographic provider failure.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    /// URL parsing failure.
    #[error("url parse: {0}")]
    Url(#[from] url::ParseError),
    /// UTF-8 decoding failure for owned byte buffers.
    #[error("utf8: {0}")]
    FromUtf8(#[from] FromUtf8Error),
    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ErrAttributeNotFound => shared::error::Error::ErrAttributeNotFound,
            Error::ErrAttributeSizeOverflow => shared::error::Error::ErrAttributeSizeOverflow,
            Error::ErrFingerprintMismatch => shared::error::Error::ErrFingerprintMismatch,
            Error::ErrHost => shared::error::Error::ErrHost,
            Error::ErrIntegrityMismatch => shared::error::Error::ErrIntegrityMismatch,
            Error::ErrInvalidUrl => shared::error::Error::ErrInvalidUrl,
            Error::ErrPacketTooBig => shared::error::Error::ErrPacketTooBig,
            Error::ErrSchemeType => shared::error::Error::ErrSchemeType,
            Error::ErrUnexpectedEof => shared::error::Error::ErrUnexpectedEof,
            Error::Url(e) => shared::error::Error::Url(e),
            Error::FromUtf8(e) => shared::error::Error::Utf8(e),
            Error::Io(e) => shared::error::Error::Io(shared::error::IoError(e)),
            other => shared::error::Error::Stun(shared::error::StdError(Box::new(other))),
        }
    }
}
