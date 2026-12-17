//! Typed errors returned by `rtci-moq` wire codecs, group caches, relay sessions, and RTP bridges.

use thiserror::Error;

/// Convenience result alias for `rtci-moq` operations.
pub type Result<T> = std::result::Result<T, MoqError>;

/// Errors returned by `rtci-moq` encoders, decoders, caches, relays, and RTP bridges.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MoqError {
    /// Input buffer ended before a complete varint, control message, or object frame could be read.
    #[error("unexpected end of input: needed {needed} bytes, only {available} available")]
    UnexpectedEof {
        /// Minimum number of bytes required to continue decoding.
        needed: usize,
        /// Number of bytes actually remaining in the input buffer.
        available: usize,
    },

    /// Integer exceeds the RFC 9000 §16 62-bit QUIC variable-length integer maximum (`2^62 - 1`).
    #[error("QUIC varint overflow: value {0} exceeds maximum 2^62 - 1")]
    VarIntOverflow(u64),

    /// Output slice was too small to hold the encoded bytes.
    #[error("output buffer too small: needed {needed} bytes, only {available} available")]
    BufferTooSmall {
        /// Number of bytes required.
        needed: usize,
        /// Number of bytes available in the target slice.
        available: usize,
    },

    /// Wire control message carried an unrecognized message type identifier.
    #[error("unknown MoQ control message type: 0x{0:x}")]
    UnknownMessageType(u64),

    /// Wire data stream or datagram carried an unrecognized header type identifier.
    #[error("unknown MoQ stream or datagram header type: 0x{0:x}")]
    UnknownStreamHeaderType(u64),

    /// Setup `Role` parameter value was outside the valid MoQT role enumeration.
    #[error("invalid MoQ setup role value: {0}")]
    InvalidRole(u64),

    /// `GroupOrder` wire byte was outside `0x00..=0x02`.
    #[error("invalid MoQ group order: 0x{0:02x}")]
    InvalidGroupOrder(u8),

    /// `FilterType` wire code was outside `0x01..=0x04`.
    #[error("invalid MoQ subscribe filter type: 0x{0:x}")]
    InvalidFilterType(u64),

    /// `ObjectStatus` wire code was outside `0x00..=0x04`.
    #[error("invalid MoQ object status: 0x{0:x}")]
    InvalidObjectStatus(u64),

    /// Track namespace tuple violated MoQT constraints (empty or exceeding 32 elements).
    #[error("invalid track namespace: {0}")]
    InvalidNamespace(&'static str),

    /// A setup or version-specific parameter was malformed or missing a required field.
    #[error("invalid MoQ parameter 0x{id:x}: {reason}")]
    InvalidParameter {
        /// Parameter type identifier.
        id: u64,
        /// Human-readable reason describing the validation failure.
        reason: &'static str,
    },

    /// Duplicate parameter identifier in the same message.
    #[error("duplicate MoQ parameter id: 0x{0:x}")]
    DuplicateParameter(u64),

    /// Declared frame or message byte length did not match the decoded body length.
    #[error("MoQ frame length mismatch: declared {declared} bytes, consumed {actual} bytes")]
    LengthMismatch {
        /// Byte length declared in the frame header.
        declared: usize,
        /// Byte length actually consumed by decoding the body.
        actual: usize,
    },

    /// Declared byte string, control message, or object payload exceeded the configured safety cap.
    #[error("MoQ payload too large: {size} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge {
        /// Observed or declared size in bytes.
        size: usize,
        /// Maximum permitted size in bytes.
        max: usize,
    },

    /// Wire UTF-8 string (such as a reason phrase or session URI) was not valid UTF-8.
    #[error("invalid UTF-8 in MoQ string field")]
    InvalidUtf8,

    /// Attempted to operate on a session identifier that is not registered with the relay.
    #[error("unknown MoQ session id: {0}")]
    UnknownSession(u64),

    /// Attempted to register a session identifier that is already active on the relay.
    #[error("duplicate MoQ session id: {0}")]
    DuplicateSession(u64),

    /// Session state did not allow the requested operation (for example, publishing before setup).
    #[error("MoQ session {session_id} is not in expected state: {expected}")]
    SessionNotReady {
        /// Session identifier.
        session_id: u64,
        /// Expected session state or lifecycle requirement.
        expected: &'static str,
    },

    /// Client and server shared no common MoQT draft version during setup negotiation.
    #[error("MoQ version negotiation failed: no mutually supported draft version")]
    VersionNegotiationFailed,

    /// Track namespace was already announced by a publisher on the relay.
    #[error("track namespace is already announced")]
    NamespaceAlreadyAnnounced,

    /// Publisher attempted to unannounce or publish to a namespace it has not announced.
    #[error("track namespace is not announced by this session")]
    NamespaceNotAnnounced,

    /// Subscription identifier was not found on the target session.
    #[error("unknown MoQ subscribe id: {0}")]
    UnknownSubscription(u64),

    /// Subscription identifier was already in use on the target session.
    #[error("duplicate MoQ subscribe id: {0}")]
    DuplicateSubscribeId(u64),

    /// Subscription identifier met or exceeded the peer's `MAX_SUBSCRIBE_ID` limit.
    #[error("subscribe id {subscribe_id} exceeds max_subscribe_id {max_subscribe_id}")]
    SubscribeIdExceeded {
        /// Requested subscribe identifier.
        subscribe_id: u64,
        /// Active maximum subscribe identifier limit.
        max_subscribe_id: u64,
    },

    /// Subgroup stream contained objects belonging to inconsistent track, group, or subgroup ids.
    #[error("inconsistent subgroup stream metadata: {0}")]
    InconsistentSubgroup(&'static str),

    /// Invalid configuration supplied to a cache, relay, or bridge builder.
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),

    /// Invalid RTP<->MoQ bridge header or frame payload.
    #[error("invalid RTP bridge payload: {0}")]
    InvalidBridgePayload(&'static str),
}
