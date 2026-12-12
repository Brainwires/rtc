//! Typed errors for TURN client, server, REST credentials, and ChannelData framing.

use crate::client::ErrorResponse;
use crypto::CryptoError;
use shared::stream::StreamError;
use std::io;
use std::net::{AddrParseError, IpAddr, SocketAddr};
use std::num::ParseIntError;
use std::str::Utf8Error;
use stun::attributes::AttrType;
use stun::error_code::ErrorCode;
use stun::message::MessageType;
use stun::validated::Rejection;
use thiserror::Error;

/// Convenience result alias for `rtci-turn` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by TURN client/server state machines, ChannelData framing, and REST helpers.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying STUN codec, authentication, or challenge error.
    #[error("STUN error: {0}")]
    Stun(#[from] stun::Error),
    /// Underlying cryptographic provider error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Stream framing error over TCP/TLS.
    #[error("stream framing error: {0}")]
    Stream(#[from] StreamError),
    /// Shared utility error (e.g., host address resolution).
    #[error(transparent)]
    Shared(#[from] shared::error::Error),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// IP address parsing error.
    #[error("failed to parse IP address: {0}")]
    ParseAddr(#[from] AddrParseError),
    /// Integer parsing error.
    #[error("failed to parse integer: {0}")]
    ParseInt(#[from] ParseIntError),
    /// UTF-8 decoding error (e.g., non-UTF-8 password).
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] Utf8Error),
    /// Base64 encoding error in TURN REST credential generation.
    #[error("base64 encode error: {0}")]
    Base64Encode(#[from] base64::EncodeSliceError),

    /// TURN server rejected a request with an error response.
    #[error("{0}")]
    ServerRejected(Box<ErrorResponse>),
    /// Received STUN message was rejected by RFC 8489 validation.
    #[error("STUN message rejected: {0}")]
    StunRejected(Rejection),
    /// Server response carried unknown comprehension-required attributes.
    #[error("unknown comprehension-required attributes: {0:?}")]
    UnknownAttributes(Vec<AttrType>),
    /// Failed to decode a STUN message on a TURN data connection.
    #[error("failed to decode STUN message: {0}")]
    DecodeFailed(String),

    /// ChannelData length does not match the payload length.
    #[error("bad ChannelData length")]
    ErrBadChannelDataLength,
    /// Channel number is outside RFC 8656 range `0x4000..=0x4FFF` / `0x7FFF`.
    #[error("invalid channel number")]
    ErrInvalidChannelNumber,
    /// Invalid `REQUESTED-ADDRESS-FAMILY` value.
    #[error("invalid requested address family value")]
    ErrInvalidRequestedFamilyValue,
    /// No channel binding exists for the given channel number or peer.
    #[error("channel bind not found")]
    ErrChannelBindNotFound,
    /// TURN connection or allocation has been closed.
    #[error("connection closed")]
    ErrConnClosed,
    /// Allocation refresh failed.
    #[error("failed to refresh allocation")]
    ErrFailedToRefreshAllocation,
    /// STUN `MESSAGE-INTEGRITY` verification failed.
    #[error("integrity check failed")]
    ErrIntegrityMismatch,
    /// TURN socket or transport is not configured.
    #[error("nil TURN socket")]
    ErrNilTurnSocket,
    /// No permission exists for the target peer address.
    #[error("no permission for peer")]
    ErrNoPermission,
    /// Received datagram is not a STUN message.
    #[error("packet is not a STUN message")]
    ErrNonStunmessage,
    /// Packet exceeds maximum allowed size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// Referenced stream does not exist.
    #[error("stream does not exist")]
    ErrStreamNotExisted,
    /// STUN server address is not set in `ClientConfig`.
    #[error("STUN server address is not set")]
    ErrStunserverAddressNotSet,
    /// TURN transaction timed out.
    #[error("transaction timed out")]
    ErrTimeout,
    /// Operation cannot complete yet; try again.
    #[error("try again")]
    ErrTryAgain,
    /// Unexpected end of buffer.
    #[error("unexpected EOF")]
    ErrUnexpectedEof,
    /// Required STUN attribute was not found.
    #[error("attribute not found")]
    ErrAttributeNotFound,
    /// Received an unexpected STUN request message on the client.
    #[error("unexpected STUN request message: {0}")]
    ErrUnexpectedStunrequestMessage(String),

    /// Invalid combination of `Allocate` options (RFC 8656 §7.1).
    #[error("Allocate options: {0}")]
    InvalidAllocateOptions(String),
    /// Requested a TCP allocation (RFC 6062) over UDP to the server.
    #[error("a TCP allocation is asked for over TCP or TLS to the server, never over UDP")]
    TcpAllocationOverUdp,
    /// Server answered Allocate with an address family that was not requested.
    #[error("unexpected allocated address family: {0}")]
    UnexpectedAllocatedFamily(String),
    /// Server does not support the requested relayed address family (440).
    #[error("the server does not support {0} relayed addresses (440)")]
    AddressFamilyUnsupported(String),
    /// Server has insufficient capacity for the requested relayed address family (508).
    #[error("the server had no capacity for a {0} relayed address (508)")]
    AddressFamilyInsufficientCapacity(String),
    /// Failed request was not retried after an error response.
    #[error("{error}; not retried: {reason}")]
    RetryRefused {
        /// Initial error that triggered retry consideration.
        error: String,
        /// Reason the retry was refused.
        reason: String,
    },
    /// Server returned an unusable `XOR-RELAYED-ADDRESS`.
    #[error("XOR-RELAYED-ADDRESS {0} is no address a peer can send to")]
    UnusableRelayedAddress(SocketAddr),
    /// Allocate success response carried `LIFETIME=0` (RFC 8656 §7.2).
    #[error(
        "Allocate success response carried LIFETIME=0; RFC 8656 §7.2 requires at least the default lifetime"
    )]
    ZeroAllocationLifetime,
    /// Error response did not include an `ERROR-CODE` attribute.
    #[error("{message_type} without ERROR-CODE: {source}")]
    MissingErrorCode {
        /// STUN message type of the error response.
        message_type: MessageType,
        /// Underlying attribute lookup error.
        #[source]
        source: stun::Error,
    },
    /// STUN Binding request received an error response.
    #[error("binding error {message_type}{}", error_code.map(|c| format!(" (error {})", c.0)).unwrap_or_default())]
    BindingError {
        /// STUN message type of the response.
        message_type: MessageType,
        /// Optional STUN error code from `ERROR-CODE`.
        error_code: Option<ErrorCode>,
    },
    /// Server returned an unusable `XOR-MAPPED-ADDRESS`.
    #[error("XOR-MAPPED-ADDRESS {ip}:{port} is no transport address")]
    UnusableMappedAddress {
        /// IP address from `XOR-MAPPED-ADDRESS`.
        ip: IpAddr,
        /// Port from `XOR-MAPPED-ADDRESS`.
        port: u16,
    },
    /// Cannot switch TURN servers while holding an active allocation.
    #[error("the TURN server cannot change while the client holds an allocation")]
    CannotSwitchServerWithActiveAllocation,
    /// No usable alternate server in 300 Try Alternate response (RFC 8489 §14.15).
    #[error("no usable alternate server in {0:?} (RFC 8489 section 14.15)")]
    NoUsableAlternateServer(Vec<SocketAddr>),
    /// Alternate-server redirection loop detected (RFC 8489 §10).
    #[error(
        "redirection loop: an Allocate was sent to {0} within the last five minutes (RFC 8489 section 10)"
    )]
    RedirectionLoop(SocketAddr),
    /// `DONT-FRAGMENT` is not known to be supported for this allocation.
    #[error("DONT-FRAGMENT is not known to be supported for this allocation")]
    DontFragmentUnsupported,
    /// TCP allocation operation (RFC 6062) called on a UDP allocation.
    #[error("operation requires a TCP allocation (RFC 6062); this one relays UDP")]
    NotATcpAllocation,
    /// UDP datagram send called on a TCP allocation (RFC 6062).
    #[error("this is a TCP allocation (RFC 6062): data goes over a data connection per peer")]
    NotAUdpAllocation,
    /// A `Connect` request to the peer is already in flight.
    #[error("a Connect to {0} is already outstanding")]
    ConnectAlreadyOutstanding(SocketAddr),
    /// A recent `Connect` to the peer failed and is held before retrying.
    #[error("the server could not connect to {peer}; not again within {retry_wait_secs}s")]
    ConnectRetryHeld {
        /// Target peer address.
        peer: SocketAddr,
        /// Retry hold duration in seconds.
        retry_wait_secs: u64,
    },
    /// RFC 6062 §4.3 requires a data connection to use a distinct local address from the control connection.
    #[error(
        "a data connection is made from another local address than the control connection's (RFC 6062 section 4.3)"
    )]
    DataConnectionMatchesControlAddr,
    /// Allocation does not hold a relayed address of the requested family.
    #[error("the allocation has no {0} relayed address")]
    MissingRelayedAddressFamily(String),
    /// Peer address family does not match any relayed address of the allocation.
    #[error("{0} is not of the address family of a relayed address of the allocation")]
    PeerFamilyMismatch(SocketAddr),
    /// Server configuration enabled neither IPv4 nor IPv6 relay addresses.
    #[error("no relay address family is enabled")]
    NoRelayAddressFamilyEnabled,
    /// CIDR prefix length exceeds address width.
    #[error("prefix /{prefix} is longer than the address {addr}")]
    InvalidPrefixLength {
        /// Requested prefix length.
        prefix: u8,
        /// Network address.
        addr: IpAddr,
    },
    /// Peer policy network string is not a valid IP address or CIDR range.
    #[error("{0:?} is not an IP address or range")]
    InvalidPolicyNetwork(String),
    /// Peer policy CIDR prefix is not a valid number.
    #[error("{0:?}: the prefix is not a number")]
    InvalidPolicyPrefix(String),
}
