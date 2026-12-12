//! Typed errors for ICE candidate parsing, URL parsing, mDNS handling, and agent operations.

use crypto::CryptoError;
use std::io;
use std::net::AddrParseError;
use std::num::ParseIntError;
use thiserror::Error;

/// Convenience result alias for `rtci-ice` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by the Sans-I/O ICE agent, candidate parser, mDNS resolver, and URL parser.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying STUN message or attribute error.
    #[error("STUN error: {0}")]
    Stun(#[from] stun::Error),
    /// Received STUN message was rejected by RFC 8489 validation.
    #[error("STUN message rejected: {0}")]
    StunRejected(stun::validated::Rejection),
    /// Underlying mDNS message error.
    #[error("mDNS error: {0}")]
    Mdns(#[from] mdns::Error),
    /// Underlying cryptographic provider error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Integer parsing error (e.g., candidate port, component, or priority).
    #[error("failed to parse integer: {0}")]
    ParseInt(#[from] ParseIntError),
    /// IP address parsing error.
    #[error("failed to parse IP address: {0}")]
    ParseAddr(#[from] AddrParseError),
    /// URL parsing error.
    #[error(transparent)]
    UrlParse(#[from] ::url::ParseError),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// ICE agent has been closed.
    #[error("the agent is closed")]
    ErrClosed,
    /// Unable to determine network type from protocol and IP address.
    #[error("unable to determine networkType")]
    ErrDetermineNetworkType,
    /// Failed to parse IP address in candidate or mapping.
    #[error("failed to parse IP address")]
    ErrAddressParseFailed,
    /// No external 1:1 NAT mapped IP found for the given local IP.
    #[error("external mapped IP not found")]
    ErrExternalMappedIpNotFound,
    /// 1:1 NAT mapping requires host candidates to be enabled.
    #[error("1:1 NAT IP mapping for host candidate is ineffective without host candidate")]
    ErrIneffectiveNat1to1IpMappingHost,
    /// 1:1 NAT mapping for srflx candidates is ineffective with the configured candidate types.
    #[error("1:1 NAT IP mapping for srflx candidate is ineffective")]
    ErrIneffectiveNat1to1IpMappingSrflx,
    /// Invalid mDNS `.local` hostname.
    #[error("invalid multicast DNS hostname")]
    ErrInvalidMulticastDnshostName,
    /// Invalid 1:1 NAT IP mapping configuration.
    #[error("invalid 1:1 NAT IP mapping")]
    ErrInvalidNat1to1IpMapping,
    /// Invalid ICE server URL query string.
    #[error("invalid query")]
    ErrInvalidQuery,
    /// Invalid ICE server URL.
    #[error("invalid url")]
    ErrInvalidUrl,
    /// Invalid ICE server URL hostname.
    #[error("invalid hostname")]
    ErrHost,
    /// Invalid ICE server URL port number.
    #[error("invalid port number")]
    ErrPort,
    /// Unknown ICE server URL transport protocol.
    #[error("unknown proto type")]
    ErrProtoType,
    /// Unknown ICE server URL scheme.
    #[error("unknown scheme type")]
    ErrSchemeType,
    /// STUN URLs must not contain query parameters.
    #[error("queries not supported in stun address")]
    ErrStunQuery,
    /// ICE-lite agent can only use host candidates.
    #[error("lite agents must only use host candidates")]
    ErrLiteUsingNonHostCandidates,
    /// Local non-host candidate is missing a related address.
    #[error("local candidate is missing a related address")]
    ErrLocalCandidateWithoutRelatedAddress,
    /// Local ICE password has insufficient entropy (RFC 8445 requires >= 22 chars / 128 bits).
    #[error("local password has insufficient entropy")]
    ErrLocalPwdInsufficientBits,
    /// Local ICE password contains invalid characters.
    #[error("local password contains invalid characters")]
    ErrLocalPwdInvalid,
    /// Local ICE ufrag has insufficient entropy (RFC 8445 requires >= 4 chars / 24 bits).
    #[error("local ufrag has insufficient entropy")]
    ErrLocalUfragInsufficientBits,
    /// Local ICE ufrag contains invalid characters.
    #[error("local ufrag contains invalid characters")]
    ErrLocalUfragInvalid,
    /// Multicast DNS obfuscation cannot be combined with 1:1 NAT IP mapping.
    #[error("multicast DNS cannot be used with 1:1 NAT IP mapping")]
    ErrMulticastDnsWithNat1to1IpMapping,
    /// Received packet is not a STUN message.
    #[error("packet is not a STUN message")]
    ErrNonStunmessage,
    /// Received packet exceeds maximum allowed size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// ICE password is empty.
    #[error("password is empty")]
    ErrPasswordEmpty,
    /// Remote ICE password is empty.
    #[error("remote password is empty")]
    ErrRemotePwdEmpty,
    /// Remote ICE ufrag is empty.
    #[error("remote ufrag is empty")]
    ErrRemoteUfragEmpty,
    /// Received an unhandled STUN packet class or method.
    #[error("unhandled STUN packet")]
    ErrUnhandledStunpacket,
    /// 1:1 NAT IP mapping is not supported for this candidate type.
    #[error("unsupported 1:1 NAT IP candidate type")]
    ErrUnsupportedNat1to1IpCandidateType,
    /// Provided ICE server URLs cannot be used with the configured candidate types.
    #[error("useless URLs provided")]
    ErrUselessUrlsProvided,
    /// STUN `MESSAGE-INTEGRITY` verification failed.
    #[error("integrity check failed")]
    ErrIntegrityMismatch,
    /// STUN `FINGERPRINT` verification failed.
    #[error("fingerprint check failed")]
    ErrFingerprintMismatch,
    /// Required STUN attribute was not found.
    #[error("attribute not found")]
    ErrAttributeNotFound,
    /// STUN attribute size overflow.
    #[error("attribute size overflow")]
    ErrAttributeSizeOverflow,
    /// Inbound STUN `USERNAME` did not match the expected local ufrag prefix.
    #[error("mismatch username: expected({expected}:<remote fragment>) actual({actual})")]
    ErrMismatchUsername {
        /// Expected local ufrag prefix.
        expected: String,
        /// Actual `USERNAME` attribute value received.
        actual: String,
    },
    /// SDP `a=candidate` line has fewer than the 8 mandatory fields.
    #[error("attribute not long enough to be ICE candidate ({actual} fields)")]
    ErrAttributeTooShortIceCandidate {
        /// Number of whitespace-delimited fields present.
        actual: usize,
    },
    /// Candidate component ID is outside RFC 8445 range `1..=256`.
    #[error("could not parse component: component {component} is outside 1..=256")]
    ErrParseComponent {
        /// Out-of-range component value.
        component: u16,
    },
    /// Candidate priority exceeds RFC 8445 maximum `2^31 - 1`.
    #[error("could not parse priority: priority {priority} is above 2^31 - 1")]
    ErrParsePriority {
        /// Out-of-range priority value.
        priority: u32,
    },
    /// Candidate `raddr`/`rport` extension has an invalid length.
    #[error("could not parse related address: incorrect length")]
    ErrParseRelatedAddr,
    /// Candidate `tcptype` extension has an invalid length.
    #[error("could not parse candidate type: incorrect length")]
    ErrParseType,
    /// Unknown candidate type string in SDP `a=candidate` line.
    #[error("unknown candidate type ({0})")]
    ErrUnknownCandidateType(String),
    /// Operation is invalid in the current ICE agent state.
    #[error("invalid state")]
    InvalidStateError,
    /// Requested resource was not found.
    #[error("not found")]
    NotFoundError,
}
