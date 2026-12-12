//! Typed errors for RTP/RTCP interceptors, RTCP wire framing, and FEC codecs.

use crate::flexfec::draft03::decoder::ParseError as FlexFecParseError;
use crate::flexfec::rfc8627::encoder::FlexFecEncodeError;
use crate::flexfec::rfc8627::header::FlexFecHeaderError;
use crate::ulpfec::UlpfecError;
use thiserror::Error;

/// Convenience result alias for `rtci-interceptor` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by [`Interceptor`](crate::Interceptor) pipeline stages and codecs.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Underlying RTP packet error.
    #[error("RTP error: {0}")]
    Rtp(#[from] rtp::Error),
    /// Underlying RTCP packet error.
    #[error("RTCP error: {0}")]
    Rtcp(#[from] rtcp::Error),
    /// ULPFEC encoding or decoding error (RFC 5109).
    #[error("ULPFEC error: {0}")]
    Ulpfec(#[from] UlpfecError),
    /// FlexFEC header parsing error (RFC 8627).
    #[error("FlexFEC header error: {0}")]
    FlexFecHeader(#[from] FlexFecHeaderError),
    /// FlexFEC encoding error (RFC 8627).
    #[error("FlexFEC encode error: {0}")]
    FlexFecEncode(#[from] FlexFecEncodeError),
    /// FlexFEC draft-03 header parsing error.
    #[error("FlexFEC draft-03 parse error: {0}")]
    FlexFecParse(#[from] FlexFecParseError),
    /// Compound RTCP datagram was empty.
    #[error("empty rtcp_packets")]
    EmptyRtcpPackets,
    /// RTCP packet is shorter than its header or declared length.
    #[error("RTCP packet too short")]
    PacketTooShort,
    /// RTCP packet carries an unsupported version (must be 2).
    #[error("bad RTCP version")]
    BadVersion,
}
