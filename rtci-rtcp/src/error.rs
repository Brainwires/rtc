//! Typed errors for RTCP packet parsing and serialization.

use shared::marshal::MarshalError;
use thiserror::Error;

/// Convenience result alias for `rtci-rtcp` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned while marshalling, unmarshalling, or validating RTCP packets.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// First packet in a compound RTCP datagram must be a SenderReport or ReceiverReport.
    #[error("first packet in compound must be SR or RR")]
    BadFirstPacket,
    /// Invalid RTP/RTCP protocol version (must be 2).
    #[error("invalid packet version")]
    BadVersion,
    /// Output buffer is too short to encode the packet.
    #[error("buffer too short to be written")]
    BufferTooShort,
    /// Transport-wide CC receive delta exceeds the representable range.
    #[error("delta exceeds limit")]
    DeltaExceedLimit,
    /// Compound RTCP packet contains no sub-packets.
    #[error("empty compound packet")]
    EmptyCompound,
    /// Invalid bitrate value in REMB or TMMBR/TMMBN.
    #[error("invalid bitrate")]
    InvalidBitrate,
    /// Invalid XR report block size.
    #[error("invalid block size")]
    InvalidBlockSize,
    /// Packet contains an invalid RTCP header.
    #[error("invalid header")]
    InvalidHeader,
    /// Invalid size or start index.
    #[error("invalid size or start index")]
    InvalidSizeOrStartIndex,
    /// Invalid 24-bit signed total-lost count in a reception report.
    #[error("invalid total lost count")]
    InvalidTotalLost,
    /// Compound packet is missing a SourceDescription with a CNAME item.
    #[error("compound missing SourceDescription with CNAME")]
    MissingCname,
    /// REMB packet is missing the `"REMB"` unique identifier.
    #[error("missing REMB identifier")]
    MissingRembIdentifier,
    /// Feedback packet appeared before the SDES CNAME packet in a compound.
    #[error("feedback packet seen before CNAME")]
    PacketBeforeCname,
    /// Transport-wide CC packet status chunk is not 2 bytes.
    #[error("packet status chunk must be 2 bytes")]
    PacketStatusChunkLength,
    /// Input buffer is too short to decode the packet.
    #[error("packet too short to be read")]
    PacketTooShort,
    /// BYE reason string exceeds 255 octets.
    #[error("reason must be <= 255 octets long")]
    ReasonTooLong,
    /// SDES item is missing its type byte.
    #[error("SDES item missing type")]
    SdesMissingType,
    /// SDES text exceeds 255 octets.
    #[error("SDES text must be <= 255 octets long")]
    SdesTextTooLong,
    /// Media SSRC must be zero for this packet type.
    #[error("media SSRC must be 0")]
    SsrcMustBeZero,
    /// Number of SSRCs does not match the packet length field.
    #[error("SSRC count and length do not match")]
    SsrcNumAndLengthMismatch,
    /// Too many SDES chunks (max 31).
    #[error("too many chunks")]
    TooManyChunks,
    /// Too many reception report blocks (max 31).
    #[error("too many reports")]
    TooManyReports,
    /// Too many SSRC/CSRC sources (max 31).
    #[error("too many sources")]
    TooManySources,
    /// Unrecognized packet status chunk type.
    #[error("wrong chunk type")]
    WrongChunkType,
    /// Encoded size did not match expected marshal size.
    #[error("wrong marshal size")]
    WrongMarshalSize,
    /// Invalid RTCP padding count.
    #[error("invalid padding value")]
    WrongPadding,
    /// Unexpected feedback message type / payload type.
    #[error("wrong payload type")]
    WrongPayloadType,
    /// Unexpected RTCP packet type.
    #[error("wrong packet type")]
    WrongType,
    /// `Marshal::marshal_to` output length disagreed with `MarshalSize::marshal_size`.
    #[error(transparent)]
    Marshal(#[from] MarshalError),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        shared::error::Error::Rtcp(shared::error::StdError(Box::new(err)))
    }
}
