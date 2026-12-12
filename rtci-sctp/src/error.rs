//! Typed errors for SCTP packet, chunk, parameter, stream, and association operations.

use crypto::CryptoError;
use thiserror::Error;

/// Convenience result alias for `rtci-sctp` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by SCTP packet/chunk codecs, stream queues, reconfiguration, and associations.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Abort chunk received with error causes.
    #[error("abort chunk, with following errors: {0}")]
    ErrAbortChunk(String),
    /// Buffer is full.
    #[error("buffer: full")]
    ErrBufferFull,
    /// CRC-32C checksum mismatch.
    #[error("checksum mismatch theirs")]
    ErrChecksumMismatch,
    /// Chunk has invalid length.
    #[error("chunk has invalid length")]
    ErrChunkHeaderInvalidLength,
    /// Not enough data left in SCTP packet to satisfy requested chunk length.
    #[error("not enough data left in SCTP packet to satisfy requested length")]
    ErrChunkHeaderNotEnoughSpace,
    /// Chunk padding is non-zero.
    #[error("chunk PADDING is non-zero")]
    ErrChunkHeaderPaddingNonZero,
    /// Raw buffer is too small for an SCTP chunk header.
    #[error("raw is too small for an SCTP chunk")]
    ErrChunkHeaderTooSmall,
    /// Packet is smaller than the chunk header size.
    #[error("packet is smaller than the header size")]
    ErrChunkPayloadSmall,
    /// RE-CONFIG chunk has an invalid parameter A.
    #[error("ChunkReconfig has invalid ParamA")]
    ErrChunkReconfigInvalidParamA,
    /// Chunk is too short.
    #[error("chunk too short")]
    ErrChunkTooShort,
    /// INIT / INIT-ACK Initiate Tag must not be 0.
    #[error("ChunkType of type INIT/INIT ACK InitiateTag must not be 0")]
    ErrChunkTypeInitInitiateTagZero,
    /// Failed to unmarshal INIT body.
    #[error("failed to unmarshal INIT body")]
    ErrChunkTypeInitUnmarshalFailed,
    /// ChunkType is not ABORT.
    #[error("ChunkType is not of type ABORT")]
    ErrChunkTypeNotAbort,
    /// ChunkType is not COOKIE-ACK.
    #[error("ChunkType is not of type COOKIEACK")]
    ErrChunkTypeNotCookieAck,
    /// ChunkType is not COOKIE-ECHO.
    #[error("ChunkType is not of type COOKIEECHO")]
    ErrChunkTypeNotCookieEcho,
    /// ChunkType is not ERROR.
    #[error("ChunkType is not of type ctError")]
    ErrChunkTypeNotCt,
    /// ChunkType is not FORWARD-TSN.
    #[error("ChunkType is not of type ForwardTsn")]
    ErrChunkTypeNotForwardTsn,
    /// ChunkType is not HEARTBEAT.
    #[error("ChunkType is not of type HEARTBEAT")]
    ErrChunkTypeNotHeartbeat,
    /// ChunkType is not HEARTBEAT-ACK.
    #[error("ChunkType is not of type HEARTBEATACK")]
    ErrChunkTypeNotHeartbeatAck,
    /// ChunkType is not DATA.
    #[error("ChunkType is not of type PayloadData")]
    ErrChunkTypeNotPayloadData,
    /// ChunkType is not RE-CONFIG.
    #[error("ChunkType is not of type Reconfig")]
    ErrChunkTypeNotReconfig,
    /// ChunkType is not SACK.
    #[error("ChunkType is not of type SACK")]
    ErrChunkTypeNotSack,
    /// ChunkType is not SHUTDOWN.
    #[error("ChunkType is not of type SHUTDOWN")]
    ErrChunkTypeNotShutdown,
    /// ChunkType is not SHUTDOWN-ACK.
    #[error("ChunkType is not of type SHUTDOWN-ACK")]
    ErrChunkTypeNotShutdownAck,
    /// ChunkType is not SHUTDOWN-COMPLETE.
    #[error("ChunkType is not of type SHUTDOWN-COMPLETE")]
    ErrChunkTypeNotShutdownComplete,
    /// ChunkType is not INIT / INIT-ACK.
    #[error("ChunkType is not of type INIT")]
    ErrChunkTypeNotTypeInit,
    /// Failed unmarshalling DATA chunk.
    #[error("failed unmarshalling payload data chunk")]
    ErrChunkUnmarshalPayloadData,
    /// Failed unmarshalling SACK chunk.
    #[error("failed unmarshalling SACK chunk")]
    ErrChunkUnmarshalSack,
    /// Failed unmarshalling SHUTDOWN chunk.
    #[error("failed unmarshalling shutdown chunk")]
    ErrChunkUnmarshalShutdown,
    /// Chunk value is not long enough for mandatory parameters.
    #[error("chunk value isn't long enough for mandatory parameters")]
    ErrChunkValueNotLongEnough,
    /// COOKIE-ECHO was not stored to send.
    #[error("cookieEcho not stored to send")]
    ErrCookieEchoNotStoredToSend,
    /// Raw buffer is too small for an error cause.
    #[error("raw is too small for error cause")]
    ErrErrorCauseTooSmall,
    /// Handshake failed during COOKIE-ECHO.
    #[error("handshake failed (COOKIE ECHO)")]
    ErrHandshakeCookieEcho,
    /// Handshake failed during INIT-ACK.
    #[error("handshake failed (INIT ACK)")]
    ErrHandshakeInitAck,
    /// HEARTBEAT-ACK parameter must be HeartbeatInfo.
    #[error("heartbeat Ack must have one param, and it should be a HeartbeatInfo")]
    ErrHeartbeatAckNotHeartbeatInfo,
    /// HEARTBEAT-ACK must have exactly one parameter.
    #[error("heartbeat Ack must have one param")]
    ErrHeartbeatAckParams,
    /// HEARTBEAT chunk is not long enough to contain HeartbeatInfo.
    #[error("heartbeat is not long enough to contain Heartbeat Info")]
    ErrHeartbeatNotLongEnoughInfo,
    /// HEARTBEAT chunk should only have a HEARTBEAT parameter.
    #[error("heartbeat should only have HEARTBEAT param")]
    ErrHeartbeatParam,
    /// Unable to pop TSN from inflight queue.
    #[error("unable to be popped from inflight queue TSN")]
    ErrInflightQueueTsnPop,
    /// INIT-ACK carried no State Cookie parameter.
    #[error("no cookie in InitAck")]
    ErrInitAckNoCookie,
    /// INIT / INIT-ACK Advertised Receiver Window Credit (`a_rwnd`) must be >= 1500.
    #[error("INIT ACK Advertised Receiver Window Credit (a_rwnd) must be >= 1500")]
    ErrInitAdvertisedReceiver1500,
    /// INIT chunk must not be bundled with any other chunk.
    #[error("init chunk must not be bundled with any other chunk")]
    ErrInitChunkBundled,
    /// INIT chunk expects a verification tag of 0 on the packet.
    #[error("init chunk expects a verification tag of 0 on the packet")]
    ErrInitChunkVerifyTagNotZero,
    /// INIT / INIT-ACK inbound stream count must be > 0.
    #[error("INIT ACK inbound stream request must be > 0")]
    ErrInitInboundStreamRequestZero,
    /// INIT chunk was not stored to send.
    #[error("the init not stored to send")]
    ErrInitNotStoredToSend,
    /// INIT / INIT-ACK outbound stream count must be > 0.
    #[error("INIT ACK outbound stream request must be > 0")]
    ErrInitOutboundStreamRequestZero,
    /// Invalid algorithm type.
    #[error("invalid algorithm type")]
    ErrInvalidAlgorithmType,
    /// Invalid chunk size.
    #[error("invalid chunk size")]
    ErrInvalidChunkSize,
    /// Outbound user message exceeds the negotiated maximum message size.
    #[error("outbound packet larger than maximum message size")]
    ErrOutboundPacketTooLarge,
    /// Raw buffer is smaller than the minimum 12-byte SCTP common header.
    #[error("raw is smaller than the minimum length for an SCTP packet")]
    ErrPacketRawTooSmall,
    /// Parameter header is shorter than 4 bytes.
    #[error("param header too short")]
    ErrParamHeaderTooShort,
    /// Unexpected parameter type.
    #[error("unexpected ParamType")]
    ErrParamTypeUnexpected,
    /// Unable to parse SCTP chunk: not enough data for complete header.
    #[error("unable to parse SCTP chunk, not enough data for complete header")]
    ErrParseSctpChunkNotEnoughData,
    /// Sending payload data in a non-Established association state.
    #[error("sending payload data in non-Established state")]
    ErrPayloadDataStateNotExist,
    /// Reconfiguration response parameter is too short.
    #[error("reconfig response parameter too short")]
    ErrReconfigRespParamTooShort,
    /// Sending reset packet in a non-Established association state.
    #[error("sending reset packet in non-Established state")]
    ErrResetPacketInStateNotExist,
    /// SACK chunk size is not large enough to contain its header.
    #[error("SACK chunk size is not large enough to contain header")]
    ErrSackSizeNotLargeEnoughInfo,
    /// SCTP packet must not have destination port 0.
    #[error("SCTP packet must not have a destination port of 0")]
    ErrSctpPacketDestinationPortZero,
    /// SCTP packet must not have source port 0.
    #[error("SCTP packet must not have a source port of 0")]
    ErrSctpPacketSourcePortZero,
    /// Output buffer is too short.
    #[error("too short buffer")]
    ErrShortBuffer,
    /// SHUTDOWN-COMPLETE chunk must not be bundled with any other chunk.
    #[error("shutdown complete chunk must not be bundled with any other chunk")]
    ErrShutdownCompleteChunkBundled,
    /// Shutdown called in a non-Established association state.
    #[error("shutdown called in non-Established state")]
    ErrShutdownNonEstablished,
    /// Outgoing SSN reset request parameter is too short.
    #[error("outgoing SSN reset request parameter too short")]
    ErrSsnResetRequestParamTooShort,
    /// Stream with the given identifier already exists.
    #[error("there already exists a stream with identifier")]
    ErrStreamAlreadyExist,
    /// Stream is closed.
    #[error("stream closed")]
    ErrStreamClosed,
    /// Failed to create a stream with the requested identifier.
    #[error("failed to create a stream with identifier")]
    ErrStreamCreateFailed,
    /// Stream does not exist.
    #[error("stream does not exist")]
    ErrStreamNotExisted,
    /// Requested non-existent TSN.
    #[error("requested non-existent TSN")]
    ErrTsnRequestNotExist,
    /// Failed unmarshalling re-configuration response parameter in RE-CONFIG chunk.
    #[error("failed unmarshalling re-configuration response parameter in RE-CONFIG chunk")]
    ErrUnmarshalReconfigRespParam,

    // Typed queue, association & RFC 6525 reconfiguration errors
    /// Retransmission candidate TSN was not found in the inflight queue.
    #[error("missing retransmission candidate")]
    MissingRetransmissionCandidate,
    /// Outbound DATA chunk is missing its internal message identity.
    #[error("outbound DATA has no message identity")]
    MissingOutboundMessageIdentity,
    /// Expected inflight message fragment TSN was not found.
    #[error("missing inflight message fragment")]
    MissingInflightMessageFragment,
    /// Outbound DATA chunk has zero user data bytes.
    #[error("outbound DATA has no user data")]
    EmptyOutboundData,
    /// Failed to pop a scheduled pending DATA fragment.
    #[error("failed to pop pending DATA")]
    FailedToPopPendingData,
    /// Internal 64-bit message identity counter was exhausted.
    #[error("message identity exhausted")]
    MessageIdentityExhausted,
    /// An SSN/TSN reset reconfiguration is already in progress.
    #[error("an SSN/TSN reset is already under way")]
    SsnTsnResetAlreadyInProgress,
    /// RFC 6525 §5.1.4 limits SSN/TSN resets to at most one per 30 seconds.
    #[error("one SSN/TSN reset per 30 seconds (RFC 6525 5.1.4)")]
    SsnTsnResetRateLimited,
    /// Peer did not negotiate RFC 6525 stream reconfiguration support.
    #[error("the peer does not support stream re-configuration (RFC 6525 5.1.1)")]
    ReconfigNotSupportedByPeer,
    /// Pending reconfiguration request queue is at capacity.
    #[error("too many re-configuration requests are waiting")]
    TooManyPendingReconfigs,
    /// RFC 9260 §3.3.1 forbids sending an empty (zero-byte) user message.
    #[error("an empty user message cannot be sent (RFC 9260 3.3.1)")]
    EmptyUserMessage,
    /// Pending message in the outbound queue lacks an ending fragment.
    #[error("pending message has no ending fragment")]
    PendingMessageMissingEndingFragment,
    /// Pending message fragment flags are inconsistent.
    #[error("invalid pending message fragments")]
    InvalidPendingMessageFragments,
    /// Pending queue byte or chunk accounting is inconsistent.
    #[error("invalid pending message accounting")]
    InvalidPendingMessageAccounting,
    /// Expected pending message entry was not present in the stream queue.
    #[error("missing pending message")]
    MissingPendingMessage,
    /// A partially-sent message cannot be removed as unsent.
    #[error("a message part sent cannot be removed unsent")]
    PartSentMessageCannotBeRemovedUnsent,

    /// Cryptographic provider failure.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for ::shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ErrBufferFull => ::shared::error::Error::ErrBufferFull,
            Error::ErrChecksumMismatch => ::shared::error::Error::ErrChecksumMismatch,
            Error::ErrInitAdvertisedReceiver1500 => {
                ::shared::error::Error::ErrInitAdvertisedReceiver1500
            }
            Error::ErrOutboundPacketTooLarge => ::shared::error::Error::ErrOutboundPacketTooLarge,
            Error::ErrShortBuffer => ::shared::error::Error::ErrShortBuffer,
            Error::ErrStreamAlreadyExist => ::shared::error::Error::ErrStreamAlreadyExist,
            Error::ErrStreamClosed => ::shared::error::Error::ErrStreamClosed,
            Error::ErrStreamNotExisted => ::shared::error::Error::ErrStreamNotExisted,
            other => ::shared::error::Error::Sctp(::shared::error::StdError(Box::new(other))),
        }
    }
}
