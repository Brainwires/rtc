//! Error types for `rtci-sfu`.

/// Why an offer, cascade, shard, or session request is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SfuError {
    /// The offer does not parse, or carries no ICE credentials.
    #[error("the offer is not usable: {0}")]
    BadOffer(String),
    /// WHEP: nothing to play yet (no publisher, or none of its media has arrived).
    #[error("no stream is live")]
    NotLive,
    /// WHIP: a publisher is live already.
    #[error("a publisher is live already")]
    PublisherLive,
    /// No such session.
    #[error("no such session")]
    NoSuchSession,
    /// The engine refused an operation.
    #[error("the engine refused the operation: {0}")]
    Engine(#[from] rtci::Error),
    /// Cascade send called for an undeclared outbound SSRC.
    #[error("unknown cascade send ssrc {0}")]
    UnknownCascadeSendSsrc(u32),
    /// Cascade RTP sender is no longer present on the peer connection.
    #[error("cascade sender missing")]
    CascadeSenderMissing,
    /// Cascade PLI called for an undeclared inbound media SSRC.
    #[error("unknown cascade receive ssrc {0}")]
    UnknownCascadeReceiveSsrc(u32),
    /// Cascade RTP receiver is no longer present on the peer connection.
    #[error("cascade receiver missing")]
    CascadeReceiverMissing,
    /// Cascade SCTP control channel has not opened yet.
    #[error("cascade control channel not open yet")]
    CascadeControlChannelNotOpen,
    /// Cascade SCTP control channel has closed.
    #[error("cascade control channel closed")]
    CascadeControlChannelClosed,
    /// Underlying shard reactor error (feature `shard`).
    #[cfg(feature = "shard")]
    #[error("shard error: {0}")]
    Shard(#[from] rtci_stream_driver::shard::ShardError),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
