//! Typed errors for RTP packet, header extension, and codec payload operations.

use shared::marshal::MarshalError;
use thiserror::Error;

/// Convenience result alias for `rtci-rtp` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned while marshalling, unmarshalling, packetizing, or depacketizing RTP data.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Audio level value exceeds 7-bit maximum (127).
    #[error("audio level overflow")]
    AudioLevelOverflow,
    /// Invalid RTP packet version (must be 2).
    #[error("invalid packet version")]
    BadVersion,
    /// Destination buffer is too small.
    #[error("buffer too small")]
    ErrBufferTooSmall,
    /// Corrupted H.265 packet.
    #[error("corrupted H.265 packet")]
    ErrH265CorruptedPacket,
    /// Requested header extension was not found.
    #[error("extension not found")]
    ErrHeaderExtensionNotFound,
    /// Header extensions are not enabled on this packet.
    #[error("extension not enabled")]
    ErrHeaderExtensionsNotEnabled,
    /// Buffer is shorter than the fixed RTP header or declared CSRC list.
    #[error("RTP header size insufficient")]
    ErrHeaderSizeInsufficient,
    /// Buffer is shorter than the declared RTP header extension block.
    #[error("RTP header size insufficient for extension")]
    ErrHeaderSizeInsufficientForExtension,
    /// Invalid H.265 packet type.
    #[error("invalid H.265 packet type")]
    ErrInvalidH265PacketType,
    /// Packet exceeds the maximum allowed size.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// Payload is too small for an AV1 OBU extension header.
    #[error("payload is too small for OBU extension header")]
    ErrPayloadTooSmallForObuExtensionHeader,
    /// Payload is too small for an AV1 OBU payload size field.
    #[error("payload is too small for OBU payload size")]
    ErrPayloadTooSmallForObuPayloadSize,
    /// Header extension id must be 0 for RFC 3550 (non-RFC 8285) extensions.
    #[error("header extension id must be 0 for non-RFC 8285 extensions")]
    ErrRfc3550headerIdrange,
    /// Header extension id must be between 1 and 14 for RFC 8285 one-byte extensions.
    #[error("header extension id must be between 1 and 14 for RFC 8285 one-byte extensions")]
    ErrRfc8285oneByteHeaderIdrange,
    /// Header extension payload must be 16 bytes or less for RFC 8285 one-byte extensions.
    #[error("header extension payload must be 16 bytes or less for RFC 8285 one-byte extensions")]
    ErrRfc8285oneByteHeaderSize,
    /// Header extension id must be between 1 and 255 for RFC 8285 two-byte extensions.
    #[error("header extension id must be between 1 and 255 for RFC 8285 two-byte extensions")]
    ErrRfc8285twoByteHeaderIdrange,
    /// Header extension payload must be 255 bytes or less for RFC 8285 two-byte extensions.
    #[error("header extension payload must be 255 bytes or less for RFC 8285 two-byte extensions")]
    ErrRfc8285twoByteHeaderSize,
    /// Buffer is too short.
    #[error("too short buffer")]
    ErrShortBuffer,
    /// Packet is not large enough.
    #[error("packet is not large enough")]
    ErrShortPacket,
    /// Too many VP9 P_DIFF references.
    #[error("too many PDiff")]
    ErrTooManyPDiff,
    /// Unhandled NALU type.
    #[error("NALU type is unhandled")]
    ErrUnhandledNaluType,
    /// Total extension payload length exceeds u16::MAX (65535 bytes).
    #[error("total extension payload length {0} exceeds u16::MAX (65535 bytes)")]
    ExtensionPayloadTotalOverflow(usize),
    /// RFC 3550 extension payload must be a multiple of 32-bit words.
    #[error("extension_payload must be in 32-bit words")]
    HeaderExtensionPayloadNot32BitWords,
    /// NALU length exceeds u16::MAX (65535 bytes).
    #[error("NALU length {0} exceeds u16::MAX (65535 bytes)")]
    NaluTooLarge(usize),
    /// NALU type is not handled.
    #[error("NALU type {0} is currently not handled")]
    NaluTypeIsNotHandled(u8),
    /// One-byte RFC 8285 header extension payload length is outside 1..=16 bytes.
    #[error(
        "one-byte header extension payload length {0} is outside the RFC 8285 valid range of 1-16 bytes"
    )]
    OneByteHeaderExtensionPayloadOutOfRange(usize),
    /// Playout delay value exceeds 12-bit maximum.
    #[error("playout delay overflow")]
    PlayoutDelayOverflow,
    /// STAP-A declared NALU size is larger than the remaining buffer.
    #[error("STAP-A declared size({0}) is larger than buffer({1})")]
    StapASizeLargerThanBuffer(usize, usize),
    /// Too many CSRCs for the 4-bit CC field (max 15).
    #[error("too many CSRCs: {0} exceeds the 4-bit CC field maximum of 15")]
    TooManyCSRCs(usize),
    /// Two-byte RFC 8285 header extension payload length exceeds 255 bytes.
    #[error(
        "two-byte header extension payload length {0} exceeds the RFC 8285 maximum of 255 bytes"
    )]
    TwoByteHeaderExtensionPayloadTooLarge(usize),
    /// Wrong payload type.
    #[error("wrong payload type")]
    WrongPayloadType,
    /// `Marshal::marshal_to` output length disagreed with `MarshalSize::marshal_size`.
    #[error(transparent)]
    Marshal(#[from] MarshalError),

    // Packetizer & extension validation errors
    /// Configured RTP MTU leaves no room for a payload after the fixed RTP header.
    #[error(
        "an RTP MTU of {mtu} bytes leaves no room for a payload after the {header_size}-byte header"
    )]
    MtuTooSmall {
        /// Configured MTU in bytes.
        mtu: usize,
        /// Fixed RTP header size in bytes.
        header_size: usize,
    },
    /// Unknown `ssrc-audio-level` SDP extension attribute.
    #[error("ssrc-audio-level: unknown extension attribute {0:?}")]
    InvalidAudioLevelAttribute(String),
    /// `csrc-audio-level` level count does not match packet CSRC count.
    #[error("csrc-audio-level: {levels} levels for {csrcs} CSRCs")]
    CsrcAudioLevelCountMismatch {
        /// Number of audio levels present in the extension.
        levels: usize,
        /// Number of CSRCs in the RTP header.
        csrcs: usize,
    },
    /// `csrc-audio-level` contains more levels than the maximum CSRC count.
    #[error("csrc-audio-level: {count} levels, more than the {max} CSRCs a packet can have")]
    TooManyCsrcAudioLevels {
        /// Number of levels encountered.
        count: usize,
        /// Maximum permitted CSRC count (15).
        max: usize,
    },
    /// SDES header extension value length is outside 1..=255 bytes.
    #[error("{field}: {len} bytes, where 1 to {max} are allowed")]
    SdesExtensionLength {
        /// SDES item name.
        field: &'static str,
        /// Observed length in bytes.
        len: usize,
        /// Maximum length in bytes.
        max: usize,
    },
    /// SDES header extension contains non-alphanumeric characters (RFC 8852).
    #[error("{field}: only ASCII letters and digits are allowed")]
    SdesExtensionInvalidChars {
        /// SDES item name.
        field: &'static str,
    },
    /// SDES header extension bytes are not valid UTF-8.
    #[error("{field}: not valid UTF-8: {source}")]
    SdesExtensionNotUtf8 {
        /// SDES item name.
        field: &'static str,
        /// Underlying UTF-8 decoding error.
        #[source]
        source: std::str::Utf8Error,
    },
    /// Transmission time offset does not fit a signed 24-bit field.
    #[error("toffset: {0} does not fit a signed 24-bit field")]
    TransmissionOffsetOutOfRange(i32),
    /// Invalid video layers allocation extension payload.
    #[error("video layers allocation: {0}")]
    InvalidVideoLayersAllocation(&'static str),
    /// Unhandled camera direction bit value in video orientation extension.
    #[error("unhandled camera direction: {0}")]
    UnhandledCameraDirection(u8),
    /// Unhandled video rotation bit value in video orientation extension.
    #[error("unhandled video rotation: {0}")]
    UnhandledVideoRotation(u8),

    // AV1 & dependency descriptor errors
    /// AV1 payloader received more than one temporal unit in a single call.
    #[error("AV1 payloader: more than one temporal unit in one call")]
    Av1MultipleTemporalUnits,
    /// Invalid AV1 temporal unit structure.
    #[error("AV1 temporal unit: {0}")]
    InvalidAv1TemporalUnit(&'static str),
    /// Invalid AV1 dependency descriptor header extension.
    #[error("dependency descriptor: {0}")]
    InvalidDependencyDescriptor(&'static str),

    // Comfort noise errors (RFC 3389)
    /// Comfort-noise level exceeds maximum (127).
    #[error("comfort-noise level {level} exceeds {max}")]
    ComfortNoiseLevelOutOfRange {
        /// Observed noise level.
        level: u8,
        /// Maximum allowed noise level.
        max: u8,
    },
    /// Comfort-noise multi-channel operation requires at least one channel.
    #[error("comfort noise needs at least one channel")]
    ComfortNoiseNoChannels,
    /// Multi-channel comfort-noise frames must all share the same LPC model order.
    #[error("every comfort-noise channel must use the same model order")]
    ComfortNoiseModelOrderMismatch,

    // H.264 errors (RFC 6184)
    /// H.264 aggregation packet must contain at least one NAL unit.
    #[error("an H.264 aggregation packet holds at least one NAL unit")]
    H264EmptyAggregation,
    /// H.264 MTAP decoding order number delta exceeds 255.
    #[error("MTAP: DON {don} is more than 255 after the DON base {base}")]
    H264MtapDonDeltaOutOfRange {
        /// NAL unit DON.
        don: u16,
        /// Base DON of the MTAP packet.
        base: u16,
    },
    /// H.264 MTAP timestamp offset does not fit in the MTAP16/MTAP24 field.
    #[error("MTAP: a timestamp offset of {offset} does not fit {bits} bits")]
    H264MtapTimestampOffsetOverflow {
        /// Timestamp offset.
        offset: u32,
        /// Field width in bits (16 or 24).
        bits: usize,
    },
    /// H.264 `packetization-mode` value is not 0, 1, or 2.
    #[error("H.264 packetization-mode is 0, 1 or 2, not {0}")]
    H264InvalidPacketizationMode(u8),
    /// H.264 packetization-mode=0 cannot fragment a NAL unit larger than the MTU.
    #[error("H.264 packetization-mode=0: a {len}-byte NAL unit does not fit the {mtu}-byte MTU")]
    H264NaluExceedsMtu {
        /// NAL unit length in bytes.
        len: usize,
        /// Configured MTU in bytes.
        mtu: usize,
    },

    // RED errors (RFC 2198)
    /// RED payload block count is zero or exceeds the supported maximum.
    #[error("a RED payload has 1 to {max} blocks, not {count}")]
    RedInvalidBlockCount {
        /// Observed block count.
        count: usize,
        /// Maximum supported block count.
        max: usize,
    },
    /// RED payload must have exactly one primary block, placed last.
    #[error("the primary block must be the last and only primary")]
    RedInvalidPrimaryBlock,
    /// RED payload type exceeds 7-bit RTP payload type maximum (127).
    #[error("RED payload type {0} exceeds 127")]
    RedPayloadTypeOutOfRange(u8),
    /// RED primary block must have a zero timestamp offset.
    #[error("the RED primary has no offset")]
    RedPrimaryHasTimestampOffset,
    /// RED redundant block timestamp offset exceeds 14-bit maximum (0x3FFF).
    #[error("RED timestamp offset {0} exceeds 0x3FFF")]
    RedTimestampOffsetOutOfRange(u16),
    /// RED redundant block length exceeds 10-bit maximum (0x3FF).
    #[error("RED block length {0} exceeds 0x3FF")]
    RedBlockLengthOutOfRange(usize),
    /// Invalid RED `a=fmtp` payload type list.
    #[error("invalid RED fmtp: {0}")]
    RedInvalidFmtp(String),

    // SVC / VP8 / VP9 errors
    /// Unrecognized WebRTC scalability mode name.
    #[error("\"{0}\" is not a scalability mode")]
    UnknownScalabilityMode(String),
    /// VP9 spatial layer resolution does not fit 16-bit width/height fields.
    #[error("VP9 scalability structure: {width}x{height} does not fit 16 bits")]
    Vp9ResolutionOutOfRange {
        /// Spatial layer width.
        width: u32,
        /// Spatial layer height.
        height: u32,
    },
    /// VP9 non-flexible mode cannot carry a mode whose spatial layers have different temporal structures.
    #[error(
        "VP9 non-flexible mode cannot carry {0}: its spatial layers have different temporal structures"
    )]
    Vp9NonFlexibleTemporalShift(&'static str),
    /// VP8 temporal layer ID does not fit in 2 bits.
    #[error("VP8 TID {0} does not fit two bits")]
    Vp8TemporalIdOutOfRange(u8),
    /// VP8 key picture index does not fit in 5 bits.
    #[error("VP8 KEYIDX {0} does not fit five bits")]
    Vp8KeyIdxOutOfRange(u8),
    /// Invalid VP9 scalability structure.
    #[error("VP9 scalability structure: {0}")]
    InvalidVp9ScalabilityStructure(&'static str),
    /// Invalid VP9 payloader frame metadata or input.
    #[error("VP9 payloader: {0}")]
    InvalidVp9PayloaderInput(String),
    /// Invalid VP9 superframe index or frame list.
    #[error("VP9 superframe: {0}")]
    InvalidVp9Superframe(&'static str),

    // Telephone-event (RFC 4733) and tone errors
    /// Telephone-event volume exceeds 6-bit maximum (63).
    #[error("telephone-event volume {volume} exceeds {max}")]
    TelephoneEventVolumeOutOfRange {
        /// Observed volume.
        volume: u8,
        /// Maximum allowed volume (63).
        max: u8,
    },
    /// Telephone-event operation requires at least one event.
    #[error("telephone-event payload needs at least one event")]
    TelephoneEventEmpty,
    /// Invalid telephone-event `a=fmtp` event list or range.
    #[error("invalid telephone-event list: {0}")]
    TelephoneEventInvalidList(String),
    /// Cannot start a new telephone event while one is already in progress.
    #[error("a telephone event is already in progress")]
    TelephoneEventAlreadyInProgress,
    /// Telephone event code is not permitted by the receiver's negotiated event set.
    #[error("telephone event {0} is not in the receiver's event list")]
    TelephoneEventNotAllowed(u8),
    /// Attempted to update or end a telephone event when none is in progress.
    #[error("no telephone event in progress")]
    TelephoneEventNotInProgress,
    /// Telephone-event duration is smaller than what was already reported.
    #[error("telephone-event duration {duration} is below the {reported} already reported")]
    TelephoneEventDurationRegressed {
        /// Requested total duration.
        duration: u32,
        /// Duration already reported.
        reported: u32,
    },
    /// Telephone-event duration delta exceeds a single 16-bit segment (0xFFFF).
    #[error("telephone-event duration grew by more than 0xFFFF (from {reported} to {duration})")]
    TelephoneEventDurationStepOverflow {
        /// Requested total duration.
        duration: u32,
        /// Duration already reported.
        reported: u32,
    },
    /// Telephone-event update interval is zero or exceeds 0xFFFF.
    #[error("telephone-event update interval {0} is out of range")]
    TelephoneEventInvalidInterval(u32),
    /// Packed telephone-event duration exceeds 16 bits and requires segmentation.
    #[error("telephone-event duration {0} needs segments: send it alone")]
    TelephoneEventDurationNeedsSegments(u32),
    /// Tone fields are out of RFC 4733 bounds.
    #[error("invalid RFC 4733 tone parameters")]
    InvalidTone,
    /// Tone or RED payload type exceeds 127.
    #[error("payload types {tone} / {red} exceed 127")]
    TonePayloadTypeOutOfRange {
        /// Tone payload type.
        tone: u8,
        /// RED payload type.
        red: u8,
    },
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ErrHeaderSizeInsufficient => shared::error::Error::ErrHeaderSizeInsufficient,
            Error::ErrHeaderSizeInsufficientForExtension => {
                shared::error::Error::ErrHeaderSizeInsufficientForExtension
            }
            Error::ErrPacketTooBig => shared::error::Error::ErrPacketTooBig,
            Error::ErrShortBuffer => shared::error::Error::ErrShortBuffer,
            other => shared::error::Error::Rtp(shared::error::StdError(Box::new(other))),
        }
    }
}
