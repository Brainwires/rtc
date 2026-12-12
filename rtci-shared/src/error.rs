//! The error type shared across the stack.
//!
//! One [`Error`](crate::error::Error) enum spans every layer — buffers, UDP, ICE, DTLS, SCTP, SRTP, RTP/RTCP, SDP and
//! the data channel — so a value can propagate from the innermost codec to the application
//! without conversion at each boundary. The higher-level crates re-export it, which is why an
//! application only ever imports one error type.
#![allow(dead_code)]

use std::io;
use std::net;
use std::num::ParseIntError;
use std::string::FromUtf8Error;
use std::time::SystemTimeError;
use substring::Substring;
use thiserror::Error;

/// A type alias for `std::result::Result` with this crate's [`enum@Error`] type.
pub type Result<T> = std::result::Result<T, Error>;

/// Unified error type for all WebRTC sub-protocols.
///
/// Aggregates errors from every layer of the WebRTC stack — buffers, RTP/RTCP,
/// SRTP, STUN, TURN, ICE, DTLS, SCTP, data channels, SDP, mDNS, and the
/// top-level peer connection — into a single enum so callers only need to
/// handle one error type.
///
/// The enum is `#[non_exhaustive]`: new variants may be added in future
/// releases without a semver-breaking change.
#[derive(Error, Debug, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Buffer: full.
    #[error("buffer: full")]
    ErrBufferFull,
    /// Packet too big.
    #[error("packet too big")]
    ErrPacketTooBig,
    /// I/O timeout.
    #[error("i/o timeout")]
    ErrTimeout,
    /// The association's exporter secret was erased once no more exports were needed
    /// (RFC 8446 appendix E.1.4): nothing more can be exported from it.
    #[error("the exporter secret was erased: nothing more can be exported")]
    ExporterSecretForgotten,
    /// Export_keying_material hash.
    #[error("export_keying_material hash: {0}")]
    Hash(String),
    /// Mutex poison.
    #[error("mutex poison: {0}")]
    PoisonError(String),
    /// Packet received is too short.
    #[error("Packet too short to be read")]
    PacketTooShort,
    /// An RTCP CNAME given to a connection that is not 1 to 255 octets (RFC 3550 section 6.5:
    /// an SDES item's text has an 8-bit length; RFC 7022: a CNAME names its source).
    #[error("an RTCP CNAME must be 1 to 255 octets long")]
    ErrRtcpCnameLength,
    /// Invalid packet version.
    #[error("Invalid packet version")]
    BadVersion,
    /// Invalid bitrate.
    #[error("Invalid bitrate")]
    InvalidBitrate,
    //RTP errors
    /// RTP header size insufficient.
    #[error("RTP header size insufficient")]
    ErrHeaderSizeInsufficient,
    /// RTP header size insufficient for extension.
    #[error("RTP header size insufficient for extension")]
    ErrHeaderSizeInsufficientForExtension,
    /// No such SRTP Profile.
    #[error("no such SRTP Profile")]
    ErrNoSuchSrtpProfile,
    /// Failed to verify auth tag.
    #[error("failed to verify auth tag")]
    ErrFailedToVerifyAuthTag,
    /// Packet is too short to be RTP packet.
    #[error("packet is too short to be RTP packet")]
    ErrTooShortRtp,
    /// Packet is too short to be RTCP packet.
    #[error("packet is too short to be RTCP packet")]
    ErrTooShortRtcp,
    /// Exceeded the maximum number of packets.
    #[error("exceeded the maximum number of packets")]
    ErrExceededMaxPackets,
    /// Index_over_kdr > 0 is not supported yet.
    #[error("index_over_kdr > 0 is not supported yet")]
    UnsupportedIndexOverKdr,
    /// Invalid master key length for AES_256_cm.
    #[error("invalid master key length for aes_256_cm")]
    InvalidMasterKeyLength,
    /// Invalid master salt length for AES_256_cm.
    #[error("invalid master salt length for aes_256_cm")]
    InvalidMasterSaltLength,
    /// Out_len > 32 is not supported for AES_256_cm.
    #[error("out_len > 32 is not supported for aes_256_cm")]
    UnsupportedOutLength,
    /// SRTP Master Key must be len , got.
    #[error("SRTP Master Key must be len {0}, got {1}")]
    SrtpMasterKeyLength(usize, usize),
    /// SRTP Salt must be len , got.
    #[error("SRTP Salt must be len {0}, got {1}")]
    SrtpSaltLength(usize, usize),
    /// SRTP SSRC= index=: duplicated.
    #[error("srtp ssrc={0} index={1}: duplicated")]
    SrtpSsrcDuplicated(u32, u16),
    /// SRTP SSRC= seq=: this packet index was already used to encrypt (RFC 3711 Section 3.3.1).
    #[error("srtp ssrc={0} seq={1}: packet index already used for encryption")]
    SrtpIndexReused(u32, u16),
    /// SRTP/SRTCP SSRC refused: the context already holds state for the maximum number of SSRCs.
    #[error("srtp ssrc={0}: refused, the context already tracks {1} SSRCs")]
    SrtpTooManySsrcs(u32, usize),
    /// Srtcp SSRC= index=: duplicated.
    #[error("srtcp ssrc={0} index={1}: duplicated")]
    SrtcpSsrcDuplicated(u32, usize),
    /// Too short SRTP packet: only bytes, expected > bytes.
    #[error("too short SRTP packet: only {0} bytes, expected > {1} bytes")]
    SrtpTooSmall(usize, usize),
    /// Too short SRTCP packet: only bytes, expected > bytes.
    #[error("too short SRTCP packet: only {0} bytes, expected > {1} bytes")]
    SrtcpTooSmall(usize, usize),
    /// Failed to verify RTP auth tag.
    #[error("failed to verify rtp auth tag")]
    RtpFailedToVerifyAuthTag,
    /// Failed to verify RTCP auth tag.
    #[error("failed to verify rtcp auth tag")]
    RtcpFailedToVerifyAuthTag,
    //STUN errors
    /// Attribute not found.
    #[error("attribute not found")]
    ErrAttributeNotFound,
    /// Unexpected EOF.
    #[error("unexpected EOF")]
    ErrUnexpectedEof,
    /// Attribute size overflow.
    #[error("attribute size overflow")]
    ErrAttributeSizeOverflow,
    /// Integrity check failed.
    #[error("integrity check failed")]
    ErrIntegrityMismatch,
    /// Fingerprint check failed.
    #[error("fingerprint check failed")]
    ErrFingerprintMismatch,
    /// Invalid URL.
    #[error("invalid url")]
    ErrInvalidUrl,
    /// Unknown scheme type.
    #[error("unknown scheme type")]
    ErrSchemeType,
    /// Invalid hostname.
    #[error("invalid hostname")]
    ErrHost,
    /// No binding found for channel.
    #[error("no binding found for channel")]
    ErrChannelBindNotFound,
    /// STUN server address is not set for the client.
    #[error("STUN server address is not set for the client")]
    ErrStunserverAddressNotSet,
    /// Non-STUN message from STUN server.
    #[error("non-STUN message from STUN server")]
    ErrNonStunmessage,
    /// Unexpected STUN request message.
    #[error("unexpected STUN request message")]
    ErrUnexpectedStunrequestMessage,
    /// Channel number not in [0x4000, 0x7FFF].
    #[error("channel number not in [0x4000, 0x7FFF]")]
    ErrInvalidChannelNumber,
    /// ChannelData length != len(Data).
    #[error("channelData length != len(Data)")]
    ErrBadChannelDataLength,
    /// Invalid value for requested family attribute.
    #[error("invalid value for requested family attribute")]
    ErrInvalidRequestedFamilyValue,
    /// Use of closed network connection.
    #[error("use of closed network connection")]
    ErrClosed,
    /// Failed to refresh allocation.
    #[error("failed to refresh allocation")]
    ErrFailedToRefreshAllocation,
    /// Too short buffer.
    #[error("too short buffer")]
    ErrShortBuffer,
    /// Allocations must not be created with nil turnSocket.
    #[error("allocations must not be created with nil turnSocket")]
    ErrNilTurnSocket,
    /// Unhandled STUN packet.
    #[error("unhandled STUN packet")]
    ErrUnhandledStunpacket,
    /// Unable to handle send-indication, no permission added.
    #[error("unable to handle send-indication, no permission added")]
    ErrNoPermission,
    // ICE errors
    /// Indicates an error with Unknown info.
    #[error("Unknown type")]
    ErrUnknownType,
    /// Indicates query arguments are provided in a STUN URL.
    #[error("queries not supported in stun address")]
    ErrStunQuery,
    /// Indicates an malformed query is provided.
    #[error("invalid query")]
    ErrInvalidQuery,
    /// Indicates malformed port is provided.
    #[error("url parse: invalid port number")]
    ErrPort,
    /// Indicates local username fragment insufficient bits are provided.
    /// Have to be at least 24 bits long.
    #[error("local username fragment is less than 24 bits long")]
    ErrLocalUfragInsufficientBits,
    /// Indicates local passoword insufficient bits are provided.
    /// Have to be at least 128 bits long.
    #[error("local password is less than 128 bits long")]
    ErrLocalPwdInsufficientBits,
    /// A local username fragment longer than 32 characters (RFC 8839 section 5.4: "MUST NOT
    /// send") or with a character that is not an `ice-char` (letters, digits, `+`, `/`).
    #[error("local username fragment is longer than 32 characters or not made of ice-chars")]
    ErrLocalUfragInvalid,
    /// A local password longer than 256 characters or with a character that is not an
    /// `ice-char` (RFC 8839 section 5.4).
    #[error("local password is longer than 256 characters or not made of ice-chars")]
    ErrLocalPwdInvalid,
    /// A local server-reflexive, peer-reflexive or relayed candidate without its related
    /// address (RFC 8839 section 5.1: `raddr` and `rport` "MUST be present" for them).
    #[error("a local srflx, prflx or relay candidate has no related address")]
    ErrLocalCandidateWithoutRelatedAddress,
    /// Indicates an unsupported transport type was provided.
    #[error("invalid transport protocol type")]
    ErrProtoType,
    /// Indicates agent was started with an empty remote ufrag.
    #[error("remote ufrag is empty")]
    ErrRemoteUfragEmpty,
    /// Indicates agent was started with an empty remote pwd.
    #[error("remote pwd is empty")]
    ErrRemotePwdEmpty,
    /// Indicates agent was give TURN URL with an empty Password.
    #[error("password is empty")]
    ErrPasswordEmpty,
    /// Indicates we were unable to parse a candidate address.
    #[error("failed to parse address")]
    ErrAddressParseFailed,
    /// Indicates that non host candidates were selected for a lite agent.
    #[error("lite agents must only use host candidates")]
    ErrLiteUsingNonHostCandidates,
    /// Indicates that one or more URL was provided to the agent but no host candidate required them.
    #[error("agent does not need URL with selected candidate types")]
    ErrUselessUrlsProvided,
    /// Indicates that the specified NAT1To1IPCandidateType is unsupported.
    #[error("unsupported 1:1 NAT IP candidate type")]
    ErrUnsupportedNat1to1IpCandidateType,
    /// Indicates that the given 1:1 NAT IP mapping is invalid.
    #[error("invalid 1:1 NAT IP mapping")]
    ErrInvalidNat1to1IpMapping,
    /// IPNotFound in NAT1To1IPMapping.
    #[error("external mapped IP not found")]
    ErrExternalMappedIpNotFound,
    /// Indicates that the mDNS gathering cannot be used along with 1:1 NAT IP mapping for host
    /// candidate.
    #[error("mDNS gathering cannot be used with 1:1 NAT IP mapping for host candidate")]
    ErrMulticastDnsWithNat1to1IpMapping,
    /// Indicates that 1:1 NAT IP mapping for host candidate is requested, but the host candidate
    /// type is disabled.
    #[error("1:1 NAT IP mapping for host candidate ineffective")]
    ErrIneffectiveNat1to1IpMappingHost,
    /// Indicates that 1:1 NAT IP mapping for srflx candidate is requested, but the srflx candidate
    /// type is disabled.
    #[error("1:1 NAT IP mapping for srflx candidate ineffective")]
    ErrIneffectiveNat1to1IpMappingSrflx,
    /// Indicates an invalid MulticastDNSHostName.
    #[error("invalid mDNS HostName, must end with .local and can only contain a single '.'")]
    ErrInvalidMulticastDnshostName,
    /// Indicates Restart was called when Agent is in GatheringStateGathering.
    #[error("ICE Agent can not be restarted when gathering")]
    ErrRestartWhenGathering,
    /// Attribute not long enough to be ICE candidate.
    #[error("attribute not long enough to be ICE candidate")]
    ErrAttributeTooShortIceCandidate,
    /// Could not parse component.
    #[error("could not parse component")]
    ErrParseComponent,
    /// Could not parse priority.
    #[error("could not parse priority")]
    ErrParsePriority,
    /// Could not parse related addresses.
    #[error("could not parse related addresses")]
    ErrParseRelatedAddr,
    /// Could not parse type.
    #[error("could not parse type")]
    ErrParseType,
    /// Unknown candidate type.
    #[error("unknown candidate type")]
    ErrUnknownCandidateType,
    /// Unable to determine networkType.
    #[error("unable to determine networkType")]
    ErrDetermineNetworkType,
    /// Username mismatch.
    #[error("username mismatch")]
    ErrMismatchUsername,
    /// URL parse: relative URL without a base.
    #[error("url parse: relative URL without a base")]
    ErrUrlParse,
    // DTLS errors
    /// Conn is closed.
    #[error("conn is closed")]
    ErrConnClosed,
    /// No certificate provided.
    #[error("no certificate provided")]
    ErrInvalidCertificate,
    /// Invalid or unknown cipher suite.
    #[error("invalid or unknown cipher suite")]
    ErrInvalidCipherSuite,
    /// Invalid hash algorithm.
    #[error("invalid hash algorithm")]
    ErrInvalidHashAlgorithm,
    /// Connection can not be created, no CipherSuites satisfy this Config.
    #[error("connection can not be created, no CipherSuites satisfy this Config")]
    ErrNoAvailableCipherSuites,
    /// SRTP support was requested but server did not respond with use_SRTP extension.
    #[error("SRTP support was requested but server did not respond with use_srtp extension")]
    ErrRequestedButNoSrtpExtension,
    /// INIT ACK Advertised Receiver Window Credit (a_rwnd) must be >= 1500.
    #[error("INIT ACK Advertised Receiver Window Credit (a_rwnd) must be >= 1500")]
    ErrInitAdvertisedReceiver1500,
    /// Checksum mismatch theirs.
    #[error("checksum mismatch theirs")]
    ErrChecksumMismatch,
    /// Try again.
    #[error("try again")]
    ErrTryAgain,
    /// There already exists a stream with identifier.
    #[error("there already exists a stream with identifier")]
    ErrStreamAlreadyExist,
    /// Outbound packet larger than maximum message size.
    #[error("outbound packet larger than maximum message size")]
    ErrOutboundPacketTooLarge,
    /// A data channel message over the 16 KB a sender keeps to on an SCTP association without
    /// user message interleaving (RFC 8831 section 6.6), which is every association with a
    /// peer that does not announce I-DATA (RFC 8260), current browsers among them.
    #[error(
        "a {size} byte message is over the {limit} byte limit of an SCTP association without \
         message interleaving (RFC 8831 section 6.6: the peer did not announce I-DATA); \
         SettingEngineBuilder::with_sctp_message_size_limit_without_interleaving(false) lifts it \
         up to the peer's max-message-size"
    )]
    ErrMessageTooLargeWithoutInterleaving {
        /// The size of the message refused.
        size: usize,
        /// The limit, `maxMessageSize` (16384).
        limit: u32,
    },
    /// Stream closed.
    #[error("Stream closed")]
    ErrStreamClosed,
    /// Stream not existed.
    #[error("Stream not existed")]
    ErrStreamNotExisted,
    /// Association not existed.
    #[error("Association not existed")]
    ErrAssociationNotExisted,
    /// Invalid SystemTime.
    #[error("Invalid SystemTime")]
    ErrInvalidSystemTime,
    /// Max Data Channel ID.
    #[error("Max Data Channel ID")]
    ErrMaxDataChannelID,
    //Data Channel
    /// DataChannel message is not long enough to determine type: (expected: , actual: ).
    #[error(
        "DataChannel message is not long enough to determine type: (expected: {expected}, actual: {actual})"
    )]
    UnexpectedEndOfBuffer {
        /// The number of bytes the parser required.
        expected: usize,
        /// The number of bytes actually available.
        actual: usize,
    },
    /// Unknown MessageType.
    #[error("Unknown MessageType {0}")]
    InvalidMessageType(u8),
    /// Unknown ChannelType.
    #[error("Unknown ChannelType {0}")]
    InvalidChannelType(u8),
    /// Unknown PayloadProtocolIdentifier.
    #[error("Unknown PayloadProtocolIdentifier {0}")]
    InvalidPayloadProtocolIdentifier(u8),
    /// IVF signature mismatch.
    #[error("IVF signature mismatch")]
    ErrSignatureMismatch,
    /// IVF version unknown, parser may not parse correctly.
    #[error("IVF version unknown, parser may not parse correctly")]
    ErrUnknownIVFVersion,
    /// File not opened.
    #[error("file not opened")]
    ErrFileNotOpened,
    /// Bad header signature.
    #[error("bad header signature")]
    ErrBadIDPageSignature,
    /// Wrong header, expected beginning of stream.
    #[error("wrong header, expected beginning of stream")]
    ErrBadIDPageType,
    /// Payload for id page must be 19 bytes.
    #[error("payload for id page must be 19 bytes")]
    ErrBadIDPageLength,
    /// Bad payload signature.
    #[error("bad payload signature")]
    ErrBadIDPagePayloadSignature,
    /// Bad OpusTags signature.
    #[error("bad OpusTags signature")]
    ErrBadOpusTagsSignature,
    /// Unsupported channel mapping family.
    #[error("unsupported channel mapping family")]
    ErrUnsupportedChannelMappingFamily,
    /// Data is not a H264 bitstream.
    #[error("data is not a H264 bitstream")]
    ErrDataIsNotH264Stream,
    /// Data is not a H265 bitstream.
    #[error("data is not a H265 bitstream")]
    ErrDataIsNotH265Stream,
    /// Io EOF.
    #[error("Io EOF")]
    ErrIoEOF,
    //RTC
    /// ErrConnectionClosed indicates an operation executed after connection
    /// has already been closed.
    #[error("connection closed")]
    ErrConnectionClosed,
    /// ErrDataChannelClosed indicates an operation executed when the data
    /// channel is not (yet) open or closed.
    #[error("data channel closed")]
    ErrDataChannelClosed,
    /// ErrDataChannelNotOpen indicates a send was attempted on a data channel
    /// whose underlying SCTP stream has not been established yet — its
    /// `ready_state` is still `connecting`. Wait for the channel to open.
    #[error("data channel is not open yet")]
    ErrDataChannelNotOpen,
    /// ErrDataChannelStreamIdNotAssigned indicates an operation that needs the channel's SCTP
    /// stream identifier ran before one was assigned.
    ///
    /// A data channel announced in-band has no stream identifier until the SCTP connected
    /// procedure assigns one, because RFC 8832 section 6 ties its parity to the DTLS role:
    /// even for the client, odd for the server. Until that role is resolved there is no
    /// correct identifier to pick, so the channel carries none rather than a guess.
    #[error("data channel stream identifier has not been assigned yet")]
    ErrDataChannelStreamIdNotAssigned,
    /// ErrDataChannelNonExist indicates an operation executed when the data
    /// channel not existed.
    #[error("data channel not existed")]
    ErrDataChannelNotExisted,
    /// ErrCertificateExpired indicates that an x509 certificate has expired.
    #[error("x509Cert expired")]
    ErrCertificateExpired,
    /// An ICE server with no url (W3C "set a configuration": "If urls is empty, throw a
    /// SyntaxError").
    #[error("an ICE server has no url")]
    ErrNoIceServerUrls,
    /// ErrNoTurnCredentials indicates that a TURN server URL was provided
    /// without required credentials.
    #[error("turn server credentials required")]
    ErrNoTurnCredentials,
    /// ErrExistingTrack indicates that a track already exists.
    #[error("track not existed")]
    ErrTrackNotExisted,
    /// ErrModifyingPeerIdentity indicates that an attempt to modify
    /// PeerIdentity was made after PeerConnection has been initialized.
    #[error("peerIdentity cannot be modified")]
    ErrModifyingPeerIdentity,
    /// ErrModifyingCertificates indicates that an attempt to modify
    /// Certificates was made after PeerConnection has been initialized.
    #[error("certificates cannot be modified")]
    ErrModifyingCertificates,
    /// ErrNonCertificate indicates that there is no certificate
    #[error("no certificate")]
    ErrNonCertificate,
    /// ErrModifyingBundlePolicy indicates that an attempt to modify
    /// BundlePolicy was made after PeerConnection has been initialized.
    #[error("bundle policy cannot be modified")]
    ErrModifyingBundlePolicy,
    /// ErrModifyingRTCPMuxPolicy indicates that an attempt to modify
    /// RTCPMuxPolicy was made after PeerConnection has been initialized.
    #[error("rtcp mux policy cannot be modified")]
    ErrModifyingRTCPMuxPolicy,
    /// ErrModifyingICECandidatePoolSize indicates that an attempt to modify
    /// ICECandidatePoolSize was made after PeerConnection has been initialized.
    #[error("ice candidate pool size cannot be modified")]
    ErrModifyingICECandidatePoolSize,
    /// ErrRetransmitsOrPacketLifeTime indicates that an attempt to create a data
    /// channel was made with both options max_packet_life_time and max_retransmits
    /// set together. Such configuration is not supported by the specification
    /// and is mutually exclusive.
    #[error("both max_packet_life_time and max_retransmits was set")]
    ErrRetransmitsOrPacketLifeTime,
    /// ErrCodecNotFound is returned when a codec search to the Media Engine fails
    #[error("codec not found")]
    ErrCodecNotFound,
    /// ErrNoRemoteDescription indicates that an operation was rejected because
    /// the remote description is not set
    #[error("remote description is not set")]
    ErrNoRemoteDescription,
    /// ErrIceCandidateMediaSectionNotFound indicates that the sdpMid or sdpMLineIndex of a
    /// remote candidate names no media section of the remote description
    #[error(
        "no media section of the remote description matches the candidate's sdpMid or sdpMLineIndex"
    )]
    ErrIceCandidateMediaSectionNotFound,
    /// ErrIceCandidateUsernameFragmentMismatch indicates that the usernameFragment of a remote
    /// candidate is not the ice-ufrag of its media section in the remote description
    #[error("the candidate's usernameFragment is not its media section's ice-ufrag")]
    ErrIceCandidateUsernameFragmentMismatch,
    /// ErrSessionDescriptionInvalidIceCredentials indicates set_remote_description was called
    /// with an ice-ufrag or ice-pwd that is not RFC 8839 §5.4 syntax (4 to 256, or 22 to 256,
    /// ice-chars: ALPHA, DIGIT, "+" and "/")
    #[error(
        "set_remote_description called with an ice-ufrag or ice-pwd that isn't RFC 8839 syntax"
    )]
    ErrSessionDescriptionInvalidIceCredentials,
    /// ErrIncorrectSignalingState indicates that the signaling state of PeerConnection is not correct
    #[error("operation can not be run in current signaling state")]
    ErrIncorrectSignalingState,
    /// ErrProtocolTooLarge indicates that value given for a DataChannelInit protocol is
    /// longer then 65535 bytes
    #[error("protocol is larger then 65535 bytes")]
    ErrProtocolTooLarge,
    /// ErrLabelTooLarge indicates that the label given for a data channel is longer than the
    /// 65535 bytes a DATA_CHANNEL_OPEN can carry (RFC 8832 section 5.1)
    #[error("label is larger than 65535 bytes")]
    ErrLabelTooLarge,
    /// An SRTP or SRTCP replay window of 1 to 63 packets (RFC 3711 section 3.3.2: at least 64).
    #[error("the {0} replay window of {1} packets is below the 64 RFC 3711 requires")]
    ErrSrtpReplayWindowTooSmall(&'static str, usize),
    /// W3C `OperationError`, with what failed.
    #[error("OperationError: {0}")]
    ErrOperationError(String),
    /// A character `insertDTMF` does not take (W3C: an `InvalidCharacterError`).
    #[error("{0:?} is not a DTMF tone")]
    ErrDtmfInvalidCharacter(char),
    /// A send would take a data channel's `bufferedAmount` above the SCTP transport's
    /// `[[MaxBufferSize]]` (W3C `send()`: an `OperationError`).
    #[error("the data channel's send buffer is full")]
    ErrDataChannelBufferFull,
    /// A negotiated data channel id at or above the connected SCTP transport's `maxChannels`
    /// (W3C createDataChannel: an `OperationError`).
    #[error("the data channel id is not below the SCTP transport's maxChannels")]
    ErrDataChannelIdAboveMaxChannels,
    /// ErrDataChannelIdInUse indicates that a data channel was created with a negotiated id
    /// whose SCTP stream already carries a data channel (RFC 8831 section 6.5)
    #[error("data channel id is already in use")]
    ErrDataChannelIdInUse,
    /// ErrSessionDescriptionNoFingerprint indicates set_remote_description was called with a SessionDescription that has no
    /// fingerprint
    #[error("set_remote_description called with no fingerprint")]
    ErrSessionDescriptionNoFingerprint,
    /// ErrSessionDescriptionInvalidFingerprint indicates set_remote_description was called with a SessionDescription that
    /// has an invalid fingerprint
    #[error("set_remote_description called with an invalid fingerprint")]
    ErrSessionDescriptionInvalidFingerprint,
    /// ErrSessionDescriptionConflictingFingerprints indicates set_remote_description was called with a SessionDescription that
    /// has an conflicting fingerprints
    #[error("set_remote_description called with multiple conflicting fingerprint")]
    ErrSessionDescriptionConflictingFingerprints,
    /// ErrSessionDescriptionInvalidSetup indicates set_remote_description was called with a SessionDescription whose
    /// `a=setup` value is not `active`, `passive` or `actpass` (RFC 4145 section 4; RFC 8842 section 5.1 bars
    /// `holdconn` from DTLS), or whose sections give different values for the one transport
    #[error("set_remote_description called with an invalid setup attribute")]
    ErrSessionDescriptionInvalidSetup,
    /// ErrSessionDescriptionInvalidTlsId indicates set_remote_description was called with a SessionDescription whose
    /// `a=tls-id` value is not 20 to 255 characters of the RFC 8842 section 4 alphabet, or whose sections give
    /// different values for the one transport
    #[error("set_remote_description called with an invalid tls-id attribute")]
    ErrSessionDescriptionInvalidTlsId,
    /// ErrInvalidIdentityAssertion indicates an `a=identity` value that does not follow RFC 8827 section 5
    #[error("invalid identity assertion")]
    ErrInvalidIdentityAssertion,
    /// ErrSessionDescriptionMissingIceUfrag indicates set_remote_description was called with a SessionDescription that
    /// is missing an ice-ufrag value
    #[error("set_remote_description called with no ice-ufrag")]
    ErrSessionDescriptionMissingIceUfrag,
    /// ErrSessionDescriptionMissingIcePwd indicates set_remote_description was called with a SessionDescription that
    /// is missing an ice-pwd value
    #[error("set_remote_description called with no ice-pwd")]
    ErrSessionDescriptionMissingIcePwd,
    /// ErrSessionDescriptionConflictingIceUfrag  indicates set_remote_description was called with a SessionDescription that
    /// contains multiple conflicting ice-ufrag values
    #[error("set_remote_description called with multiple conflicting ice-ufrag values")]
    ErrSessionDescriptionConflictingIceUfrag,
    /// ErrSessionDescriptionConflictingIcePwd indicates set_remote_description was called with a SessionDescription that
    /// contains multiple conflicting ice-pwd values
    #[error("set_remote_description called with multiple conflicting ice-pwd values")]
    ErrSessionDescriptionConflictingIcePwd,
    /// ErrSessionDescriptionMissingCryptex indicates set_remote_description was called, under
    /// the `Require` RTP header encryption policy, with a SessionDescription that has an RTP
    /// media section without Cryptex (RFC 9335 `a=cryptex`)
    #[error("set_remote_description called without a=cryptex while header encryption is required")]
    ErrSessionDescriptionMissingCryptex,
    /// ErrNoSRTPProtectionProfile indicates that the DTLS handshake completed and no SRTP Protection Profile was chosen
    #[error("DTLS Handshake completed and no SRTP Protection Profile was chosen")]
    ErrNoSRTPProtectionProfile,
    /// Invalid state error.
    #[error("Invalid state error")]
    InvalidStateError,
    /// Invalid modification error.
    #[error("Invalid modification error")]
    InvalidModificationError,
    /// Not found error: an argument names an object the callee does not have (W3C
    /// `NotFoundError`), such as a candidate pair that is not on the ICE agent's list.
    #[error("Not found error")]
    NotFoundError,
    /// Invalid access error: an argument names something that is not the object's (W3C
    /// `InvalidAccessError`), such as a statistics selector that is not a sender or receiver
    /// of the peer connection.
    #[error("Invalid access error")]
    InvalidAccessError,
    /// Range error.
    #[error("Range error {0}")]
    RangeError(String),
    /// Type error: an argument is not a value the operation takes (W3C / WebIDL `TypeError`).
    #[error("Type error {0}")]
    TypeError(String),
    /// Media Capture `OverconstrainedError`: constraints that cannot be satisfied, naming the
    /// constraint (W3C mediacapture-main 4.3.3 applyConstraints; webrtc-pc 9.3.1: always for
    /// the video properties of a remote track).
    #[error("Overconstrained: {0}")]
    OverconstrainedError(String),
    /// draft-ietf-avtcore-rtp-sframe-03 section 6: the section's SFrame offer was answered
    /// without `a=sframe`; its media is not sent (no unencrypted fallback).
    #[error("SFrame was offered and the answer refused it: no media is sent")]
    ErrSFrameRefused,
    /// A session description that does not parse (W3C webrtc-pc section 11.1, an `RTCError`
    /// with `errorDetail` `sdp-syntax-error`): what the SDP parser found, and on which line.
    #[error("SDP syntax error{}: {error}", .line_number.map(|n| format!(" on line {n}")).unwrap_or_default())]
    SdpSyntaxError {
        /// The line the error is about, from 1; `None` when it is about the whole description.
        line_number: Option<usize>,
        /// The parser's error.
        error: Box<Error>,
    },
    /// ErrSenderWithNoCodecs indicates that a RTPSender was created without any codecs. To send media the MediaEngine needs at
    /// least one configured codec.
    #[error("unable to populate media section, RTPSender created with no codecs")]
    ErrSenderWithNoCodecs,
    /// ErrSenderWithNoSSRCs indicates that a RTPSender was created without any SSRRs. To send media the Sender needs at
    /// least one configured ssrc.
    #[error("unable to populate media section, RTPSender created with no ssrcs")]
    ErrSenderWithNoSSRCs,
    /// ErrRTPSenderNewTrackHasIncorrectKind indicates that the new track is of a different kind than the previous/original
    #[error("new track must be of the same kind as previous")]
    ErrRTPSenderNewTrackHasIncorrectKind,
    /// ErrNoPayloaderForCodec indicates that the requested codec does not have a payloader
    #[error("the requested codec does not have a payloader")]
    ErrNoPayloaderForCodec,
    /// ErrRegisterHeaderExtensionInvalidDirection indicates that a extension was registered with different
    /// directions for two different calls.
    #[error("a header extension must be registered with the same direction each time")]
    ErrRegisterHeaderExtensionInvalidDirection,
    /// Invalid direction.
    #[error("invalid direction")]
    ErrInvalidDirection,
    /// ErrRegisterHeaderExtensionNoFreeID indicates that there was no extension ID available which
    /// in turn means that all 254 ids an RTP header can carry (1 to 14, and 16 to 255 in the
    /// two-byte form, RFC 8285) have been used.
    #[error(
        "no header extension ID was free to use (the maximum of 254 extensions have been registered)"
    )]
    ErrRegisterHeaderExtensionNoFreeID,
    /// The DTLS transport has not started yet.
    #[error("the DTLS transport has not started yet")]
    ErrDtlsTransportNotStarted,
    /// Attempted to start DTLSTransport that is not in new state.
    #[error("attempted to start DTLSTransport that is not in new state")]
    ErrInvalidDTLSStart,
    /// Remote certificate does not match any fingerprint.
    #[error("remote certificate does not match any fingerprint")]
    ErrNoMatchingCertificateFingerprint,
    /// Unsupported fingerprint algorithm.
    #[error("unsupported fingerprint algorithm")]
    ErrUnsupportedFingerprintAlgorithm,
    /// Unknown candidate type.
    #[error("unknown candidate type")]
    ErrICECandidateTypeUnknown,
    /// New SDP does not match previous offer.
    #[error("new sdp does not match previous offer")]
    ErrSDPDoesNotMatchOffer,
    /// New SDP does not match previous answer.
    #[error("new sdp does not match previous answer")]
    ErrSDPDoesNotMatchAnswer,
    /// A remote answer does not answer the pending local offer (RFC 3264 section 6, RFC 9429
    /// section 5.8.3): the text names the media section and what differs.
    #[error("the answer does not match the offer: {0}")]
    ErrAnswerDoesNotMatchOffer(String),
    /// Provided value is not a valid enum value of type SDPType.
    #[error("provided value is not a valid enum value of type SDPType")]
    ErrPeerConnSDPTypeInvalidValue,
    /// Invalid SDP type supplied to SetLocalDescription.
    #[error("invalid SDP type supplied to SetLocalDescription()")]
    ErrPeerConnSDPTypeInvalidValueSetLocalDescription,
    /// RemoteDescription contained media section without mid value.
    #[error("remoteDescription contained media section without mid value")]
    ErrPeerConnRemoteDescriptionWithoutMidValue,
    /// LocalDescription contained media section without mid value.
    #[error("localDescription contained media section without mid value")]
    ErrPeerConnLocalDescriptionWithoutMidValue,
    /// LocalDescription has not been set yet.
    #[error("localDescription has not been set yet")]
    ErrPeerConnLocalDescriptionNil,
    /// Add_transceiver_from_kind currently only supports recvonly.
    #[error("add_transceiver_from_kind currently only supports recvonly")]
    ErrPeerConnAddTransceiverFromKindSupport,
    /// Add_transceiver_from_track currently only supports sendonly and sendrecv.
    #[error("add_transceiver_from_track currently only supports sendonly and sendrecv")]
    ErrPeerConnAddTransceiverFromTrackSupport,
    /// Cannot find transceiver with mid.
    #[error("cannot find transceiver with mid")]
    ErrPeerConnTransceiverMidNil,
    /// No trackStreams found for SSRC.
    #[error("no trackStreams found for SSRC")]
    ErrRTPReceiverForSSRCTrackStreamNotFound,
    /// No trackStreams found for RID.
    #[error("no trackStreams found for RID")]
    ErrRTPReceiverForRIDTrackStreamNotFound,
    /// RTPSender not existed.
    #[error("RTPSender not existed")]
    ErrRTPSenderNotExisted,
    /// Sender Track has been removed or replaced to nil.
    #[error("Sender Track has been removed or replaced to nil")]
    ErrRTPSenderTrackRemoved,
    /// Sender cannot add encoding as rid is empty.
    #[error("Sender cannot add encoding as rid is empty")]
    ErrRTPSenderRidNil,
    /// No `a=imageattr recv` line of the remote description can be satisfied for the
    /// resolution the encoder produces (RFC 9429 section 3.6.2): the encoding is not to be
    /// sent.
    #[error("no a=imageattr line of the remote description can be satisfied")]
    ErrImageAttrUnsatisfiable,
    /// Sender cannot add encoding as there is no base track.
    #[error("Sender cannot add encoding as there is no base track")]
    ErrRTPSenderNoBaseEncoding,
    /// Sender cannot add encoding as provided track does not match base track.
    #[error("Sender cannot add encoding as provided track does not match base track")]
    ErrRTPSenderBaseEncodingMismatch,
    /// Sender cannot encoding due to RID collision.
    #[error("Sender cannot encoding due to RID collision")]
    ErrRTPSenderRIDCollision,
    /// Two streams of a sender's encodings (a media, RTX or FEC SSRC) name the same SSRC: RFC
    /// 4588 section 4, "the original and retransmission streams ... MUST use two different
    /// SSRC values"; RFC 3550 section 8, one SSRC per source.
    #[error("sender encodings name SSRC {0} for more than one stream")]
    ErrRTPSenderSsrcCollision(u32),
    /// The application wrote RTCP feedback its section did not negotiate (RFC 4585 section
    /// 4.2, RFC 5104 section 7.2): the `a=rtcp-fb` type and parameter it needs.
    #[error("RTCP feedback `{0} {1}` was not negotiated for the stream")]
    ErrRTCPFeedbackNotNegotiated(String, String),
    /// An encoding's rid is not 1 to 255 alphanumeric characters (RFC 8852 section 3.1, the
    /// RtpStreamId the rid is sent as; RFC 8851 section 10).
    #[error("Sender cannot add encoding as its rid is not 1 to 255 alphanumeric characters")]
    ErrRTPSenderRidInvalid,
    /// An encoding names an SSRC another local stream of the connection has, or names one
    /// twice: every local stream is protected under the one SRTP master key, and two with the
    /// same SSRC would share a keystream (RFC 3711 sections 8 and 9.1, RFC 5764 section 3).
    #[error("Sender cannot use SSRC {0}: another local stream has it")]
    ErrRTPSenderSsrcTaken(u32),
    /// `RTCPeerConnection::set_peer_identity` without a remote description that carries an
    /// identity assertion (RFC 8827 section 5).
    #[error("the remote description carries no identity assertion")]
    ErrNoRemoteIdentityAssertion,
    /// The fingerprints an identity provider verified do not cover every fingerprint of the
    /// remote description (RFC 8827 section 7.4).
    #[error("the verified identity does not cover every fingerprint of the remote description")]
    ErrIdentityFingerprintsNotCovered,
    /// The certificate the DTLS association authenticated is not among the fingerprints an
    /// identity provider verified (RFC 8827 section 7.4).
    #[error("the certificate in use is not among the fingerprints of the verified identity")]
    ErrIdentityCertificateNotCovered,
    /// RTPReceiver not existed.
    #[error("RTPReceiver not existed")]
    ErrRTPReceiverNotExisted,
    /// Send has already been called.
    #[error("Send has already been called")]
    ErrRTPSenderSendAlreadyCalled,
    /// RTPTransceiver not existed.
    #[error("RTPTransceiver not existed")]
    ErrRTPTransceiverNotExisted,
    /// ErrRTPSenderTrackNil.
    #[error("errRTPSenderTrackNil")]
    ErrRTPTransceiverCannotChangeMid,
    /// Unsupported codec type by this transceiver.
    #[error("unsupported codec type by this transceiver")]
    ErrRTPTransceiverCodecUnsupported,
    /// A data channel m= section without a valid `a=sctp-port` (RFC 8841 section 5).
    #[error("invalid Media Section. Data channel section without a valid a=sctp-port")]
    ErrSDPSctpPortInvalid,
    /// Invalid Media Section. Media + DataChannel both enabled.
    #[error("invalid Media Section. Media + DataChannel both enabled")]
    ErrSDPMediaSectionMediaDataChanInvalid,
    /// Invalid Media Section Track Index.
    #[error("invalid Media Section Track Index")]
    ErrSDPMediaSectionTrackInvalid,
    /// Can't rollback from stable state.
    #[error("can't rollback from stable state")]
    ErrSignalingStateCannotRollback,
    /// Invalid proposed signaling state transition.
    #[error("invalid proposed signaling state transition: {0}")]
    ErrSignalingStateProposedTransitionInvalid(String),
    /// ICETransport can only be called in ICETransportStateNew.
    #[error("ICETransport can only be called in ICETransportStateNew")]
    ErrICETransportNotInNew,
    /// A local UDP candidate on a transport address the previous DTLS association used, given
    /// for the new association that replaces it (RFC 8842 sections 5.1 and 6: a new 3-tuple).
    #[error(
        "local candidate on {0}, a transport address of the previous DTLS association: a new DTLS association needs a new local address or port (RFC 8842 section 5.1)"
    )]
    ErrICECandidateAddressOfPreviousDtlsAssociation(std::net::SocketAddr),
    /// SCTP is not established.
    #[error("SCTP is not established")]
    ErrSCTPNotEstablished,
    /// DataChannel is not opened.
    #[error("DataChannel is not opened")]
    ErrClosedPipe,
    /// SdpInvalidSyntax.
    #[error("SdpInvalidSyntax: {0}")]
    SdpInvalidSyntax(String),
    /// SdpInvalidValue.
    #[error("SdpInvalidValue: {0}")]
    SdpInvalidValue(String),
    /// A syntax error at a known offset in the input, rendered with the offending character marked.
    #[error("{} --> {} <-- {}", .s.substring(0,*.p), .s.substring(*.p, *.p+1), .s.substring(*.p+1, .s.len())
    )]
    SyntaxError {
        /// The input being parsed.
        s: String,
        /// The byte offset of the offending character in `s`.
        p: usize,
    },
    //Third Party Error
    /// Invalid PEM.
    #[error("invalid PEM: {0}")]
    InvalidPEM(String),
    /// Parse ip.
    #[error("parse ip: {0}")]
    ParseIp(#[from] net::AddrParseError),
    /// Parse int.
    #[error("parse int: {0}")]
    ParseInt(#[from] ParseIntError),
    /// An underlying I/O error.
    #[error("{0}")]
    Io(#[source] IoError),
    /// URL parse.
    #[error("url parse: {0}")]
    Url(#[from] url::ParseError),
    /// UTF-8.
    #[error("utf8: {0}")]
    Utf8(#[from] FromUtf8Error),
    /// An error from the standard library or another boxed source.
    #[error("{0}")]
    Std(#[source] StdError),
    /// Marshalling wrote a different number of bytes than `MarshalSize::marshal_size` predicted.
    #[error("marshal_to wrote {written} bytes, expected {expected}")]
    MarshalSizeMismatch {
        /// Bytes written.
        written: usize,
        /// Bytes expected.
        expected: usize,
    },
    /// Multiple errors combined into one.
    #[error("{0}")]
    Multiple(String),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-rtp`.
    #[error("{0}")]
    Rtp(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-rtcp`.
    #[error("{0}")]
    Rtcp(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-sdp`.
    #[error("{0}")]
    Sdp(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-mdns`.
    #[error("{0}")]
    Mdns(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-stun`.
    #[error("{0}")]
    Stun(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-sctp`.
    #[error("{0}")]
    Sctp(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-dtls`.
    #[error("{0}")]
    Dtls(#[source] StdError),
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    /// Error from `rtci-shared::stream`.
    #[error("{0}")]
    Stream(#[source] StdError),
    /// A provider-neutral cryptographic operation failed.
    #[error("crypto: {0}")]
    Crypto(String),
    /// Stream transport: no connection or listener has this id (it was never opened, or it
    /// is closed).
    #[error("stream: unknown connection or listener")]
    ErrUnknownStream,
    /// Stream transport: the connection is closing or closed and takes no more data.
    #[error("stream: connection closed")]
    ErrStreamConnectionClosed,
    /// Stream transport: a message too long for the connection's framing (RFC 4571: 65535
    /// bytes).
    #[error("stream: message too long for its framing")]
    ErrStreamMessageTooLong,
    // Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
    #[error("{0}")]
    /// An error that does not fit any other variant, carrying a description.
    Other(String),
}

impl Error {
    /// Wraps any `std::error::Error` implementation as [`Error::Std`],
    /// preserving the original error and its stack trace.
    pub fn from_std<T>(error: T) -> Self
    where
        T: std::error::Error + Send + Sync + 'static,
    {
        Error::Std(StdError(Box::new(error)))
    }

    /// The name of the W3C error a JavaScript API over this engine raises for this error, as
    /// webrtc-pc names them, where the engine knows it: `"InvalidAccessError"`,
    /// `"InvalidStateError"`, `"InvalidModificationError"`, `"NotFoundError"`,
    /// `"OperationError"` (for a description that does not parse an `RTCError`, see
    /// [`rtc_error_detail`](Self::rtc_error_detail)), `"SyntaxError"`, `"RangeError"`,
    /// `"TypeError"`, `"OverconstrainedError"`. `None` for the others.
    ///
    /// W3C webrtc-pc section 4.4.1.5 ("set the session description"): a description that does
    /// not parse (RFC 9429 sections 5.8.1 and 5.8.2) rejects with an `RTCError` whose
    /// `errorDetail` is `"sdp-syntax-error"` ([`Error::SdpSyntaxError`], with its line, and the
    /// attribute grammar errors); one that fails the semantic checks of RFC 9429 section 5.8.3
    /// (credentials, fingerprints, mids, rtcp-mux, the answer against its offer, ...) rejects
    /// with an `InvalidAccessError`; one invalid for the signaling state with an
    /// `InvalidStateError`.
    ///
    /// The other operations, as webrtc-pc names their failures: the constructor's expired
    /// certificate (4.4.1.1, [`Error::ErrCertificateExpired`]) and a TURN url without a
    /// username or credential ("validate an ICE server URL", [`Error::ErrNoTurnCredentials`])
    /// are `InvalidAccessError`s; the members "set the configuration" (4.4.1.5) does not let
    /// change (`ErrModifyingCertificates`, `ErrModifyingBundlePolicy`,
    /// `ErrModifyingRTCPMuxPolicy`, `ErrModifyingICECandidatePoolSize`), like a local offer
    /// or answer that is not the last one created (`ErrSDPDoesNotMatchOffer`,
    /// `ErrSDPDoesNotMatchAnswer`, 4.4.2 `setLocalDescription`), an
    /// `InvalidModificationError`; an ICE server without a url and a url that "validate an ICE
    /// server URL" refuses (`ErrNoIceServerUrls`, `ErrSchemeType`, `ErrInvalidUrl`,
    /// `ErrStunQuery`, `ErrInvalidQuery`, `ErrProtoType`) a `SyntaxError`; `addIceCandidate`
    /// (4.4.2) without a remote description, like `createAnswer` without one, an
    /// `InvalidStateError` ([`Error::ErrNoRemoteDescription`]), and a candidate whose `sdpMid`
    /// or `sdpMLineIndex` names no media description or whose `usernameFragment` is not its
    /// section's an `OperationError` (`ErrIceCandidateMediaSectionNotFound`,
    /// `ErrIceCandidateUsernameFragmentMismatch`; a `DOMException`, not an `RTCError`).
    pub fn dom_exception_name(&self) -> Option<&'static str> {
        match self {
            Error::SdpSyntaxError { .. } | Error::SdpInvalidSyntax(_) => Some("OperationError"),
            Error::ErrIceCandidateMediaSectionNotFound
            | Error::ErrIceCandidateUsernameFragmentMismatch => Some("OperationError"),
            Error::ErrNoIceServerUrls
            | Error::ErrSchemeType
            | Error::ErrInvalidUrl
            | Error::ErrStunQuery
            | Error::ErrInvalidQuery
            | Error::ErrProtoType => Some("SyntaxError"),
            Error::ErrSDPDoesNotMatchOffer
            | Error::ErrSDPDoesNotMatchAnswer
            | Error::ErrModifyingCertificates
            | Error::ErrModifyingBundlePolicy
            | Error::ErrModifyingRTCPMuxPolicy
            | Error::ErrModifyingICECandidatePoolSize => Some("InvalidModificationError"),
            Error::ErrCertificateExpired | Error::ErrNoTurnCredentials => {
                Some("InvalidAccessError")
            }
            Error::ErrNoRemoteDescription => Some("InvalidStateError"),
            Error::InvalidAccessError
            | Error::SdpInvalidValue(_)
            | Error::ErrPeerConnRemoteDescriptionWithoutMidValue
            | Error::ErrSessionDescriptionInvalidIceCredentials
            | Error::ErrSessionDescriptionNoFingerprint
            | Error::ErrSessionDescriptionInvalidFingerprint
            | Error::ErrSessionDescriptionConflictingFingerprints
            | Error::ErrSessionDescriptionInvalidSetup
            | Error::ErrSessionDescriptionInvalidTlsId
            | Error::ErrSessionDescriptionMissingIceUfrag
            | Error::ErrSessionDescriptionMissingIcePwd
            | Error::ErrSessionDescriptionConflictingIceUfrag
            | Error::ErrSessionDescriptionConflictingIcePwd
            | Error::ErrSessionDescriptionMissingCryptex => Some("InvalidAccessError"),
            Error::InvalidStateError
            | Error::ErrConnectionClosed
            | Error::ErrIncorrectSignalingState
            | Error::ErrSignalingStateCannotRollback
            | Error::ErrSignalingStateProposedTransitionInvalid(_) => Some("InvalidStateError"),
            Error::InvalidModificationError => Some("InvalidModificationError"),
            Error::NotFoundError => Some("NotFoundError"),
            Error::RangeError(_) => Some("RangeError"),
            Error::TypeError(_) => Some("TypeError"),
            Error::OverconstrainedError(_) => Some("OverconstrainedError"),
            _ => None,
        }
    }

    /// The `errorDetail` of the W3C `RTCError` (webrtc-pc section 11.1) this error is, when it
    /// is one: `"sdp-syntax-error"` for a description that does not parse.
    pub fn rtc_error_detail(&self) -> Option<&'static str> {
        match self {
            Error::SdpSyntaxError { .. } | Error::SdpInvalidSyntax(_) => Some("sdp-syntax-error"),
            _ => None,
        }
    }

    /// Attempts to downcast an [`Error::Std`] (or temporary bridged subcrate error) variant to a
    /// concrete error type.
    ///
    /// Returns `None` if this error is not wrapping a boxed `T`.
    pub fn downcast_ref<T: std::error::Error + 'static>(&self) -> Option<&T> {
        match self {
            Error::Std(s)
            | Error::Rtp(s)
            | Error::Rtcp(s)
            | Error::Sdp(s)
            | Error::Mdns(s)
            | Error::Stun(s)
            | Error::Sctp(s)
            | Error::Dtls(s)
            | Error::Stream(s) => s.0.downcast_ref(),
            _ => None,
        }
    }
}

/// Wrapper around [`std::io::Error`] that implements [`PartialEq`].
///
/// `io::Error` does not implement `PartialEq`, which is required by the
/// top-level [`enum@Error`] enum. This newtype delegates equality to
/// [`io::ErrorKind`], so two `IoError` values are equal when their kinds match.
#[derive(Debug, Error)]
#[error("io error: {0}")]
pub struct IoError(#[from] pub io::Error);

// Workaround for wanting PartialEq for io::Error.
impl PartialEq for IoError {
    fn eq(&self, other: &Self) -> bool {
        self.0.kind() == other.0.kind()
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(IoError(e))
    }
}

/// An escape hatch to preserve stack traces for errors whose concrete type is unknown.
///
/// Some traits exported by this crate (e.g. `Conn`, `Listener`) return `Error`.
/// When those traits are used in higher-level crates that have their own error
/// types, callers are forced to handle foreign errors. `StdError` boxes any
/// `std::error::Error` implementation and wraps it in `Error::Std`, preserving
/// the original error's message and — where supported — its stack trace.
///
/// Use [`Error::from_std`] to construct this variant.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct StdError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

impl PartialEq for StdError {
    fn eq(&self, _: &Self) -> bool {
        false
    }
}

#[cfg(feature = "marshal")]
impl From<crate::marshal::MarshalError> for Error {
    fn from(e: crate::marshal::MarshalError) -> Self {
        match e {
            crate::marshal::MarshalError::SizeMismatch { written, expected } => {
                Error::MarshalSizeMismatch { written, expected }
            }
        }
    }
}

impl From<crate::stream::StreamError> for Error {
    fn from(e: crate::stream::StreamError) -> Self {
        match e {
            crate::stream::StreamError::Io(io_err) => Error::Io(IoError(io_err)),
            crate::stream::StreamError::BufferFull | crate::stream::StreamError::LimitExceeded => {
                Error::ErrBufferFull
            }
            crate::stream::StreamError::UnknownStream(_) => Error::ErrUnknownStream,
            crate::stream::StreamError::ConnectionClosed(_) => Error::ErrStreamConnectionClosed,
            crate::stream::StreamError::MessageTooLong { .. } => Error::ErrStreamMessageTooLong,
            other => Error::Stream(StdError(Box::new(other))),
        }
    }
}

impl<T> From<std::sync::PoisonError<T>> for Error {
    fn from(e: std::sync::PoisonError<T>) -> Self {
        Error::PoisonError(e.to_string())
    }
}

impl From<SystemTimeError> for Error {
    fn from(_e: SystemTimeError) -> Self {
        Error::ErrInvalidSystemTime
    }
}

/// Flattens a list of errors into a single [`enum@Error`], joining their messages with newlines.
///
/// Returns `Ok(())` if `errs` is empty.
pub fn flatten_errs(errs: Vec<impl Into<Error>>) -> Result<()> {
    if errs.is_empty() {
        Ok(())
    } else {
        let errs_strs: Vec<String> = errs.into_iter().map(|e| e.into().to_string()).collect();
        Err(Error::Multiple(errs_strs.join("\n")))
    }
}
