//! Top-level error type for the `rtci` WebRTC engine.
//!
//! [`Error`] aggregates the typed errors of every protocol subcrate via `#[from]` alongside the
//! PeerConnection, JSEP, and W3C WebRTC DOM-error variants. Every variant carries its underlying
//! error as a genuine `#[source]` where applicable; there is no catch-all `Other(String)` variant.

use std::io;
use std::net::{AddrParseError, SocketAddr};
use std::num::ParseIntError;
use std::str::Utf8Error;
use std::string::FromUtf8Error;
use std::time::SystemTimeError;
use thiserror::Error;

/// Convenience result alias for `rtci` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Top-level error returned by [`RTCPeerConnection`](crate::peer_connection::RTCPeerConnection)
/// and other `rtci` APIs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    // --- Subcrate errors (genuine #[source] chains via #[from]) ---
    /// Shared wire/buffer/utility error from `rtci-shared`.
    #[error(transparent)]
    Shared(#[from] shared::error::Error),
    /// Stream framing or transport layer error from `rtci-shared`.
    #[error("stream error: {0}")]
    Stream(#[from] shared::stream::StreamError),
    /// Marshaling size mismatch from `rtci-shared`.
    #[error(transparent)]
    Marshal(#[from] shared::marshal::MarshalError),
    /// Provider-neutral cryptographic error from `rtci-crypto`.
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    /// Peer connection requires a crypto provider (none compiled in and none configured).
    #[error(
        "peer connection requires a crypto provider: {0}; configure one with SettingEngineBuilder::with_crypto_provider"
    )]
    MissingCryptoProvider(#[source] crypto::CryptoError),
    /// RTP packet or codec error from `rtci-rtp`.
    #[error("RTP error: {0}")]
    Rtp(#[from] rtp::Error),
    /// RTCP packet error from `rtci-rtcp`.
    #[error("RTCP error: {0}")]
    Rtcp(#[from] rtcp::Error),
    /// SDP parsing or serialization error from `rtci-sdp`.
    #[error("SDP error: {0}")]
    Sdp(#[from] sdp::Error),
    /// STUN codec or authentication error from `rtci-stun`.
    #[error("STUN error: {0}")]
    Stun(#[from] stun::Error),
    /// TURN client, server, or framing error from `rtci-turn`.
    #[error("TURN error: {0}")]
    Turn(#[from] turn::Error),
    /// ICE agent, candidate, or URL error from `rtci-ice`.
    #[error("ICE error: {0}")]
    Ice(#[from] ice::Error),
    /// DTLS handshake or record-layer error from `rtci-dtls`.
    #[error("DTLS error: {0}")]
    Dtls(#[from] dtls::Error),
    /// SRTP/SRTCP encryption, decryption, or replay error from `rtci-srtp`.
    #[error("SRTP error: {0}")]
    Srtp(#[from] srtp::Error),
    /// SCTP association or stream error from `rtci-sctp`.
    #[error("SCTP error: {0}")]
    Sctp(#[from] sctp::Error),
    /// SCTP endpoint connection setup error from `rtci-sctp`.
    #[error("SCTP connect error: {0}")]
    SctpConnect(#[from] sctp::ConnectError),
    /// WebRTC DataChannel / DCEP error from `rtci-datachannel`.
    #[error("data channel error: {0}")]
    DataChannel(#[from] datachannel::Error),
    /// RTP/RTCP interceptor pipeline error from `rtci-interceptor`.
    #[error("interceptor error: {0}")]
    Interceptor(#[from] interceptor::Error),
    /// SFrame media encryption error from `rtci-sframe`.
    #[error("SFrame error: {0}")]
    SFrame(#[from] sframe::Error),
    /// mDNS codec error from `rtci-mdns`.
    #[error("mDNS error: {0}")]
    Mdns(#[from] mdns::Error),
    /// Media container or packetizer error from `rtci-media`.
    #[error("media error: {0}")]
    Media(#[from] media::Error),
    /// Binary event log decoding error.
    #[error("event log error: {0}")]
    EventLog(#[from] crate::observability::RTCEventLogError),

    // --- Standard library & external codec errors ---
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// URL parsing error.
    #[error("URL parse error: {0}")]
    Url(#[from] ::url::ParseError),
    /// Integer parsing error.
    #[error("integer parse error: {0}")]
    ParseInt(#[from] ParseIntError),
    /// IP address parsing error.
    #[error("IP address parse error: {0}")]
    ParseIp(#[from] AddrParseError),
    /// UTF-8 decoding error (owned bytes).
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] FromUtf8Error),
    /// UTF-8 decoding error (borrowed slice).
    #[error("UTF-8 error: {0}")]
    StrUtf8(#[from] Utf8Error),
    /// System clock / timestamp calculation error.
    #[error("system time error: {0}")]
    SystemTime(#[from] SystemTimeError),
    /// X.509 certificate generation error.
    #[error("certificate generation error: {0}")]
    CertificateGeneration(#[from] rcgen::Error),
    /// PEM parsing error.
    #[error("PEM parse error: {0}")]
    Pem(#[from] pem::PemError),
    /// TLS configuration or handshake error (TURN over TLS).
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// Invalid DNS or IP server name for TURN over TLS.
    #[error("invalid TLS server name: {0}")]
    InvalidDnsName(#[from] rustls::pki_types::InvalidDnsNameError),
    /// Base64 decoding error.
    #[error("base64 decode error: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    // --- PeerConnection, JSEP, Certificate, Transport & Media variants ---
    /// Operation executed after the peer connection was already closed.
    #[error("connection closed")]
    ErrConnectionClosed,
    /// Operation executed on a closed data channel.
    #[error("data channel closed")]
    ErrDataChannelClosed,
    /// Send attempted on a data channel whose SCTP stream is not open yet.
    #[error("data channel is not open yet")]
    ErrDataChannelNotOpen,
    /// Data channel stream identifier has not been assigned yet.
    #[error("data channel stream identifier has not been assigned yet")]
    ErrDataChannelStreamIdNotAssigned,
    /// Referenced data channel does not exist.
    #[error("data channel not existed")]
    ErrDataChannelNotExisted,
    /// Send would exceed the SCTP transport's maximum send buffer size.
    #[error("the data channel's send buffer is full")]
    ErrDataChannelBufferFull,
    /// Negotiated data channel ID is at or above the SCTP transport's `maxChannels`.
    #[error("the data channel id is not below the SCTP transport's maxChannels")]
    ErrDataChannelIdAboveMaxChannels,
    /// Negotiated data channel ID is already in use by another channel.
    #[error("data channel id is already in use")]
    ErrDataChannelIdInUse,
    /// Maximum data channel ID reached.
    #[error("Max Data Channel ID")]
    ErrMaxDataChannelID,
    /// Both `max_packet_life_time` and `max_retransmits` were set on a data channel.
    #[error("both max_packet_life_time and max_retransmits was set")]
    ErrRetransmitsOrPacketLifeTime,
    /// Data channel label exceeds the 65,535-byte RFC 8832 wire limit.
    #[error("label is larger than 65535 bytes")]
    ErrLabelTooLarge,
    /// Data channel protocol exceeds the 65,535-byte RFC 8832 wire limit.
    #[error("protocol is larger then 65535 bytes")]
    ErrProtocolTooLarge,
    /// Outbound SCTP message exceeds the peer's maximum message size.
    #[error("outbound packet larger than maximum message size")]
    ErrOutboundPacketTooLarge,
    /// Outbound data channel message exceeds 16 KB on an SCTP association without RFC 8260 I-DATA.
    #[error(
        "a {size} byte message is over the {limit} byte limit of an SCTP association without \
         message interleaving (RFC 8831 section 6.6: the peer did not announce I-DATA); \
         SctpSettings::with_message_size_limit_without_interleaving(false) lifts it \
         up to the peer's max-message-size"
    )]
    ErrMessageTooLargeWithoutInterleaving {
        /// The size of the refused message.
        size: usize,
        /// The configured non-interleaving limit (`maxMessageSize`, 16384).
        limit: u32,
    },
    /// SCTP transport is not established.
    #[error("SCTP is not established")]
    ErrSCTPNotEstablished,
    /// Referenced SCTP stream already exists.
    #[error("there already exists a stream with identifier")]
    ErrStreamAlreadyExist,
    /// Referenced SCTP stream is closed.
    #[error("Stream closed")]
    ErrStreamClosed,
    /// Referenced SCTP stream does not exist.
    #[error("Stream not existed")]
    ErrStreamNotExisted,
    /// Referenced SCTP association does not exist.
    #[error("Association not existed")]
    ErrAssociationNotExisted,
    /// Stream transport: unknown stream connection or listener ID.
    #[error("stream: unknown connection or listener")]
    ErrUnknownStream,

    /// X.509 certificate has expired.
    #[error("x509Cert expired")]
    ErrCertificateExpired,
    /// No certificate provided.
    #[error("no certificate provided")]
    ErrInvalidCertificate,
    /// No certificate available.
    #[error("no certificate")]
    ErrNonCertificate,
    /// Invalid PEM encoding or structure.
    #[error("invalid PEM: {0}")]
    InvalidPEM(String),
    /// Remote certificate does not match any fingerprint in the remote description.
    #[error("remote certificate does not match any fingerprint")]
    ErrNoMatchingCertificateFingerprint,
    /// Unsupported certificate fingerprint hash algorithm.
    #[error("unsupported fingerprint algorithm")]
    ErrUnsupportedFingerprintAlgorithm,
    /// Invalid fingerprint string format.
    #[error("invalid fingerprint")]
    InvalidFingerprint,
    /// Fingerprint verification mismatch.
    #[error("fingerprint check failed")]
    ErrFingerprintMismatch,
    /// Invalid hash algorithm.
    #[error("invalid hash algorithm")]
    ErrInvalidHashAlgorithm,
    /// Unsupported `rcgen::KeyPair` algorithm.
    #[error("unsupported key pair")]
    UnsupportedKeyPair,
    /// Certificate signing key does not support PKCS#8 export.
    #[error("the certificate signing key is not exportable")]
    SigningKeyNotExportable,
    /// Malformed DER `SubjectPublicKeyInfo` on a signing key.
    #[error("invalid SubjectPublicKeyInfo: {0}")]
    InvalidSubjectPublicKeyInfo(String),
    /// Crypto provider or policy does not support a required algorithm, scheme, or encoding.
    #[error("unsupported crypto operation: {0}")]
    UnsupportedCryptoOperation(String),
    /// DTLS exporter secret was already erased (RFC 8446 appendix E.1.4).
    #[error("the exporter secret was erased: nothing more can be exported")]
    ExporterSecretForgotten,
    /// DTLS transport has not started yet.
    #[error("the DTLS transport has not started yet")]
    ErrDtlsTransportNotStarted,
    /// Attempted to start a DTLS transport that is not in the `New` state.
    #[error("attempted to start DTLSTransport that is not in new state")]
    ErrInvalidDTLSStart,
    /// SRTP was requested but the peer did not negotiate `use_srtp`.
    #[error("SRTP support was requested but server did not respond with use_srtp extension")]
    ErrRequestedButNoSrtpExtension,
    /// DTLS handshake completed without selecting an SRTP protection profile.
    #[error("DTLS Handshake completed and no SRTP Protection Profile was chosen")]
    ErrNoSRTPProtectionProfile,
    /// Unknown or unsupported SRTP protection profile.
    #[error("no such SRTP Profile")]
    ErrNoSuchSrtpProfile,
    /// SRTP/SRTCP replay window is below the RFC 3711 §3.3.2 minimum of 64 packets.
    #[error("the {0} replay window of {1} packets is below the 64 RFC 3711 requires")]
    ErrSrtpReplayWindowTooSmall(&'static str, usize),
    /// Configuration or peer violates the NSA CNSA 2.0 compliance policy.
    #[error("CNSA 2.0 policy violation: {0}")]
    Cnsa20PolicyViolation(&'static str),

    /// ICE server configuration contains no URLs (W3C `SyntaxError`).
    #[error("an ICE server has no url")]
    ErrNoIceServerUrls,
    /// TURN server URL provided without required credentials (W3C `InvalidAccessError`).
    #[error("turn server credentials required")]
    ErrNoTurnCredentials,
    /// Unknown ICE server URL scheme (W3C `SyntaxError`).
    #[error("unknown scheme type")]
    ErrSchemeType,
    /// Invalid ICE server URL (W3C `SyntaxError`).
    #[error("invalid url")]
    ErrInvalidUrl,
    /// STUN URLs do not support query strings (W3C `SyntaxError`).
    #[error("queries not supported in stun address")]
    ErrStunQuery,
    /// Invalid ICE server URL query parameter (W3C `SyntaxError`).
    #[error("invalid query")]
    ErrInvalidQuery,
    /// Attempted to modify `peerIdentity` after initialization.
    #[error("peerIdentity cannot be modified")]
    ErrModifyingPeerIdentity,
    /// Attempted to modify `certificates` after initialization.
    #[error("certificates cannot be modified")]
    ErrModifyingCertificates,
    /// Attempted to modify `bundlePolicy` after initialization.
    #[error("bundle policy cannot be modified")]
    ErrModifyingBundlePolicy,
    /// Attempted to modify `rtcpMuxPolicy` after initialization.
    #[error("rtcp mux policy cannot be modified")]
    ErrModifyingRTCPMuxPolicy,
    /// Attempted to modify `iceCandidatePoolSize` after initialization.
    #[error("ice candidate pool size cannot be modified")]
    ErrModifyingICECandidatePoolSize,
    /// ICE transport operation requires the `New` state.
    #[error("ICETransport can only be called in ICETransportStateNew")]
    ErrICETransportNotInNew,
    /// Unknown ICE candidate type.
    #[error("unknown candidate type")]
    ErrICECandidateTypeUnknown,
    /// Unknown type identifier.
    #[error("Unknown type")]
    ErrUnknownType,
    /// Local UDP candidate reuses an address from a previous DTLS association (RFC 8842 §5.1).
    #[error(
        "local candidate on {0}, a transport address of the previous DTLS association: a new DTLS association needs a new local address or port (RFC 8842 section 5.1)"
    )]
    ErrICECandidateAddressOfPreviousDtlsAssociation(SocketAddr),
    /// Remote ICE candidate `sdpMid`/`sdpMLineIndex` matches no media section.
    #[error(
        "no media section of the remote description matches the candidate's sdpMid or sdpMLineIndex"
    )]
    ErrIceCandidateMediaSectionNotFound,
    /// Remote ICE candidate `usernameFragment` does not match its media section's `ice-ufrag`.
    #[error("the candidate's usernameFragment is not its media section's ice-ufrag")]
    ErrIceCandidateUsernameFragmentMismatch,
    /// Local candidate disappeared immediately after ICE agent registration.
    #[error("local candidate missing after registration")]
    LocalCandidateMissingAfterRegistration,
    /// `stuns:` / `turns:` TLS server configured without roots or a custom verifier.
    #[error("TLS server without roots or a verifier to check it")]
    MissingTurnTlsConfig,
    /// Operation timed out.
    #[error("i/o timeout")]
    ErrTimeout,
    /// Permission denied or missing (e.g., TURN relay permission).
    #[error("unable to handle send-indication, no permission added")]
    ErrNoPermission,

    /// Codec search in `MediaEngine` failed.
    #[error("codec not found")]
    ErrCodecNotFound,
    /// Requested codec has no RTP payloader.
    #[error("the requested codec does not have a payloader")]
    ErrNoPayloaderForCodec,
    /// RTCP CNAME length outside RFC 3550 / RFC 7022 bounds (`1..=255` octets).
    #[error("an RTCP CNAME must be 1 to 255 octets long")]
    ErrRtcpCnameLength,
    /// Invalid bitrate value.
    #[error("Invalid bitrate")]
    InvalidBitrate,
    /// Invalid character passed to `insertDTMF` (W3C `InvalidCharacterError`).
    #[error("{0:?} is not a DTMF tone")]
    ErrDtmfInvalidCharacter(char),
    /// SFrame was offered and the remote answer omitted `a=sframe`.
    #[error("SFrame was offered and the answer refused it: no media is sent")]
    ErrSFrameRefused,
    /// Unsupported H.264 `packetization-mode` FMTP parameter.
    #[error("H.264 packetization-mode is 0, 1 or 2, not {0}")]
    UnsupportedH264PacketizationMode(u8),
    /// Unsupported H.265 `tx-mode` FMTP parameter (only `SRST` is supported).
    #[error("H.265 tx-mode {0} is not supported, only SRST")]
    UnsupportedH265TxMode(String),
    /// Invalid base64-encoded FMTP parameter (e.g., `sprop-parameter-sets`).
    #[error("{key}: {source}")]
    InvalidFmtpParameter {
        /// FMTP parameter key name.
        key: String,
        /// Underlying base64 decode failure.
        #[source]
        source: base64::DecodeError,
    },
    /// Empty RTCP compound packet list or buffer.
    #[error("empty rtcp_packets")]
    EmptyRtcpPackets,
    /// Inbound SRTP context has not been installed yet.
    #[error("no inbound SRTP context")]
    NoInboundSrtpContext,
    /// Outbound SRTP context has not been installed yet for a peer address.
    #[error(
        "local_srtp_context is not set yet for {} {:?}",
        if *is_rtcp { "rtcp_packet" } else { "rtp_packet" },
        peer_addr
    )]
    LocalSrtpContextNotSet {
        /// Whether the packet was RTCP (`true`) or RTP (`false`).
        is_rtcp: bool,
        /// Destination peer socket address.
        peer_addr: SocketAddr,
    },
    /// Inbound SRTP context has not been installed yet for a peer address.
    #[error(
        "remote_srtp_context is not set yet for {} {:?}",
        if *is_rtcp { "rtcp_packet" } else { "rtp_packet" },
        peer_addr
    )]
    RemoteSrtpContextNotSet {
        /// Whether the packet was RTCP (`true`) or RTP (`false`).
        is_rtcp: bool,
        /// Source peer socket address.
        peer_addr: SocketAddr,
    },
    /// Attempted to write raw serialized RTP/RTCP past the SRTP handler unprotected.
    #[error("serialized rtp/rtcp is never written past srtp unprotected")]
    UnprotectedRtpWrite,
    /// Application-level track message unexpectedly reached the SRTP handler directly.
    #[error("application level track message should never reach here")]
    UnexpectedTrackMessage,
    /// Unsupported packet kind passed to SRTP handler write path.
    #[error("unsupported packet kind for srtp write")]
    UnsupportedSrtpWritePacketKind,

    /// Remote session description has not been set.
    #[error("remote description is not set")]
    ErrNoRemoteDescription,
    /// Operation is invalid in the current signaling state.
    #[error("operation can not be run in current signaling state")]
    ErrIncorrectSignalingState,
    /// Cannot rollback from the `Stable` signaling state.
    #[error("can't rollback from stable state")]
    ErrSignalingStateCannotRollback,
    /// Invalid proposed signaling state transition.
    #[error("invalid proposed signaling state transition: {0}")]
    ErrSignalingStateProposedTransitionInvalid(String),
    /// Invalid SDP type value.
    #[error("provided value is not a valid enum value of type SDPType")]
    ErrPeerConnSDPTypeInvalidValue,
    /// Invalid SDP type passed to `set_local_description`.
    #[error("invalid SDP type supplied to SetLocalDescription()")]
    ErrPeerConnSDPTypeInvalidValueSetLocalDescription,
    /// Remote description contains a media section without a `mid` attribute.
    #[error("remoteDescription contained media section without mid value")]
    ErrPeerConnRemoteDescriptionWithoutMidValue,
    /// Local description contains a media section without a `mid` attribute.
    #[error("localDescription contained media section without mid value")]
    ErrPeerConnLocalDescriptionWithoutMidValue,
    /// Local description has not been set yet.
    #[error("localDescription has not been set yet")]
    ErrPeerConnLocalDescriptionNil,
    /// New local SDP does not match the last generated offer.
    #[error("new sdp does not match previous offer")]
    ErrSDPDoesNotMatchOffer,
    /// New local SDP does not match the last generated answer.
    #[error("new sdp does not match previous answer")]
    ErrSDPDoesNotMatchAnswer,
    /// Remote answer does not match the pending local offer (RFC 3264 §6 / RFC 9429 §5.8.3).
    #[error("the answer does not match the offer: {0}")]
    ErrAnswerDoesNotMatchOffer(String),
    /// Custom mid generator produced a string that is not an RFC 5888 / RFC 8866 SDP token.
    #[error("the mid generator returned {0:?}, which is not an SDP token (RFC 5888 section 4)")]
    InvalidGeneratedMid(String),
    /// Custom mid generator produced a mid already used in this session description.
    #[error(
        "the mid generator returned {0:?}, which the session already uses (RFC 5888 section 4)"
    )]
    DuplicateGeneratedMid(String),
    /// Exhausted all numeric mid values.
    #[error("no numeric mid is left unused")]
    NoUnusedNumericMid,
    /// Remote description has invalid `ice-ufrag` or `ice-pwd` syntax (RFC 8839 §5.4).
    #[error(
        "set_remote_description called with an ice-ufrag or ice-pwd that isn't RFC 8839 syntax"
    )]
    ErrSessionDescriptionInvalidIceCredentials,
    /// Remote description has no DTLS fingerprint.
    #[error("set_remote_description called with no fingerprint")]
    ErrSessionDescriptionNoFingerprint,
    /// Remote description has an invalid DTLS fingerprint.
    #[error("set_remote_description called with an invalid fingerprint")]
    ErrSessionDescriptionInvalidFingerprint,
    /// Remote description has conflicting DTLS fingerprints.
    #[error("set_remote_description called with multiple conflicting fingerprint")]
    ErrSessionDescriptionConflictingFingerprints,
    /// Remote description has an invalid `a=setup` attribute.
    #[error("set_remote_description called with an invalid setup attribute")]
    ErrSessionDescriptionInvalidSetup,
    /// Remote description has an invalid `a=tls-id` attribute.
    #[error("set_remote_description called with an invalid tls-id attribute")]
    ErrSessionDescriptionInvalidTlsId,
    /// Remote description has an invalid `a=identity` assertion (RFC 8827 §5).
    #[error("invalid identity assertion")]
    ErrInvalidIdentityAssertion,
    /// Remote description is missing `ice-ufrag`.
    #[error("set_remote_description called with no ice-ufrag")]
    ErrSessionDescriptionMissingIceUfrag,
    /// Remote description is missing `ice-pwd`.
    #[error("set_remote_description called with no ice-pwd")]
    ErrSessionDescriptionMissingIcePwd,
    /// Remote description has conflicting `ice-ufrag` values.
    #[error("set_remote_description called with multiple conflicting ice-ufrag values")]
    ErrSessionDescriptionConflictingIceUfrag,
    /// Remote description has conflicting `ice-pwd` values.
    #[error("set_remote_description called with multiple conflicting ice-pwd values")]
    ErrSessionDescriptionConflictingIcePwd,
    /// Remote description lacks `a=cryptex` while header encryption is required.
    #[error("set_remote_description called without a=cryptex while header encryption is required")]
    ErrSessionDescriptionMissingCryptex,
    /// Data channel media section lacks a valid `a=sctp-port` (RFC 8841 §5).
    #[error("invalid Media Section. Data channel section without a valid a=sctp-port")]
    ErrSDPSctpPortInvalid,
    /// Media section enables both RTP media and DataChannel simultaneously.
    #[error("invalid Media Section. Media + DataChannel both enabled")]
    ErrSDPMediaSectionMediaDataChanInvalid,
    /// Invalid media section track index.
    #[error("invalid Media Section Track Index")]
    ErrSDPMediaSectionTrackInvalid,
    /// SDP semantic value error.
    #[error("SdpInvalidValue: {0}")]
    SdpInvalidValue(String),
    /// SDP syntax error with optional 1-based line number (maps to W3C `RTCError` `sdp-syntax-error`).
    #[error("SDP syntax error{}: {error}", .line_number.map(|n| format!(" on line {n}")).unwrap_or_default())]
    SdpSyntaxError {
        /// 1-based line number where the syntax error occurred, or `None` for whole-SDP errors.
        line_number: Option<usize>,
        /// Underlying parser error.
        #[source]
        error: Box<Error>,
    },
    /// `set_peer_identity` called without an identity assertion in the remote description.
    #[error("the remote description carries no identity assertion")]
    ErrNoRemoteIdentityAssertion,
    /// Verified identity fingerprints do not cover every fingerprint in the remote description.
    #[error("the verified identity does not cover every fingerprint of the remote description")]
    ErrIdentityFingerprintsNotCovered,
    /// DTLS certificate is not covered by the verified identity fingerprints.
    #[error("the certificate in use is not among the fingerprints of the verified identity")]
    ErrIdentityCertificateNotCovered,

    /// `add_transceiver_from_kind` only supports `recvonly`.
    #[error("add_transceiver_from_kind currently only supports recvonly")]
    ErrPeerConnAddTransceiverFromKindSupport,
    /// `add_transceiver_from_track` only supports `sendonly` and `sendrecv`.
    #[error("add_transceiver_from_track currently only supports sendonly and sendrecv")]
    ErrPeerConnAddTransceiverFromTrackSupport,
    /// Cannot find transceiver with the requested `mid`.
    #[error("cannot find transceiver with mid")]
    ErrPeerConnTransceiverMidNil,
    /// RTP sender created with no configured codecs.
    #[error("unable to populate media section, RTPSender created with no codecs")]
    ErrSenderWithNoCodecs,
    /// RTP sender created with no configured SSRCs.
    #[error("unable to populate media section, RTPSender created with no ssrcs")]
    ErrSenderWithNoSSRCs,
    /// Replacement track has a different media kind than the previous track.
    #[error("new track must be of the same kind as previous")]
    ErrRTPSenderNewTrackHasIncorrectKind,
    /// Header extension registered with conflicting directions.
    #[error("a header extension must be registered with the same direction each time")]
    ErrRegisterHeaderExtensionInvalidDirection,
    /// Invalid RTP transceiver or header extension direction.
    #[error("invalid direction")]
    ErrInvalidDirection,
    /// All 254 RFC 8285 RTP header extension IDs are already in use.
    #[error(
        "no header extension ID was free to use (the maximum of 254 extensions have been registered)"
    )]
    ErrRegisterHeaderExtensionNoFreeID,
    /// Referenced RTP sender does not exist.
    #[error("RTPSender not existed")]
    ErrRTPSenderNotExisted,
    /// Referenced RTP receiver does not exist.
    #[error("RTPReceiver not existed")]
    ErrRTPReceiverNotExisted,
    /// Referenced RTP transceiver does not exist.
    #[error("RTPTransceiver not existed")]
    ErrRTPTransceiverNotExisted,
    /// Sender track was removed or replaced with `None`.
    #[error("Sender Track has been removed or replaced to nil")]
    ErrRTPSenderTrackRemoved,
    /// Sender encoding RID is empty.
    #[error("Sender cannot add encoding as rid is empty")]
    ErrRTPSenderRidNil,
    /// Sender encoding RID is not 1..=255 alphanumeric characters (RFC 8852 §3.1).
    #[error("Sender cannot add encoding as its rid is not 1 to 255 alphanumeric characters")]
    ErrRTPSenderRidInvalid,
    /// No `a=imageattr recv` line of the remote description can be satisfied.
    #[error("no a=imageattr line of the remote description can be satisfied")]
    ErrImageAttrUnsatisfiable,
    /// Sender cannot add an encoding without a base encoding.
    #[error("Sender cannot add encoding as there is no base track")]
    ErrRTPSenderNoBaseEncoding,
    /// Sender encoding RID collides with an existing encoding.
    #[error("Sender cannot encoding due to RID collision")]
    ErrRTPSenderRIDCollision,
    /// Two streams of a sender's encodings share the same SSRC.
    #[error("sender encodings name SSRC {0} for more than one stream")]
    ErrRTPSenderSsrcCollision(u32),
    /// Encoding SSRC is already used by another local stream on this connection.
    #[error("Sender cannot use SSRC {0}: another local stream has it")]
    ErrRTPSenderSsrcTaken(u32),
    /// Requested RTCP feedback was not negotiated for this media section.
    #[error("RTCP feedback `{0} {1}` was not negotiated for the stream")]
    ErrRTCPFeedbackNotNegotiated(String, String),
    /// Transceiver `mid` cannot be changed once assigned.
    #[error("transceiver mid cannot be changed")]
    ErrRTPTransceiverCannotChangeMid,
    /// Codec is not supported by this transceiver.
    #[error("unsupported codec type by this transceiver")]
    ErrRTPTransceiverCodecUnsupported,

    // --- W3C WebRTC DOMException variants ---
    /// W3C `OperationError`.
    #[error("OperationError: {0}")]
    ErrOperationError(String),
    /// W3C `InvalidStateError`.
    #[error("Invalid state error")]
    InvalidStateError,
    /// W3C `InvalidModificationError`.
    #[error("Invalid modification error")]
    InvalidModificationError,
    /// W3C `NotFoundError`.
    #[error("Not found error")]
    NotFoundError,
    /// W3C `InvalidAccessError`.
    #[error("Invalid access error")]
    InvalidAccessError,
    /// W3C `RangeError`.
    #[error("Range error {0}")]
    RangeError(String),
    /// W3C / WebIDL `TypeError`.
    #[error("Type error {0}")]
    TypeError(String),
    /// Media Capture `OverconstrainedError`.
    #[error("Overconstrained: {0}")]
    OverconstrainedError(String),
    /// Multiple errors occurred (e.g., while closing several pipeline handlers).
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))]
    Multiple(Vec<Error>),
}

/// Flattens a list of errors into a single [`Result`].
pub(crate) fn flatten_errs(mut errs: Vec<Error>) -> Result<()> {
    match errs.len() {
        0 => Ok(()),
        1 => Err(errs.pop().expect("len == 1")),
        _ => Err(Error::Multiple(errs)),
    }
}

impl Error {
    /// The name of the W3C error a JavaScript API over this engine raises for this error, as
    /// webrtc-pc names them, where the engine knows it: `"InvalidAccessError"`,
    /// `"InvalidStateError"`, `"InvalidModificationError"`, `"NotFoundError"`,
    /// `"OperationError"`, `"SyntaxError"`, `"RangeError"`, `"TypeError"`,
    /// `"OverconstrainedError"`. `None` for the others.
    pub fn dom_exception_name(&self) -> Option<&'static str> {
        match self {
            Error::SdpSyntaxError { .. }
            | Error::Sdp(sdp::Error::SdpInvalidSyntax(_))
            | Error::ErrIceCandidateMediaSectionNotFound
            | Error::ErrIceCandidateUsernameFragmentMismatch
            | Error::ErrOperationError(_) => Some("OperationError"),

            Error::ErrNoIceServerUrls
            | Error::ErrSchemeType
            | Error::ErrInvalidUrl
            | Error::ErrStunQuery
            | Error::ErrInvalidQuery
            | Error::Ice(
                ice::Error::ErrSchemeType
                | ice::Error::ErrInvalidUrl
                | ice::Error::ErrStunQuery
                | ice::Error::ErrInvalidQuery
                | ice::Error::ErrProtoType
                | ice::Error::UrlParse(_),
            ) => Some("SyntaxError"),

            Error::ErrSDPDoesNotMatchOffer
            | Error::ErrSDPDoesNotMatchAnswer
            | Error::ErrModifyingCertificates
            | Error::ErrModifyingBundlePolicy
            | Error::ErrModifyingRTCPMuxPolicy
            | Error::ErrModifyingICECandidatePoolSize
            | Error::InvalidModificationError => Some("InvalidModificationError"),

            Error::ErrCertificateExpired
            | Error::ErrNoTurnCredentials
            | Error::InvalidAccessError
            | Error::SdpInvalidValue(_)
            | Error::Sdp(sdp::Error::SdpInvalidValue(_))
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

            Error::ErrNoRemoteDescription
            | Error::InvalidStateError
            | Error::Ice(ice::Error::InvalidStateError)
            | Error::ErrConnectionClosed
            | Error::ErrIncorrectSignalingState
            | Error::ErrSignalingStateCannotRollback
            | Error::ErrSignalingStateProposedTransitionInvalid(_) => Some("InvalidStateError"),

            Error::NotFoundError | Error::Ice(ice::Error::NotFoundError) => Some("NotFoundError"),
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
            Error::SdpSyntaxError { .. } | Error::Sdp(sdp::Error::SdpInvalidSyntax(_)) => {
                Some("sdp-syntax-error")
            }
            _ => None,
        }
    }
}
