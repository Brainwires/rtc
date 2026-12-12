//! Typed errors for DTLS 1.2 and DTLS 1.3 record, handshake, certificate, and state operations.

use ::crypto::CryptoError;
use std::io;
use std::net::SocketAddr;
use thiserror::Error;

/// Convenience result alias for `rtci-dtls` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by DTLS record framing, handshake flights, cipher suites, certificate
/// verification, session resumption, and connection state machines.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// No cipher suite selected for `export_keying_material`.
    #[error("no cipher suite for export_keying_material")]
    CipherSuiteUnset,
    /// Context parameter is not supported for `export_keying_material`.
    #[error("context is not supported for export_keying_material")]
    ContextUnsupported,
    /// Alert is Fatal or Close Notify.
    #[error("alert is Fatal or Close Notify")]
    ErrAlertFatalOrClose,
    /// ApplicationData received on epoch 0.
    #[error("ApplicationData with epoch of 0")]
    ErrApplicationDataEpochZero,
    /// Buffer is too small.
    #[error("buffer too small")]
    ErrBufferTooSmall,
    /// Client sent CertificateVerify without sending a Certificate.
    #[error("client sent certificate verify but we have no certificate to verify")]
    ErrCertificateVerifyNoCertificate,
    /// Client and server share no common cipher suites.
    #[error("client+server do not support any shared cipher suites")]
    ErrCipherSuiteNoIntersection,
    /// ServerHello cannot be created without a selected cipher suite.
    #[error("server hello can not be created without a cipher suite")]
    ErrCipherSuiteUnset,
    /// Client sent a certificate but failed to verify it.
    #[error("client sent certificate but did not verify it")]
    ErrClientCertificateNotVerified,
    /// Server required a client certificate, but none was provided.
    #[error("server required client verification, but got none")]
    ErrClientCertificateRequired,
    /// Server responded with an SRTP profile not offered by the client.
    #[error("server responded with SRTP Profile we do not support")]
    ErrClientNoMatchingSrtpProfile,
    /// Client required Extended Master Secret, but server does not support it.
    #[error("client required Extended Master Secret extension, but server does not support it")]
    ErrClientRequiredButNoServerEms,
    /// ServerHello selected a compression method the ClientHello did not offer.
    #[error("server selected a compression method the client did not offer")]
    ErrCompressionMethodNotOffered,
    /// DTLS connection is closed.
    #[error("conn is closed")]
    ErrConnClosed,
    /// Client and server HelloVerifyRequest cookie do not match.
    #[error("client+server cookie does not match")]
    ErrCookieMismatch,
    /// Cookie length exceeds 255 bytes.
    #[error("cookie must not be longer than 255 bytes")]
    ErrCookieTooLong,
    /// Hello message carries a duplicate extension type.
    #[error("hello carries an extension type twice")]
    ErrDuplicateExtension,
    /// Empty handshake fragment.
    #[error("empty fragment")]
    ErrEmptyFragment,
    /// Keying material export was requested on a DTLS 1.2 session without Extended Master Secret.
    #[error("no keying material is exported without the extended master secret")]
    ErrExportWithoutExtendedMasterSecret,
    /// Handshake fragment reassembly buffer overflowed its maximum size.
    #[error(
        "fragment buffer overflow: new size {new_size} is greater than specified max {max_size}"
    )]
    ErrFragmentBufferOverflow {
        /// Resulting buffer size in bytes.
        new_size: usize,
        /// Configured maximum size in bytes.
        max_size: usize,
    },
    /// Handshake message arrived out of order.
    #[error("handshake message out of order")]
    ErrHandshakeMessageOutOfOrder,
    /// DTLS handshake did not complete within the configured timeout.
    #[error("handshake did not complete in time")]
    ErrHandshakeTimeout,
    /// PSK Identity Hint was provided without a PSK callback.
    #[error("PSK Identity Hint provided but PSK is nil")]
    ErrIdentityNoPsk,
    /// Invalid or missing certificate.
    #[error("no certificate provided")]
    ErrInvalidCertificate,
    /// ChangeCipherSpec payload is invalid.
    #[error("cipher spec invalid")]
    ErrInvalidCipherSpec,
    /// Invalid or unknown cipher suite.
    #[error("invalid or unknown cipher suite")]
    ErrInvalidCipherSuite,
    /// Unable to parse ClientKeyExchange as a public key or PSK identity.
    #[error("unable to determine if ClientKeyExchange is a public key or PSK Identity")]
    ErrInvalidClientKeyExchange,
    /// Invalid or unknown compression method.
    #[error("invalid or unknown compression method")]
    ErrInvalidCompressionMethod,
    /// Invalid DTLS record content type.
    #[error("invalid content type")]
    ErrInvalidContentType,
    /// Invalid extension type.
    #[error("invalid extension type")]
    ErrInvalidExtensionType,
    /// Invalid DTLS state machine transition.
    #[error("invalid state machine transition")]
    ErrInvalidFsmTransition,
    /// Invalid hash algorithm.
    #[error("invalid hash algorithm")]
    ErrInvalidHashAlgorithm,
    /// Invalid DTLS 1.3 key share.
    #[error("invalid key share")]
    ErrInvalidKeyShare,
    /// Record MAC verification failed.
    #[error("invalid mac")]
    ErrInvalidMac,
    /// Invalid named elliptic curve / group.
    #[error("invalid named curve")]
    ErrInvalidNamedCurve,
    /// Packet length and declared length do not match.
    #[error("packet length and declared length do not match")]
    ErrInvalidPacketLength,
    /// Invalid signature algorithm.
    #[error("invalid signature algorithm")]
    ErrInvalidSignatureAlgorithm,
    /// Invalid Server Name Indication (SNI) format.
    #[error("invalid server name format")]
    ErrInvalidSniFormat,
    /// Server's `use_srtp` extension is not a valid answer to the client's.
    #[error("server's use_srtp extension is not a valid answer to the client's")]
    ErrInvalidUseSrtpAnswer,
    /// Expected and actual key signature do not match.
    #[error("expected and actual key signature do not match")]
    ErrKeySignatureMismatch,
    /// Key signature verification is not implemented for the algorithm.
    #[error("unable to verify key signature, unimplemented")]
    ErrKeySignatureVerifyUnimplemented,
    /// Data length and declared length do not match.
    #[error("data length and declared length do not match")]
    ErrLengthMismatch,
    /// Named curve and private key type do not match.
    #[error("named curve and private key type do not match")]
    ErrNamedCurveAndPrivateKeyMismatch,
    /// No configured cipher suites satisfy the connection configuration.
    #[error("connection can not be created, no CipherSuites satisfy this Config")]
    ErrNoAvailableCipherSuites,
    /// No configured signature schemes satisfy the connection configuration.
    #[error("connection can not be created, no SignatureScheme satisfy this Config")]
    ErrNoAvailableSignatureSchemes,
    /// No certificates configured.
    #[error("no certificates configured")]
    ErrNoCertificates,
    /// Remote certificate does not match any expected fingerprint.
    #[error("remote certificate does not match any fingerprint")]
    ErrNoMatchingCertificateFingerprint,
    /// ClientHello did not offer the null compression method.
    #[error("client did not offer the null compression method")]
    ErrNoNullCompressionMethod,
    /// Client offered no supported elliptic curves.
    #[error("client requested zero or more elliptic curves that are not supported by the server")]
    ErrNoSupportedEllipticCurves,
    /// Buffer is not long enough to contain the cipher nonce.
    #[error("buffer not long enough to contain nonce")]
    ErrNotEnoughRoomForNonce,
    /// Feature has not been implemented.
    #[error("feature has not been implemented yet")]
    ErrNotImplemented,
    /// Both certificate and PSK were configured simultaneously where disallowed.
    #[error("certificate and PSK provided")]
    ErrPskAndCertificate,
    /// PSK and PSK Identity Hint must both be set for client PSK mode.
    #[error("PSK and PSK Identity Hint must both be set for client")]
    ErrPskAndIdentityMustBeSetForClient,
    /// Record payload exceeds the 2^14-byte maximum (RFC 5246 §6.2.1).
    #[error("record payload exceeds 2^14 bytes")]
    ErrRecordOverflow,
    /// `renegotiation_info` extension was non-empty in an initial handshake.
    #[error("renegotiation_info is not empty in an initial handshake")]
    ErrRenegotiationInfoNotEmpty,
    /// SRTP was requested but server did not respond with `use_srtp`.
    #[error("SRTP support was requested but server did not respond with use_srtp extension")]
    ErrRequestedButNoSrtpExtension,
    /// Record sequence number overflowed 48 bits.
    #[error("sequence number overflow")]
    ErrSequenceNumberOverflow,
    /// Server must be configured with at least one certificate.
    #[error("certificate is mandatory for server")]
    ErrServerMustHaveCertificate,
    /// Client offered SRTP profiles with no match on the server.
    #[error("client requested SRTP but we have no matching profiles")]
    ErrServerNoMatchingSrtpProfile,
    /// Server required Extended Master Secret, but client does not support it.
    #[error(
        "server requires the Extended Master Secret extension, but the client does not support it"
    )]
    ErrServerRequiredButNoClientEms,
    /// Unhandled content type.
    #[error("unhandled contentType")]
    ErrUnhandledContextType,
    /// ServerHello carried an extension the ClientHello did not offer.
    #[error("server sent an extension the client did not offer")]
    ErrUnsolicitedExtension,
    /// Unsupported DTLS protocol version.
    #[error("unsupported protocol version")]
    ErrUnsupportedProtocolVersion,
    /// Expected and actual Finished verify_data do not match.
    #[error("expected and actual verify data does not match")]
    ErrVerifyDataMismatch,
    /// DTLS 1.3 exporter secret was erased; no further keying material can be exported.
    #[error("the exporter secret was erased: nothing more can be exported")]
    ExporterSecretForgotten,
    /// DTLS handshake is still in progress.
    #[error("TLS handshake is in progress")]
    HandshakeInProgress,
    /// `export_keying_material` hash failure.
    #[error("export_keying_material hash: {0}")]
    Hash(String),
    /// Invalid PEM encoding.
    #[error("invalid PEM: {0}")]
    InvalidPEM(String),
    /// Invalid remote socket address.
    #[error("invalid remote address: {0}")]
    InvalidRemoteAddress(SocketAddr),
    /// No server configuration was provided to the endpoint.
    #[error("no server config")]
    NoServerConfig,
    /// `export_keying_material` was called with a reserved TLS label.
    #[error("export_keying_material can not be used with a reserved label")]
    ReservedExportKeyingMaterial,

    // Typed cipher-suite, config, certificate, DTLS 1.3, resumption & state errors
    /// Cipher suite encrypt/decrypt was called before initialization.
    #[error("cipher suite has not been initialized")]
    CipherSuiteNotInitialized,
    /// Cipher suite does not support RFC 9146 `tls12_cid` records.
    #[error("the cipher suite has no tls12_cid records")]
    Tls12CidNotSupported,
    /// No crypto provider was configured on `ConfigBuilder`.
    #[error("no crypto provider configured: call ConfigBuilder::with_crypto_provider")]
    MissingCryptoProvider,
    /// Certificate verification requires a configured `RustlsVerifierAdapter`.
    #[error("certificate verification requires a configured verifier adapter")]
    MissingVerifierAdapter,
    /// Server cookie secret has not been configured.
    #[error("no cookie secret configured")]
    MissingCookieSecret,
    /// Failed to construct the rustls certificate verifier.
    #[error("certificate verifier configuration error: {0}")]
    CertVerifierBuild(String),
    /// ALPN protocol name length is not in 1..=255 bytes.
    #[error("an ALPN protocol name is 1 to 255 bytes")]
    InvalidAlpnProtocolName,
    /// Configured connection ID length exceeds 255 bytes.
    #[error("a connection id is at most 255 bytes")]
    ConnectionIdTooLong,
    /// Configured MTU is below the DTLS minimum.
    #[error("MTU {mtu} is below the minimum of {min}")]
    MtuBelowMinimum {
        /// Configured MTU in bytes.
        mtu: usize,
        /// Minimum permitted MTU in bytes.
        min: usize,
    },
    /// Client certificate verification requires a server name or remote address.
    #[error(
        "a client that verifies the server's certificate needs a server name (with_server_name) or a remote address"
    )]
    MissingServerName,
    /// External PSK identity length (1..=65535) or secret is empty.
    #[error("an external PSK has an identity of 1 to 65535 bytes and a non-empty secret")]
    InvalidExternalPsk,
    /// Client and server have no ALPN protocol in common (RFC 7301).
    #[error("no application protocol in common (RFC 7301)")]
    NoCommonAlpnProtocol,
    /// Server selected an ALPN protocol the client did not offer.
    #[error("the server selected an application protocol not offered")]
    UnexpectedAlpnProtocol,
    /// `tls12_cid` inner plaintext contained an unknown content type.
    #[error("tls12_cid record without a known content type")]
    Tls12CidUnknownContentType,
    /// Peer sent a fatal or unexpected DTLS alert.
    #[error("alert received: {0}")]
    AlertReceived(String),
    /// DTLS AES-GCM record is shorter than the 16-byte authentication tag.
    #[error("DTLS AES-GCM record too short for tag")]
    AesGcmRecordTooShortForTag,
    /// Certificate generation failed in `rcgen`.
    #[error("certificate generation failed: {0}")]
    CertificateGeneration(#[from] rcgen::Error),
    /// Certificate signing key is not exportable to PEM.
    #[error("the certificate signing key is not exportable")]
    PrivateKeyNotExportable,
    /// Unsupported private key pair algorithm.
    #[error("unsupported key pair")]
    UnsupportedKeyPair,
    /// Failed to parse an X.509 certificate.
    #[error("X.509 certificate parse error: {0}")]
    X509Parse(String),
    /// RSA public key modulus size is outside RFC 8446 Appendix C.2 bounds.
    #[error("RSA key of {bits} bits is outside {min} to {max} (RFC 8446 appendix C.2)")]
    RsaKeySizeOutOfRange {
        /// Observed RSA key size in bits.
        bits: usize,
        /// Minimum allowed key size in bits.
        min: usize,
        /// Maximum allowed key size in bits.
        max: usize,
    },
    /// Certificate chain uses a forbidden weak signature algorithm (MD5 or SHA-1).
    #[error("certificate signed with forbidden weak algorithm ({0})")]
    WeakCertificateSignature(&'static str),
    /// Certificate chain verification failed.
    #[error("certificate verification failed: {0}")]
    CertificateVerification(String),
    /// Invalid DNS/IP server name for certificate verification.
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
    /// DTLS 1.3 Handshake or Alert record had an empty payload.
    #[error("an empty Handshake or Alert record")]
    EmptyHandshakeOrAlertRecord,
    /// DTLS 1.3 0-RTT early data exceeded `max_early_data_size`.
    #[error("more 0-RTT data than max_early_data_size")]
    EarlyDataExceedsMaxSize,
    /// DTLS 1.3 handshake message spanned a key change boundary.
    #[error("a handshake message spans a key change")]
    HandshakeSpansKeyChange,
    /// A DTLS 1.3 `KeyUpdate` is already awaiting acknowledgement.
    #[error("a KeyUpdate is waiting for its acknowledgement")]
    KeyUpdateInProgress,
    /// Connection IDs were not negotiated on this association.
    #[error("no connection id was negotiated")]
    ConnectionIdNotNegotiated,
    /// A DTLS 1.3 `NewConnectionId` message is already awaiting acknowledgement.
    #[error("a NewConnectionId is waiting for its acknowledgement")]
    NewConnectionIdInProgress,
    /// All connection IDs on an association must share the negotiated length.
    #[error("connection ids of one association must have the same length")]
    ConnectionIdLengthMismatch,
    /// A DTLS 1.3 `RequestConnectionId` message is still unfulfilled.
    #[error("a RequestConnectionId is still unfulfilled")]
    ConnectionIdRequestInProgress,
    /// Peer sent a `KeyUpdate` under old keys after announcing new ones.
    #[error("a KeyUpdate under old keys after a KeyUpdate announced new ones")]
    KeyUpdateUnderOldKeys,
    /// Peer sent `NewConnectionId` with `cid_immediate` and an empty connection ID list.
    #[error("cid_immediate without a connection id")]
    ImmediateConnectionIdEmpty,
    /// Peer sent too many `RequestConnectionId` messages.
    #[error("too many RequestConnectionId messages")]
    TooManyConnectionIdRequests,
    /// Session resumption carries no certificate for the configured peer-certificate check.
    #[error("a resumption carries no certificate for the configured check")]
    ResumptionMissingCertificate,
    /// Server sent a second `HelloRetryRequest` in the same DTLS 1.3 handshake.
    #[error("a second HelloRetryRequest")]
    DuplicateHelloRetryRequest,
    /// Post-handshake authentication is forbidden after an external PSK handshake (RFC 9846).
    #[error(
        "no post-handshake authentication after an external PSK handshake (RFC 9846 section 4.4.2)"
    )]
    PostHandshakeAuthWithExternalPsk,
    /// Client did not offer the `post_handshake_auth` extension.
    #[error("the client did not offer post-handshake authentication")]
    PostHandshakeAuthNotOffered,
    /// Too many unanswered DTLS 1.3 `CertificateRequest` messages are outstanding.
    #[error("too many unanswered CertificateRequests")]
    TooManyCertificateRequests,
    /// DTLS 1.3 `KeyUpdate.request_update` byte is neither 0 nor 1.
    #[error("KeyUpdate.request_update is neither 0 nor 1 (got {0})")]
    InvalidKeyUpdateRequest(u8),
    /// DTLS 1.3 `NewConnectionId.usage` byte is neither `cid_spare` nor `cid_immediate`.
    #[error("NewConnectionId.usage is invalid (got {0})")]
    InvalidConnectionIdUsage(u8),
    /// Malformed ALPN extension payload.
    #[error("malformed application_layer_protocol_negotiation extension")]
    MalformedAlpnExtension,
    /// Malformed `connection_id` extension payload.
    #[error("malformed connection_id extension")]
    MalformedConnectionIdExtension,
    /// DTLS 1.2 session without Extended Master Secret cannot be resumed.
    #[error("a session without the extended master secret is not resumed")]
    ResumptionWithoutExtendedMasterSecret,
    /// Server attempted resumption without a session having been offered.
    #[error("no session was offered")]
    NoResumptionSessionOffered,
    /// Server resumed a session with mismatched Extended Master Secret negotiation.
    #[error("the server resumed a session with mismatched extended master secret")]
    ResumptionExtendedMasterSecretMismatch,
    /// Serializing or deserializing DTLS connection state failed.
    #[error("DTLS state serialization error: {0}")]
    StateSerialization(String),
    /// Application `verify_peer_certificate` callback rejected the peer certificate.
    #[error("peer certificate rejected: {0}")]
    PeerCertificateRejected(String),
    /// Application PSK callback rejected the PSK identity.
    #[error("PSK rejected: {0}")]
    PskRejected(String),

    // Wrapped external errors
    /// Cryptographic provider failure.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Invalid UTF-8 in a string field (for example SNI hostname).
    #[error("utf8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

// Temporary PR 1->PR 2 bridge; removed when rtci::Error lands
impl From<Error> for shared::error::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::ErrConnClosed => shared::error::Error::ErrConnClosed,
            Error::ErrInvalidCipherSuite => shared::error::Error::ErrInvalidCipherSuite,
            Error::ErrNoAvailableCipherSuites => shared::error::Error::ErrNoAvailableCipherSuites,
            Error::ErrNoMatchingCertificateFingerprint => {
                shared::error::Error::ErrNoMatchingCertificateFingerprint
            }
            Error::ErrRequestedButNoSrtpExtension => {
                shared::error::Error::ErrRequestedButNoSrtpExtension
            }
            Error::InvalidPEM(s) => shared::error::Error::InvalidPEM(s),
            Error::Io(e) => shared::error::Error::Io(shared::error::IoError(e)),
            Error::Utf8(e) => shared::error::Error::Utf8(e),
            other => shared::error::Error::Dtls(shared::error::StdError(Box::new(other))),
        }
    }
}
