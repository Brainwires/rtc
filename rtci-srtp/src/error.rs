//! Typed errors for SRTP/SRTCP encryption, decryption, key derivation, and replay protection.

use crypto::CryptoError;
use thiserror::Error;

/// Convenience result alias for `rtci-srtp` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by SRTP/SRTCP contexts, ciphers, key derivation, and configuration validation.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Underlying RTP header marshaling/unmarshaling error.
    #[error("RTP error: {0}")]
    Rtp(#[from] rtp::Error),
    /// Underlying RTCP header marshaling/unmarshaling error.
    #[error("RTCP error: {0}")]
    Rtcp(#[from] rtcp::Error),
    /// Underlying cryptographic provider error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Unknown or unsupported DTLS-SRTP protection profile.
    #[error("no such SRTP profile")]
    ErrNoSuchSrtpProfile,
    /// SRTP packet exceeds the maximum packets allowed for an SSRC or master key.
    #[error("exceeded max packets")]
    ErrExceededMaxPackets,
    /// Authentication tag verification failed.
    #[error("failed to verify auth tag")]
    ErrFailedToVerifyAuthTag,
    /// RTP header is smaller than the minimum fixed header size.
    #[error("header size insufficient")]
    ErrHeaderSizeInsufficient,
    /// RTP header is too small to contain the indicated header extension.
    #[error("header size insufficient for extension")]
    ErrHeaderSizeInsufficientForExtension,
    /// RTCP packet is too short to be valid.
    #[error("RTCP packet too short")]
    ErrTooShortRtcp,
    /// RTP packet is too short to be valid.
    #[error("RTP packet too short")]
    ErrTooShortRtp,
    /// Invalid master key length for the selected protection profile.
    #[error("SRTP master key must be of length {0}, got {1}")]
    SrtpMasterKeyLength(usize, usize),
    /// Invalid master salt length for the selected protection profile.
    #[error("SRTP salt must be of length {0}, got {1}")]
    SrtpSaltLength(usize, usize),
    /// Invalid master key length (profile check).
    #[error("invalid master key length")]
    InvalidMasterKeyLength,
    /// Invalid master salt length (profile check).
    #[error("invalid master salt length")]
    InvalidMasterSaltLength,
    /// SRTP packet buffer is too small to hold the header, MKI, and authentication tag.
    #[error("SRTP packet too small: {0} < {1}")]
    SrtpTooSmall(usize, usize),
    /// SRTCP packet buffer is too small to hold the header, index, MKI, and authentication tag.
    #[error("SRTCP packet too small: {0} < {1}")]
    SrtcpTooSmall(usize, usize),
    /// SRTP packet failed replay check (duplicate SSRC + index).
    #[error("SRTP SSRC {0} index {1} duplicated")]
    SrtpSsrcDuplicated(u32, u16),
    /// SRTCP packet failed replay check (duplicate SSRC + index).
    #[error("SRTCP SSRC {0} index {1} duplicated")]
    SrtcpSsrcDuplicated(u32, usize),
    /// Outbound SRTP packet reused an already-encrypted (SSRC, ROC, sequence) index.
    #[error("SRTP SSRC {0} seq {1}: index reused")]
    SrtpIndexReused(u32, u16),
    /// Context reached the maximum number of tracked SSRCs.
    #[error("SRTP SSRC {0}: too many SSRCs (max {1})")]
    SrtpTooManySsrcs(u32, usize),
    /// Failed to verify SRTP authentication tag.
    #[error("failed to verify RTP auth tag")]
    RtpFailedToVerifyAuthTag,
    /// Failed to verify SRTCP authentication tag.
    #[error("failed to verify RTCP auth tag")]
    RtcpFailedToVerifyAuthTag,
    /// Unsupported `index_over_kdr` value in SRTP key derivation.
    #[error("unsupported index over KDR")]
    UnsupportedIndexOverKdr,
    /// Requested keystream or PRF output length is unsupported.
    #[error("unsupported output length")]
    UnsupportedOutLength,
    /// Unsupported RTP/RTCP version field (must be 2).
    #[error("bad RTP/RTCP version")]
    BadVersion,
    /// Crypto provider returned an AEAD tag length different from RFC 7714.
    #[error("SRTP AES-GCM requires a {expected}-byte tag, provider returned {actual}")]
    UnexpectedAeadTagLength {
        /// Required AEAD tag length in bytes.
        expected: usize,
        /// Actual tag length returned by the crypto provider.
        actual: usize,
    },
    /// Protection profile requires cryptographic algorithms not supported by the provider.
    #[error("SRTP protection profile {profile} requires unsupported algorithms: {algorithms}")]
    UnsupportedProfileAlgorithms {
        /// Protection profile name.
        profile: String,
        /// Description of missing algorithms.
        algorithms: String,
    },

    /// Payload exceeds the maximum AES-CM keystream length for a single SRTP IV.
    #[error("{actual} octets to encrypt with one SRTP IV: AES-CM allows {max}")]
    KeystreamLengthExceeded {
        /// Attempted payload length in octets.
        actual: usize,
        /// Maximum permitted length in octets.
        max: usize,
    },
    /// Non-AES-CM/NULL protection profile passed to `CipherAesCmHmacSha1`.
    #[error("no AES protection profile passed to CipherAesCmHmacSha1")]
    IncompatibleAesCmProfile,
    /// Non-zero SRTP key derivation rate requires a retained crypto provider.
    #[error("a non-zero SRTP key derivation rate needs a retained crypto provider")]
    MissingCryptoProviderForKdr,
    /// Session keys cannot be re-derived because no master key was retained.
    #[error("SRTP session keys cannot be derived again: no master key retained")]
    MasterKeyNotRetained,
    /// DTLS-SRTP exported keying material length does not match the profile.
    #[error("invalid DTLS-SRTP keying material length: expected {expected}, got {actual}")]
    InvalidKeyingMaterialLength {
        /// Expected keying material length in bytes.
        expected: usize,
        /// Actual length provided.
        actual: usize,
    },
    /// Operation requires an MKI-enabled SRTP context.
    #[error("this SRTP context uses no MKI: it has one master key")]
    MkiNotEnabled,
    /// Provided MKI length does not match the context's MKI length.
    #[error("MKI of {actual} octets in a context whose MKIs have {expected}")]
    MkiLengthMismatch {
        /// Expected MKI length in octets.
        expected: usize,
        /// Actual MKI length provided.
        actual: usize,
    },
    /// Provided MKI length is outside RFC 3711 range `1..=max`.
    #[error("an MKI has 1 to {max} octets, not {actual}")]
    InvalidMkiLength {
        /// Actual MKI length provided.
        actual: usize,
        /// Maximum supported MKI length in octets.
        max: usize,
    },
    /// MKI already identifies an existing master key in this context.
    #[error("the MKI already names a master key")]
    DuplicateMki,
    /// SRTP context has reached its maximum number of master keys.
    #[error("the SRTP context already holds {max} master keys")]
    TooManyMasterKeys {
        /// Maximum number of master keys permitted.
        max: usize,
    },
    /// Cannot remove the master key currently active for sending.
    #[error("the master key in use for sending cannot be removed")]
    CannotRemoveActiveSendingKey,
    /// No master key matches the given MKI.
    #[error("no master key has this MKI")]
    UnknownMki,
    /// Inbound SRTP/SRTCP packet carried an MKI not present in the context.
    #[error("SRTP packet carries an unknown MKI")]
    PacketUnknownMki,
    /// Inbound SRTP packet carried unencrypted CSRCs or header extensions while Cryptex is required.
    #[error(
        "SRTP packet (SSRC {ssrc}, sequence number {sequence_number}) carries CSRCs or header extensions without Cryptex, which is required"
    )]
    CryptexRequiredInbound {
        /// Stream SSRC.
        ssrc: u32,
        /// RTP sequence number.
        sequence_number: u16,
    },
    /// Outbound RTP packet carried CSRCs or a header extension that Cryptex cannot protect while Cryptex is required.
    #[error(
        "RTP packet (SSRC {ssrc}, sequence number {sequence_number}) has CSRCs or a header extension that Cryptex, which is required, cannot protect"
    )]
    CryptexRequiredOutbound {
        /// Stream SSRC.
        ssrc: u32,
        /// RTP sequence number.
        sequence_number: u16,
    },
    /// RTP header extension ID 0 is padding and cannot be encrypted (RFC 6904).
    #[error("header extension id 0 is padding and cannot be encrypted")]
    HeaderExtensionIdZero,
    /// SRTP key derivation rate is not 0 or a power of two up to `2^24`.
    #[error("SRTP key derivation rate {0} is not zero or a power of two up to 2^24")]
    InvalidKeyDerivationRate(u64),
    /// SRTP/SRTCP key lifetime is outside RFC 3711 bounds (`1..=2^48` SRTP, `1..=2^31` SRTCP).
    #[error("SRTP key lifetime {0} is outside 1..=2^48 SRTP and 1..=2^31 SRTCP packets")]
    InvalidKeyLifetime(String),
    /// Replay protection window size is below the RFC 3711 §3.3.2 minimum.
    #[error(
        "SRTP replay window of {actual} packets is below the minimum of {min} (RFC 3711 section 3.3.2)"
    )]
    ReplayWindowTooSmall {
        /// Configured window size.
        actual: usize,
        /// RFC 3711 minimum window size.
        min: usize,
    },
}
