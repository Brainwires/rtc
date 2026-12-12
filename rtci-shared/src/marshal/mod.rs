use bytes::{Buf, BytesMut};
use thiserror::Error;

/// Error returned by the default [`Marshal::marshal`] implementation when an encoder
/// violates its own [`MarshalSize::marshal_size`] contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MarshalError {
    /// [`Marshal::marshal_to`] wrote a different number of bytes than
    /// [`MarshalSize::marshal_size`] predicted.
    #[error("marshal_to wrote {written} bytes, expected {expected}")]
    SizeMismatch {
        /// Number of bytes actually written by `marshal_to`.
        written: usize,
        /// Number of bytes predicted by `marshal_size`.
        expected: usize,
    },
}

/// The encoded size of a value, in bytes.
///
/// Implemented alongside [`Marshal`]/[`Unmarshal`] so a caller can size a buffer before
/// encoding, and so nested codecs can compute offsets without encoding twice.
pub trait MarshalSize: Send + Sync {
    /// The number of bytes [`Marshal::marshal_to`] will write for this value.
    fn marshal_size(&self) -> usize;
}

/// Encodes a value into its wire format.
///
/// Every protocol codec in the stack — STUN, RTP, RTCP, SDP, DTLS, SCTP — implements this
/// so that higher layers can serialize uniformly.
pub trait Marshal: MarshalSize {
    /// The crate-specific error type returned when encoding fails.
    type Error: std::error::Error + Send + Sync + From<MarshalError> + 'static;

    /// Encodes into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// Fails if `buf` is shorter than [`MarshalSize::marshal_size`], or if the value itself is
    /// not encodable (an out-of-range field, for instance).
    fn marshal_to(&self, buf: &mut [u8]) -> std::result::Result<usize, Self::Error>;

    /// Encodes into a freshly allocated buffer sized by [`MarshalSize::marshal_size`].
    ///
    /// # Errors
    ///
    /// Propagates any failure from [`Self::marshal_to`], or returns [`MarshalError::SizeMismatch`]
    /// if `marshal_to` wrote a different byte count than [`MarshalSize::marshal_size`].
    fn marshal(&self) -> std::result::Result<BytesMut, Self::Error> {
        let l = self.marshal_size();
        let mut buf = BytesMut::with_capacity(l);
        buf.resize(l, 0);
        let n = self.marshal_to(&mut buf)?;
        if n != l {
            Err(MarshalError::SizeMismatch {
                written: n,
                expected: l,
            }
            .into())
        } else {
            Ok(buf)
        }
    }
}

/// Decodes a value from its wire format.
pub trait Unmarshal: MarshalSize {
    /// The crate-specific error type returned when decoding fails.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Decodes one value from `buf`, advancing it past the bytes consumed.
    ///
    /// # Errors
    ///
    /// Fails if `buf` is truncated, or if its contents are not a valid encoding of `Self`.
    fn unmarshal<B>(buf: &mut B) -> std::result::Result<Self, Self::Error>
    where
        Self: Sized,
        B: Buf;
}
