//! The crypto providers this crate ships: `ring` (feature `crypto-ring`) and `aws-lc-rs` (feature
//! `crypto-aws-lc-rs`), each with its hashing/AEAD/signature implementation, its random source
//! and its provider object for the DTLS, SRTP and TURN layers.

#[cfg(feature = "crypto-aws-lc-rs")]
mod aws_lc_rs;
#[cfg(feature = "crypto-ring")]
mod ring;

#[cfg(feature = "crypto-aws-lc-rs")]
pub use aws_lc_rs::{AwsLcRsCrypto, AwsLcRsProvider, AwsLcRsRandom};
#[cfg(feature = "crypto-ring")]
pub use ring::{RingCrypto, RingProvider, RingRandom};
#[cfg(all(feature = "crypto-ring", feature = "test-support"))]
#[doc(hidden)]
pub use ring::{ring_key_exchange_respond_with_seed, ring_key_exchange_with_seed};

/// Returns whether the built-in AWS-LC provider is executing inside the validated FIPS 140-3
/// module (`crypto-aws-lc-fips`, with power-on self-tests passed).
///
/// Always returns `false` when built without `crypto-aws-lc-rs`, or when `aws-lc-rs` is not
/// linked against `aws-lc-fips-sys`.
#[must_use]
pub fn is_fips_mode() -> bool {
    #[cfg(feature = "crypto-aws-lc-rs")]
    {
        AwsLcRsCrypto::is_fips_mode()
    }
    #[cfg(not(feature = "crypto-aws-lc-rs"))]
    {
        false
    }
}
