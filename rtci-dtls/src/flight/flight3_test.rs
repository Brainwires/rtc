//! What a DTLS 1.2 client does with a ServerKeyExchange that names a curve it did not offer
//! (RFC 8422 section 5.4: the server "MUST" select one from the client's supported_groups), or
//! a TLS 1.3-only group (the hybrid ML-KEM code points of RFC 10024, which no DTLS 1.2 ECDHE
//! exchange is specified for): illegal_parameter, before any key is generated for it. The
//! client used to build a key pair for whatever curve the message named and put its share in
//! the ClientKeyExchange, an exchange nobody specified (security review F-6).

use super::flight3::handle_server_key_exchange;
use crate::alert::AlertDescription;
use crate::config::ConfigBuilder;
use crate::curve::EllipticCurveType;
use crate::curve::named_curve::NamedCurve;
use crate::dtls13::handshake_test::provider;
use crate::error::{Error, Result};
use crate::handshake::handshake_message_server_key_exchange::HandshakeMessageServerKeyExchange;
use crate::signature_hash_algorithm::{HashAlgorithm, SignatureAlgorithm, SignatureHashAlgorithm};
use crate::state::State;

fn server_key_exchange(named_curve: NamedCurve) -> HandshakeMessageServerKeyExchange {
    HandshakeMessageServerKeyExchange {
        identity_hint: vec![],
        elliptic_curve_type: EllipticCurveType::NamedCurve,
        named_curve,
        // The share is never looked at for a refused curve; for an accepted one a P-256
        // point of the right shape, unusable as it is, is refused later by the key agreement.
        public_key: vec![4; 65],
        algorithm: SignatureHashAlgorithm {
            hash: HashAlgorithm::Sha256,
            signature: SignatureAlgorithm::Ecdsa,
        },
        signature: vec![],
    }
}

#[test]
fn a_server_key_exchange_over_a_curve_the_client_did_not_offer_is_an_illegal_parameter()
-> Result<()> {
    let provider = provider();
    let cfg = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .build(true, None)?;
    assert_eq!(
        cfg.local_named_curves,
        vec![NamedCurve::P256, NamedCurve::X25519, NamedCurve::P384],
        "the curves this client offers"
    );
    for named_curve in [
        NamedCurve::X25519MlKem768,
        NamedCurve::SecP384r1MlKem1024,
        NamedCurve::Unsupported,
    ] {
        let mut state = State::new(provider.clone(), true);
        let outcome =
            handle_server_key_exchange(&mut state, &cfg, &server_key_exchange(named_curve));
        let (alert, error) = outcome.expect_err("refused");
        assert_eq!(
            alert.map(|alert| alert.alert_description),
            Some(AlertDescription::IllegalParameter),
            "{named_curve:?}"
        );
        assert!(
            matches!(error, Some(Error::ErrInvalidNamedCurve)),
            "{named_curve:?}: {error:?}"
        );
        assert!(
            state.v12_hs().is_none_or(|hs| hs.local_keypair.is_none()),
            "{named_curve:?}: no key pair was made for it"
        );
        assert_eq!(state.key_exchange_group, None, "{named_curve:?}");
    }

    // A curve the client did not list, though a DTLS 1.2 curve: the same.
    let mut cfg_p256_only = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .build(true, None)?;
    cfg_p256_only.local_named_curves = vec![NamedCurve::P256];
    let mut state = State::new(provider.clone(), true);
    let (alert, _) = handle_server_key_exchange(
        &mut state,
        &cfg_p256_only,
        &server_key_exchange(NamedCurve::P384),
    )
    .expect_err("refused");
    assert_eq!(
        alert.map(|alert| alert.alert_description),
        Some(AlertDescription::IllegalParameter)
    );
    assert!(state.v12_hs().is_none_or(|hs| hs.local_keypair.is_none()));

    // An offered curve is taken: the key exchange runs (and refuses this share as a point,
    // RFC 8422 section 5.10, also an illegal_parameter, but with a key pair made and the
    // curve's error).
    let mut state = State::new(provider, true);
    let outcome =
        handle_server_key_exchange(&mut state, &cfg, &server_key_exchange(NamedCurve::P256));
    match outcome {
        Ok(()) => assert_eq!(state.key_exchange_group, Some(NamedCurve::P256)),
        Err((alert, error)) => {
            assert_eq!(
                alert.map(|alert| alert.alert_description),
                Some(AlertDescription::IllegalParameter)
            );
            assert!(
                !matches!(error, Some(Error::ErrInvalidNamedCurve)),
                "refused as a point, not as a curve: {error:?}"
            );
        }
    }
    Ok(())
}
