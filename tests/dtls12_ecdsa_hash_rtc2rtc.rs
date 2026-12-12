//! DTLS 1.2 ECDSA with the other curve's hash between two peer connections: each peer's
//! certificate key is P-256 and signs with SHA-384 only (RFC 5246 section 7.4.1.4.1: the
//! signature_algorithms pair names the hash, and the curve is the certificate's; RFC 8422
//! section 5.10), so the server's ServerKeyExchange and the client's CertificateVerify are
//! signed under `(ECDSA, SHA-384)` with a P-256 key. Each side verifies them, on every pair of
//! built-in providers, and the data channel carries messages. Until 0.6.6 the verifier took
//! `(ECDSA, SHA-384)` to mean P-384 and refused the signature.
//!
//! Neither built-in provider signs P-256 with SHA-384, so the key here is `rtci-crypto`'s test
//! signer (`test_support::EcdsaTestSigner`, RustCrypto `p256`); what is under test is the
//! verification.

mod dtls_sdp_common;

use anyhow::Result;
use dtls::cipher_suite::CipherSuiteId;
use dtls_sdp_common::{Peer, World};
use rtci::crypto::{RTCCryptoProvider, SignatureScheme, SigningKey};
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::RTCDtlsTransportState;
use rtci::statistics::StatsSelector;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn signer(pkcs8: &[u8], claims: Vec<SignatureScheme>) -> Arc<dyn SigningKey> {
    rtci::crypto::test_support::EcdsaTestSigner::from_pkcs8(
        pkcs8,
        claims,
        rtci::crypto::default_provider().expect("a provider"),
    )
    .expect("a P-256 test signer")
}

/// A certificate on a fresh P-256 key (self-signed with ECDSA / SHA-256) whose DTLS
/// signatures are made with SHA-384 only.
fn p256_signing_sha384() -> Result<RTCCertificate> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let pkcs8 = key_pair.serialize_der();
    let issued = RTCCertificate::generate_from_signing_key(
        RTCCertificateParams::new(vec!["p256-sha384.rtc.test".to_owned()]),
        SignatureScheme::EcdsaP256Sha256,
        signer(&pkcs8, vec![SignatureScheme::EcdsaP256Sha256]),
    )?;
    Ok(RTCCertificate::from_signing_key(
        issued.dtls_certificate.certificate.clone(),
        signer(&pkcs8, vec![SignatureScheme::EcdsaP256Sha384]),
        SystemTime::now() + Duration::from_secs(86_400),
    ))
}

#[allow(clippy::vec_init_then_push)]
fn built_in_providers() -> Vec<(&'static str, Arc<dyn RTCCryptoProvider>)> {
    let mut providers: Vec<(&'static str, Arc<dyn RTCCryptoProvider>)> = Vec::new();
    #[cfg(feature = "crypto-ring")]
    providers.push((
        "ring",
        Arc::new(rtci::crypto::providers::RingProvider::new()),
    ));
    #[cfg(feature = "crypto-aws-lc-rs")]
    providers.push((
        "aws-lc-rs",
        Arc::new(rtci::crypto::providers::AwsLcRsProvider::new()),
    ));
    providers
}

fn peer(
    addr: &str,
    provider: &Arc<dyn RTCCryptoProvider>,
    certificate: RTCCertificate,
) -> Result<Peer> {
    Peer::with_configuration(
        addr,
        RTCConfigurationBuilder::new()
            .with_certificates(vec![certificate])
            .build(),
        SettingEngineBuilder::new()
            .with_crypto_provider(provider.clone())
            .dtls(|s| {
                s.with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
            })
            .build(),
    )
}

#[test]
fn a_p256_key_signing_sha384_connects_over_dtls_1_2() -> Result<()> {
    let providers = built_in_providers();
    assert!(!providers.is_empty());
    for (offerer_name, offerer) in &providers {
        for (answerer_name, answerer) in &providers {
            let what = format!("offerer on {offerer_name}, answerer on {answerer_name}");
            let certificates = [p256_signing_sha384()?, p256_signing_sha384()?];
            let ders: Vec<Vec<u8>> = certificates
                .iter()
                .map(|c| c.dtls_certificate.certificate[0].as_ref().to_vec())
                .collect();
            let [offerer_certificate, answerer_certificate] = certificates;
            let mut world = World::new(
                peer("10.0.0.1:5000", offerer, offerer_certificate)?,
                peer("10.0.0.2:5000", answerer, answerer_certificate)?,
            );
            world.connect()?;
            world.ping_pong(&what)?;
            let now = world.now;
            for (i, peer) in world.peers.iter_mut().enumerate() {
                assert_eq!(
                    peer.dtls_state(now),
                    RTCDtlsTransportState::Connected,
                    "{what}: peer {i}"
                );
                let tls_version = peer
                    .pc
                    .get_stats(now, StatsSelector::None)
                    .transport()
                    .map(|transport| transport.tls_version.clone());
                assert_eq!(tls_version.as_deref(), Some("FEFD"), "{what}: peer {i}");
                assert_eq!(
                    peer.remote_certificate().as_ref(),
                    Some(&ders[1 - i]),
                    "{what}: peer {i}"
                );
            }
        }
    }
    Ok(())
}
