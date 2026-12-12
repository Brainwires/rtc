//! An ECDSA P-384 certificate key, what rcgen 0.14.11's `KeyPair::generate()` returns: the
//! application hands it to the engine (`RTCCertificate::from_key_pair`, or a key imported into
//! a provider and `RTCCertificate::generate_from_signing_key`) and two peer connections that use
//! such certificates connect over DTLS 1.3 and DTLS 1.2 with every built-in provider, signing
//! with `ecdsa_secp384r1_sha384` (RFC 8446 section 4.2.3; in DTLS 1.2 the ECDSA / SHA-384 pair,
//! RFC 5246 section 7.4.1.4.1, RFC 8422 section 5.1.1). The fingerprint stays the SHA-256 hash of
//! the certificate (RFC 8122 section 5; a SHA-384 one follows it, the certificate's own
//! signature hash); the engine's own certificates stay on P-256 (RFC 8827 section 6.5).

mod dtls_sdp_common;

use anyhow::Result;
use dtls::cipher_suite::CipherSuiteId;
use dtls_sdp_common::{Peer, World};
use rtci::crypto::{HashAlgorithm, RTCCryptoProvider, SignatureScheme};
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::RTCDtlsTransportState;
use rtci::statistics::StatsSelector;
use std::sync::Arc;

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

/// A certificate on a fresh P-384 rcgen key, the key imported into `provider`.
fn p384_certificate(provider: &Arc<dyn RTCCryptoProvider>) -> Result<RTCCertificate> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let signing_key = provider.crypto().import_signing_key(
        SignatureScheme::EcdsaP384Sha384,
        &zeroize::Zeroizing::new(key_pair.serialize_der()),
    )?;
    Ok(RTCCertificate::generate_from_signing_key(
        RTCCertificateParams::new(vec!["p384.rtc.test".to_owned()]),
        SignatureScheme::EcdsaP384Sha384,
        signing_key,
    )?)
}

fn peer(
    addr: &str,
    provider: &Arc<dyn RTCCryptoProvider>,
    certificate: RTCCertificate,
    suites: Option<Vec<CipherSuiteId>>,
) -> Result<Peer> {
    let mut setting_engine = SettingEngineBuilder::new().with_crypto_provider(provider.clone());
    if let Some(suites) = suites {
        setting_engine = setting_engine.dtls(|s| s.with_cipher_suites(suites));
    }
    Peer::with_configuration(
        addr,
        RTCConfigurationBuilder::new()
            .with_certificates(vec![certificate])
            .build(),
        setting_engine.build(),
    )
}

/// rcgen's default key, whatever its curve, is accepted by
/// `rtci_dtls::crypto::CryptoPrivateKey::from_key_pair` (0.6.5 and earlier refused the P-384
/// key rcgen 0.14.11 gives with "Unsupported key_pair"), and importing it via
/// `RTCCertificate::generate_from_signing_key` works for both. The certificate's first
/// fingerprint is SHA-256 over its DER.
#[test]
fn rcgen_default_and_p384_key_pairs_are_accepted() -> Result<()> {
    let provider = rtci::crypto::default_provider()?;
    for (key_pair, scheme) in [
        (
            rcgen::KeyPair::generate()?,
            SignatureScheme::EcdsaP256Sha256,
        ),
        (
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?,
            SignatureScheme::EcdsaP384Sha384,
        ),
    ] {
        let dtls_key = dtls::crypto::CryptoPrivateKey::from_key_pair(&key_pair, provider.crypto())?;
        let actual_scheme = if key_pair.is_compatible(&rcgen::PKCS_ECDSA_P384_SHA384) {
            SignatureScheme::EcdsaP384Sha384
        } else {
            scheme
        };
        let signing_key = provider
            .crypto()
            .import_signing_key(actual_scheme, &key_pair.serialize_der())?;
        let certificate = RTCCertificate::generate_from_signing_key(
            RTCCertificateParams::new(vec!["p384.rtc.test".to_owned()]),
            actual_scheme,
            signing_key,
        )?;
        assert_eq!(certificate.dtls_certificate.private_key, dtls_key);
        let der = certificate.dtls_certificate.certificate[0]
            .as_ref()
            .to_vec();
        let fingerprints = certificate.get_fingerprints(provider.crypto())?;
        assert_eq!(fingerprints[0].algorithm, "sha-256");
        assert_eq!(
            fingerprints[0],
            certificate.fingerprint(provider.crypto(), HashAlgorithm::Sha256)?
        );
        let sha256 = provider.crypto().hash(HashAlgorithm::Sha256, &der)?;
        let hex: Vec<String> = sha256.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(fingerprints[0].value.to_uppercase(), hex.join(":"));
    }
    Ok(())
}

/// Two peer connections with P-384 certificates connect over DTLS 1.3 and DTLS 1.2, on every
/// pair of built-in providers: each verifies the other's ECDSA P-384 / SHA-384 signatures and
/// holds the certificate whose fingerprint was signalled, and the data channel carries messages.
#[test]
fn p384_certificates_connect_over_dtls_1_3_and_1_2() -> Result<()> {
    let providers = built_in_providers();
    assert!(!providers.is_empty());
    for (offerer_name, offerer) in &providers {
        for (answerer_name, answerer) in &providers {
            for (dtls, suites, version) in [
                ("DTLS 1.3", None, "FEFC"),
                (
                    "DTLS 1.2",
                    Some(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256]),
                    "FEFD",
                ),
            ] {
                let what =
                    format!("{dtls}, offerer on {offerer_name}, answerer on {answerer_name}");
                let certificates = [p384_certificate(offerer)?, p384_certificate(answerer)?];
                let ders: Vec<Vec<u8>> = certificates
                    .iter()
                    .map(|c| c.dtls_certificate.certificate[0].as_ref().to_vec())
                    .collect();
                let [offerer_certificate, answerer_certificate] = certificates;
                let mut world = World::new(
                    peer(
                        "10.0.0.1:5000",
                        offerer,
                        offerer_certificate,
                        suites.clone(),
                    )?,
                    peer("10.0.0.2:5000", answerer, answerer_certificate, None)?,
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
                    assert_eq!(tls_version.as_deref(), Some(version), "{what}: peer {i}");
                    assert_eq!(
                        peer.remote_certificate().as_ref(),
                        Some(&ders[1 - i]),
                        "{what}: peer {i} holds the other's P-384 certificate"
                    );
                    assert!(!peer.failed(), "{what}: peer {i}");
                }
            }
        }
    }
    Ok(())
}
