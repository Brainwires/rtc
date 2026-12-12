//! End-to-end WebRTC peer connection loopback authenticating both peers with FIPS 204
//! ML-DSA-87 (`0x0906`, OID `2.16.840.1.101.3.4.3.19`) certificates over DTLS 1.3 and
//! exchanging SCTP data-channel messages + SRTP keying material.

#![cfg(feature = "crypto-aws-lc-rs")]

mod dtls_sdp_common;

use anyhow::Result;
use dtls_sdp_common::{Peer, World};
use rtci::crypto::{RTCCryptoProvider, SignatureScheme};
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::RTCDtlsTransportState;
use rtci::statistics::StatsSelector;
use std::sync::Arc;

#[test]
fn ml_dsa_87_certificates_connect_over_dtls_1_3_and_exchange_data() -> Result<()> {
    let provider: Arc<dyn RTCCryptoProvider> =
        Arc::new(rtci::crypto::providers::AwsLcRsProvider::new());

    let offerer_cert = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::MlDsa87,
        RTCCertificateParams::new(vec!["offerer.mldsa87.test".to_owned()]),
    )?;
    let answerer_cert = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::MlDsa87,
        RTCCertificateParams::new(vec!["answerer.mldsa87.test".to_owned()]),
    )?;

    let offerer_fps = offerer_cert.get_fingerprints(provider.crypto())?;
    assert!(
        offerer_fps.iter().any(|fp| fp.algorithm == "sha-384"),
        "ML-DSA-87 certificate must emit a sha-384 SDP fingerprint"
    );

    let ders = [
        offerer_cert.dtls_certificate.certificate[0]
            .as_ref()
            .to_vec(),
        answerer_cert.dtls_certificate.certificate[0]
            .as_ref()
            .to_vec(),
    ];

    let build_peer = |addr: &str, cert: RTCCertificate| -> Result<Peer> {
        let setting_engine = SettingEngineBuilder::new()
            .with_crypto_provider(provider.clone())
            .dtls(|s| {
                s.with_prefer_post_quantum_1024(true)
                    .with_require_post_quantum_key_exchange(true)
            })
            .build();
        Peer::with_configuration(
            addr,
            RTCConfigurationBuilder::new()
                .with_certificates(vec![cert])
                .build(),
            setting_engine,
        )
    };

    let mut world = World::new(
        build_peer("10.0.0.1:5000", offerer_cert)?,
        build_peer("10.0.0.2:5000", answerer_cert)?,
    );
    world.connect()?;
    world.ping_pong("ML-DSA-87 DTLS 1.3 loopback")?;

    let now = world.now;
    for (i, peer) in world.peers.iter_mut().enumerate() {
        assert_eq!(
            peer.dtls_state(now),
            RTCDtlsTransportState::Connected,
            "peer {i}"
        );
        let stats = peer.pc.get_stats(now, StatsSelector::None);
        let transport = stats.transport().expect("transport stats");
        assert_eq!(transport.tls_version, "FEFC", "peer {i}: DTLS 1.3");
        assert_eq!(
            stats.tls_group(&transport.stats.id),
            Some("SecP384r1MLKEM1024"),
            "peer {i}: hybrid PQ 1024 group"
        );
        assert_eq!(
            peer.remote_certificate().as_ref(),
            Some(&ders[1 - i]),
            "peer {i} holds remote ML-DSA-87 certificate"
        );
        assert!(!peer.failed(), "peer {i}");
    }

    Ok(())
}
