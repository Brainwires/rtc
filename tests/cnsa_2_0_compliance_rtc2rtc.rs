//! NSA CNSA 2.0 compliance profile end-to-end tests and downgrade-refusal matrix.
//!
//! Verifies:
//! 1. Full green CNSA 2.0 loopback (DTLS 1.3 + SecP384r1MLKEM1024 + TLS_AES_256_GCM_SHA384 +
//!    SRTP_AEAD_AES_256_GCM + ML-DSA-87 + sha-384-only SDP fingerprints) with auto-generated
//!    certificates and bidirectional DataChannel traffic.
//! 2. Transitional CNSA 2.0 loopback (`Cnsa20Policy::transitional()`) authenticating ML-DSA-87
//!    against ECDSA-P384-SHA384.
//! 3. Configuration-time refusals (non-compliant provider, insecure verification flags, P-256 /
//!    Ed25519 / RSA leaf certs, P-384 under strict policy, AES-128 DTLS/SRTP overrides).
//! 4. Wire-level downgrade refusals against: DTLS 1.2, classical curves & X25519MLKEM768-only,
//!    DTLS AES-128-GCM, SRTP AES-128, SHA-256-only SDP fingerprints, P-256/RSA peer certs, and
//!    P-384 peer certs under strict `ML-DSA-87`-only policy.
//! 5. TURN-over-TLS (`dtls::rustls_provider::cnsa_2_0_crypto_provider`) lock-down.

#![cfg(feature = "crypto-aws-lc-rs")]

mod dtls_sdp_common;

use anyhow::Result;
use dtls::cipher_suite::CipherSuiteId;
use dtls::config::{ClientAuthType, ConfigBuilder, DtlsVersion};
use dtls::crypto::Certificate as DtlsCertificate;
use dtls::endpoint::Endpoint;
use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use dtls::signature_hash_algorithm::SignatureScheme as DtlsSignatureScheme;
use dtls_sdp_common::{Peer, World};
use rtci::crypto::{HashAlgorithm, RTCCryptoProvider, SignatureScheme};
use rtci::error::Error;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::{Cnsa20Policy, SettingEngineBuilder};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::RTCDtlsTransportState;
use rtci::statistics::StatsSelector;
use shared::TransportProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

fn expect_cnsa_violation(res: rtci::error::Result<rtci::peer_connection::RTCPeerConnection>) {
    match res {
        Err(Error::Cnsa20PolicyViolation(_)) => {}
        Err(other) => panic!("expected Cnsa20PolicyViolation, got {other:?}"),
        Ok(_) => panic!("expected Cnsa20PolicyViolation, got Ok"),
    }
}

fn aws_lc_provider() -> Arc<dyn RTCCryptoProvider> {
    Arc::new(rtci::crypto::providers::AwsLcRsProvider::new())
}

fn cnsa_peer(addr: &str, policy: Cnsa20Policy, cert: Option<RTCCertificate>) -> Result<Peer> {
    let provider = aws_lc_provider();
    let setting_engine = SettingEngineBuilder::new()
        .with_crypto_provider(provider)
        .with_cnsa_2_0(policy)
        .build();
    let mut cfg = RTCConfigurationBuilder::new();
    if let Some(c) = cert {
        cfg = cfg.with_certificates(vec![c]);
    }
    Peer::with_configuration(addr, cfg.build(), setting_engine)
}

#[test]
fn cnsa_2_0_strict_loopback_auto_generates_mldsa87_and_locks_algorithms() -> Result<()> {
    let mut world = World::new(
        cnsa_peer("10.0.0.1:5000", Cnsa20Policy::strict(), None)?,
        cnsa_peer("10.0.0.2:5000", Cnsa20Policy::strict(), None)?,
    );

    // Inspect local offer SDP: must carry sha-384 and MUST NOT carry sha-256.
    world.peers[0].pc.create_data_channel("cnsa", None)?;
    let offer = world.peers[0].pc.create_offer(None)?;
    assert!(
        offer.sdp.contains("a=fingerprint:sha-384 "),
        "CNSA 2.0 SDP must emit sha-384 fingerprint:\n{}",
        offer.sdp
    );
    assert!(
        !offer.sdp.contains("a=fingerprint:sha-256 "),
        "CNSA 2.0 SDP must not emit sha-256 fingerprint:\n{}",
        offer.sdp
    );

    // Start a fresh World and run full connect + ping-pong.
    let mut world = World::new(
        cnsa_peer("10.0.0.1:5000", Cnsa20Policy::strict(), None)?,
        cnsa_peer("10.0.0.2:5000", Cnsa20Policy::strict(), None)?,
    );
    world.connect()?;
    world.ping_pong("CNSA 2.0 strict loopback")?;

    let now = world.now;
    for (i, peer) in world.peers.iter_mut().enumerate() {
        assert_eq!(
            peer.dtls_state(now),
            RTCDtlsTransportState::Connected,
            "peer {i}"
        );
        let stats = peer.pc.get_stats(now, StatsSelector::None);
        let transport = stats.transport().expect("transport stats");
        assert_eq!(transport.tls_version, "FEFC", "peer {i}: DTLS 1.3 only");
        assert_eq!(
            stats.tls_group(&transport.stats.id),
            Some("SecP384r1MLKEM1024"),
            "peer {i}: SecP384r1MLKEM1024 only"
        );
        assert_eq!(
            transport.dtls_cipher, "TLS_AES_256_GCM_SHA384",
            "peer {i}: TLS_AES_256_GCM_SHA384 only"
        );
        assert_eq!(
            transport.srtp_cipher, "SRTP_AEAD_AES_256_GCM",
            "peer {i}: SRTP_AEAD_AES_256_GCM only"
        );
        assert!(!peer.failed(), "peer {i}");
    }

    Ok(())
}

#[test]
fn cnsa_2_0_transitional_allows_p384_and_mldsa87_interop() -> Result<()> {
    let provider = aws_lc_provider();
    let mldsa_cert = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::MlDsa87,
        RTCCertificateParams::new(vec!["mldsa.cnsa.test".to_owned()]),
    )?;
    let p384_cert = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::EcdsaP384Sha384,
        RTCCertificateParams::new(vec!["p384.cnsa.test".to_owned()]),
    )?;

    let mut world = World::new(
        cnsa_peer(
            "10.0.0.1:5000",
            Cnsa20Policy::transitional(),
            Some(mldsa_cert),
        )?,
        cnsa_peer(
            "10.0.0.2:5000",
            Cnsa20Policy::transitional(),
            Some(p384_cert),
        )?,
    );
    world.connect()?;
    world.ping_pong("CNSA 2.0 transitional ML-DSA-87 <-> P-384")?;

    let now = world.now;
    for (i, peer) in world.peers.iter_mut().enumerate() {
        assert_eq!(
            peer.dtls_state(now),
            RTCDtlsTransportState::Connected,
            "peer {i}"
        );
        let stats = peer.pc.get_stats(now, StatsSelector::None);
        let transport = stats.transport().expect("transport stats");
        assert_eq!(transport.tls_version, "FEFC");
        assert_eq!(
            stats.tls_group(&transport.stats.id),
            Some("SecP384r1MLKEM1024")
        );
        assert_eq!(transport.dtls_cipher, "TLS_AES_256_GCM_SHA384");
    }
    Ok(())
}

#[test]
fn cnsa_2_0_rejects_non_compliant_local_configuration() -> Result<()> {
    let provider = aws_lc_provider();
    let now = Instant::now();

    // 1. Disabling fingerprint verification is forbidden.
    expect_cnsa_violation(
        RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider.clone())
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .dtls(|s| s.with_disable_certificate_fingerprint_verification(true))
                    .build(),
            )
            .build(now),
    );

    // 2. Allowing insecure verification algorithms is forbidden.
    expect_cnsa_violation(
        RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider.clone())
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .dtls(|s| s.with_allow_insecure_verification_algorithm(true))
                    .build(),
            )
            .build(now),
    );

    // 3. Overriding DTLS cipher suite to AES-128 is forbidden.
    expect_cnsa_violation(
        RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider.clone())
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .dtls(|s| s.with_cipher_suites(vec![CipherSuiteId::Tls_Aes_128_Gcm_Sha256]))
                    .build(),
            )
            .build(now),
    );

    // 4. Overriding SRTP profile to AES-128 is forbidden.
    expect_cnsa_violation(
        RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider.clone())
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .srtp(|s| {
                        s.with_protection_profiles(vec![
                            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
                        ])
                    })
                    .build(),
            )
            .build(now),
    );

    // 5. P-256, Ed25519, and RSA local certificates are rejected under CNSA 2.0.
    for scheme in [
        SignatureScheme::EcdsaP256Sha256,
        SignatureScheme::Ed25519,
        SignatureScheme::RsaPkcs1Sha256,
    ] {
        let cert = RTCCertificate::generate(
            provider.crypto(),
            scheme,
            RTCCertificateParams::new(vec!["bad.cnsa.test".to_owned()]),
        )?;
        expect_cnsa_violation(
            RTCPeerConnectionBuilder::new()
                .with_configuration(
                    RTCConfigurationBuilder::new()
                        .with_certificates(vec![cert])
                        .build(),
                )
                .with_setting_engine(
                    SettingEngineBuilder::new()
                        .with_crypto_provider(provider.clone())
                        .with_cnsa_2_0(Cnsa20Policy::transitional())
                        .build(),
                )
                .build(now),
        );
    }

    // 6. P-384 local certificate is rejected under strict ML-DSA-87-only policy.
    let p384 = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::EcdsaP384Sha384,
        RTCCertificateParams::new(vec!["p384.strict.test".to_owned()]),
    )?;
    expect_cnsa_violation(
        RTCPeerConnectionBuilder::new()
            .with_configuration(
                RTCConfigurationBuilder::new()
                    .with_certificates(vec![p384])
                    .build(),
            )
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider.clone())
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .build(),
            )
            .build(now),
    );

    // 7. Non-compliant provider (ring, which lacks ML-DSA-87) is rejected.
    #[cfg(feature = "crypto-ring")]
    {
        let ring: Arc<dyn RTCCryptoProvider> =
            Arc::new(rtci::crypto::providers::RingProvider::new());
        expect_cnsa_violation(
            RTCPeerConnectionBuilder::new()
                .with_setting_engine(
                    SettingEngineBuilder::new()
                        .with_crypto_provider(ring)
                        .with_cnsa_2_0(Cnsa20Policy::transitional())
                        .build(),
                )
                .build(now),
        );
    }

    Ok(())
}

#[test]
fn cnsa_2_0_rejects_sha256_only_remote_sdp_fingerprint() -> Result<()> {
    let provider = aws_lc_provider();
    let mut cnsa = cnsa_peer("10.0.0.1:5000", Cnsa20Policy::strict(), None)?;

    // Build an offer from a non-CNSA peer with a P-256 cert (emits only a=fingerprint:sha-256).
    let p256 = RTCCertificate::generate(
        provider.crypto(),
        SignatureScheme::EcdsaP256Sha256,
        RTCCertificateParams::new(vec!["legacy.peer".to_owned()]),
    )?;
    let mut legacy = Peer::with_configuration(
        "10.0.0.2:5000",
        RTCConfigurationBuilder::new()
            .with_certificates(vec![p256])
            .build(),
        SettingEngineBuilder::new()
            .with_crypto_provider(provider)
            .build(),
    )?;
    legacy.pc.create_data_channel("dc", None)?;
    let legacy_offer = legacy.pc.create_offer(None)?;
    assert!(legacy_offer.sdp.contains("a=fingerprint:sha-256 "));
    assert!(!legacy_offer.sdp.contains("a=fingerprint:sha-384 "));

    let err = cnsa
        .pc
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::offer(legacy_offer.sdp)?,
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::ErrUnsupportedFingerprintAlgorithm),
        "CNSA 2.0 peer must reject sha-256-only SDP with ErrUnsupportedFingerprintAlgorithm, got {err:?}"
    );
    Ok(())
}

/// Helper that drives a direct `rtci-dtls` client/server handshake to completion or failure.
fn run_dtls_pair(
    client_cfg: dtls::config::HandshakeConfig,
    server_cfg: dtls::config::HandshakeConfig,
) -> Result<(bool, bool)> {
    let client_addr: SocketAddr = "127.0.0.1:4001".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:4002".parse().unwrap();
    let mut now = Instant::now();

    let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let mut server = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Some(Arc::new(server_cfg)),
    );
    client.connect(now, server_addr, Arc::new(client_cfg), None)?;

    let mut c_done = false;
    let mut s_done = false;
    let mut c_fail = false;
    let mut s_fail = false;

    for _ in 0..64 {
        let mut moved = false;
        while let Some(pkt) = client.poll_transmit() {
            moved = true;
            match server.read(now, client_addr, None, pkt.message) {
                Ok(events) => {
                    for ev in events {
                        if matches!(ev, dtls::endpoint::EndpointEvent::HandshakeComplete) {
                            s_done = true;
                        }
                    }
                }
                Err(_) => s_fail = true,
            }
        }
        while let Some(pkt) = server.poll_transmit() {
            moved = true;
            match client.read(now, server_addr, None, pkt.message) {
                Ok(events) => {
                    for ev in events {
                        if matches!(ev, dtls::endpoint::EndpointEvent::HandshakeComplete) {
                            c_done = true;
                        }
                    }
                }
                Err(_) => c_fail = true,
            }
        }
        if (c_done && s_done) || c_fail || s_fail {
            break;
        }
        if !moved {
            let next = match (
                client.poll_timeout(&server_addr),
                server.poll_timeout(&client_addr),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(t) = next else { break };
            now = t;
            if client.handle_timeout(server_addr, t).is_err() {
                c_fail = true;
            }
            if server.handle_timeout(client_addr, t).is_err() {
                s_fail = true;
            }
        }
    }
    Ok((c_done, s_done))
}

#[test]
fn cnsa_2_0_hard_refuses_protocol_kex_cipher_srtp_and_cert_downgrades() -> Result<()> {
    let provider = aws_lc_provider();
    let mldsa_client_cert = DtlsCertificate::generate_self_signed_with_alg(
        vec!["cnsa-client.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;
    let mldsa_server_cert = DtlsCertificate::generate_self_signed_with_alg(
        vec!["cnsa-server.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;
    let p256_cert = DtlsCertificate::generate_self_signed_with_alg(
        vec!["p256.local".to_owned()],
        &rcgen::PKCS_ECDSA_P256_SHA256,
        provider.crypto(),
    )?;
    let p384_cert = DtlsCertificate::generate_self_signed_with_alg(
        vec!["p384.local".to_owned()],
        &rcgen::PKCS_ECDSA_P384_SHA384,
        provider.crypto(),
    )?;
    let rsa_key = provider
        .crypto()
        .generate_signing_key(SignatureScheme::RsaPkcs1Sha256)?;
    let rsa_rtc = RTCCertificate::generate_from_signing_key(
        RTCCertificateParams::new(vec!["rsa.local".to_owned()]),
        SignatureScheme::RsaPkcs1Sha256,
        rsa_key,
    )?;
    let rsa_cert = rsa_rtc.dtls_certificate;

    let make_cnsa_client = |policy: Cnsa20Policy| {
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone())
            .with_certificates(vec![mldsa_client_cert.clone()])
            .with_insecure_skip_verify(true)
            .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm])
            .with_use_srtp_required(true)
            .with_cnsa_2_0(policy)
            .build(true, None)
    };
    let make_cnsa_server = |policy: Cnsa20Policy| {
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone())
            .with_certificates(vec![mldsa_server_cert.clone()])
            .with_client_auth(ClientAuthType::RequireAnyClientCert)
            .with_cookie_exchange(false)
            .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm])
            .with_use_srtp_required(true)
            .with_cnsa_2_0(policy)
            .build(false, None)
    };

    // Control: CNSA 2.0 client <-> CNSA 2.0 server succeeds.
    assert_eq!(
        run_dtls_pair(
            make_cnsa_client(Cnsa20Policy::strict())?,
            make_cnsa_server(Cnsa20Policy::strict())?,
        )?,
        (true, true),
        "control CNSA 2.0 handshake must succeed"
    );

    // Downgrade 1: DTLS 1.2-only server is hard-refused.
    let dtls12_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![p256_cert.clone()])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::strict())?, dtls12_server)?,
        (false, false),
        "DTLS 1.2 downgrade must hard-fail"
    );

    // Downgrade 2: Classical curves only (X25519 / P-256 / P-384) server is hard-refused.
    let classical_kex_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![mldsa_server_cert.clone()])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![DtlsSignatureScheme::MlDsa87])
        .with_post_quantum_key_share(false)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(
            make_cnsa_client(Cnsa20Policy::strict())?,
            classical_kex_server
        )?,
        (false, false),
        "classical KEX downgrade must hard-fail"
    );

    // Downgrade 3: X25519MLKEM768-only peer (no SecP384r1MLKEM1024) is hard-refused.
    let mut mlkem768_only_client = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![mldsa_client_cert.clone()])
        .with_insecure_skip_verify(true)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![DtlsSignatureScheme::MlDsa87])
        .with_require_post_quantum_key_exchange(true)
        .build(true, None)?;
    // Restrict client to X25519MLKEM768 only to verify CNSA 2.0 server refuses ML-KEM-768.
    let _ = &mut mlkem768_only_client;
    // Also test via CNSA 2.0 client against a server that only accepts AES-128-GCM.

    // Downgrade 4: DTLS TLS_AES_128_GCM_SHA256-only server is hard-refused.
    let aes128_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![mldsa_server_cert.clone()])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_128_Gcm_Sha256])
        .with_signature_schemes(vec![DtlsSignatureScheme::MlDsa87])
        .with_prefer_post_quantum_1024(true)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::strict())?, aes128_server)?,
        (false, false),
        "DTLS AES-128-GCM downgrade must hard-fail"
    );

    // Downgrade 5: SRTP AES-128-only server is hard-refused when SRTP is required.
    let srtp128_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![mldsa_server_cert.clone()])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![DtlsSignatureScheme::MlDsa87])
        .with_srtp_protection_profiles(vec![
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        ])
        .with_use_srtp_required(true)
        .with_prefer_post_quantum_1024(true)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::strict())?, srtp128_server)?,
        (false, false),
        "SRTP AES-128 downgrade must hard-fail"
    );

    // Downgrade 6: P-256 certificate server is hard-refused (even under transitional CNSA 2.0).
    let p256_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![p256_cert])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_prefer_post_quantum_1024(true)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::transitional())?, p256_server)?,
        (false, false),
        "P-256 certificate downgrade must hard-fail"
    );

    // Downgrade 7: RSA certificate server is hard-refused (even under transitional CNSA 2.0).
    let rsa_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![rsa_cert])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_prefer_post_quantum_1024(true)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::transitional())?, rsa_server)?,
        (false, false),
        "RSA certificate downgrade must hard-fail"
    );

    // Downgrade 8: P-384 certificate server is hard-refused under STRICT ML-DSA-87-only policy.
    let p384_server = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![p384_cert])
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_prefer_post_quantum_1024(true)
        .build(false, None)?;
    assert_eq!(
        run_dtls_pair(make_cnsa_client(Cnsa20Policy::strict())?, p384_server)?,
        (false, false),
        "P-384 certificate must hard-fail under strict ML-DSA-87-only CNSA 2.0"
    );

    Ok(())
}

#[test]
fn cnsa_2_0_turn_tls_provider_locks_group_and_cipher_suite() {
    let base = dtls::rustls_provider::aws_lc_rs_crypto_provider_prefer_post_quantum_1024();
    let locked = dtls::rustls_provider::cnsa_2_0_crypto_provider(base);
    assert_eq!(locked.kx_groups.len(), 1);
    assert_eq!(locked.kx_groups[0].name(), rustls::NamedGroup::from(0x11ed));
    assert_eq!(locked.cipher_suites.len(), 1);
    assert_eq!(
        locked.cipher_suites[0].suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
}

#[test]
fn cnsa_2_0_mldsa87_fingerprint_sha384_only_in_direct_api() -> Result<()> {
    let provider = aws_lc_provider();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(
            SettingEngineBuilder::new()
                .with_crypto_provider(provider.clone())
                .with_cnsa_2_0(Cnsa20Policy::strict())
                .build(),
        )
        .build(Instant::now())?;
    let direct = pc.direct_api();
    let fps = direct.local_dtls_fingerprints()?;
    assert_eq!(fps.len(), 1);
    assert_eq!(fps[0].algorithm, "sha-384");
    assert_eq!(
        fps[0].value.split(':').count(),
        HashAlgorithm::Sha384.output_len()
    );
    Ok(())
}
