//! Two peer connections of this engine negotiate DTLS 1.3 (RFC 9147) by default, and DTLS 1.2
//! when either side is configured without the TLS 1.3 cipher suites.
//!
//! - Data-channel-only and media sessions both complete under DTLS 1.3, in either DTLS role:
//!   `tlsVersion` is `FEFC`, the cipher is a TLS 1.3 suite, each side holds the certificate
//!   whose fingerprint the other signalled, and the data channel carries messages (SCTP over
//!   the DTLS 1.3 record layer).
//! - A media session keys SRTP from the DTLS 1.3 exporter: `use_srtp` is answered in
//!   EncryptedExtensions and the SRTP cipher is reported. (Media through those keys is
//!   counted in `stats_conformance_rtc2rtc.rs`.)
//! - A peer whose cipher suite list has no TLS 1.3 suite negotiates DTLS 1.2 with one that
//!   offers both, whichever of them is the DTLS client.
//! - Each side reports the key exchange group of the handshake (webrtc-provisional-stats
//!   `RTCTransportStats.tlsGroup`, `RTCStatsReport::tls_group`): `X25519MLKEM768` in DTLS 1.3
//!   with every built-in provider and across them, the ECDHE curve (`secp256r1`) in DTLS 1.2;
//!   `SecP384r1MLKEM1024` when the DTLS client prefers it
//!   (`DtlsSettings::with_prefer_post_quantum_1024`).

mod dtls_sdp_common;

use anyhow::Result;
use dtls::cipher_suite::CipherSuiteId;
use dtls_sdp_common::{Peer, World};
use rtci::crypto::RTCCryptoProvider;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::{RTCDtlsRole, RTCDtlsTransportState};
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::statistics::StatsSelector;
use std::sync::Arc;
use std::time::Instant;

fn peer(
    addr: &str,
    suites: Option<Vec<CipherSuiteId>>,
    answering_role: Option<RTCDtlsRole>,
) -> Result<Peer> {
    let mut setting_engine = SettingEngineBuilder::new();
    if let Some(suites) = suites {
        setting_engine = setting_engine.dtls(|s| s.with_cipher_suites(suites));
    }
    if let Some(role) = answering_role {
        setting_engine = setting_engine.dtls(|s| s.with_answering_role(role));
    }
    Peer::new(addr, setting_engine.build())
}

/// (tlsVersion, dtlsCipher) of a peer's transport.
fn version_and_cipher(peer: &mut Peer, now: Instant) -> (String, String) {
    peer.pc
        .get_stats(now, StatsSelector::None)
        .transport()
        .map(|transport| (transport.tls_version.clone(), transport.dtls_cipher.clone()))
        .unwrap_or_default()
}

/// webrtc-provisional-stats `tlsGroup` of a peer's transport, as the report gives it.
fn tls_group(peer: &mut Peer, now: Instant) -> Option<String> {
    let report = peer.pc.get_stats(now, StatsSelector::None);
    let transport = report.transport()?;
    report.tls_group(&transport.stats.id).map(str::to_owned)
}

/// The built-in crypto providers of the build, by name.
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

fn peer_on(
    addr: &str,
    provider: &Arc<dyn RTCCryptoProvider>,
    suites: Option<Vec<CipherSuiteId>>,
) -> Result<Peer> {
    let mut setting_engine = SettingEngineBuilder::new().with_crypto_provider(provider.clone());
    if let Some(suites) = suites {
        setting_engine = setting_engine.dtls(|s| s.with_cipher_suites(suites));
    }
    Peer::new(addr, setting_engine.build())
}

/// webrtc-provisional-stats `RTCTransportStats.tlsGroup` ("Descriptive name of the group used
/// for the encryption", the "Description" of the IANA TLS Supported Groups registry): two peer
/// connections report the hybrid post-quantum group `X25519MLKEM768` (RFC 10024, 0x11EC) under
/// DTLS 1.3 with each built-in provider and with one provider at each end (the key_share group
/// of the ServerHello, RFC 8446 section 4.2.8), and the ECDHE curve under DTLS 1.2 (RFC 8422
/// section 5.4: P-256, `secp256r1`, the first of the default curves). Nothing before the
/// handshake.
#[test]
fn each_side_reports_the_key_exchange_group() -> Result<()> {
    let providers = built_in_providers();
    assert!(!providers.is_empty());
    for (offerer_name, offerer) in &providers {
        for (answerer_name, answerer) in &providers {
            for (dtls, suites, group) in [
                ("DTLS 1.3", None, "X25519MLKEM768"),
                ("DTLS 1.2", Some(dtls_1_2_only()), "secp256r1"),
            ] {
                let what =
                    format!("{dtls}, offerer on {offerer_name}, answerer on {answerer_name}");
                let mut world = World::new(
                    peer_on("10.0.0.1:5000", offerer, suites.clone())?,
                    peer_on("10.0.0.2:5000", answerer, None)?,
                );
                let now = world.now;
                assert_eq!(tls_group(&mut world.peers[0], now), None, "{what}");
                world.connect()?;
                world.ping_pong(&what)?;
                let now = world.now;
                for (i, peer) in world.peers.iter_mut().enumerate() {
                    let (version, _) = version_and_cipher(peer, now);
                    let expected_version = if suites.is_some() { "FEFD" } else { "FEFC" };
                    assert_eq!(version, expected_version, "{what}: peer {i}");
                    assert_eq!(
                        tls_group(peer, now).as_deref(),
                        Some(group),
                        "{what}: peer {i}"
                    );
                }
            }
        }
    }
    Ok(())
}

/// `DtlsSettings::with_prefer_post_quantum_1024`: SecP384r1MLKEM1024 (RFC 10024,
/// 0x11ED) is listed by every engine (second, without a key share, by default), and the
/// setting puts it first with its share and X25519MLKEM768's second. The DTLS server takes the
/// first of the client's groups it has a key share for, so the DTLS client's setting decides:
/// both ends default, `X25519MLKEM768` (as before); both preferring, `SecP384r1MLKEM1024`; one
/// end preferring, `SecP384r1MLKEM1024` when it is the DTLS client and `X25519MLKEM768` when it
/// is the DTLS server. Asserted in both DTLS roles (the answerer as the client, then as the
/// server), through `tlsGroup` at both ends, with data both ways.
#[test]
fn the_dtls_clients_post_quantum_preference_decides_the_group() -> Result<()> {
    for answering_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
        for (offerer_prefers, answerer_prefers) in
            [(false, false), (true, true), (true, false), (false, true)]
        {
            let client_prefers = if answering_role == RTCDtlsRole::Client {
                answerer_prefers
            } else {
                offerer_prefers
            };
            let expected = if client_prefers {
                "SecP384r1MLKEM1024"
            } else {
                "X25519MLKEM768"
            };
            let what = format!(
                "answerer {answering_role:?}, offerer prefers 1024: {offerer_prefers}, \
                 answerer prefers 1024: {answerer_prefers}"
            );
            let mut world = World::new(
                Peer::new(
                    "10.0.0.1:5000",
                    SettingEngineBuilder::new()
                        .dtls(|s| s.with_prefer_post_quantum_1024(offerer_prefers))
                        .build(),
                )?,
                Peer::new(
                    "10.0.0.2:5000",
                    SettingEngineBuilder::new()
                        .dtls(|s| {
                            s.with_answering_role(answering_role)
                                .with_prefer_post_quantum_1024(answerer_prefers)
                        })
                        .build(),
                )?,
            );
            world.connect()?;
            world.ping_pong(&what)?;
            let now = world.now;
            for (i, peer) in world.peers.iter_mut().enumerate() {
                let (version, _) = version_and_cipher(peer, now);
                assert_eq!(version, "FEFC", "{what}: peer {i}");
                assert_eq!(
                    tls_group(peer, now).as_deref(),
                    Some(expected),
                    "{what}: peer {i}"
                );
            }
        }
    }
    Ok(())
}

fn dtls_1_2_only() -> Vec<CipherSuiteId> {
    vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256]
}

#[test]
fn a_data_channel_session_negotiates_dtls_1_3() -> Result<()> {
    for answering_role in [None, Some(RTCDtlsRole::Server)] {
        let what = format!("the answerer answers as {answering_role:?}");
        let mut world = World::new(
            peer("10.0.0.1:5000", None, None)?,
            peer("10.0.0.2:5000", None, answering_role)?,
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
            let (version, cipher) = version_and_cipher(peer, now);
            assert_eq!(version, "FEFC", "{what}: peer {i}");
            assert_eq!(cipher, "TLS_AES_128_GCM_SHA256", "{what}: peer {i}");
            // The fingerprint check ran on the certificate of the DTLS 1.3 handshake.
            assert!(peer.remote_certificate().is_some(), "{what}: peer {i}");
            assert!(!peer.failed(), "{what}: peer {i}");
        }
    }
    Ok(())
}

#[test]
fn a_media_session_keys_srtp_from_dtls_1_3() -> Result<()> {
    for answering_role in [None, Some(RTCDtlsRole::Server)] {
        let mut world = World::new(
            peer("10.0.0.1:5000", None, None)?,
            peer("10.0.0.2:5000", None, answering_role)?,
        );
        world.peers[0]
            .pc
            .add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
        world.connect()?;
        world.ping_pong("a media session under DTLS 1.3")?;
        let now = world.now;
        for (i, peer) in world.peers.iter_mut().enumerate() {
            let (version, _) = version_and_cipher(peer, now);
            assert_eq!(version, "FEFC", "peer {i}");
            assert_eq!(
                peer.srtp_cipher(now),
                "SRTP_AEAD_AES_256_GCM",
                "peer {i}: use_srtp was answered in EncryptedExtensions"
            );
        }
    }
    Ok(())
}

#[test]
fn a_peer_without_tls_1_3_suites_gets_dtls_1_2() -> Result<()> {
    // Which peer is restricted, and which is the DTLS client (the answerer by default).
    for restricted in [0usize, 1] {
        for answering_role in [None, Some(RTCDtlsRole::Server)] {
            let what =
                format!("peer {restricted} has DTLS 1.2 suites only, answerer {answering_role:?}");
            let suites = |i: usize| (i == restricted).then(dtls_1_2_only);
            let mut world = World::new(
                peer("10.0.0.1:5000", suites(0), None)?,
                peer("10.0.0.2:5000", suites(1), answering_role)?,
            );
            world.peers[0]
                .pc
                .add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
            world.connect()?;
            world.ping_pong(&what)?;
            let now = world.now;
            for (i, peer) in world.peers.iter_mut().enumerate() {
                let (version, cipher) = version_and_cipher(peer, now);
                assert_eq!(version, "FEFD", "{what}: peer {i}");
                assert_eq!(
                    cipher, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                    "{what}: peer {i}"
                );
                assert_eq!(peer.srtp_cipher(now), "SRTP_AEAD_AES_256_GCM", "{what}");
            }
        }
    }
    Ok(())
}
