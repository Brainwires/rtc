//! The DTLS `use_srtp` extension is used on an association that carries SRTP media, and only
//! there (RFC 5764 section 4.1: "The use_srtp extension MUST only be used when the data being
//! transported is RTP or RTCP"); media never flows without it (RFC 8827 section 6.5).
//!
//! - A data-channel-only session is set up without `use_srtp`, and works. (A peer that
//!   negotiated no SRTP profile could not connect at all before: the server side stayed in
//!   `connecting`, the client side aborted the handshake.)
//! - A session with a media section negotiates it.
//! - When a data-channel-only session gains a media section, a new association with
//!   `use_srtp` replaces the one that has no SRTP keys; the offer says so with a new `tls-id`
//!   (RFC 8842 section 5.5).
//! - `DtlsSettings::with_use_srtp_on_every_association(true)` is the browsers' way, and
//!   the default (no browser follows a new association):
//!   offered on every association, so adding media needs no new one.

mod dtls_sdp_common;

use anyhow::Result;
use dtls_sdp_common::{Peer, World, attribute_values};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::{RTCDtlsRole, RTCDtlsTransportState};
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;

const GCM: &str = "SRTP_AEAD_AES_256_GCM";

fn peer(addr: &str, always: bool, answering_role: Option<RTCDtlsRole>) -> Result<Peer> {
    let mut setting_engine =
        SettingEngineBuilder::new().dtls(|s| s.with_use_srtp_on_every_association(always));
    if let Some(role) = answering_role {
        setting_engine = setting_engine.dtls(|s| s.with_answering_role(role));
    }
    Peer::new(addr, setting_engine.build())
}

fn world(always: [bool; 2], answering_role: Option<RTCDtlsRole>) -> Result<World> {
    Ok(World::new(
        peer("10.0.0.1:5000", always[0], None)?,
        peer("10.0.0.2:5000", always[1], answering_role)?,
    ))
}

/// By default a data-channel-only session negotiates no `use_srtp`, whichever peer is the DTLS
/// client: the channel opens and carries messages, the DTLS transports are `connected`, and
/// neither reports an SRTP cipher.
#[test]
fn a_data_channel_session_is_set_up_without_use_srtp() -> Result<()> {
    for answering_role in [None, Some(RTCDtlsRole::Server)] {
        let what = format!("the answerer answers as {answering_role:?}");
        let mut world = world([false, false], answering_role)?;
        world.connect()?;
        world.ping_pong(&what)?;
        let now = world.now;
        assert_eq!(
            world.peers[1].dtls_role(now),
            answering_role.unwrap_or(RTCDtlsRole::Client),
            "{what}"
        );
        for (i, peer) in world.peers.iter_mut().enumerate() {
            assert_eq!(
                peer.dtls_state(now),
                RTCDtlsTransportState::Connected,
                "{what}: peer {i}"
            );
            assert_eq!(peer.srtp_cipher(now), "", "{what}: peer {i}");
            assert!(!peer.failed(), "{what}: peer {i}");
        }
    }
    Ok(())
}

/// A session with a media section negotiates `use_srtp`, with the data channel next to it.
#[test]
fn a_media_session_negotiates_use_srtp() -> Result<()> {
    for answering_role in [None, Some(RTCDtlsRole::Server)] {
        let mut world = world([false, false], answering_role)?;
        world.peers[0].pc.add_transceiver_from_kind(
            RtpCodecKind::Audio,
            Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
        )?;
        world.connect()?;
        world.ping_pong("a media session")?;
        let now = world.now;
        for (i, peer) in world.peers.iter_mut().enumerate() {
            assert_eq!(peer.srtp_cipher(now), GCM, "peer {i}");
        }
    }
    Ok(())
}

/// `with_dtls_use_srtp_on_every_association`: the DTLS client offers `use_srtp` on a
/// data-channel-only session too, and the server, with or without the setting, takes a
/// profile. A client without the setting offers none, whatever the server's setting.
#[test]
fn use_srtp_on_every_association_is_an_option() -> Result<()> {
    for always in [[true, true], [true, false], [false, true]] {
        for answering_role in [None, Some(RTCDtlsRole::Server)] {
            let what = format!("always {always:?}, the answerer answers as {answering_role:?}");
            let mut world = world(always, answering_role)?;
            world.connect()?;
            world.ping_pong(&what)?;
            let now = world.now;
            // The answerer is the client unless it answers as the server.
            let client = if answering_role == Some(RTCDtlsRole::Server) {
                0
            } else {
                1
            };
            let expected = if always[client] { GCM } else { "" };
            for (i, peer) in world.peers.iter_mut().enumerate() {
                assert_eq!(peer.srtp_cipher(now), expected, "{what}: peer {i}");
            }
        }
    }
    Ok(())
}

/// A data-channel-only session, set up without `use_srtp`, gains an audio section: the offer
/// that adds it asks for a new association (a new `tls-id`), both peers establish one with
/// `use_srtp`, the DTLS roles stay as they were, and the data channel goes on over it.
#[test]
fn media_added_to_a_data_channel_session_gets_an_association_with_use_srtp() -> Result<()> {
    for answering_role in [None, Some(RTCDtlsRole::Server)] {
        for offering in [0, 1] {
            let what =
                format!("peer {offering} adds audio, the first answerer was {answering_role:?}");
            let mut world = world([false, false], answering_role)?;
            let (first_offer, first_answer) = world.connect()?;
            let now = world.now;
            let roles = [world.peers[0].dtls_role(now), world.peers[1].dtls_role(now)];
            let first_ids = [
                attribute_values(&first_offer, "tls-id"),
                attribute_values(&first_answer, "tls-id"),
            ];
            let written = [world.peers[0].written.len(), world.peers[1].written.len()];

            world.peers[offering].pc.add_transceiver_from_kind(
                RtpCodecKind::Audio,
                Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
            )?;
            let (offer, answer) = world.exchange(offering)?;
            // RFC 8842 section 5.1: the new association runs on new 3-tuples.
            assert!(world.regather()?, "{what}: new candidates");
            // The port is the default candidate's once candidates exist (RFC 9429 section
            // 5.2.2), 9 before: only the section matters here.
            assert!(
                offer.lines().any(|line| line.starts_with("m=audio ")),
                "{what}: {offer}"
            );
            assert_ne!(
                attribute_values(&offer, "tls-id"),
                first_ids[offering],
                "{what}: the offer asks for a new association"
            );
            assert_ne!(
                attribute_values(&answer, "tls-id"),
                first_ids[1 - offering],
                "{what}: the answerer's new association"
            );
            world.run(&what, |peers| {
                peers.iter_mut().all(|p| {
                    p.dtls_state(now) == RTCDtlsTransportState::Connected
                        && p.srtp_cipher(now) == GCM
                })
            })?;
            let now = world.now;
            for (i, peer) in world.peers.iter_mut().enumerate() {
                assert_eq!(peer.dtls_role(now), roles[i], "{what}: peer {i}");
                assert!(!peer.failed(), "{what}: peer {i}");
                // DTLS handshake records have content type 22.
                assert!(
                    peer.written[written[i]..]
                        .iter()
                        .any(|datagram| datagram.first() == Some(&22)),
                    "{what}: peer {i} took part in a new handshake"
                );
            }
            world.ping_pong(&format!("{what}: the data channel after it"))?;
        }
    }
    Ok(())
}

/// With `use_srtp` on every association, adding media keeps the association: the same
/// `tls-id`, no new handshake.
#[test]
fn media_added_keeps_an_association_that_has_use_srtp() -> Result<()> {
    let mut world = world([true, true], None)?;
    let (first_offer, _) = world.connect()?;
    let written = world.peers[1].written.len();
    world.peers[0].pc.add_transceiver_from_kind(
        RtpCodecKind::Audio,
        Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
    )?;
    let (offer, _) = world.exchange(0)?;
    assert_eq!(
        attribute_values(&offer, "tls-id"),
        attribute_values(&first_offer, "tls-id")
    );
    world.ping_pong("after the audio section")?;
    assert!(
        !world.peers[1].written[written..]
            .iter()
            .any(|datagram| datagram.first() == Some(&22)),
        "a handshake record was sent"
    );
    let now = world.now;
    for (i, peer) in world.peers.iter_mut().enumerate() {
        assert_eq!(peer.srtp_cipher(now), GCM, "peer {i}");
    }
    Ok(())
}

/// The default is the browsers' form: `use_srtp` is offered on a data-channel-only session
/// too, so media added later needs no new association (no browser acts on the new `tls-id`
/// the RFC 5764 section 4.1 form needs; browser matrix, train round 8).
#[test]
fn by_default_use_srtp_is_offered_on_every_association() -> Result<()> {
    let mut world = World::new(
        Peer::new("10.0.0.1:5000", SettingEngineBuilder::new().build())?,
        Peer::new("10.0.0.2:5000", SettingEngineBuilder::new().build())?,
    );
    world.connect()?;
    world.ping_pong("default settings")?;
    let now = world.now;
    for (i, peer) in world.peers.iter_mut().enumerate() {
        assert_eq!(peer.srtp_cipher(now), GCM, "peer {i}");
    }
    Ok(())
}

/// RFC 5764 section 4.1.1: the DTLS server chooses the SRTP profile among the client's. The
/// answerer (the DTLS client, `a=setup:active`) offers libwebrtc's order, AES_CM_128_HMAC_SHA1_80
/// first and the AES-GCM profiles after it (`CryptoOptions::GetSupportedDtlsSrtpCryptoSuites`);
/// the offerer (the DTLS server) has the engine's default list, AES-GCM first. By default the
/// server takes its own most preferred profile, AEAD_AES_256_GCM, as BoringSSL does;
/// `with_dtls_srtp_server_preference(false)` follows the client's order and runs
/// AES_CM_128_HMAC_SHA1_80, the rule before 0.6.0. Both ends report the same cipher.
#[test]
fn as_the_dtls_server_the_engine_takes_aes_gcm_from_a_client_that_lists_aes_cm_first() -> Result<()>
{
    use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
    let libwebrtc_order = vec![
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
    ];
    for (server_preference, expected) in [
        (None, GCM),
        (Some(true), GCM),
        (Some(false), "SRTP_AES128_CM_HMAC_SHA1_80"),
    ] {
        let mut server = SettingEngineBuilder::new();
        if let Some(server_preference) = server_preference {
            server = server.srtp(|s| s.with_dtls_srtp_server_preference(server_preference));
        }
        let client = SettingEngineBuilder::new()
            .srtp(|s| s.with_protection_profiles(libwebrtc_order.clone()));
        let mut world = World::new(
            Peer::new("10.0.0.1:5000", server.build())?,
            Peer::new("10.0.0.2:5000", client.build())?,
        );
        world.peers[0].pc.add_transceiver_from_kind(
            RtpCodecKind::Audio,
            Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
        )?;
        world.connect()?;
        world.ping_pong("a media session")?;
        let now = world.now;
        assert_eq!(world.peers[0].dtls_role(now), RTCDtlsRole::Server);
        for (i, peer) in world.peers.iter_mut().enumerate() {
            assert_eq!(
                peer.srtp_cipher(now),
                expected,
                "server preference {server_preference:?}: peer {i}"
            );
        }
    }
    Ok(())
}
