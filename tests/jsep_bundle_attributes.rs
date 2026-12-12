//! Where the BUNDLE attributes go (RFC 9143 section 7.1.3; RFC 8859 categories IDENTICAL and
//! TRANSPORT). From the remote side both forms are taken: repeated in every bundled section,
//! or in the tagged section only, whose attributes then apply to every bundled section. What
//! this endpoint writes in answers and subsequent offers is the repeated form, the only one
//! browsers take (Chromium and WebKit: "rtcp-mux must be enabled when BUNDLE is enabled";
//! Firefox: "m-section at level 1 is missing a=rtcp-mux"), and the tagged-only form the RFC
//! requires with `SdpSettings::with_bundle_attributes_repeated(false)`.

mod jsep_common;

use std::time::Instant;

use jsep_common::{TestResult, default_peer, media_sections, port_of, video_track};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;

const BUNDLE_ATTRIBUTES: [&str; 5] = [
    "a=ice-ufrag:",
    "a=ice-pwd:",
    "a=setup:",
    "a=rtcp-mux",
    "a=rtcp-rsize",
];

fn tagged_only_peer() -> Result<RTCPeerConnection, Box<dyn std::error::Error>> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .sdp(|s| s.with_bundle_attributes_repeated(false))
                .build(),
        )
        .build(Instant::now())?)
}

/// Audio, video and video.
fn add_media(pc: &mut RTCPeerConnection) -> TestResult {
    pc.add_transceiver_from_kind(
        RtpCodecKind::Audio,
        Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
    )?;
    pc.add_track(video_track("first", 0x0101_0101))?;
    pc.add_track(video_track("second", 0x0202_0202))?;
    Ok(())
}

/// For each section, which of the BUNDLE attributes it carries.
fn carried(sdp: &str) -> Vec<Vec<&'static str>> {
    media_sections(sdp)
        .iter()
        .map(|section| {
            assert_ne!(port_of(section), 0, "{sdp}");
            BUNDLE_ATTRIBUTES
                .into_iter()
                .filter(|attribute| section.iter().any(|l| l.starts_with(attribute)))
                .collect()
        })
        .collect()
}

fn every_transceiver_uses_reduced_size_rtcp(pc: &mut RTCPeerConnection) -> bool {
    let ids: Vec<usize> = pc.get_transceivers().collect();
    assert_eq!(ids.len(), 3);
    ids.into_iter().all(|id| {
        pc.rtp_transceiver(id)
            .expect("transceiver")
            .rtcp_reduced_size()
    })
}

#[test]
fn by_default_answers_and_later_offers_repeat_the_bundle_attributes() -> TestResult {
    let mut a = default_peer()?;
    let mut b = default_peer()?;
    add_media(&mut a)?;
    let (_, answer) = jsep_common::exchange(&mut a, &mut b)?;
    for section in carried(&answer) {
        assert_eq!(section, BUNDLE_ATTRIBUTES.to_vec(), "{answer}");
    }
    let offer = a.create_offer(None)?;
    for section in carried(&offer.sdp) {
        assert_eq!(section, BUNDLE_ATTRIBUTES.to_vec(), "{}", offer.sdp);
    }
    Ok(())
}

/// The initial offer is the one description whose bundled sections each carry the BUNDLE
/// attributes (RFC 9143 section 7.1.3, first exception), bundle-only sections excepted.
#[test]
fn an_initial_offer_has_them_in_every_section_that_is_not_bundle_only() -> TestResult {
    let mut a = default_peer()?;
    add_media(&mut a)?;
    let offer = a.create_offer(None)?;
    let sections = media_sections(&offer.sdp);
    assert_eq!(sections.len(), 3);
    for section in &sections {
        let bundle_only = section.iter().any(|l| l == "a=bundle-only");
        for attribute in BUNDLE_ATTRIBUTES {
            assert_eq!(
                section.iter().any(|l| l.starts_with(attribute)),
                !bundle_only,
                "{attribute}\n{}",
                offer.sdp
            );
        }
    }
    Ok(())
}

/// RFC 9143 section 7.1.3, with `with_bundle_attributes_repeated(false)`.
#[test]
fn when_asked_they_are_in_the_tagged_section_only_and_apply_to_all() -> TestResult {
    let mut a = tagged_only_peer()?;
    let mut b = tagged_only_peer()?;
    add_media(&mut a)?;

    // The answer.
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    let shape = carried(&answer.sdp);
    assert_eq!(shape[0], BUNDLE_ATTRIBUTES.to_vec(), "{}", answer.sdp);
    assert!(shape[1].is_empty() && shape[2].is_empty(), "{}", answer.sdp);
    assert!(
        answer.sdp.contains("a=group:BUNDLE 0 1 2"),
        "{}",
        answer.sdp
    );
    b.set_local_description(Instant::now(), answer.clone())?;

    // The other side takes it: the tagged section's attributes are every bundled section's.
    a.set_remote_description(Instant::now(), answer)?;
    assert!(every_transceiver_uses_reduced_size_rtcp(&mut a));
    assert!(every_transceiver_uses_reduced_size_rtcp(&mut b));

    // A subsequent offer, from either side, has the same form, and is answered.
    for answerer_offers in [true, false] {
        let (x, y) = if answerer_offers {
            (&mut b, &mut a)
        } else {
            (&mut a, &mut b)
        };
        let offer = x.create_offer(None)?;
        let shape = carried(&offer.sdp);
        assert_eq!(shape[0], BUNDLE_ATTRIBUTES.to_vec(), "{}", offer.sdp);
        assert!(shape[1].is_empty() && shape[2].is_empty(), "{}", offer.sdp);
        x.set_local_description(Instant::now(), offer.clone())?;
        y.set_remote_description(Instant::now(), offer)?;
        let answer = y.create_answer(None)?;
        let shape = carried(&answer.sdp);
        assert_eq!(shape[0], BUNDLE_ATTRIBUTES.to_vec(), "{}", answer.sdp);
        assert!(shape[1].is_empty() && shape[2].is_empty(), "{}", answer.sdp);
        y.set_local_description(Instant::now(), answer.clone())?;
        x.set_remote_description(Instant::now(), answer)?;
        assert!(every_transceiver_uses_reduced_size_rtcp(x));
        assert!(every_transceiver_uses_reduced_size_rtcp(y));
    }
    Ok(())
}

/// The same from a peer that is not this engine: an answer written by hand in the form of
/// RFC 9143 section 7.1.3, the BUNDLE attributes (and the fingerprint) in the answerer-tagged
/// section only.
#[test]
fn an_answer_with_the_bundle_attributes_in_the_tagged_section_only_is_applied() -> TestResult {
    let mut a = default_peer()?;
    add_media(&mut a)?;
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    let formats: Vec<String> = media_sections(&offer.sdp)
        .iter()
        .map(|section| {
            let pt = section[0].split(' ').nth(3).expect("a format").to_owned();
            let rtpmap = section
                .iter()
                .find(|l| l.starts_with(&format!("a=rtpmap:{pt} ")))
                .expect("its rtpmap")
                .clone();
            format!("{pt}\n{rtpmap}")
        })
        .collect();
    let section = |media: &str, mid: usize, transport: &str| {
        let (pt, rtpmap) = formats[mid].split_once('\n').expect("format");
        // The audio transceiver only receives, the video ones send and receive.
        let direction = if mid == 0 { "sendonly" } else { "recvonly" };
        format!(
            "m={media} 9 UDP/TLS/RTP/SAVPF {pt}\r\nc=IN IP4 0.0.0.0\r\n{transport}a=mid:{mid}\r\na={direction}\r\n{rtpmap}\r\n"
        )
    };
    let transport = "a=ice-ufrag:4ZcD\r\na=ice-pwd:2/1muCWoOi3uLifh0NuRHlkwz\r\na=fingerprint:sha-256 F2:1C:F2:9E:B4:BE:58:19:C9:48:1A:D9:C4:A7:5D:5A:1F:61:7C:17:6B:07:8E:39:A2:E2:B2:BB:BF:4B:D2:16\r\na=setup:active\r\na=rtcp-mux\r\na=rtcp-rsize\r\n";
    let answer = format!(
        "v=0\r\no=- 4215775240449105457 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1 2\r\n{}{}{}",
        section("audio", 0, transport),
        section("video", 1, ""),
        section("video", 2, ""),
    );
    a.set_remote_description(Instant::now(), RTCSessionDescription::answer(answer)?)?;
    assert!(a.current_remote_description().is_some());
    assert!(every_transceiver_uses_reduced_size_rtcp(&mut a));
    Ok(())
}

/// RFC 9143 section 7.1.3, the note, and section 9.3.1.2: the tagged section carries
/// `a=rtcp-mux` for the group "even if the tagged 'm=' section does not describe RTP-based
/// media". A connection that began with a data channel has the data section tagged; the
/// subsequent offer that adds video, and its answer, say `a=rtcp-mux` (and `a=rtcp-rsize`)
/// there, and both sides take it for the video section. This is the tagged-only form
/// (`with_bundle_attributes_repeated(false)`).
#[test]
fn a_tagged_data_section_carries_rtcp_mux_for_the_rtp_sections() -> TestResult {
    let mut a = tagged_only_peer()?;
    let mut b = tagged_only_peer()?;
    a.create_data_channel("data", None)?;
    jsep_common::exchange(&mut a, &mut b)?;

    a.add_track(video_track("later", 0x0303_0303))?;
    let (offer, answer) = jsep_common::exchange(&mut a, &mut b)?;
    for sdp in [&offer, &answer] {
        let sections = media_sections(sdp);
        assert_eq!(sections.len(), 2, "{sdp}");
        assert!(sections[0][0].starts_with("m=application"), "{sdp}");
        for attribute in ["a=rtcp-mux", "a=rtcp-rsize", "a=ice-ufrag:"] {
            assert!(
                sections[0].iter().any(|l| l.starts_with(attribute)),
                "{attribute} in the tagged section:\n{sdp}"
            );
            assert!(
                !sections[1].iter().any(|l| l.starts_with(attribute)),
                "{attribute} not in the video section:\n{sdp}"
            );
        }
        assert_ne!(port_of(&sections[1]), 0, "{sdp}");
    }
    for pc in [&mut a, &mut b] {
        let id = pc.get_transceivers().next().expect("the video transceiver");
        assert!(
            pc.rtp_transceiver(id)
                .expect("transceiver")
                .rtcp_reduced_size()
        );
    }
    Ok(())
}

/// RFC 9143 section 7.1.3 in the tagged-only form, for the descriptions as they are read
/// back once applied and once candidates were gathered (`local_description()`,
/// `current_local_description()`), not only as `create_answer` returns them: the BUNDLE
/// attributes, `a=ice-ufrag` among them, stay in the tagged section.
#[test]
fn the_applied_answer_keeps_the_bundle_attributes_in_the_tagged_section_only() -> TestResult {
    use rtci::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
    let mut a = tagged_only_peer()?;
    let mut b = tagged_only_peer()?;
    add_media(&mut a)?;
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    b.set_local_description(Instant::now(), answer)?;
    let host = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "10.0.0.2".to_owned(),
            port: 5000,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    b.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
    for sdp in [
        b.local_description().expect("applied").sdp,
        b.current_local_description().expect("current").sdp,
    ] {
        let shape = carried(&sdp);
        assert_eq!(shape[0], BUNDLE_ATTRIBUTES.to_vec(), "{sdp}");
        assert!(shape[1].is_empty() && shape[2].is_empty(), "{sdp}");
        let ufrags = sdp
            .lines()
            .filter(|l| l.starts_with("a=ice-ufrag:"))
            .count();
        assert_eq!(ufrags, 1, "{sdp}");
    }
    Ok(())
}

/// RFC 8859 section 4.3: an IDENTICAL attribute has the same value in every bundled section,
/// or (RFC 9143 section 7.1.3, and the note of section 4.3) is carried by the tagged section
/// only and applies to all. A remote offer whose bundled sections carry two different values
/// is refused (`a=ecn-capable-rtp`). Firefox's form, `a=rtcp-rsize` and
/// `a=extmap-allow-mixed` in the tagged section only, the repeated form, and a section with
/// `a=rtcp-mux-only` the tagged one lacks (what RFC 9429 section 5.2.2 writes for a section a
/// later offer adds) are applied.
#[test]
fn bundled_sections_that_disagree_on_an_identical_attribute_are_refused() -> TestResult {
    use jsep_common::{SESSION, TRANSPORT, crlf};
    let section = |mid: &str, extra: &str| {
        format!(
            "m=video 9 UDP/TLS/RTP/SAVPF 96\n{TRANSPORT}a=mid:{mid}\na=recvonly\n\
             a=rtpmap:96 VP8/90000\n{extra}"
        )
    };
    let offer = |tagged: &str, other: &str| {
        RTCSessionDescription::offer(crlf(&format!(
            "{SESSION}a=group:BUNDLE 0 1\n{}{}",
            section("0", tagged),
            section("1", other)
        )))
    };
    for (tagged, other, what) in [
        (
            "a=ecn-capable-rtp: leap\n",
            "a=ecn-capable-rtp: rtp\n",
            "two a=ecn-capable-rtp values",
        ),
        (
            "a=ecn-capable-rtp: leap\n",
            "a=ecn-capable-rtp: leap ect=1\n",
            "two a=ecn-capable-rtp values",
        ),
    ] {
        let mut pc = default_peer()?;
        let refused = pc
            .set_remote_description(Instant::now(), offer(tagged, other)?)
            .expect_err(what);
        assert!(
            refused.to_string().contains("RFC 8859 section 4.3"),
            "{what}: {refused}"
        );
    }
    for (tagged, other, what) in [
        (
            "a=rtcp-rsize\na=extmap-allow-mixed\n",
            "",
            "Firefox: in the tagged section only",
        ),
        (
            "a=rtcp-rsize\na=extmap-allow-mixed\n",
            "a=extmap-allow-mixed\na=rtcp-rsize\n",
            "repeated",
        ),
        (
            "",
            "a=rtcp-mux-only\n",
            "a=rtcp-mux-only in a later section only",
        ),
    ] {
        let mut pc = default_peer()?;
        pc.set_remote_description(Instant::now(), offer(tagged, other)?)
            .map_err(|e| format!("{what}: {e}"))?;
        pc.create_answer(None)?;
    }
    Ok(())
}
