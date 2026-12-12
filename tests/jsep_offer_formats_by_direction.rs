//! RFC 3264 section 5.1: the formats an offer lists for a stream, by its direction. "For a
//! sendonly stream, the offer SHOULD indicate those formats the offerer is willing to send for
//! this stream. For a recvonly stream, the offer SHOULD indicate those formats the offerer is
//! willing to receive for this stream. For a sendrecv stream, the offer SHOULD indicate those
//! codecs that the offerer is willing to send and receive with."
//!
//! The engine has one list of formats per kind, each both sent and received: W3C
//! `RTCRtpSender.getCapabilities` and `RTCRtpReceiver.getCapabilities` give the same codecs.
//! The codec preferences (`setCodecPreferences`) narrow what the offerer is willing to use.

mod jsep_common;

use std::collections::BTreeSet;

use jsep_common::{TestResult, default_peer, media_sections};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpCapabilities, RTCRtpCodecParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};

const DIRECTIONS: [RTCRtpTransceiverDirection; 3] = [
    RTCRtpTransceiverDirection::Sendonly,
    RTCRtpTransceiverDirection::Recvonly,
    RTCRtpTransceiverDirection::Sendrecv,
];

/// The formats of the first `m=<kind>` section of `sdp`, as `<encoding>/<clock rate>` in
/// lower case, from its `a=rtpmap` lines (the engine writes one for every format, RFC3264-5.1-10).
fn offered_formats(sdp: &str, kind: &str) -> BTreeSet<String> {
    let section = media_sections(sdp)
        .into_iter()
        .find(|s| s[0].starts_with(&format!("m={kind} ")))
        .unwrap_or_else(|| panic!("an m={kind} section:\n{sdp}"));
    let listed: Vec<&str> = section[0].split_whitespace().skip(3).collect();
    let formats: BTreeSet<String> = section
        .iter()
        .filter_map(|l| l.strip_prefix("a=rtpmap:"))
        .filter_map(|v| v.split_once(' '))
        .filter(|(pt, _)| listed.contains(pt))
        .map(|(_, encoding)| {
            let mut parts = encoding.split('/');
            format!(
                "{}/{}",
                parts.next().unwrap_or_default().to_ascii_lowercase(),
                parts.next().unwrap_or_default()
            )
        })
        .collect();
    for pt in &listed {
        assert!(
            section
                .iter()
                .any(|l| l.starts_with(&format!("a=rtpmap:{pt} "))),
            "payload type {pt} is mapped:\n{sdp}"
        );
    }
    formats
}

fn format_of(mime_type: &str, clock_rate: u32) -> String {
    let encoding = mime_type.rsplit('/').next().unwrap_or_default();
    format!("{}/{clock_rate}", encoding.to_ascii_lowercase())
}

fn capability_formats(capabilities: &RTCRtpCapabilities) -> BTreeSet<String> {
    capabilities
        .codecs
        .iter()
        .map(|c| format_of(&c.mime_type, c.clock_rate))
        .collect()
}

fn kind_name(kind: RtpCodecKind) -> &'static str {
    match kind {
        RtpCodecKind::Audio => "audio",
        _ => "video",
    }
}

fn direction_attribute(direction: RTCRtpTransceiverDirection) -> &'static str {
    match direction {
        RTCRtpTransceiverDirection::Sendonly => "a=sendonly",
        RTCRtpTransceiverDirection::Recvonly => "a=recvonly",
        _ => "a=sendrecv",
    }
}

fn init(direction: RTCRtpTransceiverDirection) -> Option<RTCRtpTransceiverInit> {
    Some(
        RTCRtpTransceiverInit::with_direction(direction)
            .with_streams(vec![])
            .with_send_encodings(vec![]),
    )
}

/// RFC 3264 section 5.1, the three directions. An initial offer of a sendonly, a recvonly and
/// a sendrecv transceiver, audio and video, lists formats the offerer can send (sendonly:
/// `RTCRtpSender.getCapabilities`), receive (recvonly: `RTCRtpReceiver.getCapabilities`) or
/// both (sendrecv), and nothing else; the audio offer lists every one of them (Opus, RED,
/// G.722, PCMU, PCMA, CN and the telephone events), the video offer a non-empty set. The
/// list is the same whatever the direction, since every format is both sent and received.
#[test]
fn an_offer_of_each_direction_lists_what_the_offerer_sends_and_receives() -> TestResult {
    for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
        let mut by_direction = vec![];
        for direction in DIRECTIONS {
            let mut pc = default_peer()?;
            let transceiver = pc.add_transceiver_from_kind(kind, init(direction))?;
            let (sender, receiver) = {
                let t = pc.rtp_transceiver(transceiver).expect("transceiver");
                (
                    t.sender().expect("a sender"),
                    t.receiver().expect("a receiver"),
                )
            };
            let send = capability_formats(
                &pc.rtp_sender(sender)
                    .expect("sender")
                    .get_capabilities(kind)
                    .expect("send capabilities"),
            );
            let receive = capability_formats(
                &pc.rtp_receiver(receiver)
                    .expect("receiver")
                    .get_capabilities(kind)
                    .expect("receive capabilities"),
            );
            let willing: BTreeSet<String> = match direction {
                RTCRtpTransceiverDirection::Sendonly => send,
                RTCRtpTransceiverDirection::Recvonly => receive,
                _ => send.intersection(&receive).cloned().collect(),
            };
            let offer = pc.create_offer(None)?.sdp;
            assert!(
                offer.contains(direction_attribute(direction)),
                "{direction:?}:\n{offer}"
            );
            let offered = offered_formats(&offer, kind_name(kind));
            assert!(!offered.is_empty(), "{kind:?} {direction:?}:\n{offer}");
            assert!(
                offered.is_subset(&willing),
                "{kind:?} {direction:?}: offered {offered:?}, willing {willing:?}"
            );
            if kind == RtpCodecKind::Audio {
                assert_eq!(offered, willing, "{direction:?}");
                for format in ["opus/48000", "pcmu/8000", "telephone-event/8000"] {
                    assert!(offered.contains(format), "{format}: {offered:?}");
                }
            }
            by_direction.push(offered);
        }
        assert!(
            by_direction.windows(2).all(|w| w[0] == w[1]),
            "{kind:?}: one list whatever the direction: {by_direction:?}"
        );
    }
    Ok(())
}

/// RFC 3264 section 5.1 with codec preferences: an offerer that will use only PCMU and the
/// 8 kHz telephone events (`setCodecPreferences`) offers exactly those, sendonly, recvonly and
/// sendrecv; once the answer is applied, the formats its sender sends with (sendonly,
/// sendrecv) are among them: it sends nothing it did not offer.
#[test]
fn an_offer_lists_only_the_formats_the_codec_preferences_keep_in_every_direction() -> TestResult {
    let wanted: BTreeSet<String> = ["pcmu/8000", "telephone-event/8000"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for direction in DIRECTIONS {
        let mut offerer = default_peer()?;
        let transceiver =
            offerer.add_transceiver_from_kind(RtpCodecKind::Audio, init(direction))?;
        let sender = offerer
            .rtp_transceiver(transceiver)
            .expect("transceiver")
            .sender()
            .expect("a sender");
        let capabilities = offerer
            .rtp_sender(sender)
            .expect("sender")
            .get_capabilities(RtpCodecKind::Audio)
            .expect("capabilities");
        let preferences: Vec<RTCRtpCodecParameters> = capabilities
            .codecs
            .iter()
            .filter(|c| wanted.contains(&format_of(&c.mime_type, c.clock_rate)))
            .map(|c| RTCRtpCodecParameters {
                rtp_codec: c.clone(),
                payload_type: 0,
            })
            .collect();
        assert_eq!(preferences.len(), 2, "{preferences:?}");
        offerer
            .rtp_transceiver(transceiver)
            .expect("transceiver")
            .set_codec_preferences(preferences)?;

        let mut answerer = default_peer()?;
        let (offer, _) = jsep_common::exchange(&mut offerer, &mut answerer)?;
        assert!(
            offer.contains(direction_attribute(direction)),
            "{direction:?}:\n{offer}"
        );
        assert_eq!(
            offered_formats(&offer, "audio"),
            wanted,
            "{direction:?}:\n{offer}"
        );
        if direction.has_send() {
            let sending: BTreeSet<String> = offerer
                .rtp_sender(sender)
                .expect("sender")
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .map(|c| format_of(&c.rtp_codec.mime_type, c.rtp_codec.clock_rate))
                .collect();
            assert!(!sending.is_empty(), "{direction:?}: the sender has codecs");
            assert!(
                sending.is_subset(&wanted),
                "{direction:?}: sends {sending:?}, offered {wanted:?}"
            );
        }
    }
    Ok(())
}
