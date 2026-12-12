//! RFC 9429 sections 5.2.3.2 and 5.3.3.1, `VoiceActivityDetection`: silence suppression is
//! asked for in an offer with comfort noise formats and Opus `usedtx=1`, refused with neither
//! and `usedtx=0`, and an answer has it only where the offer did.

mod jsep_common;

use std::time::Instant;

use jsep_common::{TestResult, default_peer, media_sections};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::configuration::{RTCAnswerOptions, RTCOfferOptions};
use rtci::rtp_transceiver::RTCRtpTransceiverInit;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;

fn audio_peer() -> Result<RTCPeerConnection, Box<dyn std::error::Error>> {
    let mut pc = default_peer()?;
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(RTCRtpTransceiverInit::recvonly()))?;
    Ok(pc)
}

/// (whether the audio section has a CN format, the `usedtx` value of Opus, if any).
fn silence_suppression(sdp: &str) -> (bool, Option<String>) {
    let section = media_sections(sdp)
        .into_iter()
        .find(|s| s[0].starts_with("m=audio"))
        .expect("an audio section");
    section_silence_suppression(&section)
}

/// [`silence_suppression`] of one section.
fn section_silence_suppression(section: &[String]) -> (bool, Option<String>) {
    let cn = section
        .iter()
        .any(|l| l.starts_with("a=rtpmap:") && l.contains(" CN/"));
    let opus = section
        .iter()
        .find_map(|l| {
            let rest = l.strip_prefix("a=rtpmap:")?;
            let (pt, codec) = rest.split_once(' ')?;
            codec.starts_with("opus/").then(|| pt.to_owned())
        })
        .expect("an opus format");
    let usedtx = section.iter().find_map(|l| {
        let params = l.strip_prefix(&format!("a=fmtp:{opus} "))?;
        params
            .split(';')
            .find_map(|p| p.strip_prefix("usedtx=").map(str::to_owned))
    });
    (cn, usedtx)
}

fn offer_with(vad: Option<bool>) -> Result<String, Box<dyn std::error::Error>> {
    let mut pc = audio_peer()?;
    let mut opts = RTCOfferOptions::new();
    opts.voice_activity_detection = vad;
    Ok(pc.create_offer(Some(opts))?.sdp)
}

#[test]
fn an_offer_asks_for_silence_suppression_or_refuses_it_when_specified() -> TestResult {
    let unspecified = offer_with(None)?;
    assert_eq!(
        silence_suppression(&unspecified),
        (true, None),
        "unspecified: the media engine's offer (CN is a default format): {unspecified}"
    );
    let on = offer_with(Some(true))?;
    assert_eq!(
        silence_suppression(&on),
        (true, Some("1".to_owned())),
        "{on}"
    );
    let off = offer_with(Some(false))?;
    assert_eq!(
        silence_suppression(&off),
        (false, Some("0".to_owned())),
        "{off}"
    );
    Ok(())
}

#[test]
fn an_answer_has_silence_suppression_only_where_the_offer_had_it() -> TestResult {
    let answer_to =
        |offer_vad: bool, answer_vad: bool| -> Result<String, Box<dyn std::error::Error>> {
            let mut offerer = audio_peer()?;
            let offer = offerer.create_offer(Some(
                RTCOfferOptions::new().with_voice_activity_detection(offer_vad),
            ))?;
            let mut answerer = default_peer()?;
            answerer.set_remote_description(Instant::now(), offer)?;
            Ok(answerer
                .create_answer(Some(
                    RTCAnswerOptions::new().with_voice_activity_detection(answer_vad),
                ))?
                .sdp)
        };
    let both = answer_to(true, true)?;
    assert_eq!(
        silence_suppression(&both),
        (true, Some("1".to_owned())),
        "{both}"
    );
    let not_offered = answer_to(false, true)?;
    assert_eq!(
        silence_suppression(&not_offered),
        (false, Some("0".to_owned())),
        "as if false: {not_offered}"
    );
    let refused = answer_to(true, false)?;
    assert_eq!(
        silence_suppression(&refused),
        (false, Some("0".to_owned())),
        "{refused}"
    );
    Ok(())
}

/// RFC 9429 section 5.2.3.2 applies to every audio section of the offer, the bundle-only ones
/// of an initial offer included (RFC 9143 section 7.2: port zero with `a=bundle-only` is a
/// section the answerer accepts in the BUNDLE group, not a rejected one). The second audio
/// section of a `balanced` initial offer is bundle-only (RFC 9429 section 5.2.1); 0.2.0 read
/// its zero port as a rejection and left its formats as the media engine had them.
#[test]
fn a_bundle_only_audio_section_follows_the_option_too() -> TestResult {
    for (vad, expected) in [
        (true, (true, Some("1".to_owned()))),
        (false, (false, Some("0".to_owned()))),
    ] {
        let mut pc = audio_peer()?;
        pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(RTCRtpTransceiverInit::recvonly()))?;
        let offer = pc
            .create_offer(Some(
                RTCOfferOptions::new().with_voice_activity_detection(vad),
            ))?
            .sdp;
        let audio: Vec<Vec<String>> = media_sections(&offer)
            .into_iter()
            .filter(|s| s[0].starts_with("m=audio"))
            .collect();
        assert_eq!(audio.len(), 2, "{offer}");
        assert!(
            audio[1][0].starts_with("m=audio 0 ") && audio[1].iter().any(|l| l == "a=bundle-only"),
            "the second audio section is bundle-only: {offer}"
        );
        for section in &audio {
            assert_eq!(
                section_silence_suppression(section),
                expected,
                "vad {vad}: {offer}"
            );
        }
    }
    Ok(())
}

/// RFC 9429 section 5.2.3.2: "including comfort noise ("CN") codecs for each offered audio
/// codec, as specified in [RFC3389], Section 5.1": CN at the clock rate of each codec without
/// silence suppression of its own. With a 16 kHz codec registered beside the defaults, an offer
/// with "true" has CN/16000 next to the default CN/8000 (on a dynamic payload type no other
/// format uses); "false" has neither; unspecified leaves the media engine's formats (CN/8000
/// only).
#[test]
fn an_offer_has_comfort_noise_at_the_clock_rate_of_each_codec() -> TestResult {
    use rtci::peer_connection::RTCPeerConnectionBuilder;
    use rtci::peer_connection::configuration::media_engine::MediaEngine;
    use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters};

    let offer = |vad: Option<bool>| -> Result<String, Box<dyn std::error::Error>> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: "audio/L16".to_owned(),
                    clock_rate: 16000,
                    channels: 1,
                    sdp_fmtp_line: String::new(),
                    rtcp_feedback: vec![],
                },
                payload_type: 119,
            },
            RtpCodecKind::Audio,
        )?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .build(Instant::now())?;
        pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(RTCRtpTransceiverInit::recvonly()))?;
        let mut opts = RTCOfferOptions::new();
        opts.voice_activity_detection = vad;
        Ok(pc.create_offer(Some(opts))?.sdp)
    };
    let cn_rates = |sdp: &str| -> Vec<(String, String)> {
        let section = media_sections(sdp)
            .into_iter()
            .find(|s| s[0].starts_with("m=audio"))
            .expect("an audio section");
        let formats: Vec<String> = section[0].split(' ').skip(3).map(str::to_owned).collect();
        let mut rates: Vec<(String, String)> = section
            .iter()
            .filter_map(|l| {
                let (pt, codec) = l.strip_prefix("a=rtpmap:")?.split_once(' ')?;
                let rate = codec.strip_prefix("CN/")?;
                assert!(
                    formats.iter().any(|f| f == pt),
                    "{pt} on the m= line: {sdp}"
                );
                Some((rate.to_owned(), pt.to_owned()))
            })
            .collect();
        rates.sort();
        rates
    };

    let on = offer(Some(true))?;
    let rates = cn_rates(&on);
    assert_eq!(
        rates.iter().map(|(r, _)| r.as_str()).collect::<Vec<_>>(),
        ["16000", "8000"],
        "{on}"
    );
    let wide = &rates[0].1;
    let pts: Vec<&str> = on
        .lines()
        .filter_map(|l| l.strip_prefix("a=rtpmap:"))
        .filter_map(|v| v.split_once(' '))
        .filter(|(pt, _)| pt == wide)
        .map(|(_, codec)| codec)
        .collect();
    assert_eq!(pts, ["CN/16000"], "the payload type is CN's alone: {on}");
    assert!(
        wide.parse::<u8>()
            .is_ok_and(|pt| (96..=127).contains(&pt) || (35..=63).contains(&pt))
    );

    let off = offer(Some(false))?;
    assert!(cn_rates(&off).is_empty(), "{off}");
    let unspecified = offer(None)?;
    assert_eq!(
        cn_rates(&unspecified)
            .iter()
            .map(|(r, _)| r.as_str())
            .collect::<Vec<_>>(),
        ["8000"],
        "{unspecified}"
    );
    Ok(())
}
