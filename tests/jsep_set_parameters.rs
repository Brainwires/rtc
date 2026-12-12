//! `RTCRtpSender.setParameters` runs the W3C webrtc 5.2 validation steps, and an encoding's
//! `active` reaches the SDP as a paused rid (RFC 8853, Section 5.3). It used to check only the
//! encoding count, the rids and `scaleResolutionDownBy`.

mod jsep_common;

use jsep_common::{TestResult, default_peer, video_track, vp8};
use rtci::Error;
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::rtp_transceiver::RTCRtpTransceiverId;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use std::time::Instant;

#[test]
fn set_parameters_needs_the_last_returned_parameters() -> TestResult {
    let mut pc = default_peer()?;
    let sender = pc.add_track(video_track("video", 0x0303_0001))?;
    let mut s = pc.rtp_sender(sender).expect("sender");

    let params = s.get_parameters().clone();
    s.set_parameters(params.clone(), None)?;
    // The parameters a set_parameters consumed are not the last returned any more.
    assert!(matches!(
        s.set_parameters(params, None).unwrap_err(),
        Error::InvalidStateError
    ));
    Ok(())
}

#[test]
fn set_parameters_checks_the_transaction_id() -> TestResult {
    let mut pc = default_peer()?;
    let sender = pc.add_track(video_track("video", 0x0303_0002))?;
    let mut s = pc.rtp_sender(sender).expect("sender");

    let mut params = s.get_parameters().clone();
    params.transaction_id.push('x');
    assert!(matches!(
        s.set_parameters(params, None).unwrap_err(),
        Error::InvalidModificationError
    ));
    Ok(())
}

#[test]
fn set_parameters_refuses_a_changed_read_only_member() -> TestResult {
    let mut pc = default_peer()?;
    let sender = pc.add_track(video_track("video", 0x0303_0003))?;
    let mut s = pc.rtp_sender(sender).expect("sender");

    let mut params = s.get_parameters().clone();
    params.rtp_parameters.rtcp.reduced_size = !params.rtp_parameters.rtcp.reduced_size;
    assert!(matches!(
        s.set_parameters(params, None).unwrap_err(),
        Error::InvalidModificationError
    ));
    Ok(())
}

#[test]
fn set_parameters_refuses_a_negative_max_framerate() -> TestResult {
    let mut pc = default_peer()?;
    let sender = pc.add_track(video_track("video", 0x0303_0004))?;
    let mut s = pc.rtp_sender(sender).expect("sender");

    let mut params = s.get_parameters().clone();
    params.encodings[0].max_framerate = Some(-1.0);
    assert!(matches!(
        s.set_parameters(params, None),
        Err(Error::RangeError(_))
    ));
    Ok(())
}

#[test]
fn a_stopped_transceivers_sender_takes_no_parameters() -> TestResult {
    let mut pc = default_peer()?;
    let sender = pc.add_track(video_track("video", 0x0303_0005))?;
    assert!(pc.rtp_sender(sender).is_some());
    pc.rtp_transceiver(RTCRtpTransceiverId::from(sender))
        .expect("transceiver")
        .stop()?;
    // The sender outlives the stop, and takes no parameters any more (W3C webrtc 5.2
    // setParameters: InvalidStateError when the transceiver is stopping).
    let mut s = pc
        .rtp_sender(sender)
        .expect("a stopping transceiver keeps its sender");
    let params = s.get_parameters().clone();
    assert!(matches!(
        s.set_parameters(params, None),
        Err(Error::InvalidStateError)
    ));
    Ok(())
}

/// An inactive encoding is listed in `a=simulcast` without the pause mark `~` by default:
/// RFC 8853 section 5.2 has the mark go with RTP stream pause / resume (RFC 7728), which the
/// engine does not negotiate. `with_rid_pause_marks(true)` writes it all the same.
#[test]
fn an_inactive_encoding_is_a_paused_rid_only_when_pause_marks_are_written() -> TestResult {
    for rid_pause_marks in [false, true] {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .sdp(|s| s.with_rid_pause_marks(rid_pause_marks))
                    .build(),
            )
            .with_media_engine(media_engine)
            .build(Instant::now())?;
        let encodings = ["f", "h"]
            .into_iter()
            .enumerate()
            .map(|(i, rid)| RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    rid: rid.to_owned(),
                    ssrc: Some(0x0303_0100 + i as u32),
                    ..Default::default()
                },
                codec: vp8(),
                ..Default::default()
            })
            .collect();
        let sender = pc.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            "simulcast".to_owned(),
            "simulcast".to_owned(),
            RtpCodecKind::Video,
            encodings,
        ))?;

        let offer = pc.create_offer(None)?;
        assert!(offer.sdp.contains("a=simulcast:send f;h"), "{}", offer.sdp);

        let mut s = pc.rtp_sender(sender).expect("sender");
        let mut params = s.get_parameters().clone();
        assert!(
            params.encodings.iter().all(|e| e.active),
            "encodings are active by default"
        );
        params.encodings[1].active = false;
        s.set_parameters(params, None)?;

        let offer = pc.create_offer(None)?;
        let expected = if rid_pause_marks {
            "a=simulcast:send f;~h"
        } else {
            "a=simulcast:send f;h"
        };
        assert!(
            offer.sdp.contains(expected),
            "pause marks {rid_pause_marks}: {expected}\n{}",
            offer.sdp
        );
    }
    Ok(())
}
