//! Remote tracks by description, not by media (W3C webrtc-pc 4.4.1.6, 5.1.1 "process remote
//! tracks", 5.3 "create an RTCRtpReceiver", 5.4 "stop the RTCRtpTransceiver", 5.7, 9.1, 9.2):
//! the track event fires when a remote description makes a transceiver receive, with the
//! streams its `a=msid` lines name, whether or not media ever arrives; the receiver's track
//! has an id of the engine's own and starts muted; streams added later fire it again; a
//! description that stops the receiving removes the track from its streams; negotiation
//! (a rejected section, a rollback) ends the track. Signalling only: no transport is started.

mod jsep_common;

use std::time::Instant;

use jsep_common::{
    SESSION, TRANSPORT, TestResult, crlf, default_peer, exchange, media_sections, video_track,
};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::event::{
    RTCPeerConnectionEvent, RTCRemoteStreamsChange, RTCRemoteTrackEventInit, RTCTrackEvent,
};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::rtp_transceiver::{
    RTCRtpReceiverId, RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId,
    RTCRtpTransceiverInit,
};
use rtci::sansio::Protocol;

/// The track events `pc` has queued, other events dropped.
fn track_events(pc: &mut RTCPeerConnection) -> Vec<RTCTrackEvent> {
    let mut events = vec![];
    while let Some(event) = pc.poll_event() {
        if let RTCPeerConnectionEvent::OnTrack(event) = event {
            events.push(event);
        }
    }
    events
}

fn remote_tracks(events: &[RTCTrackEvent]) -> Vec<RTCRemoteTrackEventInit> {
    events
        .iter()
        .filter_map(|event| match event {
            RTCTrackEvent::OnRemoteTrack(init) => Some(init.clone()),
            _ => None,
        })
        .collect()
}

fn stream_changes(events: &[RTCTrackEvent]) -> Vec<RTCRemoteStreamsChange> {
    events
        .iter()
        .filter_map(|event| match event {
            RTCTrackEvent::OnStreamsChanged(change) => Some(change.clone()),
            _ => None,
        })
        .collect()
}

fn closed(events: &[RTCTrackEvent]) -> Vec<rtci::media_stream::MediaStreamTrackId> {
    events
        .iter()
        .filter_map(|event| match event {
            RTCTrackEvent::OnClose(track_id) => Some(track_id.clone()),
            _ => None,
        })
        .collect()
}

fn receiver_track(
    pc: &mut RTCPeerConnection,
    id: RTCRtpTransceiverId,
) -> (rtci::media_stream::MediaStreamTrackId, bool) {
    let receiver = pc.rtp_receiver(id.into()).expect("receiver");
    let track = receiver.track();
    (track.track_id().clone(), track.muted())
}

/// Two peers negotiated over one video track from the first, in streams `streams`.
fn negotiated(
    streams: &[&str],
) -> Result<(RTCPeerConnection, RTCPeerConnection, RTCRtpSenderId), Box<dyn std::error::Error>> {
    let mut offerer = default_peer()?;
    let mut answerer = default_peer()?;
    let sender = offerer.add_track(video_track("offered", 0x0f01_0101))?;
    offerer
        .rtp_sender(sender)
        .expect("sender")
        .set_streams(streams.iter().map(|s| (*s).to_owned()).collect())?;
    exchange(&mut offerer, &mut answerer)?;
    Ok((offerer, answerer, sender))
}

#[test]
fn the_track_event_fires_when_a_remote_offer_makes_the_transceiver_receive() -> TestResult {
    let mut offerer = default_peer()?;
    let sender = offerer.add_track(video_track("offered", 0x0f02_0202))?;
    offerer
        .rtp_sender(sender)
        .expect("sender")
        .set_streams(vec!["first".to_owned(), "second".to_owned()])?;
    let offer = offerer.create_offer(None)?;

    let mut answerer = default_peer()?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let (track_id, muted) = receiver_track(&mut answerer, id);
    let events = track_events(&mut answerer);
    let tracks = remote_tracks(&events);
    assert_eq!(
        tracks.len(),
        1,
        "one track event, at setRemoteDescription, with both msid streams: {tracks:?}"
    );
    assert_eq!(tracks[0].receiver_id, RTCRtpReceiverId::from(id));
    assert_eq!(tracks[0].transceiver_id, id);
    assert_eq!(tracks[0].track_id, track_id);
    assert_eq!(
        tracks[0].stream_ids,
        vec!["first".to_owned(), "second".to_owned()]
    );
    assert_ne!(
        track_id, "offered",
        "the engine's own track id, not the msid's"
    );
    assert!(!track_id.is_empty());
    assert!(muted, "a receiver's track starts muted");
    let changes = stream_changes(&events);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].track_id, track_id);
    assert!(changes[0].removed.is_empty());
    assert_eq!(
        changes[0].added,
        vec!["first".to_owned(), "second".to_owned()]
    );
    // W3C 4.4.1.6: stream changes are reported before the track event.
    let position = |wanted: fn(&RTCTrackEvent) -> bool| events.iter().position(wanted);
    assert!(
        position(|e| matches!(e, RTCTrackEvent::OnStreamsChanged(_)))
            < position(|e| matches!(e, RTCTrackEvent::OnRemoteTrack(_)))
    );
    Ok(())
}

/// W3C 4.4.1.6, local answer: a section the answer no longer receives on takes the track
/// out of its streams, and receiving again later fires the track event again
/// ([[FiredDirection]] follows the answer).
#[test]
fn a_local_answer_that_stops_receiving_takes_the_track_out_of_its_streams() -> TestResult {
    let (mut offerer, mut answerer, _) = negotiated(&["a"])?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let (track_id, _) = receiver_track(&mut answerer, id);
    track_events(&mut answerer);

    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Inactive)?;
    let (_, answer) = exchange(&mut offerer, &mut answerer)?;
    assert!(answer.contains("a=inactive"), "{answer}");
    let events = track_events(&mut answerer);
    let changes = stream_changes(&events);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].track_id, track_id);
    assert_eq!(changes[0].removed, vec!["a".to_owned()]);
    assert!(changes[0].added.is_empty());
    assert!(remote_tracks(&events).is_empty());

    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Recvonly)?;
    exchange(&mut offerer, &mut answerer)?;
    let events = remote_tracks(&track_events(&mut answerer));
    assert_eq!(events.len(), 1, "receiving again: {events:?}");
    assert_eq!(events[0].track_id, track_id);
    Ok(())
}

#[test]
fn no_track_event_for_a_section_the_remote_does_not_send() -> TestResult {
    let mut offerer = default_peer()?;
    offerer
        .add_transceiver_from_kind(RtpCodecKind::Video, Some(RTCRtpTransceiverInit::recvonly()))?;
    let offer = offerer.create_offer(None)?;
    let mut answerer = default_peer()?;
    answerer.set_remote_description(Instant::now(), offer)?;
    assert!(remote_tracks(&track_events(&mut answerer)).is_empty());
    Ok(())
}

/// The offerer, which applies the answer, fires the track event for the answerer's track.
#[test]
fn the_offerer_fires_the_track_event_when_the_answer_sends() -> TestResult {
    let mut offerer = default_peer()?;
    let mut answerer = default_peer()?;
    offerer.add_track(video_track("offered", 0x0f03_0303))?;
    answerer.add_track(video_track("answered", 0x0f04_0404))?;
    exchange(&mut offerer, &mut answerer)?;
    let events = remote_tracks(&track_events(&mut offerer));
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].stream_ids, vec!["answered-stream".to_owned()]);
    Ok(())
}

/// [[FiredDirection]]: the same description again fires nothing; a stream added fires the
/// track event again; a stream removed is reported; a direction that stops the receiving
/// leaves the streams, and receiving again fires the track event again.
#[test]
fn the_track_event_follows_fired_direction_and_added_streams() -> TestResult {
    let (mut offerer, mut answerer, sender) = negotiated(&["a"])?;
    let id = RTCRtpTransceiverId::from(sender);
    let answerer_id = answerer.get_transceivers().next().expect("a transceiver");
    let (track_id, _) = receiver_track(&mut answerer, answerer_id);
    track_events(&mut answerer);

    exchange(&mut offerer, &mut answerer)?;
    assert!(
        track_events(&mut answerer).is_empty(),
        "nothing changed, nothing fires"
    );

    let set_streams = |offerer: &mut RTCPeerConnection, streams: &[&str]| {
        offerer
            .rtp_sender(sender)
            .expect("sender")
            .set_streams(streams.iter().map(|s| (*s).to_owned()).collect())
            .expect("set_streams");
    };
    set_streams(&mut offerer, &["a", "b"]);
    exchange(&mut offerer, &mut answerer)?;
    let events = track_events(&mut answerer);
    let changes = stream_changes(&events);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].track_id, track_id);
    assert!(changes[0].removed.is_empty());
    assert_eq!(changes[0].added, vec!["b".to_owned()]);
    assert_eq!(remote_tracks(&events).len(), 1, "a stream was added");

    set_streams(&mut offerer, &["b"]);
    exchange(&mut offerer, &mut answerer)?;
    let events = track_events(&mut answerer);
    let changes = stream_changes(&events);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].track_id, track_id);
    assert_eq!(changes[0].removed, vec!["a".to_owned()]);
    assert!(changes[0].added.is_empty());
    assert!(remote_tracks(&events).is_empty(), "only a removal");

    offerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Recvonly)?;
    exchange(&mut offerer, &mut answerer)?;
    let events = track_events(&mut answerer);
    let changes = stream_changes(&events);
    assert_eq!(
        changes.len(),
        1,
        "a section the remote no longer sends takes the track out of its streams: {changes:?}"
    );
    assert_eq!(changes[0].track_id, track_id);
    assert_eq!(changes[0].removed, vec!["b".to_owned()]);
    assert!(changes[0].added.is_empty());
    assert!(remote_tracks(&events).is_empty());

    offerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendrecv)?;
    exchange(&mut offerer, &mut answerer)?;
    let events = remote_tracks(&track_events(&mut answerer));
    assert_eq!(events.len(), 1, "receiving again fires the track event");
    assert_eq!(events[0].track_id, track_id, "the same track");
    assert_eq!(events[0].stream_ids, vec!["b".to_owned()]);
    Ok(())
}

#[test]
fn the_receivers_track_keeps_its_id_across_renegotiation() -> TestResult {
    let (mut offerer, mut answerer, sender) = negotiated(&["a"])?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let (before, _) = receiver_track(&mut answerer, id);
    offerer
        .rtp_sender(sender)
        .expect("sender")
        .replace_track(Some(video_track("replacement", 0x0f05_0505)))?;
    offerer
        .rtp_sender(sender)
        .expect("sender")
        .set_streams(vec!["c".to_owned()])?;
    exchange(&mut offerer, &mut answerer)?;
    assert_eq!(receiver_track(&mut answerer, id).0, before);
    Ok(())
}

/// RFC 9429 5.8: a section without `a=msid` is in the session's "default" stream, one id
/// for every such section; `a=msid:-` is no stream.
#[test]
fn a_section_without_msid_is_in_the_sessions_default_stream() -> TestResult {
    let section = |mid: &str, msid: &str| {
        format!(
            "m=video 9 UDP/TLS/RTP/SAVPF 96
{TRANSPORT}a=mid:{mid}
a=sendonly
{msid}a=rtpmap:96 VP8/90000
"
        )
    };
    let offer = crlf(&format!(
        "{SESSION}a=group:BUNDLE 0 1 2\n{}{}{}",
        section("0", ""),
        section("1", ""),
        section("2", "a=msid:- track\n"),
    ));
    let mut pc = default_peer()?;
    pc.set_remote_description(Instant::now(), RTCSessionDescription::offer(offer)?)?;
    let events = remote_tracks(&track_events(&mut pc));
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0].stream_ids.len(), 1);
    assert!(!events[0].stream_ids[0].is_empty());
    assert_eq!(
        events[1].stream_ids, events[0].stream_ids,
        "one default stream"
    );
    assert!(events[2].stream_ids.is_empty(), "`-` is no stream");
    Ok(())
}

/// A remote offer that rejects a section stops its transceiver, and that ends the receiver's
/// track (W3C 5.4 "stop sending and receiving").
#[test]
fn a_rejected_section_ends_the_receivers_track() -> TestResult {
    let (mut offerer, mut answerer, sender) = negotiated(&["a"])?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let (track_id, _) = receiver_track(&mut answerer, id);
    track_events(&mut answerer);

    offerer
        .rtp_transceiver(sender.into())
        .expect("transceiver")
        .stop()?;
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(Instant::now(), offer.clone())?;
    assert_eq!(
        media_sections(&offer.sdp)[0][0].split_whitespace().nth(1),
        Some("0")
    );
    answerer.set_remote_description(Instant::now(), offer)?;
    let events = track_events(&mut answerer);
    assert_eq!(closed(&events), vec![track_id.clone()], "{events:?}");
    let changes = stream_changes(&events);
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].track_id, track_id);
    assert_eq!(changes[0].removed, vec!["a".to_owned()]);
    assert!(changes[0].added.is_empty());
    Ok(())
}

/// Rolling back the remote offer that created a transceiver removes it, and its track ends;
/// a transceiver that was there before goes back to the streams it had.
#[test]
fn a_rollback_ends_the_track_of_a_transceiver_it_removes_and_restores_streams() -> TestResult {
    let (mut offerer, mut answerer, sender) = negotiated(&["a"])?;
    let kept = answerer.get_transceivers().next().expect("a transceiver");
    let (kept_track, _) = receiver_track(&mut answerer, kept);
    track_events(&mut answerer);

    offerer
        .rtp_sender(sender)
        .expect("sender")
        .set_streams(vec!["z".to_owned()])?;
    offerer.add_track(video_track("second", 0x0f06_0606))?;
    let offer = offerer.create_offer(None)?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let added = answerer
        .get_transceivers()
        .nth(1)
        .expect("a new transceiver");
    let (added_track, _) = receiver_track(&mut answerer, added);
    let events = track_events(&mut answerer);
    assert_eq!(
        remote_tracks(&events).len(),
        2,
        "z was added, and a new track"
    );

    answerer.set_remote_description(Instant::now(), RTCSessionDescription::rollback(None)?)?;
    let events = track_events(&mut answerer);
    assert_eq!(closed(&events), vec![added_track], "{events:?}");
    assert!(
        stream_changes(&events)
            .iter()
            .any(|c| c.track_id == kept_track
                && c.removed == ["z".to_owned()]
                && c.added == ["a".to_owned()]),
        "{events:?}"
    );
    assert_eq!(answerer.get_transceivers().count(), 1);
    Ok(())
}

/// W3C webrtc-pc 9.3.1: applyConstraints on a remote track always rejects with
/// OverconstrainedError for the properties defined for remote video (width, height,
/// frameRate, aspectRatio), in the basic set or an advanced one, and leaves the constraints
/// as they were; a local track takes them.
#[test]
fn a_remote_track_refuses_constraints_on_its_video_properties() -> TestResult {
    use rtci::Error;
    use rtci::media_stream::{Constrain, MediaTrackConstraintSet, MediaTrackConstraints};
    let (_offerer, mut answerer, _) = negotiated(&["s"])?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let mut receiver = answerer.rtp_receiver(id.into()).expect("receiver");
    assert!(receiver.track().is_remote());

    let cases = [
        (
            MediaTrackConstraints::new(
                MediaTrackConstraintSet::default().with_width(Constrain::Value(640)),
                vec![],
            ),
            "width",
        ),
        (
            MediaTrackConstraints::new(
                MediaTrackConstraintSet::default().with_height(Constrain::Value(480)),
                vec![],
            ),
            "height",
        ),
        (
            MediaTrackConstraints::new(
                MediaTrackConstraintSet::default(),
                vec![MediaTrackConstraintSet::default().with_frame_rate(Constrain::Value(30.0))],
            ),
            "frameRate",
        ),
        (
            MediaTrackConstraints::new(
                MediaTrackConstraintSet::default().with_aspect_ratio(Constrain::Value(1.5)),
                vec![],
            ),
            "aspectRatio",
        ),
    ];
    for (constraints, property) in cases {
        assert!(matches!(
            receiver
                .track_mut()
                .apply_constraints(Some(constraints.clone())),
            Err(Error::OverconstrainedError(ref p)) if p == property
        ));
        assert!(receiver.track().get_constraints().basic().width().is_none());

        let mut local = video_track("local", 0x0f09_0909);
        assert!(!local.is_remote());
        local.apply_constraints(Some(constraints))?;
    }
    // Constraints defined nowhere for a remote track (none here) are taken.
    receiver.track_mut().apply_constraints(None)?;
    Ok(())
}

/// W3C webrtc-pc 9.3.1: a remote video track's settings are those of the frames received:
/// width and height of the latest, its aspect ratio rounded to the tenth decimal place, and
/// a frame rate estimated from the frames of the last second. The feed is the application's
/// (its decoder, or a depacketizer that reads the size from a key frame). Nothing is known
/// before a frame; an audio receiver takes no frames.
#[test]
fn a_remote_video_tracks_settings_follow_the_frames_received() -> TestResult {
    use std::time::Duration;
    let (_offerer, mut answerer, _) = negotiated(&["s"])?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let mut receiver = answerer.rtp_receiver(id.into()).expect("receiver");
    let settings = receiver.track().get_settings().clone();
    assert_eq!(
        (
            settings.width(),
            settings.height(),
            settings.frame_rate(),
            settings.aspect_ratio()
        ),
        (None, None, None, None)
    );

    let start = Instant::now();
    receiver.report_received_frame(start, 640, 360);
    let settings = receiver.track().get_settings().clone();
    assert_eq!(
        (settings.width(), settings.height()),
        (Some(640), Some(360))
    );
    assert_eq!(settings.aspect_ratio(), Some(1.7777777778));
    assert_eq!(settings.frame_rate(), None, "one frame gives no rate");

    // 30 frames a second for two seconds, the size changing half-way.
    for n in 1..=60u32 {
        let (w, h) = if n <= 30 { (640, 360) } else { (1280, 720) };
        receiver.report_received_frame(
            start + Duration::from_millis(u64::from(n) * 1000 / 30),
            w,
            h,
        );
    }
    let settings = receiver.track().get_settings().clone();
    assert_eq!(
        (settings.width(), settings.height()),
        (Some(1280), Some(720))
    );
    let rate = settings.frame_rate().expect("a rate");
    assert!((rate - 30.0).abs() < 1.0, "{rate}");

    // Then 10 a second: the estimate follows within a second.
    let later = start + Duration::from_secs(2);
    for n in 1..=20u64 {
        receiver.report_received_frame(later + Duration::from_millis(n * 100), 1280, 720);
    }
    let rate = receiver
        .track()
        .get_settings()
        .frame_rate()
        .expect("a rate");
    assert!((rate - 10.0).abs() < 0.5, "{rate}");

    // An audio receiver ignores the feed.
    let mut offerer = default_peer()?;
    let mut answerer = default_peer()?;
    offerer.add_transceiver_from_kind(
        RtpCodecKind::Audio,
        Some(RTCRtpTransceiverInit::with_direction(
            RTCRtpTransceiverDirection::Sendonly,
        )),
    )?;
    exchange(&mut offerer, &mut answerer)?;
    let id = answerer.get_transceivers().next().expect("a transceiver");
    let mut receiver = answerer.rtp_receiver(id.into()).expect("receiver");
    receiver.report_received_frame(start, 640, 360);
    assert_eq!(receiver.track().get_settings().width(), None);
    Ok(())
}

/// mediacapture-main 4.4 `MediaStreamTrackEvent`: a description that moves a remote track
/// between streams gives `removetrack` at each stream it left and `addtrack` at each it
/// joined, each carrying the track.
#[test]
fn a_stream_change_gives_the_media_stream_track_events() -> TestResult {
    use rtci::media_stream::{MediaStreamTrackEvent, MediaStreamTrackEventKind};
    let (mut offerer, mut answerer, sender) = negotiated(&["a"])?;
    let answerer_id = answerer.get_transceivers().next().expect("a transceiver");
    let (track_id, _) = receiver_track(&mut answerer, answerer_id);
    track_events(&mut answerer);
    offerer
        .rtp_sender(sender)
        .expect("sender")
        .set_streams(vec!["b".to_owned()])?;
    exchange(&mut offerer, &mut answerer)?;
    let events: Vec<MediaStreamTrackEvent> = stream_changes(&track_events(&mut answerer))
        .iter()
        .flat_map(|change| change.media_stream_track_events().collect::<Vec<_>>())
        .collect();
    assert_eq!(
        events,
        vec![
            MediaStreamTrackEvent {
                kind: MediaStreamTrackEventKind::RemoveTrack,
                stream_id: "a".to_owned(),
                track_id: track_id.clone(),
            },
            MediaStreamTrackEvent {
                kind: MediaStreamTrackEventKind::AddTrack,
                stream_id: "b".to_owned(),
                track_id,
            },
        ]
    );
    Ok(())
}
