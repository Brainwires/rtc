//! RTP stream pause and resume (RFC 7728) between two `rtci` peers, in virtual time: the offer
//! and answer negotiate `a=rtcp-fb:<pt> ccm pause` (section 9), the receiver asks the sender to
//! pause a stream and to resume it, and the sender's media stops and starts again on the wire.

use anyhow::{Result, bail};
use bytes::Bytes;
use rtci::interceptor::{
    Interceptor, Packet, PauseResumeBuilder, PauseResumeHandle, PauseState, Registry,
    RemotePauseState, Slot, StreamInfo, TaggedPacket,
};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    configure_pause_resume, configure_pause_resume_with, configure_rtcp_reports,
};
use rtci::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNECT_WITHIN: Duration = Duration::from_secs(10);
const VP8_PT: u8 = 96;

/// How a peer negotiates pause: not at all, the default line, or with `nowait`.
#[derive(Clone, Copy, PartialEq)]
enum Pause {
    Off,
    On,
    NoWait,
    /// The default line, with a hold-off period of exactly 1 s whatever round trip the RTCP
    /// session measures: no assumed round trip, `T_dither_max` 1 s.
    OneSecondHoldOff,
}

/// The RTCP compound packets a peer's chain writes, as they leave its RTCP session.
type Written = Arc<Mutex<Vec<Vec<Box<dyn rtci::rtcp::Packet>>>>>;

/// An interceptor below the RTCP session (written packets pass it after the session): it
/// records each RTCP packet written and passes everything on.
struct WireTap {
    written: Written,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for WireTap {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = rtci::interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtcp(packets) = &msg.message.packet
            && !packets.is_empty()
        {
            self.written.lock().expect("tap").push(packets.clone());
        }
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for WireTap {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

struct Peer {
    pc: RTCPeerConnection,
    handle: Option<PauseResumeHandle>,
    addr: SocketAddr,
    connected: bool,
    /// The sequence numbers of the RTP packets delivered to the application.
    received: Vec<u16>,
    /// The RTCP compound packets its chain wrote, in order.
    written: Written,
}

impl Peer {
    fn new(addr: &str, pause: Pause) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_VP8.to_owned(),
                    clock_rate: 90000,
                    channels: 0,
                    sdp_fmtp_line: String::new(),
                    rtcp_feedback: vec![],
                },
                payload_type: VP8_PT,
            },
            RtpCodecKind::Video,
        )?;
        let written = Written::default();
        let registry = configure_rtcp_reports(Registry::new()).with(
            Slot::Custom(250),
            WireTap {
                written: written.clone(),
                read_queue: VecDeque::new(),
                write_queue: VecDeque::new(),
            },
        );
        let (registry, handle) = match pause {
            Pause::Off => (registry, None),
            Pause::On => {
                let (registry, handle) = configure_pause_resume(registry, &mut media_engine);
                (registry, Some(handle))
            }
            Pause::OneSecondHoldOff => {
                let (registry, handle) = configure_pause_resume_with(
                    registry,
                    &mut media_engine,
                    PauseResumeBuilder::new()
                        .with_round_trip_time(Duration::ZERO)
                        .with_dither_max(Duration::from_secs(1)),
                    false,
                );
                (registry, Some(handle))
            }
            Pause::NoWait => {
                let (registry, handle) = configure_pause_resume_with(
                    registry,
                    &mut media_engine,
                    PauseResumeBuilder::new(),
                    true,
                );
                (registry, Some(handle))
            }
        };
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;
        Ok(Self {
            pc,
            handle,
            addr: addr.parse()?,
            connected: false,
            received: vec![],
            written,
        })
    }

    fn candidate(&self) -> Result<RTCIceCandidateInit> {
        let candidate = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.addr.ip().to_string(),
                port: self.addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        Ok(RTCIceCandidate::from(&candidate).to_json()?)
    }
}

/// The SSRC and sequence number of an SRTP packet on the wire (its RTP header is in the clear).
fn wire_rtp(datagram: &[u8]) -> Option<(u32, u16)> {
    if datagram.len() < 12 || datagram[0] >> 6 != 2 || (192..=223).contains(&datagram[1]) {
        return None;
    }
    let seq = u16::from_be_bytes([datagram[2], datagram[3]]);
    let ssrc = u32::from_be_bytes([datagram[8], datagram[9], datagram[10], datagram[11]]);
    Some((ssrc, seq))
}

struct World {
    peers: [Peer; 2],
    now: Instant,
    sender: RTCRtpSenderId,
    ssrc: u32,
    next_seq: u16,
    /// The sequence numbers of the sender's media on the wire.
    on_the_wire: Vec<u16>,
    offer: String,
    answer: String,
}

impl World {
    fn pump(&mut self) -> Result<()> {
        loop {
            let mut in_flight = Vec::new();
            for (i, peer) in self.peers.iter_mut().enumerate() {
                while let Some(msg) = peer.pc.poll_write() {
                    in_flight.push((i, msg.transport, msg.message));
                }
            }
            if in_flight.is_empty() {
                break;
            }
            for (i, transport, data) in in_flight {
                if i == 0
                    && let Some((ssrc, seq)) = wire_rtp(&data)
                    && ssrc == self.ssrc
                {
                    self.on_the_wire.push(seq);
                }
                let now = self.now;
                if let Some(peer) = self
                    .peers
                    .iter_mut()
                    .find(|p| p.addr == transport.peer_addr)
                {
                    let _ = peer.pc.handle_read(TaggedBytesMut {
                        now,
                        transport: TransportContext {
                            local_addr: transport.peer_addr,
                            peer_addr: transport.local_addr,
                            ecn: None,
                            transport_protocol: TransportProtocol::UDP,
                        },
                        message: data,
                    });
                }
            }
        }
        for peer in self.peers.iter_mut() {
            while let Some(event) = peer.pc.poll_event() {
                if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) = event {
                    if state == RTCPeerConnectionState::Failed {
                        bail!("a connection failed");
                    }
                    peer.connected = state == RTCPeerConnectionState::Connected;
                }
            }
            while let Some(message) = peer.pc.poll_read() {
                if let RTCMessage::RtpPacket(_, packet) = message.message {
                    peer.received.push(packet.header.sequence_number);
                }
            }
        }
        Ok(())
    }

    fn run_until(&mut self, until: Instant) -> Result<()> {
        while self.now < until {
            let mut next = until;
            for peer in self.peers.iter_mut() {
                if let Some(deadline) = peer.pc.poll_timeout() {
                    next = next.min(deadline);
                }
            }
            self.now = next.max(self.now + Duration::from_millis(1)).min(until);
            for peer in self.peers.iter_mut() {
                peer.pc.handle_timeout(self.now)?;
            }
            self.pump()?;
        }
        Ok(())
    }

    /// The offerer sends video to the answerer; both connected.
    fn connected(offerer: Pause, answerer: Pause) -> Result<Self> {
        let mut peers = [
            Peer::new("10.0.0.1:5000", offerer)?,
            Peer::new("10.0.0.2:5000", answerer)?,
        ];
        let transceiver = peers[0].pc.add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_streams(vec![])
                    .with_send_encodings(vec![RTCRtpEncodingParameters {
                        active: true,
                        ..Default::default()
                    }]),
            ),
        )?;
        let sender = peers[0]
            .pc
            .rtp_transceiver(transceiver)
            .and_then(|t| t.sender())
            .expect("a sender");
        let now = Instant::now();
        let offer = peers[0].pc.create_offer(None)?;
        peers[0].pc.set_local_description(now, offer.clone())?;
        peers[1].pc.set_remote_description(now, offer.clone())?;
        let answer = peers[1].pc.create_answer(None)?;
        peers[1].pc.set_local_description(now, answer.clone())?;
        peers[0].pc.set_remote_description(now, answer.clone())?;
        let mut world = World {
            peers,
            now,
            sender,
            ssrc: 0,
            next_seq: 5000,
            on_the_wire: vec![],
            offer: offer.sdp,
            answer: answer.sdp,
        };
        for i in 0..2 {
            let candidate = world.peers[i].candidate()?;
            world.peers[i].pc.add_local_candidate(candidate.clone())?;
            world.peers[1 - i].pc.add_remote_candidate(candidate)?;
        }
        let start = world.now;
        while !world.peers.iter().all(|p| p.connected) {
            if world.now.duration_since(start) >= CONNECT_WITHIN {
                bail!("not connected");
            }
            let until = world.now + Duration::from_millis(20);
            world.run_until(until)?;
        }
        let mut handle = world.peers[0].pc.rtp_sender(sender).expect("sender");
        world.ssrc = handle.get_parameters().encodings[0]
            .rtp_coding_parameters
            .ssrc
            .expect("an SSRC");
        Ok(world)
    }

    /// The application writes `count` packets, 20 ms apart.
    fn send(&mut self, count: u16) -> Result<()> {
        for _ in 0..count {
            let now = self.now;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.peers[0]
                .pc
                .rtp_sender(self.sender)
                .expect("sender")
                .write_rtp(
                    now,
                    rtci::rtp::Packet {
                        header: rtci::rtp::header::Header {
                            version: 2,
                            payload_type: VP8_PT,
                            sequence_number: seq,
                            timestamp: u32::from(seq) * 1800,
                            ssrc: self.ssrc,
                            marker: true,
                            ..Default::default()
                        },
                        payload: Bytes::from(vec![0x10u8; 100]),
                    },
                )?;
            self.pump()?;
            self.run_until(now + Duration::from_millis(20))?;
        }
        Ok(())
    }

    fn handle(&self, peer: usize) -> &PauseResumeHandle {
        self.peers[peer].handle.as_ref().expect("pause configured")
    }
}

fn pause_lines(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .filter(|l| l.starts_with("a=rtcp-fb:") && l.contains(" ccm pause"))
        .collect()
}

/// Section 9: the offer carries `ccm pause` for its formats; an answerer that implements it
/// answers it, one that does not leaves it out, and only then can the stream be paused.
#[test]
fn ccm_pause_is_offered_and_answered() -> Result<()> {
    let world = World::connected(Pause::On, Pause::On)?;
    assert_eq!(pause_lines(&world.offer), vec!["a=rtcp-fb:96 ccm pause"]);
    assert_eq!(pause_lines(&world.answer), vec!["a=rtcp-fb:96 ccm pause"]);

    let without = World::connected(Pause::On, Pause::Off)?;
    assert!(
        pause_lines(&without.answer).is_empty(),
        "{}",
        without.answer
    );
    assert_eq!(
        without.handle(0).state(without.ssrc),
        None,
        "not negotiated"
    );
    Ok(())
}

/// Sections 6 and 8 end to end: the receiver's PAUSE pauses the stream after the hold-off
/// period, no media crosses the wire while it is
/// paused though the application keeps writing, the receiver learns from PAUSED; its RESUME
/// plays the stream again, and the packets on the wire go on from the sequence number after
/// the last one sent.
///
/// The hold-off is `2 * RTT + T_dither_max` with RTT the longest round trip the sender
/// measured (section 6.2), 500 ms until it measured one. This virtual network has no delay, so
/// the measured round trip is about 0, and whether one is measured before the PAUSE arrives
/// depends on when the first reports go: the hold-off would be 1 s or nearly 0. The peers are
/// set to a known one, 1 s (no assumed round trip, `T_dither_max` 1 s), whatever is measured.
#[test]
fn the_receiver_pauses_and_resumes_the_senders_stream() -> Result<()> {
    let mut world = World::connected(Pause::OneSecondHoldOff, Pause::OneSecondHoldOff)?;
    world.send(10)?;
    assert_eq!(world.on_the_wire.len(), 10);
    let ssrc = world.ssrc;
    world.handle(1).pause(ssrc);
    world.send(60)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Paused));
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Paused)
    );
    let before_pause = world.on_the_wire.len();
    assert!(
        (58..=63).contains(&before_pause),
        "media flows during the 1 s hold-off, 50 packets of 20 ms: {before_pause}"
    );
    world.send(20)?;
    assert_eq!(
        world.on_the_wire.len(),
        before_pause,
        "paused: nothing sent"
    );

    world.handle(1).resume(ssrc);
    world.send(10)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Playing));
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Playing)
    );
    let wire = &world.on_the_wire;
    assert!(wire.len() > before_pause, "playing again");
    for pair in wire.windows(2) {
        assert_eq!(pair[1], pair[0].wrapping_add(1), "no gap: {wire:?}");
    }
    let received = &world.peers[1].received;
    assert_eq!(received.len(), wire.len(), "every packet sent arrives");
    Ok(())
}

/// Section 6.2 with `nowait` offered and answered: the stream pauses without a hold-off.
#[test]
fn with_nowait_negotiated_the_stream_pauses_at_once() -> Result<()> {
    let mut world = World::connected(Pause::NoWait, Pause::NoWait)?;
    assert_eq!(
        pause_lines(&world.answer),
        vec!["a=rtcp-fb:96 ccm pause nowait"]
    );
    world.send(5)?;
    let ssrc = world.ssrc;
    world.handle(1).pause(ssrc);
    world.send(3)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Paused));
    assert!(world.on_the_wire.len() <= 6, "{:?}", world.on_the_wire);
    Ok(())
}

/// Section 9.1: "The answerer MUST NOT add "nowait" on the "pause" line in the answer unless
/// it is present on the "pause" line in the offer": an answerer that would offer it answers
/// an offer without it without it, and the hold-off period applies.
///
/// The hold-off is `2 * RTT + T_dither_max` with RTT the longest round trip the sender knows
/// (section 6.2): with the default 500 ms assumed round trip it would be 1 s until the RTCP
/// session measures one, and about 0 once it has, on this network without delay. Whether a
/// round trip is measured before the PAUSE arrives depends on the randomized report times,
/// so the sender is set to a hold-off of exactly 1 s whatever is measured (no assumed round
/// trip, `T_dither_max` 1 s), and the test follows the messages on the wire rather than a
/// state sampled at a fixed time: the PAUSE leaves the receiver, media goes on for the 1 s
/// hold-off (50 packets of 20 ms; with `nowait` it would stop at once), then the sender is
/// paused and sends PAUSED, and no media follows.
#[test]
fn nowait_is_answered_only_when_offered() -> Result<()> {
    use rtci::rtcp::transport_feedbacks::pause_resume::PauseResumeType;
    let mut world = World::connected(Pause::OneSecondHoldOff, Pause::NoWait)?;
    assert_eq!(pause_lines(&world.offer), vec!["a=rtcp-fb:96 ccm pause"]);
    assert_eq!(pause_lines(&world.answer), vec!["a=rtcp-fb:96 ccm pause"]);
    world.send(5)?;
    let ssrc = world.ssrc;
    let written_since = |world: &World, peer: usize, from: usize, typ: PauseResumeType| {
        world.peers[peer].written.lock().expect("tap")[from..]
            .iter()
            .any(|packets| pause_resume_entries(packets, typ) > 0)
    };
    let requests_from = world.peers[1].written.lock().expect("tap").len();
    let answers_from = world.peers[0].written.lock().expect("tap").len();
    world.handle(1).pause(ssrc);

    // One packet at a time (20 ms), for at most 20 s, until the sender's PAUSED is on the wire.
    let mut media_at_pause = None;
    let mut steps = 0;
    while !written_since(&world, 0, answers_from, PauseResumeType::Paused) {
        if steps == 1000 {
            bail!("no PAUSED within 20 s; media at the PAUSE: {media_at_pause:?}");
        }
        steps += 1;
        world.send(1)?;
        if media_at_pause.is_none()
            && written_since(&world, 1, requests_from, PauseResumeType::Pause)
        {
            media_at_pause = Some(world.on_the_wire.len());
        }
    }
    let media_at_pause = media_at_pause.expect("the PAUSE left the receiver before PAUSED");
    let held_off = world.on_the_wire.len() - media_at_pause;
    assert!(
        (47..=53).contains(&held_off),
        "media flows during the 1 s hold-off, 50 packets of 20 ms: {held_off}"
    );
    let paused_at = world.on_the_wire.len();
    world.send(10)?;
    assert_eq!(world.on_the_wire.len(), paused_at, "paused: nothing sent");
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Paused));
    Ok(())
}

/// Section 6.4 end to end: the sender pauses its own stream; the receiver learns it from the
/// unsolicited PAUSED, and the stream plays again when the sender ends the pause.
#[test]
fn a_local_pause_reaches_the_receiver() -> Result<()> {
    let mut world = World::connected(Pause::On, Pause::On)?;
    world.send(5)?;
    let ssrc = world.ssrc;
    world.handle(0).local_pause(ssrc);
    world.send(5)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::LocalPaused));
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Paused)
    );
    assert_eq!(world.on_the_wire.len(), 5);
    world.handle(0).local_resume(ssrc);
    world.send(5)?;
    assert_eq!(world.on_the_wire.len(), 10);
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Playing)
    );
    Ok(())
}

/// RFC 8853 section 5.2: `~` (a stream initially paused) "MUST" go with RFC 7728 signalled for
/// the section. An offer that carries `ccm pause` writes `~` for an inactive simulcast
/// encoding; one without it does not (unless `with_rid_pause_marks`).
#[test]
fn an_inactive_simulcast_encoding_is_marked_paused_when_pause_is_offered() -> Result<()> {
    use rtci::media_stream::MediaStreamTrack;
    use rtci::rtp_transceiver::rtp_sender::RTCRtpCodingParameters;
    for pause in [Pause::Off, Pause::On] {
        let mut peer = Peer::new("10.0.0.1:5000", pause)?;
        let encodings = ["f", "h"]
            .into_iter()
            .enumerate()
            .map(|(i, rid)| RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    rid: rid.to_owned(),
                    ssrc: Some(0x0707_0100 + i as u32),
                    ..Default::default()
                },
                ..Default::default()
            })
            .collect();
        let sender = peer.pc.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            "simulcast".to_owned(),
            "simulcast".to_owned(),
            RtpCodecKind::Video,
            encodings,
        ))?;
        let mut s = peer.pc.rtp_sender(sender).expect("sender");
        let mut params = s.get_parameters().clone();
        params.encodings[1].active = false;
        s.set_parameters(params, None)?;
        let offer = peer.pc.create_offer(None)?;
        let expected = if pause == Pause::On {
            "a=simulcast:send f;~h"
        } else {
            "a=simulcast:send f;h"
        };
        assert!(offer.sdp.contains(expected), "{}", offer.sdp);
    }
    Ok(())
}

/// RFC 8853 section 5.3.3: "An offerer with RTP stream pause/resume capability that receives
/// an answer where some rid-ids are marked as initially paused SHOULD initially pause those
/// RTP streams" (section 5.2: as "an unsolicited locally paused stream"). The offerer sends
/// layers `a` and `b`; the answer, which negotiates `ccm pause`, receives `a;~b`. Layer `b`
/// starts in the local paused state and nothing of it goes on the wire, while `a` flows.
#[test]
fn a_layer_the_answer_marks_paused_starts_paused() -> Result<()> {
    use rtci::media_stream::MediaStreamTrack;
    use rtci::rtp_transceiver::rtp_sender::RTCRtpCodingParameters;
    let ssrc = |i: u32| 0x0808_0100 + i;
    let mut peers = [
        Peer::new("10.0.0.1:5000", Pause::On)?,
        Peer::new("10.0.0.2:5000", Pause::On)?,
    ];
    let encodings = ["a", "b"]
        .into_iter()
        .enumerate()
        .map(|(i, rid)| RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                rid: rid.to_owned(),
                ssrc: Some(ssrc(i as u32)),
                ..Default::default()
            },
            active: true,
            ..Default::default()
        })
        .collect();
    let sender = peers[0].pc.add_track(MediaStreamTrack::new(
        "stream".to_owned(),
        "simulcast".to_owned(),
        "simulcast".to_owned(),
        RtpCodecKind::Video,
        encodings,
    ))?;
    let now = Instant::now();
    let offer = peers[0].pc.create_offer(None)?;
    peers[0].pc.set_local_description(now, offer.clone())?;
    peers[1].pc.set_remote_description(now, offer.clone())?;
    let answer = peers[1].pc.create_answer(None)?;
    peers[1].pc.set_local_description(now, answer.clone())?;
    assert!(
        answer.sdp.contains("a=simulcast:recv a;b"),
        "{}",
        answer.sdp
    );
    assert_eq!(pause_lines(&answer.sdp), vec!["a=rtcp-fb:96 ccm pause"]);
    let paused = answer
        .sdp
        .replace("a=simulcast:recv a;b", "a=simulcast:recv a;~b");
    peers[0].pc.set_remote_description(
        now,
        rtci::peer_connection::sdp::RTCSessionDescription::answer(paused)?,
    )?;
    let mut world = World {
        peers,
        now,
        sender,
        ssrc: ssrc(1),
        next_seq: 5000,
        on_the_wire: vec![],
        offer: offer.sdp,
        answer: answer.sdp,
    };
    for i in 0..2 {
        let candidate = world.peers[i].candidate()?;
        world.peers[i].pc.add_local_candidate(candidate.clone())?;
        world.peers[1 - i].pc.add_remote_candidate(candidate)?;
    }
    let start = world.now;
    while !world.peers.iter().all(|p| p.connected) {
        if world.now.duration_since(start) >= CONNECT_WITHIN {
            bail!("not connected");
        }
        let until = world.now + Duration::from_millis(20);
        world.run_until(until)?;
    }
    // Both layers written, 20 ms apart.
    for n in 0..10u16 {
        for layer in [0u32, 1] {
            let now = world.now;
            world.peers[0]
                .pc
                .rtp_sender(sender)
                .expect("sender")
                .write_rtp(
                    now,
                    rtci::rtp::Packet {
                        header: rtci::rtp::header::Header {
                            version: 2,
                            payload_type: VP8_PT,
                            sequence_number: 100 + n,
                            timestamp: u32::from(100 + n) * 1800,
                            ssrc: ssrc(layer),
                            marker: true,
                            ..Default::default()
                        },
                        payload: Bytes::from(vec![0x10u8; 100]),
                    },
                )?;
        }
        world.pump()?;
        let until = world.now + Duration::from_millis(20);
        world.run_until(until)?;
    }
    assert_eq!(
        world.handle(0).state(ssrc(1)),
        Some(PauseState::LocalPaused)
    );
    assert_eq!(world.handle(0).state(ssrc(0)), Some(PauseState::Playing));
    assert!(world.on_the_wire.is_empty(), "{:?}", world.on_the_wire);
    assert!(
        world.peers[1].received.len() >= 8,
        "layer a: {:?}",
        world.peers[1].received
    );
    Ok(())
}

/// Peer 0's one encoding made active or inactive with `set_parameters`.
fn set_active(world: &mut World, active: bool) -> Result<()> {
    let id = world.peers[0].pc.get_senders().next().expect("a sender");
    let mut sender = world.peers[0].pc.rtp_sender(id).expect("the sender");
    let mut parameters = sender.get_parameters().clone();
    parameters.encodings[0].active = active;
    sender.set_parameters(parameters, None)?;
    Ok(())
}

/// RFC 8853 section 5.2: a stream that is not sent is treated as an RFC 7728 local pause
/// (section 6.4). An encoding made inactive (W3C `active` false) pauses its stream and the
/// receiver learns PAUSED; made active again it resumes and the receiver sees it play.
#[test]
fn an_encoding_made_inactive_is_a_local_pause_and_active_again_a_resume() -> Result<()> {
    let mut world = World::connected(Pause::On, Pause::On)?;
    world.send(5)?;
    let ssrc = world.ssrc;
    set_active(&mut world, false)?;
    world.send(5)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::LocalPaused));
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Paused)
    );
    assert_eq!(world.on_the_wire.len(), 5);
    set_active(&mut world, true)?;
    world.send(5)?;
    assert_eq!(world.on_the_wire.len(), 10);
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Playing));
    assert_eq!(
        world.handle(1).remote_state(ssrc),
        Some(RemotePauseState::Playing)
    );
    Ok(())
}

/// The PAUSE-RESUME entries of `typ` in `packets`.
fn pause_resume_entries(
    packets: &[Box<dyn rtci::rtcp::Packet>],
    typ: rtci::rtcp::transport_feedbacks::pause_resume::PauseResumeType,
) -> usize {
    packets
        .iter()
        .filter_map(|packet| {
            packet
                .as_any()
                .downcast_ref::<rtci::rtcp::transport_feedbacks::pause_resume::PauseResume>()
        })
        .flat_map(|message| &message.entries)
        .filter(|entry| entry.typ == typ)
        .count()
}

/// RFC 7728 section 8.5 ("The messages follow the AVPF timing rules") and sections 6.3 and
/// 8.2 ("PAUSED MUST also be included in (at least) the next two regular RTCP reports"),
/// between two peers whose RTCP sessions are the default ones, as the sender's chain writes
/// its RTCP to the wire. PAUSED is not a packet of its own: the sender's RTCP session adopted
/// it, and it leaves in a compound packet, and again in the next two compound packets of the
/// session, its Regular ones (the sender writes no other feedback, so every later packet of
/// its session is a Regular one), and in no packet after them.
#[test]
fn pause_resume_messages_ride_the_rtcp_sessions_compound_packets() -> Result<()> {
    use rtci::rtcp::transport_feedbacks::pause_resume::PauseResumeType;
    let mut world = World::connected(Pause::NoWait, Pause::NoWait)?;
    world.send(10)?;
    let ssrc = world.ssrc;
    let from = world.peers[0].written.lock().expect("tap").len();
    world.handle(1).pause(ssrc);
    world.send(1000)?;
    assert_eq!(world.handle(0).state(ssrc), Some(PauseState::Paused));

    let written = world.peers[0].written.lock().expect("tap").clone();
    let later = &written[from..];
    let carrying: Vec<usize> = later
        .iter()
        .enumerate()
        .filter(|(_, packets)| pause_resume_entries(packets, PauseResumeType::Paused) > 0)
        .map(|(i, _)| i)
        .collect();
    assert!(!carrying.is_empty(), "PAUSED arrived");
    let first = carrying[0];
    assert!(
        later.len() > first + 4,
        "regular packets follow: {}",
        later.len() - first
    );
    assert!(
        later.iter().all(|packets| packets.iter().any(|packet| {
            packet
                .as_any()
                .is::<rtci::rtcp::source_description::SourceDescription>()
        })),
        "every one a compound packet, with the CNAME"
    );
    assert_eq!(
        carrying,
        vec![first, first + 1, first + 2],
        "PAUSED, then in the next two regular packets, and no more"
    );
    Ok(())
}
