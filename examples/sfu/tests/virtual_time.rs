//! The SFU on virtual time: a publisher sending three simulcast layers, subscribers, the SFU on
//! one UDP port, all on `rtci-stream-driver`'s `MockRuntime` (a virtual clock and an in-memory
//! network). Clients speak WHIP and WHEP to the SFU's HTTP side through `rtci-whip`'s client
//! (offer, trickle PATCH), and run on `PeerDriver`s; nothing touches a socket and every run
//! is the same.
//!
//! The payloads are VP8 as far as a forwarder reads it (RFC 7741 descriptor with a 15-bit
//! PictureID, the P bit of the payload header) with the layer's index in the next byte, so
//! that what a subscriber receives tells which layer it came from.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::interceptor::Registry;
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability,
    RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol as _;
use rtci_sfu_example::driver::SfuDriver;
use rtci_sfu_example::http::SfuHttp;
use rtci_sfu_example::sfu::{Sfu, SfuConfig, sdp_attribute};
use rtci_stream_driver::peer::{PeerDriver, PeerDriverConfig};
use rtci_stream_driver::runtime::mock::LinkConfig;
use rtci_stream_driver::runtime::{MockRuntime, Runtime};
use rtci_whip::Protocol;
use rtci_whip::client::{Client, OfferOutcome, Session};
use rtci_whip::sdpfrag::SdpFrag;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const SFU_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const PUBLISHER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const A_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
const B_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
/// The longest any party waits in one step.
const STEP: Duration = Duration::from_millis(2);
const FRAME: Duration = Duration::from_millis(33);
/// The layers, lowest first, and the payload bytes of each frame of each (one packet a frame).
const RIDS: [&str; 3] = ["q", "h", "f"];
const SIZES: [usize; 3] = [60, 150, 400];
const VP8_PT: u8 = 96;

/// A WHIP or WHEP client: its driver, its HTTP session, the candidates it has not sent yet.
struct Peer {
    driver: PeerDriver,
    client: Client,
    session: Option<Session>,
    offer: String,
    pending: Vec<String>,
    connected: bool,
}

impl Peer {
    fn new(
        runtime: Arc<dyn Runtime>,
        ip: IpAddr,
        protocol: Protocol,
        pc: rtci::peer_connection::RTCPeerConnection,
    ) -> Result<Self> {
        let mut driver =
            PeerDriver::with_runtime(runtime.clone(), pc, PeerDriverConfig::on(vec![ip]));
        let offer = driver.pc_mut().create_offer(None)?;
        driver
            .pc_mut()
            .set_local_description(runtime.now(), offer.clone())?;
        let path = if protocol == Protocol::Whip {
            "whip"
        } else {
            "whep"
        };
        Ok(Self {
            driver,
            client: Client::new(protocol, format!("http://sfu.test/{path}").parse()?, None),
            session: None,
            offer: offer.sdp,
            pending: vec![],
            connected: false,
        })
    }

    fn now(&self) -> Instant {
        self.driver.runtime().now()
    }

    /// POSTs the offer; `false` while the SFU says to try again (409).
    fn post(&mut self, sfu: &Mutex<Sfu>, front: &SfuHttp) -> Result<bool> {
        let now = self.now();
        let request = self.client.offer_request(&self.offer)?;
        let response = front.handle(&mut sfu.lock().unwrap(), now, &request);
        match self.client.read_offer_response(&response)? {
            OfferOutcome::Created(session) => {
                let answer = RTCSessionDescription::answer(session.answer.clone().unwrap())?;
                self.driver.pc_mut().set_remote_description(now, answer)?;
                self.session = Some(session);
                Ok(true)
            }
            OfferOutcome::RetryAfter(_) => Ok(false),
            other => Err(format!("unexpected {other:?}").into()),
        }
    }

    /// The session id: the last segment of the session URL.
    fn id(&self) -> String {
        let session = self.session.as_ref().expect("a session");
        session.url.path().rsplit('/').next().unwrap().to_owned()
    }

    /// The events of a step: candidates to trickle, the connection state; the rest to `other`.
    fn events(&mut self, mut other: impl FnMut(RTCPeerConnectionEvent)) -> Result<()> {
        while let Some(event) = self.driver.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
                    if let Some(c) = e.candidate.filter(|c| !c.end_of_candidates) {
                        self.pending.push(c.to_json()?.candidate);
                    }
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    if state == RTCPeerConnectionState::Failed {
                        return Err("a client's connection failed".into());
                    }
                    self.connected = state == RTCPeerConnectionState::Connected;
                }
                e => other(e),
            }
        }
        Ok(())
    }

    /// Trickles what was gathered, once the session exists (RFC 9725 section 4.3.2).
    fn trickle(&mut self, sfu: &Mutex<Sfu>, front: &SfuHttp) -> Result<()> {
        let Some(session) = &self.session else {
            return Ok(());
        };
        if self.pending.is_empty() {
            return Ok(());
        }
        let ufrag = sdp_attribute(&self.offer, "ice-ufrag").unwrap();
        let pwd = sdp_attribute(&self.offer, "ice-pwd").unwrap();
        let mid = sdp_attribute(&self.offer, "mid").unwrap();
        let fragment = SdpFrag::for_section(
            mid,
            "",
            ufrag,
            pwd,
            std::mem::take(&mut self.pending),
            false,
        );
        let now = self.now();
        let response = front.handle(
            &mut sfu.lock().unwrap(),
            now,
            &session.trickle_request(&fragment)?,
        );
        session.read_trickle_response(&response)?;
        Ok(())
    }
}

fn media_engine() -> Result<MediaEngine> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    for uri in [
        "urn:ietf:params:rtp-hdrext:sdes:mid",
        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
        "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    ] {
        media_engine.register_header_extension(
            RTCRtpHeaderExtensionCapability {
                uri: uri.to_owned(),
            },
            RtpCodecKind::Video,
            None,
        )?;
    }
    Ok(media_engine)
}

fn pc(runtime: &Arc<dyn Runtime>) -> Result<rtci::peer_connection::RTCPeerConnection> {
    let mut media_engine = media_engine()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(runtime.now())?)
}

/// The publisher: three VP8 encodings by RID, a frame every 33 ms on each, a key frame on a
/// layer when the SFU asks for one.
struct Publisher {
    peer: Peer,
    sender: RTCRtpSenderId,
    ssrcs: [u32; 3],
    sequence_numbers: [u16; 3],
    timestamps: [u32; 3],
    picture_ids: [u16; 3],
    keyframe: [bool; 3],
    next_frame: Option<Instant>,
}

impl Publisher {
    fn new(runtime: Arc<dyn Runtime>) -> Result<Self> {
        let mut pc = pc(&runtime)?;
        let vp8 = RTCRtpCodec {
            mime_type: "video/VP8".to_owned(),
            clock_rate: 90_000,
            ..Default::default()
        };
        // Unrelated starting points per layer, as real encoders have.
        let ssrcs = [0x1111_0001, 0x2222_0002, 0x3333_0003];
        let encodings = RIDS
            .iter()
            .zip(ssrcs)
            .map(|(rid, ssrc)| RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    rid: (*rid).to_owned(),
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: vp8.clone(),
                ..Default::default()
            })
            .collect();
        let track = MediaStreamTrack::new(
            "publisher".to_owned(),
            "camera".to_owned(),
            "camera".to_owned(),
            RtpCodecKind::Video,
            encodings,
        );
        let sender = pc.add_track(track)?;
        Ok(Self {
            peer: Peer::new(runtime, PUBLISHER_IP, Protocol::Whip, pc)?,
            sender,
            ssrcs,
            sequence_numbers: [100, 20_000, 65_500],
            timestamps: [1_000, 500_000, 4_000_000_000],
            picture_ids: [10, 5_000, 32_760],
            keyframe: [true; 3],
            next_frame: None,
        })
    }

    /// A frame on every layer when one is due.
    fn send(&mut self) -> Result<()> {
        if !self.peer.connected {
            return Ok(());
        }
        let now = self.peer.now();
        if self.next_frame.is_some_and(|t| now < t) {
            return Ok(());
        }
        self.next_frame = Some(now + FRAME);
        for i in 0..3 {
            let pid = self.picture_ids[i];
            let mut payload = vec![0x90, 0x80, 0x80 | (pid >> 8) as u8, pid as u8];
            payload.push(if self.keyframe[i] { 0x00 } else { 0x01 });
            payload.push(i as u8);
            payload.resize(SIZES[i], 0xab);
            let packet = rtp::Packet {
                header: rtp::header::Header {
                    marker: true,
                    payload_type: VP8_PT,
                    sequence_number: self.sequence_numbers[i],
                    timestamp: self.timestamps[i],
                    ssrc: self.ssrcs[i],
                    ..Default::default()
                },
                payload: Bytes::from(payload),
            };
            self.peer
                .driver
                .pc_mut()
                .rtp_sender(self.sender)
                .ok_or("the sender")?
                .write_rtp(now, packet)?;
            self.keyframe[i] = false;
            self.sequence_numbers[i] = self.sequence_numbers[i].wrapping_add(1);
            self.timestamps[i] = self.timestamps[i].wrapping_add(3000);
            self.picture_ids[i] = (pid + 1) % 32768;
        }
        Ok(())
    }

    fn step_events(&mut self) -> Result<()> {
        let keyframe = &mut self.keyframe;
        self.peer.events(|event| {
            if let RTCPeerConnectionEvent::OnKeyFrameRequest { rid, .. } = event {
                match rid.and_then(|r| RIDS.iter().position(|x| *x == r)) {
                    Some(i) => keyframe[i] = true,
                    None => *keyframe = [true; 3],
                }
            }
        })?;
        while self.peer.driver.pc_mut().poll_read().is_some() {}
        Ok(())
    }
}

/// What a subscriber received: one record per RTP packet.
#[derive(Debug, Clone, Copy)]
struct Received {
    ssrc: u32,
    sequence_number: u16,
    timestamp: u32,
    picture_id: u16,
    key: bool,
    layer: u8,
}

struct Subscriber {
    peer: Peer,
    received: Vec<Received>,
}

impl Subscriber {
    fn new(runtime: Arc<dyn Runtime>, ip: IpAddr) -> Result<Self> {
        let mut pc = pc(&runtime)?;
        pc.add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(RTCRtpTransceiverInit::with_direction(
                RTCRtpTransceiverDirection::Recvonly,
            )),
        )?;
        Ok(Self {
            peer: Peer::new(runtime, ip, Protocol::Whep, pc)?,
            received: vec![],
        })
    }

    fn step_events(&mut self) -> Result<()> {
        self.peer.events(|_| {})?;
        while let Some(read) = self.peer.driver.pc_mut().poll_read() {
            if let RTCMessage::RtpPacket(_, p) = read.message {
                let pid = (u16::from(p.payload[2] & 0x7f) << 8) | u16::from(p.payload[3]);
                self.received.push(Received {
                    ssrc: p.header.ssrc,
                    sequence_number: p.header.sequence_number,
                    timestamp: p.header.timestamp,
                    picture_id: pid,
                    key: p.payload[4] & 0x01 == 0,
                    layer: p.payload[5],
                });
            }
        }
        Ok(())
    }

    fn of_layer(&self, layer: u8) -> usize {
        self.received.iter().filter(|r| r.layer == layer).count()
    }
}

/// Everything on one virtual network: the SFU on one port, its HTTP side, the clients.
struct World {
    runtime: MockRuntime,
    sfu: Arc<Mutex<Sfu>>,
    front: SfuHttp,
    driver: SfuDriver,
    publisher: Publisher,
    subscribers: Vec<Subscriber>,
}

impl World {
    fn new() -> Result<Self> {
        let runtime = MockRuntime::new();
        let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
        let local = SocketAddr::new(SFU_IP, 5000);
        let socket = shared.bind_udp(local)?;
        let sfu = Arc::new(Mutex::new(Sfu::new(SfuConfig::new(local))));
        let driver = SfuDriver::new(shared.clone(), socket, sfu.clone());
        let publisher = Publisher::new(shared)?;
        Ok(Self {
            runtime,
            sfu,
            front: SfuHttp::new(vec![], None),
            driver,
            publisher,
            subscribers: vec![],
        })
    }

    fn shared(&self) -> Arc<dyn Runtime> {
        Arc::new(self.runtime.clone())
    }

    /// One round: every party steps once, events are read, candidates trickled, frames sent.
    async fn round(&mut self) -> Result<()> {
        self.publisher.peer.driver.step(STEP).await?;
        for s in &mut self.subscribers {
            s.peer.driver.step(STEP).await?;
        }
        self.driver.step(STEP).await?;
        self.publisher.step_events()?;
        self.publisher.peer.trickle(&self.sfu, &self.front)?;
        for s in &mut self.subscribers {
            s.step_events()?;
            s.peer.trickle(&self.sfu, &self.front)?;
        }
        self.publisher.send()?;
        Ok(())
    }

    /// Rounds until `done`, at most `limit` of virtual time.
    async fn run_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut Self) -> bool,
    ) -> Result<bool> {
        let end = self.runtime.now() + limit;
        while self.runtime.now() < end {
            self.round().await?;
            if done(self) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The publisher publishes and its three layers reach the SFU.
    async fn publish(&mut self) -> Result<()> {
        assert!(
            self.publisher.peer.post(&self.sfu, &self.front)?,
            "WHIP 201"
        );
        let live = self
            .run_until(Duration::from_secs(10), |w| {
                let now = w.runtime.now();
                w.sfu.lock().unwrap().layers(now).len() == 3
            })
            .await?;
        assert!(live, "the three layers reach the SFU");
        Ok(())
    }

    /// A subscriber on `ip` plays, pinned to `rid` (`None`: by its estimate).
    async fn subscribe(&mut self, ip: IpAddr, rid: Option<&str>) -> Result<usize> {
        let mut s = Subscriber::new(self.shared(), ip)?;
        assert!(s.peer.post(&self.sfu, &self.front)?, "WHEP 201 once live");
        let now = self.runtime.now();
        let id = s.peer.id();
        assert!(
            self.sfu
                .lock()
                .unwrap()
                .set_manual_layer(now, &id, rid.map(str::to_owned))
        );
        self.subscribers.push(s);
        Ok(self.subscribers.len() - 1)
    }

    fn id(&self, index: usize) -> String {
        self.subscribers[index].peer.id()
    }
}

/// Checks that what a subscriber received is one stream: one SSRC, sequence numbers up by one,
/// timestamps up, PictureIDs up by one (one packet per frame here), the first packet a key frame.
fn assert_continuous(received: &[Received]) {
    assert!(!received.is_empty());
    assert!(
        received[0].key,
        "the first packet a subscriber gets starts a key frame"
    );
    for w in received.windows(2) {
        let (a, b) = (w[0], w[1]);
        assert_eq!(b.ssrc, a.ssrc, "one SSRC");
        assert_eq!(
            b.sequence_number,
            a.sequence_number.wrapping_add(1),
            "sequence numbers go up by one: {a:?} then {b:?}"
        );
        assert!(
            (b.timestamp.wrapping_sub(a.timestamp) as i32) > 0,
            "timestamps go up: {a:?} then {b:?}"
        );
        assert_eq!(
            b.picture_id,
            (a.picture_id + 1) % 32768,
            "PictureIDs count on: {a:?} then {b:?}"
        );
    }
}

/// Two subscribers on one port, one pinned to the top layer then switched to the bottom one,
/// the other on the bottom layer throughout: each sees one continuous stream (sequence numbers,
/// timestamps and VP8 PictureIDs across the switch), the switch lands on a key frame of the new
/// layer (asked of the publisher by PLI), and nothing of a layer it was not given reaches it.
#[test]
fn a_subscriber_switched_between_simulcast_layers_sees_one_continuous_stream() -> Result<()> {
    let mut world = World::new()?;
    let runtime = world.runtime.clone();
    runtime.run(async {
        world.publish().await?;
        let a = world.subscribe(A_IP, Some("f")).await?;
        let b = world.subscribe(B_IP, Some("q")).await?;
        let enough_f = world
            .run_until(Duration::from_secs(10), |w| {
                w.subscribers[a].of_layer(2) >= 60
            })
            .await?;
        assert!(enough_f, "A gets the top layer");
        let now = world.runtime.now();
        let id = world.id(a);
        assert!(
            world
                .sfu
                .lock()
                .unwrap()
                .set_manual_layer(now, &id, Some("q".to_owned()))
        );
        let enough_q = world
            .run_until(Duration::from_secs(10), |w| {
                w.subscribers[a].of_layer(0) >= 60
            })
            .await?;
        assert!(enough_q, "A gets the bottom layer after the switch");
        assert!(world.subscribers[b].of_layer(0) >= 60, "B plays throughout");
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;

    let a = &world.subscribers[0].received;
    assert_continuous(a);
    // Layer f, then layer q from a key frame on, with no going back.
    let switch = a.iter().position(|r| r.layer == 0).expect("a switch");
    assert!(switch > 0);
    assert!(a[..switch].iter().all(|r| r.layer == 2), "only f before");
    assert!(a[switch..].iter().all(|r| r.layer == 0), "only q after");
    assert!(a[switch].key, "the switch is at a key frame of q");
    // The timestamp gap at the switch is about the time between the two packets' arrivals
    // (a frame), not the distance between two unrelated RTP clocks.
    let gap = a[switch].timestamp.wrapping_sub(a[switch - 1].timestamp);
    assert!(
        (1..=2 * 3000).contains(&gap),
        "timestamp step at the switch: {gap}"
    );

    let b = &world.subscribers[1].received;
    assert_continuous(b);
    assert!(b.iter().all(|r| r.layer == 0), "B only ever gets q");
    // Different sessions, different streams.
    assert_ne!(a[0].ssrc, b[0].ssrc);
    Ok(())
}

/// Layer selection by estimate: a subscriber behind a link that cannot carry the top layer is
/// moved down by its congestion controller's estimate (GCC on the transport-wide feedback of
/// its leg), while one on an open link stays on top. Both start from the default estimate,
/// which carries every layer here.
#[test]
fn a_subscriber_on_a_narrow_link_is_moved_down_by_its_estimate() -> Result<()> {
    let mut world = World::new()?;
    // SFU to B: 80 kbit/s with a quarter second of queue. The top layer takes about 110.
    world.runtime.net().set_link(
        SFU_IP,
        B_IP,
        LinkConfig::new()
            .with_rate_bps(80_000)
            .with_queue(Duration::from_millis(250))
            .with_delay(Duration::from_millis(10)),
    );
    let runtime = world.runtime.clone();
    let (a_id, b_id) = runtime.run(async {
        world.publish().await?;
        let a = world.subscribe(A_IP, None).await?;
        let b = world.subscribe(B_IP, None).await?;
        let (a_id, b_id) = (world.id(a), world.id(b));
        let moved = world
            .run_until(Duration::from_secs(30), |w| {
                let sfu = w.sfu.lock().unwrap();
                let current = |id: &str| sfu.subscriber_layers(id).and_then(|(c, _)| c);
                current(&b_id).is_some_and(|c| c != "f") && current(&a_id).as_deref() == Some("f")
            })
            .await?;
        assert!(
            moved,
            "B moves below the top layer, A stays on it: {:?}",
            world.sfu.lock().unwrap().subscriber_list()
        );
        // It stays there.
        world.run_until(Duration::from_secs(5), |_| false).await?;
        Ok::<_, Box<dyn std::error::Error>>((a_id, b_id))
    })?;
    let sfu = world.sfu.lock().unwrap();
    let (b_current, _) = sfu.subscriber_layers(&b_id).unwrap();
    assert_ne!(
        b_current.as_deref(),
        Some("f"),
        "{:?}",
        sfu.subscriber_list()
    );
    let (a_current, _) = sfu.subscriber_layers(&a_id).unwrap();
    assert_eq!(a_current.as_deref(), Some("f"));
    assert_continuous(&world.subscribers[0].received);
    Ok(())
}
