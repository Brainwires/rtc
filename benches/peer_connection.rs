//! The engine's per-packet paths through a whole peer connection, without sockets, tasks or
//! channels (issue #121): two `RTCPeerConnection`s exchange datagrams in memory on a virtual
//! clock, driven the way the sans-I/O contract asks (reads, then `handle_timeout` only when
//! `poll_timeout` is due, then events, reads and writes drained).
//!
//! The comparison harness (`benchmarks/compare`) measures the same paths through
//! `rtci-stream-driver`'s task, sockets and channels; the difference between the two is the
//! driver's. Each benchmark is one unit of the harness's figures, both ends included:
//!
//! - `RTCI/media-1200` — one RTP packet of 1200 payload bytes written on a send-only VP8
//!   transceiver (`RTCRtpSender::write_rtp`: the interceptor chain, SRTP protect), carried to
//!   the receiver (SRTP unprotect, the chain, `poll_read`), and what each end answers (RTCP), at
//!   1000 packets a second of virtual time: the harness's "SRTP media: CPU per packet". The
//!   default interceptor chain, its congestion controller floored above the rate as the
//!   harness's driver does, so the pacer releases each packet as written.
//! - `RTCI/dc-1024`, `RTCI/dc-16384` — one data channel message (reliable, ordered) sent and
//!   carried until the receiving application reads it, SACKs back: the harness's throughput
//!   per message (SCTP handler and association, DTLS records, both ways).
//! - `RTCI/idle-wake` — one wake of a connected, idle peer connection (a data channel open)
//!   with no timer due: `poll_timeout`, `handle_timeout` and the drains a driver runs at every
//!   wake. What an idle connection costs per wake that its timers did not ask for.
//! - `RTCI/poll-timeout` — `poll_timeout` alone on the same connection: what a driver pays
//!   per step to learn how long it may sleep.
//!
//! Run: `cargo bench -p rtci --bench peer_connection`.

use bytes::{Bytes, BytesMut};
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, criterion_main};
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, Registry, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{
    RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// The media rate of `RTCI/media-1200`: the harness's 1000 packets a second.
const MEDIA_INTERVAL: Duration = Duration::from_millis(1);
/// The congestion controller's start and floor for the media pair: far above 1000 packets of
/// 1200 bytes a second (about 10 Mbit/s), so that the pacer holds nothing back.
const MEDIA_FLOOR_BPS: f64 = 50_000_000.0;
/// Virtual time a data channel turn takes (a loopback round is about this).
const DC_TURN: Duration = Duration::from_micros(20);
/// The most turns one message may take to arrive before the bench gives up on it.
const MAX_TURNS: usize = 64;

/// One end: its connection, what reached it and what its application read.
struct End {
    pc: RTCPeerConnection,
    inbox: Vec<TaggedBytesMut>,
    connected: bool,
    open: Option<RTCDataChannelId>,
    messages: u64,
    packets: u64,
}

impl End {
    fn new(addr: &str, role: RTCDtlsRole, media_floor: Option<f64>, now: Instant) -> Self {
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .expect("the default codecs register");
        let mut options = DefaultInterceptorOptions::default();
        if let Some(floor) = media_floor {
            options.congestion_min_bitrate = floor;
            options.congestion_start_bitrate = floor;
            options.congestion_max_bitrate = options.congestion_max_bitrate.max(2.0 * floor);
        }
        let (registry, _handles) = register_default_interceptors_with_options(
            Registry::new(),
            &mut media_engine,
            &options,
        )
        .expect("the default interceptors register");
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .dtls(|s| s.with_answering_role(role))
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(now)
            .expect("a peer connection builds");
        let addr: SocketAddr = addr.parse().expect("an address");
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()
        .expect("a host candidate");
        let candidate = RTCIceCandidate::from(&host)
            .to_json()
            .expect("the candidate serialises");
        pc.add_local_candidate(candidate)
            .expect("the local candidate is taken");
        Self {
            pc,
            inbox: Vec::new(),
            connected: false,
            open: None,
            messages: 0,
            packets: 0,
        }
    }

    /// One turn at `now`: what reached this end, its timers if due, its events and reads,
    /// then what it writes.
    fn turn(&mut self, now: Instant) -> Vec<TaggedBytesMut> {
        for datagram in self.inbox.drain(..) {
            let _ = self.pc.handle_read(datagram);
        }
        if self.pc.poll_timeout().is_some_and(|at| at <= now) {
            let _ = self.pc.handle_timeout(now);
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) => self.connected = true,
                RTCPeerConnectionEvent::OnDataChannel(
                    RTCDataChannelEvent::OnOpen(id) | RTCDataChannelEvent::OnDataChannel(id),
                ) => self.open = Some(id),
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            match read.message {
                RTCMessage::DataChannelMessage(_, message) => {
                    black_box(&message.data);
                    self.messages += 1;
                }
                RTCMessage::RtpPacket(_, packet) => {
                    black_box(&packet.payload);
                    self.packets += 1;
                }
                _ => {}
            }
        }
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            written.push(datagram);
        }
        written
    }

    /// Takes the datagrams the other end wrote, as a socket would hand them over.
    fn deliver(&mut self, written: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in written {
            self.inbox.push(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: datagram.transport.peer_addr,
                    peer_addr: datagram.transport.local_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }
}

/// Two ends on a virtual clock, the offerer `a`, the answerer `b`.
struct Pair {
    a: End,
    b: End,
    now: Instant,
}

impl Pair {
    fn new(media_floor: Option<f64>) -> Self {
        let now = Instant::now();
        Self {
            a: End::new("127.0.0.1:50010", RTCDtlsRole::Server, media_floor, now),
            b: End::new("127.0.0.1:50011", RTCDtlsRole::Client, media_floor, now),
            now,
        }
    }

    fn negotiate(&mut self) {
        let now = self.now;
        let offer = self.a.pc.create_offer(None).expect("an offer");
        self.a
            .pc
            .set_local_description(now, offer.clone())
            .expect("the offer is set");
        self.b
            .pc
            .set_remote_description(now, offer)
            .expect("the offer is taken");
        let answer = self.b.pc.create_answer(None).expect("an answer");
        self.b
            .pc
            .set_local_description(now, answer.clone())
            .expect("the answer is set");
        self.a
            .pc
            .set_remote_description(now, answer)
            .expect("the answer is taken");
    }

    /// One round: `a`, then `b`, each taking what the other wrote.
    fn round(&mut self) {
        let written = self.a.turn(self.now);
        self.b.deliver(written, self.now);
        let written = self.b.turn(self.now);
        self.a.deliver(written, self.now);
    }

    /// Runs rounds, moving the clock to the next timer when nothing is in flight, until
    /// `done` holds.
    fn run_until(&mut self, done: impl Fn(&Pair) -> bool) {
        let deadline = self.now + Duration::from_secs(60);
        while !done(self) {
            assert!(self.now < deadline, "the pair did not get there");
            self.round();
            if self.a.inbox.is_empty() && self.b.inbox.is_empty() && !done(self) {
                let next = [self.a.pc.poll_timeout(), self.b.pc.poll_timeout()]
                    .into_iter()
                    .flatten()
                    .min()
                    .unwrap_or(self.now + Duration::from_millis(10));
                self.now = self.now.max(next);
            }
        }
    }

    /// A pair connected over one open data channel; `a`'s id of it.
    fn with_data_channel() -> (Self, RTCDataChannelId) {
        let mut pair = Self::new(None);
        let id = pair
            .a
            .pc
            .create_data_channel("bench", None)
            .expect("a data channel")
            .id();
        pair.negotiate();
        pair.run_until(|p| {
            p.a.connected && p.b.connected && p.a.open.is_some() && p.b.open.is_some()
        });
        (pair, id)
    }

    /// A pair connected over a send-only VP8 section from `a`: its transceiver, SSRC and
    /// payload type.
    fn with_video() -> (Self, RTCRtpTransceiverId, u32, u8) {
        let mut pair = Self::new(Some(MEDIA_FLOOR_BPS));
        let transceiver = pair
            .a
            .pc
            .add_transceiver_from_kind(
                RtpCodecKind::Video,
                Some(
                    RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                        .with_streams(vec![])
                        .with_send_encodings(vec![RTCRtpEncodingParameters {
                            active: true,
                            ..Default::default()
                        }]),
                ),
            )
            .expect("a video transceiver");
        pair.negotiate();
        pair.run_until(|p| p.a.connected && p.b.connected);
        let pc = &mut pair.a.pc;
        let sender = pc
            .rtp_transceiver(transceiver)
            .and_then(|t| t.sender())
            .expect("a sender");
        let mut sender = pc.rtp_sender(sender).expect("a sender");
        let parameters = sender.get_parameters();
        let ssrc = parameters
            .encodings
            .first()
            .and_then(|e| e.rtp_coding_parameters.ssrc)
            .expect("an SSRC");
        let payload_type = parameters
            .rtp_parameters
            .codecs
            .iter()
            .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("video/vp8"))
            .expect("VP8 negotiated")
            .payload_type;
        (pair, transceiver, ssrc, payload_type)
    }
}

fn payload(size: usize) -> Bytes {
    (0..size).map(|i| (i as u8).wrapping_mul(31)).collect()
}

fn bench_media(g: &mut BenchmarkGroup<WallTime>) {
    let (mut pair, transceiver, ssrc, payload_type) = Pair::with_video();
    let payload = payload(1200);
    let mut sequence_number: u16 = 0;
    // A first packet binds the receiver's stream (its track event) outside the measurement.
    let mut write = |pair: &mut Pair| {
        sequence_number = sequence_number.wrapping_add(1);
        pair.now += MEDIA_INTERVAL;
        let now = pair.now;
        let pc = &mut pair.a.pc;
        let sender = pc
            .rtp_transceiver(transceiver)
            .and_then(|t| t.sender())
            .expect("a sender");
        let mut sender = pc.rtp_sender(sender).expect("a sender");
        let _ = sender.write_rtp(
            now,
            rtci::rtp::Packet {
                header: rtci::rtp::header::Header {
                    version: 2,
                    payload_type,
                    sequence_number,
                    timestamp: u32::from(sequence_number).wrapping_mul(90),
                    ssrc,
                    marker: true,
                    ..Default::default()
                },
                payload: payload.clone(),
            },
        );
        pair.round();
    };
    for _ in 0..100 {
        write(&mut pair);
    }
    assert!(pair.b.packets > 0, "media reaches the receiver");
    g.bench_function("media-1200", |b| b.iter(|| write(&mut pair)));
}

fn bench_data_channel(g: &mut BenchmarkGroup<WallTime>, size: usize) {
    let (mut pair, id) = Pair::with_data_channel();
    let message = payload(size);
    let send = |pair: &mut Pair| {
        let before = pair.b.messages;
        let now = pair.now;
        if let Some(mut dc) = pair.a.pc.data_channel(id) {
            let _ = dc.send(now, BytesMut::from(&message[..]));
        }
        for _ in 0..MAX_TURNS {
            pair.now += DC_TURN;
            pair.round();
            if pair.b.messages > before && pair.a.inbox.is_empty() && pair.b.inbox.is_empty() {
                break;
            }
        }
    };
    for _ in 0..100 {
        send(&mut pair);
    }
    assert!(pair.b.messages >= 100, "the messages arrive");
    match size {
        1024 => g.bench_function("dc-1024", |b| b.iter(|| send(&mut pair))),
        _ => g.bench_function("dc-16384", |b| b.iter(|| send(&mut pair))),
    };
}

fn bench_idle(g: &mut BenchmarkGroup<WallTime>) {
    let (mut pair, _) = Pair::with_data_channel();
    // Whatever was due at the open is done; the wakes below find nothing due.
    pair.round();
    let now = pair.now;
    let pc = &mut pair.a.pc;
    g.bench_function("idle-wake", |b| {
        b.iter(|| {
            black_box(pc.poll_timeout());
            let _ = pc.handle_timeout(now);
            while let Some(datagram) = pc.poll_write() {
                black_box(datagram);
            }
            while let Some(event) = pc.poll_event() {
                black_box(event);
            }
            while let Some(read) = pc.poll_read() {
                black_box(read);
            }
        })
    });
    g.bench_function("poll-timeout", |b| b.iter(|| black_box(pc.poll_timeout())));
}

fn benches() {
    let mut c = Criterion::default().configure_from_args();
    let mut g = c.benchmark_group("RTCI");
    bench_media(&mut g);
    bench_data_channel(&mut g, 1024);
    bench_data_channel(&mut g, 16384);
    bench_idle(&mut g);
    g.finish();
}

criterion_main!(benches);
