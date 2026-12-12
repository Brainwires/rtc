//! Allocations per packet, per end, through two whole peer connections (the 0.7 packet-path
//! redesign's phase 0, issue #123): what each phase of the redesign has to lower, pinned so
//! that none of it creeps back.
//!
//! The pair is the one `benches/peer_connection.rs` drives for `RTCI/media-1200` and
//! `RTCI/dc-1024`: two `RTCPeerConnection`s in memory on a virtual clock, no sockets, tasks or
//! channels. A counting global allocator counts what this test's own thread allocates, and
//! only inside the engine's calls (`write_rtp`, `send`, `handle_read`, `handle_timeout` and the
//! `poll_*` drains), so the harness's own vectors are not counted; what the engine hands out
//! (a datagram from `poll_write`, a packet from `poll_read`) is. A reallocation counts as one
//! allocation, as in the comparison harness (`benchmarks/compare/common/src/alloc.rs`).
//!
//! - **media**: one RTP packet of 1200 payload bytes a millisecond on a send-only VP8
//!   transceiver, the default interceptors, the congestion controller floored above the rate so
//!   the pacer releases each packet as written. The sender (`a`) counts `write_rtp` and its
//!   turns; the receiver (`b`) its turns. RTCP both ways is included, spread over the packets.
//! - **data channel**: one reliable, ordered 1 KiB message, carried until the receiving
//!   application reads it and the SACK is back. The message's own buffer is made outside the
//!   count, as an application would hand it over.
//!
//! Each figure is the mean over [`MEASURED`] packets or messages after [`WARM_UP`], printed
//! (`alloc_budget: ...`, visible with `--nocapture`) and asserted against its budget. The
//! budgets are an upper bound: a phase of the redesign that lowers a figure lowers its budget
//! in the same change, so the next phase starts from there.

use bytes::{Bytes, BytesMut};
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
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// Budgets: allocations per media packet / per data channel message, per end and both ends.
//
// 0.7.0 release budgets (tightened in M5 after M1–M4b-4, ~10% headroom over measured CI
// figures across ring, aws-lc-rs, and both backends):
//   - media-1200: 3.15–3.23 sender, 0.18–0.19 receiver, 3.33–3.42 both ends (down from ~56 in v0.6.13)
//   - dc-1024:    2.00 sender, 1.50 receiver, 3.50 both ends (down from ~31–34 in v0.6.13)
// ---------------------------------------------------------------------------------------------

/// Allocations per media packet at the sender (`write_rtp`, its interceptors, SRTP, the
/// datagram, and its share of the RTCP it reads and writes).
const MEDIA_SENDER_BUDGET: f64 = 3.6;
/// Allocations per media packet at the receiver (SRTP, its interceptors, the packet the
/// application reads, and its share of the RTCP it writes and reads).
const MEDIA_RECEIVER_BUDGET: f64 = 0.4;
/// Both ends.
const MEDIA_BOTH_BUDGET: f64 = 3.9;
/// Allocations per 1 KiB data channel message at the sender (SCTP, DTLS, the SACK read).
const DC_SENDER_BUDGET: f64 = 2.2;
/// Allocations per 1 KiB data channel message at the receiver (DTLS, SCTP, the message the
/// application reads, the SACK written).
const DC_RECEIVER_BUDGET: f64 = 1.7;
/// Both ends.
const DC_BOTH_BUDGET: f64 = 3.8;

/// Packets or messages sent before counting: streams bound, the receiver's track event, the
/// first reports, the congestion controller settled at its floor.
const WARM_UP: usize = 200;
/// Packets or messages counted.
const MEASURED: usize = 1000;

// ---------------------------------------------------------------------------------------------
// The counting allocator: this thread's allocations, while armed.
// ---------------------------------------------------------------------------------------------

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

fn record() {
    if ARMED.try_with(Cell::get).unwrap_or(false) {
        let _ = COUNT.try_with(|count| count.set(count.get() + 1));
    }
}

// SAFETY: every method hands the caller's arguments to `System` and returns what `System`
// returns, so `System`'s `GlobalAlloc` guarantees hold; the bookkeeping around it touches only
// `const`-initialised thread-locals without destructors and allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: the caller's arguments, unchanged, under the same `GlobalAlloc` contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: the caller's arguments, unchanged, under the same `GlobalAlloc` contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: the caller's arguments, unchanged, under the same `GlobalAlloc` contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` are the caller's, unchanged: a block `System` allocated
        // with this layout, freed once.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Runs `f` with the counter armed and adds what it allocated to `into`.
fn counted<R>(into: &mut u64, f: impl FnOnce() -> R) -> R {
    let before = COUNT.with(Cell::get);
    ARMED.with(|armed| armed.set(true));
    let out = f();
    ARMED.with(|armed| armed.set(false));
    *into += COUNT.with(Cell::get) - before;
    out
}

// ---------------------------------------------------------------------------------------------
// The pair (as in benches/peer_connection.rs), with each end's engine calls counted.
// ---------------------------------------------------------------------------------------------

/// The media rate: the harness's 1000 packets a second.
const MEDIA_INTERVAL: Duration = Duration::from_millis(1);
/// The congestion controller's start and floor for the media pair: far above 1000 packets of
/// 1200 bytes a second (about 10 Mbit/s), so that the pacer holds nothing back.
const MEDIA_FLOOR_BPS: f64 = 50_000_000.0;
/// Virtual time a data channel turn takes (a loopback round is about this).
const DC_TURN: Duration = Duration::from_micros(20);
/// The most turns one message may take to arrive.
const MAX_TURNS: usize = 64;

/// One end: its connection, what reached it, what its application read and what its engine
/// calls allocated while counting was on.
struct End {
    pc: RTCPeerConnection,
    inbox: Vec<TaggedBytesMut>,
    connected: bool,
    open: Option<RTCDataChannelId>,
    messages: u64,
    packets: u64,
    allocations: u64,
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
            inbox: Vec::with_capacity(64),
            connected: false,
            open: None,
            messages: 0,
            packets: 0,
            allocations: 0,
        }
    }

    /// One turn at `now`: what reached this end, its timers if due, its events and reads,
    /// then what it writes, into `written` (the harness's vector, not counted).
    fn turn(&mut self, now: Instant, written: &mut Vec<TaggedBytesMut>) {
        let mut allocations = 0;
        for datagram in self.inbox.drain(..) {
            let _ = counted(&mut allocations, || self.pc.handle_read(datagram));
        }
        if self.pc.poll_timeout().is_some_and(|at| at <= now) {
            let _ = counted(&mut allocations, || self.pc.handle_timeout(now));
        }
        while let Some(event) = counted(&mut allocations, || self.pc.poll_event()) {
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
        while let Some(read) = counted(&mut allocations, || self.pc.poll_read()) {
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
        while let Some(datagram) = counted(&mut allocations, || self.pc.poll_write()) {
            written.push(datagram);
        }
        self.allocations += allocations;
    }

    /// Takes the datagrams the other end wrote, as a socket would hand them over.
    fn deliver(&mut self, written: &mut Vec<TaggedBytesMut>, now: Instant) {
        for datagram in written.drain(..) {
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
    written: Vec<TaggedBytesMut>,
}

impl Pair {
    fn new(media_floor: Option<f64>) -> Self {
        let now = Instant::now();
        Self {
            a: End::new("127.0.0.1:50010", RTCDtlsRole::Server, media_floor, now),
            b: End::new("127.0.0.1:50011", RTCDtlsRole::Client, media_floor, now),
            now,
            written: Vec::with_capacity(64),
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
        self.a.turn(self.now, &mut self.written);
        self.b.deliver(&mut self.written, self.now);
        self.b.turn(self.now, &mut self.written);
        self.a.deliver(&mut self.written, self.now);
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
            .create_data_channel("alloc-budget", None)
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

    /// Counting restarts here.
    fn reset_counts(&mut self) {
        self.a.allocations = 0;
        self.b.allocations = 0;
    }
}

fn payload(size: usize) -> Bytes {
    (0..size).map(|i| (i as u8).wrapping_mul(31)).collect()
}

/// The figures of one scenario: allocations per unit at each end and both.
struct Figures {
    sender: f64,
    receiver: f64,
}

impl Figures {
    fn of(pair: &Pair, units: usize) -> Self {
        Self {
            sender: pair.a.allocations as f64 / units as f64,
            receiver: pair.b.allocations as f64 / units as f64,
        }
    }

    fn both(&self) -> f64 {
        self.sender + self.receiver
    }

    fn print(&self, scenario: &str, unit: &str) {
        eprintln!(
            "alloc_budget: {scenario}: {:.2} allocations per {unit} at the sender, {:.2} at the \
             receiver, {:.2} both ends",
            self.sender,
            self.receiver,
            self.both()
        );
    }

    fn assert_within(&self, scenario: &str, sender: f64, receiver: f64, both: f64) {
        assert!(
            self.sender <= sender,
            "{scenario}: {:.2} allocations per unit at the sender, budget {sender}",
            self.sender
        );
        assert!(
            self.receiver <= receiver,
            "{scenario}: {:.2} allocations per unit at the receiver, budget {receiver}",
            self.receiver
        );
        assert!(
            self.both() <= both,
            "{scenario}: {:.2} allocations per unit both ends, budget {both}",
            self.both()
        );
    }
}

#[test]
fn media_packet_allocations_stay_within_budget() {
    let (mut pair, transceiver, ssrc, payload_type) = Pair::with_video();
    let payload = payload(1200);
    let mut sequence_number: u16 = 0;
    let mut write = |pair: &mut Pair| {
        sequence_number = sequence_number.wrapping_add(1);
        pair.now += MEDIA_INTERVAL;
        let now = pair.now;
        // The packet the application writes is made outside the count; the payload is shared.
        let packet = rtci::rtp::Packet {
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
        };
        let End {
            pc, allocations, ..
        } = &mut pair.a;
        counted(allocations, || {
            let sender = pc
                .rtp_transceiver(transceiver)
                .and_then(|t| t.sender())
                .expect("a sender");
            let mut sender = pc.rtp_sender(sender).expect("a sender");
            let _ = sender.write_rtp(now, packet);
        });
        pair.round();
    };
    for _ in 0..WARM_UP {
        write(&mut pair);
    }
    assert!(pair.b.packets > 0, "media reaches the receiver");
    pair.reset_counts();
    let received = pair.b.packets;
    for _ in 0..MEASURED {
        write(&mut pair);
    }
    let delivered = pair.b.packets - received;
    assert!(
        delivered as usize >= MEASURED * 99 / 100,
        "the measured packets reach the receiver ({delivered} of {MEASURED})"
    );
    let figures = Figures::of(&pair, MEASURED);
    figures.print("media-1200", "packet");
    figures.assert_within(
        "media-1200",
        MEDIA_SENDER_BUDGET,
        MEDIA_RECEIVER_BUDGET,
        MEDIA_BOTH_BUDGET,
    );
}

#[test]
fn data_channel_message_allocations_stay_within_budget() {
    let (mut pair, id) = Pair::with_data_channel();
    let message = payload(1024);
    let send = |pair: &mut Pair| {
        let before = pair.b.messages;
        let now = pair.now;
        // The application's buffer, made outside the count.
        let data = BytesMut::from(&message[..]);
        let End {
            pc, allocations, ..
        } = &mut pair.a;
        counted(allocations, || {
            if let Some(mut dc) = pc.data_channel(id) {
                let _ = dc.send(now, data);
            }
        });
        for _ in 0..MAX_TURNS {
            pair.now += DC_TURN;
            pair.round();
            if pair.b.messages > before && pair.a.inbox.is_empty() && pair.b.inbox.is_empty() {
                break;
            }
        }
    };
    for _ in 0..WARM_UP {
        send(&mut pair);
    }
    pair.reset_counts();
    let received = pair.b.messages;
    for _ in 0..MEASURED {
        send(&mut pair);
    }
    assert_eq!(
        pair.b.messages - received,
        MEASURED as u64,
        "every measured message arrives"
    );
    let figures = Figures::of(&pair, MEASURED);
    figures.print("dc-1024", "message");
    figures.assert_within(
        "dc-1024",
        DC_SENDER_BUDGET,
        DC_RECEIVER_BUDGET,
        DC_BOTH_BUDGET,
    );
}

/// The counter counts: a known allocation inside, nothing outside.
#[test]
fn the_counter_counts_only_while_armed() {
    let mut inside = 0;
    counted(&mut inside, || drop(black_box(vec![0u8; 64])));
    assert_eq!(inside, 1, "one allocation inside the count");
    let mut empty = 0;
    let outside = black_box(vec![0u8; 64]);
    counted(&mut empty, || black_box(&outside).len());
    assert_eq!(empty, 0, "nothing allocated inside, nothing counted");
}
