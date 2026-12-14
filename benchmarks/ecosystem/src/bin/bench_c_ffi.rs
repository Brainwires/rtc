//! `rtci-c` C11 FFI per-packet call overhead benchmark vs native Rust `rtci`.
//!
//! Runs two identical in-process sans-I/O peer-connection loopback setups (zero sockets):
//!   1. Native Rust `rtci::peer_connection::RTCPeerConnection`
//!   2. C11 ABI `rtci_c::rtci_pc_*`
//!
//! Measures end-to-end per-message and per-UDP-datagram roundtrip latency (ns) and computes the
//! exact FFI call boundary overhead in ns/packet and %.

use std::ffi::{CStr, CString};
use std::fmt::Write as _;
use std::hint::black_box;
use std::net::SocketAddr;
use std::ptr;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    Registry, register_default_interceptors,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_bench_ecosystem::{BenchArgs, emit_outputs};
use rtci_c::{
    RtciEvent, RtciEventKind, RtciPeerConnection, RtciSdpType, RtciStatus, rtci_config_free,
    rtci_config_new, rtci_event_free_payload, rtci_pc_add_local_host_candidate,
    rtci_pc_create_answer, rtci_pc_create_data_channel, rtci_pc_create_offer, rtci_pc_free,
    rtci_pc_handle_read, rtci_pc_handle_timeout, rtci_pc_new, rtci_pc_poll_event,
    rtci_pc_poll_timeout, rtci_pc_poll_write, rtci_pc_send_data, rtci_pc_set_local_description,
    rtci_pc_set_remote_description,
};
use serde::Serialize;

const PORT_A: u16 = 50_001;
const PORT_B: u16 = 50_002;

#[derive(Debug, Serialize)]
struct FfiCell {
    payload_bytes: usize,
    messages: usize,
    rust_ns_per_msg: f64,
    c_ffi_ns_per_msg: f64,
    overhead_ns_per_msg: f64,
    overhead_pct: f64,
    rust_datagrams_total: usize,
    c_ffi_datagrams_total: usize,
    rust_ns_per_datagram: f64,
    c_ffi_ns_per_datagram: f64,
    overhead_ns_per_datagram: f64,
}

#[derive(Debug, Serialize)]
struct CFfiReport {
    suite: &'static str,
    abi_version: u32,
    cells: Vec<FfiCell>,
}

// ---------------------------------------------------------------------------
// Native Rust in-memory loopback

struct RustEnd {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    open_dc: Option<RTCDataChannelId>,
    connected: bool,
    received: usize,
    datagrams_sent: usize,
}

impl RustEnd {
    fn new(port: u16, now: Instant) -> Self {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs().expect("codecs");
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)
            .expect("interceptors");
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(SettingEngineBuilder::new().build())
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(now)
            .expect("build pc");
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "127.0.0.1".to_owned(),
                port,
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()
        .expect("host candidate");
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json().expect("json"))
            .expect("add local candidate");
        Self {
            pc,
            addr,
            open_dc: None,
            connected: false,
            received: 0,
            datagrams_sent: 0,
        }
    }

    fn drain_events(&mut self) {
        while let Some(ev) = self.pc.poll_event() {
            match ev {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(s) => {
                    if s == RTCPeerConnectionState::Connected {
                        self.connected = true;
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    self.open_dc = Some(id);
                }
                _ => {}
            }
        }
        while let Some(msg) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(_, dc_msg) = msg.message {
                black_box(dc_msg.data.len());
                self.received += 1;
            }
        }
    }
}

fn pump_rust(a: &mut RustEnd, b: &mut RustEnd, now: &mut Instant) -> bool {
    let mut moved = false;
    while let Some(tx) = a.pc.poll_write() {
        a.datagrams_sent += 1;
        moved = true;
        b.pc.handle_read(TaggedBytesMut {
            now: *now,
            transport: TransportContext {
                local_addr: b.addr,
                peer_addr: a.addr,
                ecn: tx.transport.ecn,
                transport_protocol: TransportProtocol::UDP,
            },
            message: tx.message,
        })
        .expect("b handle_read");
    }
    while let Some(tx) = b.pc.poll_write() {
        b.datagrams_sent += 1;
        moved = true;
        a.pc.handle_read(TaggedBytesMut {
            now: *now,
            transport: TransportContext {
                local_addr: a.addr,
                peer_addr: b.addr,
                ecn: tx.transport.ecn,
                transport_protocol: TransportProtocol::UDP,
            },
            message: tx.message,
        })
        .expect("a handle_read");
    }
    a.drain_events();
    b.drain_events();
    moved
}

fn bench_rust_loopback(payload_bytes: usize, messages: usize) -> (f64, usize) {
    let mut now = Instant::now();
    let mut a = RustEnd::new(PORT_A, now);
    let mut b = RustEnd::new(PORT_B, now);

    let dc = a.pc.create_data_channel("bench", None).expect("create dc");
    let dc_id = dc.id();
    let offer = a.pc.create_offer(None).expect("offer");
    a.pc.set_local_description(now, offer.clone())
        .expect("a sld");
    b.pc.set_remote_description(now, offer).expect("b srd");
    let answer = b.pc.create_answer(None).expect("answer");
    b.pc.set_local_description(now, answer.clone())
        .expect("b sld");
    a.pc.set_remote_description(now, answer).expect("a srd");

    for _ in 0..400 {
        if a.connected && b.connected && a.open_dc.is_some() && b.open_dc.is_some() {
            break;
        }
        if !pump_rust(&mut a, &mut b, &mut now) {
            let next = match (a.pc.poll_timeout(), b.pc.poll_timeout()) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            };
            now = next
                .unwrap_or(now + Duration::from_millis(5))
                .max(now + Duration::from_micros(50));
            let _ = a.pc.handle_timeout(now);
            let _ = b.pc.handle_timeout(now);
        }
    }
    assert!(
        a.open_dc.is_some() && b.open_dc.is_some(),
        "rust DC did not open"
    );

    a.datagrams_sent = 0;
    b.datagrams_sent = 0;
    b.received = 0;
    let payload = vec![0x5Au8; payload_bytes];

    let start = Instant::now();
    for i in 0..messages {
        let mut dc = a.pc.data_channel(dc_id).expect("dc handle");
        dc.send(now, BytesMut::from(&payload[..]))
            .expect("rust dc send");
        let target = i + 1;
        for _ in 0..64 {
            now += Duration::from_micros(20);
            let moved = pump_rust(&mut a, &mut b, &mut now);
            if b.received >= target && !moved {
                break;
            }
            if !moved {
                let _ = a.pc.handle_timeout(now);
                let _ = b.pc.handle_timeout(now);
            }
        }
        assert!(b.received >= target, "rust message {i} did not arrive");
    }
    let elapsed_ns = start.elapsed().as_secs_f64() * 1e9;
    let datagrams = a.datagrams_sent + b.datagrams_sent;
    (elapsed_ns / messages as f64, datagrams)
}

// ---------------------------------------------------------------------------
// rtci-c C11 FFI in-memory loopback

fn c_create_sdp(pc: *mut RtciPeerConnection, is_offer: bool) -> CString {
    let mut len = 0usize;
    // SAFETY: `pc` is a valid live handle; probing required length with `buf = NULL`.
    let st = unsafe {
        if is_offer {
            rtci_pc_create_offer(pc, ptr::null_mut(), 0, &mut len)
        } else {
            rtci_pc_create_answer(pc, ptr::null_mut(), 0, &mut len)
        }
    };
    assert_eq!(st, RtciStatus::RtciErrBufferTooSmall);
    let mut buf = vec![0u8; len + 1];
    // SAFETY: `buf` has `len + 1` writable bytes for the NUL-terminated SDP string.
    let st = unsafe {
        if is_offer {
            rtci_pc_create_offer(pc, buf.as_mut_ptr().cast(), buf.len(), &mut len)
        } else {
            rtci_pc_create_answer(pc, buf.as_mut_ptr().cast(), buf.len(), &mut len)
        }
    };
    assert_eq!(st, RtciStatus::RtciOk);
    buf.truncate(len);
    CString::new(buf).expect("valid CString SDP")
}

struct CEnd {
    pc: *mut RtciPeerConnection,
    port: u16,
    connected: bool,
    open_dc: Option<u64>,
    received: usize,
    datagrams_sent: usize,
}

impl CEnd {
    fn drain_events(&mut self) {
        loop {
            let mut ev = std::mem::MaybeUninit::<RtciEvent>::zeroed();
            // SAFETY: `self.pc` is valid; `ev` is writable for `RtciEvent`.
            let st = unsafe { rtci_pc_poll_event(self.pc, ev.as_mut_ptr()) };
            if st == RtciStatus::RtciErrNoEvent {
                break;
            }
            assert_eq!(st, RtciStatus::RtciOk);
            // SAFETY: `rtci_pc_poll_event` returned `RtciOk`, initializing `ev`.
            let mut ev_val = unsafe { ev.assume_init() };
            match ev_val.kind {
                RtciEventKind::RtciEventConnectionState => {
                    if ev_val.connection_state
                        == rtci_c::RtciConnectionState::RtciConnStateConnected
                    {
                        self.connected = true;
                    }
                }
                RtciEventKind::RtciEventDataChannelOpen => {
                    self.open_dc = Some(ev_val.channel_id);
                }
                RtciEventKind::RtciEventDataChannelMessage => {
                    black_box(ev_val.len);
                    self.received += 1;
                }
                _ => {}
            }
            // SAFETY: Releases any heap payload returned by `rtci_pc_poll_event`.
            unsafe { rtci_event_free_payload(&mut ev_val) };
        }
    }
}

fn pump_c(a: &mut CEnd, b: &mut CEnd, now_us: u64, ip_c: &CStr) -> bool {
    let mut moved = false;
    let mut pkt = [0u8; 65_536];
    let mut dst_ip = [0u8; 64];

    loop {
        let mut pkt_len = 0usize;
        let mut dst_port = 0u16;
        // SAFETY: Valid handle and output buffers of declared capacities.
        let st = unsafe {
            rtci_pc_poll_write(
                a.pc,
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut pkt_len,
                dst_ip.as_mut_ptr().cast(),
                dst_ip.len(),
                &mut dst_port,
            )
        };
        if st == RtciStatus::RtciErrNoTransmit {
            break;
        }
        assert_eq!(st, RtciStatus::RtciOk);
        a.datagrams_sent += 1;
        moved = true;
        // SAFETY: Valid handle, packet slice, and NUL-terminated IP strings.
        let st = unsafe {
            rtci_pc_handle_read(
                b.pc,
                now_us,
                pkt.as_ptr(),
                pkt_len,
                ip_c.as_ptr(),
                a.port,
                ip_c.as_ptr(),
                b.port,
            )
        };
        assert_eq!(st, RtciStatus::RtciOk);
    }

    loop {
        let mut pkt_len = 0usize;
        let mut dst_port = 0u16;
        // SAFETY: Valid handle and output buffers of declared capacities.
        let st = unsafe {
            rtci_pc_poll_write(
                b.pc,
                pkt.as_mut_ptr(),
                pkt.len(),
                &mut pkt_len,
                dst_ip.as_mut_ptr().cast(),
                dst_ip.len(),
                &mut dst_port,
            )
        };
        if st == RtciStatus::RtciErrNoTransmit {
            break;
        }
        assert_eq!(st, RtciStatus::RtciOk);
        b.datagrams_sent += 1;
        moved = true;
        // SAFETY: Valid handle, packet slice, and NUL-terminated IP strings.
        let st = unsafe {
            rtci_pc_handle_read(
                a.pc,
                now_us,
                pkt.as_ptr(),
                pkt_len,
                ip_c.as_ptr(),
                b.port,
                ip_c.as_ptr(),
                a.port,
            )
        };
        assert_eq!(st, RtciStatus::RtciOk);
    }

    a.drain_events();
    b.drain_events();
    moved
}

fn bench_c_ffi_loopback(payload_bytes: usize, messages: usize) -> (f64, usize) {
    let ip_c = CString::new("127.0.0.1").unwrap();
    let label_c = CString::new("bench").unwrap();
    let mut now_us = 1_000_000u64;

    let cfg = rtci_config_new();
    // SAFETY: `cfg` was returned by `rtci_config_new`.
    let pc_a = unsafe { rtci_pc_new(cfg, now_us) };
    // SAFETY: `cfg` was returned by `rtci_config_new`.
    let pc_b = unsafe { rtci_pc_new(cfg, now_us) };
    // SAFETY: `cfg` is no longer used after creating both peer connections.
    unsafe { rtci_config_free(cfg) };
    assert!(!pc_a.is_null() && !pc_b.is_null());

    // SAFETY: Valid handles and NUL-terminated IP address.
    unsafe {
        assert_eq!(
            rtci_pc_add_local_host_candidate(pc_a, ip_c.as_ptr(), PORT_A),
            RtciStatus::RtciOk
        );
        assert_eq!(
            rtci_pc_add_local_host_candidate(pc_b, ip_c.as_ptr(), PORT_B),
            RtciStatus::RtciOk
        );
    }

    let mut dc_id = 0u64;
    // SAFETY: Valid handle, NUL-terminated label, writable `dc_id`.
    unsafe {
        assert_eq!(
            rtci_pc_create_data_channel(pc_a, label_c.as_ptr(), true, -1, &mut dc_id),
            RtciStatus::RtciOk
        );
    }

    let offer = c_create_sdp(pc_a, true);
    // SAFETY: Valid handles and NUL-terminated offer SDP.
    unsafe {
        assert_eq!(
            rtci_pc_set_local_description(pc_a, RtciSdpType::RtciSdpOffer, offer.as_ptr()),
            RtciStatus::RtciOk
        );
        assert_eq!(
            rtci_pc_set_remote_description(pc_b, RtciSdpType::RtciSdpOffer, offer.as_ptr()),
            RtciStatus::RtciOk
        );
    }
    let answer = c_create_sdp(pc_b, false);
    // SAFETY: Valid handles and NUL-terminated answer SDP.
    unsafe {
        assert_eq!(
            rtci_pc_set_local_description(pc_b, RtciSdpType::RtciSdpAnswer, answer.as_ptr()),
            RtciStatus::RtciOk
        );
        assert_eq!(
            rtci_pc_set_remote_description(pc_a, RtciSdpType::RtciSdpAnswer, answer.as_ptr()),
            RtciStatus::RtciOk
        );
    }

    let mut a = CEnd {
        pc: pc_a,
        port: PORT_A,
        connected: false,
        open_dc: None,
        received: 0,
        datagrams_sent: 0,
    };
    let mut b = CEnd {
        pc: pc_b,
        port: PORT_B,
        connected: false,
        open_dc: None,
        received: 0,
        datagrams_sent: 0,
    };

    for _ in 0..400 {
        if a.connected && b.connected && a.open_dc.is_some() && b.open_dc.is_some() {
            break;
        }
        if !pump_c(&mut a, &mut b, now_us, &ip_c) {
            let mut ta = u64::MAX;
            let mut tb = u64::MAX;
            // SAFETY: Valid handles and writable timeout pointers.
            unsafe {
                let _ = rtci_pc_poll_timeout(a.pc, &mut ta);
                let _ = rtci_pc_poll_timeout(b.pc, &mut tb);
            }
            let next = ta.min(tb);
            now_us = if next == u64::MAX {
                now_us + 5_000
            } else {
                next.max(now_us + 50)
            };
            // SAFETY: Valid handles.
            unsafe {
                let _ = rtci_pc_handle_timeout(a.pc, now_us);
                let _ = rtci_pc_handle_timeout(b.pc, now_us);
            }
        }
    }
    assert!(
        a.open_dc.is_some() && b.open_dc.is_some(),
        "rtci-c DC did not open"
    );

    a.datagrams_sent = 0;
    b.datagrams_sent = 0;
    b.received = 0;
    let payload = vec![0x5Au8; payload_bytes];

    let start = Instant::now();
    for i in 0..messages {
        // SAFETY: Valid handle and readable payload slice of `payload.len()` bytes.
        let st = unsafe { rtci_pc_send_data(a.pc, dc_id, payload.as_ptr(), payload.len(), false) };
        assert_eq!(st, RtciStatus::RtciOk);
        let target = i + 1;
        for _ in 0..64 {
            now_us += 20;
            let moved = pump_c(&mut a, &mut b, now_us, &ip_c);
            if b.received >= target && !moved {
                break;
            }
            if !moved {
                // SAFETY: Valid handles.
                unsafe {
                    let _ = rtci_pc_handle_timeout(a.pc, now_us);
                    let _ = rtci_pc_handle_timeout(b.pc, now_us);
                }
            }
        }
        assert!(b.received >= target, "rtci-c message {i} did not arrive");
    }
    let elapsed_ns = start.elapsed().as_secs_f64() * 1e9;
    let datagrams = a.datagrams_sent + b.datagrams_sent;

    // SAFETY: Both handles were created by `rtci_pc_new` and are freed once here.
    unsafe {
        rtci_pc_free(a.pc);
        rtci_pc_free(b.pc);
    }

    (elapsed_ns / messages as f64, datagrams)
}

fn render_markdown(report: &CFfiReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### `rtci-c` C11 FFI Per-Packet Call Overhead (ABI v{})\n",
        report.abi_version
    );
    let _ = writeln!(
        md,
        "| Payload (B) | Rust `rtci` (ns/msg) | C11 `rtci-c` (ns/msg) | FFI Delta (ns/msg) | FFI Tax (%) | Rust (ns/dgram) | C11 (ns/dgram) | FFI Delta (ns/dgram) |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|");
    for c in &report.cells {
        let _ = writeln!(
            md,
            "| {} | {:.0} | {:.0} | {:+.0} | {:+.2}% | {:.0} | {:.0} | {:+.0} |",
            c.payload_bytes,
            c.rust_ns_per_msg,
            c.c_ffi_ns_per_msg,
            c.overhead_ns_per_msg,
            c.overhead_pct,
            c.rust_ns_per_datagram,
            c.c_ffi_ns_per_datagram,
            c.overhead_ns_per_datagram,
        );
    }
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let messages = if args.quick { 400 } else { 2_000 };
    let sizes = [160usize, 1_200usize];

    let mut cells = Vec::new();
    for payload_bytes in sizes {
        let (rust_ns_msg, rust_dgrams) = bench_rust_loopback(payload_bytes, messages);
        let (c_ns_msg, c_dgrams) = bench_c_ffi_loopback(payload_bytes, messages);
        let rust_ns_dgram = (rust_ns_msg * messages as f64) / rust_dgrams.max(1) as f64;
        let c_ns_dgram = (c_ns_msg * messages as f64) / c_dgrams.max(1) as f64;
        cells.push(FfiCell {
            payload_bytes,
            messages,
            rust_ns_per_msg: rust_ns_msg,
            c_ffi_ns_per_msg: c_ns_msg,
            overhead_ns_per_msg: c_ns_msg - rust_ns_msg,
            overhead_pct: ((c_ns_msg - rust_ns_msg) / rust_ns_msg.max(1.0)) * 100.0,
            rust_datagrams_total: rust_dgrams,
            c_ffi_datagrams_total: c_dgrams,
            rust_ns_per_datagram: rust_ns_dgram,
            c_ffi_ns_per_datagram: c_ns_dgram,
            overhead_ns_per_datagram: c_ns_dgram - rust_ns_dgram,
        });
    }

    let report = CFfiReport {
        suite: "c_ffi",
        abi_version: rtci_c::rtci_abi_version(),
        cells,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
