//! `rtci-sfu` Room Router, Simulcast/SVC, and Memory Footprint Benchmark.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_bench_ecosystem::{BenchArgs, SummaryStats, emit_outputs};
use rtci_sfu::bwe::TrackPriority;
use rtci_sfu::layers::{
    Decision, Layer, LayerPolicy, SubscriberLayers, SvcLayer, SvcLayerRouter, SvcTarget,
};
use rtci_sfu::rewrite::{CodecRewriter, StreamRewriter};
use rtci_sfu::room::{PublishedTrack, Room, RoomConfig};
use rtci_sfu::vp9::Vp9Ids;
use serde::Serialize;

struct CountingAlloc;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while maintaining an atomic live-bytes count.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwards exact `layout` to `System::alloc`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        // SAFETY: Caller passes the pointer and layout returned by `alloc`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forwards exact `ptr`, `layout`, and `new_size` to `System::realloc`.
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            let delta = new_size as isize - layout.size() as isize;
            LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
        }
        out
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn live_heap_bytes() -> isize {
    LIVE_BYTES.load(Ordering::Relaxed)
}

#[derive(Debug, Serialize)]
struct RoomRoutingRow {
    subscribers: usize,
    input_packets: usize,
    forwarded_packets: usize,
    ns_per_input_pkt: f64,
    ns_per_forwarded_pkt: f64,
    forwarded_pps_per_core: f64,
}

#[derive(Debug, Serialize)]
struct RidSwitchResult {
    iterations: usize,
    switch_ns: SummaryStats,
}

#[derive(Debug, Serialize)]
struct SvcFilterResult {
    iterations: usize,
    ns_per_pkt: f64,
    million_packets_per_s: f64,
    forwarded_pct: f64,
}

#[derive(Debug, Serialize)]
struct FootprintResult {
    rooms_measured: usize,
    bytes_per_room: f64,
    participants_measured: usize,
    bytes_per_participant: f64,
}

#[derive(Debug, Serialize)]
struct SfuReport {
    suite: &'static str,
    room_routing: Vec<RoomRoutingRow>,
    simulcast_rid_switch: RidSwitchResult,
    vp9_l3t3_svc_filter: SvcFilterResult,
    memory_footprint: FootprintResult,
}

fn make_rtp_packet(seq: u16, ts: u32, payload_len: usize) -> rtp::Packet {
    rtp::Packet {
        header: rtp::header::Header {
            version: 2,
            payload_type: 96,
            sequence_number: seq,
            timestamp: ts,
            ssrc: 0x1122_3344,
            marker: false,
            ..Default::default()
        },
        payload: Bytes::from(vec![0xABu8; payload_len]),
    }
}

fn build_room(subscribers: usize, now: Instant) -> Room {
    let mut room = Room::new("bench-room", RoomConfig::default());
    room.publish_track(PublishedTrack {
        track_id: "video-0".to_owned(),
        publisher_id: "pub-0".to_owned(),
        kind: RtpCodecKind::Video,
        clock_rate: 90_000,
        codec_rewriter: CodecRewriter::None,
        muted: false,
    });
    room.set_track_layers(
        "video-0",
        vec![
            Layer {
                rid: "q".to_owned(),
                bitrate_bps: 150_000.0,
            },
            Layer {
                rid: "h".to_owned(),
                bitrate_bps: 500_000.0,
            },
            Layer {
                rid: "f".to_owned(),
                bitrate_bps: 1_500_000.0,
            },
        ],
    );
    for i in 0..subscribers {
        let sub_id = format!("sub-{i}");
        room.join(sub_id.clone());
        room.subscribe(&sub_id, "video-0", TrackPriority::Normal);
        room.set_subscription_layer(&sub_id, "video-0", Some("f".to_owned()));
    }
    let kf = make_rtp_packet(0, 0, 1_200);
    let _ = room.ingest_rtp(now, "video-0", "f", true, &kf);
    room
}

fn bench_room_routing(quick: bool) -> Vec<RoomRoutingRow> {
    let t0 = Instant::now();
    let cases = [
        (10usize, if quick { 4_000usize } else { 20_000usize }),
        (100, if quick { 1_000 } else { 5_000 }),
        (1_000, if quick { 200 } else { 1_000 }),
    ];

    let mut rows = Vec::new();
    for (subs, iters) in cases {
        let mut room = build_room(subs, t0);
        let mut now = t0;
        let packets: Vec<rtp::Packet> = (1..=iters)
            .map(|i| make_rtp_packet(i as u16, (i as u32).wrapping_mul(3_000), 1_200))
            .collect();

        let mut forwarded_total = 0usize;
        let start = Instant::now();
        for pkt in &packets {
            now += Duration::from_millis(33);
            let (fwd, _plis) = room.ingest_rtp(now, "video-0", "f", false, black_box(pkt));
            forwarded_total += fwd.len();
            black_box(fwd.len());
        }
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64();
        rows.push(RoomRoutingRow {
            subscribers: subs,
            input_packets: iters,
            forwarded_packets: forwarded_total,
            ns_per_input_pkt: secs * 1e9 / iters as f64,
            ns_per_forwarded_pkt: secs * 1e9 / forwarded_total.max(1) as f64,
            forwarded_pps_per_core: forwarded_total as f64 / secs,
        });
    }
    rows
}

fn bench_rid_switch(quick: bool) -> RidSwitchResult {
    let iters = if quick { 5_000 } else { 30_000 };
    let layers = vec![
        Layer {
            rid: "q".to_owned(),
            bitrate_bps: 150_000.0,
        },
        Layer {
            rid: "h".to_owned(),
            bitrate_bps: 500_000.0,
        },
        Layer {
            rid: "f".to_owned(),
            bitrate_bps: 1_500_000.0,
        },
    ];
    let policy = LayerPolicy::default();
    let mut sub_layers = SubscriberLayers::default();
    let mut rewriter = StreamRewriter::with_codec(90_000, CodecRewriter::None);
    let mut now = Instant::now();
    let base_pkt = make_rtp_packet(1, 3_000, 1_200);

    // Measure in batches of 10 switches per sample to avoid coarse timer quantization on small ns.
    let batch = 10usize;
    let num_samples = iters / batch;
    let mut samples_ns = Vec::with_capacity(num_samples);
    let mut seq = 1u16;
    let mut toggle = false;

    for _ in 0..num_samples {
        let t0 = Instant::now();
        for _ in 0..batch {
            toggle = !toggle;
            let rid = if toggle { "q" } else { "f" };
            sub_layers.set_manual(Some(rid.to_owned()));
            sub_layers.update(now, &layers, Some(2_000_000.0), &policy);
            let dec = sub_layers.on_packet(rid, true);
            let mut pkt = base_pkt.clone();
            pkt.header.sequence_number = seq;
            pkt.header.timestamp = u32::from(seq).wrapping_mul(3_000);
            pkt.header.ssrc = if toggle { 0x1001 } else { 0x1002 };
            rewriter.switch(now, &mut pkt);
            seq = seq.wrapping_add(1);
            now += Duration::from_millis(33);
            black_box((dec, pkt.header.sequence_number));
        }
        samples_ns.push(t0.elapsed().as_secs_f64() * 1e9 / batch as f64);
    }

    RidSwitchResult {
        iterations: num_samples * batch,
        switch_ns: SummaryStats::from_values(samples_ns),
    }
}

fn bench_vp9_svc_filter(quick: bool) -> SvcFilterResult {
    let iters = if quick { 500_000 } else { 3_000_000 };
    let t0 = Instant::now();
    let svc_layers = [
        SvcLayer {
            target: SvcTarget {
                spatial: 0,
                temporal: 0,
            },
            bitrate_bps: 150_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 1,
                temporal: 1,
            },
            bitrate_bps: 600_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 2,
                temporal: 2,
            },
            bitrate_bps: 2_000_000.0,
        },
    ];
    let policy = LayerPolicy::default();
    let mut router = SvcLayerRouter::new();
    router.set_manual(Some(SvcTarget {
        spatial: 1,
        temporal: 1,
    }));
    router.update(t0, &svc_layers, Some(1_000_000.0), &policy);

    let mut packets: Vec<Vec<u8>> = Vec::with_capacity(9);
    for s in 0..3u8 {
        for t in 0..3u8 {
            let mut buf = vec![0u8; 64];
            buf[0] = if s == 0 && t == 0 { 0xAC } else { 0xEC };
            buf[1] = 0x80 | 0x12;
            buf[2] = 0x34;
            buf[3] = (t << 5) | 0x10 | (s << 1);
            buf[4] = 42;
            packets.push(buf);
        }
    }

    let len = packets.len();
    let mut forwarded = 0usize;
    let mut pic_id = 0u16;
    let mut tl0 = 0u8;
    let start = Instant::now();
    for i in 0..iters {
        let buf = &mut packets[i % len];
        let ids = Vp9Ids::read(black_box(buf)).expect("valid vp9 descriptor");
        let (sid, tid) = ids.layer_indices.unwrap_or((0, 0));
        let dec = router.on_packet(sid, tid, ids.is_keyframe_start(), ids.switching_up_point);
        if dec != Decision::Drop {
            forwarded += 1;
            pic_id = pic_id.wrapping_add(1) & 0x7FFF;
            if tid == 0 {
                tl0 = tl0.wrapping_add(1);
            }
            ids.write(buf, pic_id, tl0);
        }
    }
    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64();
    black_box((forwarded, pic_id, tl0));

    SvcFilterResult {
        iterations: iters,
        ns_per_pkt: secs * 1e9 / iters as f64,
        million_packets_per_s: (iters as f64 / secs) / 1e6,
        forwarded_pct: (forwarded as f64 / iters as f64) * 100.0,
    }
}

fn bench_memory_footprint() -> FootprintResult {
    let rooms_n = 100usize;
    let before_rooms = live_heap_bytes();
    let mut rooms: Vec<Room> = Vec::with_capacity(rooms_n);
    for i in 0..rooms_n {
        let mut r = Room::new(format!("room-{i}"), RoomConfig::default());
        r.publish_track(PublishedTrack {
            track_id: "video-0".to_owned(),
            publisher_id: "pub-0".to_owned(),
            kind: RtpCodecKind::Video,
            clock_rate: 90_000,
            codec_rewriter: CodecRewriter::Vp9,
            muted: false,
        });
        let _ = r.drain_events();
        rooms.push(r);
    }
    let after_rooms = live_heap_bytes();
    let bytes_per_room = ((after_rooms - before_rooms).max(0) as f64) / rooms_n as f64;
    black_box(&rooms);
    drop(rooms);

    let participants_n = 1_000usize;
    let mut room = Room::new("footprint-room", RoomConfig::default());
    room.publish_track(PublishedTrack {
        track_id: "video-0".to_owned(),
        publisher_id: "pub-0".to_owned(),
        kind: RtpCodecKind::Video,
        clock_rate: 90_000,
        codec_rewriter: CodecRewriter::Vp9,
        muted: false,
    });
    let _ = room.drain_events();

    let before_parts = live_heap_bytes();
    for i in 0..participants_n {
        let id = format!("participant-{i}");
        room.join(id.clone());
        room.subscribe(&id, "video-0", TrackPriority::Normal);
    }
    let _ = room.drain_events();
    let after_parts = live_heap_bytes();
    let bytes_per_participant =
        ((after_parts - before_parts).max(0) as f64) / participants_n as f64;
    black_box(&room);

    FootprintResult {
        rooms_measured: rooms_n,
        bytes_per_room,
        participants_measured: participants_n,
        bytes_per_participant,
    }
}

fn render_markdown(report: &SfuReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### `rtci-sfu` Room Router & Simulcast/SVC Performance\n"
    );
    let _ = writeln!(md, "#### Room Packet Routing (1,200 B RTP)\n");
    let _ = writeln!(
        md,
        "| Fan-out | Forwarded pps / core | ns / forwarded pkt | µs / input pkt |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|");
    for r in &report.room_routing {
        let _ = writeln!(
            md,
            "| 1 → {} | {:.0} | {:.1} | {:.2} |",
            r.subscribers,
            r.forwarded_pps_per_core,
            r.ns_per_forwarded_pkt,
            r.ns_per_input_pkt / 1_000.0
        );
    }

    let _ = writeln!(
        md,
        "\n#### Simulcast RID Switch, VP9 L3T3 SVC & Memory Footprint\n"
    );
    let _ = writeln!(md, "| Metric | Value |");
    let _ = writeln!(md, "|---|---:|");
    let _ = writeln!(
        md,
        "| Simulcast RID switch latency (p50 / p99) | {:.0} ns / {:.0} ns |",
        report.simulcast_rid_switch.switch_ns.p50, report.simulcast_rid_switch.switch_ns.p99
    );
    let _ = writeln!(
        md,
        "| VP9 L3T3 SVC filter + rewrite throughput | {:.2} M pkt/s ({:.1} ns/pkt) |",
        report.vp9_l3t3_svc_filter.million_packets_per_s, report.vp9_l3t3_svc_filter.ns_per_pkt
    );
    let _ = writeln!(
        md,
        "| Live heap per SFU room (1 published track) | {:.0} B ({:.2} KiB) |",
        report.memory_footprint.bytes_per_room,
        report.memory_footprint.bytes_per_room / 1024.0
    );
    let _ = writeln!(
        md,
        "| Live heap per subscribed participant | {:.0} B ({:.2} KiB) |",
        report.memory_footprint.bytes_per_participant,
        report.memory_footprint.bytes_per_participant / 1024.0
    );
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let room_routing = bench_room_routing(args.quick);
    let simulcast_rid_switch = bench_rid_switch(args.quick);
    let vp9_l3t3_svc_filter = bench_vp9_svc_filter(args.quick);
    let memory_footprint = bench_memory_footprint();

    let report = SfuReport {
        suite: "sfu",
        room_routing,
        simulcast_rid_switch,
        vp9_l3t3_svc_filter,
        memory_footprint,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
