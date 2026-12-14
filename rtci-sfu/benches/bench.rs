use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_sfu::bwe::TrackPriority;
use rtci_sfu::layers::{Layer, LayerPolicy, SubscriberLayers, SvcLayer, SvcLayerRouter, SvcTarget};
use rtci_sfu::rewrite::{CodecRewriter, StreamRewriter};
use rtci_sfu::room::{PublishedTrack, Room, RoomConfig};
use rtci_sfu::vp9::Vp9Ids;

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

fn route_step(room: &mut Room, seq: &mut u16, ts: &mut u32, now: &mut Instant) -> usize {
    let pkt = make_rtp_packet(*seq, *ts, 1_200);
    *seq = seq.wrapping_add(1);
    *ts = ts.wrapping_add(3_000);
    *now += Duration::from_millis(33);
    let (fwd, _plis) = room.ingest_rtp(*now, "video-0", "f", false, black_box(&pkt));
    fwd.len()
}

fn bench_sfu(c: &mut Criterion) {
    let mut g = c.benchmark_group("SFU");
    let t0 = Instant::now();

    for subs in [10usize, 100usize, 1_000usize] {
        let mut room = build_room(subs, t0);
        let mut seq = 1u16;
        let mut ts = 3_000u32;
        let mut now = t0;
        g.throughput(Throughput::Elements(subs as u64));
        g.bench_function(format!("Room/Route/1to{subs}"), |b| {
            b.iter(|| {
                black_box(route_step(&mut room, &mut seq, &mut ts, &mut now));
            });
        });
    }

    // Simulcast RID switch latency (layer update + keyframe switch + stream rewrite)
    g.throughput(Throughput::Elements(1));
    g.bench_function("Simulcast/RidSwitch", |b| {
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
        let mut now = t0;
        let mut seq = 1u16;
        let mut toggle = false;
        b.iter(|| {
            toggle = !toggle;
            let rid = if toggle { "q" } else { "f" };
            sub_layers.set_manual(Some(rid.to_owned()));
            sub_layers.update(now, &layers, Some(2_000_000.0), &policy);
            let decision = sub_layers.on_packet(rid, true);
            let mut pkt = make_rtp_packet(seq, u32::from(seq) * 3_000, 1_200);
            pkt.header.ssrc = if toggle { 0x1001 } else { 0x1002 };
            rewriter.switch(now, &mut pkt);
            seq = seq.wrapping_add(1);
            now += Duration::from_millis(33);
            black_box((decision, pkt.header.sequence_number));
        });
    });

    // VP9 L3T3 SVC spatial/temporal layer filter + descriptor rewrite throughput
    g.throughput(Throughput::Elements(1));
    g.bench_function("SVC/Vp9L3T3Filter", |b| {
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
        let mut idx = 0usize;
        let mut pic_id = 0u16;
        let mut tl0 = 0u8;
        let len = packets.len();
        b.iter(|| {
            let cur = idx;
            idx = (idx + 1) % len;
            let buf = &mut packets[cur];
            let ids = Vp9Ids::read(black_box(buf)).expect("valid vp9 descriptor");
            let (sid, tid) = ids.layer_indices.unwrap_or((0, 0));
            let dec = router.on_packet(sid, tid, ids.is_keyframe_start(), ids.switching_up_point);
            if dec != rtci_sfu::layers::Decision::Drop {
                pic_id = pic_id.wrapping_add(1) & 0x7FFF;
                if tid == 0 {
                    tl0 = tl0.wrapping_add(1);
                }
                ids.write(buf, pic_id, tl0);
            }
            black_box((dec, pic_id));
        });
    });

    g.finish();
}

criterion_group!(benches, bench_sfu);
criterion_main!(benches);
