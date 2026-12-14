use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use rtci_video::frame::VideoPacket;
use rtci_video::{Codec, DecodeOutcome, ReceiveConfig, ReceivePipeline};

const PACKETS_PER_FRAME: u16 = 8;
const FRAME_INTERVAL: Duration = Duration::from_millis(33);

fn make_h264_frame(base_seq: u16, ts: u32, arrival: Instant, keyframe: bool) -> Vec<VideoPacket> {
    let nal_type: u8 = if keyframe { 5 } else { 1 };
    let mut out = Vec::with_capacity(usize::from(PACKETS_PER_FRAME));
    for i in 0..PACKETS_PER_FRAME {
        let is_first = i == 0;
        let is_last = i + 1 == PACKETS_PER_FRAME;
        let mut payload = vec![0xAAu8; 1_150];
        payload[0] = (3 << 5) | 28;
        payload[1] =
            (if is_first { 0x80 } else { 0 }) | (if is_last { 0x40 } else { 0 }) | nal_type;
        out.push(VideoPacket {
            arrival,
            sequence_number: base_seq.wrapping_add(i),
            timestamp: ts,
            marker: is_last,
            payload_type: 96,
            ssrc: 0x1001,
            payload: Bytes::from(payload),
            dependency_descriptor: None,
            playout_delay_ms: None,
            retransmitted: false,
        });
    }
    out
}

fn make_vp8_frame(
    base_seq: u16,
    pic_id: u16,
    ts: u32,
    arrival: Instant,
    keyframe: bool,
) -> Vec<VideoPacket> {
    let mut out = Vec::with_capacity(usize::from(PACKETS_PER_FRAME));
    for i in 0..PACKETS_PER_FRAME {
        let is_first = i == 0;
        let is_last = i + 1 == PACKETS_PER_FRAME;
        let mut payload = vec![0x55u8; 1_150];
        payload[0] = 0x80 | if is_first { 0x10 } else { 0x00 };
        payload[1] = 0x80;
        payload[2] = 0x80 | ((pic_id >> 8) as u8 & 0x7F);
        payload[3] = pic_id as u8;
        if is_first {
            payload[4] = if keyframe { 0x10 } else { 0x11 };
            payload[5] = 0x00;
            payload[6] = 0x00;
            if keyframe {
                payload[7] = 0x9D;
                payload[8] = 0x01;
                payload[9] = 0x2A;
                payload[10] = (1280u16 & 0xFF) as u8;
                payload[11] = ((1280u16 >> 8) & 0x3F) as u8;
                payload[12] = (720u16 & 0xFF) as u8;
                payload[13] = ((720u16 >> 8) & 0x3F) as u8;
            }
        }
        out.push(VideoPacket {
            arrival,
            sequence_number: base_seq.wrapping_add(i),
            timestamp: ts,
            marker: is_last,
            payload_type: 97,
            ssrc: 0x1002,
            payload: Bytes::from(payload),
            dependency_descriptor: None,
            playout_delay_ms: None,
            retransmitted: false,
        });
    }
    out
}

fn make_av1_frame(base_seq: u16, ts: u32, arrival: Instant, keyframe: bool) -> Vec<VideoPacket> {
    let mut out = Vec::with_capacity(usize::from(PACKETS_PER_FRAME));
    for i in 0..PACKETS_PER_FRAME {
        let is_first = i == 0;
        let is_last = i + 1 == PACKETS_PER_FRAME;
        let mut payload = vec![0x33u8; 1_150];
        let z = if is_first { 0x00 } else { 0x80 };
        let y = if is_last { 0x00 } else { 0x40 };
        let w = 0x10;
        let n = if is_first && keyframe { 0x08 } else { 0x00 };
        payload[0] = z | y | w | n;
        if is_first {
            payload[1] = 0x30;
        }
        out.push(VideoPacket {
            arrival,
            sequence_number: base_seq.wrapping_add(i),
            timestamp: ts,
            marker: is_last,
            payload_type: 98,
            ssrc: 0x1003,
            payload: Bytes::from(payload),
            dependency_descriptor: None,
            playout_delay_ms: None,
            retransmitted: false,
        });
    }
    out
}

struct PipelineHarness {
    codec: Codec,
    pipe: ReceivePipeline,
    seq: u16,
    frame_no: u32,
    now: Instant,
}

impl PipelineHarness {
    fn new(codec: Codec) -> Self {
        let t0 = Instant::now();
        let mut pipe = ReceivePipeline::new(codec, t0, ReceiveConfig::default());
        let init_pkts = match codec {
            Codec::H264 => make_h264_frame(0, 0, t0, true),
            Codec::Vp8 => make_vp8_frame(0, 0, 0, t0, true),
            Codec::Av1 => make_av1_frame(0, 0, t0, true),
            _ => unreachable!(),
        };
        for p in init_pkts {
            pipe.insert_packet(p);
        }
        if let Some(req) = pipe.poll_frame(t0) {
            pipe.on_decoded(
                t0,
                req.token,
                DecodeOutcome::Decoded {
                    width: 1280,
                    height: 720,
                    qp: None,
                    decode_time: Duration::from_millis(1),
                    request_key_frame: false,
                },
            );
        }
        Self {
            codec,
            pipe,
            seq: PACKETS_PER_FRAME,
            frame_no: 0,
            now: t0,
        }
    }

    fn step(&mut self) -> usize {
        self.frame_no = self.frame_no.wrapping_add(1);
        self.now += FRAME_INTERVAL;
        let ts = self.frame_no.wrapping_mul(3_000);
        let is_kf = self.frame_no.is_multiple_of(60);
        let pkts = match self.codec {
            Codec::H264 => make_h264_frame(self.seq, ts, self.now, is_kf),
            Codec::Vp8 => make_vp8_frame(
                self.seq,
                (self.frame_no & 0x7FFF) as u16,
                ts,
                self.now,
                is_kf,
            ),
            Codec::Av1 => make_av1_frame(self.seq, ts, self.now, is_kf),
            _ => unreachable!(),
        };
        self.seq = self.seq.wrapping_add(PACKETS_PER_FRAME);
        for p in pkts {
            self.pipe.insert_packet(black_box(p));
        }
        let poll_at = self.now + Duration::from_millis(20);
        self.pipe.handle_timeout(poll_at);
        if let Some(req) = self.pipe.poll_frame(poll_at) {
            let len = req.frame.data().len();
            self.pipe.on_decoded(
                poll_at,
                req.token,
                DecodeOutcome::Decoded {
                    width: 1280,
                    height: 720,
                    qp: None,
                    decode_time: Duration::from_millis(1),
                    request_key_frame: false,
                },
            );
            len
        } else {
            0
        }
    }
}

fn bench_video(c: &mut Criterion) {
    let mut g = c.benchmark_group("VIDEO");
    g.throughput(Throughput::Elements(u64::from(PACKETS_PER_FRAME)));

    let mut h264 = PipelineHarness::new(Codec::H264);
    g.bench_function("ReceivePipeline/H264", |b| {
        b.iter(|| black_box(h264.step()));
    });

    let mut vp8 = PipelineHarness::new(Codec::Vp8);
    g.bench_function("ReceivePipeline/VP8", |b| {
        b.iter(|| black_box(vp8.step()));
    });

    let mut av1 = PipelineHarness::new(Codec::Av1);
    g.bench_function("ReceivePipeline/AV1", |b| {
        b.iter(|| black_box(av1.step()));
    });

    g.finish();
}

criterion_group!(benches, bench_video);
criterion_main!(benches);
