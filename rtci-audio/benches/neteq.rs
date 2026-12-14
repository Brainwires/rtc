use std::f32::consts::TAU;
use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use rtci_audio::neteq::{
    COMFORT_NOISE_PT, DelayManagerConfig, NetEq, NetEqConfig, NetEqPacket, Pcm16Decoder,
    PlayoutDecision,
};
use rtci_audio::{FRAME_10MS, FRAME_20MS, SAMPLE_RATE};

fn speech_samples(start_sample: usize, count: usize) -> Vec<f32> {
    let sr = SAMPLE_RATE as f32;
    (0..count)
        .map(|i| {
            let t = (start_sample + i) as f32 / sr;
            let f0 = 140.0 + 15.0 * (TAU * 2.0 * t).sin();
            0.35 * (TAU * f0 * t).sin()
                + 0.25 * (TAU * 520.0 * t).sin()
                + 0.15 * (TAU * 1550.0 * t).sin()
        })
        .collect()
}

fn make_pcm_packet(seq: u16, ts: u32, start_sample: usize) -> NetEqPacket {
    let samples = speech_samples(start_sample, FRAME_20MS);
    NetEqPacket {
        sequence_number: seq,
        timestamp: ts,
        payload_type: 111,
        marker: false,
        payload: Pcm16Decoder::encode_f32(&samples),
    }
}

fn make_neteq(min_delay_ms: u64, max_delay_ms: u64) -> NetEq<Pcm16Decoder> {
    let cfg = NetEqConfig {
        delay: DelayManagerConfig {
            min_delay: Duration::from_millis(min_delay_ms),
            max_delay: Duration::from_millis(max_delay_ms),
            ..DelayManagerConfig::default()
        },
        ..NetEqConfig::default()
    };
    NetEq::new(Pcm16Decoder::mono_48khz(), cfg)
}

fn bench_neteq(c: &mut Criterion) {
    let mut g = c.benchmark_group("AUDIO");
    let mut out = vec![0.0f32; FRAME_10MS];

    // 1. Normal 10ms playout tick
    g.bench_function("NetEq/Normal", |b| {
        let mut neteq = make_neteq(20, 400);
        let mut seq = 0u16;
        let mut ts = 0u32;
        let mut now = Duration::ZERO;
        // Prime steady-state buffer (2 packets = 40ms).
        for _ in 0..2 {
            neteq.push_packet(now, make_pcm_packet(seq, ts, ts as usize));
            seq = seq.wrapping_add(1);
            ts = ts.wrapping_add(FRAME_20MS as u32);
        }
        let mut half = 0u8;
        b.iter(|| {
            if half == 0 {
                neteq.push_packet(now, make_pcm_packet(seq, ts, ts as usize));
                seq = seq.wrapping_add(1);
                ts = ts.wrapping_add(FRAME_20MS as u32);
            }
            half ^= 1;
            let d = neteq.get_audio(now, &mut out);
            now += Duration::from_millis(10);
            black_box((d, out[0]));
        });
    });

    // 2. Accelerate (WSOLA time-compression when buffer is deep)
    g.bench_function("NetEq/Accelerate", |b| {
        let mut out_local = vec![0.0f32; FRAME_10MS];
        b.iter_batched(
            || {
                let mut neteq = make_neteq(20, 400);
                // Seed a deep 180 ms backlog (9 packets) so the next decode triggers Accelerate.
                for i in 0..9u32 {
                    let pkt =
                        make_pcm_packet(i as u16, i * FRAME_20MS as u32, (i as usize) * FRAME_20MS);
                    neteq.push_packet(Duration::from_millis(u64::from(i) * 5), pkt);
                }
                let mut setup_out = vec![0.0f32; FRAME_10MS];
                // Consume initial frame so stream_started=true and next pull triggers Accelerate.
                let _ = neteq.get_audio(Duration::from_millis(50), &mut setup_out);
                let _ = neteq.get_audio(Duration::from_millis(60), &mut setup_out);
                neteq
            },
            |mut neteq| {
                let d = neteq.get_audio(Duration::from_millis(70), &mut out_local);
                black_box((d, out_local[0]));
            },
            BatchSize::SmallInput,
        );
    });

    // 3. PreemptiveExpand (WSOLA time-expansion when buffer is below target)
    g.bench_function("NetEq/PreemptiveExpand", |b| {
        let mut out_local = vec![0.0f32; FRAME_10MS];
        b.iter_batched(
            || {
                let mut neteq = make_neteq(120, 400);
                // Push 2 packets with a high minimum delay target so NetEQ stretches speech.
                let p0 = make_pcm_packet(0, 0, 0);
                let p1 = make_pcm_packet(1, FRAME_20MS as u32, FRAME_20MS);
                neteq.push_packet(Duration::ZERO, p0);
                neteq.push_packet(Duration::from_millis(20), p1);
                let mut setup_out = vec![0.0f32; FRAME_10MS];
                let _ = neteq.get_audio(Duration::from_millis(130), &mut setup_out);
                let _ = neteq.get_audio(Duration::from_millis(140), &mut setup_out);
                neteq
            },
            |mut neteq| {
                let d = neteq.get_audio(Duration::from_millis(150), &mut out_local);
                black_box((d, out_local[0]));
            },
            BatchSize::SmallInput,
        );
    });

    // 4. Expand (PLC synthesis on missing packets)
    g.bench_function("NetEq/Expand", |b| {
        let mut neteq = make_neteq(20, 400);
        for i in 0..3u32 {
            neteq.push_packet(
                Duration::from_millis(u64::from(i) * 20),
                make_pcm_packet(i as u16, i * FRAME_20MS as u32, (i as usize) * FRAME_20MS),
            );
        }
        // Drain decoded packets so subsequent pulls execute PLC Expand.
        let mut now = Duration::from_millis(60);
        for _ in 0..6 {
            let _ = neteq.get_audio(now, &mut out);
            now += Duration::from_millis(10);
        }
        b.iter(|| {
            let d = neteq.get_audio(now, &mut out);
            now += Duration::from_millis(10);
            debug_assert_eq!(d, PlayoutDecision::Expand);
            black_box((d, out[0]));
        });
    });

    // 5. CNG (RFC 3389 comfort noise generation)
    g.bench_function("NetEq/CNG", |b| {
        let mut neteq = make_neteq(20, 400);
        neteq.push_packet(Duration::ZERO, make_pcm_packet(0, 0, 0));
        let _ = neteq.get_audio(Duration::from_millis(20), &mut out);
        let _ = neteq.get_audio(Duration::from_millis(30), &mut out);
        neteq.push_packet(
            Duration::from_millis(40),
            NetEqPacket {
                sequence_number: 1,
                timestamp: FRAME_20MS as u32,
                payload_type: COMFORT_NOISE_PT,
                marker: false,
                payload: vec![55, 180],
            },
        );
        let mut now = Duration::from_millis(40);
        b.iter(|| {
            let d = neteq.get_audio(now, &mut out);
            now += Duration::from_millis(10);
            debug_assert_eq!(d, PlayoutDecision::Cng);
            black_box((d, out[0]));
        });
    });

    g.finish();
}

criterion_group!(benches, bench_neteq);
criterion_main!(benches);
