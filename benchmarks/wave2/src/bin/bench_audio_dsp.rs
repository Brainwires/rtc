//! Full `rtci-audio` Pure-Rust DSP Pipeline Benchmark (`sonora` AEC3/NS/AGC2 + `opus-rs` +
//! `AudioJitterBuffer` + `NetEq<OpusNetEqDecoder>`).
//!
//! Measures per-stage and full send+recv voice channel latency (`p50/p95/p99` µs vs 20,000 µs
//! frame budget), real-time factor (RTF), CPU % per voice channel, and estimated max concurrent
//! full-DSP voice channels per CPU core.

use std::f32::consts::TAU;
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci_audio::neteq::{NetEq, NetEqConfig, NetEqPacket, OpusNetEqDecoder};
use rtci_audio::opus::{OpusDecoder, OpusEncoder, OpusSendLimits};
use rtci_audio::processing::{ProcessingConfig, new_processor};
use rtci_audio::{AudioJitterBuffer, FRAME_10MS, FRAME_20MS, SAMPLE_RATE};
use rtci_bench_wave2::{BenchArgs, LatencyStats, Rng64, emit_outputs};
use rtci_rtp::Packet as RtpPacket;
use rtci_rtp::header::Header as RtpHeader;
use serde::Serialize;

#[derive(Debug, Serialize)]
struct StageRow {
    stage: String,
    frame_budget_us: u64,
    latency_us: LatencyStats,
    rtf: f64,
    cpu_pct_per_channel: f64,
    max_channels_per_core: u64,
    safe_channels_per_core_80pct: u64,
    extra: String,
}

#[derive(Debug, Serialize)]
struct AudioDspReport {
    suite: &'static str,
    sample_rate_hz: u32,
    aec3_backend: String,
    stages: Vec<StageRow>,
    full_pipeline_0pct_loss: StageRow,
    full_pipeline_5pct_loss: StageRow,
}

fn generate_speech(total_samples: usize, f0_base: f32, seed: u64) -> Vec<f32> {
    let sr = SAMPLE_RATE as f32;
    let mut rng = Rng64::new(seed);
    let mut out = Vec::with_capacity(total_samples);
    let mut phase = 0.0f32;
    for i in 0..total_samples {
        let t = i as f32 / sr;
        let syllable = 0.35 + 0.65 * (0.5 + 0.5 * (TAU * 3.5 * t).sin()).powf(0.75);
        let f0 = f0_base + 18.0 * (TAU * 1.4 * t).sin();
        phase = (phase + TAU * f0 / sr) % TAU;
        let voice = 0.42 * phase.sin()
            + 0.24 * (2.0 * phase).sin()
            + 0.25 * (TAU * (540.0 + 70.0 * (TAU * 0.9 * t).sin()) * t).sin()
            + 0.14 * (TAU * 1650.0 * t).sin();
        let noise = ((rng.next_f64() as f32) - 0.5) * 0.02;
        out.push((0.5 * syllable * voice + noise).clamp(-0.95, 0.95));
    }
    out
}

fn make_row(
    stage: impl Into<String>,
    budget_us: u64,
    samples_us: Vec<f64>,
    extra: String,
) -> StageRow {
    let stats = LatencyStats::from_values(samples_us);
    let rtf = stats.mean / budget_us as f64;
    let cpu_pct = rtf * 100.0;
    let max_ch = if rtf > 1e-9 {
        (1.0 / rtf).floor() as u64
    } else {
        0
    };
    let safe_ch = if rtf > 1e-9 {
        (0.8 / rtf).floor() as u64
    } else {
        0
    };
    StageRow {
        stage: stage.into(),
        frame_budget_us: budget_us,
        latency_us: stats,
        rtf,
        cpu_pct_per_channel: cpu_pct,
        max_channels_per_core: max_ch,
        safe_channels_per_core_80pct: safe_ch,
        extra,
    }
}

fn bench_aec3(
    name: &str,
    cfg: ProcessingConfig,
    frame_ms: u64,
    far_end: &[f32],
    near_end: &[f32],
    iters: usize,
) -> (StageRow, String) {
    let mut proc = new_processor(cfg);
    let backend = proc.name().to_owned();
    proc.set_stream_delay(Duration::from_millis(40));

    let chunks_per_frame = (frame_ms / 10) as usize;
    let stride = FRAME_10MS * chunks_per_frame;
    let total_frames = (far_end.len().min(near_end.len())) / stride;
    let warmup = 50usize;
    let mut cap_buf = vec![0.0f32; FRAME_10MS];
    let mut lats = Vec::with_capacity(iters);

    for i in 0..(warmup + iters) {
        let base = (i % total_frames) * stride;
        let t0 = Instant::now();
        for c in 0..chunks_per_frame {
            let off = base + c * FRAME_10MS;
            let render = &far_end[off..off + FRAME_10MS];
            cap_buf.copy_from_slice(&near_end[off..off + FRAME_10MS]);
            // Mix delayed far-end echo (0.35x) into capture signal.
            for (s, &r) in cap_buf.iter_mut().zip(render.iter()) {
                *s = (*s + 0.35 * r).clamp(-0.98, 0.98);
            }
            proc.process_render(render);
            proc.process_capture(&mut cap_buf);
            black_box(&cap_buf);
        }
        let elapsed_us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= warmup {
            lats.push(elapsed_us);
        }
    }

    let erle = proc
        .reported_erle_db()
        .map_or_else(|| "ERLE n/a".to_owned(), |v| format!("ERLE {v:.1} dB"));
    (make_row(name, frame_ms * 1000, lats, erle), backend)
}

fn bench_opus_voip(
    bitrate_bps: u32,
    speech: &[f32],
    iters: usize,
) -> (StageRow, StageRow, Vec<Vec<u8>>) {
    let mut enc = OpusEncoder::new().expect("create OpusEncoder");
    enc.apply_limits(OpusSendLimits {
        max_average_bitrate: Some(bitrate_bps),
        max_playback_rate: Some(48_000),
    });
    enc.set_inband_fec(true);
    enc.set_packet_loss_perc(5);

    let mut dec = OpusDecoder::new().expect("create OpusDecoder");
    let total_frames = speech.len() / FRAME_20MS;
    let warmup = 30usize;
    let mut enc_lats = Vec::with_capacity(iters);
    let mut dec_lats = Vec::with_capacity(iters);
    let mut encoded_packets = Vec::with_capacity(iters);
    let mut total_bytes = 0usize;

    for i in 0..(warmup + iters) {
        let off = (i % total_frames) * FRAME_20MS;
        let frame = &speech[off..off + FRAME_20MS];
        let t0 = Instant::now();
        let pkt = enc.encode(frame).expect("opus encode").to_vec();
        let enc_us = t0.elapsed().as_nanos() as f64 / 1_000.0;

        let t1 = Instant::now();
        let pcm = dec.decode(&pkt).expect("opus decode");
        black_box(pcm);
        let dec_us = t1.elapsed().as_nanos() as f64 / 1_000.0;

        if i >= warmup {
            total_bytes += pkt.len();
            enc_lats.push(enc_us);
            dec_lats.push(dec_us);
            encoded_packets.push(pkt);
        }
    }
    let avg_bytes = total_bytes as f64 / iters.max(1) as f64;
    let kbps = bitrate_bps / 1000;
    let enc_row = make_row(
        format!("Opus encode ({kbps} kbps VoIP, 20 ms)"),
        20_000,
        enc_lats,
        format!("avg {avg_bytes:.1} B/pkt"),
    );
    let dec_row = make_row(
        format!("Opus decode ({kbps} kbps VoIP, 20 ms)"),
        20_000,
        dec_lats,
        format!("avg {avg_bytes:.1} B/pkt"),
    );
    (enc_row, dec_row, encoded_packets)
}

fn bench_opus_music(bitrate_bps: u32, speech: &[f32], iters: usize) -> (StageRow, StageRow) {
    let mut enc = opus_rs::OpusEncoder::new(SAMPLE_RATE as i32, 1, opus_rs::Application::Audio)
        .expect("opus-rs Audio encoder");
    enc.bitrate_bps = bitrate_bps as i32;
    let mut dec = opus_rs::OpusDecoder::new(SAMPLE_RATE as i32, 1).expect("opus-rs Audio decoder");

    let total_frames = speech.len() / FRAME_20MS;
    let warmup = 30usize;
    let mut out_pkt = vec![0u8; 1500];
    let mut out_pcm = vec![0.0f32; FRAME_20MS];
    let mut enc_lats = Vec::with_capacity(iters);
    let mut dec_lats = Vec::with_capacity(iters);
    let mut total_bytes = 0usize;

    for i in 0..(warmup + iters) {
        let off = (i % total_frames) * FRAME_20MS;
        let frame = &speech[off..off + FRAME_20MS];
        let t0 = Instant::now();
        let n = enc
            .encode(frame, FRAME_20MS, &mut out_pkt)
            .expect("music opus encode");
        let enc_us = t0.elapsed().as_nanos() as f64 / 1_000.0;

        let t1 = Instant::now();
        let decoded = dec
            .decode(&out_pkt[..n], FRAME_20MS, &mut out_pcm)
            .expect("music opus decode");
        black_box(&out_pcm[..decoded]);
        let dec_us = t1.elapsed().as_nanos() as f64 / 1_000.0;

        if i >= warmup {
            total_bytes += n;
            enc_lats.push(enc_us);
            dec_lats.push(dec_us);
        }
    }
    let avg_bytes = total_bytes as f64 / iters.max(1) as f64;
    let kbps = bitrate_bps / 1000;
    (
        make_row(
            format!("Opus encode ({kbps} kbps Music, 20 ms)"),
            20_000,
            enc_lats,
            format!("avg {avg_bytes:.1} B/pkt"),
        ),
        make_row(
            format!("Opus decode ({kbps} kbps Music, 20 ms)"),
            20_000,
            dec_lats,
            format!("avg {avg_bytes:.1} B/pkt"),
        ),
    )
}

fn bench_audio_jitter_buffer(packets: &[Vec<u8>], loss_pct: f64, iters: usize) -> StageRow {
    let mut jb = AudioJitterBuffer::new(SAMPLE_RATE);
    let mut rng = Rng64::new(0x1177_EA00 + (loss_pct as u64));
    let base = Instant::now();
    let mut lats = Vec::with_capacity(iters);
    let mut dropped = 0u64;
    let mut popped = 0u64;
    let warmup = 30usize;

    for i in 0..(warmup + iters) {
        let now = base + Duration::from_millis((i as u64) * 20);
        let lost = loss_pct > 0.0 && (rng.next_f64() * 100.0) < loss_pct;
        let payload = &packets[i % packets.len()];
        let jitter_ms = (rng.next_u64() % 8) as u64;
        let pkt = RtpPacket {
            header: RtpHeader {
                version: 2,
                payload_type: 111,
                sequence_number: i as u16,
                timestamp: (i as u32).wrapping_mul(FRAME_20MS as u32),
                ssrc: 0xABCD_1234,
                ..Default::default()
            },
            payload: Bytes::copy_from_slice(payload),
        };
        let t0 = Instant::now();
        if !lost {
            jb.push(now + Duration::from_millis(jitter_ms), pkt);
        } else {
            dropped += 1;
        }
        while let Some(out) = jb.pop(now + Duration::from_millis(20)) {
            black_box(out);
            popped += 1;
        }
        let us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= warmup {
            lats.push(us);
        }
    }
    make_row(
        format!("AudioJitterBuffer ({loss_pct:.0}% loss, 20 ms)"),
        20_000,
        lats,
        format!("popped {popped}, dropped {dropped}"),
    )
}

fn bench_neteq_opus(packets: &[Vec<u8>], loss_pct: f64, iters: usize) -> StageRow {
    let dec = OpusNetEqDecoder::new().expect("OpusNetEqDecoder");
    let mut neteq = NetEq::new(dec, NetEqConfig::default());
    let mut rng = Rng64::new(0x4E45_7E00 + (loss_pct as u64));
    let mut pcm_10ms = vec![0.0f32; FRAME_10MS];
    let mut lats = Vec::with_capacity(iters);
    let warmup = 40usize;
    let mut dropped = 0u64;

    for i in 0..(warmup + iters) {
        let t_ms = (i as u64) * 20;
        let lost = loss_pct > 0.0 && (rng.next_f64() * 100.0) < loss_pct;
        let jitter_ms = (rng.next_u64() % 6) as u64;
        let payload = packets[i % packets.len()].clone();

        let t0 = Instant::now();
        if !lost {
            let pkt = NetEqPacket {
                sequence_number: i as u16,
                timestamp: (i as u32).wrapping_mul(FRAME_20MS as u32),
                payload_type: 111,
                marker: false,
                payload,
            };
            let _ = neteq.push_packet(Duration::from_millis(t_ms + jitter_ms), pkt);
        } else {
            dropped += 1;
        }
        // Pull two 10 ms playout frames per 20 ms packet interval.
        let d1 = neteq.get_audio(Duration::from_millis(t_ms + 10), &mut pcm_10ms);
        black_box((d1, &pcm_10ms));
        let d2 = neteq.get_audio(Duration::from_millis(t_ms + 20), &mut pcm_10ms);
        black_box((d2, &pcm_10ms));
        let us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= warmup {
            lats.push(us);
        }
    }
    let stats = neteq.stats();
    make_row(
        format!("NetEq<OpusNetEqDecoder> ({loss_pct:.0}% loss, 20 ms)"),
        20_000,
        lats,
        format!(
            "dropped {dropped}, concealed {}, fec {}",
            stats.concealed_samples, stats.fec_packets_recovered
        ),
    )
}

fn bench_full_pipeline(far_end: &[f32], near_end: &[f32], loss_pct: f64, iters: usize) -> StageRow {
    let mut aec = new_processor(ProcessingConfig::CALL);
    aec.set_stream_delay(Duration::from_millis(40));

    let mut enc = OpusEncoder::new().expect("OpusEncoder");
    enc.apply_limits(OpusSendLimits {
        max_average_bitrate: Some(32_000),
        max_playback_rate: Some(48_000),
    });
    enc.set_inband_fec(true);
    enc.set_packet_loss_perc(if loss_pct > 0.0 { 10 } else { 0 });

    let neteq_dec = OpusNetEqDecoder::new().expect("OpusNetEqDecoder");
    let mut neteq = NetEq::new(neteq_dec, NetEqConfig::default());

    let mut rng = Rng64::new(0xF011_D590 + (loss_pct as u64));
    let total_frames = far_end.len().min(near_end.len()) / FRAME_20MS;
    let warmup = 40usize;
    let mut cap_20ms = vec![0.0f32; FRAME_20MS];
    let mut playout_10ms = vec![0.0f32; FRAME_10MS];
    let mut lats = Vec::with_capacity(iters);

    for i in 0..(warmup + iters) {
        let off = (i % total_frames) * FRAME_20MS;
        let t_ms = (i as u64) * 20;
        let lost = loss_pct > 0.0 && (rng.next_f64() * 100.0) < loss_pct;
        let jitter_ms = (rng.next_u64() % 5) as u64;

        // Prepare near-end capture with echo from far-end.
        for j in 0..FRAME_20MS {
            cap_20ms[j] = (near_end[off + j] + 0.30 * far_end[off + j]).clamp(-0.98, 0.98);
        }

        let t0 = Instant::now();
        // 1. Send path: 2 x 10 ms AEC3/NS/AGC2 capture -> 20 ms Opus encode (32 kbps VoIP).
        aec.process_capture(&mut cap_20ms[0..FRAME_10MS]);
        aec.process_capture(&mut cap_20ms[FRAME_10MS..FRAME_20MS]);
        let encoded = enc
            .encode(&cap_20ms)
            .expect("pipeline opus encode")
            .to_vec();

        // 2. Recv path: NetEQ insert (with simulated network loss/jitter) + 2 x 10 ms Opus decode/PLC/WSOLA.
        if !lost {
            let pkt = NetEqPacket {
                sequence_number: i as u16,
                timestamp: (i as u32).wrapping_mul(FRAME_20MS as u32),
                payload_type: 111,
                marker: false,
                payload: encoded,
            };
            let _ = neteq.push_packet(Duration::from_millis(t_ms + jitter_ms), pkt);
        }
        let _ = neteq.get_audio(Duration::from_millis(t_ms + 10), &mut playout_10ms);
        aec.process_render(&playout_10ms);
        black_box(&playout_10ms);

        let _ = neteq.get_audio(Duration::from_millis(t_ms + 20), &mut playout_10ms);
        aec.process_render(&playout_10ms);
        black_box(&playout_10ms);

        let us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        if i >= warmup {
            lats.push(us);
        }
    }

    let stats = neteq.stats();
    make_row(
        format!("Full Send+Recv Pipeline ({loss_pct:.0}% loss, 32 kbps)"),
        20_000,
        lats,
        format!(
            "AEC3+NS+AGC2 + Opus32k + NetEQ (concealed {}, fec {})",
            stats.concealed_samples, stats.fec_packets_recovered
        ),
    )
}

fn main() {
    let args = BenchArgs::parse();
    let iters = args
        .flag_usize("--iters")
        .unwrap_or(if args.quick { 250 } else { 1000 });

    let speech_samples = FRAME_20MS * 300; // 6 seconds of synthetic 48 kHz voice
    let far_end = generate_speech(speech_samples, 130.0, 0xFA01);
    let near_end = generate_speech(speech_samples, 195.0, 0xAE02);

    let mut stages = Vec::new();

    // 1. sonora AEC3 + NS + AGC2 + HPF
    let (aec_10ms_call, backend) = bench_aec3(
        "sonora AEC3+NS+AGC2+HPF (10 ms render+capture)",
        ProcessingConfig::CALL,
        10,
        &far_end,
        &near_end,
        iters * 2,
    );
    let (aec_20ms_call, _) = bench_aec3(
        "sonora AEC3+NS+AGC2+HPF (20 ms render+capture)",
        ProcessingConfig::CALL,
        20,
        &far_end,
        &near_end,
        iters,
    );
    let (aec_20ms_echo, _) = bench_aec3(
        "sonora AEC3 echo-only (20 ms render+capture)",
        ProcessingConfig::ECHO_ONLY,
        20,
        &far_end,
        &near_end,
        iters,
    );
    stages.push(aec_10ms_call);
    stages.push(aec_20ms_call);
    stages.push(aec_20ms_echo);

    // 2. opus-rs encode + decode (16, 32, 64 kbps VoIP + 64 kbps Music)
    let (enc16, dec16, _) = bench_opus_voip(16_000, &near_end, iters);
    let (enc32, dec32, pkts32) = bench_opus_voip(32_000, &near_end, iters);
    let (enc64, dec64, _) = bench_opus_voip(64_000, &near_end, iters);
    let (enc64m, dec64m) = bench_opus_music(64_000, &near_end, iters);
    stages.extend([enc16, dec16, enc32, dec32, enc64, dec64, enc64m, dec64m]);

    // 3. AudioJitterBuffer & NetEq<OpusNetEqDecoder> under 0% and 5% loss
    stages.push(bench_audio_jitter_buffer(&pkts32, 0.0, iters));
    stages.push(bench_audio_jitter_buffer(&pkts32, 5.0, iters));
    stages.push(bench_neteq_opus(&pkts32, 0.0, iters));
    stages.push(bench_neteq_opus(&pkts32, 5.0, iters));

    // 4. Full combined send+recv voice pipeline
    let full_0 = bench_full_pipeline(&far_end, &near_end, 0.0, iters);
    let full_5 = bench_full_pipeline(&far_end, &near_end, 5.0, iters);

    let mut md = String::new();
    let _ = writeln!(md, "## 4. Full `rtci-audio` Pure-Rust DSP Pipeline\n");
    let _ = writeln!(
        md,
        "48 kHz mono pure-Rust audio stack (`sonora` `{backend}` + `opus-rs` + `AudioJitterBuffer` + `NetEq<OpusNetEqDecoder>`, {iters} measured frames).\n"
    );
    let _ = writeln!(
        md,
        "| Stage | Budget (µs) | p50 (µs) | p95 (µs) | p99 (µs) | Mean (µs) | RTF | CPU % / ch | Max ch / core (80% safe) | Notes |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    );
    for r in stages.iter().chain([&full_0, &full_5]) {
        let _ = writeln!(
            md,
            "| {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.4} | {:.2}% | {} ({}) | {} |",
            r.stage,
            r.frame_budget_us,
            r.latency_us.p50,
            r.latency_us.p95,
            r.latency_us.p99,
            r.latency_us.mean,
            r.rtf,
            r.cpu_pct_per_channel,
            r.max_channels_per_core,
            r.safe_channels_per_core_80pct,
            r.extra,
        );
    }
    let _ = writeln!(
        md,
        "\n> **Full-DSP Voice Channel Capacity (0% loss):** **{} channels / core** raw (**{} channels / core** at 80% CPU headroom; {:.2}% CPU per full-duplex AEC3+NS+AGC2+Opus+NetEQ channel).\n",
        full_0.max_channels_per_core,
        full_0.safe_channels_per_core_80pct,
        full_0.cpu_pct_per_channel,
    );

    let report = AudioDspReport {
        suite: "audio_dsp",
        sample_rate_hz: SAMPLE_RATE,
        aec3_backend: backend,
        stages,
        full_pipeline_0pct_loss: full_0,
        full_pipeline_5pct_loss: full_5,
    };
    emit_outputs(&args, &report, &md);
}
