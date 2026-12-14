//! `rtci-audio` NetEQ CPU & Objective Speech Quality Benchmark.
//!
//! 1. Measures per-10ms-tick CPU (µs, p50/p99/mean) across `Normal`, `Accelerate`,
//!    `PreemptiveExpand`, `Expand` (PLC), and `CNG`.
//! 2. Deterministic Gilbert-Elliott bursty packet-loss (0%, 2%, 5%, 10%) x jitter (0 ms, 50 ms,
//!    100 ms) end-to-end simulation on a synthetic multi-formant speech-like signal (48 kHz mono),
//!    reporting playout latency (ms), concealed %, accelerate %, expand %, delay-aligned
//!    Segmental SNR (dB), Log-Spectral Distance (dB), and PESQ-proxy MOS-LQO (1.0–4.5).

use std::f32::consts::TAU;
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use rtci_audio::neteq::{
    COMFORT_NOISE_PT, DelayManagerConfig, NetEq, NetEqConfig, NetEqPacket, Pcm16Decoder,
    PlayoutDecision,
};
use rtci_audio::{FRAME_10MS, FRAME_20MS, SAMPLE_RATE};
use rtci_bench_ecosystem::{BenchArgs, SummaryStats, emit_outputs};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct ModeCpuRow {
    mode: String,
    tick_us: SummaryStats,
}

#[derive(Debug, Serialize)]
struct QualityCell {
    loss_pct: f64,
    jitter_ms: u64,
    observed_loss_pct: f64,
    playout_latency_ms: f64,
    concealed_pct: f64,
    accelerate_pct: f64,
    preemptive_expand_pct: f64,
    seg_snr_db: f64,
    log_spectral_dist_db: f64,
    pesq_proxy_mos: f64,
}

#[derive(Debug, Serialize)]
struct NetEqReport {
    suite: &'static str,
    sample_rate_hz: u32,
    sim_duration_s: f64,
    cpu_per_10ms_tick: Vec<ModeCpuRow>,
    quality_matrix: Vec<QualityCell>,
}

struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

fn generate_speech_signal(total_samples: usize) -> Vec<f32> {
    let sr = SAMPLE_RATE as f32;
    let mut out = Vec::with_capacity(total_samples);
    let mut phase_f0 = 0.0f32;
    for i in 0..total_samples {
        let t = i as f32 / sr;
        let syllable = 0.35 + 0.65 * (0.5 + 0.5 * (TAU * 3.7 * t).sin()).powf(0.7);
        let f0 = 140.0 + 22.0 * (TAU * 1.3 * t).sin();
        phase_f0 = (phase_f0 + TAU * f0 / sr) % TAU;
        let glottal = 0.45 * phase_f0.sin() + 0.25 * (2.0 * phase_f0).sin();
        let f1 = 0.30 * (TAU * (520.0 + 90.0 * (TAU * 0.9 * t).sin()) * t).sin();
        let f2 = 0.18 * (TAU * (1550.0 + 180.0 * (TAU * 1.1 * t).cos()) * t).sin();
        let f3 = 0.10 * (TAU * 2550.0 * t).sin();
        let sample = 0.55 * syllable * (glottal + f1 + f2 + f3);
        out.push(sample.clamp(-0.95, 0.95));
    }
    out
}

fn make_packet(seq: u16, ts: u32, samples: &[f32]) -> NetEqPacket {
    NetEqPacket {
        sequence_number: seq,
        timestamp: ts,
        payload_type: 111,
        marker: false,
        payload: Pcm16Decoder::encode_f32(samples),
    }
}

fn make_neteq(min_delay_ms: u64, max_delay_ms: u64) -> NetEq<Pcm16Decoder> {
    NetEq::new(
        Pcm16Decoder::mono_48khz(),
        NetEqConfig {
            delay: DelayManagerConfig {
                min_delay: Duration::from_millis(min_delay_ms),
                max_delay: Duration::from_millis(max_delay_ms),
                ..DelayManagerConfig::default()
            },
            ..NetEqConfig::default()
        },
    )
}

fn measure_mode_cpu(iters: usize) -> Vec<ModeCpuRow> {
    let speech = generate_speech_signal(FRAME_20MS * 300);
    let mut rows = Vec::new();
    let mut out = vec![0.0f32; FRAME_10MS];

    // 1. Normal
    {
        let mut neteq = make_neteq(20, 400);
        let mut seq = 0u16;
        let mut ts = 0u32;
        let mut now = Duration::ZERO;
        for _ in 0..2 {
            let start = (ts as usize) % (speech.len() - FRAME_20MS);
            neteq.push_packet(
                now,
                make_packet(seq, ts, &speech[start..start + FRAME_20MS]),
            );
            seq = seq.wrapping_add(1);
            ts = ts.wrapping_add(FRAME_20MS as u32);
        }
        let mut samples = Vec::with_capacity(iters);
        for step in 0..iters {
            if step % 2 == 0 {
                let start = (ts as usize) % (speech.len() - FRAME_20MS);
                neteq.push_packet(
                    now,
                    make_packet(seq, ts, &speech[start..start + FRAME_20MS]),
                );
                seq = seq.wrapping_add(1);
                ts = ts.wrapping_add(FRAME_20MS as u32);
            }
            let t0 = Instant::now();
            let d = neteq.get_audio(now, &mut out);
            let us = t0.elapsed().as_secs_f64() * 1e6;
            black_box((d, out[0]));
            samples.push(us);
            now += Duration::from_millis(10);
        }
        rows.push(ModeCpuRow {
            mode: "Normal".to_owned(),
            tick_us: SummaryStats::from_values(samples),
        });
    }

    // 2. Accelerate
    {
        let mut samples = Vec::with_capacity(iters);
        let mut setup_out = vec![0.0f32; FRAME_10MS];
        for _ in 0..iters {
            let mut neteq = make_neteq(20, 400);
            for i in 0..9u32 {
                let start = (i as usize) * FRAME_20MS;
                neteq.push_packet(
                    Duration::from_millis(u64::from(i) * 5),
                    make_packet(
                        i as u16,
                        i * FRAME_20MS as u32,
                        &speech[start..start + FRAME_20MS],
                    ),
                );
            }
            let _ = neteq.get_audio(Duration::from_millis(50), &mut setup_out);
            let _ = neteq.get_audio(Duration::from_millis(60), &mut setup_out);
            let t0 = Instant::now();
            let d = neteq.get_audio(Duration::from_millis(70), &mut out);
            let us = t0.elapsed().as_secs_f64() * 1e6;
            black_box((d, out[0]));
            samples.push(us);
        }
        rows.push(ModeCpuRow {
            mode: "Accelerate".to_owned(),
            tick_us: SummaryStats::from_values(samples),
        });
    }

    // 3. PreemptiveExpand
    {
        let mut samples = Vec::with_capacity(iters);
        let mut setup_out = vec![0.0f32; FRAME_10MS];
        for _ in 0..iters {
            let mut neteq = make_neteq(120, 400);
            neteq.push_packet(Duration::ZERO, make_packet(0, 0, &speech[..FRAME_20MS]));
            neteq.push_packet(
                Duration::from_millis(20),
                make_packet(1, FRAME_20MS as u32, &speech[FRAME_20MS..2 * FRAME_20MS]),
            );
            let _ = neteq.get_audio(Duration::from_millis(130), &mut setup_out);
            let _ = neteq.get_audio(Duration::from_millis(140), &mut setup_out);
            let t0 = Instant::now();
            let d = neteq.get_audio(Duration::from_millis(150), &mut out);
            let us = t0.elapsed().as_secs_f64() * 1e6;
            black_box((d, out[0]));
            samples.push(us);
        }
        rows.push(ModeCpuRow {
            mode: "PreemptiveExpand".to_owned(),
            tick_us: SummaryStats::from_values(samples),
        });
    }

    // 4. Expand (PLC)
    {
        let mut neteq = make_neteq(20, 400);
        for i in 0..3u32 {
            let start = (i as usize) * FRAME_20MS;
            neteq.push_packet(
                Duration::from_millis(u64::from(i) * 20),
                make_packet(
                    i as u16,
                    i * FRAME_20MS as u32,
                    &speech[start..start + FRAME_20MS],
                ),
            );
        }
        let mut now = Duration::from_millis(60);
        for _ in 0..6 {
            let _ = neteq.get_audio(now, &mut out);
            now += Duration::from_millis(10);
        }
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let d = neteq.get_audio(now, &mut out);
            let us = t0.elapsed().as_secs_f64() * 1e6;
            debug_assert_eq!(d, PlayoutDecision::Expand);
            black_box((d, out[0]));
            samples.push(us);
            now += Duration::from_millis(10);
        }
        rows.push(ModeCpuRow {
            mode: "Expand (PLC)".to_owned(),
            tick_us: SummaryStats::from_values(samples),
        });
    }

    // 5. CNG
    {
        let mut neteq = make_neteq(20, 400);
        neteq.push_packet(Duration::ZERO, make_packet(0, 0, &speech[..FRAME_20MS]));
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
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let d = neteq.get_audio(now, &mut out);
            let us = t0.elapsed().as_secs_f64() * 1e6;
            debug_assert_eq!(d, PlayoutDecision::Cng);
            black_box((d, out[0]));
            samples.push(us);
            now += Duration::from_millis(10);
        }
        rows.push(ModeCpuRow {
            mode: "CNG".to_owned(),
            tick_us: SummaryStats::from_values(samples),
        });
    }

    rows
}

fn objective_speech_fidelity(
    reference: &[f32],
    degraded: &[f32],
    concealed_ratio: f64,
) -> (f64, f64, f64) {
    let skip = (SAMPLE_RATE as usize * 3) / 10;
    let compare_len = reference.len().min(degraded.len());
    if compare_len <= skip + FRAME_10MS * 10 {
        return (0.0, 20.0, 1.0);
    }

    let max_lag = (SAMPLE_RATE as usize / 4).min(compare_len - skip - FRAME_10MS * 10);
    let probe_len = (SAMPLE_RATE as usize).min(compare_len - skip - max_lag);
    let mut best_lag = 0usize;
    let mut best_corr = f64::NEG_INFINITY;
    for lag in (0..=max_lag).step_by(8) {
        let mut acc = 0.0f64;
        for i in (0..probe_len).step_by(4) {
            acc += f64::from(reference[skip + i]) * f64::from(degraded[skip + lag + i]);
        }
        if acc > best_corr {
            best_corr = acc;
            best_lag = lag;
        }
    }
    let lo = best_lag.saturating_sub(12);
    let hi = (best_lag + 12).min(max_lag);
    for lag in lo..=hi {
        let mut acc = 0.0f64;
        for i in (0..probe_len).step_by(2) {
            acc += f64::from(reference[skip + i]) * f64::from(degraded[skip + lag + i]);
        }
        if acc > best_corr {
            best_corr = acc;
            best_lag = lag;
        }
    }

    // Segmental SNR & Log-Spectral Distance with adaptive per-block lag tracking so WSOLA
    // time-stretching (`Accelerate` / `PreemptiveExpand`) does not cause artificial phase drift.
    let usable = (compare_len - skip - best_lag) / FRAME_10MS;
    let mut snr_sum = 0.0f64;
    let mut snr_frames = 0usize;

    let bands = 16usize;
    let freqs: Vec<f64> = (0..bands)
        .map(|k| 120.0 * (3600.0f64 / 120.0).powf(k as f64 / (bands - 1) as f64))
        .collect();
    let coeffs: Vec<f64> = freqs
        .iter()
        .map(|&f| 2.0 * (std::f64::consts::TAU * f / f64::from(SAMPLE_RATE)).cos())
        .collect();

    let mut lsd_sum = 0.0f64;
    let mut lsd_frames = 0usize;
    let mut cur_lag = best_lag;

    for f in 0..usable {
        let r_off = skip + f * FRAME_10MS;
        // Re-lock local lag every 100 ms (10 frames) within ±40 ms to track WSOLA time-warp.
        if f > 0 && f % 10 == 0 && r_off + FRAME_10MS * 4 <= reference.len() {
            let search_win = FRAME_10MS * 4;
            let lag_lo = cur_lag.saturating_sub(FRAME_10MS * 4);
            let lag_hi =
                (cur_lag + FRAME_10MS * 4).min(degraded.len().saturating_sub(r_off + search_win));
            let mut local_best = cur_lag;
            let mut local_corr = f64::NEG_INFINITY;
            for cand in (lag_lo..=lag_hi).step_by(4) {
                let mut acc = 0.0f64;
                for i in (0..search_win).step_by(4) {
                    acc += f64::from(reference[r_off + i]) * f64::from(degraded[r_off + cand + i]);
                }
                if acc > local_corr {
                    local_corr = acc;
                    local_best = cand;
                }
            }
            let fine_lo = local_best.saturating_sub(6);
            let fine_hi = (local_best + 6).min(lag_hi);
            for cand in fine_lo..=fine_hi {
                let mut acc = 0.0f64;
                for i in (0..search_win).step_by(2) {
                    acc += f64::from(reference[r_off + i]) * f64::from(degraded[r_off + cand + i]);
                }
                if acc > local_corr {
                    local_corr = acc;
                    local_best = cand;
                }
            }
            cur_lag = local_best;
        }
        let d_off = r_off + cur_lag;
        if d_off + FRAME_10MS > degraded.len() {
            break;
        }
        let r_frame = &reference[r_off..r_off + FRAME_10MS];
        let d_frame = &degraded[d_off..d_off + FRAME_10MS];

        let mut sig_p = 0.0f64;
        let mut err_p = 0.0f64;
        for i in 0..FRAME_10MS {
            let rv = f64::from(r_frame[i]);
            let dv = f64::from(d_frame[i]);
            sig_p += rv * rv;
            let e = rv - dv;
            err_p += e * e;
        }
        if sig_p > 1e-6 {
            let snr = 10.0 * ((sig_p + 1e-12) / (err_p + 1e-12)).log10();
            snr_sum += snr.clamp(-10.0, 35.0);
            snr_frames += 1;

            if f % 2 == 0 {
                let mut band_sq_diff = 0.0f64;
                for &coeff in &coeffs {
                    let pr = goertzel_power(r_frame, coeff);
                    let pd = goertzel_power(d_frame, coeff);
                    let diff_db = 10.0 * (pr + 1e-9).log10() - 10.0 * (pd + 1e-9).log10();
                    band_sq_diff += diff_db * diff_db;
                }
                lsd_sum += (band_sq_diff / bands as f64).sqrt();
                lsd_frames += 1;
            }
        }
    }

    let seg_snr = if snr_frames > 0 {
        snr_sum / snr_frames as f64
    } else {
        0.0
    };
    let lsd = if lsd_frames > 0 {
        lsd_sum / lsd_frames as f64
    } else {
        20.0
    };

    let lsd_penalty = (lsd * 0.22).min(2.2);
    let conceal_penalty = (concealed_ratio * 8.5).min(2.0);
    let snr_bonus = ((seg_snr.clamp(0.0, 30.0) / 30.0) - 1.0) * 0.6;
    let mos = (4.5 - lsd_penalty - conceal_penalty + snr_bonus).clamp(1.0, 4.5);

    (seg_snr, lsd, mos)
}

fn goertzel_power(frame: &[f32], coeff: f64) -> f64 {
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    for &x in frame {
        let s0 = f64::from(x) + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    (s1 * s1 + s2 * s2 - coeff * s1 * s2).max(0.0) / (frame.len() as f64)
}

fn simulate_cell(loss_pct: f64, jitter_ms: u64, total_packets: usize, seed: u64) -> QualityCell {
    let reference = generate_speech_signal(total_packets * FRAME_20MS);
    let mut rng = Rng64::new(seed);

    let r = 0.40f64;
    let loss_rate = loss_pct / 100.0;
    let p = if loss_rate <= 0.0 {
        0.0
    } else {
        (loss_rate * r) / (1.0 - loss_rate).max(1e-6)
    };

    let mut in_burst = false;
    let mut sent = 0usize;
    let mut dropped = 0usize;
    let mut arrivals: Vec<(Duration, NetEqPacket)> = Vec::with_capacity(total_packets);

    for i in 0..total_packets {
        sent += 1;
        if loss_rate > 0.0 {
            let u = rng.next_f64();
            if in_burst {
                if u < r {
                    in_burst = false;
                }
            } else if u < p {
                in_burst = true;
            }
        }
        if in_burst {
            dropped += 1;
            continue;
        }
        let send_ms = (i as u64) * 20;
        let jitter_us = if jitter_ms == 0 {
            0u64
        } else {
            let u = rng.next_f64().clamp(1e-6, 0.999_999);
            let exp_val = -(1.0 - u).ln() * (jitter_ms as f64 * 0.45);
            let clamped = exp_val.min(jitter_ms as f64 * 1.5);
            (clamped * 1_000.0) as u64
        };
        let arrival = Duration::from_millis(send_ms) + Duration::from_micros(jitter_us);
        let start = i * FRAME_20MS;
        arrivals.push((
            arrival,
            make_packet(
                i as u16,
                (i as u32) * FRAME_20MS as u32,
                &reference[start..start + FRAME_20MS],
            ),
        ));
    }
    arrivals.sort_by_key(|(at, _)| *at);

    let mut neteq = make_neteq(20, 400);
    let total_ticks = total_packets * 2 + 15;
    let mut degraded = Vec::with_capacity(total_ticks * FRAME_10MS);
    let mut out = vec![0.0f32; FRAME_10MS];
    let mut next_pkt = 0usize;

    let mut accel_ticks = 0usize;
    let mut pre_expand_ticks = 0usize;

    for tick in 0..total_ticks {
        let now = Duration::from_millis((tick as u64) * 10);
        while next_pkt < arrivals.len() && arrivals[next_pkt].0 <= now {
            let (at, pkt) = arrivals[next_pkt].clone();
            neteq.push_packet(at, pkt);
            next_pkt += 1;
        }
        let decision = neteq.get_audio(now, &mut out);
        match decision {
            PlayoutDecision::Accelerate => accel_ticks += 1,
            PlayoutDecision::PreemptiveExpand => pre_expand_ticks += 1,
            _ => {}
        }
        degraded.extend_from_slice(&out);
    }

    let stats = neteq.stats();
    let playout_latency_ms = stats.mean_jitter_buffer_delay().as_secs_f64() * 1_000.0;
    let concealed_ratio = stats.concealment_ratio();
    let (seg_snr_db, log_spectral_dist_db, pesq_proxy_mos) =
        objective_speech_fidelity(&reference, &degraded, concealed_ratio);

    QualityCell {
        loss_pct,
        jitter_ms,
        observed_loss_pct: (dropped as f64 / sent.max(1) as f64) * 100.0,
        playout_latency_ms,
        concealed_pct: concealed_ratio * 100.0,
        accelerate_pct: (accel_ticks as f64 / total_ticks as f64) * 100.0,
        preemptive_expand_pct: (pre_expand_ticks as f64 / total_ticks as f64) * 100.0,
        seg_snr_db,
        log_spectral_dist_db,
        pesq_proxy_mos,
    }
}

fn render_markdown(report: &NetEqReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### `rtci-audio` NetEQ CPU & Objective Speech Quality ({} Hz)\n",
        report.sample_rate_hz
    );
    let _ = writeln!(md, "#### Per-10ms-Tick CPU Cost\n");
    let _ = writeln!(
        md,
        "| Playout Mode | Mean (µs / 10ms) | p50 (µs) | p99 (µs) | % of 10ms Budget |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|");
    for r in &report.cpu_per_10ms_tick {
        let budget_pct = (r.tick_us.mean / 10_000.0) * 100.0;
        let _ = writeln!(
            md,
            "| {} | {:.2} | {:.2} | {:.2} | {:.3}% |",
            r.mode, r.tick_us.mean, r.tick_us.p50, r.tick_us.p99, budget_pct
        );
    }

    let _ = writeln!(
        md,
        "\n#### Gilbert-Elliott Bursty Loss × Jitter Quality Matrix ({:.0} s speech)\n",
        report.sim_duration_s
    );
    let _ = writeln!(
        md,
        "| Target Loss | Jitter | Observed Loss | Playout Delay (ms) | Concealed (%) | Accelerate (%) | PreemptiveExpand (%) | SegSNR (dB) | LSD (dB) | PESQ-proxy MOS |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for c in &report.quality_matrix {
        let _ = writeln!(
            md,
            "| {:.0}% | {} ms | {:.1}% | {:.1} | {:.2}% | {:.2}% | {:.2}% | {:.2} | {:.2} | {:.2} |",
            c.loss_pct,
            c.jitter_ms,
            c.observed_loss_pct,
            c.playout_latency_ms,
            c.concealed_pct,
            c.accelerate_pct,
            c.preemptive_expand_pct,
            c.seg_snr_db,
            c.log_spectral_dist_db,
            c.pesq_proxy_mos,
        );
    }
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let cpu_iters = if args.quick { 400 } else { 2_000 };
    let total_packets = if args.quick { 250 } else { 500 };

    let cpu_per_10ms_tick = measure_mode_cpu(cpu_iters);

    let losses = [0.0, 2.0, 5.0, 10.0];
    let jitters = [0u64, 50, 100];
    let mut quality_matrix = Vec::new();
    for (li, &loss) in losses.iter().enumerate() {
        for (ji, &jitter) in jitters.iter().enumerate() {
            let seed = 0x5EED_0001u64 ^ ((li as u64) << 16) ^ ((ji as u64) << 8);
            quality_matrix.push(simulate_cell(loss, jitter, total_packets, seed));
        }
    }

    let report = NetEqReport {
        suite: "neteq",
        sample_rate_hz: SAMPLE_RATE,
        sim_duration_s: (total_packets as f64) * 0.02,
        cpu_per_10ms_tick,
        quality_matrix,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
