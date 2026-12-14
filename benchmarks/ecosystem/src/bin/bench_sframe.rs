//! `rtci-sframe` (RFC 9605 E2EE) + combined `SFrame + SRTP` vs `SRTP-only` overhead benchmark.

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use bytes::Bytes;
use rtci_bench_ecosystem::{BenchArgs, active_crypto_provider, emit_outputs};
use rtci_rtp::header::Header as RtpHeader;
use rtci_rtp::packet::Packet as RtpPacket;
use rtci_sframe::{CipherSuite, SFrameContext};
use rtci_shared::marshal::Marshal;
use rtci_srtp::context::Context as SrtpContext;
use rtci_srtp::option::{srtcp_no_replay_protection, srtp_no_replay_protection};
use rtci_srtp::protection_profile::ProtectionProfile;
use serde::Serialize;

const KEY_128: &[u8] = &[0x11; 16];
const KEY_256: &[u8] = &[0x22; 32];
const SRTP_SALT: &[u8] = &[0x33; 12];
const METADATA: &[u8] = b"rtci-sframe-meta";
const RTP_MTU_PAYLOAD: usize = 1_200;

#[derive(Debug, Serialize)]
struct SFrameCell {
    suite: String,
    frame_label: String,
    frame_bytes: usize,
    encrypt_ns: f64,
    encrypt_mb_s: f64,
    decrypt_ns: f64,
    decrypt_mb_s: f64,
}

#[derive(Debug, Serialize)]
struct CombinedOverheadCell {
    suite: String,
    frame_label: String,
    frame_bytes: usize,
    srtp_only_ns: f64,
    sframe_plus_srtp_ns: f64,
    cpu_overhead_pct: f64,
    srtp_only_wire_bytes: usize,
    sframe_plus_srtp_wire_bytes: usize,
    wire_overhead_bytes: usize,
    wire_overhead_pct: f64,
}

#[derive(Debug, Serialize)]
struct SFrameReport {
    suite: &'static str,
    provider: &'static str,
    fips_mode: bool,
    frame_benchmarks: Vec<SFrameCell>,
    combined_overhead: Vec<CombinedOverheadCell>,
}

fn packetize_and_srtp_roundtrip(
    payload: &[u8],
    enc: &mut SrtpContext,
    dec: &mut SrtpContext,
    seq: &mut u16,
) -> usize {
    let mut total_wire = 0usize;
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + RTP_MTU_PAYLOAD).min(payload.len());
        let pkt = RtpPacket {
            header: RtpHeader {
                version: 2,
                payload_type: 96,
                sequence_number: *seq,
                timestamp: u32::from(*seq).wrapping_mul(3_000),
                ssrc: 0x1234_5678,
                marker: end == payload.len(),
                ..Default::default()
            },
            payload: Bytes::copy_from_slice(&payload[offset..end]),
        };
        *seq = seq.wrapping_add(1);
        let raw = pkt.marshal().expect("marshal rtp");
        let ct = enc.encrypt_rtp(&raw).expect("srtp encrypt");
        total_wire += ct.len();
        let pt = dec.decrypt_rtp(&ct).expect("srtp decrypt");
        black_box(pt.len());
        offset = end;
    }
    total_wire
}

fn render_markdown(report: &SFrameReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### `rtci-sframe` (RFC 9605 E2EE) Performance (`{}`)\n",
        report.provider
    );
    let _ = writeln!(
        md,
        "| Cipher Suite | Frame | Size (B) | Encrypt (ns/frame) | Encrypt (MB/s) | Decrypt (ns/frame) | Decrypt (MB/s) |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|");
    for c in &report.frame_benchmarks {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {:.0} | {:.1} | {:.0} | {:.1} |",
            c.suite,
            c.frame_label,
            c.frame_bytes,
            c.encrypt_ns,
            c.encrypt_mb_s,
            c.decrypt_ns,
            c.decrypt_mb_s,
        );
    }

    let _ = writeln!(
        md,
        "\n#### Combined `SFrame + SRTP` vs `SRTP-only` E2EE Tax\n"
    );
    let _ = writeln!(
        md,
        "| Cipher Suite | Frame | SRTP-only (ns) | SFrame+SRTP (ns) | CPU Tax (%) | Wire SRTP-only (B) | Wire SFrame+SRTP (B) | Wire Tax |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|");
    for c in &report.combined_overhead {
        let _ = writeln!(
            md,
            "| `{}` | {} | {:.0} | {:.0} | {:+.1}% | {} | {} | +{} B ({:+.2}%) |",
            c.suite,
            c.frame_label,
            c.srtp_only_ns,
            c.sframe_plus_srtp_ns,
            c.cpu_overhead_pct,
            c.srtp_only_wire_bytes,
            c.sframe_plus_srtp_wire_bytes,
            c.wire_overhead_bytes,
            c.wire_overhead_pct,
        );
    }
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let (provider_name, fips_mode, provider) = active_crypto_provider();

    let suites = [
        (
            "AES-128-GCM",
            CipherSuite::Aes128GcmSha256_128,
            ProtectionProfile::AeadAes128Gcm,
            KEY_128,
        ),
        (
            "AES-256-GCM",
            CipherSuite::Aes256GcmSha512_128,
            ProtectionProfile::AeadAes256Gcm,
            KEY_256,
        ),
    ];
    let frames = [
        ("Opus audio (160 B)", 160usize, 10_000usize),
        ("Small video (1,200 B)", 1_200, 6_000),
        ("Medium video (16 KiB)", 16 * 1024, 1_500),
        ("Keyframe (64 KiB)", 64 * 1024, 500),
    ];

    let mut frame_benchmarks = Vec::new();
    let mut combined_overhead = Vec::new();

    for (suite_label, sf_suite, srtp_profile, key) in suites {
        for (frame_label, size, base_iters) in frames {
            let iters = if args.quick {
                (base_iters / 5).max(50)
            } else {
                base_iters
            };
            let plaintext = vec![0xA5u8; size];

            let mut enc = SFrameContext::new(sf_suite, provider.clone());
            enc.add_send_key(1, key).expect("add send key");
            let mut dec = SFrameContext::new(sf_suite, provider.clone());
            dec.add_recv_key(1, key).expect("add recv key");

            let mut ciphertexts: Vec<Vec<u8>> = Vec::with_capacity(iters);
            let mut enc_buf = Vec::with_capacity(size + enc.max_overhead());

            let t_enc = Instant::now();
            for _ in 0..iters {
                enc_buf.clear();
                enc.encrypt_into(1, METADATA, black_box(&plaintext), &mut enc_buf)
                    .expect("sframe encrypt");
                ciphertexts.push(enc_buf.clone());
            }
            let enc_dur = t_enc.elapsed();

            let mut dec_buf = Vec::with_capacity(size);
            let t_dec = Instant::now();
            for ct in &ciphertexts {
                dec_buf.clear();
                dec.decrypt_into(METADATA, black_box(ct), &mut dec_buf)
                    .expect("sframe decrypt");
                black_box(dec_buf.len());
            }
            let dec_dur = t_dec.elapsed();

            let encrypt_ns = enc_dur.as_secs_f64() * 1e9 / iters as f64;
            let decrypt_ns = dec_dur.as_secs_f64() * 1e9 / iters as f64;
            let encrypt_mb_s = (size as f64 * iters as f64) / enc_dur.as_secs_f64() / 1e6;
            let decrypt_mb_s = (size as f64 * iters as f64) / dec_dur.as_secs_f64() / 1e6;

            frame_benchmarks.push(SFrameCell {
                suite: suite_label.to_owned(),
                frame_label: frame_label.to_owned(),
                frame_bytes: size,
                encrypt_ns,
                encrypt_mb_s,
                decrypt_ns,
                decrypt_mb_s,
            });

            let comb_iters = (iters / 2).max(40);
            let mut srtp_enc_a = SrtpContext::new(
                key,
                SRTP_SALT,
                srtp_profile,
                Some(srtp_no_replay_protection()),
                Some(srtcp_no_replay_protection()),
                provider.crypto(),
            )
            .expect("srtp enc a");
            let mut srtp_dec_a = SrtpContext::new(
                key,
                SRTP_SALT,
                srtp_profile,
                Some(srtp_no_replay_protection()),
                Some(srtcp_no_replay_protection()),
                provider.crypto(),
            )
            .expect("srtp dec a");

            let mut seq_a = 1u16;
            let mut srtp_only_wire = 0usize;
            let t_srtp_only = Instant::now();
            for _ in 0..comb_iters {
                srtp_only_wire = packetize_and_srtp_roundtrip(
                    &plaintext,
                    &mut srtp_enc_a,
                    &mut srtp_dec_a,
                    &mut seq_a,
                );
            }
            let srtp_only_ns = t_srtp_only.elapsed().as_secs_f64() * 1e9 / comb_iters as f64;

            let mut sf_enc = SFrameContext::new(sf_suite, provider.clone());
            sf_enc.add_send_key(1, key).expect("sf enc key");
            let mut sf_dec = SFrameContext::new(sf_suite, provider.clone());
            sf_dec.add_recv_key(1, key).expect("sf dec key");
            let mut srtp_enc_b = SrtpContext::new(
                key,
                SRTP_SALT,
                srtp_profile,
                Some(srtp_no_replay_protection()),
                Some(srtcp_no_replay_protection()),
                provider.crypto(),
            )
            .expect("srtp enc b");
            let mut srtp_dec_b = SrtpContext::new(
                key,
                SRTP_SALT,
                srtp_profile,
                Some(srtp_no_replay_protection()),
                Some(srtcp_no_replay_protection()),
                provider.crypto(),
            )
            .expect("srtp dec b");

            let mut seq_b = 1u16;
            let mut sf_wire = 0usize;
            let mut sf_ct = Vec::with_capacity(size + sf_enc.max_overhead());
            let mut sf_pt = Vec::with_capacity(size);
            let t_comb = Instant::now();
            for _ in 0..comb_iters {
                sf_ct.clear();
                sf_enc
                    .encrypt_into(1, METADATA, &plaintext, &mut sf_ct)
                    .expect("sframe enc");
                sf_wire = packetize_and_srtp_roundtrip(
                    &sf_ct,
                    &mut srtp_enc_b,
                    &mut srtp_dec_b,
                    &mut seq_b,
                );
                sf_pt.clear();
                sf_dec
                    .decrypt_into(METADATA, &sf_ct, &mut sf_pt)
                    .expect("sframe dec");
                black_box(sf_pt.len());
            }
            let sframe_plus_srtp_ns = t_comb.elapsed().as_secs_f64() * 1e9 / comb_iters as f64;

            let cpu_overhead_pct = ((sframe_plus_srtp_ns - srtp_only_ns) / srtp_only_ns) * 100.0;
            let wire_overhead_bytes = sf_wire.saturating_sub(srtp_only_wire);
            let wire_overhead_pct =
                (wire_overhead_bytes as f64 / srtp_only_wire.max(1) as f64) * 100.0;

            combined_overhead.push(CombinedOverheadCell {
                suite: suite_label.to_owned(),
                frame_label: frame_label.to_owned(),
                frame_bytes: size,
                srtp_only_ns,
                sframe_plus_srtp_ns,
                cpu_overhead_pct,
                srtp_only_wire_bytes: srtp_only_wire,
                sframe_plus_srtp_wire_bytes: sf_wire,
                wire_overhead_bytes,
                wire_overhead_pct,
            });
        }
    }

    let report = SFrameReport {
        suite: "sframe",
        provider: provider_name,
        fips_mode,
        frame_benchmarks,
        combined_overhead,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
