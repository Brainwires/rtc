//! `rtci-video` Receive Pipeline & Feature-Gated 720p Codec Matrix Benchmark.
//!
//! 1. Measures `ReceivePipeline` RTP packet->frame assembly throughput & latency for H.264, VP8,
//!    and AV1.
//! 2. Benchmarks all enabled & locally available video codecs (`video-vp8`, `video-av1`,
//!    `video-openh264`, `video-libvpx`, `video-dav1d`, `video-videotoolbox`) on synthetic 720p
//!    high-contrast desktop/text + motion frames, reporting FPS, encode/decode p50/p99 latency
//!    (ms), CPU%, peak RSS (MiB), bitrate (kbps), and Y-PSNR (dB).

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci_bench_ecosystem::{BenchArgs, SummaryStats, emit_outputs, process_usage};
use rtci_video::frame::{AssembledFrame, CodecHeader, VideoPacket};
use rtci_video::picture::{I420Buffer, psnr};
use rtci_video::{Codec, DecodeOutcome, ReceiveConfig, ReceivePipeline};
use serde::Serialize;

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 720;
const FPS: u32 = 30;
#[allow(dead_code)]
const BITRATE_BPS: u32 = 2_000_000;
const PACKETS_PER_FRAME: u16 = 8;

#[derive(Debug, Serialize)]
struct PipelineRow {
    codec: String,
    frames: usize,
    packets: usize,
    frames_per_s: f64,
    packets_per_s: f64,
    ns_per_packet: f64,
    us_per_frame: f64,
}

#[derive(Debug, Serialize)]
struct CodecRow {
    name: String,
    backend: String,
    available: bool,
    skip_reason: Option<String>,
    resolution: String,
    frames: usize,
    encode_fps: Option<f64>,
    encode_ms: Option<SummaryStats>,
    decode_fps: Option<f64>,
    decode_ms: Option<SummaryStats>,
    bitrate_kbps: Option<f64>,
    y_psnr_db: Option<f64>,
    cpu_pct: Option<f64>,
    peak_rss_mib: Option<f64>,
}

#[derive(Debug, Serialize)]
struct VideoReport {
    suite: &'static str,
    receive_pipeline: Vec<PipelineRow>,
    codec_matrix: Vec<CodecRow>,
}

fn make_h264_frame(base_seq: u16, ts: u32, arrival: Instant, keyframe: bool) -> Vec<VideoPacket> {
    let nal_type: u8 = if keyframe { 5 } else { 1 };
    (0..PACKETS_PER_FRAME)
        .map(|i| {
            let is_first = i == 0;
            let is_last = i + 1 == PACKETS_PER_FRAME;
            let mut payload = vec![0xAAu8; 1_150];
            payload[0] = (3 << 5) | 28;
            payload[1] =
                (if is_first { 0x80 } else { 0 }) | (if is_last { 0x40 } else { 0 }) | nal_type;
            VideoPacket {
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
            }
        })
        .collect()
}

fn make_vp8_frame(
    base_seq: u16,
    pic_id: u16,
    ts: u32,
    arrival: Instant,
    keyframe: bool,
) -> Vec<VideoPacket> {
    (0..PACKETS_PER_FRAME)
        .map(|i| {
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
                    payload[10] = (WIDTH as u16 & 0xFF) as u8;
                    payload[11] = ((WIDTH as u16 >> 8) & 0x3F) as u8;
                    payload[12] = (HEIGHT as u16 & 0xFF) as u8;
                    payload[13] = ((HEIGHT as u16 >> 8) & 0x3F) as u8;
                }
            }
            VideoPacket {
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
            }
        })
        .collect()
}

fn make_av1_frame(base_seq: u16, ts: u32, arrival: Instant, keyframe: bool) -> Vec<VideoPacket> {
    (0..PACKETS_PER_FRAME)
        .map(|i| {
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
            VideoPacket {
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
            }
        })
        .collect()
}

fn bench_receive_pipelines(quick: bool) -> Vec<PipelineRow> {
    let frames = if quick { 600 } else { 3_000 };
    let mut rows = Vec::new();
    for (label, codec) in [
        ("H.264", Codec::H264),
        ("VP8", Codec::Vp8),
        ("AV1", Codec::Av1),
    ] {
        let t0 = Instant::now();
        let mut pipe = ReceivePipeline::new(codec, t0, ReceiveConfig::default());
        let mut now = t0;
        let mut seq = 0u16;

        // Pre-build frames outside timed region so we measure pipeline assembly, not Vec allocs.
        let batches: Vec<(Instant, Vec<VideoPacket>)> = (0..frames)
            .map(|f| {
                now += Duration::from_millis(33);
                let ts = (f as u32).wrapping_mul(3_000);
                let is_kf = f % 60 == 0;
                let pkts = match codec {
                    Codec::H264 => make_h264_frame(seq, ts, now, is_kf),
                    Codec::Vp8 => make_vp8_frame(seq, (f & 0x7FFF) as u16, ts, now, is_kf),
                    Codec::Av1 => make_av1_frame(seq, ts, now, is_kf),
                    _ => unreachable!(),
                };
                seq = seq.wrapping_add(PACKETS_PER_FRAME);
                (now, pkts)
            })
            .collect();

        let start = Instant::now();
        let mut assembled = 0usize;
        for (arrival, pkts) in batches {
            for p in pkts {
                pipe.insert_packet(black_box(p));
            }
            let poll_at = arrival + Duration::from_millis(20);
            pipe.handle_timeout(poll_at);
            if let Some(req) = pipe.poll_frame(poll_at) {
                assembled += 1;
                black_box(req.frame.data().len());
                pipe.on_decoded(
                    poll_at,
                    req.token,
                    DecodeOutcome::Decoded {
                        width: WIDTH,
                        height: HEIGHT,
                        qp: None,
                        decode_time: Duration::from_millis(1),
                        request_key_frame: false,
                    },
                );
            }
        }
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs_f64();
        let total_pkts = frames * usize::from(PACKETS_PER_FRAME);
        black_box(assembled);
        rows.push(PipelineRow {
            codec: label.to_owned(),
            frames,
            packets: total_pkts,
            frames_per_s: frames as f64 / secs,
            packets_per_s: total_pkts as f64 / secs,
            ns_per_packet: secs * 1e9 / total_pkts as f64,
            us_per_frame: secs * 1e6 / frames as f64,
        });
    }
    rows
}

/// Generates synthetic 720p high-contrast desktop/text + motion frames in I420.
fn generate_desktop_motion_frames(count: usize) -> Vec<I420Buffer> {
    let (w, h) = (WIDTH as usize, HEIGHT as usize);
    let (cw, ch) = (w / 2, h / 2);
    let mut frames = Vec::with_capacity(count);

    for f in 0..count {
        let mut buf = I420Buffer::new(WIDTH, HEIGHT);
        let y_len = w * h;
        let uv_len = cw * ch;
        let (y_plane, rest) = buf.data.split_at_mut(y_len);
        let (u_plane, v_plane) = rest.split_at_mut(uv_len);

        // Dark desktop IDE canvas + subtle window grid + crisp high-contrast synthetic text rows.
        for y in 0..h {
            let row = &mut y_plane[y * w..(y + 1) * w];
            let is_topbar = y < 36;
            let is_grid_y = y % 64 == 0;
            let text_line = (60..620).contains(&y) && ((y - 60) % 24 < 12);
            let scroll_y = y.wrapping_add(f * 3);

            for (x, px) in row.iter_mut().enumerate() {
                if is_topbar {
                    *px = if x % 120 < 80 && (10..=26).contains(&y) {
                        220
                    } else {
                        42
                    };
                } else if is_grid_y || x % 64 == 0 {
                    *px = 58;
                } else if text_line && (48..760).contains(&x) {
                    // Crisp synthetic glyph-like blocks simulating high-contrast code/text.
                    let char_x = (x - 48) % 10;
                    let word = ((x - 48) / 10 + (scroll_y / 24) * 7) % 11;
                    if word != 0 && (1..=7).contains(&char_x) && ((x ^ scroll_y) & 3) != 0 {
                        *px = 240;
                    } else {
                        *px = 24;
                    }
                } else {
                    *px = 24;
                }
            }
        }

        // Moving video/preview tile on the right half (high-motion region).
        let box_w = 240usize;
        let box_h = 160usize;
        let bx = 800 + ((f * 11) % (w - 800 - box_w));
        let by = 80 + ((f * 7) % (h - 120 - box_h));
        for y in by..by + box_h {
            let row = &mut y_plane[y * w..(y + 1) * w];
            for (x, px) in row.iter_mut().enumerate().skip(bx).take(box_w) {
                let border = x < bx + 3 || x + 3 >= bx + box_w || y < by + 3 || y + 3 >= by + box_h;
                *px = if border {
                    250
                } else {
                    ((x.wrapping_sub(bx) + y.wrapping_sub(by) + f * 9) % 200 + 35) as u8
                };
            }
        }

        // Moving cursor crosshair.
        let cx = (120 + f * 17) % (w - 32);
        let cy = (100 + f * 13) % (h - 32);
        for d in 0..24usize {
            y_plane[(cy + d) * w + cx] = 255;
            y_plane[cy * w + (cx + d)] = 255;
        }

        // Chroma planes: neutral dark background + colored accent inside the moving tile.
        u_plane.fill(128);
        v_plane.fill(128);
        for cy_i in (by / 2)..((by + box_h) / 2).min(ch) {
            for cx_i in (bx / 2)..((bx + box_w) / 2).min(cw) {
                u_plane[cy_i * cw + cx_i] = 168;
                v_plane[cy_i * cw + cx_i] = 104;
            }
        }

        frames.push(buf);
    }
    frames
}

#[allow(dead_code)]
fn skipped_codec(name: &str, backend: &str, reason: impl Into<String>) -> CodecRow {
    CodecRow {
        name: name.to_owned(),
        backend: backend.to_owned(),
        available: false,
        skip_reason: Some(reason.into()),
        resolution: format!("{WIDTH}x{HEIGHT}"),
        frames: 0,
        encode_fps: None,
        encode_ms: None,
        decode_fps: None,
        decode_ms: None,
        bitrate_kbps: None,
        y_psnr_db: None,
        cpu_pct: None,
        peak_rss_mib: None,
    }
}

#[allow(dead_code)]
fn make_encoded_frame(
    codec: Codec,
    idx: usize,
    is_kf: bool,
    data: &[u8],
) -> rtci_video::EncodedFrame {
    let now = Instant::now();
    let ts = (idx as u32).wrapping_mul(3_000);
    rtci_video::EncodedFrame {
        frame: AssembledFrame {
            codec,
            payload_type: 96,
            ssrc: 1,
            rtp_timestamp: ts,
            first_sequence: idx as i64,
            last_sequence: idx as i64,
            packet_count: 1,
            first_arrival: now,
            last_arrival: now,
            retransmitted: false,
            end_of_picture: true,
            keyframe: is_kf,
            resolution: Some((WIDTH, HEIGHT)),
            header: CodecHeader::None,
            playout_delay_ms: None,
            data: Bytes::copy_from_slice(data),
        },
        id: idx as i64,
        references: if is_kf { vec![] } else { vec![idx as i64 - 1] },
        spatial_id: 0,
        temporal_id: 0,
        unwrapped_timestamp: i64::from(ts),
        layer_ids: Vec::new(),
    }
}

#[allow(dead_code)]
type EncodedChunk = (Vec<u8>, bool, usize);

#[allow(dead_code)]
fn run_encode_decode_pair<E, D>(
    name: &str,
    backend: &str,
    frames: &[I420Buffer],
    mut encoder: E,
    mut decoder: D,
) -> Result<(CodecRow, Vec<EncodedChunk>), String>
where
    E: rtci_video::encoder::VideoEncoder,
    D: rtci_video::decoder::VideoDecoder,
{
    let u0 = process_usage();
    let wall_start = Instant::now();

    let mut enc_lat_ms = Vec::with_capacity(frames.len());
    let mut encoded: Vec<(Vec<u8>, bool, usize)> = Vec::with_capacity(frames.len());
    let mut total_bytes = 0usize;

    let enc_wall_start = Instant::now();
    for (idx, frame) in frames.iter().enumerate() {
        let t0 = Instant::now();
        let view = frame.view();
        let res = encoder
            .encode(&view, idx == 0)
            .map_err(|e| format!("encode frame {idx}: {e}"))?;
        enc_lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        if let Some(pic) = res {
            total_bytes += pic.data.len();
            encoded.push((pic.data, pic.keyframe, pic.source_index as usize));
        }
    }
    let enc_wall = enc_wall_start.elapsed().as_secs_f64();

    let mut dec_lat_ms = Vec::with_capacity(encoded.len());
    let mut psnr_sum = 0.0f64;
    let mut psnr_count = 0usize;

    let dec_wall_start = Instant::now();
    for (idx, (data, is_kf, src_idx)) in encoded.iter().enumerate() {
        let ef = make_encoded_frame(Codec::Vp8, idx, *is_kf, data);
        let t0 = Instant::now();
        let decoded = decoder
            .decode(&ef)
            .map_err(|e| format!("decode frame {idx}: {e}"))?;
        dec_lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        if decoded.is_some()
            && let Some(pic) = decoder.picture()
            && let Some(src) = frames.get(*src_idx)
            && let Some(y_db) = psnr(&src.view(), &pic)
        {
            psnr_sum += y_db;
            psnr_count += 1;
        }
    }
    let dec_wall = dec_wall_start.elapsed().as_secs_f64();

    let total_wall = wall_start.elapsed().as_secs_f64().max(1e-9);
    let u1 = process_usage();
    let cpu_s = u1.cpu.saturating_sub(u0.cpu).as_secs_f64();
    let cpu_pct = (cpu_s / total_wall) * 100.0;
    let peak_rss_mib = u1.max_rss_bytes as f64 / (1024.0 * 1024.0);

    let dur_s = (frames.len() as f64) / f64::from(FPS);
    let bitrate_kbps = (total_bytes as f64 * 8.0) / dur_s / 1_000.0;

    let row = CodecRow {
        name: name.to_owned(),
        backend: backend.to_owned(),
        available: true,
        skip_reason: None,
        resolution: format!("{WIDTH}x{HEIGHT}"),
        frames: frames.len(),
        encode_fps: Some(frames.len() as f64 / enc_wall.max(1e-9)),
        encode_ms: Some(SummaryStats::from_values(enc_lat_ms)),
        decode_fps: Some(encoded.len() as f64 / dec_wall.max(1e-9)),
        decode_ms: Some(SummaryStats::from_values(dec_lat_ms)),
        bitrate_kbps: Some(bitrate_kbps),
        y_psnr_db: (psnr_count > 0).then(|| psnr_sum / psnr_count as f64),
        cpu_pct: Some(cpu_pct),
        peak_rss_mib: Some(peak_rss_mib),
    };
    Ok((row, encoded))
}

#[allow(unused_variables, clippy::vec_init_then_push)]
fn bench_codecs(quick: bool) -> Vec<CodecRow> {
    let frame_count = if quick { 15 } else { 45 };
    let frames = generate_desktop_motion_frames(frame_count);
    let mut rows = Vec::new();

    // 1. Pure-Rust VP8
    #[cfg(feature = "video-vp8")]
    {
        use rtci_video::codec::vp8::{Vp8Decoder, Vp8Encoder};
        match Vp8Encoder::new(WIDTH, HEIGHT, FPS, BITRATE_BPS) {
            Ok(enc) => match run_encode_decode_pair(
                "VP8 (pure Rust)",
                "vp8-encoder / vp8-decoder",
                &frames,
                enc,
                Vp8Decoder::new(),
            ) {
                Ok((row, _)) => rows.push(row),
                Err(e) => rows.push(skipped_codec("VP8 (pure Rust)", "vp8-encoder/decoder", e)),
            },
            Err(e) => rows.push(skipped_codec(
                "VP8 (pure Rust)",
                "vp8-encoder/decoder",
                e.to_string(),
            )),
        }
    }
    #[cfg(not(feature = "video-vp8"))]
    rows.push(skipped_codec(
        "VP8 (pure Rust)",
        "vp8-encoder/decoder",
        "feature `video-vp8` not enabled",
    ));

    // 2. Pure-Rust AV1 (rav1e / rav1d) — use fewer frames since rav1e without asm is slow at 720p
    #[cfg(feature = "video-av1")]
    let mut av1_encoded_for_dav1d: Option<Vec<(Vec<u8>, bool, usize)>> = None;
    #[cfg(feature = "video-av1")]
    {
        use rtci_video::codec::av1::{Av1Decoder, Av1Encoder};
        let av1_frames = &frames[..frames.len().min(if quick { 6 } else { 12 })];
        match (
            Av1Encoder::with_threads(WIDTH, HEIGHT, FPS, BITRATE_BPS, 10, 4),
            Av1Decoder::new(),
        ) {
            (Ok(enc), Ok(dec)) => match run_encode_decode_pair(
                "AV1 (pure Rust)",
                "rav1e (s=10) / rav1d",
                av1_frames,
                enc,
                dec,
            ) {
                Ok((row, encoded)) => {
                    av1_encoded_for_dav1d = Some(encoded);
                    rows.push(row);
                }
                Err(e) => rows.push(skipped_codec("AV1 (pure Rust)", "rav1e / rav1d", e)),
            },
            (Err(e), _) => rows.push(skipped_codec("AV1 (pure Rust)", "rav1e", e.to_string())),
            (_, Err(e)) => rows.push(skipped_codec("AV1 (pure Rust)", "rav1d", e.to_string())),
        }
    }
    #[cfg(not(feature = "video-av1"))]
    rows.push(skipped_codec(
        "AV1 (pure Rust)",
        "rav1e / rav1d",
        "feature `video-av1` not enabled",
    ));

    // 3. libvpx VP8 / VP9 (runtime dlopen)
    #[cfg(feature = "video-libvpx")]
    {
        use rtci_video::codec::libvpx::{VpxCodec, VpxDecoder, VpxEncoder};
        for (name, codec) in [
            ("VP8 (libvpx)", VpxCodec::Vp8),
            ("VP9 (libvpx)", VpxCodec::Vp9),
        ] {
            match (
                VpxEncoder::new(codec, WIDTH, HEIGHT, FPS, BITRATE_BPS),
                VpxDecoder::new(codec),
            ) {
                (Ok(enc), Ok(dec)) => {
                    match run_encode_decode_pair(name, "libvpx (dlopen)", &frames, enc, dec) {
                        Ok((row, _)) => rows.push(row),
                        Err(e) => rows.push(skipped_codec(name, "libvpx", e)),
                    }
                }
                (Err(e), _) => rows.push(skipped_codec(name, "libvpx", e.to_string())),
                (_, Err(e)) => rows.push(skipped_codec(name, "libvpx", e.to_string())),
            }
        }
    }

    // 4. OpenH264 (Cisco binary via OPENH264_LIB env var)
    #[cfg(feature = "video-openh264")]
    {
        use rtci_video::codec::openh264::{H264Decoder, H264Encoder};
        if let Ok(path) = std::env::var("OPENH264_LIB") {
            match (
                H264Encoder::with_library(&path, WIDTH, HEIGHT, FPS, BITRATE_BPS),
                H264Decoder::with_library(&path),
            ) {
                (Ok(enc), Ok(dec)) => match run_encode_decode_pair(
                    "H.264 (OpenH264)",
                    "Cisco OpenH264 (dlopen)",
                    &frames,
                    enc,
                    dec,
                ) {
                    Ok((row, _)) => rows.push(row),
                    Err(e) => rows.push(skipped_codec("H.264 (OpenH264)", "OpenH264", e)),
                },
                (Err(e), _) => {
                    rows.push(skipped_codec("H.264 (OpenH264)", "OpenH264", e.to_string()))
                }
                (_, Err(e)) => {
                    rows.push(skipped_codec("H.264 (OpenH264)", "OpenH264", e.to_string()))
                }
            }
        } else {
            rows.push(skipped_codec(
                "H.264 (OpenH264)",
                "Cisco OpenH264",
                "OPENH264_LIB not set",
            ));
        }
    }

    // 5. dav1d AV1 decode (runtime dlopen, reuses rav1e bitstream if available)
    #[cfg(all(feature = "video-dav1d", feature = "video-av1"))]
    {
        use rtci_video::codec::dav1d::Dav1dDecoder;
        use rtci_video::decoder::VideoDecoder;
        if let Some(ref encoded) = av1_encoded_for_dav1d {
            match Dav1dDecoder::new() {
                Ok(mut dec) => {
                    let u0 = process_usage();
                    let t_start = Instant::now();
                    let mut lat_ms = Vec::with_capacity(encoded.len());
                    let mut psnr_sum = 0.0f64;
                    let mut psnr_n = 0usize;
                    let mut ok = true;
                    for (idx, (data, is_kf, src_idx)) in encoded.iter().enumerate() {
                        let ef = make_encoded_frame(Codec::Av1, idx, *is_kf, data);
                        let t0 = Instant::now();
                        match dec.decode(&ef) {
                            Ok(Some(_)) => {
                                lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
                                if let Some(pic) = dec.picture()
                                    && let Some(src) = frames.get(*src_idx)
                                    && let Some(y) = psnr(&src.view(), &pic)
                                {
                                    psnr_sum += y;
                                    psnr_n += 1;
                                }
                            }
                            Ok(None) => lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0),
                            Err(e) => {
                                rows.push(skipped_codec(
                                    "AV1 decode (dav1d)",
                                    "libdav1d",
                                    e.to_string(),
                                ));
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        let wall = t_start.elapsed().as_secs_f64().max(1e-9);
                        let u1 = process_usage();
                        rows.push(CodecRow {
                            name: "AV1 decode (dav1d)".to_owned(),
                            backend: "libdav1d (dlopen)".to_owned(),
                            available: true,
                            skip_reason: None,
                            resolution: format!("{WIDTH}x{HEIGHT}"),
                            frames: encoded.len(),
                            encode_fps: None,
                            encode_ms: None,
                            decode_fps: Some(encoded.len() as f64 / wall),
                            decode_ms: Some(SummaryStats::from_values(lat_ms)),
                            bitrate_kbps: None,
                            y_psnr_db: (psnr_n > 0).then(|| psnr_sum / psnr_n as f64),
                            cpu_pct: Some(
                                u1.cpu.saturating_sub(u0.cpu).as_secs_f64() / wall * 100.0,
                            ),
                            peak_rss_mib: Some(u1.max_rss_bytes as f64 / (1024.0 * 1024.0)),
                        });
                    }
                }
                Err(e) => rows.push(skipped_codec(
                    "AV1 decode (dav1d)",
                    "libdav1d",
                    e.to_string(),
                )),
            }
        }
    }

    // 6. VideoToolbox hardware H.264 & HEVC (macOS)
    #[cfg(all(feature = "video-videotoolbox", target_os = "macos"))]
    {
        use rtci_video::codec::videotoolbox::{
            VideoToolboxCodec, VideoToolboxDecoder, VideoToolboxEncoder,
        };
        for (name, codec) in [
            ("H.264 (VideoToolbox HW)", VideoToolboxCodec::H264),
            ("HEVC (VideoToolbox HW)", VideoToolboxCodec::Hevc),
        ] {
            match (
                VideoToolboxEncoder::new(codec, WIDTH, HEIGHT, FPS, BITRATE_BPS),
                VideoToolboxDecoder::new(codec),
            ) {
                (Ok(enc), Ok(dec)) => {
                    match run_encode_decode_pair(name, "Apple VideoToolbox", &frames, enc, dec) {
                        Ok((row, _)) => rows.push(row),
                        Err(e) => rows.push(skipped_codec(name, "Apple VideoToolbox", e)),
                    }
                }
                (Err(e), _) => rows.push(skipped_codec(name, "Apple VideoToolbox", e.to_string())),
                (_, Err(e)) => rows.push(skipped_codec(name, "Apple VideoToolbox", e.to_string())),
            }
        }
    }

    rows
}

fn render_markdown(report: &VideoReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### `rtci-video` Receive Pipeline & 720p Codec Matrix\n"
    );
    let _ = writeln!(
        md,
        "#### `ReceivePipeline` RTP Packet → Frame Assembly ({PACKETS_PER_FRAME} pkts/frame)\n"
    );
    let _ = writeln!(
        md,
        "| Codec | Frames / s | Packets / s | ns / packet | µs / frame |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|");
    for r in &report.receive_pipeline {
        let _ = writeln!(
            md,
            "| {} | {:.0} | {:.0} | {:.1} | {:.2} |",
            r.codec, r.frames_per_s, r.packets_per_s, r.ns_per_packet, r.us_per_frame
        );
    }

    let _ = writeln!(
        md,
        "\n#### 720p High-Contrast Desktop/Text + Motion Codec Matrix ({WIDTH}×{HEIGHT} @ {FPS} fps)\n"
    );
    let _ = writeln!(
        md,
        "| Codec | Backend | Enc FPS | Enc p50 / p99 (ms) | Dec FPS | Dec p50 / p99 (ms) | Y-PSNR (dB) | CPU% | Peak RSS (MiB) |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|---:|");
    for c in &report.codec_matrix {
        if !c.available {
            let reason = c.skip_reason.as_deref().unwrap_or("unavailable");
            let _ = writeln!(
                md,
                "| {} | {} | *skipped ({})* | — | — | — | — | — | — |",
                c.name, c.backend, reason
            );
            continue;
        }
        let enc_fps = c
            .encode_fps
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_owned());
        let enc_lat = c
            .encode_ms
            .map(|s| format!("{:.2} / {:.2}", s.p50, s.p99))
            .unwrap_or_else(|| "—".to_owned());
        let dec_fps = c
            .decode_fps
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_owned());
        let dec_lat = c
            .decode_ms
            .map(|s| format!("{:.2} / {:.2}", s.p50, s.p99))
            .unwrap_or_else(|| "—".to_owned());
        let y_psnr = c
            .y_psnr_db
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "—".to_owned());
        let cpu = c
            .cpu_pct
            .map(|v| format!("{v:.0}%"))
            .unwrap_or_else(|| "—".to_owned());
        let rss = c
            .peak_rss_mib
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_owned());
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            c.name, c.backend, enc_fps, enc_lat, dec_fps, dec_lat, y_psnr, cpu, rss
        );
    }
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let receive_pipeline = bench_receive_pipelines(args.quick);
    let codec_matrix = bench_codecs(args.quick);

    let report = VideoReport {
        suite: "video",
        receive_pipeline,
        codec_matrix,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
