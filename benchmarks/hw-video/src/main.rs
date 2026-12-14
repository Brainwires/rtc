//! Hardware vs. Software Video Codec Matrix Benchmark for `rtci-video`.
//!
//! Generates deterministic synthetic I420 test content (`screen` high-contrast terminal/UI glyphs
//! + scrolling viewport + cursor, and `camera` smooth gradients + moving textured blocks) with
//! zero external video files, and benchmarks all compiled & host-available hardware and software
//! codecs across configurable resolutions, framerates, and target bitrates.
//!
//! Reports sustained encode FPS, real-time factor (`achieved_fps / target_fps`), encode and decode
//! latency `p50 / p95 / p99` (ms), achieved vs. target bitrate (kbps), process CPU %, peak RSS
//! (MiB), luma Y-PSNR (dB), and 8×8 windowed Y-SSIM (0.0–1.0).

mod metrics;
mod patterns;

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use bytes::Bytes;
use metrics::{SummaryStats, process_usage, y_psnr, y_ssim};
use patterns::{ContentPattern, generate_frames};
use rtci_video::Codec;
use rtci_video::codec::hw::{HwBackend, HwCodec, open_hardware_encoder, probe_hardware_backends};
use rtci_video::decoder::VideoDecoder;
use rtci_video::encoder::VideoEncoder;
use rtci_video::frame::{AssembledFrame, CodecHeader};
use rtci_video::picture::I420Buffer;
use serde::Serialize;

const ALL_BACKENDS: &[&str] = &[
    "videotoolbox-h264-baseline",
    "videotoolbox-h264-high",
    "videotoolbox-h264-high-qp30",
    "vaapi-h264",
    "nvenc-h264",
    "mediafoundation-h264",
    "libvpx-vp8",
    "libvpx-vp9",
    "openh264",
    "vp8-rust",
    "rav1e-av1",
];

#[derive(Debug, Clone, Copy)]
struct ResSpec {
    width: u32,
    height: u32,
    fps: u32,
}

impl ResSpec {
    fn label(self) -> String {
        format!("{}x{}@{}", self.width, self.height, self.fps)
    }

    fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (dims, fps_s) = s
            .split_once('@')
            .ok_or_else(|| format!("expected WxH@FPS, got '{s}'"))?;
        let (w_s, h_s) = dims
            .split_once('x')
            .or_else(|| dims.split_once('X'))
            .ok_or_else(|| format!("expected WxH@FPS, got '{s}'"))?;
        let width: u32 = w_s.parse().map_err(|_| format!("invalid width in '{s}'"))?;
        let height: u32 = h_s
            .parse()
            .map_err(|_| format!("invalid height in '{s}'"))?;
        let fps: u32 = fps_s.parse().map_err(|_| format!("invalid fps in '{s}'"))?;
        if width < 64 || height < 64 || fps == 0 {
            return Err(format!("invalid resolution spec '{s}'"));
        }
        Ok(Self { width, height, fps })
    }
}

#[derive(Debug, Clone)]
struct Cli {
    resolutions: Vec<ResSpec>,
    bitrates_kbps: Vec<u32>,
    contents: Vec<ContentPattern>,
    backends: Vec<String>,
    frames_override: Option<usize>,
    quick: bool,
    json_out: Option<PathBuf>,
    md_out: Option<PathBuf>,
}

impl Cli {
    fn parse() -> Result<Self, String> {
        let mut resolutions = vec![
            ResSpec {
                width: 1280,
                height: 720,
                fps: 30,
            },
            ResSpec {
                width: 1920,
                height: 1080,
                fps: 60,
            },
            ResSpec {
                width: 3840,
                height: 2160,
                fps: 30,
            },
        ];
        let mut bitrates_kbps = vec![1500, 4000, 8000];
        let mut contents = vec![ContentPattern::Screen, ContentPattern::Camera];
        let mut backends: Vec<String> = ALL_BACKENDS.iter().map(|s| (*s).to_owned()).collect();
        let mut frames_override = None;
        let mut quick = false;
        let mut json_out = None;
        let mut md_out = None;

        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--resolutions" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "--resolutions requires a value".to_owned())?;
                    resolutions = v
                        .split(',')
                        .filter(|s| !s.trim().is_empty())
                        .map(ResSpec::parse)
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "--bitrates" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "--bitrates requires a value".to_owned())?;
                    bitrates_kbps = v
                        .split(',')
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| {
                            s.trim()
                                .parse::<u32>()
                                .map_err(|_| format!("invalid bitrate '{s}'"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "--content" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "--content requires a value".to_owned())?;
                    contents = v
                        .split(',')
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| {
                            ContentPattern::parse(s)
                                .ok_or_else(|| format!("unknown content pattern '{s}'"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                }
                "--backends" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "--backends requires a value".to_owned())?;
                    if v.trim() != "all" {
                        let list: Vec<String> = v
                            .split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect();
                        for b in &list {
                            if !ALL_BACKENDS.contains(&b.as_str()) {
                                return Err(format!(
                                    "unknown backend '{b}'; valid: {}",
                                    ALL_BACKENDS.join(", ")
                                ));
                            }
                        }
                        backends = list;
                    }
                }
                "--frames" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "--frames requires a value".to_owned())?;
                    frames_override = Some(
                        v.parse::<usize>()
                            .map_err(|_| format!("invalid --frames '{v}'"))?,
                    );
                }
                "--quick" => quick = true,
                "--json" => {
                    json_out = Some(PathBuf::from(
                        it.next()
                            .ok_or_else(|| "--json requires a path".to_owned())?,
                    ));
                }
                "--md" => {
                    md_out = Some(PathBuf::from(
                        it.next().ok_or_else(|| "--md requires a path".to_owned())?,
                    ));
                }
                "--help" | "-h" => {
                    eprintln!(
                        "Usage: rtci-bench-hw-video [--quick] [--frames N] \
                         [--resolutions 1280x720@30,1920x1080@60,3840x2160@30] \
                         [--bitrates 1500,4000,8000] [--content screen,camera] \
                         [--backends all|...] [--json PATH] [--md PATH]"
                    );
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument '{other}'")),
            }
        }

        if resolutions.is_empty() || bitrates_kbps.is_empty() || contents.is_empty() {
            return Err("resolutions, bitrates, and content must be non-empty".to_owned());
        }

        Ok(Self {
            resolutions,
            bitrates_kbps,
            contents,
            backends,
            frames_override,
            quick,
            json_out,
            md_out,
        })
    }
}

#[derive(Debug, Serialize)]
struct HwProbeEntry {
    backend: String,
    available: bool,
    library: Option<String>,
}

#[derive(Debug, Serialize)]
struct MatrixRow {
    backend: String,
    display_name: String,
    codec: String,
    category: String,
    is_hardware: Option<bool>,
    content: String,
    resolution: String,
    width: u32,
    height: u32,
    target_fps: u32,
    target_bitrate_kbps: u32,
    frames: usize,
    status: String,
    reason: Option<String>,
    encode_fps: Option<f64>,
    realtime_factor: Option<f64>,
    encode_ms: Option<SummaryStats>,
    decode_fps: Option<f64>,
    decode_ms: Option<SummaryStats>,
    achieved_bitrate_kbps: Option<f64>,
    cpu_pct: Option<f64>,
    peak_rss_mib: Option<f64>,
    y_psnr_db: Option<f64>,
    y_ssim: Option<f64>,
}

#[derive(Debug, Serialize)]
struct HwVideoReport {
    suite: &'static str,
    profile: String,
    os: String,
    arch: String,
    open_hardware_h264: String,
    hardware_probes: Vec<HwProbeEntry>,
    results: Vec<MatrixRow>,
}

struct BackendMeta {
    id: &'static str,
    display_name: &'static str,
    codec_label: &'static str,
    rtp_codec: Codec,
    category: &'static str,
}

fn backend_meta(id: &str) -> BackendMeta {
    match id {
        "videotoolbox-h264-baseline" => BackendMeta {
            id: "videotoolbox-h264-baseline",
            display_name: "VideoToolbox H.264 (Baseline)",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "videotoolbox-h264-high" => BackendMeta {
            id: "videotoolbox-h264-high",
            display_name: "VideoToolbox H.264 (High)",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "videotoolbox-h264-high-qp30" => BackendMeta {
            id: "videotoolbox-h264-high-qp30",
            display_name: "VideoToolbox H.264 (High + QP≤30)",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "vaapi-h264" => BackendMeta {
            id: "vaapi-h264",
            display_name: "VA-API H.264",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "nvenc-h264" => BackendMeta {
            id: "nvenc-h264",
            display_name: "NVENC H.264",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "mediafoundation-h264" => BackendMeta {
            id: "mediafoundation-h264",
            display_name: "MediaFoundation H.264",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "hw",
        },
        "libvpx-vp8" => BackendMeta {
            id: "libvpx-vp8",
            display_name: "libvpx VP8",
            codec_label: "VP8",
            rtp_codec: Codec::Vp8,
            category: "sw",
        },
        "libvpx-vp9" => BackendMeta {
            id: "libvpx-vp9",
            display_name: "libvpx VP9",
            codec_label: "VP9",
            rtp_codec: Codec::Vp9,
            category: "sw",
        },
        "openh264" => BackendMeta {
            id: "openh264",
            display_name: "OpenH264 (Cisco)",
            codec_label: "H.264",
            rtp_codec: Codec::H264,
            category: "sw",
        },
        "vp8-rust" => BackendMeta {
            id: "vp8-rust",
            display_name: "VP8 (pure Rust)",
            codec_label: "VP8",
            rtp_codec: Codec::Vp8,
            category: "sw",
        },
        "rav1e-av1" => BackendMeta {
            id: "rav1e-av1",
            display_name: "rav1e AV1 (pure Rust)",
            codec_label: "AV1",
            rtp_codec: Codec::Av1,
            category: "sw",
        },
        _ => unreachable!("validated backend id"),
    }
}

fn hw_backend_name(b: HwBackend) -> &'static str {
    match b {
        HwBackend::VideoToolbox => "VideoToolbox",
        HwBackend::VaApi => "VA-API",
        HwBackend::NvCodec => "NVENC",
        HwBackend::MediaFoundation => "MediaFoundation",
        _ => "Unknown",
    }
}

enum OpenOutcome {
    Ready {
        encoder: Box<dyn VideoEncoder>,
        decoder: Option<Box<dyn VideoDecoder>>,
        is_hardware: Option<bool>,
    },
    Unavailable(String),
}

#[allow(dead_code)]
fn try_open_h264_fallback_decoder() -> Option<Box<dyn VideoDecoder>> {
    #[cfg(feature = "openh264")]
    if let Ok(path) = std::env::var("OPENH264_LIB")
        && let Ok(dec) = rtci_video::codec::openh264::H264Decoder::with_library(&path)
    {
        return Some(Box::new(dec));
    }
    None
}

fn open_backend(id: &str, res: ResSpec, bitrate_kbps: u32) -> OpenOutcome {
    let bps = bitrate_kbps.saturating_mul(1_000);
    match id {
        "videotoolbox-h264-baseline" | "videotoolbox-h264-high" | "videotoolbox-h264-high-qp30" => {
            #[cfg(all(feature = "videotoolbox", target_os = "macos"))]
            {
                use rtci_video::codec::videotoolbox::{
                    VideoToolboxCodec, VideoToolboxDecoder, VideoToolboxEncoder,
                    VideoToolboxEncoderConfig, VideoToolboxH264Profile,
                };
                let mut cfg = VideoToolboxEncoderConfig::new(
                    VideoToolboxCodec::H264,
                    res.width,
                    res.height,
                    res.fps,
                    bps,
                );
                cfg = match id {
                    "videotoolbox-h264-baseline" => {
                        cfg.with_h264_profile(VideoToolboxH264Profile::ConstrainedBaseline)
                    }
                    "videotoolbox-h264-high" => {
                        cfg.with_h264_profile(VideoToolboxH264Profile::High)
                    }
                    "videotoolbox-h264-high-qp30" => cfg
                        .with_h264_profile(VideoToolboxH264Profile::High)
                        .with_max_frame_qp(30),
                    _ => unreachable!(),
                };
                match (
                    VideoToolboxEncoder::with_config(cfg),
                    VideoToolboxDecoder::new(VideoToolboxCodec::H264),
                ) {
                    (Ok(enc), Ok(dec)) => {
                        let hw = enc.is_hardware();
                        OpenOutcome::Ready {
                            encoder: Box::new(enc),
                            decoder: Some(Box::new(dec)),
                            is_hardware: Some(hw),
                        }
                    }
                    (Err(e), _) => OpenOutcome::Unavailable(e.to_string()),
                    (_, Err(e)) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(all(feature = "videotoolbox", target_os = "macos")))]
            {
                let _ = bps;
                OpenOutcome::Unavailable(format!(
                    "VideoToolbox requires macOS (host is {})",
                    std::env::consts::OS
                ))
            }
        }
        "vaapi-h264" => {
            #[cfg(all(feature = "vaapi", target_os = "linux"))]
            {
                use rtci_video::codec::vaapi::{VaApiCodec, VaApiEncoder};
                match VaApiEncoder::new(VaApiCodec::H264, res.width, res.height, res.fps, bps) {
                    Ok(enc) => OpenOutcome::Ready {
                        encoder: Box::new(enc),
                        decoder: try_open_h264_fallback_decoder(),
                        is_hardware: Some(true),
                    },
                    Err(e) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(all(feature = "vaapi", target_os = "linux")))]
            {
                OpenOutcome::Unavailable(format!(
                    "VA-API requires Linux with /dev/dri/renderD* + libva (host is {})",
                    std::env::consts::OS
                ))
            }
        }
        "nvenc-h264" => {
            #[cfg(all(feature = "nvcodec", any(target_os = "linux", target_os = "windows")))]
            {
                use rtci_video::codec::nvcodec::{NvEncCodec, NvEncEncoder};
                match NvEncEncoder::new(NvEncCodec::H264, res.width, res.height, res.fps, bps) {
                    Ok(enc) => OpenOutcome::Ready {
                        encoder: Box::new(enc),
                        decoder: try_open_h264_fallback_decoder(),
                        is_hardware: Some(true),
                    },
                    Err(e) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(all(feature = "nvcodec", any(target_os = "linux", target_os = "windows"))))]
            {
                OpenOutcome::Unavailable(format!(
                    "NVENC requires Linux/Windows with NVIDIA GPU + libnvidia-encode (host is {})",
                    std::env::consts::OS
                ))
            }
        }
        "mediafoundation-h264" => {
            #[cfg(all(feature = "mediafoundation", target_os = "windows"))]
            {
                use rtci_video::codec::mediafoundation::{
                    MediaFoundationCodec, MediaFoundationDecoder, MediaFoundationEncoder,
                };
                match (
                    MediaFoundationEncoder::new(
                        MediaFoundationCodec::H264,
                        res.width,
                        res.height,
                        res.fps,
                        bps,
                    ),
                    MediaFoundationDecoder::new(MediaFoundationCodec::H264),
                ) {
                    (Ok(enc), Ok(dec)) => OpenOutcome::Ready {
                        encoder: Box::new(enc),
                        decoder: Some(Box::new(dec)),
                        is_hardware: Some(true),
                    },
                    (Err(e), _) => OpenOutcome::Unavailable(e.to_string()),
                    (_, Err(e)) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(all(feature = "mediafoundation", target_os = "windows")))]
            {
                OpenOutcome::Unavailable(format!(
                    "MediaFoundation requires Windows (host is {})",
                    std::env::consts::OS
                ))
            }
        }
        "libvpx-vp8" | "libvpx-vp9" => {
            #[cfg(feature = "libvpx")]
            {
                use rtci_video::codec::libvpx::{VpxCodec, VpxDecoder, VpxEncoder};
                let codec = if id == "libvpx-vp8" {
                    VpxCodec::Vp8
                } else {
                    VpxCodec::Vp9
                };
                match (
                    VpxEncoder::new(codec, res.width, res.height, res.fps, bps),
                    VpxDecoder::new(codec),
                ) {
                    (Ok(enc), Ok(dec)) => OpenOutcome::Ready {
                        encoder: Box::new(enc),
                        decoder: Some(Box::new(dec)),
                        is_hardware: Some(false),
                    },
                    (Err(e), _) => OpenOutcome::Unavailable(e.to_string()),
                    (_, Err(e)) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(feature = "libvpx"))]
            OpenOutcome::Unavailable("feature `libvpx` not compiled".to_owned())
        }
        "openh264" => {
            #[cfg(feature = "openh264")]
            {
                use rtci_video::codec::openh264::{H264Decoder, H264Encoder};
                match std::env::var("OPENH264_LIB") {
                    Ok(path) if !path.trim().is_empty() => match (
                        H264Encoder::with_library(&path, res.width, res.height, res.fps, bps),
                        H264Decoder::with_library(&path),
                    ) {
                        (Ok(enc), Ok(dec)) => OpenOutcome::Ready {
                            encoder: Box::new(enc),
                            decoder: Some(Box::new(dec)),
                            is_hardware: Some(false),
                        },
                        (Err(e), _) => OpenOutcome::Unavailable(e.to_string()),
                        (_, Err(e)) => OpenOutcome::Unavailable(e.to_string()),
                    },
                    _ => OpenOutcome::Unavailable("OPENH264_LIB not set".to_owned()),
                }
            }
            #[cfg(not(feature = "openh264"))]
            OpenOutcome::Unavailable("feature `openh264` not compiled".to_owned())
        }
        "vp8-rust" => {
            #[cfg(feature = "vp8")]
            {
                use rtci_video::codec::vp8::{Vp8Decoder, Vp8Encoder};
                match Vp8Encoder::new(res.width, res.height, res.fps, bps) {
                    Ok(enc) => {
                        let mut dec = Vp8Decoder::new();
                        dec.set_max_pixels(
                            (u64::from(res.width) * u64::from(res.height)).max(1920 * 1088),
                        );
                        OpenOutcome::Ready {
                            encoder: Box::new(enc),
                            decoder: Some(Box::new(dec)),
                            is_hardware: Some(false),
                        }
                    }
                    Err(e) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(feature = "vp8"))]
            OpenOutcome::Unavailable("feature `vp8` not compiled".to_owned())
        }
        "rav1e-av1" => {
            #[cfg(feature = "av1")]
            {
                use rtci_video::codec::av1::{Av1Decoder, Av1Encoder};
                let dec: Option<Box<dyn VideoDecoder>> = {
                    #[cfg(feature = "dav1d")]
                    {
                        rtci_video::codec::dav1d::Dav1dDecoder::new()
                            .ok()
                            .map(|d| Box::new(d) as Box<dyn VideoDecoder>)
                            .or_else(|| {
                                Av1Decoder::new()
                                    .ok()
                                    .map(|d| Box::new(d) as Box<dyn VideoDecoder>)
                            })
                    }
                    #[cfg(not(feature = "dav1d"))]
                    {
                        Av1Decoder::new()
                            .ok()
                            .map(|d| Box::new(d) as Box<dyn VideoDecoder>)
                    }
                };
                match Av1Encoder::with_threads(res.width, res.height, res.fps, bps, 10, 4) {
                    Ok(enc) => OpenOutcome::Ready {
                        encoder: Box::new(enc),
                        decoder: dec,
                        is_hardware: Some(false),
                    },
                    Err(e) => OpenOutcome::Unavailable(e.to_string()),
                }
            }
            #[cfg(not(feature = "av1"))]
            OpenOutcome::Unavailable("feature `av1` not compiled".to_owned())
        }
        _ => OpenOutcome::Unavailable(format!("unknown backend '{id}'")),
    }
}

fn make_encoded_frame(
    codec: Codec,
    width: u32,
    height: u32,
    fps: u32,
    idx: usize,
    is_kf: bool,
    data: &[u8],
) -> rtci_video::EncodedFrame {
    let now = Instant::now();
    let step = 90_000u32 / fps.max(1);
    let ts = (idx as u32).wrapping_mul(step);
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
            resolution: Some((width, height)),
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

fn na_row(
    meta: &BackendMeta,
    content: &str,
    resolution: &str,
    width: u32,
    height: u32,
    target_fps: u32,
    target_bitrate_kbps: u32,
    reason: String,
) -> MatrixRow {
    MatrixRow {
        backend: meta.id.to_owned(),
        display_name: meta.display_name.to_owned(),
        codec: meta.codec_label.to_owned(),
        category: meta.category.to_owned(),
        is_hardware: if meta.category == "hw" {
            Some(true)
        } else {
            Some(false)
        },
        content: content.to_owned(),
        resolution: resolution.to_owned(),
        width,
        height,
        target_fps,
        target_bitrate_kbps,
        frames: 0,
        status: "na".to_owned(),
        reason: Some(reason),
        encode_fps: None,
        realtime_factor: None,
        encode_ms: None,
        decode_fps: None,
        decode_ms: None,
        achieved_bitrate_kbps: None,
        cpu_pct: None,
        peak_rss_mib: None,
        y_psnr_db: None,
        y_ssim: None,
    }
}

fn frame_count_for(backend_id: &str, res: ResSpec, cli: &Cli) -> Option<usize> {
    let pixels = u64::from(res.width) * u64::from(res.height);
    if backend_id == "rav1e-av1" {
        if pixels > 1920 * 1080 {
            // Pure-Rust rav1e without assembly is intended for 720p/1080p quick frames only.
            return None;
        }
        // rav1e buffers AV1_ENCODER_DELAY (4) frames before emitting its first packet, so feed
        // >4 frames so real encoded frames are timed, decoded, and measured for PSNR/SSIM.
        return Some(if cli.quick {
            if pixels <= 1280 * 720 { 8 } else { 7 }
        } else if pixels <= 1280 * 720 {
            12
        } else {
            9
        });
    }
    if backend_id == "vp8-rust" && pixels > 1920 * 1080 {
        return Some(if cli.quick { 4 } else { 8 });
    }
    if let Some(n) = cli.frames_override {
        return Some(n.max(2));
    }
    if cli.quick {
        Some(if pixels > 1920 * 1080 { 12 } else { 20 })
    } else {
        Some(if pixels > 1920 * 1080 { 30 } else { 60 })
    }
}

fn run_cell(
    meta: &BackendMeta,
    pattern: ContentPattern,
    res: ResSpec,
    bitrate_kbps: u32,
    frames: &[I420Buffer],
    mut encoder: Box<dyn VideoEncoder>,
    mut decoder: Option<Box<dyn VideoDecoder>>,
    is_hardware: Option<bool>,
) -> MatrixRow {
    let u0 = process_usage();
    let total_start = Instant::now();

    let mut enc_lat_ms = Vec::with_capacity(frames.len());
    let mut encoded: Vec<(Vec<u8>, bool, usize)> = Vec::with_capacity(frames.len());
    let mut total_bytes: usize = 0;

    let enc_start = Instant::now();
    for (idx, frame) in frames.iter().enumerate() {
        let t0 = Instant::now();
        let view = frame.view();
        match encoder.encode(&view, idx == 0) {
            Ok(Some(pic)) => {
                enc_lat_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
                total_bytes += pic.data.len();
                let src_idx = (pic.source_index as usize).min(frames.len().saturating_sub(1));
                encoded.push((pic.data, pic.keyframe, src_idx));
            }
            Ok(None) => {
                // Buffering/lookahead call (e.g., rav1e's initial AV1_ENCODER_DELAY frames);
                // omit from per-frame encode latency so p50 reflects real encoded frames.
            }
            Err(e) => {
                return MatrixRow {
                    status: "error".to_owned(),
                    reason: Some(format!("encode frame {idx}: {e}")),
                    ..na_row(
                        meta,
                        pattern.as_str(),
                        &res.label(),
                        res.width,
                        res.height,
                        res.fps,
                        bitrate_kbps,
                        String::new(),
                    )
                };
            }
        }
    }
    let enc_wall = enc_start.elapsed().as_secs_f64().max(1e-9);

    let mut decode_fps = None;
    let mut decode_ms = None;
    let mut y_psnr_avg = None;
    let mut y_ssim_avg = None;

    if let Some(ref mut dec) = decoder
        && !encoded.is_empty()
    {
        let mut dec_lat = Vec::with_capacity(encoded.len());
        let mut psnr_sum = 0.0f64;
        let mut ssim_sum = 0.0f64;
        let mut quality_n = 0usize;

        let dec_start = Instant::now();
        for (idx, (data, is_kf, src_idx)) in encoded.iter().enumerate() {
            let ef = make_encoded_frame(
                meta.rtp_codec,
                res.width,
                res.height,
                res.fps,
                idx,
                *is_kf,
                data,
            );
            let t0 = Instant::now();
            match dec.decode(&ef) {
                Ok(decoded) => {
                    dec_lat.push(t0.elapsed().as_secs_f64() * 1_000.0);
                    if decoded.is_some()
                        && let Some(pic) = dec.picture()
                        && let Some(src) = frames.get(*src_idx)
                    {
                        if let Some(p) = y_psnr(&src.view(), &pic) {
                            psnr_sum += p;
                        }
                        if let Some(s) = y_ssim(&src.view(), &pic) {
                            ssim_sum += s;
                        }
                        quality_n += 1;
                    }
                }
                Err(e) => {
                    return MatrixRow {
                        status: "error".to_owned(),
                        reason: Some(format!("decode frame {idx}: {e}")),
                        ..na_row(
                            meta,
                            pattern.as_str(),
                            &res.label(),
                            res.width,
                            res.height,
                            res.fps,
                            bitrate_kbps,
                            String::new(),
                        )
                    };
                }
            }
        }
        let dec_wall = dec_start.elapsed().as_secs_f64().max(1e-9);
        decode_fps = Some(encoded.len() as f64 / dec_wall);
        decode_ms = Some(SummaryStats::from_values(dec_lat));
        if quality_n > 0 {
            y_psnr_avg = Some(psnr_sum / quality_n as f64);
            y_ssim_avg = Some(ssim_sum / quality_n as f64);
        }
    }

    let total_wall = total_start.elapsed().as_secs_f64().max(1e-9);
    let u1 = process_usage();
    let cpu_pct = (u1.cpu.saturating_sub(u0.cpu).as_secs_f64() / total_wall) * 100.0;
    let peak_rss_mib = u1.max_rss_bytes as f64 / (1024.0 * 1024.0);

    let emitted_count = encoded.len().max(1);
    let encode_fps = emitted_count as f64 / enc_wall;
    let realtime_factor = encode_fps / f64::from(res.fps);
    let media_dur_s = emitted_count as f64 / f64::from(res.fps);
    let achieved_bitrate_kbps = (total_bytes as f64 * 8.0) / media_dur_s / 1_000.0;

    MatrixRow {
        backend: meta.id.to_owned(),
        display_name: meta.display_name.to_owned(),
        codec: meta.codec_label.to_owned(),
        category: meta.category.to_owned(),
        is_hardware,
        content: pattern.as_str().to_owned(),
        resolution: res.label(),
        width: res.width,
        height: res.height,
        target_fps: res.fps,
        target_bitrate_kbps: bitrate_kbps,
        frames: frames.len(),
        status: "ok".to_owned(),
        reason: None,
        encode_fps: Some(encode_fps),
        realtime_factor: Some(realtime_factor),
        encode_ms: Some(SummaryStats::from_values(enc_lat_ms)),
        decode_fps,
        decode_ms,
        achieved_bitrate_kbps: Some(achieved_bitrate_kbps),
        cpu_pct: Some(cpu_pct),
        peak_rss_mib: Some(peak_rss_mib),
        y_psnr_db: y_psnr_avg,
        y_ssim: y_ssim_avg,
    }
}

fn render_markdown(report: &HwVideoReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "## Hardware vs. Software Video Codec Matrix (`rtci-video`)\n"
    );
    let _ = writeln!(
        md,
        "- **Profile**: `{}` | **Host**: `{}/{}` | **`open_hardware_encoder(H264)`**: `{}`\n",
        report.profile, report.os, report.arch, report.open_hardware_h264
    );

    let _ = writeln!(md, "### Hardware Backend Probe\n");
    let _ = writeln!(
        md,
        "| Backend | Runtime Library Available | Loaded Library |"
    );
    let _ = writeln!(md, "|---|---|---|");
    for p in &report.hardware_probes {
        let _ = writeln!(
            md,
            "| {} | {} | {} |",
            p.backend,
            if p.available { "yes" } else { "no" },
            p.library.as_deref().unwrap_or("—")
        );
    }
    md.push('\n');

    let unavailable: Vec<&MatrixRow> = report
        .results
        .iter()
        .filter(|r| r.status == "na" && r.resolution == "*")
        .collect();
    if !unavailable.is_empty() {
        let _ = writeln!(md, "### Unavailable Backends (`status: na`)\n");
        let _ = writeln!(md, "| Backend | Category | Status | Reason |");
        let _ = writeln!(md, "|---|---|---|---|");
        for r in unavailable {
            let _ = writeln!(
                md,
                "| {} | {} | `na` | {} |",
                r.display_name,
                r.category,
                r.reason.as_deref().unwrap_or("unavailable")
            );
        }
        md.push('\n');
    }

    let _ = writeln!(md, "### Benchmark Matrix\n");
    let _ = writeln!(
        md,
        "| Content | Resolution | Target (kbps) | Backend | HW | Enc FPS | RT× | Enc p50 / p95 / p99 (ms) | Dec p50 / p99 (ms) | Actual (kbps) | Y-PSNR (dB) | Y-SSIM | CPU% | RSS (MiB) |"
    );
    let _ = writeln!(
        md,
        "|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );

    for r in report.results.iter().filter(|r| r.resolution != "*") {
        if r.status != "ok" {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | *{}* ({}) | — | — | — | — | — | — | — | — |",
                r.content,
                r.resolution,
                r.target_bitrate_kbps,
                r.display_name,
                fmt_hw(r.is_hardware),
                r.status,
                r.reason.as_deref().unwrap_or("skipped")
            );
            continue;
        }
        let enc_fps = r
            .encode_fps
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_owned());
        let rt = r
            .realtime_factor
            .map(|v| format!("{v:.2}×"))
            .unwrap_or_else(|| "—".to_owned());
        let enc_lat = r
            .encode_ms
            .map(|s| format!("{:.2} / {:.2} / {:.2}", s.p50, s.p95, s.p99))
            .unwrap_or_else(|| "—".to_owned());
        let dec_lat = r
            .decode_ms
            .map(|s| format!("{:.2} / {:.2}", s.p50, s.p99))
            .unwrap_or_else(|| "—".to_owned());
        let actual = r
            .achieved_bitrate_kbps
            .map(|v| format!("{v:.0}"))
            .unwrap_or_else(|| "—".to_owned());
        let psnr = r
            .y_psnr_db
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "—".to_owned());
        let ssim = r
            .y_ssim
            .map(|v| format!("{v:.4}"))
            .unwrap_or_else(|| "—".to_owned());
        let cpu = r
            .cpu_pct
            .map(|v| format!("{v:.0}%"))
            .unwrap_or_else(|| "—".to_owned());
        let rss = r
            .peak_rss_mib
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "—".to_owned());

        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.content,
            r.resolution,
            r.target_bitrate_kbps,
            r.display_name,
            fmt_hw(r.is_hardware),
            enc_fps,
            rt,
            enc_lat,
            dec_lat,
            actual,
            psnr,
            ssim,
            cpu,
            rss,
        );
    }
    md.push('\n');
    md
}

fn fmt_hw(hw: Option<bool>) -> &'static str {
    match hw {
        Some(true) => "HW",
        Some(false) => "SW",
        None => "—",
    }
}

fn main() {
    let cli = match Cli::parse() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let probes: Vec<HwProbeEntry> = probe_hardware_backends()
        .into_iter()
        .map(|p| HwProbeEntry {
            backend: hw_backend_name(p.backend).to_owned(),
            available: p.available,
            library: p.library.map(ToOwned::to_owned),
        })
        .collect();

    let open_hw_status = match open_hardware_encoder(HwCodec::H264, 1280, 720, 30, 2_000_000) {
        Ok((b, _)) => format!("available ({})", hw_backend_name(b)),
        Err(e) => format!("na ({e})"),
    };

    // Pre-probe each requested backend at 1280x720@30 so globally unavailable backends (e.g.
    // VA-API / NVENC / MediaFoundation on macOS, or VideoToolbox on Linux) emit one clean
    // `status: na` entry instead of repeating dozens of identical skip rows.
    let probe_res = ResSpec {
        width: 1280,
        height: 720,
        fps: 30,
    };
    let mut active_backends: Vec<String> = Vec::new();
    let mut results: Vec<MatrixRow> = Vec::new();

    for id in &cli.backends {
        let meta = backend_meta(id);
        match open_backend(id, probe_res, 1500) {
            OpenOutcome::Ready { .. } => active_backends.push(id.clone()),
            OpenOutcome::Unavailable(reason) => {
                eprintln!("[na] {}: {reason}", meta.id);
                results.push(na_row(&meta, "*", "*", 0, 0, 0, 0, reason));
            }
        }
    }

    // Generate frames once per (content, resolution) and reuse across all bitrates & backends so
    // every codec encodes the exact same deterministic pixels.
    for &pattern in &cli.contents {
        for &res in &cli.resolutions {
            let max_frames = active_backends
                .iter()
                .filter_map(|id| frame_count_for(id, res, &cli))
                .max()
                .unwrap_or(0);
            if max_frames == 0 {
                continue;
            }
            eprintln!(
                "==> Generating {max_frames} deterministic '{}' frames at {}",
                pattern.as_str(),
                res.label()
            );
            let all_frames = generate_frames(pattern, res.width, res.height, max_frames);

            for &bitrate_kbps in &cli.bitrates_kbps {
                for id in &active_backends {
                    let meta = backend_meta(id);
                    let Some(n_frames) = frame_count_for(id, res, &cli) else {
                        results.push(na_row(
                            &meta,
                            pattern.as_str(),
                            &res.label(),
                            res.width,
                            res.height,
                            res.fps,
                            bitrate_kbps,
                            "skipped at >1080p (unoptimized pure-Rust AV1)".to_owned(),
                        ));
                        continue;
                    };
                    let slice = &all_frames[..n_frames.min(all_frames.len())];
                    eprintln!(
                        "  -> {:28} | {:6} | {:12} | {:4} kbps | {:2} frames",
                        meta.id,
                        pattern.as_str(),
                        res.label(),
                        bitrate_kbps,
                        slice.len()
                    );
                    let row = match open_backend(id, res, bitrate_kbps) {
                        OpenOutcome::Ready {
                            encoder,
                            decoder,
                            is_hardware,
                        } => run_cell(
                            &meta,
                            pattern,
                            res,
                            bitrate_kbps,
                            slice,
                            encoder,
                            decoder,
                            is_hardware,
                        ),
                        OpenOutcome::Unavailable(reason) => na_row(
                            &meta,
                            pattern.as_str(),
                            &res.label(),
                            res.width,
                            res.height,
                            res.fps,
                            bitrate_kbps,
                            reason,
                        ),
                    };
                    results.push(row);
                }
            }
        }
    }

    let report = HwVideoReport {
        suite: "hw-video",
        profile: if cli.quick {
            "quick".to_owned()
        } else {
            "full".to_owned()
        },
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        open_hardware_h264: open_hw_status,
        hardware_probes: probes,
        results,
    };

    let md = render_markdown(&report);
    if let Some(ref path) = cli.json_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(&report).expect("serialize hw-video report");
        fs::write(path, format!("{json}\n")).expect("write hw-video JSON");
    }
    if let Some(ref path) = cli.md_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(path, &md).expect("write hw-video Markdown");
    }
    print!("{md}");
}
