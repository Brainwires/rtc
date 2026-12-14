#![forbid(unsafe_code)]

//! Shared CLI, latency percentile, OS resource sampling, and peer-connection helpers
//! for `rtci-bench-wave2`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    Registry, register_default_interceptors,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use serde::Serialize;

/// Loopback IPv4 address used by all local benchmarks.
pub const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Common CLI options accepted by every Wave 2 benchmark binary.
#[derive(Debug, Clone)]
pub struct BenchArgs {
    pub json_out: Option<PathBuf>,
    pub md_out: Option<PathBuf>,
    pub quick: bool,
    pub raw: Vec<String>,
}

impl BenchArgs {
    pub fn parse() -> Self {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        let mut json_out = None;
        let mut md_out = None;
        let mut quick = false;
        let mut i = 0;
        while i < raw.len() {
            match raw[i].as_str() {
                "--json" => {
                    if let Some(p) = raw.get(i + 1) {
                        json_out = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
                "--md" => {
                    if let Some(p) = raw.get(i + 1) {
                        md_out = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
                "--quick" => quick = true,
                _ => {}
            }
            i += 1;
        }
        Self {
            json_out,
            md_out,
            quick,
            raw,
        }
    }

    /// Returns the value following `flag` (supports `--flag value` and `--flag=value`).
    pub fn flag_value(&self, flag: &str) -> Option<String> {
        let prefix = format!("{flag}=");
        let mut i = 0;
        while i < self.raw.len() {
            if self.raw[i] == flag {
                return self.raw.get(i + 1).cloned();
            }
            if let Some(rest) = self.raw[i].strip_prefix(&prefix) {
                return Some(rest.to_owned());
            }
            i += 1;
        }
        None
    }

    pub fn flag_u64(&self, flag: &str) -> Option<u64> {
        self.flag_value(flag).and_then(|v| v.parse().ok())
    }

    pub fn flag_usize(&self, flag: &str) -> Option<usize> {
        self.flag_value(flag).and_then(|v| v.parse().ok())
    }

    pub fn flag_f64(&self, flag: &str) -> Option<f64> {
        self.flag_value(flag).and_then(|v| v.parse().ok())
    }
}

/// Summary percentiles including p99.9 computed from a sample list.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub p999: f64,
    pub max: f64,
}

impl LatencyStats {
    pub fn from_values(mut values: Vec<f64>) -> Self {
        if values.is_empty() {
            return Self {
                samples: 0,
                min: 0.0,
                mean: 0.0,
                p50: 0.0,
                p95: 0.0,
                p99: 0.0,
                p999: 0.0,
                max: 0.0,
            };
        }
        values.sort_by(f64::total_cmp);
        let n = values.len();
        let sum: f64 = values.iter().sum();
        let pct = |p: f64| -> f64 {
            let idx = ((n - 1) as f64 * p).round() as usize;
            values[idx.min(n - 1)]
        };
        Self {
            samples: n,
            min: values[0],
            mean: sum / n as f64,
            p50: pct(0.50),
            p95: pct(0.95),
            p99: pct(0.99),
            p999: pct(0.999),
            max: values[n - 1],
        }
    }
}

/// Writes JSON and Markdown outputs to their requested paths (and prints Markdown to stdout).
pub fn emit_outputs<T: Serialize>(args: &BenchArgs, data: &T, markdown: &str) {
    if let Some(path) = &args.json_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(data).expect("serialize benchmark JSON");
        fs::write(path, format!("{json}\n")).expect("write benchmark JSON");
    }
    if let Some(path) = &args.md_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(path, markdown).expect("write benchmark Markdown");
    }
    print!("{markdown}");
}

/// Process CPU time (user + system) and current RSS (bytes) using safe OS interfaces
/// (`/proc/self/stat` on Linux, `ps` on macOS/BSD).
#[derive(Debug, Clone, Copy)]
pub struct ProcUsage {
    pub cpu: Duration,
    pub max_rss_bytes: u64,
}

pub fn process_usage() -> ProcUsage {
    ProcUsage {
        cpu: current_cpu_duration(),
        max_rss_bytes: current_rss_bytes(),
    }
}

fn current_cpu_duration() -> Duration {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/self/stat")
            && let Some(rparen) = text.rfind(')')
        {
            let fields: Vec<&str> = text[rparen + 2..].split_whitespace().collect();
            if fields.len() > 12
                && let (Ok(utime), Ok(stime)) =
                    (fields[11].parse::<u64>(), fields[12].parse::<u64>())
            {
                let total_ticks = utime.saturating_add(stime);
                return Duration::from_millis(total_ticks.saturating_mul(10));
            }
        }
        Duration::ZERO
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-p", &pid, "-o", "cputime="])
            .output()
            && out.status.success()
            && let Ok(text) = String::from_utf8(out.stdout)
        {
            let parts: Vec<&str> = text.trim().split(':').collect();
            let secs = match parts.as_slice() {
                [m, s] => m
                    .parse::<f64>()
                    .ok()
                    .zip(s.parse::<f64>().ok())
                    .map(|(m, s)| m * 60.0 + s),
                [h, m, s] => h
                    .parse::<f64>()
                    .ok()
                    .zip(m.parse::<f64>().ok())
                    .zip(s.parse::<f64>().ok())
                    .map(|((h, m), s)| h * 3600.0 + m * 60.0 + s),
                _ => None,
            };
            if let Some(s) = secs
                && s >= 0.0
            {
                return Duration::from_secs_f64(s);
            }
        }
        Duration::ZERO
    }
}

/// Point-in-time process resource snapshot (current RSS, optional PSS on Linux, open FDs, threads).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProcSnapshot {
    pub rss_bytes: u64,
    pub pss_bytes: Option<u64>,
    pub open_fds: usize,
    pub threads: usize,
}

pub fn current_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        return kb.saturating_mul(1024);
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            && out.status.success()
            && let Ok(text) = String::from_utf8(out.stdout)
            && let Ok(kb) = text.trim().parse::<u64>()
        {
            return kb.saturating_mul(1024);
        }
        0
    }
}

pub fn current_pss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = fs::read_to_string("/proc/self/smaps_rollup").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Pss:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    return Some(kb.saturating_mul(1024));
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn open_fd_count() -> usize {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let dir = "/dev/fd";

    fs::read_dir(dir)
        .map(|it| it.filter_map(Result::ok).count().saturating_sub(1))
        .unwrap_or(0)
}

pub fn thread_count() -> usize {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Threads:") {
                    if let Some(n) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<usize>().ok())
                    {
                        return n;
                    }
                }
            }
        }
        1
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-M", "-p", &pid])
            .output()
            && out.status.success()
            && let Ok(text) = String::from_utf8(out.stdout)
        {
            return text.lines().count().saturating_sub(1).max(1);
        }
        1
    }
}

pub fn process_snapshot() -> ProcSnapshot {
    ProcSnapshot {
        rss_bytes: current_rss_bytes(),
        pss_bytes: current_pss_bytes(),
        open_fds: open_fd_count(),
        threads: thread_count(),
    }
}

/// Ordinary least-squares linear regression slope `dy/dx` for `(x, y)` pairs.
pub fn linear_slope(points: &[(f64, f64)]) -> f64 {
    let n = points.len() as f64;
    if points.len() < 2 {
        return 0.0;
    }
    let mean_x = points.iter().map(|(x, _)| *x).sum::<f64>() / n;
    let mean_y = points.iter().map(|(_, y)| *y).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for &(x, y) in points {
        let dx = x - mean_x;
        num += dx * (y - mean_y);
        den += dx * dx;
    }
    if den.abs() < 1e-12 { 0.0 } else { num / den }
}

/// Builds a standard loopback-tuned `RTCPeerConnection` with default codecs & interceptors.
pub fn build_pc() -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)
        .expect("register interceptors");
    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build(Instant::now())
        .expect("build peer connection")
}

/// Extracts `a=ice-ufrag:` from an SDP string.
pub fn sdp_ufrag(sdp: &str) -> String {
    sdp.lines()
        .find_map(|l| l.trim().strip_prefix("a=ice-ufrag:"))
        .expect("a=ice-ufrag in SDP")
        .to_owned()
}

/// Constructs a host UDP `RTCIceCandidateInit` for `addr` on media section `mid`.
pub fn host_candidate(addr: SocketAddr, mid: &str, mline_index: u16) -> RTCIceCandidateInit {
    let cand = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: addr.ip().to_string(),
            port: addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .expect("build host candidate");
    let mut init = RTCIceCandidate::from(&cand)
        .to_json()
        .expect("candidate to_json");
    init.sdp_mid = Some(mid.to_owned());
    init.sdp_mline_index = Some(mline_index);
    init
}

/// Deterministic fast xorshift64* PRNG for repeatable benchmark traffic.
pub struct Rng64(u64);

impl Rng64 {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }

    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i + 8 <= buf.len() {
            buf[i..i + 8].copy_from_slice(&self.next_u64().to_le_bytes());
            i += 8;
        }
        if i < buf.len() {
            let tail = self.next_u64().to_le_bytes();
            let rem = buf.len() - i;
            buf[i..].copy_from_slice(&tail[..rem]);
        }
    }
}
