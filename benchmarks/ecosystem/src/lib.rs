//! Shared CLI, statistics, process-resource, and output helpers for `rtci-bench-ecosystem`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rtci_crypto::RTCCryptoProvider;
use serde::Serialize;

/// Common CLI options accepted by every `bench_*` binary.
#[derive(Debug, Clone)]
pub struct BenchArgs {
    pub json_out: Option<PathBuf>,
    pub md_out: Option<PathBuf>,
    pub quick: bool,
}

impl BenchArgs {
    pub fn parse() -> Self {
        let mut json_out = None;
        let mut md_out = None;
        let mut quick = false;
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--json" => {
                    if let Some(p) = it.next() {
                        json_out = Some(PathBuf::from(p));
                    }
                }
                "--md" => {
                    if let Some(p) = it.next() {
                        md_out = Some(PathBuf::from(p));
                    }
                }
                "--quick" => quick = true,
                _ => {}
            }
        }
        Self {
            json_out,
            md_out,
            quick,
        }
    }
}

/// Summary percentiles computed from a non-empty list of samples.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SummaryStats {
    pub samples: usize,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl SummaryStats {
    pub fn from_values(mut values: Vec<f64>) -> Self {
        if values.is_empty() {
            return Self {
                samples: 0,
                min: 0.0,
                mean: 0.0,
                p50: 0.0,
                p95: 0.0,
                p99: 0.0,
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

/// Active crypto provider name and instance selected by this binary's compile-time features.
pub fn active_crypto_provider() -> (&'static str, bool, Arc<dyn RTCCryptoProvider>) {
    #[cfg(feature = "crypto-aws-lc-fips")]
    {
        let fips = rtci_crypto::providers::is_fips_mode();
        (
            "crypto-aws-lc-fips",
            fips,
            Arc::new(rtci_crypto::providers::AwsLcRsProvider::new()),
        )
    }
    #[cfg(all(feature = "crypto-aws-lc", not(feature = "crypto-aws-lc-fips")))]
    {
        (
            "crypto-aws-lc",
            false,
            Arc::new(rtci_crypto::providers::AwsLcRsProvider::new()),
        )
    }
    #[cfg(all(feature = "crypto-ring", not(feature = "crypto-aws-lc")))]
    {
        (
            "crypto-ring",
            false,
            Arc::new(rtci_crypto::providers::RingProvider::new()),
        )
    }
    #[cfg(not(any(feature = "crypto-ring", feature = "crypto-aws-lc")))]
    {
        compile_error!("enable one of crypto-ring, crypto-aws-lc, or crypto-aws-lc-fips");
    }
}

/// Process CPU time (user + system) and peak RSS (bytes) via POSIX `getrusage(RUSAGE_SELF)`.
#[derive(Debug, Clone, Copy)]
pub struct ProcUsage {
    pub cpu: Duration,
    pub max_rss_bytes: u64,
}

pub fn process_usage() -> ProcUsage {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `ru` is a valid writable `libc::rusage` pointer passed to `getrusage(RUSAGE_SELF)`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return ProcUsage {
            cpu: Duration::ZERO,
            max_rss_bytes: 0,
        };
    }
    // SAFETY: `getrusage` succeeded and initialized `ru`.
    let ru = unsafe { ru.assume_init() };
    let user_us = (ru.ru_utime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_utime.tv_usec as u64);
    let sys_us = (ru.ru_stime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_stime.tv_usec as u64);
    // macOS reports ru_maxrss in bytes; Linux reports KiB.
    #[cfg(target_os = "macos")]
    let max_rss_bytes = ru.ru_maxrss as u64;
    #[cfg(not(target_os = "macos"))]
    let max_rss_bytes = (ru.ru_maxrss as u64).saturating_mul(1024);

    ProcUsage {
        cpu: Duration::from_micros(user_us.saturating_add(sys_us)),
        max_rss_bytes,
    }
}
