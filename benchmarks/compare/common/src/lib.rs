//! What every Rust driver of the comparison harness shares (`benchmarks/compare/README.md`).
//!
//! A driver is one program per stack that runs one scenario per invocation, with both peers
//! (and, for `forward`, the forwarder and its receivers) in its own process, over loopback UDP,
//! and prints one JSON object as the last line of its standard output ([`emit`]). The harness
//! (`harness.py`) runs the matrix and `report.py` turns the JSON into tables.
//!
//! This crate holds what does not depend on the stack: the command line ([`Args`]), the
//! process figures ([`proc`]), the counting allocator ([`alloc`]), the snapshots a
//! measurement window is taken between ([`Snapshot`]), the metric sets of each scenario and
//! the pacing of media ([`Pacer`]). Every stack-specific decision lives in its driver.

pub mod alloc;
pub mod proc;

use serde_json::{Map, Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The send-buffer watermarks of the throughput scenario: a sender fills its data channel up to
/// `HIGH_WATER` bytes buffered and is woken again when it falls to `LOW_WATER` (the values of
/// Pion's and webrtc-rs's flow-control examples, which webrtc-rs's 2026 blog measured with).
pub const HIGH_WATER: usize = 1024 * 1024;
/// See [`HIGH_WATER`].
pub const LOW_WATER: usize = 512 * 1024;
/// Media leaves in bursts every `PACING_TICK` ([`Pacer`]), the same for every stack.
pub const PACING_TICK: Duration = Duration::from_millis(10);
/// Round trips of the `rtt` scenario discarded before the `count` that are kept.
pub const RTT_WARMUP: usize = 100;
/// Pairs of the `idle` scenario connected at the same time (the rest wait their turn).
pub const IDLE_CONCURRENCY: usize = 50;

/// What one invocation measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// Data channel bulk transfer between watermarks: bytes and messages a second.
    Throughput,
    /// Data channel ping-pong, one message outstanding: round-trip percentiles.
    Rtt,
    /// One-way SRTP media on `conns` pairs at `pps` packets a second each.
    Media,
    /// One publisher, a forwarder, `receivers` subscribers: forwarded packets and their cost.
    Forward,
    /// Many-to-many conferencing: `participants` each publishing 1 stream and receiving `N-1`.
    Room,
    /// `count` pairs one after the other: offer to both ends of a data channel open.
    Setup,
    /// `count` ICE restarts on active connections: restart initiation to DC echo round trip.
    Failover,
    /// `conns` connected pairs doing nothing: memory and CPU per connection.
    Idle,
}

impl Scenario {
    /// The scenario's name on the command line and in the JSON.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Throughput => "throughput",
            Self::Rtt => "rtt",
            Self::Media => "media",
            Self::Forward => "forward",
            Self::Room => "room",
            Self::Setup => "setup",
            Self::Failover => "failover",
            Self::Idle => "idle",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::Throughput,
            Self::Rtt,
            Self::Media,
            Self::Forward,
            Self::Room,
            Self::Setup,
            Self::Failover,
            Self::Idle,
        ]
        .into_iter()
        .find(|x| x.name() == s)
    }
}

/// The command line every driver takes (the Go and C drivers take the same):
///
/// ```text
/// <driver> <scenario> [--size BYTES] [--conns N] [--unordered] [--seconds S] [--warmup S]
///          [--count N] [--pps N] [--receivers N] [--participants N] [--timeout S] [--count-allocs]
/// ```
#[derive(Debug, Clone)]
pub struct Args {
    pub scenario: Scenario,
    /// Message size (throughput, rtt) or RTP payload size (media, forward, room), bytes.
    pub size: usize,
    /// Pairs of peer connections (throughput, media, idle).
    pub conns: usize,
    /// Data channels ordered (the default) or not; always reliable.
    pub ordered: bool,
    /// The measurement window (throughput, media, forward, room) or the idle window (idle), seconds.
    pub seconds: f64,
    /// Time after every pair is up and before the window starts, seconds.
    pub warmup: f64,
    /// Round trips kept (rtt), pairs set up (setup), or ICE restarts (failover).
    pub count: usize,
    /// RTP packets a second per sending connection (media, forward, room).
    pub pps: u32,
    /// Subscribers of the forwarder (forward).
    pub receivers: usize,
    /// Participants in a many-to-many conference (room).
    pub participants: usize,
    /// How long connecting may take before the run is an error, seconds.
    pub timeout: f64,
    /// Count allocations in the window (stacks whose driver can).
    pub count_allocs: bool,
}

impl Args {
    /// Parses `std::env::args()`, or prints the error as the run's JSON and exits 2.
    #[must_use]
    pub fn from_env(stack: &str, version: &str) -> Self {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        match Self::parse(&argv) {
            Ok(args) => args,
            Err(e) => {
                println!(
                    "{}",
                    json!({"stack": stack, "version": version, "status": "error", "reason": e})
                );
                std::process::exit(2);
            }
        }
    }

    /// Parses an argument list (without the program name).
    ///
    /// # Errors
    ///
    /// An unknown scenario or option, or a value that does not parse.
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        let mut it = argv.iter();
        let scenario = it.next().and_then(|s| Scenario::parse(s)).ok_or(
            "usage: <driver> throughput|rtt|media|forward|room|setup|failover|idle [options]",
        )?;
        let mut args = Self {
            scenario,
            size: 1024,
            conns: 1,
            ordered: true,
            seconds: 10.0,
            warmup: 2.0,
            count: if matches!(scenario, Scenario::Setup | Scenario::Failover) {
                20
            } else {
                1000
            },
            pps: 1000,
            receivers: 1,
            participants: 10,
            timeout: 60.0,
            count_allocs: false,
        };
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--unordered" => args.ordered = false,
                "--count-allocs" => args.count_allocs = true,
                _ => {
                    let value = it.next().ok_or(format!("{flag} needs a value"))?;
                    let bad = || format!("{flag}: bad value {value:?}");
                    match flag.as_str() {
                        "--size" => args.size = value.parse().map_err(|_| bad())?,
                        "--conns" => args.conns = value.parse().map_err(|_| bad())?,
                        "--seconds" => args.seconds = value.parse().map_err(|_| bad())?,
                        "--warmup" => args.warmup = value.parse().map_err(|_| bad())?,
                        "--count" => args.count = value.parse().map_err(|_| bad())?,
                        "--pps" => args.pps = value.parse().map_err(|_| bad())?,
                        "--receivers" => args.receivers = value.parse().map_err(|_| bad())?,
                        "--participants" => args.participants = value.parse().map_err(|_| bad())?,
                        "--timeout" => args.timeout = value.parse().map_err(|_| bad())?,
                        _ => return Err(format!("unknown option {flag}")),
                    }
                }
            }
        }
        if args.size < 8 {
            return Err("--size must be at least 8 (the sequence number)".into());
        }
        if matches!(args.scenario, Scenario::Forward | Scenario::Room) && args.size < 16 {
            return Err("--size must be at least 16 for timestamped media payloads".into());
        }
        if args.conns == 0 || args.receivers == 0 || args.count == 0 || args.pps == 0 {
            return Err("--conns, --receivers, --count and --pps must be positive".into());
        }
        if args.scenario == Scenario::Room && args.participants < 2 {
            return Err("--participants must be at least 2".into());
        }
        Ok(args)
    }

    /// The parameters as they go into the JSON (only those the scenario reads).
    #[must_use]
    pub fn params(&self) -> Value {
        let mut p = Map::new();
        let mut put = |k: &str, v: Value| {
            p.insert(k.into(), v);
        };
        match self.scenario {
            Scenario::Throughput => {
                put("size", json!(self.size));
                put("conns", json!(self.conns));
                put("ordered", json!(self.ordered));
                put("seconds", json!(self.seconds));
            }
            Scenario::Rtt => {
                put("size", json!(self.size));
                put("count", json!(self.count));
            }
            Scenario::Media => {
                put("size", json!(self.size));
                put("conns", json!(self.conns));
                put("pps", json!(self.pps));
                put("seconds", json!(self.seconds));
            }
            Scenario::Forward => {
                put("size", json!(self.size));
                put("receivers", json!(self.receivers));
                put("pps", json!(self.pps));
                put("seconds", json!(self.seconds));
            }
            Scenario::Room => {
                put("participants", json!(self.participants));
                put("size", json!(self.size));
                put("pps", json!(self.pps));
                put("seconds", json!(self.seconds));
            }
            Scenario::Setup | Scenario::Failover => put("count", json!(self.count)),
            Scenario::Idle => {
                put("conns", json!(self.conns));
                put("seconds", json!(self.seconds));
            }
        }
        put("count_allocs", json!(self.count_allocs));
        Value::Object(p)
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        Duration::from_secs_f64(self.seconds)
    }

    #[must_use]
    pub fn warmup_time(&self) -> Duration {
        Duration::from_secs_f64(self.warmup)
    }

    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs_f64(self.timeout)
    }
}

/// How a run ended when it measured nothing.
#[derive(Debug, Clone)]
pub enum Failure {
    /// The stack (or this driver) cannot run the scenario; the reason goes into the table.
    NotApplicable(String),
    /// It should have run and did not.
    Error(String),
}

impl<E: std::fmt::Display> From<E> for Failure {
    fn from(e: E) -> Self {
        Self::Error(e.to_string())
    }
}

/// A driver's result: the scenario's metrics, or why there are none.
pub type Outcome = Result<Map<String, Value>, Failure>;

/// Prints the run's JSON (the last line of standard output) and exits: 0 measured, 3 not
/// applicable, 1 error.
pub fn emit(stack: &str, version: &str, args: &Args, started: Instant, outcome: Outcome) -> ! {
    let (status, reason, metrics, code) = match outcome {
        Ok(m) => ("ok", Value::Null, Value::Object(m), 0),
        Err(Failure::NotApplicable(r)) => ("na", json!(r), Value::Null, 3),
        Err(Failure::Error(r)) => ("error", json!(r), Value::Null, 1),
    };
    let line = json!({
        "stack": stack,
        "version": version,
        "scenario": args.scenario.name(),
        "params": args.params(),
        "status": status,
        "reason": reason,
        "metrics": metrics,
        "process": proc::summary(started),
    });
    println!("{line}");
    std::process::exit(code);
}

/// Counters the receiving side adds to, shared by every pair of a run.
#[derive(Debug, Default)]
pub struct Counters {
    pub bytes: AtomicU64,
    pub msgs: AtomicU64,
}

impl Counters {
    /// One message (or RTP packet) of `len` bytes.
    pub fn add(&self, len: usize) {
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
        self.msgs.fetch_add(1, Ordering::Relaxed);
    }
}

/// The process at one moment of a run: a window's figures are the differences of two.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub at: Instant,
    pub cpu_s: f64,
    pub bytes: u64,
    pub msgs: u64,
    pub allocs: u64,
    pub alloc_bytes: u64,
    /// Whether allocations were being counted when it was taken. A window reports allocations
    /// when both its snapshots were: drivers stop counting right after the second snapshot,
    /// before the metrics are computed, so the allocator's state at that point says nothing.
    pub counting: bool,
}

impl Snapshot {
    /// Takes one, with the counters `c`.
    #[must_use]
    pub fn take(c: &Counters) -> Self {
        let (allocs, alloc_bytes) = alloc::counts();
        Self {
            at: Instant::now(),
            cpu_s: proc::cpu_seconds(),
            bytes: c.bytes.load(Ordering::Relaxed),
            msgs: c.msgs.load(Ordering::Relaxed),
            allocs,
            alloc_bytes,
            counting: alloc::enabled(),
        }
    }
}

fn round(x: f64, digits: i32) -> f64 {
    let f = 10f64.powi(digits);
    (x * f).round() / f
}

/// The figures every window has: its length, CPU and (when counted) allocations per unit.
fn window_metrics(a: &Snapshot, b: &Snapshot, units: u64, per: &str) -> Map<String, Value> {
    let wall = (b.at - a.at).as_secs_f64();
    let cpu = b.cpu_s - a.cpu_s;
    let mut m = Map::new();
    m.insert("window_s".into(), json!(round(wall, 3)));
    m.insert("cpu_s".into(), json!(round(cpu, 3)));
    m.insert("cpu_cores".into(), json!(round(cpu / wall, 3)));
    if a.counting && b.counting && units > 0 {
        m.insert(
            format!("allocs_per_{per}"),
            json!(round((b.allocs - a.allocs) as f64 / units as f64, 2)),
        );
        m.insert(
            format!("alloc_bytes_per_{per}"),
            json!(round(
                (b.alloc_bytes - a.alloc_bytes) as f64 / units as f64,
                1
            )),
        );
    }
    m
}

/// The throughput scenario's metrics over the window `a`..`b`.
#[must_use]
pub fn throughput_metrics(a: &Snapshot, b: &Snapshot) -> Map<String, Value> {
    let msgs = b.msgs - a.msgs;
    let bytes = b.bytes - a.bytes;
    let mut m = window_metrics(a, b, msgs, "msg");
    let wall = (b.at - a.at).as_secs_f64();
    let cpu = b.cpu_s - a.cpu_s;
    let mbit = bytes as f64 * 8.0 / 1e6;
    m.insert("bytes".into(), json!(bytes));
    m.insert("msgs".into(), json!(msgs));
    m.insert("mbit_s".into(), json!(round(mbit / wall, 2)));
    m.insert("msgs_per_s".into(), json!(round(msgs as f64 / wall, 1)));
    if mbit > 0.0 {
        // CPU per Mbit/s: core-seconds per gigabit carried (both ends; lower is better).
        m.insert(
            "cpu_s_per_gbit".into(),
            json!(round(cpu / mbit * 1000.0, 4)),
        );
    }
    m
}

/// The media and forward scenarios' metrics over the window `a`..`b`, where `expected`
/// packets were due to arrive (sent, times the receivers of each).
#[must_use]
pub fn packet_metrics(a: &Snapshot, b: &Snapshot, expected: u64) -> Map<String, Value> {
    let packets = b.msgs - a.msgs;
    let mut m = window_metrics(a, b, packets, "packet");
    let wall = (b.at - a.at).as_secs_f64();
    let cpu = b.cpu_s - a.cpu_s;
    m.insert("packets".into(), json!(packets));
    m.insert("expected".into(), json!(expected));
    m.insert("pps".into(), json!(round(packets as f64 / wall, 1)));
    if expected > 0 {
        m.insert(
            "delivered".into(),
            json!(round(packets as f64 / expected as f64, 4)),
        );
    }
    if packets > 0 {
        m.insert(
            "cpu_us_per_packet".into(),
            json!(round(cpu / packets as f64 * 1e6, 3)),
        );
    }
    if cpu > 0.0 {
        m.insert(
            "packets_per_cpu_s".into(),
            json!(round(packets as f64 / cpu, 1)),
        );
    }
    m
}

/// Percentiles of `samples` (nearest rank), in microseconds.
#[must_use]
pub fn latency_metrics(samples: &mut [Duration], unit: &str) -> Map<String, Value> {
    samples.sort_unstable();
    let mut m = Map::new();
    m.insert("samples".into(), json!(samples.len()));
    if samples.is_empty() {
        return m;
    }
    let scale = if unit == "ms" { 1e3 } else { 1e6 };
    let at = |q: f64| {
        let rank = ((q * samples.len() as f64).ceil() as usize).clamp(1, samples.len());
        round(samples[rank - 1].as_secs_f64() * scale, 2)
    };
    let mean = samples.iter().map(Duration::as_secs_f64).sum::<f64>() / samples.len() as f64;
    m.insert(format!("p50_{unit}"), json!(at(0.50)));
    m.insert(format!("p90_{unit}"), json!(at(0.90)));
    m.insert(format!("p99_{unit}"), json!(at(0.99)));
    m.insert(format!("min_{unit}"), json!(at(0.0)));
    m.insert(format!("max_{unit}"), json!(at(1.0)));
    m.insert(format!("mean_{unit}"), json!(round(mean * scale, 2)));
    m
}

/// The idle scenario's metrics: memory grown by `pairs` connected pairs (two peer connections
/// each), and the CPU they took over the idle window `a`..`b`.
#[must_use]
pub fn idle_metrics(
    pairs: usize,
    connected: usize,
    rss_before_kib: Option<u64>,
    pss_before_kib: Option<u64>,
    connect_s: f64,
    a: &Snapshot,
    b: &Snapshot,
) -> Map<String, Value> {
    let mut m = window_metrics(a, b, 0, "pc");
    let pcs = (2 * connected) as f64;
    let wall = (b.at - a.at).as_secs_f64();
    let cpu = b.cpu_s - a.cpu_s;
    m.insert("pairs".into(), json!(pairs));
    m.insert("connected_pairs".into(), json!(connected));
    m.insert("connect_s".into(), json!(round(connect_s, 3)));
    let rss = proc::rss_kib();
    let pss = proc::pss_kib();
    m.insert("rss_before_kib".into(), json!(rss_before_kib));
    m.insert("rss_after_kib".into(), json!(rss));
    m.insert("pss_before_kib".into(), json!(pss_before_kib));
    m.insert("pss_after_kib".into(), json!(pss));
    if pcs > 0.0 {
        if let (Some(a), Some(b)) = (rss_before_kib, rss) {
            m.insert(
                "rss_bytes_per_pc".into(),
                json!(round((b as f64 - a as f64) * 1024.0 / pcs, 0)),
            );
        }
        if let (Some(a), Some(b)) = (pss_before_kib, pss) {
            m.insert(
                "pss_bytes_per_pc".into(),
                json!(round((b as f64 - a as f64) * 1024.0 / pcs, 0)),
            );
        }
        // Idle CPU: microseconds of CPU per peer connection per second (consent freshness,
        // SCTP heartbeats, RTCP and timers).
        m.insert(
            "cpu_us_per_pc_s".into(),
            json!(round(cpu / wall / pcs * 1e6, 3)),
        );
    }
    m
}

/// Media pacing: `pps` packets a second, released in bursts every [`PACING_TICK`]. The burst
/// is what is due since the start, so a late tick sends what it owes.
#[derive(Debug)]
pub struct Pacer {
    pps: u32,
    start: Instant,
    sent: u64,
}

impl Pacer {
    #[must_use]
    pub fn new(pps: u32) -> Self {
        Self {
            pps,
            start: Instant::now(),
            sent: 0,
        }
    }

    /// Packets to send now.
    pub fn due(&mut self, now: Instant) -> u64 {
        let owed = ((now - self.start).as_secs_f64() * f64::from(self.pps)) as u64;
        let n = owed.saturating_sub(self.sent);
        self.sent += n;
        n
    }

    /// When the next burst is due.
    #[must_use]
    pub fn next_tick(&self, now: Instant) -> Instant {
        now + PACING_TICK
    }
}

/// Nanoseconds elapsed since `epoch` (monotonic).
#[must_use]
pub fn mono_ns(epoch: Instant) -> u64 {
    epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

/// Stamps an 8-byte little-endian monotonic send timestamp (ns since process start) into `buf[0..8]`.
pub fn stamp_payload_ns(buf: &mut [u8], send_ns: u64) {
    if let Some(head) = buf.get_mut(..8) {
        head.copy_from_slice(&send_ns.to_le_bytes());
    }
}

/// Reads the 8-byte little-endian monotonic send timestamp embedded by [`stamp_payload_ns`].
#[must_use]
pub fn read_payload_ns(data: &[u8]) -> Option<u64> {
    let head: [u8; 8] = data.get(..8)?.try_into().ok()?;
    let ns = u64::from_le_bytes(head);
    (ns > 0).then_some(ns)
}

/// Pre-allocated per-receiver one-way latency & RFC 3550 interarrival jitter recorder.
///
/// All vectors are pre-allocated before the measurement window so [`Self::record`] performs
/// zero heap allocations on the hot path.
#[derive(Debug)]
pub struct LatencyRecorder {
    /// One-way latency samples in tenths of a microsecond (100 ns units).
    samples_100ns: Vec<u32>,
    /// Record every `stride`-th packet into `samples_100ns` (jitter updates on every packet).
    stride: u64,
    seen: u64,
    /// Per-SSRC `(ssrc, prev_transit_ns, jitter_ns, packet_count)` for RFC 3550 jitter.
    streams: Vec<(u32, i64, f64, u64)>,
}

impl LatencyRecorder {
    /// An empty recorder with zero allocated capacity (useful as a `mem::replace` sentinel).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            samples_100ns: Vec::new(),
            stride: 1,
            seen: 0,
            streams: Vec::new(),
        }
    }

    /// Recommended per-receiver sample cap that bounds total memory across `num_receivers`.
    #[must_use]
    pub fn recommended_cap(num_receivers: usize) -> usize {
        (200_000 / num_receivers.max(1)).clamp(256, 50_000)
    }

    /// Creates a pre-allocated recorder for up to `max_samples` latency samples and `max_streams`
    /// distinct SSRCs.
    #[must_use]
    pub fn new(expected_packets: u64, max_samples: usize, max_streams: usize) -> Self {
        let cap = if expected_packets == 0 {
            max_samples.clamp(1, 50_000)
        } else {
            (expected_packets as usize).clamp(1, max_samples.max(1))
        };
        let stride = if expected_packets > cap as u64 {
            (expected_packets / cap as u64).max(1)
        } else {
            1
        };
        Self {
            samples_100ns: Vec::with_capacity(cap),
            stride,
            seen: 0,
            streams: Vec::with_capacity(max_streams.max(1)),
        }
    }

    /// Records one received packet's send and receive timestamps (ns since process start).
    /// Performs zero heap allocations.
    pub fn record(&mut self, ssrc: u32, send_ns: u64, recv_ns: u64) {
        if send_ns == 0 {
            return;
        }
        let transit_ns = recv_ns as i64 - send_ns as i64;
        if let Some((_, prev, jitter, count)) = self.streams.iter_mut().find(|s| s.0 == ssrc) {
            let d = (transit_ns - *prev).unsigned_abs() as f64;
            *jitter += (d - *jitter) / 16.0;
            *prev = transit_ns;
            *count += 1;
        } else if self.streams.len() < self.streams.capacity() {
            self.streams.push((ssrc, transit_ns, 0.0, 1));
        }

        let idx = self.seen;
        self.seen += 1;
        if idx.is_multiple_of(self.stride)
            && self.samples_100ns.len() < self.samples_100ns.capacity()
        {
            let lat_ns = recv_ns.saturating_sub(send_ns);
            let tenths_us = ((lat_ns + 50) / 100).min(u64::from(u32::MAX)) as u32;
            self.samples_100ns.push(tenths_us);
        }
    }

    /// Records a packet directly from its RTP payload slice if it carries a timestamp.
    pub fn record_payload(&mut self, ssrc: u32, payload: &[u8], epoch: Instant) {
        if let Some(send_ns) = read_payload_ns(payload) {
            self.record(ssrc, send_ns, mono_ns(epoch));
        }
    }
}

fn mean_jitter_us(recorders: &[LatencyRecorder]) -> Option<f64> {
    let mut sum = 0.0;
    let mut n = 0u64;
    for r in recorders {
        for &(_, _, jitter_ns, count) in &r.streams {
            if count >= 2 {
                sum += jitter_ns / 1000.0;
                n += 1;
            }
        }
    }
    (n > 0).then(|| round(sum / n as f64, 2))
}

/// Inserts `fwd_p50_us`, `fwd_p95_us`, `fwd_p99_us`, `fwd_p999_us`, and `fwd_jitter_us` into `m`.
pub fn merge_fwd_latency_metrics(recorders: &[LatencyRecorder], m: &mut Map<String, Value>) {
    let total: usize = recorders.iter().map(|r| r.samples_100ns.len()).sum();
    if total > 0 {
        let mut all = Vec::with_capacity(total);
        for r in recorders {
            all.extend_from_slice(&r.samples_100ns);
        }
        all.sort_unstable();
        let at = |q: f64| {
            let rank = ((q * all.len() as f64).ceil() as usize).clamp(1, all.len());
            round(f64::from(all[rank - 1]) / 10.0, 1)
        };
        m.insert("fwd_p50_us".into(), json!(at(0.50)));
        m.insert("fwd_p95_us".into(), json!(at(0.95)));
        m.insert("fwd_p99_us".into(), json!(at(0.99)));
        m.insert("fwd_p999_us".into(), json!(at(0.999)));
    }
    if let Some(jitter) = mean_jitter_us(recorders) {
        m.insert("fwd_jitter_us".into(), json!(jitter));
    }
}

/// Inserts `jitter_us` (RFC 3550 interarrival jitter in µs) into `m` for `media`.
pub fn merge_media_jitter_metrics(recorders: &[LatencyRecorder], m: &mut Map<String, Value>) {
    if let Some(jitter) = mean_jitter_us(recorders) {
        m.insert("jitter_us".into(), json!(jitter));
    }
}

/// Metrics for the `failover` scenario (ICE restart to DataChannel echo round trip, ms).
#[must_use]
pub fn failover_metrics(samples: &mut [Duration], failures: u64) -> Map<String, Value> {
    let mut m = latency_metrics(samples, "ms");
    if let Some(v) = m.get("p50_ms").cloned() {
        m.insert("failover_p50_ms".into(), v);
    }
    if let Some(v) = m.get("p99_ms").cloned() {
        m.insert("failover_p99_ms".into(), v);
    }
    m.insert("failures".into(), json!(failures));
    m
}

/// Metrics for the `room` scenario (many-to-many conferencing through an in-process SFU).
#[must_use]
pub fn room_metrics(
    participants: usize,
    rss_before_kib: Option<u64>,
    a: &Snapshot,
    b: &Snapshot,
    expected: u64,
    recorders: &[LatencyRecorder],
) -> Map<String, Value> {
    let mut m = packet_metrics(a, b, expected);
    m.insert("participants".into(), json!(participants));
    m.insert(
        "streams".into(),
        json!(participants * participants.saturating_sub(1)),
    );
    let rss_after = proc::rss_kib();
    m.insert("rss_before_kib".into(), json!(rss_before_kib));
    m.insert("rss_after_kib".into(), json!(rss_after));
    if participants > 0
        && let (Some(before), Some(after)) = (rss_before_kib, rss_after)
    {
        m.insert(
            "rss_per_participant_bytes".into(),
            json!(round(
                (after as f64 - before as f64) * 1024.0 / participants as f64,
                0
            )),
        );
    }
    merge_fwd_latency_metrics(recorders, &mut m);
    m
}

/// A message or RTP payload of `size` bytes whose first eight bytes carry `seq` (big endian);
/// the rest is a fixed pattern (incompressible enough: nothing in the path compresses).
#[must_use]
pub fn payload(size: usize, seq: u64) -> Vec<u8> {
    let mut v: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(31)).collect();
    v[..8].copy_from_slice(&seq.to_be_bytes());
    v
}

/// The sequence number [`payload`] put into a message.
#[must_use]
pub fn seq_of(data: &[u8]) -> Option<u64> {
    data.get(..8)
        .map(|b| u64::from_be_bytes(b.try_into().expect("eight bytes")))
}

/// The payload type an SDP's first `a=rtpmap:<pt> <codec>/...` line gives `codec`
/// (case-insensitive), for stacks whose API does not say which one was negotiated.
#[must_use]
pub fn payload_type_of(sdp: &str, codec: &str) -> Option<u8> {
    sdp.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("a=rtpmap:")?;
        let (pt, name) = rest.split_once(' ')?;
        let name = name.split('/').next()?;
        name.eq_ignore_ascii_case(codec)
            .then(|| pt.parse().ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Args, String> {
        Args::parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn the_command_line_parses_with_defaults() {
        let a = args("throughput --size 65536 --unordered --conns 10").unwrap();
        assert_eq!(a.scenario, Scenario::Throughput);
        assert_eq!((a.size, a.conns, a.ordered), (65536, 10, false));
        assert_eq!(args("setup").unwrap().count, 20);
        assert!(args("nope").is_err());
        assert!(args("rtt --size 4").is_err());
        assert!(args("media --pps").is_err());
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        let mut s: Vec<Duration> = (1..=100).map(Duration::from_micros).collect();
        let m = latency_metrics(&mut s, "us");
        assert_eq!(m["p50_us"], json!(50.0));
        assert_eq!(m["p99_us"], json!(99.0));
        assert_eq!(m["max_us"], json!(100.0));
    }

    #[test]
    fn the_pacer_owes_what_is_due_since_the_start() {
        let mut p = Pacer::new(1000);
        let start = p.start;
        assert_eq!(p.due(start + Duration::from_millis(10)), 10);
        assert_eq!(p.due(start + Duration::from_millis(10)), 0);
        assert_eq!(p.due(start + Duration::from_millis(35)), 25);
    }

    #[test]
    fn the_payload_type_is_read_from_the_rtpmap() {
        let sdp = "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\na=rtpmap:96 VP8/90000\r\na=rtpmap:97 rtx/90000\r\n";
        assert_eq!(payload_type_of(sdp, "vp8"), Some(96));
        assert_eq!(payload_type_of(sdp, "H264"), None);
    }

    #[test]
    fn allocations_are_reported_after_counting_stops() {
        // The drivers' order: enable, snapshot, window, snapshot, disable, then the metrics.
        let c = Counters::default();
        alloc::enable(true);
        let a = Snapshot::take(&c);
        c.add(100);
        let mut b = Snapshot::take(&c);
        alloc::enable(false);
        b.allocs = a.allocs + 7;
        b.alloc_bytes = a.alloc_bytes + 700;
        let m = window_metrics(&a, &b, 1, "msg");
        assert_eq!(m["allocs_per_msg"], json!(7.0));
        assert_eq!(m["alloc_bytes_per_msg"], json!(700.0));
        let uncounted = Snapshot::take(&c);
        assert!(!window_metrics(&uncounted, &uncounted, 1, "msg").contains_key("allocs_per_msg"));
    }

    #[test]
    fn a_payload_carries_its_sequence_number() {
        let p = payload(200, 42);
        assert_eq!(p.len(), 200);
        assert_eq!(seq_of(&p), Some(42));
    }

    #[test]
    fn room_and_failover_cli_parse() {
        let r = args("room --participants 10 --pps 100 --size 1200").unwrap();
        assert_eq!(r.scenario, Scenario::Room);
        assert_eq!((r.participants, r.pps, r.size), (10, 100, 1200));
        assert!(args("room --participants 1").is_err());
        assert!(args("forward --size 8").is_err());
        let f = args("failover").unwrap();
        assert_eq!(f.scenario, Scenario::Failover);
        assert_eq!(f.count, 20);
    }

    #[test]
    fn latency_recorder_computes_percentiles_and_rfc3550_jitter() {
        let mut rec = LatencyRecorder::new(1000, 1000, 2);
        // 1000 packets with latencies 100..=1099 us (100_000..=1_099_000 ns), constant +1 us step.
        for i in 0..1000u64 {
            let send_ns = 1_000_000 + i * 1_000_000;
            let lat_ns = (100 + i) * 1_000;
            rec.record(0x1234, send_ns, send_ns + lat_ns);
        }
        let mut m = Map::new();
        merge_fwd_latency_metrics(&[rec], &mut m);
        assert_eq!(m["fwd_p50_us"], json!(599.0));
        assert_eq!(m["fwd_p95_us"], json!(1049.0));
        assert_eq!(m["fwd_p99_us"], json!(1089.0));
        assert_eq!(m["fwd_p999_us"], json!(1098.0));
        // Each step changes transit by exactly 1.0 us, so RFC 3550 jitter converges to 1.0 us.
        assert_eq!(m["fwd_jitter_us"], json!(1.0));
    }

    #[test]
    fn failover_metrics_exposes_p50_and_p99() {
        let mut s: Vec<Duration> = (1..=100).map(Duration::from_millis).collect();
        let m = failover_metrics(&mut s, 1);
        assert_eq!(m["failover_p50_ms"], json!(50.0));
        assert_eq!(m["failover_p99_ms"], json!(99.0));
        assert_eq!(m["failures"], json!(1));
    }
}
