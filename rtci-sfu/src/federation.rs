//! Pure sans-I/O multi-region SFU federation control & data-plane router.
//!
//! Coordinates encrypted inter-region SFU cascading across arbitrary multi-region
//! topologies (triangles, diamonds, meshes) without any async runtime, socket, or I/O
//! dependency. All time-dependent behavior (EWMA metrics, heartbeat timeouts, hysteresis)
//! is driven deterministically by caller-supplied [`Instant`] timestamps.
//!
//! ## Key Capabilities
//!
//! * **Region & Link Health** ([`RegionId`], [`RegionLink`], [`LinkHealth`],
//!   [`RegionHealthState`]): EWMA RTT and packet-loss tracking, load/capacity weighting,
//!   heartbeat liveness expiry, and hysteresis-protected `Healthy` / `Degraded` / `Down`
//!   transitions.
//! * **Loop-Free Multi-Hop Routing** ([`FederationTopology`], [`HopPath`], [`RouteEntry`]):
//!   Dijkstra shortest-path computation over composite link cost (RTT + loss penalty +
//!   load penalty + degraded penalty + hop tie-breaker), paired with strict split-horizon
//!   and hop-path cycle prevention.
//! * **Demand-Driven Track Subscription Forwarding** ([`FederationRouter`],
//!   [`FederationAction`]): opens an upstream cascade leg only on `0 -> 1` demand and
//!   tears it down on `1 -> 0` demand, eliminating idle inter-region bandwidth.
//! * **Active-Speaker Priority Pinning**: integrates with active-speaker rankings (e.g.,
//!   from [`crate::speaker::ActiveSpeakerDetector`]) to keep top-N active speakers pinned
//!   with priority while optionally pausing non-speaker video legs under
//!   [`FederationConfig::max_active_video_legs_per_room`] (audio always flows).
//! * **Automatic Relay Failover & Recovery**: link degradation or timeout immediately
//!   recomputes paths, closes broken legs, opens backup transit legs, and emits
//!   [`FederationAction::RequestKeyframe`] + [`FederationAction::RouteChanged`], then
//!   recovers smoothly back to direct paths once hysteresis confirms link health.

use std::borrow::Borrow;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;

use crate::room::{RoomId, TrackId};
use crate::speaker::SpeakerChange;

/// Unique identifier for a federated SFU region (e.g., `"us-east"`, `"eu-west"`, `"ap-south"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionId(String);

impl RegionId {
    /// Creates a new [`RegionId`] from any string-like value.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the region identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for RegionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for RegionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for RegionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for RegionId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// Health state of an inter-region link or peer region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionHealthState {
    /// Operating within normal RTT, packet loss, and heartbeat freshness bounds.
    Healthy,
    /// Experiencing elevated RTT or packet loss, or awaiting recovery probes.
    Degraded,
    /// Unreachable due to heartbeat timeout, catastrophic packet loss, or explicit failure.
    Down,
}

/// Thresholds, EWMA parameters, and composite routing weights for link health evaluation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealthConfig {
    /// EWMA smoothing factor (`0.01..=1.0`, higher adapts faster). Defaults to `0.3`.
    pub ewma_alpha: f64,
    /// EWMA RTT (ms) above which a `Healthy` link transitions to `Degraded`. Defaults to `150.0`.
    pub degraded_rtt_ms: f64,
    /// Hysteresis RTT (ms) at or below which a `Degraded`/`Down` link may recover to `Healthy`.
    /// Defaults to `120.0`.
    pub healthy_rtt_ms: f64,
    /// EWMA packet loss ratio (`0.0..=1.0`) above which a `Healthy` link transitions to
    /// `Degraded`. Defaults to `0.02` (2%).
    pub degraded_loss: f64,
    /// Hysteresis packet loss ratio at or below which a `Degraded`/`Down` link may recover to
    /// `Healthy`. Defaults to `0.01` (1%).
    pub healthy_loss: f64,
    /// Catastrophic packet loss ratio (`0.0..=1.0`) at or above which a link is marked `Down`.
    /// Defaults to `0.25` (25%).
    pub down_loss: f64,
    /// Maximum time since the last heartbeat/metric update before a link transitions to `Down`.
    /// Defaults to `5s`.
    pub down_timeout: Duration,
    /// Consecutive healthy metric samples required before promoting `Degraded`/`Down` back to
    /// `Healthy`. Defaults to `2`.
    pub recovery_probes: u32,
    /// Millisecond-equivalent routing penalty per `1.0` packet loss ratio (e.g., `1000.0` adds
    /// `50 ms` for 5% loss). Defaults to `1000.0`.
    pub loss_penalty_ms: f64,
    /// Millisecond-equivalent routing penalty per `1.0` normalized link load. Defaults to `100.0`.
    pub load_penalty_ms: f64,
    /// Additive routing penalty (ms) applied to `Degraded` links so healthy multi-hop paths are
    /// preferred over degraded direct links while keeping degraded links usable as fallback.
    /// Defaults to `500.0`.
    pub degraded_penalty_ms: f64,
    /// Small per-hop routing cost (ms) favoring fewer hops when link metrics tie. Defaults to
    /// `5.0`.
    pub hop_penalty_ms: f64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            degraded_rtt_ms: 150.0,
            healthy_rtt_ms: 120.0,
            degraded_loss: 0.02,
            healthy_loss: 0.01,
            down_loss: 0.25,
            down_timeout: Duration::from_secs(5),
            recovery_probes: 2,
            loss_penalty_ms: 1000.0,
            load_penalty_ms: 100.0,
            degraded_penalty_ms: 500.0,
            hop_penalty_ms: 5.0,
        }
    }
}

/// Instantaneous telemetry sample reported for an inter-region link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkMetricsSample {
    /// Measured round-trip time in milliseconds.
    pub rtt_ms: f64,
    /// Observed packet loss ratio in `0.0..=1.0`.
    pub loss_ratio: f64,
    /// Normalized link/region load (`0.0` = idle, `1.0` = at nominal capacity).
    pub load: f64,
}

impl LinkMetricsSample {
    /// Creates a new telemetry sample with sanitized values.
    #[must_use]
    pub fn new(rtt_ms: f64, loss_ratio: f64, load: f64) -> Self {
        Self {
            rtt_ms: sanitize_non_negative(rtt_ms),
            loss_ratio: sanitize_loss(loss_ratio),
            load: sanitize_non_negative(load),
        }
    }
}

/// Live health and telemetry state of a directed inter-region link.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkHealth {
    /// Smoothed EWMA round-trip time in milliseconds.
    pub rtt_ms: f64,
    /// Smoothed EWMA packet loss ratio (`0.0..=1.0`).
    pub loss_ratio: f64,
    /// Current active load (`0.0` = idle, `1.0` = full nominal capacity).
    pub load: f64,
    /// Relative capacity weight (`> 0.0`; higher capacity reduces effective load penalty).
    pub capacity_weight: f64,
    /// Timestamp of the last received heartbeat or metric update.
    pub last_heartbeat: Instant,
    /// Current health classification.
    pub state: RegionHealthState,
    consecutive_healthy_samples: u32,
}

impl LinkHealth {
    /// Creates a new [`LinkHealth`] initialized with `rtt_ms` and `now`, classifying its initial
    /// state against default thresholds (`Healthy` unless `rtt_ms` is extreme).
    #[must_use]
    pub fn new(rtt_ms: f64, now: Instant) -> Self {
        Self {
            rtt_ms: sanitize_non_negative(rtt_ms),
            loss_ratio: 0.0,
            load: 0.0,
            capacity_weight: 1.0,
            last_heartbeat: now,
            state: RegionHealthState::Healthy,
            consecutive_healthy_samples: 0,
        }
    }

    /// Creates a new [`LinkHealth`] evaluated immediately against `config`.
    #[must_use]
    pub fn with_config(
        rtt_ms: f64,
        loss_ratio: f64,
        load: f64,
        now: Instant,
        config: &HealthConfig,
    ) -> Self {
        let mut h = Self {
            rtt_ms: sanitize_non_negative(rtt_ms),
            loss_ratio: sanitize_loss(loss_ratio),
            load: sanitize_non_negative(load),
            capacity_weight: 1.0,
            last_heartbeat: now,
            state: RegionHealthState::Healthy,
            consecutive_healthy_samples: 0,
        };
        if h.loss_ratio >= config.down_loss {
            h.state = RegionHealthState::Down;
        } else if h.rtt_ms > config.degraded_rtt_ms || h.loss_ratio > config.degraded_loss {
            h.state = RegionHealthState::Degraded;
        }
        h
    }

    /// Sets the relative capacity weight (clamped to at least `0.01`).
    #[must_use]
    pub fn with_capacity_weight(mut self, capacity_weight: f64) -> Self {
        self.capacity_weight = sanitize_capacity(capacity_weight);
        self
    }

    /// Updates EWMA RTT, packet loss, load, and heartbeat freshness from `sample` at `now`,
    /// applying hysteresis rules from `config`. Returns the resulting [`RegionHealthState`].
    pub fn record_metrics(
        &mut self,
        sample: LinkMetricsSample,
        now: Instant,
        config: &HealthConfig,
    ) -> RegionHealthState {
        let rtt = sanitize_non_negative(sample.rtt_ms);
        let loss = sanitize_loss(sample.loss_ratio);
        let load = sanitize_non_negative(sample.load);
        let alpha = config.ewma_alpha.clamp(0.01, 1.0);

        if self.state == RegionHealthState::Down {
            // Re-seed EWMA on first fresh measurement after an outage so stale pre-outage
            // numbers do not trap recovery.
            self.rtt_ms = rtt;
            self.loss_ratio = loss;
        } else {
            self.rtt_ms = alpha * rtt + (1.0 - alpha) * self.rtt_ms;
            self.loss_ratio = alpha * loss + (1.0 - alpha) * self.loss_ratio;
        }
        self.load = load;
        self.last_heartbeat = now;

        // Instant catastrophic loss or EWMA loss crossing down_loss immediately marks Down.
        if loss >= config.down_loss || self.loss_ratio >= config.down_loss {
            self.state = RegionHealthState::Down;
            self.consecutive_healthy_samples = 0;
            return self.state;
        }

        let within_healthy_band =
            self.rtt_ms <= config.healthy_rtt_ms && self.loss_ratio <= config.healthy_loss;
        let exceeds_degraded_band =
            self.rtt_ms > config.degraded_rtt_ms || self.loss_ratio > config.degraded_loss;

        match self.state {
            RegionHealthState::Healthy => {
                if exceeds_degraded_band {
                    self.state = RegionHealthState::Degraded;
                    self.consecutive_healthy_samples = 0;
                }
            }
            RegionHealthState::Degraded => {
                if within_healthy_band {
                    self.consecutive_healthy_samples =
                        self.consecutive_healthy_samples.saturating_add(1);
                    if self.consecutive_healthy_samples >= config.recovery_probes.max(1) {
                        self.state = RegionHealthState::Healthy;
                        self.consecutive_healthy_samples = 0;
                    }
                } else {
                    self.consecutive_healthy_samples = 0;
                }
            }
            RegionHealthState::Down => {
                // First live non-catastrophic measurement brings the link back to Degraded (or
                // directly to Healthy if recovery_probes <= 1 and metrics are in the healthy band).
                if within_healthy_band {
                    self.consecutive_healthy_samples = 1;
                    if self.consecutive_healthy_samples >= config.recovery_probes.max(1) {
                        self.state = RegionHealthState::Healthy;
                        self.consecutive_healthy_samples = 0;
                    } else {
                        self.state = RegionHealthState::Degraded;
                    }
                } else {
                    self.state = RegionHealthState::Degraded;
                    self.consecutive_healthy_samples = 0;
                }
            }
        }

        self.state
    }

    /// Refreshes heartbeat liveness at `now` without changing RTT/loss estimates.
    ///
    /// If the link was previously `Down` and existing metrics are within healthy thresholds,
    /// consecutive heartbeats advance recovery hysteresis toward `Healthy`.
    pub fn record_heartbeat(&mut self, now: Instant, config: &HealthConfig) -> RegionHealthState {
        self.last_heartbeat = now;
        if self.loss_ratio >= config.down_loss {
            self.state = RegionHealthState::Down;
            self.consecutive_healthy_samples = 0;
            return self.state;
        }
        let within_healthy_band =
            self.rtt_ms <= config.healthy_rtt_ms && self.loss_ratio <= config.healthy_loss;
        match self.state {
            RegionHealthState::Healthy => {}
            RegionHealthState::Degraded => {
                if within_healthy_band {
                    self.consecutive_healthy_samples =
                        self.consecutive_healthy_samples.saturating_add(1);
                    if self.consecutive_healthy_samples >= config.recovery_probes.max(1) {
                        self.state = RegionHealthState::Healthy;
                        self.consecutive_healthy_samples = 0;
                    }
                }
            }
            RegionHealthState::Down => {
                if within_healthy_band {
                    self.consecutive_healthy_samples = 1;
                    if self.consecutive_healthy_samples >= config.recovery_probes.max(1) {
                        self.state = RegionHealthState::Healthy;
                        self.consecutive_healthy_samples = 0;
                    } else {
                        self.state = RegionHealthState::Degraded;
                    }
                } else {
                    self.state = RegionHealthState::Degraded;
                    self.consecutive_healthy_samples = 0;
                }
            }
        }
        self.state
    }

    /// Checks heartbeat freshness at `now`, transitioning the link to [`RegionHealthState::Down`]
    /// if `now - last_heartbeat >= config.down_timeout`.
    pub fn check_timeout(&mut self, now: Instant, config: &HealthConfig) -> RegionHealthState {
        if self.state != RegionHealthState::Down
            && now.saturating_duration_since(self.last_heartbeat) >= config.down_timeout
        {
            self.state = RegionHealthState::Down;
            self.consecutive_healthy_samples = 0;
        }
        self.state
    }

    /// Explicitly marks the link as [`RegionHealthState::Down`].
    pub fn mark_down(&mut self) {
        self.state = RegionHealthState::Down;
        self.consecutive_healthy_samples = 0;
    }

    /// Computes the composite Dijkstra edge cost for this link, or `None` if the link is `Down`.
    ///
    /// Cost formula:
    /// `rtt_ms + loss_ratio * loss_penalty_ms + (load / capacity_weight) * load_penalty_ms
    /// + hop_penalty_ms + (degraded_penalty_ms if Degraded)`.
    #[must_use]
    pub fn composite_cost(&self, config: &HealthConfig) -> Option<f64> {
        match self.state {
            RegionHealthState::Down => None,
            RegionHealthState::Healthy | RegionHealthState::Degraded => {
                let effective_load = self.load / self.capacity_weight.max(0.01);
                let degraded_penalty = if self.state == RegionHealthState::Degraded {
                    config.degraded_penalty_ms
                } else {
                    0.0
                };
                let cost = self.rtt_ms
                    + self.loss_ratio * config.loss_penalty_ms
                    + effective_load * config.load_penalty_ms
                    + config.hop_penalty_ms
                    + degraded_penalty;
                Some(sanitize_non_negative(cost))
            }
        }
    }
}

/// Snapshot of a directed link between two regions in a [`FederationTopology`].
#[derive(Debug, Clone, PartialEq)]
pub struct RegionLink {
    /// Source region of the directed link.
    pub from: RegionId,
    /// Destination region of the directed link.
    pub to: RegionId,
    /// Current health and metrics of the link.
    pub health: LinkHealth,
}

/// Ordered list of visited regions used for split-horizon and cycle prevention.
///
/// A media packet or track announcement carrying a [`HopPath`] is never forwarded to a
/// region that already appears in `hops`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct HopPath {
    hops: Vec<RegionId>,
}

impl HopPath {
    /// Creates a new hop path seeded with `origin`.
    #[must_use]
    pub fn new(origin: RegionId) -> Self {
        Self { hops: vec![origin] }
    }

    /// Wraps an existing vector of visited regions into a [`HopPath`].
    #[must_use]
    pub fn from_hops(hops: Vec<RegionId>) -> Self {
        Self { hops }
    }

    /// Returns `true` if `region` is already present in this hop path.
    #[must_use]
    pub fn contains(&self, region: &RegionId) -> bool {
        self.hops.iter().any(|r| r == region)
    }

    /// Returns a new [`HopPath`] with `region` appended, or `None` if appending `region` would
    /// create a cycle (i.e., `region` is already visited).
    #[must_use]
    pub fn extend(&self, region: RegionId) -> Option<Self> {
        if self.contains(&region) {
            return None;
        }
        let mut hops = self.hops.clone();
        hops.push(region);
        Some(Self { hops })
    }

    /// Returns the originating (first) region in the path, if non-empty.
    #[must_use]
    pub fn origin(&self) -> Option<&RegionId> {
        self.hops.first()
    }

    /// Returns the most recently visited (last) region in the path, if non-empty.
    #[must_use]
    pub fn last(&self) -> Option<&RegionId> {
        self.hops.last()
    }

    /// Returns the visited regions as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[RegionId] {
        &self.hops
    }

    /// Consumes the [`HopPath`] and returns the underlying `Vec<RegionId>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<RegionId> {
        self.hops
    }

    /// Number of hops recorded in this path.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hops.len()
    }

    /// Returns `true` if no regions have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
}

/// Shortest-path routing result between two regions in a [`FederationTopology`].
#[derive(Debug, Clone, PartialEq)]
pub struct RouteEntry {
    /// Destination region.
    pub target: RegionId,
    /// Immediate next-hop region along the lowest-cost path.
    pub next_hop: RegionId,
    /// Full loop-free sequence of regions from source (inclusive) to `target` (inclusive).
    pub path: Vec<RegionId>,
    /// Total composite path cost (ms-equivalent).
    pub total_cost: f64,
    /// `true` if any link along `path` is currently [`RegionHealthState::Degraded`].
    pub degraded: bool,
}

/// Multi-region federation graph with health-weighted Dijkstra shortest-path computation.
#[derive(Debug, Clone)]
pub struct FederationTopology {
    config: HealthConfig,
    regions: BTreeSet<RegionId>,
    links: BTreeMap<(RegionId, RegionId), LinkHealth>,
}

impl FederationTopology {
    /// Creates an empty topology with the given [`HealthConfig`].
    #[must_use]
    pub fn new(config: HealthConfig) -> Self {
        Self {
            config,
            regions: BTreeSet::new(),
            links: BTreeMap::new(),
        }
    }

    /// Returns the active [`HealthConfig`].
    #[must_use]
    pub fn config(&self) -> &HealthConfig {
        &self.config
    }

    /// Registers a region node in the topology.
    pub fn add_region(&mut self, region: RegionId) {
        self.regions.insert(region);
    }

    /// Iterates over all registered regions in deterministic lexical order.
    pub fn regions(&self) -> impl Iterator<Item = &RegionId> {
        self.regions.iter()
    }

    /// Inserts or updates a directed link `from -> to`.
    pub fn upsert_link(&mut self, from: RegionId, to: RegionId, health: LinkHealth) {
        self.regions.insert(from.clone());
        self.regions.insert(to.clone());
        self.links.insert((from, to), health);
    }

    /// Inserts or updates a symmetric bidirectional link `a <-> b` with initial `rtt_ms` at `now`.
    pub fn upsert_bidirectional_link(
        &mut self,
        a: RegionId,
        b: RegionId,
        rtt_ms: f64,
        now: Instant,
    ) {
        let health = LinkHealth::with_config(rtt_ms, 0.0, 0.0, now, &self.config);
        self.upsert_link(a.clone(), b.clone(), health.clone());
        self.upsert_link(b, a, health);
    }

    /// Updates the relative capacity weight on directed link `from -> to`.
    /// Returns `true` if the link existed.
    pub fn set_link_capacity(
        &mut self,
        from: &RegionId,
        to: &RegionId,
        capacity_weight: f64,
    ) -> bool {
        if let Some(link) = self.links.get_mut(&(from.clone(), to.clone())) {
            link.capacity_weight = sanitize_capacity(capacity_weight);
            true
        } else {
            false
        }
    }

    /// Returns the health state of directed link `from -> to`, if present.
    #[must_use]
    pub fn link(&self, from: &RegionId, to: &RegionId) -> Option<&LinkHealth> {
        self.links.get(&(from.clone(), to.clone()))
    }

    /// Returns snapshots of all directed links in deterministic order.
    #[must_use]
    pub fn links(&self) -> Vec<RegionLink> {
        self.links
            .iter()
            .map(|((from, to), health)| RegionLink {
                from: from.clone(),
                to: to.clone(),
                health: health.clone(),
            })
            .collect()
    }

    /// Returns all outgoing neighbor links from `region`.
    #[must_use]
    pub fn neighbors(&self, region: &RegionId) -> Vec<(&RegionId, &LinkHealth)> {
        self.links
            .iter()
            .filter(|((from, _), _)| from == region)
            .map(|((_, to), health)| (to, health))
            .collect()
    }

    /// Reports a telemetry sample on directed link `from -> to`.
    /// Returns the updated [`RegionHealthState`], or `None` if the link does not exist.
    pub fn report_link_metrics(
        &mut self,
        from: &RegionId,
        to: &RegionId,
        sample: LinkMetricsSample,
        now: Instant,
    ) -> Option<RegionHealthState> {
        let link = self.links.get_mut(&(from.clone(), to.clone()))?;
        Some(link.record_metrics(sample, now, &self.config))
    }

    /// Reports a telemetry sample on both directions `a -> b` and `b -> a` (whichever exist).
    /// Returns the updated state of `a -> b` (or `b -> a` if only the reverse exists).
    pub fn report_bidirectional_metrics(
        &mut self,
        a: &RegionId,
        b: &RegionId,
        sample: LinkMetricsSample,
        now: Instant,
    ) -> Option<RegionHealthState> {
        let fwd = self.report_link_metrics(a, b, sample, now);
        let rev = self.report_link_metrics(b, a, sample, now);
        fwd.or(rev)
    }

    /// Records a heartbeat on directed link `from -> to`.
    pub fn record_heartbeat(
        &mut self,
        from: &RegionId,
        to: &RegionId,
        now: Instant,
    ) -> Option<RegionHealthState> {
        let link = self.links.get_mut(&(from.clone(), to.clone()))?;
        Some(link.record_heartbeat(now, &self.config))
    }

    /// Marks directed link `from -> to` as [`RegionHealthState::Down`].
    pub fn mark_link_down(&mut self, from: &RegionId, to: &RegionId) -> bool {
        if let Some(link) = self.links.get_mut(&(from.clone(), to.clone())) {
            link.mark_down();
            true
        } else {
            false
        }
    }

    /// Marks both `a -> b` and `b -> a` (whichever exist) as [`RegionHealthState::Down`].
    pub fn mark_bidirectional_link_down(&mut self, a: &RegionId, b: &RegionId) -> bool {
        let fwd = self.mark_link_down(a, b);
        let rev = self.mark_link_down(b, a);
        fwd || rev
    }

    /// Evaluates heartbeat timeouts across all links at `now`.
    /// Returns every `(from, to, new_state)` whose health state changed.
    pub fn poll_timers(&mut self, now: Instant) -> Vec<(RegionId, RegionId, RegionHealthState)> {
        let mut transitions = Vec::new();
        for ((from, to), link) in &mut self.links {
            let old = link.state;
            let new = link.check_timeout(now, &self.config);
            if new != old {
                transitions.push((from.clone(), to.clone(), new));
            }
        }
        transitions
    }

    /// Computes the lowest-cost loop-free path from `from` to `to` using Dijkstra's algorithm.
    ///
    /// Excludes all [`RegionHealthState::Down`] links and applies
    /// [`HealthConfig::degraded_penalty_ms`] to [`RegionHealthState::Degraded`] links.
    /// Returns `None` if `from == to` or no reachable path exists.
    #[must_use]
    pub fn shortest_path(&self, from: &RegionId, to: &RegionId) -> Option<RouteEntry> {
        let empty = HashSet::new();
        self.shortest_path_avoiding(from, to, &empty)
    }

    /// Computes the lowest-cost loop-free path from `from` to `to` while excluding any
    /// intermediate or target region in `excluded` (except `from` itself).
    #[must_use]
    pub fn shortest_path_avoiding(
        &self,
        from: &RegionId,
        to: &RegionId,
        excluded: &HashSet<RegionId>,
    ) -> Option<RouteEntry> {
        if from == to || excluded.contains(to) {
            return None;
        }
        if !self.regions.contains(from) || !self.regions.contains(to) {
            return None;
        }

        let mut dist: BTreeMap<RegionId, (f64, usize, bool)> = BTreeMap::new();
        let mut prev: BTreeMap<RegionId, RegionId> = BTreeMap::new();
        let mut heap: BinaryHeap<HeapNode> = BinaryHeap::new();

        dist.insert(from.clone(), (0.0, 0, false));
        heap.push(HeapNode {
            cost: 0.0,
            hops: 0,
            region: from.clone(),
        });

        while let Some(HeapNode { cost, hops, region }) = heap.pop() {
            if let Some(&(best_cost, best_hops, _)) = dist.get(&region)
                && (cost.total_cmp(&best_cost) == Ordering::Greater
                    || (cost.total_cmp(&best_cost) == Ordering::Equal && hops > best_hops))
            {
                continue;
            }
            if &region == to {
                break;
            }
            let cur_degraded = dist.get(&region).is_some_and(|(_, _, d)| *d);

            for (neighbor, link) in self.neighbors(&region) {
                if neighbor == from || excluded.contains(neighbor) {
                    continue;
                }
                let Some(edge_cost) = link.composite_cost(&self.config) else {
                    continue;
                };
                let next_cost = cost + edge_cost;
                let next_hops = hops + 1;
                let next_degraded = cur_degraded || link.state == RegionHealthState::Degraded;

                let is_better = match dist.get(neighbor) {
                    None => true,
                    Some(&(existing_cost, existing_hops, _)) => {
                        match next_cost.total_cmp(&existing_cost) {
                            Ordering::Less => true,
                            Ordering::Equal => match next_hops.cmp(&existing_hops) {
                                Ordering::Less => true,
                                Ordering::Equal => prev
                                    .get(neighbor)
                                    .is_some_and(|existing_prev| &region < existing_prev),
                                Ordering::Greater => false,
                            },
                            Ordering::Greater => false,
                        }
                    }
                };

                if is_better {
                    dist.insert(neighbor.clone(), (next_cost, next_hops, next_degraded));
                    prev.insert(neighbor.clone(), region.clone());
                    heap.push(HeapNode {
                        cost: next_cost,
                        hops: next_hops,
                        region: neighbor.clone(),
                    });
                }
            }
        }

        let &(total_cost, _, degraded) = dist.get(to)?;
        let mut path = Vec::new();
        let mut cursor = to.clone();
        path.push(cursor.clone());
        while &cursor != from {
            let parent = prev.get(&cursor)?.clone();
            path.push(parent.clone());
            cursor = parent;
        }
        path.reverse();
        let next_hop = path.get(1)?.clone();

        Some(RouteEntry {
            target: to.clone(),
            next_hop,
            path,
            total_cost,
            degraded,
        })
    }

    /// Computes the full routing table from `from` to every reachable remote region.
    #[must_use]
    pub fn compute_routing_table(&self, from: &RegionId) -> BTreeMap<RegionId, RouteEntry> {
        let mut table = BTreeMap::new();
        for target in &self.regions {
            if target == from {
                continue;
            }
            if let Some(entry) = self.shortest_path(from, target) {
                table.insert(target.clone(), entry);
            }
        }
        table
    }

    /// Evaluates the best path from `from` to `to` constrained to take `first_hop` as its first
    /// step, avoiding `excluded`. Used for route-switch hysteresis.
    fn path_via_first_hop(
        &self,
        from: &RegionId,
        first_hop: &RegionId,
        to: &RegionId,
        excluded: &HashSet<RegionId>,
    ) -> Option<RouteEntry> {
        if excluded.contains(first_hop) || excluded.contains(to) {
            return None;
        }
        let first_link = self.link(from, first_hop)?;
        let first_cost = first_link.composite_cost(&self.config)?;
        let first_degraded = first_link.state == RegionHealthState::Degraded;

        if first_hop == to {
            return Some(RouteEntry {
                target: to.clone(),
                next_hop: first_hop.clone(),
                path: vec![from.clone(), first_hop.clone()],
                total_cost: first_cost,
                degraded: first_degraded,
            });
        }

        let mut tail_excluded = excluded.clone();
        tail_excluded.insert(from.clone());
        let tail = self.shortest_path_avoiding(first_hop, to, &tail_excluded)?;
        let mut path = Vec::with_capacity(tail.path.len() + 1);
        path.push(from.clone());
        path.extend(tail.path);
        Some(RouteEntry {
            target: to.clone(),
            next_hop: first_hop.clone(),
            path,
            total_cost: first_cost + tail.total_cost,
            degraded: first_degraded || tail.degraded,
        })
    }
}

/// Globally unique identifier for a track published in a federated SFU cluster.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FederatedTrackId {
    /// Region where the original publisher is connected.
    pub origin_region: RegionId,
    /// Room identifier within the cluster.
    pub room_id: RoomId,
    /// Logical track identifier within the room.
    pub track_id: TrackId,
}

impl FederatedTrackId {
    /// Creates a new [`FederatedTrackId`].
    #[must_use]
    pub fn new(
        origin_region: impl Into<RegionId>,
        room_id: impl Into<RoomId>,
        track_id: impl Into<TrackId>,
    ) -> Self {
        Self {
            origin_region: origin_region.into(),
            room_id: room_id.into(),
            track_id: track_id.into(),
        }
    }
}

/// Configuration for [`FederationRouter`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FederationConfig {
    /// Link health thresholds, EWMA smoothing, and Dijkstra cost weights.
    pub health: HealthConfig,
    /// Optional cap on simultaneous active remote **video** cascade legs per room.
    ///
    /// When set, active speakers ranked via [`FederationRouter::update_active_speakers`] are
    /// pinned with highest priority and non-speaker video legs above the cap are paused
    /// (closed). **Audio tracks are never capped and always flow.**
    pub max_active_video_legs_per_room: Option<usize>,
    /// Minimum composite cost improvement (ms-equivalent) required before switching between two
    /// equally healthy routes. Prevents flapping when two paths have similar RTTs. Defaults to
    /// `10.0`.
    pub route_switch_margin_ms: f64,
    /// When `true`, remote tracks ranked in [`FederationRouter::update_active_speakers`] stay
    /// pinned/hot on inter-region links even if local subscriber demand temporarily drops to `0`.
    /// Defaults to `false` (strict `0 -> 1` demand-driven leg opening).
    pub prewarm_active_speakers: bool,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            health: HealthConfig::default(),
            max_active_video_legs_per_room: None,
            route_switch_margin_ms: 10.0,
            prewarm_active_speakers: false,
        }
    }
}

/// Output action emitted by [`FederationRouter`] for the caller's cascade transport layer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FederationAction {
    /// Open an upstream cascade leg to `next_hop` to pull media for `track`.
    OpenCascadeLeg {
        /// Immediate upstream peer region.
        next_hop: RegionId,
        /// Target federated track.
        track: FederatedTrackId,
    },
    /// Close an active upstream cascade leg to `next_hop` for `track`.
    CloseCascadeLeg {
        /// Upstream peer region whose leg should be closed.
        next_hop: RegionId,
        /// Target federated track.
        track: FederatedTrackId,
    },
    /// Forward a media packet for `track` to downstream neighbor `next_hop`.
    ForwardPacket {
        /// Immediate downstream peer region.
        next_hop: RegionId,
        /// Target federated track.
        track: FederatedTrackId,
        /// Opaque media payload bytes (e.g., RTP packet or frame payload).
        payload: Bytes,
        /// Visited regions including this region, for downstream cycle prevention.
        hop_path: Vec<RegionId>,
    },
    /// Deliver an inbound federated media packet to local subscribers in this region.
    DeliverLocal {
        /// Target federated track.
        track: FederatedTrackId,
        /// Opaque media payload bytes.
        payload: Bytes,
    },
    /// Request a keyframe (PLI/FIR) from `next_hop` for `track`.
    ///
    /// Emitted automatically for non-audio tracks whenever a new upstream leg opens or fails
    /// over to a different next hop.
    RequestKeyframe {
        /// Upstream peer region to send the keyframe request to.
        next_hop: RegionId,
        /// Target federated track.
        track: FederatedTrackId,
    },
    /// Emitted whenever the active upstream next hop for `track` changes.
    RouteChanged {
        /// Target federated track.
        track: FederatedTrackId,
        /// Previous upstream next hop (`None` if no leg was previously open).
        old_next_hop: Option<RegionId>,
        /// New upstream next hop (`None` if the leg was closed or became unreachable).
        new_next_hop: Option<RegionId>,
    },
}

/// Diagnostic counters exposed by [`FederationRouter::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FederationStats {
    /// Total currently registered federated tracks (local + remote).
    pub tracked_announcements: usize,
    /// Number of currently open upstream inter-region cascade legs.
    pub active_upstream_legs: usize,
    /// Number of demanded remote video tracks currently paused by
    /// [`FederationConfig::max_active_video_legs_per_room`].
    pub paused_video_legs: usize,
    /// Total packets forwarded to downstream peer regions.
    pub packets_forwarded: u64,
    /// Total remote packets delivered to local subscribers.
    pub packets_delivered_local: u64,
    /// Total inbound packets dropped due to split-horizon or hop-path cycle detection.
    pub packets_dropped_loop: u64,
    /// Total automatic upstream route failovers / reroutes performed.
    pub failovers: u64,
    /// Total [`FederationAction::RequestKeyframe`] actions emitted.
    pub keyframes_requested: u64,
}

#[derive(Debug, Clone)]
struct TrackEntry {
    kind: RtpCodecKind,
    local_subscribers: usize,
    downstream_regions: BTreeSet<RegionId>,
    active_upstream: Option<RegionId>,
    paused_by_video_cap: bool,
}

impl TrackEntry {
    fn new(kind: RtpCodecKind) -> Self {
        Self {
            kind,
            local_subscribers: 0,
            downstream_regions: BTreeSet::new(),
            active_upstream: None,
            paused_by_video_cap: false,
        }
    }

    fn total_demand(&self) -> usize {
        self.local_subscribers + self.downstream_regions.len()
    }
}

/// Pure sans-I/O multi-region SFU federation router for a single SFU region node.
#[derive(Debug, Clone)]
pub struct FederationRouter {
    local_region: RegionId,
    config: FederationConfig,
    topology: FederationTopology,
    tracks: BTreeMap<FederatedTrackId, TrackEntry>,
    room_track_index: BTreeMap<(RoomId, TrackId), FederatedTrackId>,
    active_speakers: BTreeMap<RoomId, Vec<TrackId>>,
    packets_forwarded: u64,
    packets_delivered_local: u64,
    packets_dropped_loop: u64,
    failovers: u64,
    keyframes_requested: u64,
}

impl FederationRouter {
    /// Creates a new [`FederationRouter`] anchored at `local_region` with `config`.
    #[must_use]
    pub fn new(local_region: RegionId, config: FederationConfig) -> Self {
        let mut topology = FederationTopology::new(config.health);
        topology.add_region(local_region.clone());
        Self {
            local_region,
            config,
            topology,
            tracks: BTreeMap::new(),
            room_track_index: BTreeMap::new(),
            active_speakers: BTreeMap::new(),
            packets_forwarded: 0,
            packets_delivered_local: 0,
            packets_dropped_loop: 0,
            failovers: 0,
            keyframes_requested: 0,
        }
    }

    /// Returns this router's own [`RegionId`].
    #[must_use]
    pub fn local_region(&self) -> &RegionId {
        &self.local_region
    }

    /// Returns this router's [`FederationConfig`].
    #[must_use]
    pub fn config(&self) -> &FederationConfig {
        &self.config
    }

    /// Borrows the underlying [`FederationTopology`].
    #[must_use]
    pub fn topology(&self) -> &FederationTopology {
        &self.topology
    }

    /// Returns current operational counters.
    #[must_use]
    pub fn stats(&self) -> FederationStats {
        let active_upstream_legs = self
            .tracks
            .values()
            .filter(|t| t.active_upstream.is_some())
            .count();
        let paused_video_legs = self
            .tracks
            .values()
            .filter(|t| t.paused_by_video_cap)
            .count();
        FederationStats {
            tracked_announcements: self.tracks.len(),
            active_upstream_legs,
            paused_video_legs,
            packets_forwarded: self.packets_forwarded,
            packets_delivered_local: self.packets_delivered_local,
            packets_dropped_loop: self.packets_dropped_loop,
            failovers: self.failovers,
            keyframes_requested: self.keyframes_requested,
        }
    }

    /// Returns the currently open upstream next-hop region for `track`, if any.
    #[must_use]
    pub fn active_upstream_leg(&self, track: &FederatedTrackId) -> Option<&RegionId> {
        self.tracks.get(track)?.active_upstream.as_ref()
    }

    /// Returns `true` if `track_id` is currently pinned as an active speaker in `room_id`.
    #[must_use]
    pub fn is_track_pinned(&self, room_id: &str, track_id: &str) -> bool {
        self.speaker_rank(room_id, track_id).is_some()
    }

    /// Returns the currently ranked active speaker tracks for `room_id` (loudest first).
    #[must_use]
    pub fn active_speakers(&self, room_id: &str) -> &[TrackId] {
        self.active_speakers
            .get(room_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns total demand (local subscribers + downstream regions) for `track`.
    #[must_use]
    pub fn demand_count(&self, track: &FederatedTrackId) -> usize {
        self.tracks.get(track).map_or(0, TrackEntry::total_demand)
    }

    /// Returns the number of local subscribers demanding `track`.
    #[must_use]
    pub fn local_demand_count(&self, track: &FederatedTrackId) -> usize {
        self.tracks.get(track).map_or(0, |t| t.local_subscribers)
    }

    /// Returns the downstream peer regions currently pulling `track` from this region.
    #[must_use]
    pub fn downstream_regions(&self, track: &FederatedTrackId) -> Vec<RegionId> {
        self.tracks
            .get(track)
            .map(|t| t.downstream_regions.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns `true` if a remote video track is currently paused due to
    /// [`FederationConfig::max_active_video_legs_per_room`].
    #[must_use]
    pub fn is_video_leg_paused(&self, track: &FederatedTrackId) -> bool {
        self.tracks
            .get(track)
            .is_some_and(|t| t.paused_by_video_cap)
    }

    // -------------------------------------------------------------------------
    // Topology & Health Updates
    // -------------------------------------------------------------------------

    /// Registers a peer region in the topology.
    pub fn add_region(&mut self, region: RegionId) {
        self.topology.add_region(region);
    }

    /// Inserts or updates a directed link `from -> to` and reconciles active routes.
    pub fn upsert_link(
        &mut self,
        from: RegionId,
        to: RegionId,
        health: LinkHealth,
    ) -> Vec<FederationAction> {
        self.topology.upsert_link(from, to, health);
        self.reconcile_all()
    }

    /// Inserts or updates a symmetric bidirectional link `a <-> b` and reconciles active routes.
    pub fn upsert_bidirectional_link(
        &mut self,
        a: RegionId,
        b: RegionId,
        rtt_ms: f64,
        now: Instant,
    ) -> Vec<FederationAction> {
        self.topology.upsert_bidirectional_link(a, b, rtt_ms, now);
        self.reconcile_all()
    }

    /// Sets the relative capacity weight on both directions of `a <-> b` and reconciles routes.
    pub fn set_link_capacity(
        &mut self,
        a: &RegionId,
        b: &RegionId,
        capacity_weight: f64,
    ) -> Vec<FederationAction> {
        self.topology.set_link_capacity(a, b, capacity_weight);
        self.topology.set_link_capacity(b, a, capacity_weight);
        self.reconcile_all()
    }

    /// Reports telemetry metrics for the bidirectional link `a <-> b` at `now` and reconciles
    /// active routes (triggering automatic failover or recovery if warranted).
    pub fn report_link_metrics(
        &mut self,
        a: &RegionId,
        b: &RegionId,
        sample: LinkMetricsSample,
        now: Instant,
    ) -> Vec<FederationAction> {
        self.topology
            .report_bidirectional_metrics(a, b, sample, now);
        self.reconcile_all()
    }

    /// Reports telemetry metrics for the single directed link `from -> to` at `now` and
    /// reconciles active routes.
    pub fn report_directed_link_metrics(
        &mut self,
        from: &RegionId,
        to: &RegionId,
        sample: LinkMetricsSample,
        now: Instant,
    ) -> Vec<FederationAction> {
        self.topology.report_link_metrics(from, to, sample, now);
        self.reconcile_all()
    }

    /// Records a heartbeat for link `a <-> b` at `now` and reconciles active routes.
    pub fn record_heartbeat(
        &mut self,
        a: &RegionId,
        b: &RegionId,
        now: Instant,
    ) -> Vec<FederationAction> {
        self.topology.record_heartbeat(a, b, now);
        self.topology.record_heartbeat(b, a, now);
        self.reconcile_all()
    }

    /// Immediately marks link `a <-> b` as [`RegionHealthState::Down`] and reconciles active
    /// routes (emitting failover actions for any affected cascade legs).
    pub fn mark_link_down(&mut self, a: &RegionId, b: &RegionId) -> Vec<FederationAction> {
        self.topology.mark_bidirectional_link_down(a, b);
        self.reconcile_all()
    }

    /// Advances health timers to `now`, marking stale links as [`RegionHealthState::Down`] and
    /// automatically rerouting any affected active cascade legs.
    pub fn poll_timers(&mut self, now: Instant) -> Vec<FederationAction> {
        let transitions = self.topology.poll_timers(now);
        if transitions.is_empty() {
            Vec::new()
        } else {
            self.reconcile_all()
        }
    }

    // -------------------------------------------------------------------------
    // Track Announcements & Split-Horizon Propagation
    // -------------------------------------------------------------------------

    /// Announces a track published locally in this region.
    ///
    /// Returns the canonical [`FederatedTrackId`] and does not open any upstream cascade leg.
    pub fn announce_local_track(
        &mut self,
        room_id: impl Into<RoomId>,
        track_id: impl Into<TrackId>,
        kind: RtpCodecKind,
    ) -> FederatedTrackId {
        let id = FederatedTrackId::new(self.local_region.clone(), room_id, track_id);
        self.tracks
            .entry(id.clone())
            .and_modify(|e| e.kind = kind)
            .or_insert_with(|| TrackEntry::new(kind));
        self.room_track_index
            .insert((id.room_id.clone(), id.track_id.clone()), id.clone());
        id
    }

    /// Registers a remote track announcement received with cycle-prevention `hop_path`.
    ///
    /// Returns `None` if `hop_path` already contains this region or if `track.origin_region` is
    /// this region (cycle / split-horizon rejection). Otherwise records the track and returns an
    /// extended [`HopPath`] with this region appended for forwarding to peers returned by
    /// [`Self::announcement_targets`].
    pub fn announce_remote_track(
        &mut self,
        track: FederatedTrackId,
        kind: RtpCodecKind,
        hop_path: &HopPath,
    ) -> Option<HopPath> {
        if track.origin_region == self.local_region || hop_path.contains(&self.local_region) {
            return None;
        }
        let extended = hop_path.extend(self.local_region.clone())?;
        self.register_remote_track(track, kind);
        Some(extended)
    }

    /// Registers a remote track directly (when control-plane deduplication is handled externally).
    pub fn register_remote_track(&mut self, track: FederatedTrackId, kind: RtpCodecKind) {
        self.topology.add_region(track.origin_region.clone());
        self.tracks
            .entry(track.clone())
            .and_modify(|e| e.kind = kind)
            .or_insert_with(|| TrackEntry::new(kind));
        self.room_track_index
            .insert((track.room_id.clone(), track.track_id.clone()), track);
    }

    /// Returns all reachable (non-`Down`) direct neighbor regions that do not appear in
    /// `hop_path`, suitable for loop-free split-horizon track announcement propagation.
    #[must_use]
    pub fn announcement_targets(&self, hop_path: &HopPath) -> Vec<RegionId> {
        self.topology
            .neighbors(&self.local_region)
            .into_iter()
            .filter(|(peer, health)| {
                health.state != RegionHealthState::Down && !hop_path.contains(peer)
            })
            .map(|(peer, _)| peer.clone())
            .collect()
    }

    /// Withdraws a previously announced track, closing any active upstream cascade leg and
    /// releasing demand state.
    pub fn withdraw_track(&mut self, track: &FederatedTrackId) -> Vec<FederationAction> {
        let mut actions = Vec::new();
        let Some(entry) = self.tracks.remove(track) else {
            return actions;
        };
        if self
            .room_track_index
            .get(&(track.room_id.clone(), track.track_id.clone()))
            == Some(track)
        {
            self.room_track_index
                .remove(&(track.room_id.clone(), track.track_id.clone()));
        }
        if let Some(old_hop) = entry.active_upstream {
            actions.push(FederationAction::CloseCascadeLeg {
                next_hop: old_hop.clone(),
                track: track.clone(),
            });
            actions.push(FederationAction::RouteChanged {
                track: track.clone(),
                old_next_hop: Some(old_hop),
                new_next_hop: None,
            });
        }
        // Reconcile the room so a paused video track can claim the freed slot if capped.
        actions.extend(self.reconcile_room(&track.room_id));
        actions
    }

    // -------------------------------------------------------------------------
    // Demand-Driven Subscription Management
    // -------------------------------------------------------------------------

    /// Increments local subscriber demand for `(room_id, track_id)`.
    ///
    /// Emits [`FederationAction::OpenCascadeLeg`] + [`FederationAction::RequestKeyframe`]
    /// (for non-audio tracks) + [`FederationAction::RouteChanged`] only when a remote track's
    /// total demand transitions `0 -> 1` (and it is permitted under any configured video-leg cap).
    pub fn subscribe_local(&mut self, room_id: &str, track_id: &str) -> Vec<FederationAction> {
        let Some(track) = self
            .room_track_index
            .get(&(room_id.to_owned(), track_id.to_owned()))
            .cloned()
        else {
            return Vec::new();
        };
        self.subscribe_local_track(&track)
    }

    /// Increments local subscriber demand for a specific [`FederatedTrackId`].
    pub fn subscribe_local_track(&mut self, track: &FederatedTrackId) -> Vec<FederationAction> {
        let Some(entry) = self.tracks.get_mut(track) else {
            return Vec::new();
        };
        entry.local_subscribers = entry.local_subscribers.saturating_add(1);
        let room_id = track.room_id.clone();
        self.reconcile_room(&room_id)
    }

    /// Decrements local subscriber demand for `(room_id, track_id)`.
    ///
    /// Emits [`FederationAction::CloseCascadeLeg`] + [`FederationAction::RouteChanged`] when
    /// total demand (local + downstream) transitions `1 -> 0`.
    pub fn unsubscribe_local(&mut self, room_id: &str, track_id: &str) -> Vec<FederationAction> {
        let Some(track) = self
            .room_track_index
            .get(&(room_id.to_owned(), track_id.to_owned()))
            .cloned()
        else {
            return Vec::new();
        };
        self.unsubscribe_local_track(&track)
    }

    /// Decrements local subscriber demand for a specific [`FederatedTrackId`].
    pub fn unsubscribe_local_track(&mut self, track: &FederatedTrackId) -> Vec<FederationAction> {
        let Some(entry) = self.tracks.get_mut(track) else {
            return Vec::new();
        };
        entry.local_subscribers = entry.local_subscribers.saturating_sub(1);
        let room_id = track.room_id.clone();
        self.reconcile_room(&room_id)
    }

    /// Handles an inbound `OpenCascadeLeg` from `downstream_region` requesting `track` through
    /// this region.
    ///
    /// Rejects self-subscriptions and requests from `track.origin_region` (split-horizon).
    /// When this region acts as a transit node and total demand transitions `0 -> 1`, it opens
    /// an upstream leg toward `track.origin_region`.
    pub fn handle_downstream_leg_open(
        &mut self,
        downstream_region: RegionId,
        track: &FederatedTrackId,
    ) -> Vec<FederationAction> {
        if downstream_region == self.local_region || downstream_region == track.origin_region {
            return Vec::new();
        }
        let Some(entry) = self.tracks.get_mut(track) else {
            return Vec::new();
        };
        entry.downstream_regions.insert(downstream_region);
        let room_id = track.room_id.clone();
        self.reconcile_room(&room_id)
    }

    /// Handles an inbound `CloseCascadeLeg` from `downstream_region` for `track`.
    ///
    /// If this drops total demand to `0`, this region tears down its own upstream leg.
    pub fn handle_downstream_leg_close(
        &mut self,
        downstream_region: &RegionId,
        track: &FederatedTrackId,
    ) -> Vec<FederationAction> {
        let Some(entry) = self.tracks.get_mut(track) else {
            return Vec::new();
        };
        entry.downstream_regions.remove(downstream_region);
        let room_id = track.room_id.clone();
        self.reconcile_room(&room_id)
    }

    // -------------------------------------------------------------------------
    // Active-Speaker Priority Pinning
    // -------------------------------------------------------------------------

    /// Updates the ordered top-N active-speaker tracks for `room_id` (loudest first).
    ///
    /// Active-speaker tracks are pinned with highest priority on inter-region links. When
    /// [`FederationConfig::max_active_video_legs_per_room`] is configured, newly active speakers
    /// preempt non-speaker video legs (closing evicted legs and opening promoted speaker legs
    /// with automatic keyframe requests), while audio legs always continue flowing.
    pub fn update_active_speakers<I, S>(
        &mut self,
        room_id: &str,
        top_n_tracks: I,
    ) -> Vec<FederationAction>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut ranked = Vec::new();
        let mut seen = HashSet::new();
        for track_id in top_n_tracks {
            let owned = track_id.as_ref().to_owned();
            if seen.insert(owned.clone()) {
                ranked.push(owned);
            }
        }
        if ranked.is_empty() {
            self.active_speakers.remove(room_id);
        } else {
            self.active_speakers.insert(room_id.to_owned(), ranked);
        }
        self.reconcile_room(room_id)
    }

    /// Convenience bridge from [`crate::speaker::ActiveSpeakerDetector`]: maps a
    /// [`SpeakerChange`] (ranked participant IDs) into track IDs via `map_participant` and
    /// updates active-speaker pinning for `room_id`.
    pub fn update_active_speakers_from_change<F>(
        &mut self,
        room_id: &str,
        change: &SpeakerChange,
        mut map_participant: F,
    ) -> Vec<FederationAction>
    where
        F: FnMut(&str) -> Vec<TrackId>,
    {
        let mut tracks = Vec::new();
        for (participant_id, _) in &change.active {
            tracks.extend(map_participant(participant_id));
        }
        self.update_active_speakers(room_id, tracks)
    }

    // -------------------------------------------------------------------------
    // Data-Plane Forwarding & Cycle Prevention
    // -------------------------------------------------------------------------

    /// Forwards a media packet originated locally in this region for `(room_id, track_id)` to
    /// all subscribed downstream regions with `hop_path = [local_region]`.
    pub fn forward_local_packet(
        &mut self,
        room_id: &str,
        track_id: &str,
        payload: Bytes,
    ) -> Vec<FederationAction> {
        let track = FederatedTrackId::new(self.local_region.clone(), room_id, track_id);
        let Some(entry) = self.tracks.get(&track) else {
            return Vec::new();
        };
        let hop_path = vec![self.local_region.clone()];
        let mut actions = Vec::with_capacity(entry.downstream_regions.len());
        for downstream in &entry.downstream_regions {
            if downstream == &self.local_region {
                continue;
            }
            self.packets_forwarded = self.packets_forwarded.saturating_add(1);
            actions.push(FederationAction::ForwardPacket {
                next_hop: downstream.clone(),
                track: track.clone(),
                payload: payload.clone(),
                hop_path: hop_path.clone(),
            });
        }
        actions
    }

    /// Processes an inbound media packet received from `from_region` for `track` carrying
    /// `hop_path`.
    ///
    /// Enforces strict cycle prevention and split-horizon:
    /// * Drops immediately if `hop_path` already contains this region or if `track.origin_region`
    ///   is this region.
    /// * Never forwards to `from_region`, `track.origin_region`, or any region in `hop_path`.
    /// * Emits [`FederationAction::DeliverLocal`] if this region has local subscribers.
    /// * Emits [`FederationAction::ForwardPacket`] with this region appended to `hop_path` for
    ///   each eligible downstream region.
    pub fn handle_remote_packet(
        &mut self,
        from_region: &RegionId,
        track: &FederatedTrackId,
        payload: Bytes,
        hop_path: &HopPath,
    ) -> Vec<FederationAction> {
        // Cycle guard: never accept our own originated track or a packet that already visited us.
        if track.origin_region == self.local_region || hop_path.contains(&self.local_region) {
            self.packets_dropped_loop = self.packets_dropped_loop.saturating_add(1);
            return Vec::new();
        }

        let Some(entry) = self.tracks.get(track) else {
            return Vec::new();
        };

        // Construct outgoing hop path containing both `from_region` (defensive split-horizon)
        // and `self.local_region`.
        let mut out_hops = hop_path.as_slice().to_vec();
        if !out_hops.iter().any(|r| r == from_region) {
            out_hops.push(from_region.clone());
        }
        out_hops.push(self.local_region.clone());

        let mut actions = Vec::new();

        if entry.local_subscribers > 0 {
            self.packets_delivered_local = self.packets_delivered_local.saturating_add(1);
            actions.push(FederationAction::DeliverLocal {
                track: track.clone(),
                payload: payload.clone(),
            });
        }

        for downstream in &entry.downstream_regions {
            if downstream == from_region
                || downstream == &track.origin_region
                || out_hops.iter().any(|r| r == downstream)
            {
                self.packets_dropped_loop = self.packets_dropped_loop.saturating_add(1);
                continue;
            }
            self.packets_forwarded = self.packets_forwarded.saturating_add(1);
            actions.push(FederationAction::ForwardPacket {
                next_hop: downstream.clone(),
                track: track.clone(),
                payload: payload.clone(),
                hop_path: out_hops.clone(),
            });
        }

        actions
    }

    /// Propagates a downstream keyframe request (PLI/FIR) upstream along the currently active
    /// cascade leg for `track`, if one is open.
    pub fn handle_keyframe_request(
        &mut self,
        track: &FederatedTrackId,
    ) -> Option<FederationAction> {
        let next_hop = self.tracks.get(track)?.active_upstream.clone()?;
        self.keyframes_requested = self.keyframes_requested.saturating_add(1);
        Some(FederationAction::RequestKeyframe {
            next_hop,
            track: track.clone(),
        })
    }

    // -------------------------------------------------------------------------
    // Internal Route Reconciliation
    // -------------------------------------------------------------------------

    fn speaker_rank(&self, room_id: &str, track_id: &str) -> Option<usize> {
        self.active_speakers
            .get(room_id)?
            .iter()
            .position(|id| id == track_id)
    }

    fn reconcile_all(&mut self) -> Vec<FederationAction> {
        let rooms: BTreeSet<RoomId> = self.tracks.keys().map(|id| id.room_id.clone()).collect();
        let mut actions = Vec::new();
        for room_id in rooms {
            actions.extend(self.reconcile_room(&room_id));
        }
        actions
    }

    fn reconcile_room(&mut self, room_id: &str) -> Vec<FederationAction> {
        let room_tracks: Vec<FederatedTrackId> = self
            .tracks
            .keys()
            .filter(|id| id.room_id == room_id && id.origin_region != self.local_region)
            .cloned()
            .collect();

        // Compute desired route and demand eligibility for every remote track in the room.
        let mut desired_routes: BTreeMap<FederatedTrackId, Option<RouteEntry>> = BTreeMap::new();
        let mut video_candidates: Vec<(Option<usize>, bool, Reverse<usize>, FederatedTrackId)> =
            Vec::new();

        for track in &room_tracks {
            let entry = &self.tracks[track];
            let rank = self.speaker_rank(room_id, &track.track_id);
            let demanded =
                entry.total_demand() > 0 || (self.config.prewarm_active_speakers && rank.is_some());

            if !demanded {
                desired_routes.insert(track.clone(), None);
                continue;
            }

            let route = self.select_route(track, entry);
            if entry.kind != RtpCodecKind::Audio && route.is_some() {
                video_candidates.push((
                    rank,
                    entry.active_upstream.is_some(),
                    Reverse(entry.total_demand()),
                    track.clone(),
                ));
            }
            desired_routes.insert(track.clone(), route);
        }

        // Apply optional per-room active video-leg cap (audio tracks are never capped).
        let mut allowed_video: HashSet<FederatedTrackId> = HashSet::new();
        if let Some(cap) = self.config.max_active_video_legs_per_room {
            // Sort: pinned speakers by ascending rank first, then already-open legs (anti-churn),
            // then higher demand, then lexical track ID.
            video_candidates.sort_by(|a, b| {
                let rank_key = |r: Option<usize>| r.unwrap_or(usize::MAX);
                rank_key(a.0)
                    .cmp(&rank_key(b.0))
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });
            for (_, _, _, track) in video_candidates.into_iter().take(cap) {
                allowed_video.insert(track);
            }
        }

        let mut actions = Vec::new();
        let mut target_hops: BTreeMap<FederatedTrackId, (Option<RegionId>, bool)> = BTreeMap::new();

        for track in &room_tracks {
            let entry = &self.tracks[track];
            let route = desired_routes.get(track).and_then(|r| r.as_ref());
            let is_video = entry.kind != RtpCodecKind::Audio;
            let capped_out = is_video
                && self.config.max_active_video_legs_per_room.is_some()
                && route.is_some()
                && !allowed_video.contains(track);

            if capped_out {
                target_hops.insert(track.clone(), (None, true));
            } else {
                target_hops.insert(track.clone(), (route.map(|r| r.next_hop.clone()), false));
            }
        }

        // Pass 1: Close legs that are no longer needed, unreachable, or evicted by the video cap
        // so active video leg count never transiently exceeds the configured cap.
        for track in &room_tracks {
            let (ref new_hop, paused) = target_hops[track];
            let entry = self.tracks.get_mut(track).expect("track exists");
            entry.paused_by_video_cap = paused;
            if new_hop.is_none()
                && let Some(old_hop) = entry.active_upstream.take()
            {
                actions.push(FederationAction::CloseCascadeLeg {
                    next_hop: old_hop.clone(),
                    track: track.clone(),
                });
                actions.push(FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: Some(old_hop),
                    new_next_hop: None,
                });
            }
        }

        // Pass 2: Open new legs or reroute existing legs whose optimal next hop changed.
        for track in &room_tracks {
            let (Some(new_hop), _) = &target_hops[track] else {
                continue;
            };
            let entry = self.tracks.get_mut(track).expect("track exists");
            let needs_keyframe = entry.kind != RtpCodecKind::Audio;
            match entry.active_upstream.clone() {
                None => {
                    entry.active_upstream = Some(new_hop.clone());
                    actions.push(FederationAction::OpenCascadeLeg {
                        next_hop: new_hop.clone(),
                        track: track.clone(),
                    });
                    if needs_keyframe {
                        self.keyframes_requested = self.keyframes_requested.saturating_add(1);
                        actions.push(FederationAction::RequestKeyframe {
                            next_hop: new_hop.clone(),
                            track: track.clone(),
                        });
                    }
                    actions.push(FederationAction::RouteChanged {
                        track: track.clone(),
                        old_next_hop: None,
                        new_next_hop: Some(new_hop.clone()),
                    });
                }
                Some(old_hop) if &old_hop != new_hop => {
                    entry.active_upstream = Some(new_hop.clone());
                    self.failovers = self.failovers.saturating_add(1);
                    actions.push(FederationAction::CloseCascadeLeg {
                        next_hop: old_hop.clone(),
                        track: track.clone(),
                    });
                    actions.push(FederationAction::OpenCascadeLeg {
                        next_hop: new_hop.clone(),
                        track: track.clone(),
                    });
                    if needs_keyframe {
                        self.keyframes_requested = self.keyframes_requested.saturating_add(1);
                        actions.push(FederationAction::RequestKeyframe {
                            next_hop: new_hop.clone(),
                            track: track.clone(),
                        });
                    }
                    actions.push(FederationAction::RouteChanged {
                        track: track.clone(),
                        old_next_hop: Some(old_hop),
                        new_next_hop: Some(new_hop.clone()),
                    });
                }
                Some(_) => {}
            }
        }

        actions
    }

    fn select_route(&self, track: &FederatedTrackId, entry: &TrackEntry) -> Option<RouteEntry> {
        // Control-plane split-horizon: never route upstream through a region that is currently
        // pulling this exact track downstream from us.
        let excluded: HashSet<RegionId> = entry.downstream_regions.iter().cloned().collect();
        let best = self.topology.shortest_path_avoiding(
            &self.local_region,
            &track.origin_region,
            &excluded,
        )?;

        // Apply route-switch margin hysteresis when an existing upstream leg is still viable
        // in the same health tier.
        if let Some(ref current_hop) = entry.active_upstream
            && current_hop != &best.next_hop
            && let Some(current_route) = self.topology.path_via_first_hop(
                &self.local_region,
                current_hop,
                &track.origin_region,
                &excluded,
            )
        {
            let same_tier = current_route.degraded == best.degraded;
            if same_tier
                && best.total_cost + self.config.route_switch_margin_ms.max(0.0)
                    >= current_route.total_cost
            {
                return Some(current_route);
            }
        }

        Some(best)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct HeapNode {
    cost: f64,
    hops: usize,
    region: RegionId,
}

impl Eq for HeapNode {}

impl Ord for HeapNode {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| other.hops.cmp(&self.hops))
            .then_with(|| other.region.cmp(&self.region))
    }
}

impl PartialOrd for HeapNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn sanitize_non_negative(v: f64) -> f64 {
    if v.is_finite() { v.max(0.0) } else { 0.0 }
}

fn sanitize_loss(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

fn sanitize_capacity(v: f64) -> f64 {
    if v.is_finite() { v.max(0.01) } else { 1.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::speaker::{ActiveSpeakerDetector, SpeakerConfig};

    fn r(name: &str) -> RegionId {
        RegionId::new(name)
    }

    fn make_triangle_router(
        local: &str,
        t0: Instant,
        config: FederationConfig,
    ) -> FederationRouter {
        let mut router = FederationRouter::new(r(local), config);
        // us-east <-> eu-west: 80ms
        // eu-west <-> ap-south: 90ms
        // us-east <-> ap-south: 100ms (direct is faster than 80 + 90 = 170ms)
        router.upsert_bidirectional_link(r("us-east"), r("eu-west"), 80.0, t0);
        router.upsert_bidirectional_link(r("eu-west"), r("ap-south"), 90.0, t0);
        router.upsert_bidirectional_link(r("us-east"), r("ap-south"), 100.0, t0);
        router
    }

    #[test]
    fn triangle_and_diamond_topology_routing() {
        let t0 = Instant::now();

        // 1. 3-region triangle: us-east <-> eu-west (80ms) <-> ap-south (90ms),
        //    and direct us-east <-> ap-south (220ms). Multi-hop via eu-west wins!
        let mut tri = FederationTopology::new(HealthConfig::default());
        tri.upsert_bidirectional_link(r("us-east"), r("eu-west"), 80.0, t0);
        tri.upsert_bidirectional_link(r("eu-west"), r("ap-south"), 90.0, t0);
        tri.upsert_bidirectional_link(r("us-east"), r("ap-south"), 220.0, t0);

        let route = tri.shortest_path(&r("ap-south"), &r("us-east")).unwrap();
        assert_eq!(route.next_hop, r("eu-west"));
        assert_eq!(route.path, vec![r("ap-south"), r("eu-west"), r("us-east")]);
        assert!(!route.degraded);

        // 2. 4-region diamond: us-west -> {us-east, eu-west} -> ap-south.
        //    Path A (via us-east): 40 + 110 = 150ms + 10ms hops = 160ms
        //    Path B (via eu-west): 70 + 60 = 130ms + 10ms hops = 140ms (wins!)
        let mut diamond = FederationTopology::new(HealthConfig::default());
        diamond.upsert_bidirectional_link(r("us-west"), r("us-east"), 40.0, t0);
        diamond.upsert_bidirectional_link(r("us-east"), r("ap-south"), 110.0, t0);
        diamond.upsert_bidirectional_link(r("us-west"), r("eu-west"), 70.0, t0);
        diamond.upsert_bidirectional_link(r("eu-west"), r("ap-south"), 60.0, t0);

        let route = diamond
            .shortest_path(&r("us-west"), &r("ap-south"))
            .unwrap();
        assert_eq!(route.next_hop, r("eu-west"));
        assert_eq!(route.path, vec![r("us-west"), r("eu-west"), r("ap-south")]);

        // Add load to eu-west -> ap-south so path A (via us-east) becomes cheaper.
        diamond.report_bidirectional_metrics(
            &r("eu-west"),
            &r("ap-south"),
            LinkMetricsSample::new(60.0, 0.0, 0.9),
            t0 + Duration::from_millis(100),
        );
        let route_after_load = diamond
            .shortest_path(&r("us-west"), &r("ap-south"))
            .unwrap();
        assert_eq!(route_after_load.next_hop, r("us-east"));
        assert_eq!(
            route_after_load.path,
            vec![r("us-west"), r("us-east"), r("ap-south")]
        );
    }

    #[test]
    fn demand_driven_zero_to_one_open_and_one_to_zero_close() {
        let t0 = Instant::now();
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-alice");

        // Announcing a remote track with zero subscribers opens NO cascade legs.
        ap.register_remote_track(track.clone(), RtpCodecKind::Video);
        assert_eq!(ap.active_upstream_leg(&track), None);
        assert_eq!(ap.stats().active_upstream_legs, 0);

        // 0 -> 1 subscriber: opens cascade leg + requests keyframe + emits RouteChanged.
        let actions = ap.subscribe_local("room-1", "cam-alice");
        assert_eq!(
            actions,
            vec![
                FederationAction::OpenCascadeLeg {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::RequestKeyframe {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: None,
                    new_next_hop: Some(r("us-east")),
                },
            ]
        );
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));

        // 1 -> 2 subscribers: leg already open, zero additional inter-region traffic!
        assert!(ap.subscribe_local("room-1", "cam-alice").is_empty());
        assert_eq!(ap.local_demand_count(&track), 2);

        // 2 -> 1 subscriber: leg remains open.
        assert!(ap.unsubscribe_local("room-1", "cam-alice").is_empty());
        assert_eq!(ap.local_demand_count(&track), 1);

        // 1 -> 0 subscribers: tears down idle cascade leg!
        let close_actions = ap.unsubscribe_local("room-1", "cam-alice");
        assert_eq!(
            close_actions,
            vec![
                FederationAction::CloseCascadeLeg {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: Some(r("us-east")),
                    new_next_hop: None,
                },
            ]
        );
        assert_eq!(ap.active_upstream_leg(&track), None);
        assert_eq!(ap.stats().active_upstream_legs, 0);
    }

    #[test]
    fn split_horizon_and_hop_path_prevent_routing_loops() {
        let t0 = Instant::now();
        let mut eu = make_triangle_router("eu-west", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-alice");
        eu.register_remote_track(track.clone(), RtpCodecKind::Video);

        // Simulate concurrent stale state where both ap-south and us-east are downstream,
        // and a packet arrives from us-east with hop_path [us-east].
        // Note: handle_downstream_leg_open ignores origin_region (us-east) automatically.
        assert!(
            eu.handle_downstream_leg_open(r("us-east"), &track)
                .is_empty()
        );
        let open_actions = eu.handle_downstream_leg_open(r("ap-south"), &track);
        assert!(open_actions.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { next_hop, .. } if next_hop == &r("us-east")
        )));

        // Normal transit packet from us-east -> forwarded to ap-south with [us-east, eu-west].
        let payload = Bytes::from_static(b"video-frame-1");
        let fwd = eu.handle_remote_packet(
            &r("us-east"),
            &track,
            payload.clone(),
            &HopPath::new(r("us-east")),
        );
        assert_eq!(
            fwd,
            vec![FederationAction::ForwardPacket {
                next_hop: r("ap-south"),
                track: track.clone(),
                payload: payload.clone(),
                hop_path: vec![r("us-east"), r("eu-west")],
            }]
        );

        // Packet looping back with eu-west already in hop_path -> dropped immediately!
        let looped = eu.handle_remote_packet(
            &r("ap-south"),
            &track,
            payload.clone(),
            &HopPath::from_hops(vec![r("us-east"), r("eu-west"), r("ap-south")]),
        );
        assert!(looped.is_empty());
        assert_eq!(eu.stats().packets_dropped_loop, 1);

        // Split-horizon: packet arriving from ap-south must NEVER be reflected back to ap-south.
        let reflected = eu.handle_remote_packet(
            &r("ap-south"),
            &track,
            payload.clone(),
            &HopPath::from_hops(vec![r("us-east"), r("ap-south")]),
        );
        assert!(reflected.is_empty());
        assert_eq!(eu.stats().packets_dropped_loop, 2);

        // Track announcement cycle prevention: cannot re-announce to a region already in hop_path.
        let path_from_us = HopPath::new(r("us-east"));
        let extended = eu
            .announce_remote_track(
                FederatedTrackId::new("us-east", "room-1", "cam-bob"),
                RtpCodecKind::Video,
                &path_from_us,
            )
            .unwrap();
        assert_eq!(extended.as_slice(), &[r("us-east"), r("eu-west")]);
        // Only ap-south is eligible to receive the propagated announcement (not us-east).
        assert_eq!(eu.announcement_targets(&extended), vec![r("ap-south")]);
        // Re-receiving an announcement that already visited eu-west is rejected.
        assert!(
            eu.announce_remote_track(
                FederatedTrackId::new("us-east", "room-1", "cam-bob"),
                RtpCodecKind::Video,
                &extended,
            )
            .is_none()
        );
    }

    #[test]
    fn active_speaker_priority_pinning_and_video_leg_cap() {
        let t0 = Instant::now();
        let config = FederationConfig {
            max_active_video_legs_per_room: Some(2),
            ..FederationConfig::default()
        };
        let mut ap = make_triangle_router("ap-south", t0, config);

        let audio = FederatedTrackId::new("us-east", "room-1", "mic-alice");
        let v1 = FederatedTrackId::new("us-east", "room-1", "cam-1");
        let v2 = FederatedTrackId::new("us-east", "room-1", "cam-2");
        let v3 = FederatedTrackId::new("us-east", "room-1", "cam-3");

        ap.register_remote_track(audio.clone(), RtpCodecKind::Audio);
        ap.register_remote_track(v1.clone(), RtpCodecKind::Video);
        ap.register_remote_track(v2.clone(), RtpCodecKind::Video);
        ap.register_remote_track(v3.clone(), RtpCodecKind::Video);

        // Subscribe to audio + 3 remote video tracks.
        let audio_actions = ap.subscribe_local("room-1", "mic-alice");
        assert!(audio_actions.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { track, .. } if track == &audio
        )));
        // Audio does not emit RequestKeyframe.
        assert!(
            !audio_actions
                .iter()
                .any(|a| matches!(a, FederationAction::RequestKeyframe { .. }))
        );

        let _ = ap.subscribe_local("room-1", "cam-1");
        let _ = ap.subscribe_local("room-1", "cam-2");
        let v3_actions = ap.subscribe_local("room-1", "cam-3");

        // Cap is 2 video legs: v1 and v2 stay open, v3 is paused, audio STILL flows!
        assert!(v3_actions.is_empty());
        assert!(ap.active_upstream_leg(&audio).is_some());
        assert!(ap.active_upstream_leg(&v1).is_some());
        assert!(ap.active_upstream_leg(&v2).is_some());
        assert!(ap.active_upstream_leg(&v3).is_none());
        assert!(ap.is_video_leg_paused(&v3));
        assert_eq!(ap.stats().active_upstream_legs, 3); // 1 audio + 2 video
        assert_eq!(ap.stats().paused_video_legs, 1);

        // ActiveSpeakerDetector integration: cam-3 becomes the dominant speaker!
        let mut detector = ActiveSpeakerDetector::new(SpeakerConfig::default());
        let change = detector.observe_level("p3", 15, true, t0).unwrap();
        let speaker_actions = ap.update_active_speakers_from_change("room-1", &change, |p| {
            if p == "p3" {
                vec!["cam-3".to_owned()]
            } else {
                vec![]
            }
        });

        // cam-3 is pinned and promoted (with keyframe request); one non-speaker video leg is paused.
        assert!(ap.is_track_pinned("room-1", "cam-3"));
        assert!(ap.active_upstream_leg(&v3).is_some());
        assert!(!ap.is_video_leg_paused(&v3));
        assert!(ap.active_upstream_leg(&audio).is_some());
        assert!(speaker_actions.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { track, .. } if track == &v3
        )));
        assert!(speaker_actions.iter().any(|a| matches!(
            a,
            FederationAction::RequestKeyframe { track, .. } if track == &v3
        )));
        assert!(speaker_actions.iter().any(|a| matches!(
            a,
            FederationAction::CloseCascadeLeg { track, .. } if track == &v2 || track == &v1
        )));
        assert_eq!(ap.stats().active_upstream_legs, 3); // still 1 audio + 2 video!
        assert_eq!(ap.stats().paused_video_legs, 1);
    }

    #[test]
    fn link_failure_reroutes_via_transit_with_keyframe_and_recovers_to_direct() {
        let t0 = Instant::now();
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-presenter");
        ap.register_remote_track(track.clone(), RtpCodecKind::Video);

        // Initial subscription uses direct path ap-south -> us-east (100ms).
        let open = ap.subscribe_local("room-1", "cam-presenter");
        assert!(open.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { next_hop, .. } if next_hop == &r("us-east")
        )));
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));

        // Keep eu-west links fresh with heartbeats while us-east <-> ap-south goes silent past
        // down_timeout (5s).
        let t1 = t0 + Duration::from_secs(3);
        assert!(
            ap.record_heartbeat(&r("ap-south"), &r("eu-west"), t1)
                .is_empty()
        );
        assert!(
            ap.record_heartbeat(&r("eu-west"), &r("us-east"), t1)
                .is_empty()
        );

        let t2 = t0 + Duration::from_secs(6);
        let failover_actions = ap.poll_timers(t2);
        assert_eq!(
            ap.topology()
                .link(&r("ap-south"), &r("us-east"))
                .unwrap()
                .state,
            RegionHealthState::Down
        );
        assert_eq!(
            failover_actions,
            vec![
                FederationAction::CloseCascadeLeg {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::OpenCascadeLeg {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::RequestKeyframe {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: Some(r("us-east")),
                    new_next_hop: Some(r("eu-west")),
                },
            ]
        );
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("eu-west")));
        assert_eq!(ap.stats().failovers, 1);

        // Recovery hysteresis: 1st healthy probe brings direct link Down -> Degraded
        // (stays on healthy transit path eu-west to prevent premature flapping!).
        let t3 = t2 + Duration::from_millis(500);
        let probe1 = ap.report_link_metrics(
            &r("ap-south"),
            &r("us-east"),
            LinkMetricsSample::new(100.0, 0.0, 0.0),
            t3,
        );
        assert_eq!(
            ap.topology()
                .link(&r("ap-south"), &r("us-east"))
                .unwrap()
                .state,
            RegionHealthState::Degraded
        );
        assert!(probe1.is_empty());
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("eu-west")));

        // 2nd consecutive healthy probe promotes direct link Degraded -> Healthy and recovers!
        let t4 = t3 + Duration::from_millis(500);
        let probe2 = ap.report_link_metrics(
            &r("ap-south"),
            &r("us-east"),
            LinkMetricsSample::new(100.0, 0.0, 0.0),
            t4,
        );
        assert_eq!(
            ap.topology()
                .link(&r("ap-south"), &r("us-east"))
                .unwrap()
                .state,
            RegionHealthState::Healthy
        );
        assert_eq!(
            probe2,
            vec![
                FederationAction::CloseCascadeLeg {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::OpenCascadeLeg {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::RequestKeyframe {
                    next_hop: r("us-east"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: Some(r("eu-west")),
                    new_next_hop: Some(r("us-east")),
                },
            ]
        );
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));
        assert_eq!(ap.stats().failovers, 2);
    }

    #[test]
    fn degraded_direct_link_reroutes_to_healthy_transit_and_recovers_with_hysteresis() {
        let t0 = Instant::now();
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-main");
        ap.register_remote_track(track.clone(), RtpCodecKind::Video);
        let _ = ap.subscribe_local("room-1", "cam-main");
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));

        // Drive direct link RTT above degraded_rtt_ms (150ms) -> Degraded -> reroutes via eu-west.
        let mut now = t0;
        let mut rerouted = false;
        for _ in 0..5 {
            now += Duration::from_millis(200);
            let actions = ap.report_link_metrics(
                &r("ap-south"),
                &r("us-east"),
                LinkMetricsSample::new(260.0, 0.05, 0.2),
                now,
            );
            if actions.iter().any(|a| {
                matches!(
                    a,
                    FederationAction::RouteChanged {
                        new_next_hop: Some(nh),
                        ..
                    } if nh == &r("eu-west")
                )
            }) {
                rerouted = true;
                break;
            }
        }
        assert!(rerouted, "degraded direct link must reroute via eu-west");
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("eu-west")));

        // Feed healthy metrics until EWMA drops below healthy_rtt_ms (120ms) & healthy_loss (1%)
        // for recovery_probes consecutive samples, restoring direct path.
        let mut recovered = false;
        for _ in 0..15 {
            now += Duration::from_millis(200);
            // Keep transit links alive.
            let _ = ap.record_heartbeat(&r("ap-south"), &r("eu-west"), now);
            let _ = ap.record_heartbeat(&r("eu-west"), &r("us-east"), now);
            let actions = ap.report_link_metrics(
                &r("ap-south"),
                &r("us-east"),
                LinkMetricsSample::new(95.0, 0.0, 0.0),
                now,
            );
            if actions.iter().any(|a| {
                matches!(
                    a,
                    FederationAction::RouteChanged {
                        new_next_hop: Some(nh),
                        ..
                    } if nh == &r("us-east")
                )
            }) {
                recovered = true;
                break;
            }
        }
        assert!(recovered, "recovered direct link must restore direct path");
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));
    }

    #[test]
    fn end_to_end_three_region_multi_hop_packet_delivery_and_teardown() {
        let t0 = Instant::now();
        let mut us = make_triangle_router("us-east", t0, FederationConfig::default());
        let mut eu = make_triangle_router("eu-west", t0, FederationConfig::default());
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());

        // Publish locally in us-east and propagate announcement to eu-west & ap-south.
        let track = us.announce_local_track("room-1", "cam-us", RtpCodecKind::Video);
        let us_hop = HopPath::new(r("us-east"));
        let eu_hop = eu
            .announce_remote_track(track.clone(), RtpCodecKind::Video, &us_hop)
            .unwrap();
        let _ap_hop = ap
            .announce_remote_track(track.clone(), RtpCodecKind::Video, &eu_hop)
            .unwrap();

        // Fail direct us-east <-> ap-south link on ap-south so ap-south routes through eu-west.
        let _ = ap.mark_link_down(&r("ap-south"), &r("us-east"));
        let ap_open = ap.subscribe_local("room-1", "cam-us");
        assert!(ap_open.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { next_hop, .. } if next_hop == &r("eu-west")
        )));

        // Propagate OpenCascadeLeg: ap-south -> eu-west -> us-east.
        let eu_open = eu.handle_downstream_leg_open(r("ap-south"), &track);
        assert!(eu_open.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { next_hop, .. } if next_hop == &r("us-east")
        )));
        let us_open = us.handle_downstream_leg_open(r("eu-west"), &track);
        assert!(us_open.is_empty()); // us-east is origin, needs no upstream leg.

        // Forward packet from us-east -> eu-west -> ap-south!
        let payload = Bytes::from_static(b"keyframe-nalu");
        let us_pkts = us.forward_local_packet("room-1", "cam-us", payload.clone());
        assert_eq!(us_pkts.len(), 1);
        let FederationAction::ForwardPacket {
            next_hop: nh1,
            payload: p1,
            hop_path: hp1,
            ..
        } = &us_pkts[0]
        else {
            panic!("expected ForwardPacket from us-east");
        };
        assert_eq!(nh1, &r("eu-west"));
        assert_eq!(hp1, &vec![r("us-east")]);

        let eu_pkts = eu.handle_remote_packet(
            &r("us-east"),
            &track,
            p1.clone(),
            &HopPath::from_hops(hp1.clone()),
        );
        assert_eq!(eu_pkts.len(), 1);
        let FederationAction::ForwardPacket {
            next_hop: nh2,
            payload: p2,
            hop_path: hp2,
            ..
        } = &eu_pkts[0]
        else {
            panic!("expected ForwardPacket from eu-west");
        };
        assert_eq!(nh2, &r("ap-south"));
        assert_eq!(hp2, &vec![r("us-east"), r("eu-west")]);

        let ap_pkts = ap.handle_remote_packet(
            &r("eu-west"),
            &track,
            p2.clone(),
            &HopPath::from_hops(hp2.clone()),
        );
        assert_eq!(
            ap_pkts,
            vec![FederationAction::DeliverLocal {
                track: track.clone(),
                payload,
            }]
        );

        // Unsubscribe in ap-south tears down both ap-south -> eu-west and eu-west -> us-east!
        let ap_close = ap.unsubscribe_local("room-1", "cam-us");
        assert!(ap_close.iter().any(|a| matches!(
            a,
            FederationAction::CloseCascadeLeg { next_hop, .. } if next_hop == &r("eu-west")
        )));
        let eu_close = eu.handle_downstream_leg_close(&r("ap-south"), &track);
        assert!(eu_close.iter().any(|a| matches!(
            a,
            FederationAction::CloseCascadeLeg { next_hop, .. } if next_hop == &r("us-east")
        )));
        let _ = us.handle_downstream_leg_close(&r("eu-west"), &track);
        assert!(
            us.forward_local_packet("room-1", "cam-us", Bytes::from_static(b"idle"))
                .is_empty()
        );
    }

    #[test]
    fn concurrent_topology_change_never_forms_control_or_data_loop() {
        let t0 = Instant::now();
        let mut eu = make_triangle_router("eu-west", t0, FederationConfig::default());
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-1");
        eu.register_remote_track(track.clone(), RtpCodecKind::Video);
        ap.register_remote_track(track.clone(), RtpCodecKind::Video);

        // Suppose ap-south is currently pulling from eu-west (direct ap<->us down).
        let _ = ap.mark_link_down(&r("ap-south"), &r("us-east"));
        let _ = ap.subscribe_local("room-1", "cam-1");
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("eu-west")));
        let _ = eu.handle_downstream_leg_open(r("ap-south"), &track);
        assert_eq!(eu.active_upstream_leg(&track), Some(&r("us-east")));

        // Now eu-west <-> us-east ALSO fails before ap-south closes its leg to eu-west.
        // Control-plane split-horizon MUST prevent eu-west from routing back through ap-south!
        let eu_fail = eu.mark_link_down(&r("eu-west"), &r("us-east"));
        assert!(eu_fail.iter().any(|a| matches!(
            a,
            FederationAction::RouteChanged {
                old_next_hop: Some(old),
                new_next_hop: None,
                ..
            } if old == &r("us-east")
        )));
        assert_eq!(eu.active_upstream_leg(&track), None);

        // Even if an in-flight packet arrives at eu-west from ap-south with [us-east, ap-south],
        // eu-west never bounces it back to ap-south.
        let bounce = eu.handle_remote_packet(
            &r("ap-south"),
            &track,
            Bytes::from_static(b"stale"),
            &HopPath::from_hops(vec![r("us-east"), r("ap-south")]),
        );
        assert!(bounce.is_empty());
    }

    #[test]
    fn full_partition_closes_leg_and_reopens_with_keyframe_on_recovery() {
        let t0 = Instant::now();
        let mut ap = make_triangle_router("ap-south", t0, FederationConfig::default());
        let track = FederatedTrackId::new("us-east", "room-1", "cam-1");
        ap.register_remote_track(track.clone(), RtpCodecKind::Video);
        let _ = ap.subscribe_local("room-1", "cam-1");
        assert_eq!(ap.active_upstream_leg(&track), Some(&r("us-east")));

        // Partition ap-south completely from both us-east and eu-west.
        let _ = ap.mark_link_down(&r("ap-south"), &r("us-east"));
        let part_actions = ap.mark_link_down(&r("ap-south"), &r("eu-west"));
        assert_eq!(
            part_actions,
            vec![
                FederationAction::CloseCascadeLeg {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: Some(r("eu-west")),
                    new_next_hop: None,
                },
            ]
        );
        assert_eq!(ap.active_upstream_leg(&track), None);

        // Restore ap-south <-> eu-west with a single sample (becomes Degraded, which is still
        // usable as fallback since no Healthy path exists!).
        let recover = ap.report_link_metrics(
            &r("ap-south"),
            &r("eu-west"),
            LinkMetricsSample::new(90.0, 0.0, 0.0),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(
            recover,
            vec![
                FederationAction::OpenCascadeLeg {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::RequestKeyframe {
                    next_hop: r("eu-west"),
                    track: track.clone(),
                },
                FederationAction::RouteChanged {
                    track: track.clone(),
                    old_next_hop: None,
                    new_next_hop: Some(r("eu-west")),
                },
            ]
        );
    }

    #[test]
    fn capacity_weight_prewarm_withdrawal_and_nan_sanitization() {
        let t0 = Instant::now();

        // 1. Capacity weight reduces effective load penalty in Dijkstra.
        let mut topo = FederationTopology::new(HealthConfig::default());
        topo.upsert_bidirectional_link(r("a"), r("b"), 50.0, t0);
        topo.upsert_bidirectional_link(r("b"), r("d"), 50.0, t0);
        topo.upsert_bidirectional_link(r("a"), r("c"), 50.0, t0);
        topo.upsert_bidirectional_link(r("c"), r("d"), 50.0, t0);
        topo.set_link_capacity(&r("a"), &r("c"), 4.0);
        topo.set_link_capacity(&r("c"), &r("d"), 4.0);
        let loaded = LinkMetricsSample::new(50.0, 0.0, 0.8);
        topo.report_bidirectional_metrics(&r("a"), &r("b"), loaded, t0);
        topo.report_bidirectional_metrics(&r("a"), &r("c"), loaded, t0);
        // Path via c has 4x capacity -> lower effective load -> wins over b!
        let route = topo.shortest_path(&r("a"), &r("d")).unwrap();
        assert_eq!(route.next_hop, r("c"));

        // 2. Non-finite inputs are sanitized and never panic or poison Dijkstra.
        topo.report_bidirectional_metrics(
            &r("a"),
            &r("b"),
            LinkMetricsSample::new(f64::NAN, f64::INFINITY, f64::NEG_INFINITY),
            t0,
        );
        assert_eq!(
            topo.link(&r("a"), &r("b")).unwrap().state,
            RegionHealthState::Down
        );

        // 3. Prewarm active speakers + withdraw_track freeing a capped video slot.
        let cfg = FederationConfig {
            max_active_video_legs_per_room: Some(1),
            prewarm_active_speakers: true,
            ..FederationConfig::default()
        };
        let mut ap = make_triangle_router("ap-south", t0, cfg);
        let t1 = FederatedTrackId::new("us-east", "room-1", "cam-1");
        let t2 = FederatedTrackId::new("us-east", "room-1", "cam-2");
        ap.register_remote_track(t1.clone(), RtpCodecKind::Video);
        ap.register_remote_track(t2.clone(), RtpCodecKind::Video);

        // Even with 0 local subscribers, prewarm opens the pinned speaker leg.
        let pin = ap.update_active_speakers("room-1", ["cam-1"]);
        assert!(pin.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { track, .. } if track == &t1
        )));
        // Subscribe to cam-2 -> paused because cam-1 holds the single video cap slot.
        let _ = ap.subscribe_local("room-1", "cam-2");
        assert!(ap.is_video_leg_paused(&t2));

        // Withdrawing cam-1 closes cam-1 AND promotes paused cam-2!
        let wd = ap.withdraw_track(&t1);
        assert!(wd.iter().any(|a| matches!(
            a,
            FederationAction::CloseCascadeLeg { track, .. } if track == &t1
        )));
        assert!(wd.iter().any(|a| matches!(
            a,
            FederationAction::OpenCascadeLeg { track, .. } if track == &t2
        )));
        assert_eq!(ap.active_upstream_leg(&t2), Some(&r("us-east")));
    }
}
