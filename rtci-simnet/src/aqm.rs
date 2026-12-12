//! Burst loss (Gilbert-Elliott 2-state Markov chain) and L4S ECN-CE Active Queue Management
//! (DualPI2 / shallow-threshold ECN marking) for deterministic network simulation.

use shared::EcnCodepoint;
use std::time::{Duration, Instant};

/// Gilbert-Elliott two-state Markov burst-loss model.
///
/// The link transitions between a `Good` state (with loss `good_loss`, usually `0.0`) and a
/// `Bad` (burst) state (with loss `bad_loss`, e.g. `0.5`–`1.0`) on each packet.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BurstLoss {
    /// Probability of transitioning `Good -> Bad` per packet (`0.0..=1.0`).
    pub p_good_to_bad: f64,
    /// Probability of transitioning `Bad -> Good` per packet (`0.0..=1.0`).
    pub p_bad_to_good: f64,
    /// Drop probability while in the `Good` state (`0.0..=1.0`).
    pub good_loss: f64,
    /// Drop probability while in the `Bad` state (`0.0..=1.0`).
    pub bad_loss: f64,
}

impl BurstLoss {
    /// Wireless-like burst loss: ~2% chance to enter a ~4-packet burst losing 80% of packets.
    pub fn wireless() -> Self {
        Self {
            p_good_to_bad: 0.02,
            p_bad_to_good: 0.25,
            good_loss: 0.0,
            bad_loss: 0.80,
        }
    }
}

/// Stateful runner for [`BurstLoss`].
#[derive(Debug, Clone, Copy)]
pub struct BurstLossState {
    config: BurstLoss,
    in_bad_state: bool,
}

impl BurstLossState {
    /// Starts in the `Good` state.
    pub fn new(config: BurstLoss) -> Self {
        Self {
            config,
            in_bad_state: false,
        }
    }

    /// Advances the Markov chain using two deterministic uniform samples `u_transition` and
    /// `u_drop` in `[0.0, 1.0)`. Returns `true` if the packet should be dropped.
    pub fn should_drop(&mut self, u_transition: f64, u_drop: f64) -> bool {
        if self.in_bad_state {
            if u_transition < self.config.p_bad_to_good {
                self.in_bad_state = false;
            }
        } else if u_transition < self.config.p_good_to_bad {
            self.in_bad_state = true;
        }
        let p = if self.in_bad_state {
            self.config.bad_loss
        } else {
            self.config.good_loss
        };
        u_drop < p
    }
}

/// Active Queue Management (AQM) configuration with L4S ECN-CE marking support.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AqmConfig {
    /// Bottleneck drain rate in bits per second.
    pub rate_bps: u64,
    /// Maximum queue delay before tail-dropping packets.
    pub max_queue: Duration,
    /// Queue sojourn threshold above which ECT(1) packets begin receiving L4S ECN-CE marks
    /// (typically 1–5 ms for DualPI2 / L4S bottlenecks).
    pub ce_threshold: Duration,
    /// Queue sojourn delay at which ECN-CE marking probability reaches 100% (linear ramp
    /// between `ce_threshold` and `ce_full`).
    pub ce_full: Duration,
    /// Whether ECT(0) packets are also ECN-CE marked above `ce_full` (classic RFC 3168 ECN).
    pub mark_ect0: bool,
}

impl AqmConfig {
    /// An L4S-capable bottleneck at `rate_bps`: marks ECT(1) linearly from 2 ms to 10 ms queue
    /// delay and tail-drops at 100 ms.
    pub fn l4s(rate_bps: u64) -> Self {
        Self {
            rate_bps: rate_bps.max(1),
            max_queue: Duration::from_millis(100),
            ce_threshold: Duration::from_millis(2),
            ce_full: Duration::from_millis(10),
            mark_ect0: false,
        }
    }
}

/// Outcome of enqueuing one packet into [`AqmQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AqmOutcome {
    /// Packet accepted; leaves the bottleneck after `sojourn` delay with the resulting ECN
    /// codepoint (potentially upgraded to `Some(EcnCodepoint::Ce)`).
    Enqueued {
        /// Total queueing delay before transmission completes.
        sojourn: Duration,
        /// Resulting ECN codepoint on the wire.
        ecn: Option<EcnCodepoint>,
    },
    /// Queue full: packet dropped.
    Dropped,
}

/// Deterministic virtual-time token/sojourn queue implementing [`AqmConfig`].
#[derive(Debug, Clone, Copy)]
pub struct AqmQueue {
    config: AqmConfig,
    /// Virtual instant at which all currently queued bytes will finish draining.
    drain_until: Option<Instant>,
    /// Count of packets marked ECN-CE by this queue.
    ce_marks: u64,
    /// Count of tail drops.
    drops: u64,
}

impl AqmQueue {
    /// Creates an empty [`AqmQueue`].
    pub fn new(config: AqmConfig) -> Self {
        Self {
            config,
            drain_until: None,
            ce_marks: 0,
            drops: 0,
        }
    }

    /// Number of packets marked ECN-CE so far.
    pub fn ce_marks(&self) -> u64 {
        self.ce_marks
    }

    /// Number of packets dropped due to full queue so far.
    pub fn drops(&self) -> u64 {
        self.drops
    }

    /// Enqueues a packet of `bytes` arriving at `now` carrying `ecn`, using uniform sample
    /// `u_mark` in `[0.0, 1.0)` for probabilistic L4S CE marking.
    pub fn enqueue(
        &mut self,
        now: Instant,
        bytes: usize,
        ecn: Option<EcnCodepoint>,
        u_mark: f64,
    ) -> AqmOutcome {
        let base = self.drain_until.map_or(now, |d| d.max(now));
        let serialize =
            Duration::from_secs_f64((bytes as f64 * 8.0) / self.config.rate_bps.max(1) as f64);
        let finish = base + serialize;
        let sojourn = finish.saturating_duration_since(now);
        if sojourn > self.config.max_queue {
            self.drops += 1;
            return AqmOutcome::Dropped;
        }
        self.drain_until = Some(finish);

        let out_ecn = match ecn {
            Some(EcnCodepoint::Ect1) if sojourn >= self.config.ce_threshold => {
                let prob = if sojourn >= self.config.ce_full
                    || self.config.ce_full <= self.config.ce_threshold
                {
                    1.0
                } else {
                    let over = sojourn
                        .saturating_sub(self.config.ce_threshold)
                        .as_secs_f64();
                    let span = self
                        .config
                        .ce_full
                        .saturating_sub(self.config.ce_threshold)
                        .as_secs_f64();
                    (over / span).clamp(0.0, 1.0)
                };
                if u_mark < prob {
                    self.ce_marks += 1;
                    Some(EcnCodepoint::Ce)
                } else {
                    ecn
                }
            }
            Some(EcnCodepoint::Ect0) if self.config.mark_ect0 && sojourn >= self.config.ce_full => {
                self.ce_marks += 1;
                Some(EcnCodepoint::Ce)
            }
            other => other,
        };

        AqmOutcome::Enqueued {
            sojourn,
            ecn: out_ecn,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l4s_aqm_marks_ect1_before_dropping() {
        let t0 = Instant::now();
        // 1 Mbit/s bottleneck: 1250 bytes = 10 ms serialization time.
        let mut q = AqmQueue::new(AqmConfig::l4s(1_000_000));

        // Packet 1 (200 bytes = 1.6 ms < 2 ms threshold): stays ECT(1).
        let o1 = q.enqueue(t0, 200, Some(EcnCodepoint::Ect1), 0.5);
        assert!(matches!(
            o1,
            AqmOutcome::Enqueued {
                ecn: Some(EcnCodepoint::Ect1),
                ..
            }
        ));

        // Burst of 1250-byte packets pushes sojourn past 10 ms -> guaranteed CE mark, 0 drops.
        let o2 = q.enqueue(t0, 1250, Some(EcnCodepoint::Ect1), 0.5);
        assert!(matches!(
            o2,
            AqmOutcome::Enqueued {
                ecn: Some(EcnCodepoint::Ce),
                ..
            }
        ));
        assert_eq!(q.ce_marks(), 1);
        assert_eq!(q.drops(), 0);

        // Non-ECN packet is never marked CE.
        let o3 = q.enqueue(t0, 1250, None, 0.0);
        assert!(matches!(o3, AqmOutcome::Enqueued { ecn: None, .. }));
    }

    #[test]
    fn gilbert_elliott_burst_loss_drops_in_clusters() {
        let mut state = BurstLossState::new(BurstLoss {
            p_good_to_bad: 1.0,
            p_bad_to_good: 0.0,
            good_loss: 0.0,
            bad_loss: 1.0,
        });
        assert!(state.should_drop(0.5, 0.5));
        assert!(state.should_drop(0.5, 0.5));
    }
}
