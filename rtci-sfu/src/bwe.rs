//! Multi-track GCC bandwidth allocator for an SFU subscriber leg.
//!
//! Given a subscriber's total congestion-controlled target bitrate (from `rtci`'s GCC
//! `target_bitrate_bps`), reserves audio headroom and distributes the remaining video budget
//! across N subscribed video tracks according to [`TrackPriority`]. Tracks that cannot fit
//! even their lowest layer are gracefully paused (`paused = true`) rather than starving
//! higher-priority tracks.

use crate::layers::Layer;

/// Relative priority of a subscribed video track when allocating a subscriber's bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum TrackPriority {
    /// Background thumbnail or off-screen tile (lowest priority; paused first).
    Background = 1,
    /// Standard gallery participant.
    #[default]
    Normal = 2,
    /// Currently detected active speaker.
    ActiveSpeaker = 3,
    /// User-pinned or screen-share track (highest priority; allocated first).
    Pinned = 4,
}

/// Description of one subscribed video track offered to the allocator.
#[derive(Debug, Clone)]
pub struct TrackOffer {
    /// Unique track identifier.
    pub track_id: String,
    /// Allocation priority.
    pub priority: TrackPriority,
    /// Available layers for this track, sorted ascending by `bitrate_bps`.
    pub layers: Vec<Layer>,
    /// Optional manual RID pin; if present and in `layers`, bypasses automatic selection.
    pub manual_rid: Option<String>,
}

/// Allocation result for a single subscribed video track.
#[derive(Debug, Clone, PartialEq)]
pub struct TrackAllocation {
    /// Track identifier.
    pub track_id: String,
    /// Selected layer RID, or `None` when paused due to insufficient bandwidth.
    pub selected_rid: Option<String>,
    /// Allocated bitrate in bits per second (`0.0` when paused).
    pub allocated_bps: f64,
    /// `true` if the track was paused because even its lowest layer exceeded available budget.
    pub paused: bool,
}

/// Multi-track bandwidth allocation policy.
#[derive(Debug, Clone, Copy)]
pub struct BweAllocatorConfig {
    /// Fixed bitrate reserved for audio + RTCP + transport overhead (default: `48_000.0` bps).
    pub audio_reserve_bps: f64,
    /// Fraction of the remaining video budget usable by video layers (default: `0.90`).
    pub headroom: f64,
    /// Minimum video budget per active track before pausing low-priority tracks.
    pub allow_pause: bool,
}

impl Default for BweAllocatorConfig {
    fn default() -> Self {
        Self {
            audio_reserve_bps: 48_000.0,
            headroom: 0.90,
            allow_pause: true,
        }
    }
}

/// Allocates a subscriber's GCC bandwidth estimate across multiple subscribed video tracks.
///
/// Algorithm (two-pass progressive water-filling):
/// 1. **Base pass (highest priority first):** Every manually-pinned track gets its pinned
///    layer. Remaining tracks are sorted by descending [`TrackPriority`] and each gets its
///    lowest layer if it fits in the remaining video budget (otherwise paused when
///    `allow_pause` is enabled, or clamped to lowest when disabled).
/// 2. **Upgrade pass (highest priority first):** Any surplus video budget is used to step
///    active tracks up layer-by-layer in priority order until no higher layer fits.
#[derive(Debug, Clone, Copy, Default)]
pub struct BandwidthAllocator {
    config: BweAllocatorConfig,
}

impl BandwidthAllocator {
    /// Creates an allocator with `config`.
    #[must_use]
    pub fn new(config: BweAllocatorConfig) -> Self {
        Self { config }
    }

    /// Computes per-track allocations given `total_estimate_bps` and the subscriber's
    /// subscribed `offers`. Preserves the input order of `offers` in the returned `Vec`.
    #[must_use]
    pub fn allocate(&self, total_estimate_bps: f64, offers: &[TrackOffer]) -> Vec<TrackAllocation> {
        let mut budget =
            (total_estimate_bps - self.config.audio_reserve_bps).max(0.0) * self.config.headroom;

        // Track index -> selected layer index (None = paused).
        let mut chosen: Vec<Option<usize>> = vec![None; offers.len()];
        let mut pinned_manual: Vec<bool> = vec![false; offers.len()];

        // Sort indices by descending priority (stable by original order).
        let mut order: Vec<usize> = (0..offers.len()).collect();
        order.sort_by(|&a, &b| offers[b].priority.cmp(&offers[a].priority).then(a.cmp(&b)));

        // Pass 1: allocate manual pins and minimum layers in priority order.
        for &idx in &order {
            let offer = &offers[idx];
            if offer.layers.is_empty() {
                continue;
            }
            if let Some(ref manual) = offer.manual_rid
                && let Some(pos) = offer.layers.iter().position(|l| &l.rid == manual)
            {
                chosen[idx] = Some(pos);
                pinned_manual[idx] = true;
                budget = (budget - offer.layers[pos].bitrate_bps).max(0.0);
                continue;
            }
            let min_bps = offer.layers[0].bitrate_bps;
            if min_bps <= budget || !self.config.allow_pause {
                chosen[idx] = Some(0);
                budget = (budget - min_bps).max(0.0);
            }
        }

        // Pass 2: greedily upgrade active non-manual tracks in priority order.
        loop {
            let mut upgraded_any = false;
            for &idx in &order {
                if pinned_manual[idx] {
                    continue;
                }
                let Some(cur) = chosen[idx] else {
                    continue;
                };
                let offer = &offers[idx];
                let next = cur + 1;
                if next >= offer.layers.len() {
                    continue;
                }
                let delta =
                    (offer.layers[next].bitrate_bps - offer.layers[cur].bitrate_bps).max(0.0);
                if delta <= budget {
                    chosen[idx] = Some(next);
                    budget -= delta;
                    upgraded_any = true;
                }
            }
            if !upgraded_any {
                break;
            }
        }

        offers
            .iter()
            .enumerate()
            .map(|(i, offer)| match chosen[i] {
                Some(layer_idx) => TrackAllocation {
                    track_id: offer.track_id.clone(),
                    selected_rid: Some(offer.layers[layer_idx].rid.clone()),
                    allocated_bps: offer.layers[layer_idx].bitrate_bps,
                    paused: false,
                },
                None => TrackAllocation {
                    track_id: offer.track_id.clone(),
                    selected_rid: None,
                    allocated_bps: 0.0,
                    paused: true,
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_layers() -> Vec<Layer> {
        vec![
            Layer {
                rid: "q".into(),
                bitrate_bps: 150_000.0,
            },
            Layer {
                rid: "h".into(),
                bitrate_bps: 500_000.0,
            },
            Layer {
                rid: "f".into(),
                bitrate_bps: 1_500_000.0,
            },
        ]
    }

    #[test]
    fn priority_allocation_upgrades_pinned_first_and_pauses_background_when_starved() {
        let alloc = BandwidthAllocator::new(BweAllocatorConfig::default());
        let offers = vec![
            TrackOffer {
                track_id: "bg".into(),
                priority: TrackPriority::Background,
                layers: standard_layers(),
                manual_rid: None,
            },
            TrackOffer {
                track_id: "speaker".into(),
                priority: TrackPriority::ActiveSpeaker,
                layers: standard_layers(),
                manual_rid: None,
            },
            TrackOffer {
                track_id: "screen".into(),
                priority: TrackPriority::Pinned,
                layers: standard_layers(),
                manual_rid: None,
            },
        ];

        // Tight budget: 400 kbps total -> ~316 kbps usable video -> fits screen(q) + speaker(q), pauses bg.
        let tight = alloc.allocate(400_000.0, &offers);
        assert!(tight[0].paused);
        assert_eq!(tight[1].selected_rid.as_deref(), Some("q"));
        assert_eq!(tight[2].selected_rid.as_deref(), Some("q"));

        // Generous budget: 3 Mbps -> screen gets "f", speaker gets "h", bg gets "h".
        let generous = alloc.allocate(3_000_000.0, &offers);
        assert_eq!(generous[2].selected_rid.as_deref(), Some("f"));
        assert!(!generous[0].paused);
        assert!(!generous[1].paused);
    }
}
