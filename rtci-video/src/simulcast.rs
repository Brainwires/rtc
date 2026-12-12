//! Multi-encoding simulcast and SVC rate allocation, `VideoLayersAllocation` emission, and
//! AOM Dependency Descriptor writing (video pipeline phases 3–4).

use bytes::Bytes;
use rtp::codec::dependency_descriptor::{
    DecodeTargetIndication, DependencyDescriptor, FrameDependencyStructure,
    FrameDependencyTemplate, RenderResolution,
};
use rtp::extension::video_layers_allocation_extension::{SpatialLayer, VideoLayersAllocation};

/// Configuration for one simulcast encoding stream (ordered lowest to highest bitrate).
#[derive(Debug, Clone, PartialEq)]
pub struct SimulcastLayerConfig {
    /// Simulcast restriction identifier (`"q"`, `"h"`, `"f"`, etc.).
    pub rid: String,
    /// Target encoded width in pixels.
    pub width: u16,
    /// Target encoded height in pixels.
    pub height: u16,
    /// Maximum frame rate in FPS.
    pub max_framerate_fps: u8,
    /// Minimum bitrate required to keep this layer active (bits/sec).
    pub min_bitrate_bps: u32,
    /// Preferred target bitrate before allocating surplus to higher layers (bits/sec).
    pub target_bitrate_bps: u32,
    /// Hard maximum bitrate cap for this layer (bits/sec).
    pub max_bitrate_bps: u32,
    /// Number of temporal layers inside this simulcast stream (`1..=4`).
    pub num_temporal_layers: u8,
    /// Whether this layer is enabled by the application (`RTCRtpEncodingParameters::active`).
    pub active: bool,
}

/// Bitrate allocation computed for a single simulcast layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulcastLayerAllocation {
    /// Simulcast RID.
    pub rid: String,
    /// Total allocated bitrate for this encoding (`0` means paused/inactive).
    pub bitrate_bps: u32,
    /// Cumulative target bitrate per temporal layer (`bps`), length `1..=4`.
    pub temporal_bitrates_bps: Vec<u32>,
    /// Whether this encoding is actively sending.
    pub active: bool,
}

/// Distributes a total GCC target bitrate across simulcast encodings (following libwebrtc's
/// `SimulcastRateAllocator` with activation hysteresis to avoid flapping).
#[derive(Debug, Clone)]
pub struct SimulcastRateAllocator {
    layers: Vec<SimulcastLayerConfig>,
    /// Extra bitrate ratio required to reactivate a previously paused upper layer (default `1.2`).
    hysteresis_factor: f64,
    /// Last active state per layer (for hysteresis).
    was_active: Vec<bool>,
}

impl SimulcastRateAllocator {
    /// Creates an allocator for `layers` (expected ascending by resolution/bitrate).
    #[must_use]
    pub fn new(layers: Vec<SimulcastLayerConfig>) -> Self {
        let n = layers.len();
        Self {
            layers,
            hysteresis_factor: 1.2,
            was_active: vec![false; n],
        }
    }

    /// Sets the hysteresis multiplier (default `1.2`, clamped to `>= 1.0`) required to bring a
    /// paused higher layer back online.
    #[must_use]
    pub fn with_hysteresis(mut self, factor: f64) -> Self {
        self.hysteresis_factor = factor.max(1.0);
        self
    }

    /// Updates the application `active` flag of layer `index`.
    pub fn set_layer_active(&mut self, index: usize, active: bool) {
        if let Some(layer) = self.layers.get_mut(index) {
            layer.active = active;
            if !active {
                self.was_active[index] = false;
            }
        }
    }

    /// Allocates `total_bitrate_bps` across configured simulcast layers.
    pub fn allocate(&mut self, total_bitrate_bps: u32) -> Vec<SimulcastLayerAllocation> {
        let mut remaining = total_bitrate_bps;
        let mut allocated = vec![0u32; self.layers.len()];
        let mut active = vec![false; self.layers.len()];

        // Pass 1: activate layers in ascending order while budget covers min (with hysteresis
        // for upper layers that were previously paused).
        let mut first_active_assigned = false;
        for (i, cfg) in self.layers.iter().enumerate() {
            if !cfg.active {
                self.was_active[i] = false;
                continue;
            }
            let min_needed = if !first_active_assigned || self.was_active[i] {
                cfg.min_bitrate_bps
            } else {
                (f64::from(cfg.min_bitrate_bps) * self.hysteresis_factor).round() as u32
            };
            if !first_active_assigned {
                // Always keep the lowest enabled layer active if any bitrate > 0.
                if total_bitrate_bps > 0 {
                    let take = remaining.min(cfg.target_bitrate_bps.max(cfg.min_bitrate_bps));
                    allocated[i] = take.min(cfg.max_bitrate_bps);
                    remaining = remaining.saturating_sub(allocated[i]);
                    active[i] = true;
                    first_active_assigned = true;
                }
            } else if remaining >= min_needed {
                let take = remaining.min(cfg.target_bitrate_bps.max(cfg.min_bitrate_bps));
                allocated[i] = take.min(cfg.max_bitrate_bps);
                remaining = remaining.saturating_sub(allocated[i]);
                active[i] = true;
            }
            self.was_active[i] = active[i];
        }

        // Pass 2: distribute remaining headroom up to max_bitrate_bps from highest active layer
        // down to lowest (preferring higher quality once all active layers hit target).
        for i in (0..self.layers.len()).rev() {
            if !active[i] || remaining == 0 {
                continue;
            }
            let headroom = self.layers[i].max_bitrate_bps.saturating_sub(allocated[i]);
            let extra = remaining.min(headroom);
            allocated[i] += extra;
            remaining -= extra;
        }

        self.layers
            .iter()
            .enumerate()
            .map(|(i, cfg)| {
                let tl_count = cfg.num_temporal_layers.clamp(1, 4) as usize;
                let temporal = split_temporal_bitrates(allocated[i], tl_count);
                SimulcastLayerAllocation {
                    rid: cfg.rid.clone(),
                    bitrate_bps: allocated[i],
                    temporal_bitrates_bps: temporal,
                    active: active[i],
                }
            })
            .collect()
    }

    /// Builds an RTP [`VideoLayersAllocation`] header extension payload for `rtp_stream_index`
    /// describing the currently active simulcast layers and their bitrates/resolutions.
    #[must_use]
    pub fn to_video_layers_allocation(
        &self,
        rtp_stream_index: u8,
        allocations: &[SimulcastLayerAllocation],
    ) -> VideoLayersAllocation {
        let mut active_spatial_layers = Vec::new();
        for (idx, (cfg, alloc)) in self.layers.iter().zip(allocations.iter()).enumerate() {
            if idx >= 4 || !alloc.active || alloc.bitrate_bps == 0 {
                continue;
            }
            let kbps_per_tl: Vec<u64> = alloc
                .temporal_bitrates_bps
                .iter()
                .map(|&bps| u64::from(bps).div_ceil(1000).max(1))
                .collect();
            active_spatial_layers.push(SpatialLayer {
                rtp_stream_index: idx as u8,
                spatial_id: 0,
                target_bitrate_kbps_per_temporal_layer: kbps_per_tl,
                width: cfg.width.max(1),
                height: cfg.height.max(1),
                frame_rate_fps: cfg.max_framerate_fps.max(1),
            });
        }
        VideoLayersAllocation {
            rtp_stream_index,
            resolution_and_frame_rate_is_valid: !active_spatial_layers.is_empty(),
            active_spatial_layers,
        }
    }
}

/// Standard WebRTC SVC scalability modes (W3C `webrtc-svc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SvcScalabilityMode {
    /// 1 spatial layer, 1 temporal layer.
    L1T1,
    /// 1 spatial layer, 2 temporal layers (1/2, 1/1 fps).
    L1T2,
    /// 1 spatial layer, 3 temporal layers (1/4, 1/2, 1/1 fps).
    L1T3,
    /// 2 spatial layers, 2 temporal layers.
    L2T2,
    /// 2 spatial layers, 3 temporal layers.
    L2T3,
    /// 3 spatial layers, 3 temporal layers.
    L3T3,
}

impl SvcScalabilityMode {
    /// Parses a standard scalability mode name (e.g. `"L1T3"`, `"L2T3"`, `"L3T3"`).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "L1T1" => Some(Self::L1T1),
            "L1T2" => Some(Self::L1T2),
            "L1T3" => Some(Self::L1T3),
            "L2T2" => Some(Self::L2T2),
            "L2T3" => Some(Self::L2T3),
            "L3T3" => Some(Self::L3T3),
            _ => None,
        }
    }

    /// Number of spatial layers (`1..=3`).
    #[must_use]
    pub const fn spatial_layers(self) -> u8 {
        match self {
            Self::L1T1 | Self::L1T2 | Self::L1T3 => 1,
            Self::L2T2 | Self::L2T3 => 2,
            Self::L3T3 => 3,
        }
    }

    /// Number of temporal layers (`1..=3`).
    #[must_use]
    pub const fn temporal_layers(self) -> u8 {
        match self {
            Self::L1T1 => 1,
            Self::L1T2 | Self::L2T2 => 2,
            Self::L1T3 | Self::L2T3 | Self::L3T3 => 3,
        }
    }
}

/// Allocates a total target bitrate across spatial × temporal layers of an SVC encoder.
#[derive(Debug, Clone)]
pub struct SvcRateAllocator {
    mode: SvcScalabilityMode,
    /// Minimum cumulative bitrate per spatial layer (bits/sec).
    spatial_min_bps: Vec<u32>,
    /// Relative bitrate weights across spatial layers.
    spatial_weights: Vec<f64>,
}

impl SvcRateAllocator {
    /// Creates an SVC rate allocator for `mode` with default 1:3:9 spatial bitrate ratios.
    #[must_use]
    pub fn new(mode: SvcScalabilityMode) -> Self {
        let s = usize::from(mode.spatial_layers());
        let (mins, weights) = match s {
            1 => (vec![30_000], vec![1.0]),
            2 => (vec![100_000, 350_000], vec![1.0, 3.0]),
            _ => (vec![100_000, 350_000, 900_000], vec![1.0, 3.0, 9.0]),
        };
        Self {
            mode,
            spatial_min_bps: mins,
            spatial_weights: weights,
        }
    }

    /// Returns per-spatial-layer temporal bitrate matrices: `out[sid][tid]` is the cumulative
    /// target bitrate in bits/sec for `(sid, tid)` (zero for deactivated upper spatial layers).
    #[must_use]
    pub fn allocate(&self, total_bitrate_bps: u32) -> Vec<Vec<u32>> {
        let s_count = usize::from(self.mode.spatial_layers());
        let t_count = usize::from(self.mode.temporal_layers());
        let mut active_spatial = 1usize;
        for (s, &min_bps) in self
            .spatial_min_bps
            .iter()
            .enumerate()
            .take(s_count)
            .skip(1)
        {
            if total_bitrate_bps >= min_bps {
                active_spatial = s + 1;
            }
        }
        let weight_sum: f64 = self.spatial_weights[..active_spatial].iter().sum();
        let mut result = vec![vec![0u32; t_count]; s_count];
        for (s, row) in result.iter_mut().enumerate().take(active_spatial) {
            let share = (f64::from(total_bitrate_bps) * self.spatial_weights[s] / weight_sum)
                .round() as u32;
            *row = split_temporal_bitrates(share, t_count);
        }
        result
    }
}

/// Generates AOM [`DependencyDescriptor`] RTP header extensions for an [`SvcScalabilityMode`]
/// (usable by VP8, VP9, and AV1 senders feeding an SFU).
#[derive(Debug, Clone)]
pub struct DependencyDescriptorWriter {
    mode: SvcScalabilityMode,
    structure: FrameDependencyStructure,
    next_frame_number: u16,
    active_decode_targets: u32,
}

impl DependencyDescriptorWriter {
    /// Creates a writer for `mode` and optional per-spatial-layer render resolutions.
    #[must_use]
    pub fn new(mode: SvcScalabilityMode, resolutions: Vec<RenderResolution>) -> Self {
        let structure = build_svc_structure(mode, resolutions);
        let active = structure.all_decode_targets();
        Self {
            mode,
            structure,
            next_frame_number: 0,
            active_decode_targets: active,
        }
    }

    /// Returns the underlying [`FrameDependencyStructure`].
    #[must_use]
    pub fn structure(&self) -> &FrameDependencyStructure {
        &self.structure
    }

    /// Sets the active decode target bitmask stamped on keyframes.
    pub fn set_active_decode_targets(&mut self, bitmask: u32) {
        self.active_decode_targets = bitmask & self.structure.all_decode_targets();
    }

    /// Produces the [`DependencyDescriptor`] for the next frame at `(spatial_id, temporal_id)`.
    /// Keyframes (`keyframe == true` and `spatial_id == 0`) attach the full
    /// `FrameDependencyStructure` and `active_decode_targets_bitmask`.
    pub fn next_descriptor(
        &mut self,
        spatial_id: u8,
        temporal_id: u8,
        keyframe: bool,
        start_of_frame: bool,
        end_of_frame: bool,
    ) -> DependencyDescriptor {
        let s = spatial_id.min(self.mode.spatial_layers().saturating_sub(1));
        let t = temporal_id.min(self.mode.temporal_layers().saturating_sub(1));
        let tpl_idx = if keyframe && s == 0 {
            0
        } else {
            // Template layout: [0] = keyframe (S0T0, no fdiff), then for each (s, t) one delta template.
            let t_count = usize::from(self.mode.temporal_layers());
            1 + usize::from(s) * t_count + usize::from(t)
        };
        let frame_number = self.next_frame_number;
        if end_of_frame {
            self.next_frame_number = self.next_frame_number.wrapping_add(1);
        }
        let mut dd = DependencyDescriptor::from_template(&self.structure, tpl_idx, frame_number)
            .expect("template index valid");
        dd.start_of_frame = start_of_frame;
        dd.end_of_frame = end_of_frame;
        if keyframe && s == 0 && start_of_frame {
            dd.attached_structure = Some(self.structure.clone());
            dd.active_decode_targets_bitmask = Some(self.active_decode_targets);
        }
        dd
    }

    /// Marshals `dd` to RTP header extension bytes using this writer's structure.
    ///
    /// # Errors
    ///
    /// Fails if `dd` violates the AOM Dependency Descriptor wire format.
    pub fn marshal(&self, dd: &DependencyDescriptor) -> rtp::Result<Bytes> {
        dd.marshal(&self.structure)
    }
}

fn build_svc_structure(
    mode: SvcScalabilityMode,
    resolutions: Vec<RenderResolution>,
) -> FrameDependencyStructure {
    let s_count = usize::from(mode.spatial_layers());
    let t_count = usize::from(mode.temporal_layers());
    let num_dt = s_count * t_count;

    // Template 0: keyframe (S0, T0, Switch for every decode target, no fdiffs).
    let mut templates = vec![FrameDependencyTemplate {
        spatial_id: 0,
        temporal_id: 0,
        dtis: vec![DecodeTargetIndication::Switch; num_dt],
        fdiffs: vec![],
        chain_fdiffs: vec![0; s_count],
    }];

    // Delta templates for every (s, t).
    for s in 0..s_count {
        for t in 0..t_count {
            let mut dtis = Vec::with_capacity(num_dt);
            for dt_s in 0..s_count {
                for dt_t in 0..t_count {
                    let dti = if dt_s >= s && dt_t >= t {
                        if t == 0 {
                            DecodeTargetIndication::Switch
                        } else if dt_t == t {
                            DecodeTargetIndication::Discardable
                        } else {
                            DecodeTargetIndication::Required
                        }
                    } else {
                        DecodeTargetIndication::NotPresent
                    };
                    dtis.push(dti);
                }
            }
            let mut chain_fdiffs = vec![0u8; s_count];
            for (c, fd) in chain_fdiffs.iter_mut().enumerate() {
                if c >= s && t == 0 {
                    *fd = 1;
                }
            }
            templates.push(FrameDependencyTemplate {
                spatial_id: s as u8,
                temporal_id: t as u8,
                dtis,
                fdiffs: vec![1],
                chain_fdiffs,
            });
        }
    }

    let decode_target_protected_by: Vec<u8> = (0..num_dt).map(|dt| (dt / t_count) as u8).collect();
    FrameDependencyStructure {
        template_id_offset: 0,
        num_decode_targets: num_dt,
        num_chains: s_count,
        templates,
        decode_target_protected_by,
        resolutions,
    }
}

fn split_temporal_bitrates(total_bps: u32, tl_count: usize) -> Vec<u32> {
    if total_bps == 0 {
        return vec![0; tl_count.max(1)];
    }
    let fractions: &[f64] = match tl_count {
        1 => &[1.0],
        2 => &[0.60, 1.0],
        3 => &[0.54, 0.78, 1.0],
        _ => &[0.45, 0.65, 0.85, 1.0],
    };
    fractions
        .iter()
        .map(|&f| (f64::from(total_bps) * f).round() as u32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtp::codec::dependency_descriptor::DependencyDescriptorReader;

    #[test]
    fn simulcast_allocator_respects_hysteresis_and_emits_valid_vla() {
        let layers = vec![
            SimulcastLayerConfig {
                rid: "q".into(),
                width: 320,
                height: 180,
                max_framerate_fps: 30,
                min_bitrate_bps: 100_000,
                target_bitrate_bps: 150_000,
                max_bitrate_bps: 200_000,
                num_temporal_layers: 2,
                active: true,
            },
            SimulcastLayerConfig {
                rid: "h".into(),
                width: 640,
                height: 360,
                max_framerate_fps: 30,
                min_bitrate_bps: 300_000,
                target_bitrate_bps: 500_000,
                max_bitrate_bps: 700_000,
                num_temporal_layers: 2,
                active: true,
            },
            SimulcastLayerConfig {
                rid: "f".into(),
                width: 1280,
                height: 720,
                max_framerate_fps: 30,
                min_bitrate_bps: 900_000,
                target_bitrate_bps: 1_500_000,
                max_bitrate_bps: 2_500_000,
                num_temporal_layers: 3,
                active: true,
            },
        ];
        let mut alloc = SimulcastRateAllocator::new(layers);

        // Low BWE: only "q" active.
        let low = alloc.allocate(250_000);
        assert!(low[0].active && !low[1].active && !low[2].active);

        // Hysteresis prevents "h" from activating at 150k + 300k = 450k (needs 150k + 360k = 510k).
        let mid_below_hyst = alloc.allocate(480_000);
        assert!(!mid_below_hyst[1].active);

        // High BWE: all 3 active and VLA is valid.
        let high = alloc.allocate(3_000_000);
        assert!(high[0].active && high[1].active && high[2].active);
        let vla = alloc.to_video_layers_allocation(0, &high);
        assert!(vla.is_valid());
        assert_eq!(vla.active_spatial_layers.len(), 3);
    }

    #[test]
    fn dependency_descriptor_writer_roundtrips_through_reader() {
        let mut writer = DependencyDescriptorWriter::new(SvcScalabilityMode::L2T3, vec![]);
        let dd0 = writer.next_descriptor(0, 0, true, true, true);
        let bytes0 = writer.marshal(&dd0).unwrap();

        let mut reader = DependencyDescriptorReader::new();
        let parsed0 = reader.read(&bytes0).unwrap().unwrap();
        assert_eq!(parsed0.frame_number, 0);
        assert!(parsed0.attached_structure.is_some());

        let dd1 = writer.next_descriptor(1, 2, false, true, true);
        let bytes1 = writer.marshal(&dd1).unwrap();
        let parsed1 = reader.read(&bytes1).unwrap().unwrap();
        assert_eq!(parsed1.frame_number, 1);
        assert_eq!(parsed1.spatial_id, 1);
        assert_eq!(parsed1.temporal_id, 2);
    }
}
