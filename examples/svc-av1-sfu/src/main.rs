#![forbid(unsafe_code)]

//! AV1 L2T2 SVC publisher + `rtci-sfu` layer router & Dependency Descriptor rewriter demo.
//!
//! Combines `rtci-video`'s [`SvcRateAllocator`] and [`DependencyDescriptorWriter`] with
//! `rtci-sfu`'s [`SvcLayerRouter`] and [`DdRewriter`]:
//!
//! 1. Generates L2T2 (`S0` 640x360 + `S1` 1280x720, 2 temporal layers each) RTP packets stamped
//!    with AOM Dependency Descriptor header extensions.
//! 2. Simulates a subscriber whose GCC estimate starts at 1.2 Mbps (receives `S1T1`), drops to
//!    250 kbps (immediately drops to `S0T1` while `DdRewriter::skip_frame` keeps outgoing
//!    `frame_number` gapless), and recovers to 1.5 Mbps (waits for `up_hold` + keyframe).

use bytes::Bytes;
use rtci::rtp;
use rtci::rtp::codec::dependency_descriptor::RenderResolution;
use rtci_sfu::dd::DdRewriter;
use rtci_sfu::layers::{Decision, LayerPolicy, SvcLayer, SvcLayerRouter, SvcTarget};
use rtci_video::simulcast::{DependencyDescriptorWriter, SvcRateAllocator, SvcScalabilityMode};
use std::time::{Duration, Instant};

const DD_EXT_ID: u8 = 5;

fn main() {
    let base = Instant::now();
    let policy = LayerPolicy::default();

    // 1. Publisher-side L2T2 SVC rate allocator + Dependency Descriptor writer.
    let allocator = SvcRateAllocator::new(SvcScalabilityMode::L2T2);
    let bitrates = allocator.allocate(1_200_000);
    println!("Publisher L2T2 bitrate matrix @ 1.2 Mbps: {bitrates:?}");

    let mut writer = DependencyDescriptorWriter::new(
        SvcScalabilityMode::L2T2,
        vec![
            RenderResolution {
                width: 640,
                height: 360,
            },
            RenderResolution {
                width: 1280,
                height: 720,
            },
        ],
    );

    // 2. SFU-side subscriber SVC router + Dependency Descriptor rewriter.
    let layers = vec![
        SvcLayer {
            target: SvcTarget {
                spatial: 0,
                temporal: 0,
            },
            bitrate_bps: 150_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 0,
                temporal: 1,
            },
            bitrate_bps: 220_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 1,
                temporal: 0,
            },
            bitrate_bps: 650_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 1,
                temporal: 1,
            },
            bitrate_bps: 1_000_000.0,
        },
    ];
    let mut router = SvcLayerRouter::new();
    let mut rewriter = DdRewriter::new();

    let mut seq = 100u16;
    let mut forwarded = 0usize;
    let mut dropped = 0usize;
    let mut out_frame_numbers = Vec::new();

    // Send 12 frames across 3 bandwidth phases: high (1.5 Mbps), constrained (250 kbps), recovery.
    let phases: [(u64, f64); 3] = [(0, 1_500_000.0), (3_000, 250_000.0), (6_000, 1_500_000.0)];

    for (phase_idx, &(offset_ms, bwe)) in phases.iter().enumerate() {
        let now = base + Duration::from_millis(offset_ms);
        router.update(now, &layers, Some(bwe), &policy);
        // Advance past `up_hold` on recovery so the spatial upgrade becomes pending.
        let later = now + policy.up_hold + Duration::from_millis(100);
        router.update(later, &layers, Some(bwe), &policy);
        println!(
            "Phase {phase_idx}: bwe={:.0} kbps -> target={:?}, current={:?}, pli_wanted={}",
            bwe / 1000.0,
            router.target(),
            router.current(),
            router.keyframe_wanted(later, &policy),
        );

        for frame_in_phase in 0u8..4 {
            let spatial = frame_in_phase % 2;
            let temporal = (frame_in_phase / 2) % 2;
            let keyframe = frame_in_phase == 0 && spatial == 0;

            let dd = writer.next_descriptor(spatial, temporal, keyframe, true, true);
            let dd_bytes = writer.marshal(&dd).expect("marshal dependency descriptor");
            let mut pkt = rtp::Packet {
                header: rtp::Header {
                    version: 2,
                    payload_type: 45,
                    sequence_number: seq,
                    timestamp: u32::from(seq) * 3_000,
                    ssrc: 0x1122_3344,
                    extension: true,
                    extension_profile: 0x1000,
                    ..Default::default()
                },
                payload: Bytes::from_static(b"av1-obu-payload"),
            };
            pkt.header
                .set_extension(DD_EXT_ID, dd_bytes)
                .expect("set dd extension");
            seq = seq.wrapping_add(1);

            match router.on_packet(spatial, temporal, keyframe, false) {
                Decision::Forward | Decision::Switch => {
                    let rewritten = rewriter
                        .rewrite_packet(&mut pkt, DD_EXT_ID, false)
                        .expect("rewrite dd");
                    out_frame_numbers.push(rewritten.frame_number);
                    forwarded += 1;
                }
                Decision::Drop | _ => {
                    rewriter.skip_frame(dd.frame_number);
                    dropped += 1;
                }
            }
        }
    }

    // Verify outgoing Dependency Descriptor frame numbers are strictly contiguous!
    for w in out_frame_numbers.windows(2) {
        assert_eq!(w[1], w[0].wrapping_add(1), "gap in rewritten frame_number");
    }
    println!(
        "SVC AV1 SFU demo passed: forwarded={forwarded}, dropped={dropped}, contiguous_out_frames={out_frame_numbers:?}"
    );
}
