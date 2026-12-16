//! 3-region federated SFU simulation on [`rtci_sfu::federation`].
//!
//! Spins up three regional SFU federation routers (`us-east`, `eu-west`, `ap-south`) in a
//! full triangle topology and demonstrates:
//! 1. Loop-free split-horizon track announcement propagation with zero idle cascade traffic.
//! 2. Demand-driven `0 -> 1` cascade leg opening (and zero duplication on `1 -> 2`).
//! 3. Active-speaker priority pinning via `ActiveSpeakerDetector` under a per-room video leg cap
//!    (while audio flows unrestricted).
//! 4. Live direct-link failure -> automatic multi-hop failover via transit region `eu-west`
//!    with keyframe recovery (`RequestKeyframe`) and cycle-free media delivery.
//! 5. Hysteresis-protected recovery back to the direct link and clean `1 -> 0` teardown.
//!
//! Run with:
//! ```sh
//! cargo run -p rtci-sfu-federation-example
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_sfu::federation::{
    FederatedTrackId, FederationAction, FederationConfig, FederationRouter, HopPath,
    LinkMetricsSample, RegionId,
};
use rtci_sfu::speaker::{ActiveSpeakerDetector, SpeakerConfig};

/// Minimal in-memory cluster bus wiring multiple [`FederationRouter`] regions together.
struct FederatedCluster {
    routers: BTreeMap<RegionId, FederationRouter>,
    delivered_packets: Vec<(RegionId, FederatedTrackId, Bytes)>,
    keyframes_sent: Vec<(RegionId, RegionId, FederatedTrackId)>,
}

impl FederatedCluster {
    fn new(now: Instant) -> Self {
        let us = RegionId::new("us-east");
        let eu = RegionId::new("eu-west");
        let ap = RegionId::new("ap-south");

        let mut routers = BTreeMap::new();
        for region in [&us, &eu, &ap] {
            let mut cfg = FederationConfig::default();
            if region == &ap {
                // Cap remote video legs per room on ap-south to 2 to demonstrate active-speaker
                // pinning while keeping audio uncapped.
                cfg.max_active_video_legs_per_room = Some(2);
            }
            let mut router = FederationRouter::new(region.clone(), cfg);
            // Full triangle:
            //   us-east <-> eu-west:   80 ms
            //   eu-west <-> ap-south:  90 ms
            //   us-east <-> ap-south: 100 ms (preferred direct path when healthy)
            router.upsert_bidirectional_link(us.clone(), eu.clone(), 80.0, now);
            router.upsert_bidirectional_link(eu.clone(), ap.clone(), 90.0, now);
            router.upsert_bidirectional_link(us.clone(), ap.clone(), 100.0, now);
            routers.insert(region.clone(), router);
        }

        Self {
            routers,
            delivered_packets: Vec::new(),
            keyframes_sent: Vec::new(),
        }
    }

    fn router_mut(&mut self, region: &RegionId) -> &mut FederationRouter {
        self.routers.get_mut(region).expect("region exists")
    }

    fn router(&self, region: &RegionId) -> &FederationRouter {
        self.routers.get(region).expect("region exists")
    }

    /// Announces a local track at `origin` and gossips it across all regions using split-horizon
    /// [`HopPath`] propagation.
    fn publish_and_gossip(
        &mut self,
        origin: &RegionId,
        room_id: &str,
        track_id: &str,
        kind: RtpCodecKind,
    ) -> FederatedTrackId {
        let track = self
            .router_mut(origin)
            .announce_local_track(room_id, track_id, kind);
        let mut queue: VecDeque<(RegionId, HopPath)> = VecDeque::new();
        queue.push_back((origin.clone(), HopPath::new(origin.clone())));

        while let Some((sender, hop_path)) = queue.pop_front() {
            let targets = self.router(&sender).announcement_targets(&hop_path);
            for target in targets {
                if let Some(extended) =
                    self.router_mut(&target)
                        .announce_remote_track(track.clone(), kind, &hop_path)
                {
                    queue.push_back((target, extended));
                }
            }
        }
        track
    }

    /// Dispatches a batch of actions emitted by `source` across the cluster until quiescence.
    fn dispatch(&mut self, source: &RegionId, initial_actions: Vec<FederationAction>) {
        let mut queue: VecDeque<(RegionId, FederationAction)> = initial_actions
            .into_iter()
            .map(|a| (source.clone(), a))
            .collect();

        while let Some((from, action)) = queue.pop_front() {
            match action {
                FederationAction::OpenCascadeLeg { next_hop, track } => {
                    println!(
                        "  [CTRL] {from} --OpenCascadeLeg--> {next_hop} (track={}/{})",
                        track.room_id, track.track_id
                    );
                    let follow = self
                        .router_mut(&next_hop)
                        .handle_downstream_leg_open(from.clone(), &track);
                    for a in follow {
                        queue.push_back((next_hop.clone(), a));
                    }
                }
                FederationAction::CloseCascadeLeg { next_hop, track } => {
                    println!(
                        "  [CTRL] {from} --CloseCascadeLeg--> {next_hop} (track={}/{})",
                        track.room_id, track.track_id
                    );
                    let follow = self
                        .router_mut(&next_hop)
                        .handle_downstream_leg_close(&from, &track);
                    for a in follow {
                        queue.push_back((next_hop.clone(), a));
                    }
                }
                FederationAction::RequestKeyframe { next_hop, track } => {
                    println!(
                        "  [PLI ] {from} --RequestKeyframe--> {next_hop} (track={}/{})",
                        track.room_id, track.track_id
                    );
                    self.keyframes_sent
                        .push((from.clone(), next_hop.clone(), track.clone()));
                    if let Some(upstream_pli) =
                        self.router_mut(&next_hop).handle_keyframe_request(&track)
                    {
                        queue.push_back((next_hop.clone(), upstream_pli));
                    }
                }
                FederationAction::RouteChanged {
                    track,
                    old_next_hop,
                    new_next_hop,
                } => {
                    let old_s = old_next_hop
                        .as_ref()
                        .map_or_else(|| "none".to_owned(), RegionId::to_string);
                    let new_s = new_next_hop
                        .as_ref()
                        .map_or_else(|| "none".to_owned(), RegionId::to_string);
                    println!(
                        "  [ROUT] {from} route for {}/{}: {old_s} -> {new_s}",
                        track.room_id, track.track_id
                    );
                }
                FederationAction::ForwardPacket {
                    next_hop,
                    track,
                    payload,
                    hop_path,
                } => {
                    let hops: Vec<&str> = hop_path.iter().map(RegionId::as_str).collect();
                    println!(
                        "  [RTP ] {from} -> {next_hop} (track={}, {} bytes, hops=[{}])",
                        track.track_id,
                        payload.len(),
                        hops.join(" -> ")
                    );
                    let follow = self.router_mut(&next_hop).handle_remote_packet(
                        &from,
                        &track,
                        payload,
                        &HopPath::from_hops(hop_path),
                    );
                    for a in follow {
                        queue.push_back((next_hop.clone(), a));
                    }
                }
                FederationAction::DeliverLocal { track, payload } => {
                    println!(
                        "  [DELV] {from} delivered {} ({} bytes) to local subscribers",
                        track.track_id,
                        payload.len()
                    );
                    self.delivered_packets.push((from, track, payload));
                }
                _ => {}
            }
        }
    }
}

fn main() {
    let t0 = Instant::now();
    let us = RegionId::new("us-east");
    let eu = RegionId::new("eu-west");
    let ap = RegionId::new("ap-south");

    let mut cluster = FederatedCluster::new(t0);

    println!("=== Phase 1: Split-Horizon Track Announcements & Demand-Driven Subscription ===");
    let mic_alice = cluster.publish_and_gossip(&us, "standup", "mic-alice", RtpCodecKind::Audio);
    let cam_alice = cluster.publish_and_gossip(&us, "standup", "cam-alice", RtpCodecKind::Video);
    let cam_bob = cluster.publish_and_gossip(&us, "standup", "cam-bob", RtpCodecKind::Video);
    let cam_carol = cluster.publish_and_gossip(&us, "standup", "cam-carol", RtpCodecKind::Video);

    assert_eq!(cluster.router(&ap).stats().active_upstream_legs, 0);
    assert!(
        cluster
            .router_mut(&us)
            .forward_local_packet("standup", "cam-alice", Bytes::from_static(b"idle-frame"))
            .is_empty(),
        "zero inter-region traffic before any subscriber exists"
    );
    println!("  Verified: 0 active legs and 0 forwarded packets while idle.");

    // Subscribe in ap-south to audio + 3 video tracks (video cap = 2).
    for track_id in ["mic-alice", "cam-alice", "cam-bob", "cam-carol"] {
        let actions = cluster.router_mut(&ap).subscribe_local("standup", track_id);
        cluster.dispatch(&ap, actions);
    }
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&mic_alice),
        Some(&us)
    );
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&cam_alice),
        Some(&us)
    );
    assert_eq!(cluster.router(&ap).active_upstream_leg(&cam_bob), Some(&us));
    assert!(cluster.router(&ap).is_video_leg_paused(&cam_carol));

    // A second local subscriber for cam-alice triggers zero duplicate cascade legs.
    assert!(
        cluster
            .router_mut(&ap)
            .subscribe_local("standup", "cam-alice")
            .is_empty()
    );
    println!(
        "  Verified: ap-south has {} active legs (1 audio + 2 video), {} paused video leg.",
        cluster.router(&ap).stats().active_upstream_legs,
        cluster.router(&ap).stats().paused_video_legs
    );

    println!("\n=== Phase 2: Active-Speaker Priority Pinning ===");
    let mut detector = ActiveSpeakerDetector::new(SpeakerConfig::default());
    let change = detector
        .observe_level("carol", 14, true, t0 + Duration::from_millis(100))
        .expect("carol becomes dominant speaker");
    let speaker_actions = cluster.router_mut(&ap).update_active_speakers_from_change(
        "standup",
        &change,
        |participant| match participant {
            "carol" => vec!["cam-carol".to_owned()],
            _ => Vec::new(),
        },
    );
    cluster.dispatch(&ap, speaker_actions);
    assert!(cluster.router(&ap).is_track_pinned("standup", "cam-carol"));
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&cam_carol),
        Some(&us)
    );
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&mic_alice),
        Some(&us)
    );

    println!("\n=== Phase 3: Direct Link Failure -> Multi-Hop Failover via eu-west ===");
    // Keep eu-west links fresh while us-east <-> ap-south times out past down_timeout (5s).
    let t_hb = t0 + Duration::from_secs(3);
    for region in [&us, &eu, &ap] {
        let a1 = cluster.router_mut(region).record_heartbeat(&us, &eu, t_hb);
        cluster.dispatch(region, a1);
        let a2 = cluster.router_mut(region).record_heartbeat(&eu, &ap, t_hb);
        cluster.dispatch(region, a2);
    }

    let t_fail = t0 + Duration::from_secs(6);
    for region in [&ap, &eu, &us] {
        let actions = cluster.router_mut(region).poll_timers(t_fail);
        cluster.dispatch(region, actions);
    }
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&cam_carol),
        Some(&eu)
    );
    assert_eq!(
        cluster.router(&eu).active_upstream_leg(&cam_carol),
        Some(&us)
    );

    // Forward media packets from us-east -> transit eu-west -> ap-south.
    let video_pkt = cluster.router_mut(&us).forward_local_packet(
        "standup",
        "cam-carol",
        Bytes::from_static(b"vp8-keyframe-carol"),
    );
    cluster.dispatch(&us, video_pkt);
    let audio_pkt = cluster.router_mut(&us).forward_local_packet(
        "standup",
        "mic-alice",
        Bytes::from_static(b"opus-frame-alice"),
    );
    cluster.dispatch(&us, audio_pkt);
    assert_eq!(cluster.delivered_packets.len(), 2);
    assert_eq!(cluster.router(&eu).stats().packets_dropped_loop, 0);

    println!("\n=== Phase 4: Hysteresis Recovery Back to Direct Path ===");
    let healthy = LinkMetricsSample::new(100.0, 0.0, 0.0);
    let t_probe1 = t_fail + Duration::from_millis(500);
    let probe1 = cluster
        .router_mut(&ap)
        .report_link_metrics(&ap, &us, healthy, t_probe1);
    assert!(
        probe1.is_empty(),
        "1st probe must hold transit path to avoid flapping"
    );
    println!("  Probe 1 on ap-south <-> us-east: Degraded (holding healthy eu-west transit)");

    let t_probe2 = t_probe1 + Duration::from_millis(500);
    let probe2 = cluster
        .router_mut(&ap)
        .report_link_metrics(&ap, &us, healthy, t_probe2);
    cluster.dispatch(&ap, probe2);
    assert_eq!(
        cluster.router(&ap).active_upstream_leg(&cam_carol),
        Some(&us)
    );
    assert_eq!(
        cluster.router(&eu).stats().active_upstream_legs,
        0,
        "eu-west must tear down idle transit legs once ap-south returns to direct"
    );

    println!("\n=== Phase 5: Demand Teardown (1 -> 0) ===");
    // Unsubscribe both cam-alice subscribers plus the remaining tracks.
    let unsub_cam_alice_1 = cluster
        .router_mut(&ap)
        .unsubscribe_local("standup", "cam-alice");
    cluster.dispatch(&ap, unsub_cam_alice_1);
    for track_id in ["mic-alice", "cam-alice", "cam-bob", "cam-carol"] {
        let actions = cluster
            .router_mut(&ap)
            .unsubscribe_local("standup", track_id);
        cluster.dispatch(&ap, actions);
    }

    assert_eq!(cluster.router(&ap).stats().active_upstream_legs, 0);
    assert_eq!(cluster.router(&eu).stats().active_upstream_legs, 0);
    assert_eq!(cluster.router(&us).stats().active_upstream_legs, 0);

    println!(
        "\nSummary: delivered={} packets, keyframes_requested={}, ap_failovers={}, loop_drops={}",
        cluster.delivered_packets.len(),
        cluster.keyframes_sent.len(),
        cluster.router(&ap).stats().failovers,
        cluster.router(&ap).stats().packets_dropped_loop
            + cluster.router(&eu).stats().packets_dropped_loop
            + cluster.router(&us).stats().packets_dropped_loop,
    );
}
