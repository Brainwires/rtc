# Multi-Region SFU Federation Example

Simulates a 3-region federated SFU topology (`us-east` ↔ `eu-west` ↔ `ap-south`) using
`rtci_sfu::federation` (`FederationRouter`, `FederationTopology`, `HopPath`) and
`rtci_sfu::speaker` (`ActiveSpeakerDetector`).

## What It Demonstrates

1. **Split-Horizon Track Propagation & Zero Idle Traffic**: `us-east` publishes audio and
   video tracks and gossips them across the mesh with `HopPath` cycle guards; zero cascade
   legs open until a subscriber exists.
2. **Demand-Driven Cascading (`0 -> 1` / `1 -> 0`)**: `ap-south` opens upstream legs only on
   its first subscriber, deduplicates additional local subscribers, and tears down all legs
   when demand returns to `0`.
3. **Active-Speaker Priority Pinning**: With `max_active_video_legs_per_room = Some(2)` on
   `ap-south`, a dominant-speaker update from `ActiveSpeakerDetector` pins and promotes the
   active speaker's video leg (with automatic `RequestKeyframe`) while pausing a non-speaker
   video leg—audio always flows.
4. **Automatic Multi-Hop Failover & Keyframe Recovery**: When the direct `us-east ↔ ap-south`
   link times out via `poll_timers`, `ap-south` automatically reroutes through transit region
   `eu-west`, emits `RequestKeyframe` + `RouteChanged`, and receives media over the 2-hop
   path `[us-east -> eu-west]` with zero loops.
5. **Hysteresis Recovery**: Once consecutive healthy probes confirm `us-east ↔ ap-south` has
   stabilized, `ap-south` returns to the lower-RTT direct link and `eu-west` tears down its
   idle transit legs.

## Run

```sh
cargo run -p rtci-sfu-federation-example
```
