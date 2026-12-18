#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Sans-I/O Selective Forwarding Unit (SFU) on [`rtci`].
//!
//! ## Core modules (always available, zero async/HTTP dependencies)
//!
//! * [`room`]: multi-room, multi-publisher routing (`RoomManager`, `Room`, selective
//!   subscriptions, mute/pause, active-speaker integration, per-subscriber BWE allocation).
//! * [`layers`]: unified simulcast RID (`SubscriberLayers`) and single-SSRC SVC
//!   (`SvcLayerRouter`) layer selection with immediate downgrade and hysteresis-gated upgrade.
//! * [`rewrite`]: continuous RTP sequence number, timestamp, VP8 PictureID/TL0PICIDX, VP9
//!   PictureID/TL0PICIDX, and AV1 Dependency Descriptor `frame_number` rewriting across
//!   layer switches and skipped SVC frames.
//! * [`vp8`], [`vp9`], [`dd`]: codec payload/extension descriptor helpers.
//! * [`speaker`]: RFC 6464 `AudioLevelExtension` active-speaker detector.
//! * [`bwe`]: priority-weighted multi-track GCC bandwidth allocator.
//! * [`cascade`]: zero-SDP encrypted SFU-to-SFU cross-node cascading built on
//!   `RTCPeerConnection::direct_api()`.
//! * [`federation`]: pure sans-I/O multi-region SFU federation router with health-weighted
//!   Dijkstra routing, demand-driven cascading, active-speaker pinning, and automatic failover.
//!
//! ## Optional feature-gated adapters
//!
//! * `whip` (default): single-room WHIP/WHEP [`sfu::Sfu`] engine and framework-free
//!   [`http::SfuHttp`] adapter over `rtci-whip`.
//! * `driver`: `driver::SfuDriver` over any `rtci-stream-driver::runtime::Runtime`.
//! * `shard`: multi-core `shard::ShardSfuHost` over `rtci-stream-driver::shard::ShardPool`
//!   with shared-port `UfragMux`.

pub mod bwe;
pub mod cascade;
pub mod dd;
#[cfg(all(feature = "whip", feature = "driver"))]
pub mod driver;
pub mod error;
pub mod federation;
#[cfg(feature = "whip")]
pub mod http;
pub mod layers;
#[cfg(test)]
mod lean_oracle_test;
pub mod rewrite;
pub mod room;
#[cfg(feature = "whip")]
pub mod sfu;
#[cfg(feature = "shard")]
pub mod shard;
pub mod speaker;
pub mod vp8;
pub mod vp9;

pub use error::SfuError;
pub use federation::{
    FederatedTrackId, FederationAction, FederationConfig, FederationRouter, FederationStats,
    FederationTopology, HealthConfig, HopPath, LinkHealth, LinkMetricsSample, RegionHealthState,
    RegionId, RegionLink, RouteEntry,
};
