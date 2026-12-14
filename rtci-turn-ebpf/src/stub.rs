//! Non-Linux stub for `rtci-turn-ebpf`.
//!
//! Ensures the crate compiles with zero Linux-specific dependencies on macOS,
//! Windows, WebAssembly, iOS, Android, and FreeBSD while preserving the full
//! public API surface for clean user-space fallback.

use std::net::SocketAddrV4;

use crate::abi::OffloadStats;
use crate::{ChannelOffloadRoute, OffloadConfig, OffloadEngine, OffloadError};

/// Returns `0` on non-Linux targets (kernel `bpf_ktime_get_ns()` does not exist).
#[inline]
#[must_use]
pub const fn monotonic_now_ns() -> u64 {
    0
}

/// Unconstructible stub backend on non-Linux platforms.
#[derive(Debug)]
pub struct StubOffload {
    _private: (),
}

impl StubOffload {
    pub fn attach(cfg: OffloadConfig) -> Result<Self, OffloadError> {
        if cfg.engine == OffloadEngine::None {
            return Err(OffloadError::Disabled);
        }
        Err(OffloadError::UnsupportedPlatform)
    }

    pub const fn active_engine(&self) -> OffloadEngine {
        OffloadEngine::None
    }

    pub fn interfaces(&self) -> &[String] {
        &[]
    }

    pub const fn route_count(&self) -> usize {
        0
    }

    pub fn upsert_channel_route(&self, _route: ChannelOffloadRoute) -> Result<(), OffloadError> {
        Err(OffloadError::UnsupportedPlatform)
    }

    pub fn remove_channel_route(
        &self,
        _client: SocketAddrV4,
        _server: SocketAddrV4,
        _channel: u16,
    ) -> Result<(), OffloadError> {
        Err(OffloadError::UnsupportedPlatform)
    }

    pub fn remove_allocation(
        &self,
        _client: SocketAddrV4,
        _server: SocketAddrV4,
    ) -> Result<usize, OffloadError> {
        Err(OffloadError::UnsupportedPlatform)
    }

    pub fn refresh_allocation_expiry(
        &self,
        _client: SocketAddrV4,
        _server: SocketAddrV4,
        _expiry_ns: u64,
    ) -> Result<usize, OffloadError> {
        Err(OffloadError::UnsupportedPlatform)
    }

    pub fn stats(&self) -> Result<OffloadStats, OffloadError> {
        Err(OffloadError::UnsupportedPlatform)
    }
}
