//! Multi-core SFU socket host built on `rtci-stream-driver`'s [`ShardPool`] with shared-port
//! `UfragMux` demultiplexing (feature `shard`).

use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::SfuError;
use rtci::peer_connection::RTCPeerConnection;
use rtci_stream_driver::shard::{
    ShardHandle, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool, SharedSocketId,
};

type Result<T> = std::result::Result<T, SfuError>;

/// Multi-core SFU host binding one shared UDP port per shard (optionally sharing a single port
/// across all shards via `SO_REUSEPORT` on Unix) and multiplexing peer connections by ICE
/// `ufrag` + learned peer address.
pub struct ShardSfuHost {
    pool: Arc<ShardPool>,
    sockets: Vec<(SharedSocketId, SocketAddr)>,
    next_shard: usize,
}

impl ShardSfuHost {
    /// Creates a host with `num_shards` worker threads, binding `local` on each shard
    /// (`reuse_port = true` enables `SO_REUSEPORT` when `num_shards > 1`).
    ///
    /// # Errors
    ///
    /// Fails if creating the `ShardPool` or binding any shared UDP socket fails.
    pub fn bind(
        num_shards: usize,
        local: SocketAddr,
        reuse_port: bool,
        enable_gro: bool,
        enable_gso: bool,
    ) -> Result<Self> {
        let pool = Arc::new(ShardPool::with_gro(num_shards, enable_gro)?);
        let mut sockets = Vec::with_capacity(pool.len());
        let mut bind_addr = local;
        for i in 0..pool.len() {
            let (sid, bound) = pool.shard(i).bind_shared_socket(
                bind_addr,
                reuse_port || pool.len() > 1,
                enable_gro,
                enable_gso,
            )?;
            if i == 0 && bind_addr.port() == 0 && reuse_port {
                bind_addr = bound;
            }
            sockets.push((sid, bound));
        }
        Ok(Self {
            pool,
            sockets,
            next_shard: 0,
        })
    }

    /// Number of worker shards in this host.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.pool.len()
    }

    /// Returns the shared socket ID and bound UDP address for shard `index`.
    #[must_use]
    pub fn shard_socket(&self, index: usize) -> (SharedSocketId, SocketAddr) {
        self.sockets[index % self.sockets.len()]
    }

    /// Borrows the [`ShardHandle`] for shard `index`.
    #[must_use]
    pub fn shard(&self, index: usize) -> &ShardHandle {
        self.pool.shard(index)
    }

    /// Registers `pc` on the next shard (round-robin) attached to that shard's shared UDP
    /// socket, immediately registering `local_ufrag` in the shard's `UfragMux`.
    ///
    /// Returns `(shard_index, peer_id, bound_shared_addr)`.
    ///
    /// # Errors
    ///
    /// Fails if adding the peer to the shard fails.
    pub fn add_peer_round_robin(
        &mut self,
        local_ufrag: impl Into<String>,
        pc: RTCPeerConnection,
        gather: bool,
        handler: Box<dyn ShardHandler>,
    ) -> Result<(usize, ShardPeerId, SocketAddr)> {
        let shard_idx = self.next_shard % self.pool.len();
        self.next_shard = self.next_shard.wrapping_add(1);
        let (shared_id, local_addr) = self.sockets[shard_idx];
        let cfg = ShardPeerConfig::on(vec![local_addr.ip()]);
        let peer_id = self.pool.shard(shard_idx).add_peer_on_shared_socket(
            shared_id,
            Some(local_ufrag.into()),
            pc,
            cfg,
            gather,
            handler,
        )?;
        Ok((shard_idx, peer_id, local_addr))
    }
}
