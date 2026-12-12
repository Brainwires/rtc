//! Single-threaded `mio` reactor (`Shard`) and multi-core worker pool (`ShardPool`) for driving
//! [`RTCPeerConnection`] instances without per-peer async tasks or cross-task packet channels.
//!
//! Each shard owns one `mio::Poll`, one reusable [`RecvSlab`], one [`BatchIoState`], one reusable
//! outbound send queue, and a `BinaryHeap` timer queue driven directly by
//! [`RTCPeerConnection::poll_timeout`]. Inbound UDP datagrams are read in batches via
//! `udp_batch::recv_batch` (`recvmmsg` + ECN + optional UDP GRO on Linux), fed synchronously
//! into `pc.handle_read`, and flushed via `udp_batch::send_batch` (`sendmmsg` + optional UDP
//! GSO on Linux) on the same turn.
//!
//! Applications attach a [`ShardHandler`] to react to connection events, RTP/RTCP packets, data
//! channel messages, and optional periodic ticks directly on the shard thread — enabling
//! zero-channel echo, bulk refill, pacing, and same-shard SFU fan-out.

use crate::runtime::{TrafficClassMarker, enable_ecn_receive, set_dont_fragment};
use crate::sockets::{PortRange, UfragMux, bind_udp_in_range};
use crate::udp_batch::{
    BatchIoState, MAX_BATCH, QueuedDatagram, RecvSlab, SendBatchStop, SocketRecvHint,
    enable_udp_gro,
};
#[cfg(unix)]
use crate::udp_batch::{recv_batch_with_drained, send_batch_with_sticky_tc};
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::TaggedRTCMessage;
use rtci::peer_connection::state::RTCIceGatheringState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{EcnCodepoint, TaggedBytesMut, TransportContext, TransportProtocol};
use socket2::SockRef;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Errors returned by [`Shard`], [`ShardHandle`], and [`ShardPool`] operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShardError {
    /// The shard reactor thread has stopped.
    #[error("shard stopped")]
    Stopped,
    /// Referenced shared socket ID does not exist on this shard.
    #[error("unknown shared socket id")]
    UnknownSharedSocket,
    /// Referenced peer has already been removed from this shard.
    #[error("peer removed")]
    PeerRemoved,
    /// Underlying `rtci` peer connection error.
    #[error(transparent)]
    Rtc(#[from] rtci::Error),
    /// Underlying operating system I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Convenience result alias for [`ShardError`].
pub type ShardResult<T> = std::result::Result<T, ShardError>;

type Error = ShardError;
type Result<T> = ShardResult<T>;

const WAKER_TOKEN: Token = Token(usize::MAX);
const MAX_WAITING_SENDS: usize = 64;
const RETIRED_SOCKET_LINGER: Duration = Duration::from_secs(2);

/// Identifier of a peer registered on a shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShardPeerId(pub usize);

/// Identifier of a shared UDP socket registered on a shard with [`UfragMux`] demultiplexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedSocketId(pub usize);

/// Configuration for a peer connection driven by a shard.
#[derive(Debug, Clone)]
pub struct ShardPeerConfig {
    /// Local IP addresses on which the shard binds host UDP sockets.
    pub addresses: Vec<IpAddr>,
    /// Optional local UDP port range for host sockets.
    pub port_range: Option<PortRange>,
    /// Enable Linux UDP GRO on host sockets when supported by the kernel.
    pub enable_gro: bool,
    /// Enable Linux UDP GSO on host sockets when supported by the kernel.
    pub enable_gso: bool,
}

impl ShardPeerConfig {
    /// Host sockets on the given local IP addresses, with GSO enabled and GRO disabled by default.
    #[must_use]
    pub fn on(addresses: Vec<IpAddr>) -> Self {
        Self {
            addresses,
            port_range: None,
            enable_gro: false,
            enable_gso: true,
        }
    }

    /// Restricts host UDP socket binds to `range`.
    #[must_use]
    pub fn with_port_range(mut self, range: PortRange) -> Self {
        self.port_range = Some(range);
        self
    }

    /// Enables or disables Linux UDP Generic Receive Offload (`UDP_GRO`).
    #[must_use]
    pub fn with_gro(mut self, enable: bool) -> Self {
        self.enable_gro = enable;
        self
    }

    /// Enables or disables Linux UDP Generic Segmentation Offload (`UDP_SEGMENT`).
    #[must_use]
    pub fn with_gso(mut self, enable: bool) -> Self {
        self.enable_gso = enable;
        self
    }
}

/// Callbacks invoked inline on the shard thread for a peer connection.
///
/// Every method receives a [`ShardContext`] giving direct, lock-free access to all peers on the
/// same shard (enabling zero-channel echo, bulk data-channel refill, inline pacing, and
/// same-shard SFU RTP forwarding).
pub trait ShardHandler: Send + 'static {
    /// Called for each [`RTCPeerConnectionEvent`] drained from the peer.
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        _event: RTCPeerConnectionEvent,
    ) {
    }

    /// Called for each inbound [`TaggedRTCMessage`] (RTP, RTCP, or DataChannel) drained from the
    /// peer.
    fn on_message(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        _message: TaggedRTCMessage,
    ) {
    }

    /// Called when a custom timer scheduled via [`ShardContext::schedule_tick`] fires.
    fn on_tick(&mut self, _ctx: &mut ShardContext<'_>, _id: ShardPeerId) {}

    /// Called just before the peer is removed from the shard.
    fn on_removed(&mut self, _id: ShardPeerId) {}
}

/// A no-op [`ShardHandler`].
pub struct NoopShardHandler;

impl ShardHandler for NoopShardHandler {}

/// A pre-bound UDP socket ready to be adopted by a peer added to a shard.
pub struct PreboundSocket {
    /// Non-blocking standard UDP socket.
    pub socket: std::net::UdpSocket,
    /// Bound local address.
    pub local: SocketAddr,
    /// Media section `mid` this socket serves.
    pub mid: String,
}

impl PreboundSocket {
    /// Binds a non-blocking host UDP socket on `ip` (optionally within `port_range`), enables
    /// ECN reception when supported, and returns both the [`PreboundSocket`] and the
    /// corresponding host [`RTCIceCandidateInit`] ready for `pc.add_local_candidate`.
    ///
    /// # Errors
    ///
    /// Fails if binding the socket or constructing the host candidate fails.
    pub fn bind(
        ip: IpAddr,
        port_range: Option<PortRange>,
        mid: &str,
        mline_index: Option<u16>,
    ) -> Result<(Self, RTCIceCandidateInit)> {
        let socket = bind_nonblocking_udp(ip, port_range).map_err(io_error)?;
        let local = socket.local_addr().map_err(io_error)?;
        let init = host_candidate(local, mid, mline_index)?;
        Ok((
            Self {
                socket,
                local,
                mid: mid.to_owned(),
            },
            init,
        ))
    }
}

/// Pool of single-threaded shard worker threads.
///
/// Dropping a `ShardPool` sends a stop command to every shard, wakes its reactor, and joins all
/// worker threads cleanly.
pub struct ShardPool {
    handles: Vec<ShardHandle>,
    threads: Vec<JoinHandle<()>>,
}

impl ShardPool {
    /// Starts `num_shards` worker threads (clamped to at least 1), each running a shard
    /// reactor loop.
    ///
    /// # Errors
    ///
    /// Fails if `mio::Poll`, `mio::Waker`, or an OS thread cannot be created.
    pub fn new(num_shards: usize) -> io::Result<Self> {
        Self::with_gro(num_shards, false)
    }

    /// Starts `num_shards` worker threads, sizing each shard's receive slab for Linux UDP GRO
    /// super-datagrams when `enable_gro` is `true`.
    ///
    /// # Errors
    ///
    /// Fails if `mio::Poll`, `mio::Waker`, or an OS thread cannot be created.
    pub fn with_gro(num_shards: usize, enable_gro: bool) -> io::Result<Self> {
        let count = num_shards.max(1);
        let mut handles = Vec::with_capacity(count);
        let mut threads = Vec::with_capacity(count);
        // Wait for each shard thread to finish `ShardInner::new` (allocating its
        // `RecvSlab`, `mio::Events`, and batch I/O buffers) before returning so
        // callers observe steady-state shard memory immediately after pool startup.
        let ready = Arc::new(std::sync::Barrier::new(count + 1));
        for index in 0..count {
            let poll = Poll::new()?;
            let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN)?);
            let (tx, rx) = mpsc::channel();
            let handle = ShardHandle {
                tx,
                waker: Arc::clone(&waker),
            };
            let ready_clone = Arc::clone(&ready);
            let thread = thread::Builder::new()
                .name(format!("rtci-shard-{index}"))
                .spawn(move || {
                    let mut shard = ShardInner::new(poll, rx, enable_gro);
                    ready_clone.wait();
                    shard.run();
                })?;
            handles.push(handle);
            threads.push(thread);
        }
        ready.wait();
        Ok(Self { handles, threads })
    }

    /// Number of shard worker threads in the pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    /// Always `false`: a pool has at least one shard.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Returns the handle for shard `index % self.len()`.
    #[must_use]
    pub fn shard(&self, index: usize) -> &ShardHandle {
        &self.handles[index % self.handles.len()]
    }
}

impl Drop for ShardPool {
    fn drop(&mut self) {
        for h in &self.handles {
            let _ = h.tx.send(ShardCmd::Stop);
            let _ = h.waker.wake();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Cloneable handle for sending commands to a single shard thread.
#[derive(Clone)]
pub struct ShardHandle {
    tx: Sender<ShardCmd>,
    waker: Arc<Waker>,
}

impl ShardHandle {
    /// Registers a pre-bound non-blocking UDP socket as a shared port on this shard,
    /// demultiplexing inbound datagrams across peers via ICE `ufrag` and learned peer addresses.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited or socket registration fails.
    pub fn add_shared_socket(
        &self,
        socket: std::net::UdpSocket,
        enable_gro: bool,
        enable_gso: bool,
    ) -> Result<(SharedSocketId, SocketAddr)> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ShardCmd::AddSharedSocket {
                socket,
                enable_gro,
                enable_gso,
                reply: reply_tx,
            })
            .map_err(|_| ShardError::Stopped)?;
        let _ = self.waker.wake();
        reply_rx.recv().map_err(|_| ShardError::Stopped)?
    }

    /// Binds a shared UDP socket on `local` (with `SO_REUSEADDR` and optional `SO_REUSEPORT` on
    /// Unix) and registers it on this shard for ICE-`ufrag` demultiplexing.
    ///
    /// # Errors
    ///
    /// Fails if binding or registering the socket fails, or if the shard thread has exited.
    pub fn bind_shared_socket(
        &self,
        local: SocketAddr,
        reuse_port: bool,
        enable_gro: bool,
        enable_gso: bool,
    ) -> Result<(SharedSocketId, SocketAddr)> {
        let socket = bind_shared_nonblocking_udp(local, reuse_port).map_err(io_error)?;
        self.add_shared_socket(socket, enable_gro, enable_gso)
    }

    /// Registers a peer connection attached to a previously added [`SharedSocketId`] without
    /// blocking the caller. If `ufrag` is `Some`, it is immediately registered in the shared
    /// socket's [`UfragMux`] before initial flushing.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn start_add_peer_on_shared_socket(
        &self,
        shared: SharedSocketId,
        ufrag: Option<String>,
        pc: RTCPeerConnection,
        config: ShardPeerConfig,
        gather: bool,
        handler: Box<dyn ShardHandler>,
    ) -> Result<mpsc::Receiver<Result<ShardPeerId>>> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ShardCmd::AddPeer {
                pc: Box::new(pc),
                config,
                prebound: Vec::new(),
                shared: Some((shared, ufrag)),
                gather,
                handler,
                reply: reply_tx,
            })
            .map_err(|_| ShardError::Stopped)?;
        let _ = self.waker.wake();
        Ok(reply_rx)
    }

    /// Registers a peer connection attached to a previously added [`SharedSocketId`] and returns
    /// its [`ShardPeerId`].
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited, `shared` does not exist, or initial gathering fails.
    pub fn add_peer_on_shared_socket(
        &self,
        shared: SharedSocketId,
        ufrag: Option<String>,
        pc: RTCPeerConnection,
        config: ShardPeerConfig,
        gather: bool,
        handler: Box<dyn ShardHandler>,
    ) -> Result<ShardPeerId> {
        let reply_rx =
            self.start_add_peer_on_shared_socket(shared, ufrag, pc, config, gather, handler)?;
        reply_rx.recv().map_err(|_| ShardError::Stopped)?
    }

    /// Registers an ICE local `ufrag` on `shared` to route incoming STUN Binding Requests (and
    /// subsequently learned remote addresses) to `peer`.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn register_ufrag(
        &self,
        shared: SharedSocketId,
        ufrag: impl Into<String>,
        peer: ShardPeerId,
    ) -> io::Result<()> {
        let ufrag = ufrag.into();
        self.post(move |ctx| {
            ctx.register_ufrag(shared, &ufrag, peer);
        })
    }

    /// Removes all `ufrag` and learned-address routes for `peer` on `shared`.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn unregister_ufrag(&self, shared: SharedSocketId, peer: ShardPeerId) -> io::Result<()> {
        self.post(move |ctx| {
            ctx.unregister_ufrag(shared, peer);
        })
    }

    /// Registers a new [`RTCPeerConnection`] on this shard and returns a receiver for its
    /// [`ShardPeerId`] without blocking the caller, so multiple shards can register peers in
    /// parallel.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn start_add_peer(
        &self,
        pc: RTCPeerConnection,
        config: ShardPeerConfig,
        prebound: Vec<PreboundSocket>,
        gather: bool,
        handler: Box<dyn ShardHandler>,
    ) -> Result<mpsc::Receiver<Result<ShardPeerId>>> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ShardCmd::AddPeer {
                pc: Box::new(pc),
                config,
                prebound,
                shared: None,
                gather,
                handler,
                reply: reply_tx,
            })
            .map_err(|_| ShardError::Stopped)?;
        let _ = self.waker.wake();
        Ok(reply_rx)
    }

    /// Registers a new [`RTCPeerConnection`] on this shard and returns its [`ShardPeerId`].
    ///
    /// If `gather` is `true`, the shard immediately gathers host UDP candidates for any transport
    /// section not already covered by `prebound`.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited or initial gathering fails.
    pub fn add_peer(
        &self,
        pc: RTCPeerConnection,
        config: ShardPeerConfig,
        prebound: Vec<PreboundSocket>,
        gather: bool,
        handler: Box<dyn ShardHandler>,
    ) -> Result<ShardPeerId> {
        let reply_rx = self.start_add_peer(pc, config, prebound, gather, handler)?;
        reply_rx.recv().map_err(|_| ShardError::Stopped)?
    }

    /// Runs `f` synchronously on the shard thread with full [`ShardContext`] access, flushes any
    /// dirty peers, and returns `f`'s result.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn call<R, F>(&self, id: ShardPeerId, f: F) -> io::Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&mut ShardContext<'_>, ShardPeerId) -> R + Send + 'static,
    {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let boxed: Box<dyn FnOnce(&mut ShardContext<'_>) + Send + 'static> = Box::new(move |ctx| {
            let res = f(ctx, id);
            let _ = reply_tx.send(res);
        });
        self.tx
            .send(ShardCmd::Run(boxed))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "shard stopped"))?;
        let _ = self.waker.wake();
        reply_rx
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "shard stopped"))
    }

    /// Posts a fire-and-forget closure to run on the shard thread (no reply channel or wait).
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn post<F>(&self, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut ShardContext<'_>) + Send + 'static,
    {
        self.tx
            .send(ShardCmd::Run(Box::new(f)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "shard stopped"))?;
        let _ = self.waker.wake();
        Ok(())
    }

    /// Removes `id` from this shard, deregistering and closing all of its sockets.
    ///
    /// # Errors
    ///
    /// Fails if the shard thread has exited.
    pub fn remove_peer(&self, id: ShardPeerId) -> io::Result<()> {
        self.tx
            .send(ShardCmd::RemovePeer(id))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "shard stopped"))?;
        let _ = self.waker.wake();
        Ok(())
    }
}

enum ShardCmd {
    AddSharedSocket {
        socket: std::net::UdpSocket,
        enable_gro: bool,
        enable_gso: bool,
        reply: mpsc::SyncSender<Result<(SharedSocketId, SocketAddr)>>,
    },
    AddPeer {
        pc: Box<RTCPeerConnection>,
        config: ShardPeerConfig,
        prebound: Vec<PreboundSocket>,
        shared: Option<(SharedSocketId, Option<String>)>,
        gather: bool,
        handler: Box<dyn ShardHandler>,
        reply: mpsc::SyncSender<Result<ShardPeerId>>,
    },
    Run(Box<dyn FnOnce(&mut ShardContext<'_>) + Send + 'static>),
    RemovePeer(ShardPeerId),
    Stop,
}

#[derive(Clone, Copy)]
enum TokenOwner {
    PeerSocket(ShardPeerId, usize),
    SharedSocket(SharedSocketId),
}

struct SharedSocket {
    sock: ShardSocket,
    mux: UfragMux<ShardPeerId>,
}

struct ShardSocket {
    socket: MioUdpSocket,
    token: Token,
    local: SocketAddr,
    mid: String,
    ipv6: bool,
    marker: TrafficClassMarker,
    dont_fragment: Option<bool>,
    dont_fragment_refused: bool,
    gso_enabled: bool,
    retired: bool,
    close_at: Option<Instant>,
    waiting: VecDeque<QueuedDatagram>,
    writable_interest: bool,
    recv_hint: SocketRecvHint,
}

struct PeerSlot {
    pc: Box<RTCPeerConnection>,
    config: ShardPeerConfig,
    sockets: Vec<ShardSocket>,
    shared_socket: Option<SharedSocketId>,
    handler: Option<Box<dyn ShardHandler>>,
    dirty: bool,
    timer_dirty: bool,
    next_timeout: Option<Instant>,
    timeout_gen: u64,
    next_tick: Option<Instant>,
    tick_gen: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TimerKind {
    Engine,
    Tick,
    SocketClose,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TimerEntry {
    at: Instant,
    kind: TimerKind,
    generation: u64,
    peer: ShardPeerId,
}

fn is_timer_live_in(peers: &[Option<PeerSlot>], entry: TimerEntry) -> bool {
    let Some(slot) = peers.get(entry.peer.0).and_then(|s| s.as_ref()) else {
        return false;
    };
    match entry.kind {
        TimerKind::Engine => {
            slot.timeout_gen == entry.generation && slot.next_timeout == Some(entry.at)
        }
        TimerKind::Tick => slot.tick_gen == entry.generation && slot.next_tick == Some(entry.at),
        TimerKind::SocketClose => slot
            .sockets
            .iter()
            .any(|s| s.close_at.is_some_and(|at| at <= entry.at)),
    }
}

struct ShardInner {
    poll: Poll,
    events: Events,
    rx: Receiver<ShardCmd>,
    peers: Vec<Option<PeerSlot>>,
    free_peers: Vec<usize>,
    shared_sockets: Vec<SharedSocket>,
    tokens: Vec<Option<TokenOwner>>,
    free_tokens: Vec<usize>,
    dirty: Vec<ShardPeerId>,
    timer_dirty: Vec<ShardPeerId>,
    timers: BinaryHeap<Reverse<TimerEntry>>,
    slab: RecvSlab,
    io_state: BatchIoState,
    send_buf: Vec<QueuedDatagram>,
    stop: bool,
}

/// Borrowed view of the shard passed to [`ShardHandler`] callbacks and [`ShardHandle::call`].
pub struct ShardContext<'a> {
    inner: &'a mut ShardInner,
    now: Instant,
}

impl<'a> ShardContext<'a> {
    /// Monotonic timestamp captured for the current reactor turn.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Borrows a peer connection on this shard by id.
    #[must_use]
    pub fn pc(&self, id: ShardPeerId) -> Option<&RTCPeerConnection> {
        self.inner
            .peers
            .get(id.0)
            .and_then(|s| s.as_ref())
            .map(|s| s.pc.as_ref())
    }

    /// Mutably borrows a peer connection on this shard by id and marks it dirty so outbound
    /// packets, events, and timeouts are flushed on this turn.
    pub fn pc_mut(&mut self, id: ShardPeerId) -> Option<&mut RTCPeerConnection> {
        self.inner.mark_dirty(id);
        self.inner
            .peers
            .get_mut(id.0)
            .and_then(|s| s.as_mut())
            .map(|s| s.pc.as_mut())
    }

    /// Marks `id` dirty so its queues and timeouts are flushed on this turn.
    pub fn mark_dirty(&mut self, id: ShardPeerId) {
        self.inner.mark_dirty(id);
    }

    /// Gathers host UDP sockets and candidates for every transport section of `id` that does not
    /// already have a serving socket.
    ///
    /// # Errors
    ///
    /// Fails if binding a host socket or adding local candidates fails.
    pub fn gather(&mut self, id: ShardPeerId) -> Result<()> {
        self.inner.gather_peer(id)
    }

    /// Schedules [`ShardHandler::on_tick`] for `id` to fire at `at` (replacing any earlier
    /// scheduled tick for `id`).
    pub fn schedule_tick(&mut self, id: ShardPeerId, at: Instant) {
        let generation = {
            let Some(slot) = self.inner.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
                return;
            };
            slot.tick_gen = slot.tick_gen.wrapping_add(1);
            slot.next_tick = Some(at);
            slot.tick_gen
        };
        self.inner.push_timer(TimerEntry {
            at,
            kind: TimerKind::Tick,
            generation,
            peer: id,
        });
    }

    /// Cancels any scheduled tick for `id`.
    pub fn clear_tick(&mut self, id: ShardPeerId) {
        if let Some(slot) = self.inner.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
            slot.tick_gen = slot.tick_gen.wrapping_add(1);
            slot.next_tick = None;
        }
    }

    /// Removes `id` from this shard immediately.
    pub fn remove_peer(&mut self, id: ShardPeerId) {
        self.inner.remove_peer(id);
    }

    /// Registers an ICE local `ufrag` on `shared` to route incoming packets to `peer`.
    pub fn register_ufrag(&mut self, shared: SharedSocketId, ufrag: &str, peer: ShardPeerId) {
        if let Some(entry) = self.inner.shared_sockets.get_mut(shared.0) {
            entry.mux.register(ufrag, peer);
        }
    }

    /// Removes all `ufrag` and learned-address routes for `peer` on `shared`.
    pub fn unregister_ufrag(&mut self, shared: SharedSocketId, peer: ShardPeerId) {
        if let Some(entry) = self.inner.shared_sockets.get_mut(shared.0) {
            entry.mux.unregister(&peer);
        }
    }

    /// Returns the bound local address of `shared`, if present.
    #[must_use]
    pub fn shared_socket_addr(&self, shared: SharedSocketId) -> Option<SocketAddr> {
        self.inner
            .shared_sockets
            .get(shared.0)
            .map(|s| s.sock.local)
    }
}

impl ShardInner {
    fn new(poll: Poll, rx: Receiver<ShardCmd>, enable_gro: bool) -> Self {
        Self {
            poll,
            events: Events::with_capacity(1024),
            rx,
            peers: Vec::new(),
            free_peers: Vec::new(),
            shared_sockets: Vec::new(),
            tokens: Vec::new(),
            free_tokens: Vec::new(),
            dirty: Vec::new(),
            timer_dirty: Vec::new(),
            timers: BinaryHeap::new(),
            slab: if enable_gro {
                RecvSlab::for_gro()
            } else {
                RecvSlab::standard()
            },
            io_state: BatchIoState::new(),
            send_buf: Vec::with_capacity(MAX_BATCH),
            stop: false,
        }
    }

    fn run(&mut self) {
        let mut events = std::mem::replace(&mut self.events, Events::with_capacity(0));
        let mut now = Instant::now();
        while !self.stop {
            let timeout = self.next_poll_timeout(now);
            if let Err(e) = self.poll.poll(&mut events, timeout) {
                if e.kind() == io::ErrorKind::Interrupted {
                    now = Instant::now();
                    continue;
                }
                log::warn!("shard poll error: {e}");
                now = Instant::now();
                continue;
            }
            now = Instant::now();
            let mut wake_commands = false;

            for event in events.iter() {
                if event.token() == WAKER_TOKEN {
                    wake_commands = true;
                    continue;
                }
                let Some(owner) = self.tokens.get(event.token().0).and_then(|e| *e) else {
                    continue;
                };
                match owner {
                    TokenOwner::PeerSocket(peer_id, sock_idx) => {
                        if event.is_readable() {
                            self.on_socket_readable(peer_id, sock_idx, now);
                        }
                        if event.is_writable() {
                            self.on_socket_writable(peer_id, sock_idx, now);
                        }
                    }
                    TokenOwner::SharedSocket(shared_id) => {
                        if event.is_readable() {
                            self.on_shared_socket_readable(shared_id, now);
                        }
                        if event.is_writable() {
                            self.on_shared_socket_writable(shared_id, now);
                        }
                    }
                }
            }

            if wake_commands {
                self.drain_commands(now);
            }

            self.fire_due_timers(now);
            self.flush_dirty(now);
        }
        self.events = events;
    }

    /// Small shards (≤ 8 peer slots) scan peer timers inline in O(peers), avoiding BinaryHeap
    /// stale-entry buildup and reallocations on high-rate ping-pong / media workloads.
    const INLINE_TIMER_PEER_LIMIT: usize = 8;

    #[inline]
    fn use_inline_timers(&self) -> bool {
        self.peers.len() <= Self::INLINE_TIMER_PEER_LIMIT
    }

    fn push_timer(&mut self, entry: TimerEntry) {
        if self.use_inline_timers() {
            return;
        }
        let max_entries = self.peers.len().saturating_mul(4).saturating_add(64);
        if self.timers.len() > max_entries {
            let peers = &self.peers;
            self.timers.retain(|Reverse(e)| is_timer_live_in(peers, *e));
        }
        self.timers.push(Reverse(entry));
    }

    fn rebuild_timer_heap(&mut self) {
        self.timers.clear();
        for (idx, slot) in self.peers.iter().enumerate() {
            let Some(slot) = slot.as_ref() else {
                continue;
            };
            let peer = ShardPeerId(idx);
            if let Some(at) = slot.next_timeout {
                self.timers.push(Reverse(TimerEntry {
                    at,
                    kind: TimerKind::Engine,
                    generation: slot.timeout_gen,
                    peer,
                }));
            }
            if let Some(at) = slot.next_tick {
                self.timers.push(Reverse(TimerEntry {
                    at,
                    kind: TimerKind::Tick,
                    generation: slot.tick_gen,
                    peer,
                }));
            }
            if let Some(at) = slot.sockets.iter().filter_map(|s| s.close_at).min() {
                self.timers.push(Reverse(TimerEntry {
                    at,
                    kind: TimerKind::SocketClose,
                    generation: 0,
                    peer,
                }));
            }
        }
    }

    fn next_poll_timeout(&mut self, now: Instant) -> Option<Duration> {
        if self.use_inline_timers() {
            let mut earliest: Option<Instant> = None;
            for slot in self.peers.iter().flatten() {
                if let Some(at) = slot.next_timeout {
                    earliest = Some(earliest.map_or(at, |cur| cur.min(at)));
                }
                if let Some(at) = slot.next_tick {
                    earliest = Some(earliest.map_or(at, |cur| cur.min(at)));
                }
                for s in &slot.sockets {
                    if let Some(at) = s.close_at {
                        earliest = Some(earliest.map_or(at, |cur| cur.min(at)));
                    }
                }
            }
            return earliest.map(|at| at.saturating_duration_since(now));
        }
        while let Some(&Reverse(top)) = self.timers.peek() {
            if !self.is_timer_live(top) {
                self.timers.pop();
                continue;
            }
            return Some(top.at.saturating_duration_since(now));
        }
        None
    }

    fn is_timer_live(&self, entry: TimerEntry) -> bool {
        is_timer_live_in(&self.peers, entry)
    }

    fn drain_commands(&mut self, now: Instant) {
        while let Ok(cmd) = self.rx.try_recv() {
            match cmd {
                ShardCmd::AddSharedSocket {
                    socket,
                    enable_gro,
                    enable_gso,
                    reply,
                } => {
                    let res = self.add_shared_socket(socket, enable_gro, enable_gso);
                    let _ = reply.send(res);
                }
                ShardCmd::AddPeer {
                    pc,
                    config,
                    prebound,
                    shared,
                    gather,
                    handler,
                    reply,
                } => {
                    let res = self.add_peer(pc, config, prebound, shared, gather, handler, now);
                    let _ = reply.send(res);
                }
                ShardCmd::Run(f) => {
                    let mut ctx = ShardContext { inner: self, now };
                    f(&mut ctx);
                }
                ShardCmd::RemovePeer(id) => self.remove_peer(id),
                ShardCmd::Stop => {
                    self.stop = true;
                    break;
                }
            }
        }
    }

    fn add_shared_socket(
        &mut self,
        std_sock: std::net::UdpSocket,
        enable_gro: bool,
        enable_gso: bool,
    ) -> Result<(SharedSocketId, SocketAddr)> {
        std_sock.set_nonblocking(true).map_err(io_error)?;
        let local = std_sock.local_addr().map_err(io_error)?;
        let sock_ref = SockRef::from(&std_sock);
        const UDP_BUF_BYTES: usize = 2 * 1024 * 1024;
        let _ = sock_ref.set_recv_buffer_size(UDP_BUF_BYTES);
        let _ = sock_ref.set_send_buffer_size(UDP_BUF_BYTES);
        let ecn_rx = enable_ecn_receive(sock_ref, local.is_ipv6()).is_ok();
        let gro_rx = if enable_gro {
            enable_udp_gro(SockRef::from(&std_sock)).is_ok()
        } else {
            false
        };

        let mut mio_sock = MioUdpSocket::from_std(std_sock);
        let tok_idx = if let Some(free) = self.free_tokens.pop() {
            free
        } else {
            let idx = self.tokens.len();
            self.tokens.push(None);
            idx
        };
        let token = Token(tok_idx);
        self.poll
            .registry()
            .register(&mut mio_sock, token, Interest::READABLE)
            .map_err(io_error)?;

        let shared_id = SharedSocketId(self.shared_sockets.len());
        self.tokens[tok_idx] = Some(TokenOwner::SharedSocket(shared_id));
        self.shared_sockets.push(SharedSocket {
            sock: ShardSocket {
                socket: mio_sock,
                token,
                local,
                mid: String::new(),
                ipv6: local.is_ipv6(),
                marker: TrafficClassMarker::default(),
                dont_fragment: None,
                dont_fragment_refused: false,
                gso_enabled: enable_gso,
                retired: false,
                close_at: None,
                waiting: VecDeque::new(),
                writable_interest: false,
                recv_hint: SocketRecvHint {
                    last_recv_count: 0,
                    consecutive_single_hits: 0,
                    burst_mode: false,
                    ecn_rx,
                    gro_rx,
                },
            },
            mux: UfragMux::new(),
        });
        Ok((shared_id, local))
    }

    #[allow(clippy::too_many_arguments)]
    fn add_peer(
        &mut self,
        pc: Box<RTCPeerConnection>,
        config: ShardPeerConfig,
        prebound: Vec<PreboundSocket>,
        shared: Option<(SharedSocketId, Option<String>)>,
        gather: bool,
        handler: Box<dyn ShardHandler>,
        now: Instant,
    ) -> Result<ShardPeerId> {
        let shared_id = match &shared {
            Some((sid, _)) => {
                if sid.0 >= self.shared_sockets.len() {
                    return Err(ShardError::UnknownSharedSocket);
                }
                Some(*sid)
            }
            None => None,
        };
        let was_inline = self.use_inline_timers();
        let idx = if let Some(free) = self.free_peers.pop() {
            free
        } else {
            let idx = self.peers.len();
            self.peers.push(None);
            idx
        };
        if was_inline && !self.use_inline_timers() {
            self.rebuild_timer_heap();
        }
        let id = ShardPeerId(idx);
        self.peers[idx] = Some(PeerSlot {
            pc,
            config,
            sockets: Vec::new(),
            shared_socket: shared_id,
            handler: Some(handler),
            dirty: false,
            timer_dirty: false,
            next_timeout: None,
            timeout_gen: 0,
            next_tick: None,
            tick_gen: 0,
        });

        if let Some((sid, Some(ufrag))) = shared {
            self.shared_sockets[sid.0].mux.register(&ufrag, id);
        }

        for pre in prebound {
            if let Err(e) = self.register_std_socket(id, pre.socket, pre.local, pre.mid) {
                self.remove_peer(id);
                return Err(e);
            }
        }
        if gather && let Err(e) = self.gather_peer(id) {
            self.remove_peer(id);
            return Err(e);
        }

        if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut())
            && slot.pc.poll_timeout().is_some_and(|at| at <= now)
        {
            let _ = slot.pc.handle_timeout(now);
        }

        self.mark_dirty(id);
        self.flush_dirty(now);
        Ok(id)
    }

    fn remove_peer(&mut self, id: ShardPeerId) {
        let Some(Some(mut slot)) = self.peers.get_mut(id.0).map(Option::take) else {
            return;
        };
        if let Some(sid) = slot.shared_socket
            && let Some(shared) = self.shared_sockets.get_mut(sid.0)
        {
            shared.mux.unregister(&id);
        }
        for mut sock in slot.sockets.drain(..) {
            let _ = self.poll.registry().deregister(&mut sock.socket);
            let tok_idx = sock.token.0;
            if tok_idx < self.tokens.len() {
                self.tokens[tok_idx] = None;
                self.free_tokens.push(tok_idx);
            }
        }
        if let Some(mut handler) = slot.handler.take() {
            handler.on_removed(id);
        }
        self.free_peers.push(id.0);
    }

    fn register_std_socket(
        &mut self,
        peer_id: ShardPeerId,
        std_sock: std::net::UdpSocket,
        local: SocketAddr,
        mid: String,
    ) -> Result<()> {
        let Some(slot) = self.peers.get_mut(peer_id.0).and_then(|s| s.as_mut()) else {
            return Err(ShardError::PeerRemoved);
        };
        let enable_gro = slot.config.enable_gro;
        let enable_gso = slot.config.enable_gso;

        let sock_ref = SockRef::from(&std_sock);
        // Raise UDP send/receive buffers (best-effort, capped by OS rmem_max/wmem_max) so
        // `sendmmsg` bursts at multi-Gbit/s rates do not overflow small default buffers; kernel
        // skbs are allocated lazily so idle sockets consume 0 extra RSS.
        const UDP_BUF_BYTES: usize = 2 * 1024 * 1024;
        let _ = sock_ref.set_recv_buffer_size(UDP_BUF_BYTES);
        let _ = sock_ref.set_send_buffer_size(UDP_BUF_BYTES);
        let ecn_rx = if slot.pc.ecn_enabled() {
            enable_ecn_receive(sock_ref, local.is_ipv6()).is_ok()
        } else {
            false
        };
        let gro_rx = if enable_gro {
            enable_udp_gro(SockRef::from(&std_sock)).is_ok()
        } else {
            false
        };

        let mut mio_sock = MioUdpSocket::from_std(std_sock);
        let tok_idx = if let Some(free) = self.free_tokens.pop() {
            free
        } else {
            let idx = self.tokens.len();
            self.tokens.push(None);
            idx
        };
        let token = Token(tok_idx);
        self.poll
            .registry()
            .register(&mut mio_sock, token, Interest::READABLE)
            .map_err(io_error)?;

        let sock_idx = slot.sockets.len();
        self.tokens[tok_idx] = Some(TokenOwner::PeerSocket(peer_id, sock_idx));
        if slot.sockets.capacity() == 0 {
            slot.sockets.reserve_exact(1);
        }
        slot.sockets.push(ShardSocket {
            socket: mio_sock,
            token,
            local,
            mid,
            ipv6: local.is_ipv6(),
            marker: TrafficClassMarker::default(),
            dont_fragment: None,
            dont_fragment_refused: false,
            gso_enabled: enable_gso,
            retired: false,
            close_at: None,
            waiting: VecDeque::new(),
            writable_interest: false,
            recv_hint: SocketRecvHint {
                last_recv_count: 0,
                consecutive_single_hits: 0,
                burst_mode: false,
                ecn_rx,
                gro_rx,
            },
        });
        Ok(())
    }

    fn gather_peer(&mut self, id: ShardPeerId) -> Result<()> {
        let sections: Vec<(String, u16)> = {
            let Some(slot) = self.peers.get(id.0).and_then(|s| s.as_ref()) else {
                return Ok(());
            };
            slot.pc.ice_transport_sections()
        };
        for (mid, index) in sections {
            let already_has = self
                .peers
                .get(id.0)
                .and_then(|s| s.as_ref())
                .is_some_and(|slot| slot.sockets.iter().any(|s| !s.retired && s.mid == mid));
            if already_has {
                continue;
            }
            self.gather_section(id, &mid, Some(index))?;
        }
        Ok(())
    }

    fn gather_section(&mut self, id: ShardPeerId, mid: &str, index: Option<u16>) -> Result<()> {
        if let Some(sid) = self
            .peers
            .get(id.0)
            .and_then(|s| s.as_ref())
            .and_then(|slot| slot.shared_socket)
        {
            let Some(local) = self.shared_sockets.get(sid.0).map(|s| s.sock.local) else {
                return Err(ShardError::UnknownSharedSocket);
            };
            let cand = host_candidate(local, mid, index)?;
            if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                slot.pc.add_local_candidate(cand)?;
                slot.pc.add_local_candidate(RTCIceCandidateInit {
                    candidate: String::new(),
                    sdp_mid: Some(mid.to_owned()),
                    sdp_mline_index: index,
                    ..Default::default()
                })?;
            }
            self.mark_dirty(id);
            return Ok(());
        }
        let (addresses, port_range) = {
            let Some(slot) = self.peers.get(id.0).and_then(|s| s.as_ref()) else {
                return Ok(());
            };
            (slot.config.addresses.clone(), slot.config.port_range)
        };
        let mut batch = Vec::with_capacity(addresses.len());
        let mut bind_err: Option<Error> = None;
        for ip in addresses {
            match bind_nonblocking_udp(ip, port_range).map_err(io_error) {
                Ok(std_sock) => {
                    let local = std_sock.local_addr().map_err(io_error)?;
                    self.register_std_socket(id, std_sock, local, mid.to_owned())?;
                    batch.push(host_candidate(local, mid, index)?);
                }
                Err(e) => {
                    bind_err = Some(e);
                    break;
                }
            }
        }
        if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
            slot.pc.add_local_candidates(batch)?;
            if let Some(e) = bind_err {
                return Err(e);
            }
            slot.pc.add_local_candidate(RTCIceCandidateInit {
                candidate: String::new(),
                sdp_mid: Some(mid.to_owned()),
                sdp_mline_index: index,
                ..Default::default()
            })?;
        }
        self.mark_dirty(id);
        Ok(())
    }

    fn mark_dirty(&mut self, id: ShardPeerId) {
        if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut())
            && !slot.dirty
        {
            slot.dirty = true;
            self.dirty.push(id);
        }
    }

    fn on_socket_readable(&mut self, peer_id: ShardPeerId, sock_idx: usize, now: Instant) {
        // Loop in batches of up to MAX_BATCH datagrams; flush after each batch so SACKs and RTT
        // replies leave promptly and RecvSlab slices are reclaimed in place with zero allocations.
        // On the first iteration, allow a single-shot `recvmsg` when the socket is at low rate so
        // replies leave before the follow-up `WouldBlock` poll.
        let mut drain_single_shot = false;
        loop {
            let Some(slot) = self.peers.get_mut(peer_id.0).and_then(|s| s.as_mut()) else {
                return;
            };
            let Some(sock) = slot.sockets.get_mut(sock_idx) else {
                return;
            };
            let local = sock.local;
            let pc = slot.pc.as_mut();
            let result = recv_batch_mio(
                &sock.socket,
                &mut self.slab,
                &mut self.io_state,
                &mut sock.recv_hint,
                MAX_BATCH,
                drain_single_shot,
                &mut |data, peer, ecn| {
                    let _ = pc.handle_read(TaggedBytesMut {
                        now,
                        transport: TransportContext {
                            local_addr: local,
                            peer_addr: peer,
                            ecn: ecn.and_then(EcnCodepoint::from_bits),
                            transport_protocol: TransportProtocol::UDP,
                        },
                        message: data,
                    });
                },
            );
            match result {
                Ok((0, _)) => break,
                Ok((_, drained)) => {
                    self.mark_dirty(peer_id);
                    // Flush events, messages, and outbound UDP writes immediately so replies and
                    // forwarded media hit the socket BEFORE `pc.poll_timeout()` / timer updates;
                    // timer refreshes run once at the end of the reactor turn in `flush_dirty`.
                    self.flush_dirty_io_only(now);
                    if drained {
                        break;
                    }
                    drain_single_shot = true;
                }
                Err(e) => {
                    log::debug!("shard recv error on {local}: {e}");
                    break;
                }
            }
        }
    }

    fn on_socket_writable(&mut self, peer_id: ShardPeerId, sock_idx: usize, now: Instant) {
        let Some(slot) = self.peers.get_mut(peer_id.0).and_then(|s| s.as_mut()) else {
            return;
        };
        let Some(sock) = slot.sockets.get_mut(sock_idx) else {
            return;
        };
        if sock.waiting.is_empty() {
            if sock.writable_interest {
                let _ = self.poll.registry().reregister(
                    &mut sock.socket,
                    sock.token,
                    Interest::READABLE,
                );
                sock.writable_interest = false;
            }
            return;
        }
        self.send_buf.clear();
        self.send_buf.extend(sock.waiting.drain(..));
        let stop = send_queued_on_socket(
            sock,
            slot.pc.as_mut(),
            &self.send_buf,
            &mut self.io_state,
            now,
        );
        match stop {
            SendBatchStop::Drained => {
                if sock.writable_interest {
                    let _ = self.poll.registry().reregister(
                        &mut sock.socket,
                        sock.token,
                        Interest::READABLE,
                    );
                    sock.writable_interest = false;
                }
            }
            SendBatchStop::WouldBlock(first_unsent) => {
                for d in self.send_buf.drain(first_unsent..) {
                    sock.waiting.push_back(d);
                }
            }
        }
        self.send_buf.clear();
        self.mark_dirty(peer_id);
    }

    fn on_shared_socket_readable(&mut self, shared_id: SharedSocketId, now: Instant) {
        let mut drain_single_shot = false;
        loop {
            let Some(shared) = self.shared_sockets.get_mut(shared_id.0) else {
                return;
            };
            let local = shared.sock.local;
            let peers = &mut self.peers;
            let dirty = &mut self.dirty;
            let result = recv_batch_mio(
                &shared.sock.socket,
                &mut self.slab,
                &mut self.io_state,
                &mut shared.sock.recv_hint,
                MAX_BATCH,
                drain_single_shot,
                &mut |data, peer_addr, ecn| {
                    let Some(peer_id) = shared.mux.route(peer_addr, &data) else {
                        return;
                    };
                    if let Some(slot) = peers.get_mut(peer_id.0).and_then(|s| s.as_mut()) {
                        let _ = slot.pc.handle_read(TaggedBytesMut {
                            now,
                            transport: TransportContext {
                                local_addr: local,
                                peer_addr,
                                ecn: ecn.and_then(EcnCodepoint::from_bits),
                                transport_protocol: TransportProtocol::UDP,
                            },
                            message: data,
                        });
                        if !slot.dirty {
                            slot.dirty = true;
                            dirty.push(peer_id);
                        }
                    }
                },
            );
            match result {
                Ok((0, _)) => break,
                Ok((_, drained)) => {
                    self.flush_dirty_io_only(now);
                    if drained {
                        break;
                    }
                    drain_single_shot = true;
                }
                Err(e) => {
                    log::debug!("shard shared recv error on {local}: {e}");
                    break;
                }
            }
        }
    }

    fn on_shared_socket_writable(&mut self, shared_id: SharedSocketId, now: Instant) {
        let Some(shared) = self.shared_sockets.get_mut(shared_id.0) else {
            return;
        };
        let sock = &mut shared.sock;
        if sock.waiting.is_empty() {
            if sock.writable_interest {
                let _ = self.poll.registry().reregister(
                    &mut sock.socket,
                    sock.token,
                    Interest::READABLE,
                );
                sock.writable_interest = false;
            }
            return;
        }
        self.send_buf.clear();
        self.send_buf.extend(sock.waiting.drain(..));
        let stop = send_queued_on_shared_socket(sock, &self.send_buf, &mut self.io_state, now);
        match stop {
            SendBatchStop::Drained => {
                if sock.writable_interest {
                    let _ = self.poll.registry().reregister(
                        &mut sock.socket,
                        sock.token,
                        Interest::READABLE,
                    );
                    sock.writable_interest = false;
                }
            }
            SendBatchStop::WouldBlock(first_unsent) => {
                for d in self.send_buf.drain(first_unsent..) {
                    sock.waiting.push_back(d);
                }
            }
        }
        self.send_buf.clear();
    }

    fn fire_due_timers(&mut self, now: Instant) {
        if self.use_inline_timers() {
            let mut idx = 0;
            while idx < self.peers.len() {
                let id = ShardPeerId(idx);
                let (engine_due, tick_due, close_due) = match self.peers[idx].as_ref() {
                    Some(slot) => (
                        slot.next_timeout.is_some_and(|at| at <= now),
                        slot.next_tick.is_some_and(|at| at <= now),
                        slot.sockets
                            .iter()
                            .any(|s| s.close_at.is_some_and(|at| at <= now)),
                    ),
                    None => (false, false, false),
                };
                if engine_due {
                    if let Some(slot) = self.peers.get_mut(idx).and_then(|s| s.as_mut()) {
                        slot.next_timeout = None;
                        let _ = slot.pc.handle_timeout(now);
                    }
                    self.mark_dirty(id);
                }
                if tick_due {
                    let handler =
                        self.peers
                            .get_mut(idx)
                            .and_then(|s| s.as_mut())
                            .and_then(|slot| {
                                slot.next_tick = None;
                                slot.handler.take()
                            });
                    if let Some(mut handler) = handler {
                        {
                            let mut ctx = ShardContext { inner: self, now };
                            handler.on_tick(&mut ctx, id);
                        }
                        if let Some(slot) = self.peers.get_mut(idx).and_then(|s| s.as_mut()) {
                            slot.handler = Some(handler);
                        }
                    }
                }
                if close_due {
                    self.close_due_sockets(id, now);
                }
                idx += 1;
            }
            return;
        }
        while let Some(&Reverse(top)) = self.timers.peek() {
            if top.at > now {
                break;
            }
            self.timers.pop();
            if !self.is_timer_live(top) {
                continue;
            }
            match top.kind {
                TimerKind::Engine => {
                    if let Some(slot) = self.peers.get_mut(top.peer.0).and_then(|s| s.as_mut()) {
                        slot.next_timeout = None;
                        let _ = slot.pc.handle_timeout(now);
                    }
                    self.mark_dirty(top.peer);
                }
                TimerKind::Tick => {
                    let handler = self
                        .peers
                        .get_mut(top.peer.0)
                        .and_then(|s| s.as_mut())
                        .and_then(|slot| {
                            slot.next_tick = None;
                            slot.handler.take()
                        });
                    if let Some(mut handler) = handler {
                        {
                            let mut ctx = ShardContext { inner: self, now };
                            handler.on_tick(&mut ctx, top.peer);
                        }
                        if let Some(slot) = self.peers.get_mut(top.peer.0).and_then(|s| s.as_mut())
                        {
                            slot.handler = Some(handler);
                        }
                    }
                }
                TimerKind::SocketClose => {
                    self.close_due_sockets(top.peer, now);
                }
            }
        }
    }

    fn close_due_sockets(&mut self, id: ShardPeerId, now: Instant) {
        let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
            return;
        };
        let mut idx = 0;
        while idx < slot.sockets.len() {
            if slot.sockets[idx].close_at.is_some_and(|at| at <= now) {
                let mut removed = slot.sockets.swap_remove(idx);
                let _ = self.poll.registry().deregister(&mut removed.socket);
                let tok_idx = removed.token.0;
                if tok_idx < self.tokens.len() {
                    self.tokens[tok_idx] = None;
                    self.free_tokens.push(tok_idx);
                }
                if idx < slot.sockets.len() {
                    let swapped_tok = slot.sockets[idx].token.0;
                    if swapped_tok < self.tokens.len() {
                        self.tokens[swapped_tok] = Some(TokenOwner::PeerSocket(id, idx));
                    }
                }
            } else {
                idx += 1;
            }
        }
    }

    fn mark_timer_dirty(&mut self, id: ShardPeerId) {
        if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut())
            && !slot.timer_dirty
        {
            slot.timer_dirty = true;
            self.timer_dirty.push(id);
        }
    }

    fn flush_dirty_io_only(&mut self, now: Instant) {
        while let Some(id) = self.dirty.pop() {
            let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
                continue;
            };
            slot.dirty = false;
            self.flush_peer_io(id, now);
            self.mark_timer_dirty(id);
        }
    }

    fn flush_dirty(&mut self, now: Instant) {
        self.flush_dirty_io_only(now);
        while let Some(id) = self.timer_dirty.pop() {
            let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
                continue;
            };
            slot.timer_dirty = false;
            self.refresh_peer_timeout(id, now);
            if !self.dirty.is_empty() {
                self.flush_dirty_io_only(now);
            }
        }
    }

    fn flush_peer_io(&mut self, id: ShardPeerId, now: Instant) {
        // 1. Drain connection events (handling internal gathering/socket lifecycle first).
        loop {
            let event = {
                let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
                    return;
                };
                slot.pc.poll_event()
            };
            let Some(event) = event else {
                break;
            };
            self.handle_internal_event(id, &event, now);
            let handler = self
                .peers
                .get_mut(id.0)
                .and_then(|s| s.as_mut())
                .and_then(|s| s.handler.take());
            if let Some(mut handler) = handler {
                {
                    let mut ctx = ShardContext { inner: self, now };
                    handler.on_connection_event(&mut ctx, id, event);
                }
                if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                    slot.handler = Some(handler);
                } else {
                    return;
                }
            }
        }

        // 2. Drain inbound application messages (RTP, RTCP, DataChannel) before flushing writes so
        //    handlers that echo or reply immediately (e.g., DataChannel ping-pong) let SCTP bundle
        //    SACK + outbound DATA into one datagram and one syscall.
        loop {
            let message = {
                let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
                    return;
                };
                slot.pc.poll_read()
            };
            let Some(message) = message else {
                break;
            };
            let handler = self
                .peers
                .get_mut(id.0)
                .and_then(|s| s.as_mut())
                .and_then(|s| s.handler.take());
            if let Some(mut handler) = handler {
                {
                    let mut ctx = ShardContext { inner: self, now };
                    handler.on_message(&mut ctx, id, message);
                }
                if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                    slot.handler = Some(handler);
                } else {
                    return;
                }
            }
        }

        // 3. Drain outbound UDP datagrams and transmit in batches (`sendmmsg` / optional GSO).
        self.flush_peer_writes(id, now);
    }

    fn refresh_peer_timeout(&mut self, id: ShardPeerId, now: Instant) {
        // 4. Drive an immediate zero-delay engine timeout (such as a newly armed DTLS first
        //    flight once ICE selects a pair) inline to avoid an extra epoll round-trip, and
        //    update the timer heap from a single `pc.poll_timeout()` call in the common case.
        let mut next = self
            .peers
            .get_mut(id.0)
            .and_then(|s| s.as_mut())
            .and_then(|slot| slot.pc.poll_timeout());
        if next.is_some_and(|at| at <= now) {
            if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                let _ = slot.pc.handle_timeout(now);
            }
            self.flush_peer_writes(id, now);
            next = self
                .peers
                .get_mut(id.0)
                .and_then(|s| s.as_mut())
                .and_then(|slot| slot.pc.poll_timeout());
        }

        // 5. Update the timer heap from `next`.
        let push = if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut())
            && next != slot.next_timeout
        {
            slot.timeout_gen = slot.timeout_gen.wrapping_add(1);
            slot.next_timeout = next;
            next.map(|at| (at, slot.timeout_gen))
        } else {
            None
        };
        if let Some((at, generation)) = push {
            self.push_timer(TimerEntry {
                at,
                kind: TimerKind::Engine,
                generation,
                peer: id,
            });
        }
    }

    fn flush_peer_writes(&mut self, id: ShardPeerId, now: Instant) {
        let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) else {
            return;
        };
        if slot.sockets.is_empty() {
            let Some(shared_id) = slot.shared_socket else {
                while slot.pc.poll_write().is_some() {}
                return;
            };
            let Some(shared) = self.shared_sockets.get_mut(shared_id.0) else {
                while slot.pc.poll_write().is_some() {}
                return;
            };
            let local = shared.sock.local;
            self.send_buf.clear();
            while let Some(d) = slot.pc.poll_write() {
                if d.transport.transport_protocol != TransportProtocol::UDP
                    || d.transport.local_addr != local
                {
                    continue;
                }
                let tc = slot.pc.traffic_class(&d);
                let df = slot.pc.dont_fragment(&d);
                self.send_buf.push(QueuedDatagram {
                    data: d.message,
                    destination: d.transport.peer_addr,
                    traffic_class: Some(tc),
                    dont_fragment: df,
                });
            }
            if !self.send_buf.is_empty() {
                let sock = &mut shared.sock;
                if !sock.waiting.is_empty() {
                    for d in self.send_buf.drain(..) {
                        if sock.waiting.len() < MAX_WAITING_SENDS {
                            sock.waiting.push_back(d);
                        } else if !is_stun(&d.data) {
                            slot.pc.on_send_discarded(d.data.len());
                        }
                    }
                } else {
                    let stop = send_queued_on_socket(
                        sock,
                        slot.pc.as_mut(),
                        &self.send_buf,
                        &mut self.io_state,
                        now,
                    );
                    if let SendBatchStop::WouldBlock(first_unsent) = stop {
                        for d in self.send_buf.drain(first_unsent..) {
                            if sock.waiting.len() < MAX_WAITING_SENDS {
                                sock.waiting.push_back(d);
                            } else if !is_stun(&d.data) {
                                slot.pc.on_send_discarded(d.data.len());
                            }
                        }
                        if !sock.writable_interest {
                            let _ = self.poll.registry().reregister(
                                &mut sock.socket,
                                sock.token,
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            sock.writable_interest = true;
                        }
                    }
                    self.send_buf.clear();
                }
            }
            return;
        }
        // Fast path: single host socket (99% of connections) — batch directly into `self.send_buf`
        // without per-socket grouping.
        if slot.sockets.len() == 1 {
            let local = slot.sockets[0].local;
            self.send_buf.clear();
            while let Some(d) = slot.pc.poll_write() {
                if d.transport.transport_protocol != TransportProtocol::UDP
                    || d.transport.local_addr != local
                {
                    continue;
                }
                let tc = slot.pc.traffic_class(&d);
                let df = slot.pc.dont_fragment(&d);
                self.send_buf.push(QueuedDatagram {
                    data: d.message,
                    destination: d.transport.peer_addr,
                    traffic_class: Some(tc),
                    dont_fragment: df,
                });
            }
            if !self.send_buf.is_empty() {
                let sock = &mut slot.sockets[0];
                if !sock.waiting.is_empty() {
                    for d in self.send_buf.drain(..) {
                        if sock.waiting.len() < MAX_WAITING_SENDS {
                            sock.waiting.push_back(d);
                        } else if !is_stun(&d.data) {
                            slot.pc.on_send_discarded(d.data.len());
                        }
                    }
                } else {
                    let stop = send_queued_on_socket(
                        sock,
                        slot.pc.as_mut(),
                        &self.send_buf,
                        &mut self.io_state,
                        now,
                    );
                    if let SendBatchStop::WouldBlock(first_unsent) = stop {
                        for d in self.send_buf.drain(first_unsent..) {
                            if sock.waiting.len() < MAX_WAITING_SENDS {
                                sock.waiting.push_back(d);
                            } else if !is_stun(&d.data) {
                                slot.pc.on_send_discarded(d.data.len());
                            }
                        }
                        if !sock.writable_interest {
                            let _ = self.poll.registry().reregister(
                                &mut sock.socket,
                                sock.token,
                                Interest::READABLE | Interest::WRITABLE,
                            );
                            sock.writable_interest = true;
                        }
                    }
                    self.send_buf.clear();
                }
            }
            return;
        }

        // Multi-socket path: dispatch datagrams grouped by consecutive socket index.
        let mut current_sock: Option<usize> = None;
        self.send_buf.clear();
        while let Some(d) = slot.pc.poll_write() {
            if d.transport.transport_protocol != TransportProtocol::UDP {
                continue;
            }
            let Some(sock_idx) = slot
                .sockets
                .iter()
                .position(|s| s.local == d.transport.local_addr)
            else {
                continue;
            };
            if current_sock.is_some_and(|cur| cur != sock_idx) && !self.send_buf.is_empty() {
                flush_multi_sock_buf(
                    &self.poll,
                    &mut slot.sockets[current_sock.unwrap()],
                    slot.pc.as_mut(),
                    &mut self.send_buf,
                    &mut self.io_state,
                    now,
                );
            }
            current_sock = Some(sock_idx);
            let tc = slot.pc.traffic_class(&d);
            let df = slot.pc.dont_fragment(&d);
            self.send_buf.push(QueuedDatagram {
                data: d.message,
                destination: d.transport.peer_addr,
                traffic_class: Some(tc),
                dont_fragment: df,
            });
        }
        if let Some(sock_idx) = current_sock
            && !self.send_buf.is_empty()
        {
            flush_multi_sock_buf(
                &self.poll,
                &mut slot.sockets[sock_idx],
                slot.pc.as_mut(),
                &mut self.send_buf,
                &mut self.io_state,
                now,
            );
        }
    }

    fn handle_internal_event(
        &mut self,
        id: ShardPeerId,
        event: &RTCPeerConnectionEvent,
        now: Instant,
    ) {
        match event {
            RTCPeerConnectionEvent::OnLocalCandidatesNeeded(e) => {
                if let Some(mid) = e.mids.first() {
                    if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                        for s in &mut slot.sockets {
                            if e.mids.contains(&s.mid) && !s.retired {
                                s.retired = true;
                            }
                        }
                    }
                    let _ = self.gather_section(id, mid, e.sdp_mline_index);
                }
            }
            RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(
                RTCIceGatheringState::Gathering,
            ) => {
                let _ = self.gather_peer(id);
            }
            RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                let close_at = now + RETIRED_SOCKET_LINGER;
                let mut scheduled = false;
                if let Some(slot) = self.peers.get_mut(id.0).and_then(|s| s.as_mut()) {
                    for s in &mut slot.sockets {
                        if s.retired && s.close_at.is_none() {
                            s.close_at = Some(close_at);
                            scheduled = true;
                        }
                    }
                }
                if scheduled {
                    self.push_timer(TimerEntry {
                        at: close_at,
                        kind: TimerKind::SocketClose,
                        generation: 0,
                        peer: id,
                    });
                }
            }
            _ => {}
        }
    }
}

fn flush_multi_sock_buf(
    poll: &Poll,
    sock: &mut ShardSocket,
    pc: &mut RTCPeerConnection,
    send_buf: &mut Vec<QueuedDatagram>,
    io_state: &mut BatchIoState,
    now: Instant,
) {
    if !sock.waiting.is_empty() {
        for d in send_buf.drain(..) {
            if sock.waiting.len() < MAX_WAITING_SENDS {
                sock.waiting.push_back(d);
            } else if !is_stun(&d.data) {
                pc.on_send_discarded(d.data.len());
            }
        }
        return;
    }
    let stop = send_queued_on_socket(sock, pc, send_buf, io_state, now);
    if let SendBatchStop::WouldBlock(first_unsent) = stop {
        for d in send_buf.drain(first_unsent..) {
            if sock.waiting.len() < MAX_WAITING_SENDS {
                sock.waiting.push_back(d);
            } else if !is_stun(&d.data) {
                pc.on_send_discarded(d.data.len());
            }
        }
        if !sock.writable_interest {
            let _ = poll.registry().reregister(
                &mut sock.socket,
                sock.token,
                Interest::READABLE | Interest::WRITABLE,
            );
            sock.writable_interest = true;
        }
    }
    send_buf.clear();
}

fn recv_batch_mio<F>(
    socket: &MioUdpSocket,
    slab: &mut RecvSlab,
    state: &mut BatchIoState,
    hint: &mut SocketRecvHint,
    max_batch: usize,
    drain_single_shot: bool,
    on_datagram: &mut F,
) -> io::Result<(usize, bool)>
where
    F: FnMut(bytes::BytesMut, SocketAddr, Option<u8>),
{
    #[cfg(unix)]
    {
        recv_batch_with_drained(
            SockRef::from(socket),
            slab,
            state,
            hint,
            max_batch,
            drain_single_shot,
            on_datagram,
        )
    }
    #[cfg(not(unix))]
    {
        // On Windows, `mio::net::UdpSocket` uses AFD polling which is only re-armed when
        // `MioUdpSocket::recv_from` itself observes `WouldBlock`. Bypassing `MioUdpSocket` via
        // `SockRef` leaves the socket permanently disarmed after its first readiness event.
        let _ = (state, hint, drain_single_shot);
        let limit = max_batch.clamp(1, MAX_BATCH.min(slab.batch_size()));
        let slot_size = slab.slot_size();
        let mut delivered = 0usize;
        let mut drained = false;
        while delivered < limit {
            slab.ensure_slots(1);
            let slot_buf = slab.slots_mut(1);
            match socket.recv_from(&mut slot_buf[..slot_size]) {
                Ok((len, from)) => {
                    let slot = slab.take_slot(len);
                    on_datagram(slot, from, None);
                    delivered += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    drained = true;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                    // Windows reports ICMP Port Unreachable as WSAECONNRESET on UDP sockets;
                    // keep draining until `WouldBlock` so AFD readiness is re-armed.
                    continue;
                }
                Err(e) => {
                    if delivered > 0 {
                        break;
                    }
                    return Err(e);
                }
            }
        }
        Ok((delivered, drained))
    }
}

#[allow(clippy::too_many_arguments)]
fn send_batch_mio<A, S, E>(
    socket: &MioUdpSocket,
    datagrams: &[QueuedDatagram],
    state: &mut BatchIoState,
    gso_enabled: &mut bool,
    sticky_tc: Option<u8>,
    ipv6: bool,
    #[cfg_attr(unix, allow(unused_mut))] mut apply_options: A,
    #[cfg_attr(unix, allow(unused_mut))] mut on_sent: S,
    #[cfg_attr(unix, allow(unused_mut))] mut on_error: E,
) -> SendBatchStop
where
    A: FnMut(Option<u8>, bool),
    S: FnMut(usize),
    E: FnMut(usize, io::Error),
{
    #[cfg(unix)]
    {
        send_batch_with_sticky_tc(
            SockRef::from(socket),
            datagrams,
            state,
            gso_enabled,
            sticky_tc,
            ipv6,
            apply_options,
            on_sent,
            on_error,
        )
    }
    #[cfg(not(unix))]
    {
        // Route sends through `MioUdpSocket::send_to` so Windows AFD re-arms WRITABLE on
        // `WouldBlock`.
        let _ = (state, gso_enabled, sticky_tc, ipv6);
        let mut last_opts: Option<(Option<u8>, bool)> = None;
        for (idx, d) in datagrams.iter().enumerate() {
            let opts = (d.traffic_class, d.dont_fragment);
            if last_opts != Some(opts) {
                apply_options(d.traffic_class, d.dont_fragment);
                last_opts = Some(opts);
            }
            match socket.send_to(&d.data, d.destination) {
                Ok(_) => on_sent(idx),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return SendBatchStop::WouldBlock(idx);
                }
                Err(e) => on_error(idx, e),
            }
        }
        SendBatchStop::Drained
    }
}

fn send_queued_on_socket(
    sock: &mut ShardSocket,
    pc: &mut RTCPeerConnection,
    datagrams: &[QueuedDatagram],
    io_state: &mut BatchIoState,
    now: Instant,
) -> SendBatchStop {
    let local = sock.local;
    let mut gso = sock.gso_enabled;
    // Split borrow: apply options via a local closure capturing marker/df state cleanly.
    let raw_socket = &sock.socket;
    let ipv6 = sock.ipv6;
    let mut df_state = sock.dont_fragment;
    let mut df_refused = sock.dont_fragment_refused;
    let sticky_tc = sock.marker.current();
    let marker = &mut sock.marker;

    let stop = send_batch_mio(
        raw_socket,
        datagrams,
        io_state,
        &mut gso,
        sticky_tc,
        ipv6,
        |tc, df| {
            if let Some(tc) = tc {
                marker.apply(SockRef::from(raw_socket), ipv6, tc);
            }
            if !df_refused && df_state != Some(df) {
                match set_dont_fragment(SockRef::from(raw_socket), ipv6, df) {
                    Ok(()) => df_state = Some(df),
                    Err(_) => df_refused = true,
                }
            }
        },
        |_idx| {},
        |idx, err| {
            let d = &datagrams[idx];
            if !is_stun(&d.data) {
                pc.on_send_discarded(d.data.len());
            }
            if refused_for_size(&err) {
                pc.handle_datagram_too_big(
                    now,
                    TransportContext {
                        local_addr: local,
                        peer_addr: d.destination,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    None,
                    Some(&d.data),
                );
            }
        },
    );

    sock.gso_enabled = gso;
    sock.dont_fragment = df_state;
    sock.dont_fragment_refused = df_refused;
    stop
}

fn send_queued_on_shared_socket(
    sock: &mut ShardSocket,
    datagrams: &[QueuedDatagram],
    io_state: &mut BatchIoState,
    _now: Instant,
) -> SendBatchStop {
    let mut gso = sock.gso_enabled;
    let raw_socket = &sock.socket;
    let ipv6 = sock.ipv6;
    let mut df_state = sock.dont_fragment;
    let mut df_refused = sock.dont_fragment_refused;
    let sticky_tc = sock.marker.current();
    let marker = &mut sock.marker;

    let stop = send_batch_mio(
        raw_socket,
        datagrams,
        io_state,
        &mut gso,
        sticky_tc,
        ipv6,
        |tc, df| {
            if let Some(tc) = tc {
                marker.apply(SockRef::from(raw_socket), ipv6, tc);
            }
            if !df_refused && df_state != Some(df) {
                match set_dont_fragment(SockRef::from(raw_socket), ipv6, df) {
                    Ok(()) => df_state = Some(df),
                    Err(_) => df_refused = true,
                }
            }
        },
        |_idx| {},
        |_idx, _err| {},
    );

    sock.gso_enabled = gso;
    sock.dont_fragment = df_state;
    sock.dont_fragment_refused = df_refused;
    stop
}

fn bind_shared_nonblocking_udp(
    local: SocketAddr,
    reuse_port: bool,
) -> io::Result<std::net::UdpSocket> {
    let domain = if local.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(all(unix, not(any(target_os = "solaris", target_os = "illumos")))))]
    let _ = reuse_port;
    sock.bind(&local.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

fn bind_nonblocking_udp(
    ip: IpAddr,
    port_range: Option<PortRange>,
) -> io::Result<std::net::UdpSocket> {
    let socket = match port_range {
        Some(range) => bind_udp_in_range(ip, range)?,
        None => std::net::UdpSocket::bind(SocketAddr::new(ip, 0))?,
    };
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn host_candidate(local: SocketAddr, mid: &str, index: Option<u16>) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local.ip().to_string(),
            port: local.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .map_err(rtci::Error::from)?;
    let mut init = RTCIceCandidate::from(&candidate).to_json()?;
    init.sdp_mid = Some(mid.to_owned());
    init.sdp_mline_index = index;
    Ok(init)
}

fn is_stun(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|b| *b <= 3)
}

fn refused_for_size(e: &io::Error) -> bool {
    #[cfg(unix)]
    let code = libc::EMSGSIZE;
    #[cfg(windows)]
    let code = 10040;
    #[cfg(not(any(unix, windows)))]
    let code = -1;
    e.raw_os_error() == Some(code)
}

fn io_error(e: io::Error) -> Error {
    ShardError::Io(e)
}
