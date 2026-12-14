//! Batched UDP I/O (`recvmmsg` / `sendmmsg`, optional UDP GRO / GSO on Linux) and a reusable
//! `BytesMut` receive slab (`RecvSlab`) for zero-allocation steady-state packet reception.

use bytes::BytesMut;
use socket2::SockRef;
use std::io;
use std::net::SocketAddr;

/// Default per-datagram slot size in bytes for standard (non-GRO) UDP sockets.
pub const DEFAULT_SLOT_SIZE: usize = 2048;

/// Default slot size in bytes when Linux UDP GRO is enabled (holds a coalesced super-datagram).
pub const GRO_SLOT_SIZE: usize = 65536;

/// Maximum number of datagrams batched in one `recvmmsg` / `sendmmsg` call.
pub const MAX_BATCH: usize = 64;

/// A reusable `BytesMut` slab that hands out owned, fixed-stride receive slots without a heap
/// allocation per packet.
///
/// Each received datagram is sliced out with [`BytesMut::split_to`] and truncated to its wire
/// length. When downstream consumers drop their slices before the next refill (the common case on
/// a synchronous reactor), [`BytesMut::reserve`] reclaims the existing backing buffer in place
/// with zero allocations; when a slice is retained (e.g., RTP NACK history), one slab allocation
/// amortizes across [`Self::batch_size`] datagrams.
#[derive(Debug)]
pub struct RecvSlab {
    buf: BytesMut,
    slot_size: usize,
    batch_size: usize,
    current_slots: usize,
    refill_at: usize,
    /// Number of bytes from the start of the current backing allocation that have been
    /// initialized at least once, so in-place `try_reclaim` skips redundant zeroing.
    initialized_cap: usize,
}

impl RecvSlab {
    /// Creates a new slab with up to `batch_size` slots of `slot_size` bytes each, starting
    /// compactly (`min(batch_size, 8)` slots for standard slabs, `min(batch_size, 2)` for GRO)
    /// and growing geometrically on bursts so idle shards retain minimal memory.
    #[must_use]
    pub fn new(slot_size: usize, batch_size: usize) -> Self {
        let slot_size = slot_size.max(1);
        let batch_size = batch_size.max(1);
        let initial_cap = if slot_size >= GRO_SLOT_SIZE { 2 } else { 8 };
        let current_slots = batch_size.min(initial_cap);
        let total = slot_size * current_slots;
        let mut buf = BytesMut::with_capacity(total);
        buf.resize(total, 0);
        let refill_at = (current_slots / 4).max(1);
        Self {
            buf,
            slot_size,
            batch_size,
            current_slots,
            refill_at,
            initialized_cap: total,
        }
    }

    /// Creates a slab sized for standard non-GRO UDP datagrams (`64 x 2048 B`).
    #[must_use]
    pub fn standard() -> Self {
        Self::new(DEFAULT_SLOT_SIZE, MAX_BATCH)
    }

    /// Creates a slab sized for Linux UDP GRO super-datagrams (`8 x 65536 B`).
    #[must_use]
    pub fn for_gro() -> Self {
        Self::new(GRO_SLOT_SIZE, 8)
    }

    /// Size of one receive slot in bytes.
    #[must_use]
    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    /// Maximum number of slots in a full slab.
    #[must_use]
    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    /// Number of initialized slots currently ready to receive into.
    #[must_use]
    pub fn ready_slots(&self) -> usize {
        self.buf.len() / self.slot_size
    }

    /// Ensures at least `refill_at` (or `min_slots`, whichever is larger, capped at `batch_size`)
    /// initialized slots are available, refilling the slab to `batch_size` slots only when the
    /// remaining slots drop below that threshold.
    pub fn ensure_slots(&mut self, min_slots: usize) -> usize {
        if min_slots > self.current_slots && self.current_slots < self.batch_size {
            self.current_slots = (self.current_slots * 2).max(min_slots).min(self.batch_size);
            self.refill_at = (self.current_slots / 4).max(1);
        }
        let floor = min_slots.max(self.refill_at).min(self.current_slots);
        if self.ready_slots() < floor {
            let target = self.current_slots * self.slot_size;
            let needed = target.saturating_sub(self.buf.len());
            if needed > 0 {
                // Reclaim the existing slab in place whenever all previously split slices have
                // been dropped (the common steady-state case), falling back to an exact
                // `target`-sized allocation rather than `BytesMut::reserve`'s capacity doubling.
                if self.buf.try_reclaim(needed) {
                    if self.initialized_cap >= target && self.buf.capacity() >= target {
                        // SAFETY: `try_reclaim` succeeded in place on the same backing
                        // allocation whose first `initialized_cap >= target` bytes were
                        // already initialized to `u8` values on initial allocation/growth,
                        // and `target <= self.buf.capacity()`.
                        unsafe {
                            self.buf.set_len(target);
                        }
                    } else {
                        self.buf.resize(target, 0);
                        self.initialized_cap = self.initialized_cap.max(target);
                    }
                } else if self.ready_slots() < min_slots {
                    // Downstream still pins previous slices (e.g. SFU NACK history): wait until
                    // the remaining ready slots are actually exhausted before allocating a fresh
                    // slab so we don't strand `refill_at` unused slots inside every pinned slab.
                    let mut fresh = BytesMut::with_capacity(target);
                    fresh.extend_from_slice(&self.buf);
                    fresh.resize(target, 0);
                    self.buf = fresh;
                    self.initialized_cap = target;
                }
            }
        }
        self.ready_slots()
    }

    /// Mutable view of the first `count` ready slots (`count * slot_size` bytes).
    pub fn slots_mut(&mut self, count: usize) -> &mut [u8] {
        &mut self.buf[..count * self.slot_size]
    }

    /// Splits off the front slot and truncates it to `len` received bytes.
    pub fn take_slot(&mut self, len: usize) -> BytesMut {
        let mut slot = self.buf.split_to(self.slot_size);
        slot.truncate(len.min(self.slot_size));
        slot
    }

    /// Copies a single datagram of `bytes` into an owned slab slice (fallback when a reader
    /// provides a slice rather than writing directly into a slot).
    pub fn copy_from_slice(&mut self, bytes: &[u8]) -> BytesMut {
        if bytes.len() <= self.slot_size {
            self.ensure_slots(1);
            self.buf[..bytes.len()].copy_from_slice(bytes);
            self.take_slot(bytes.len())
        } else {
            BytesMut::from(bytes)
        }
    }
}

/// One queued outbound datagram for [`send_batch`].
#[derive(Debug)]
pub struct QueuedDatagram {
    /// Datagram bytes to transmit.
    pub data: BytesMut,
    /// Destination socket address.
    pub destination: SocketAddr,
    /// Optional DSCP / ECN traffic-class byte to mark on the socket before sending.
    pub traffic_class: Option<u8>,
    /// Whether the IP Don't Fragment flag must be set for this datagram.
    pub dont_fragment: bool,
}

/// Outcome of a single datagram inside [`send_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendBatchStop {
    /// Every queued datagram was sent (or dropped on non-blocking error other than `WouldBlock`).
    Drained,
    /// The socket returned `WouldBlock`; the remaining unsent datagrams start at the returned
    /// index in the input slice.
    WouldBlock(usize),
}

/// Best-effort enable of Linux UDP Generic Receive Offload (`UDP_GRO`) on `socket`.
///
/// Returns `Ok(true)` when enabled, `Ok(false)` when unsupported by the platform or kernel.
pub fn enable_udp_gro(socket: SockRef<'_>) -> io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        // Linux UAPI `<linux/udp.h>`: `#define UDP_GRO 104`.
        const LINUX_UDP_GRO: libc::c_int = 104;
        let on: libc::c_int = 1;
        // SAFETY: `on` is a live `c_int` of `size_of::<c_int>()` bytes for `setsockopt`.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_UDP,
                LINUX_UDP_GRO,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(true)
        } else {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EOPNOTSUPP)
            ) {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
        Ok(false)
    }
}

/// Reusable pre-allocated syscall scratch buffers for [`recv_batch`] and [`send_batch`].
pub struct BatchIoState {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    recv_msgs: Vec<libc::mmsghdr>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    recv_iovs: Vec<libc::iovec>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    recv_names: Vec<libc::sockaddr_storage>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    recv_controls: Vec<[u64; 16]>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    send_msgs: Vec<libc::mmsghdr>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    send_iovs: Vec<libc::iovec>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    send_names: Vec<libc::sockaddr_storage>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gso_buf: BytesMut,
}

impl Default for BatchIoState {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchIoState {
    /// Creates reusable syscall scratch buffers sized for [`MAX_BATCH`] messages.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: all four libc structs are plain-old-data C structs where all-zero is valid.
            let zero_mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            // SAFETY: plain-old-data C struct.
            let zero_iov: libc::iovec = unsafe { std::mem::zeroed() };
            // SAFETY: plain-old-data C struct.
            let zero_name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            Self {
                recv_msgs: vec![zero_mmsg; MAX_BATCH],
                recv_iovs: vec![zero_iov; MAX_BATCH],
                recv_names: vec![zero_name; MAX_BATCH],
                recv_controls: vec![[0u64; 16]; MAX_BATCH],
                send_msgs: vec![zero_mmsg; MAX_BATCH],
                send_iovs: vec![zero_iov; MAX_BATCH],
                send_names: vec![zero_name; MAX_BATCH],
                gso_buf: BytesMut::new(),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self {}
        }
    }
}

/// Receives up to `max_batch` datagrams from a non-blocking UDP `socket` into `slab`, invoking
/// `on_datagram(data, peer, ecn)` for each datagram (splitting Linux UDP GRO super-datagrams
/// zero-copy into individual datagrams).
///
/// Returns the number of datagrams delivered to `on_datagram` (`0` on `WouldBlock`).
///
/// # Errors
///
/// Returns any non-`WouldBlock` socket receive error.
/// Per-socket receive hints so low-rate ping-pong sockets stay on single-shot `recvfrom`
/// without RTCP traffic on sibling sockets splitting media bursts.
#[allow(dead_code)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SocketRecvHint {
    pub(crate) last_recv_count: usize,
    pub(crate) consecutive_single_hits: u8,
    pub(crate) burst_mode: bool,
    pub(crate) ecn_rx: bool,
    pub(crate) gro_rx: bool,
}

/// Receives up to `max_batch` datagrams from `socket`, invoking `on_datagram` for each.
pub fn recv_batch<F>(
    socket: SockRef<'_>,
    slab: &mut RecvSlab,
    state: &mut BatchIoState,
    max_batch: usize,
    mut on_datagram: F,
) -> io::Result<usize>
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    let mut hint = SocketRecvHint {
        last_recv_count: 0,
        consecutive_single_hits: 0,
        burst_mode: true,
        ecn_rx: true,
        gro_rx: true,
    };
    let (delivered, _drained) = recv_batch_with_drained(
        socket,
        slab,
        state,
        &mut hint,
        max_batch,
        true,
        &mut on_datagram,
    )?;
    Ok(delivered)
}

/// Receives up to `max_batch` datagrams from `socket`, returning `(delivered, drained)` where
/// `drained` is `true` when the kernel reported no more queued datagrams (`WouldBlock` or a
/// short `recvmmsg` read). When `drain_single_shot` is `false` and the socket has not entered
/// burst mode, a single `recvfrom`/`recvmsg` is issued so latency-sensitive reactors transmit
/// replies before issuing the follow-up `WouldBlock` poll.
pub(crate) fn recv_batch_with_drained<F>(
    socket: SockRef<'_>,
    slab: &mut RecvSlab,
    state: &mut BatchIoState,
    hint: &mut SocketRecvHint,
    max_batch: usize,
    drain_single_shot: bool,
    on_datagram: &mut F,
) -> io::Result<(usize, bool)>
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    let limit = max_batch.clamp(1, MAX_BATCH.min(slab.batch_size()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        recv_batch_linux(
            socket,
            slab,
            state,
            hint,
            limit,
            drain_single_shot,
            on_datagram,
        )
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        let _ = (state, hint, drain_single_shot);
        let n = recv_batch_unix(socket, slab, limit, on_datagram)?;
        Ok((n, n < limit))
    }
    #[cfg(not(unix))]
    {
        let _ = (state, hint, drain_single_shot);
        let n = recv_batch_generic(socket, slab, limit, on_datagram)?;
        Ok((n, n < limit))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn deliver_linux_msg<F>(
    hdr: &libc::msghdr,
    name: &libc::sockaddr_storage,
    len: usize,
    slab: &mut RecvSlab,
    on_datagram: &mut F,
) -> usize
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    const LINUX_UDP_GRO: libc::c_int = 104;
    let mut slot = slab.take_slot(len);
    let Some(from) = sockaddr_to_std(name) else {
        return 0;
    };

    let mut ecn = None;
    let mut stride: usize = 0;
    // SAFETY: control messages were written into `hdr.msg_control` by `recvmsg`/`recvmmsg` and
    // are walked with the system `CMSG_*` macros; values are read unaligned.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            let header = &*cmsg;
            let data = libc::CMSG_DATA(cmsg);
            if header.cmsg_level == libc::IPPROTO_IP
                && (header.cmsg_type == libc::IP_TOS || header.cmsg_type == libc::IP_RECVTOS)
            {
                ecn = Some(std::ptr::read_unaligned(data) & 0b11);
            } else if header.cmsg_level == libc::IPPROTO_IPV6
                && header.cmsg_type == libc::IPV6_TCLASS
            {
                ecn = Some((std::ptr::read_unaligned(data.cast::<libc::c_int>()) as u8) & 0b11);
            } else if header.cmsg_level == libc::SOL_UDP && header.cmsg_type == LINUX_UDP_GRO {
                stride = usize::from(std::ptr::read_unaligned(data.cast::<u16>()));
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
    }

    if stride > 0 && stride < slot.len() {
        let mut delivered = 0;
        while !slot.is_empty() {
            let take = stride.min(slot.len());
            let chunk = slot.split_to(take);
            on_datagram(chunk, from, ecn);
            delivered += 1;
        }
        delivered
    } else {
        on_datagram(slot, from, ecn);
        1
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_batch_linux<F>(
    socket: SockRef<'_>,
    slab: &mut RecvSlab,
    state: &mut BatchIoState,
    hint: &mut SocketRecvHint,
    limit: usize,
    drain_single_shot: bool,
    on_datagram: &mut F,
) -> io::Result<(usize, bool)>
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    use std::os::fd::AsRawFd;

    let slot_size = slab.slot_size();
    let need_cmsg = hint.ecn_rx || hint.gro_rx;

    // Low-rate / ping-pong fast path on sockets that haven't seen bursts: use lightweight
    // `recvfrom` (when no ECN/GRO cmsg is needed) or single `recvmsg` so replies leave before
    // the follow-up `WouldBlock` poll, and the follow-up `WouldBlock` probe also uses `recvfrom`
    // without setting up 8+ `mmsghdr` structs.
    if !hint.burst_mode && hint.last_recv_count <= 1 {
        if !need_cmsg {
            let _ = slab.ensure_slots(1);
            let buf = slab.slots_mut(1);
            let mut namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `buf` and `state.recv_names[0]` are live for the duration of `recvfrom`.
            let n = unsafe {
                libc::recvfrom(
                    socket.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    slot_size,
                    libc::MSG_DONTWAIT,
                    (&mut state.recv_names[0] as *mut libc::sockaddr_storage).cast(),
                    &mut namelen,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    hint.last_recv_count = 0;
                    hint.consecutive_single_hits = 0;
                    return Ok((0, true));
                }
                return Err(err);
            }
            let len = (n as usize).min(slot_size);
            let slot = slab.take_slot(len);
            if let Some(from) = sockaddr_to_std(&state.recv_names[0]) {
                on_datagram(slot, from, None);
            }
            if !drain_single_shot {
                hint.last_recv_count = 1;
                hint.consecutive_single_hits = 1;
                return Ok((1, false));
            }
            hint.consecutive_single_hits = hint.consecutive_single_hits.saturating_add(1);
            if hint.consecutive_single_hits < 3 {
                // Fast turnaround in ping-pong (1 follow-up datagram arrived while flushing):
                // hand it to the engine immediately so the reply leaves without paying for
                // 8-slot `recvmmsg` setup. Real bursts (3+ queued datagrams) promote below.
                hint.last_recv_count = 1;
                return Ok((1, false));
            }
            // A second packet was waiting on the follow-up drain: fall through into `recvmmsg`
            // with 1 datagram already delivered so bursts promote immediately.
            let mut delivered = 1usize;
            let mut drained = false;
            let mut cap = 8usize.min(limit);
            while delivered < limit {
                let remaining = limit - delivered;
                let ready = slab
                    .ensure_slots(cap.min(remaining))
                    .min(cap)
                    .min(remaining);
                let buf = slab.slots_mut(ready);
                let base_ptr = buf.as_mut_ptr();
                for i in 0..ready {
                    // SAFETY: `i < ready` and `buf.len() == ready * slot_size`.
                    let slot_ptr = unsafe { base_ptr.add(i * slot_size) };
                    state.recv_iovs[i] = libc::iovec {
                        iov_base: slot_ptr.cast(),
                        iov_len: slot_size,
                    };
                    let hdr = &mut state.recv_msgs[i].msg_hdr;
                    hdr.msg_name = (&mut state.recv_names[i] as *mut libc::sockaddr_storage).cast();
                    hdr.msg_namelen =
                        std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    hdr.msg_iov = &mut state.recv_iovs[i];
                    hdr.msg_iovlen = 1;
                    hdr.msg_control = std::ptr::null_mut();
                    hdr.msg_controllen = 0;
                    hdr.msg_flags = 0;
                    state.recv_msgs[i].msg_len = 0;
                }
                // SAFETY: every `mmsghdr` in `state.recv_msgs[..ready]` points into live slots.
                let n = unsafe {
                    libc::recvmmsg(
                        socket.as_raw_fd(),
                        state.recv_msgs.as_mut_ptr(),
                        ready as libc::c_uint,
                        libc::MSG_DONTWAIT,
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        drained = true;
                        break;
                    }
                    break;
                }
                let count = n as usize;
                for i in 0..count {
                    let len = (state.recv_msgs[i].msg_len as usize).min(slot_size);
                    let slot = slab.take_slot(len);
                    if let Some(from) = sockaddr_to_std(&state.recv_names[i]) {
                        on_datagram(slot, from, None);
                        delivered += 1;
                    }
                }
                if count < ready {
                    drained = true;
                    break;
                }
                cap = (cap * 2).min(limit);
            }
            hint.last_recv_count = delivered;
            if delivered >= 4 {
                hint.burst_mode = true;
            }
            return Ok((delivered, drained));
        } else if !drain_single_shot {
            let _ = slab.ensure_slots(1);
            let buf = slab.slots_mut(1);
            state.recv_iovs[0] = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: slot_size,
            };
            let hdr = &mut state.recv_msgs[0].msg_hdr;
            hdr.msg_name = (&mut state.recv_names[0] as *mut libc::sockaddr_storage).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = &mut state.recv_iovs[0];
            hdr.msg_iovlen = 1;
            hdr.msg_control = state.recv_controls[0].as_mut_ptr().cast();
            hdr.msg_controllen = std::mem::size_of_val(&state.recv_controls[0]);
            hdr.msg_flags = 0;

            // SAFETY: `hdr` points into live `slab` and `state` buffers for the duration of `recvmsg`.
            let n = unsafe { libc::recvmsg(socket.as_raw_fd(), hdr, libc::MSG_DONTWAIT) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    hint.last_recv_count = 0;
                    return Ok((0, true));
                }
                return Err(err);
            }
            let len = (n as usize).min(slot_size);
            let delivered = deliver_linux_msg(
                &state.recv_msgs[0].msg_hdr,
                &state.recv_names[0],
                len,
                slab,
                on_datagram,
            );
            hint.last_recv_count = delivered;
            if delivered >= 4 {
                hint.burst_mode = true;
            }
            return Ok((delivered, false));
        }
    }

    let mut delivered = 0usize;
    let mut drained = false;
    let mut cap = if hint.gro_rx {
        limit.min(4)
    } else {
        (hint.last_recv_count.saturating_mul(2)).clamp(8, limit)
    };
    while delivered < limit {
        let remaining = limit - delivered;
        let ready = slab
            .ensure_slots(cap.min(remaining))
            .min(cap)
            .min(remaining);
        let buf = slab.slots_mut(ready);
        let base_ptr = buf.as_mut_ptr();

        for i in 0..ready {
            // SAFETY: `i < ready` and `buf.len() == ready * slot_size`, so each slot offset lies
            // within the single live `buf` allocation and does not overlap any other slot.
            let slot_ptr = unsafe { base_ptr.add(i * slot_size) };
            state.recv_iovs[i] = libc::iovec {
                iov_base: slot_ptr.cast(),
                iov_len: slot_size,
            };
            let hdr = &mut state.recv_msgs[i].msg_hdr;
            hdr.msg_name = (&mut state.recv_names[i] as *mut libc::sockaddr_storage).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = &mut state.recv_iovs[i];
            hdr.msg_iovlen = 1;
            if need_cmsg {
                hdr.msg_control = state.recv_controls[i].as_mut_ptr().cast();
                hdr.msg_controllen = std::mem::size_of_val(&state.recv_controls[i]);
            } else {
                hdr.msg_control = std::ptr::null_mut();
                hdr.msg_controllen = 0;
            }
            hdr.msg_flags = 0;
            state.recv_msgs[i].msg_len = 0;
        }

        // SAFETY: every `mmsghdr` in `state.recv_msgs[..ready]` points into live, disjoint slots of
        // `slab` and live `state` arrays for the duration of `recvmmsg`.
        let n = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                state.recv_msgs.as_mut_ptr(),
                ready as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                if delivered == 0 {
                    hint.last_recv_count = 0;
                }
                drained = true;
                break;
            }
            if delivered > 0 {
                break;
            }
            return Err(err);
        }

        let count = n as usize;
        for i in 0..count {
            let len = (state.recv_msgs[i].msg_len as usize).min(slot_size);
            if need_cmsg {
                delivered += deliver_linux_msg(
                    &state.recv_msgs[i].msg_hdr,
                    &state.recv_names[i],
                    len,
                    slab,
                    on_datagram,
                );
            } else {
                let slot = slab.take_slot(len);
                if let Some(from) = sockaddr_to_std(&state.recv_names[i]) {
                    on_datagram(slot, from, None);
                    delivered += 1;
                }
            }
        }
        hint.last_recv_count = delivered;
        if delivered >= 4 {
            hint.burst_mode = true;
        }
        if count < ready {
            drained = true;
            break;
        }
        cap = (cap * 2).min(limit);
    }
    Ok((delivered, drained))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn recv_batch_unix<F>(
    socket: SockRef<'_>,
    slab: &mut RecvSlab,
    limit: usize,
    on_datagram: &mut F,
) -> io::Result<usize>
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    let mut delivered = 0usize;
    let slot_size = slab.slot_size();
    for _ in 0..limit {
        slab.ensure_slots(1);
        let slot_buf = slab.slots_mut(1);
        match crate::runtime::recv_from_with_ecn(
            SockRef::from(&*socket),
            &mut slot_buf[..slot_size],
        ) {
            Ok((len, from, ecn)) => {
                let slot = slab.take_slot(len);
                on_datagram(slot, from, ecn);
                delivered += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => {
                if delivered > 0 {
                    break;
                }
                return Err(e);
            }
        }
    }
    Ok(delivered)
}

#[cfg(not(unix))]
fn recv_batch_generic<F>(
    socket: SockRef<'_>,
    slab: &mut RecvSlab,
    limit: usize,
    on_datagram: &mut F,
) -> io::Result<usize>
where
    F: FnMut(BytesMut, SocketAddr, Option<u8>),
{
    use std::mem::MaybeUninit;
    let mut delivered = 0usize;
    let slot_size = slab.slot_size();
    for _ in 0..limit {
        slab.ensure_slots(1);
        let slot_buf = slab.slots_mut(1);
        // SAFETY: `MaybeUninit<u8>` has identical size and alignment to `u8`, and `slot_buf` is
        // already initialized so socket2 may write into it without reading uninitialized memory.
        let uninit = unsafe {
            std::slice::from_raw_parts_mut(
                slot_buf.as_mut_ptr().cast::<MaybeUninit<u8>>(),
                slot_size,
            )
        };
        match socket.recv_from(uninit) {
            Ok((len, addr)) => {
                if let Some(from) = addr.as_socket() {
                    let slot = slab.take_slot(len);
                    on_datagram(slot, from, None);
                    delivered += 1;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => {
                if delivered > 0 {
                    break;
                }
                return Err(e);
            }
        }
    }
    Ok(delivered)
}

/// Sends a slice of queued datagrams over a non-blocking UDP `socket`, batching runs with
/// identical `(traffic_class, dont_fragment)` via `sendmmsg` (and optional UDP GSO) on Linux.
///
/// Callbacks:
/// - `apply_options(tc, df)`: invoked only when `(traffic_class, dont_fragment)` changes between
///   consecutive runs.
/// - `on_sent(idx)`: invoked for each datagram accepted by the OS.
/// - `on_error(idx, err)`: invoked for each non-`WouldBlock` send error (e.g., `EMSGSIZE`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_batch_with_sticky_tc<A, S, E>(
    socket: SockRef<'_>,
    datagrams: &[QueuedDatagram],
    state: &mut BatchIoState,
    gso_enabled: &mut bool,
    sticky_tc: Option<u8>,
    ipv6: bool,
    mut apply_options: A,
    mut on_sent: S,
    mut on_error: E,
) -> SendBatchStop
where
    A: FnMut(Option<u8>, bool),
    S: FnMut(usize),
    E: FnMut(usize, io::Error),
{
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        send_batch_linux(
            socket,
            datagrams,
            state,
            gso_enabled,
            sticky_tc,
            ipv6,
            &mut apply_options,
            &mut on_sent,
            &mut on_error,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (state, gso_enabled, sticky_tc, ipv6);
        send_batch_generic(
            socket,
            datagrams,
            &mut apply_options,
            &mut on_sent,
            &mut on_error,
        )
    }
}

/// Sends a slice of queued datagrams over a non-blocking UDP `socket`, batching runs with
/// identical `(traffic_class, dont_fragment)` via `sendmmsg` (and optional UDP GSO) on Linux.
pub fn send_batch<A, S, E>(
    socket: SockRef<'_>,
    datagrams: &[QueuedDatagram],
    state: &mut BatchIoState,
    gso_enabled: &mut bool,
    apply_options: A,
    on_sent: S,
    on_error: E,
) -> SendBatchStop
where
    A: FnMut(Option<u8>, bool),
    S: FnMut(usize),
    E: FnMut(usize, io::Error),
{
    send_batch_with_sticky_tc(
        socket,
        datagrams,
        state,
        gso_enabled,
        None,
        false,
        apply_options,
        on_sent,
        on_error,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(clippy::too_many_arguments)]
fn send_batch_linux<A, S, E>(
    socket: SockRef<'_>,
    datagrams: &[QueuedDatagram],
    state: &mut BatchIoState,
    gso_enabled: &mut bool,
    sticky_tc: Option<u8>,
    ipv6: bool,
    apply_options: &mut A,
    on_sent: &mut S,
    on_error: &mut E,
) -> SendBatchStop
where
    A: FnMut(Option<u8>, bool),
    S: FnMut(usize),
    E: FnMut(usize, io::Error),
{
    use std::os::fd::AsRawFd;

    let mut i = 0;
    while i < datagrams.len() {
        let tc = datagrams[i].traffic_class;
        let df = datagrams[i].dont_fragment;

        // Extend run while socket options match.
        let mut run_end = i + 1;
        while run_end < datagrams.len()
            && datagrams[run_end].traffic_class == tc
            && datagrams[run_end].dont_fragment == df
        {
            run_end += 1;
        }

        // Single-datagram DSCP exception (e.g., an RTCP packet with DSCP 0 on a socket sticky
        // to Video RTP AF41): send via `sendmsg` with an `IP_TOS`/`IPV6_TCLASS` cmsg in one
        // syscall without flipping the socket's sticky `IP_TOS` option back and forth.
        if run_end - i == 1
            && let (Some(want_tc), Some(cur_tc)) = (tc, sticky_tc)
            && want_tc != cur_tc
        {
            apply_options(None, df);
            let d = &datagrams[i];
            match send_with_tos_cmsg_linux(
                socket.as_raw_fd(),
                &d.data,
                d.destination,
                want_tc,
                ipv6,
            ) {
                Ok(()) => {
                    on_sent(i);
                    i = run_end;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return SendBatchStop::WouldBlock(i);
                }
                Err(_) => {
                    // Fall back to setsockopt + sendto below if kernel rejects TOS cmsg.
                }
            }
        }

        apply_options(tc, df);

        let mut cursor = i;
        while cursor < run_end {
            // Best-effort UDP GSO when consecutive datagrams share destination and segment size.
            if *gso_enabled && run_end - cursor >= 2 {
                let seg_size = datagrams[cursor].data.len();
                let dst = datagrams[cursor].destination;
                if seg_size > 0 && seg_size <= u16::MAX as usize {
                    let mut gso_end = cursor + 1;
                    let mut total_bytes = seg_size;
                    while gso_end < run_end
                        && gso_end - cursor < MAX_BATCH
                        && datagrams[gso_end].destination == dst
                    {
                        let len = datagrams[gso_end].data.len();
                        if len == 0 || len > seg_size || total_bytes + len > 65507 {
                            break;
                        }
                        total_bytes += len;
                        gso_end += 1;
                        if len < seg_size {
                            // Only the final segment in a GSO train may be shorter than `seg_size`.
                            break;
                        }
                    }
                    if gso_end - cursor >= 2 {
                        state.gso_buf.clear();
                        state.gso_buf.reserve(total_bytes);
                        for d in &datagrams[cursor..gso_end] {
                            state.gso_buf.extend_from_slice(&d.data);
                        }
                        match send_gso_linux(
                            socket.as_raw_fd(),
                            &state.gso_buf,
                            dst,
                            seg_size as u16,
                        ) {
                            Ok(()) => {
                                for idx in cursor..gso_end {
                                    on_sent(idx);
                                }
                                cursor = gso_end;
                                continue;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                return SendBatchStop::WouldBlock(cursor);
                            }
                            Err(e)
                                if matches!(
                                    e.raw_os_error(),
                                    Some(libc::EINVAL | libc::EIO | libc::EOPNOTSUPP)
                                ) =>
                            {
                                // Kernel/interface does not support UDP_SEGMENT; disable GSO and
                                // fall through to `sendmmsg`.
                                *gso_enabled = false;
                            }
                            Err(_) => {
                                // Fall through to per-datagram `sendmmsg` so errors (e.g.
                                // `EMSGSIZE`) are attributed to the exact datagram.
                            }
                        }
                    }
                }
            }

            let count = (run_end - cursor).min(MAX_BATCH);
            if count == 1 {
                let d = &datagrams[cursor];
                let namelen = write_sockaddr(&mut state.send_names[0], d.destination);
                // SAFETY: `d.data` and `state.send_names[0]` are valid for the duration of `sendto`.
                let rc = unsafe {
                    libc::sendto(
                        socket.as_raw_fd(),
                        d.data.as_ptr().cast(),
                        d.data.len(),
                        libc::MSG_DONTWAIT,
                        (&state.send_names[0] as *const libc::sockaddr_storage).cast(),
                        namelen,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        return SendBatchStop::WouldBlock(cursor);
                    }
                    on_error(cursor, err);
                } else {
                    on_sent(cursor);
                }
                cursor += 1;
                continue;
            }
            for j in 0..count {
                let d = &datagrams[cursor + j];
                let namelen = write_sockaddr(&mut state.send_names[j], d.destination);
                state.send_iovs[j] = libc::iovec {
                    iov_base: d.data.as_ptr().cast_mut().cast(),
                    iov_len: d.data.len(),
                };
                let hdr = &mut state.send_msgs[j].msg_hdr;
                hdr.msg_name = (&mut state.send_names[j] as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = namelen;
                hdr.msg_iov = &mut state.send_iovs[j];
                hdr.msg_iovlen = 1;
                hdr.msg_control = std::ptr::null_mut();
                hdr.msg_controllen = 0;
                hdr.msg_flags = 0;
                state.send_msgs[j].msg_len = 0;
            }

            // SAFETY: every `mmsghdr` in `state.send_msgs[..count]` points to live slices inside
            // `datagrams` and `state` for the duration of `sendmmsg`.
            let n = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    state.send_msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return SendBatchStop::WouldBlock(cursor);
                }
                on_error(cursor, err);
                cursor += 1;
                continue;
            }
            let sent = n as usize;
            for idx in cursor..cursor + sent {
                on_sent(idx);
            }
            cursor += sent;
            if sent == 0 {
                return SendBatchStop::WouldBlock(cursor);
            }
        }
        i = run_end;
    }
    SendBatchStop::Drained
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_gso_linux(
    fd: std::os::fd::RawFd,
    payload: &[u8],
    destination: SocketAddr,
    segment_size: u16,
) -> io::Result<()> {
    // Linux UAPI `<linux/udp.h>`: `#define UDP_SEGMENT 103`.
    const LINUX_UDP_SEGMENT: libc::c_int = 103;

    // SAFETY: plain-old-data C struct.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let namelen = write_sockaddr(&mut name, destination);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0u64; 8];
    // SAFETY: plain-old-data C struct.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = namelen;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` is a pure size macro for a `u16` payload.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: `control` is 64 bytes, larger than `CMSG_SPACE(2)`, aligned for `cmsghdr`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = LINUX_UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
    }

    // SAFETY: every pointer in `msg` points to live stack/slice memory for the duration of
    // `sendmsg`.
    let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_with_tos_cmsg_linux(
    fd: std::os::fd::RawFd,
    payload: &[u8],
    destination: SocketAddr,
    tos: u8,
    ipv6: bool,
) -> io::Result<()> {
    // SAFETY: plain-old-data C struct.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let namelen = write_sockaddr(&mut name, destination);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0u64; 8];
    // SAFETY: plain-old-data C struct.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = namelen;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` is a pure size macro for a `c_int` payload.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: `control` is 64 bytes, larger than `CMSG_SPACE(sizeof(c_int))`, aligned for `cmsghdr`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if ipv6 {
            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
            (*cmsg).cmsg_type = libc::IPV6_TCLASS;
        } else {
            (*cmsg).cmsg_level = libc::IPPROTO_IP;
            (*cmsg).cmsg_type = libc::IP_TOS;
        }
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(
            libc::CMSG_DATA(cmsg).cast::<libc::c_int>(),
            libc::c_int::from(tos),
        );
    }

    // SAFETY: every pointer in `msg` points to live stack/slice memory for the duration of
    // `sendmsg`.
    let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send_batch_generic<A, S, E>(
    socket: SockRef<'_>,
    datagrams: &[QueuedDatagram],
    apply_options: &mut A,
    on_sent: &mut S,
    on_error: &mut E,
) -> SendBatchStop
where
    A: FnMut(Option<u8>, bool),
    S: FnMut(usize),
    E: FnMut(usize, io::Error),
{
    let mut last_opts: Option<(Option<u8>, bool)> = None;
    for (idx, d) in datagrams.iter().enumerate() {
        let opts = (d.traffic_class, d.dont_fragment);
        if last_opts != Some(opts) {
            apply_options(d.traffic_class, d.dont_fragment);
            last_opts = Some(opts);
        }
        let addr = socket2::SockAddr::from(d.destination);
        match socket.send_to(&d.data, &addr) {
            Ok(_) => on_sent(idx),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return SendBatchStop::WouldBlock(idx);
            }
            Err(e) => on_error(idx, e),
        }
    }
    SendBatchStop::Drained
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn write_sockaddr(storage: &mut libc::sockaddr_storage, addr: SocketAddr) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `sockaddr_storage` is large enough and suitably aligned for `sockaddr_in`.
            let sin = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            sin.sin_zero = [0; 8];
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            // SAFETY: `sockaddr_storage` is large enough and suitably aligned for `sockaddr_in6`.
            let sin6 = unsafe {
                &mut *(storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr_to_std(name: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    match libc::c_int::from(name.ss_family) {
        libc::AF_INET => {
            // SAFETY: `ss_family == AF_INET` confirms the storage holds a `sockaddr_in`.
            let v4 =
                unsafe { &*(name as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::new(
                Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into(),
                u16::from_be(v4.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` confirms the storage holds a `sockaddr_in6`.
            let v6 =
                unsafe { &*(name as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};

    #[test]
    fn recv_slab_reuses_buffer_when_slices_dropped() {
        let mut slab = RecvSlab::new(256, 8);
        let initial_ptr = slab.slots_mut(1).as_ptr();
        for _ in 0..8 {
            let s = slab.take_slot(64);
            assert_eq!(s.len(), 64);
            drop(s);
        }
        assert_eq!(slab.ready_slots(), 0);
        let ready = slab.ensure_slots(1);
        assert_eq!(ready, 8);
        assert_eq!(slab.slots_mut(1).as_ptr(), initial_ptr);
    }

    #[test]
    fn send_and_recv_batch_round_trip_on_loopback() {
        let tx = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let rx = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        tx.set_nonblocking(true).unwrap();
        rx.set_nonblocking(true).unwrap();
        let dst = rx.local_addr().unwrap();

        let datagrams: Vec<QueuedDatagram> = (0u8..12)
            .map(|i| QueuedDatagram {
                data: BytesMut::from(&[i; 128][..]),
                destination: dst,
                traffic_class: None,
                dont_fragment: false,
            })
            .collect();

        let mut io_state = BatchIoState::new();
        let mut gso = false;
        let mut sent = 0usize;
        let stop = send_batch(
            SockRef::from(&tx),
            &datagrams,
            &mut io_state,
            &mut gso,
            |_, _| {},
            |_| sent += 1,
            |_, e| panic!("unexpected send error: {e}"),
        );
        assert_eq!(stop, SendBatchStop::Drained);
        assert_eq!(sent, 12);

        let mut slab = RecvSlab::standard();
        let mut received = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while received.len() < 12 && std::time::Instant::now() < deadline {
            recv_batch(
                SockRef::from(&rx),
                &mut slab,
                &mut io_state,
                MAX_BATCH,
                |data, _peer, _ecn| received.push(data),
            )
            .unwrap();
            if received.len() < 12 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        assert_eq!(received.len(), 12);
        for (i, pkt) in received.iter().enumerate() {
            assert_eq!(pkt.len(), 128);
            assert!(pkt.iter().all(|&b| b == i as u8));
        }
    }
}
