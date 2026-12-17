//! Multi-core load generator, echo/sink peer, and rewrite microbenchmark for `rtci-turn-ebpf`.
//!
//! Designed for reproducible XDP / TC vs userspace TURN `ChannelData` relay benchmarks
//! comparable to STUNner's published methodology:
//! - Wire frame sizes: 64 B (`18 B` media payload) and 1024 B (`978 B` media payload)
//! - Allocation sweeps: `1, 2, 4, 8, 16, 32, 64, 128` concurrent RFC 8656 allocations
//! - Modes: `echo` (bidirectional `c2p` + `p2c` verification & throughput) and `sink` (1-way)
//! - Linux fast path: batched `sendmmsg`/`recvmmsg`, `SO_REUSEPORT`, optional `setns` into netns
//! - Non-Linux targets (macOS, Windows, BSD): clean safe userspace socket fallback + `rewrite-bench`

#![deny(unsafe_op_in_unsafe_fn)]

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rtci_turn_ebpf::abi::{ClientToPeerVal, PeerToClientVal};
use rtci_turn_ebpf::rewrite::{rewrite_client_to_peer, rewrite_peer_to_client};

const ETH_HLEN: usize = 14;
const IPV4_HLEN: usize = 20;
const UDP_HLEN: usize = 8;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const CHANNEL_NUM: u16 = 0x4000;
const CHANNEL_DATA_HLEN: usize = 4;
/// L2 + IPv4 + UDP + ChannelData header bytes on the client -> TURN leg (excluding 4 B FCS).
const CLIENT_FRAME_OVERHEAD: usize = ETH_HLEN + IPV4_HLEN + UDP_HLEN + CHANNEL_DATA_HLEN; // 46 B
/// L2 + IPv4 + UDP header bytes on the TURN -> peer leg (excluding 4 B FCS).
const PEER_FRAME_OVERHEAD: usize = ETH_HLEN + IPV4_HLEN + UDP_HLEN; // 42 B
const MIN_PAYLOAD_BYTES: usize = 8;
const MAX_PAYLOAD_BYTES: usize = 1450;
const SOCKET_BUF_BYTES: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Platform abstraction: Linux batched recvmmsg/sendmmsg + setns vs portable std
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use std::fs::File;
    use std::io;
    use std::net::{SocketAddrV4, UdpSocket};
    use std::os::fd::AsRawFd;

    pub fn enter_netns(name: &str) -> io::Result<()> {
        let path = format!("/var/run/netns/{name}");
        let file = File::open(&path)?;
        // SAFETY: `file.as_raw_fd()` is a live file descriptor pointing to a Linux
        // network namespace; `setns` attaches only the calling thread/process to it.
        let rc = unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn configure_udp_socket(sock: &UdpSocket, buf_bytes: usize, reuseport: bool) {
        let fd = sock.as_raw_fd();
        let size = buf_bytes.min(i32::MAX as usize) as libc::c_int;
        let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is a live UDP socket and `size` is a valid `c_int` of length `len`.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                len,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&size as *const libc::c_int).cast(),
                len,
            );
        }
        if reuseport {
            let one: libc::c_int = 1;
            // SAFETY: `fd` is a live UDP socket and `one` is a valid `c_int` of length `len`.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEPORT,
                    (&one as *const libc::c_int).cast(),
                    len,
                );
            }
        }
    }

    pub fn bind_udp_reuseport(addr: SocketAddrV4, buf_bytes: usize) -> io::Result<UdpSocket> {
        use std::os::fd::FromRawFd;

        // SAFETY: creating an IPv4 UDP socket with valid domain/type/protocol constants.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created, uniquely owned socket descriptor.
        let sock = unsafe { UdpSocket::from_raw_fd(fd) };
        let one: libc::c_int = 1;
        let optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is owned by `sock` and `one` is a valid `c_int`.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                optlen,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&one as *const libc::c_int).cast(),
                optlen,
            );
        }
        configure_udp_socket(&sock, buf_bytes, false);

        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: addr.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(addr.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `sin` is a properly initialized `sockaddr_in` for `bind`.
        let rc = unsafe {
            libc::bind(
                fd,
                (&sin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sock)
    }

    pub struct SendBatchBuf {
        iovs: Vec<libc::iovec>,
        msgs: Vec<libc::mmsghdr>,
    }

    impl SendBatchBuf {
        pub fn new(batch: usize) -> Self {
            let cap = batch.clamp(1, 128);
            // SAFETY: zero-initialized `iovec` and `mmsghdr` are valid C POD structs.
            let iovs = vec![unsafe { std::mem::zeroed() }; cap];
            // SAFETY: zero-initialized `mmsghdr` is a valid C POD struct.
            let msgs = vec![unsafe { std::mem::zeroed() }; cap];
            Self { iovs, msgs }
        }

        pub fn send_connected(&mut self, sock: &UdpSocket, frame: &[u8]) -> io::Result<usize> {
            let count = self.msgs.len();
            for (msg, iov) in self.msgs.iter_mut().zip(&mut self.iovs) {
                *iov = libc::iovec {
                    iov_base: frame.as_ptr().cast_mut().cast(),
                    iov_len: frame.len(),
                };
                let hdr = &mut msg.msg_hdr;
                hdr.msg_name = std::ptr::null_mut();
                hdr.msg_namelen = 0;
                hdr.msg_iov = iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = std::ptr::null_mut();
                hdr.msg_controllen = 0;
                hdr.msg_flags = 0;
                msg.msg_len = 0;
            }
            // SAFETY: `self.msgs[..count]` and `self.iovs[..count]` point to live memory
            // (`frame` and `self`) for the duration of `sendmmsg`.
            let n = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    self.msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    pub struct RecvBatchBuf {
        slot_len: usize,
        storage: Vec<u8>,
        iovs: Vec<libc::iovec>,
        names: Vec<libc::sockaddr_storage>,
        msgs: Vec<libc::mmsghdr>,
    }

    impl RecvBatchBuf {
        pub fn new(batch: usize, slot_len: usize) -> Self {
            let cap = batch.clamp(1, 128);
            let slot_len = slot_len.max(256);
            // SAFETY: zero-initialized C POD structs (`iovec`, `sockaddr_storage`, `mmsghdr`).
            let iovs = vec![unsafe { std::mem::zeroed() }; cap];
            // SAFETY: zero-initialized `sockaddr_storage` is valid C POD memory.
            let names = vec![unsafe { std::mem::zeroed() }; cap];
            // SAFETY: zero-initialized `mmsghdr` is valid C POD memory.
            let msgs = vec![unsafe { std::mem::zeroed() }; cap];
            Self {
                slot_len,
                storage: vec![0u8; cap * slot_len],
                iovs,
                names,
                msgs,
            }
        }

        pub fn recv_discard(&mut self, sock: &UdpSocket) -> io::Result<(usize, usize)> {
            let count = self.msgs.len();
            let base = self.storage.as_mut_ptr();
            for (i, (msg, iov)) in self.msgs.iter_mut().zip(&mut self.iovs).enumerate() {
                // SAFETY: `i < count` and `storage.len() == count * slot_len`.
                let ptr = unsafe { base.add(i * self.slot_len) };
                *iov = libc::iovec {
                    iov_base: ptr.cast(),
                    iov_len: self.slot_len,
                };
                let hdr = &mut msg.msg_hdr;
                hdr.msg_name = std::ptr::null_mut();
                hdr.msg_namelen = 0;
                hdr.msg_iov = iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = std::ptr::null_mut();
                hdr.msg_controllen = 0;
                hdr.msg_flags = 0;
                msg.msg_len = 0;
            }
            // SAFETY: all `mmsghdr` and `iovec` pointers reference live memory in `self`.
            let n = unsafe {
                libc::recvmmsg(
                    sock.as_raw_fd(),
                    self.msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let pkts = n as usize;
            let mut bytes = 0usize;
            for msg in &self.msgs[..pkts] {
                bytes += msg.msg_len as usize;
            }
            Ok((pkts, bytes))
        }

        pub fn echo_once(&mut self, sock: &UdpSocket) -> io::Result<(usize, usize, usize)> {
            let count = self.msgs.len();
            let base = self.storage.as_mut_ptr();
            for (i, ((msg, iov), name)) in self
                .msgs
                .iter_mut()
                .zip(&mut self.iovs)
                .zip(&mut self.names)
                .enumerate()
            {
                // SAFETY: `i < count` and `storage.len() == count * slot_len`.
                let ptr = unsafe { base.add(i * self.slot_len) };
                *iov = libc::iovec {
                    iov_base: ptr.cast(),
                    iov_len: self.slot_len,
                };
                let hdr = &mut msg.msg_hdr;
                hdr.msg_name = (name as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                hdr.msg_iov = iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = std::ptr::null_mut();
                hdr.msg_controllen = 0;
                hdr.msg_flags = 0;
                msg.msg_len = 0;
            }
            // SAFETY: all `mmsghdr`, `iovec`, and `sockaddr_storage` entries live in `self`.
            let n = unsafe {
                libc::recvmmsg(
                    sock.as_raw_fd(),
                    self.msgs.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let rx_pkts = n as usize;
            if rx_pkts == 0 {
                return Ok((0, 0, 0));
            }
            let mut rx_bytes = 0usize;
            for (msg, iov) in self.msgs[..rx_pkts]
                .iter_mut()
                .zip(&mut self.iovs[..rx_pkts])
            {
                let len = (msg.msg_len as usize).min(self.slot_len);
                rx_bytes += len;
                iov.iov_len = len;
                msg.msg_hdr.msg_flags = 0;
                msg.msg_len = 0;
            }
            // SAFETY: `self.msgs[..rx_pkts]` retains each packet's sender `msg_name` and received
            // payload slice inside `self.storage`.
            let sent = unsafe {
                libc::sendmmsg(
                    sock.as_raw_fd(),
                    self.msgs.as_mut_ptr(),
                    rx_pkts as libc::c_uint,
                    libc::MSG_DONTWAIT,
                )
            };
            let tx_pkts = if sent > 0 { sent as usize } else { 0 };
            Ok((rx_pkts, rx_bytes, tx_pkts))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::io::{self, ErrorKind};
    use std::net::{SocketAddrV4, UdpSocket};

    pub fn enter_netns(_name: &str) -> io::Result<()> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "--netns is only supported on Linux",
        ))
    }

    pub fn configure_udp_socket(_sock: &UdpSocket, _buf_bytes: usize, _reuseport: bool) {}

    pub fn bind_udp_reuseport(addr: SocketAddrV4, _buf_bytes: usize) -> io::Result<UdpSocket> {
        UdpSocket::bind(addr)
    }

    pub struct SendBatchBuf {
        batch: usize,
    }

    impl SendBatchBuf {
        pub fn new(batch: usize) -> Self {
            Self {
                batch: batch.clamp(1, 128),
            }
        }

        pub fn send_connected(&mut self, sock: &UdpSocket, frame: &[u8]) -> io::Result<usize> {
            let mut sent = 0usize;
            for _ in 0..self.batch {
                match sock.send(frame) {
                    Ok(_) => sent += 1,
                    Err(e) if e.kind() == ErrorKind::WouldBlock && sent > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(sent)
        }
    }

    pub struct RecvBatchBuf {
        buf: Vec<u8>,
        batch: usize,
    }

    impl RecvBatchBuf {
        pub fn new(batch: usize, slot_len: usize) -> Self {
            Self {
                buf: vec![0u8; slot_len.max(256)],
                batch: batch.clamp(1, 128),
            }
        }

        pub fn recv_discard(&mut self, sock: &UdpSocket) -> io::Result<(usize, usize)> {
            let mut pkts = 0usize;
            let mut bytes = 0usize;
            for _ in 0..self.batch {
                match sock.recv(&mut self.buf) {
                    Ok(n) => {
                        pkts += 1;
                        bytes += n;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock && pkts > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            Ok((pkts, bytes))
        }

        pub fn echo_once(&mut self, sock: &UdpSocket) -> io::Result<(usize, usize, usize)> {
            let mut rx_pkts = 0usize;
            let mut rx_bytes = 0usize;
            let mut tx_pkts = 0usize;
            for _ in 0..self.batch {
                match sock.recv_from(&mut self.buf) {
                    Ok((n, from)) => {
                        rx_pkts += 1;
                        rx_bytes += n;
                        if sock.send_to(&self.buf[..n], from).is_ok() {
                            tx_pkts += 1;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock && rx_pkts > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            Ok((rx_pkts, rx_bytes, tx_pkts))
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 1321 MD5 + RFC 3174 SHA-1 + RFC 2104 HMAC-SHA1 (zero extra deps)
// ---------------------------------------------------------------------------

fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + data.len());
    for b in key_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(data);
    let inner = sha1_digest(&ipad);

    let mut opad = Vec::with_capacity(64 + 20);
    for b in key_block {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    sha1_digest(&opad)
}

// ---------------------------------------------------------------------------
// Minimal RFC 8656 TURN control-plane helpers (Allocate + ChannelBind)
// ---------------------------------------------------------------------------

fn stun_attr(attr_type: u16, value: &[u8]) -> Vec<u8> {
    let pad = (4 - (value.len() % 4)) % 4;
    let mut out = Vec::with_capacity(4 + value.len() + pad);
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out.resize(out.len() + pad, 0);
    out
}

fn xor_peer_addr_attr(peer: SocketAddrV4) -> Vec<u8> {
    let xport = peer.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    let xip = u32::from_be_bytes(peer.ip().octets()) ^ MAGIC_COOKIE;
    let mut val = [0u8; 8];
    val[0] = 0;
    val[1] = 1; // IPv4
    val[2..4].copy_from_slice(&xport.to_be_bytes());
    val[4..8].copy_from_slice(&xip.to_be_bytes());
    stun_attr(0x0012, &val)
}

fn build_stun_message(
    msg_type: u16,
    attrs: &[Vec<u8>],
    auth_key: Option<&[u8]>,
    txn_id: [u8; 12],
) -> Vec<u8> {
    let mut body = Vec::new();
    for a in attrs {
        body.extend_from_slice(a);
    }
    if let Some(key) = auth_key {
        let len_with_mi = (body.len() + 24) as u16;
        let mut to_sign = Vec::with_capacity(20 + body.len());
        to_sign.extend_from_slice(&msg_type.to_be_bytes());
        to_sign.extend_from_slice(&len_with_mi.to_be_bytes());
        to_sign.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        to_sign.extend_from_slice(&txn_id);
        to_sign.extend_from_slice(&body);
        let digest = hmac_sha1(key, &to_sign);
        body.extend_from_slice(&stun_attr(0x0008, &digest));
    }
    let mut pkt = Vec::with_capacity(20 + body.len());
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&txn_id);
    pkt.extend_from_slice(&body);
    pkt
}

type StunAttrList = Vec<(u16, Vec<u8>)>;
type StunParsed = (u16, StunAttrList);

fn parse_stun_attrs(pkt: &[u8]) -> Result<StunParsed, String> {
    if pkt.len() < 20 {
        return Err(format!("truncated STUN message ({} B)", pkt.len()));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let length = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if cookie != MAGIC_COOKIE {
        return Err(format!("invalid STUN magic cookie: {cookie:#x}"));
    }
    let end = (20 + length).min(pkt.len());
    let mut pos = 20;
    let mut attrs = Vec::new();
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let alen = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + alen > end {
            break;
        }
        attrs.push((atype, pkt[pos..pos + alen].to_vec()));
        let pad = (4 - (alen % 4)) % 4;
        pos = pos.saturating_add(alen + pad);
    }
    Ok((msg_type, attrs))
}

fn make_txn_id(alloc_idx: u32, step: u32) -> [u8; 12] {
    let mut id = [0u8; 12];
    id[0..4].copy_from_slice(b"RTCI");
    id[4..8].copy_from_slice(&alloc_idx.to_be_bytes());
    id[8..12].copy_from_slice(&step.to_be_bytes());
    id
}

fn stun_exchange(
    sock: &UdpSocket,
    server: SocketAddrV4,
    req: &[u8],
    expected_txn: &[u8; 12],
) -> Result<StunParsed, String> {
    let mut buf = [0u8; 2048];
    for attempt in 0..8 {
        sock.send_to(req, server)
            .map_err(|e| format!("send_to failed (attempt {attempt}): {e}"))?;
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            match sock.recv_from(&mut buf) {
                Ok((n, _)) if n >= 20 && &buf[8..20] == expected_txn => {
                    return parse_stun_attrs(&buf[..n]);
                }
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(e) => return Err(format!("recv_from failed: {e}")),
            }
        }
    }
    Err("STUN transaction timed out after 8 attempts".to_owned())
}

fn setup_allocation(
    alloc_idx: u32,
    client_ip: Ipv4Addr,
    server: SocketAddrV4,
    peer: SocketAddrV4,
    username: &str,
    password: &str,
    default_realm: &str,
) -> Result<UdpSocket, String> {
    let sock = UdpSocket::bind(SocketAddrV4::new(client_ip, 0))
        .map_err(|e| format!("bind client socket failed: {e}"))?;
    platform::configure_udp_socket(&sock, SOCKET_BUF_BYTES, false);
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;

    // 1. Unauthenticated Allocate -> 401 with REALM + NONCE.
    let txn1 = make_txn_id(alloc_idx, 1);
    let req1 = build_stun_message(0x0003, &[stun_attr(0x0019, &[17, 0, 0, 0])], None, txn1);
    let (mtype1, attrs1) = stun_exchange(&sock, server, &req1, &txn1)?;
    if mtype1 != 0x0113 {
        return Err(format!("expected Allocate 401 (0x0113), got {mtype1:#06x}"));
    }
    let realm = attrs1
        .iter()
        .find(|(t, _)| *t == 0x0014)
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .unwrap_or(default_realm)
        .to_owned();
    let nonce = attrs1
        .iter()
        .find(|(t, _)| *t == 0x0015)
        .map(|(_, v)| v.clone())
        .ok_or_else(|| "missing NONCE in 401 challenge".to_owned())?;
    let key = md5_digest(format!("{username}:{realm}:{password}").as_bytes());

    // 2. Authenticated Allocate -> 200 OK.
    let txn2 = make_txn_id(alloc_idx, 2);
    let req2 = build_stun_message(
        0x0003,
        &[
            stun_attr(0x0019, &[17, 0, 0, 0]),
            stun_attr(0x0006, username.as_bytes()),
            stun_attr(0x0014, realm.as_bytes()),
            stun_attr(0x0015, &nonce),
        ],
        Some(&key),
        txn2,
    );
    let (mtype2, _) = stun_exchange(&sock, server, &req2, &txn2)?;
    if mtype2 != 0x0103 {
        return Err(format!("expected Allocate 200 (0x0103), got {mtype2:#06x}"));
    }

    // 3. Authenticated ChannelBind -> 200 OK.
    let txn3 = make_txn_id(alloc_idx, 3);
    let mut ch_val = [0u8; 4];
    ch_val[0..2].copy_from_slice(&CHANNEL_NUM.to_be_bytes());
    let req3 = build_stun_message(
        0x0009,
        &[
            stun_attr(0x000C, &ch_val),
            xor_peer_addr_attr(peer),
            stun_attr(0x0006, username.as_bytes()),
            stun_attr(0x0014, realm.as_bytes()),
            stun_attr(0x0015, &nonce),
        ],
        Some(&key),
        txn3,
    );
    let (mtype3, _) = stun_exchange(&sock, server, &req3, &txn3)?;
    if mtype3 != 0x0109 {
        return Err(format!(
            "expected ChannelBind 200 (0x0109), got {mtype3:#06x}"
        ));
    }

    sock.connect(server)
        .map_err(|e| format!("connect client socket to {server} failed: {e}"))?;
    Ok(sock)
}

fn build_channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(CHANNEL_DATA_HLEN + payload.len());
    frame.extend_from_slice(&channel.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn payload_bytes_from_frame(frame_bytes: usize) -> usize {
    frame_bytes
        .saturating_sub(CLIENT_FRAME_OVERHEAD)
        .clamp(MIN_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES)
}

// ---------------------------------------------------------------------------
// Subcommand: `peer` (multi-threaded UDP echo or sink peer)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficMode {
    Echo,
    Sink,
}

impl TrafficMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Echo => "echo",
            Self::Sink => "sink",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "echo" => Ok(Self::Echo),
            "sink" => Ok(Self::Sink),
            other => Err(format!("invalid mode {other:?}: expected echo or sink")),
        }
    }
}

struct PeerArgs {
    bind_ip: Ipv4Addr,
    base_port: u16,
    ports: u16,
    threads: usize,
    mode: TrafficMode,
    batch_size: usize,
    netns: Option<String>,
    duration_s: f64,
    stop_file: Option<PathBuf>,
    stats_file: Option<PathBuf>,
}

fn run_peer(args: PeerArgs) -> Result<(), String> {
    if let Some(ref ns) = args.netns {
        platform::enter_netns(ns).map_err(|e| format!("enter netns {ns}: {e}"))?;
    }

    let threads = args.threads.max(1);
    let ports = args.ports.max(1);
    let stop = Arc::new(AtomicBool::new(false));
    let total_rx_pkts = Arc::new(AtomicU64::new(0));
    let total_rx_bytes = Arc::new(AtomicU64::new(0));
    let total_tx_pkts = Arc::new(AtomicU64::new(0));

    let mut worker_sockets: Vec<Vec<UdpSocket>> = (0..threads).map(|_| Vec::new()).collect();
    if ports == 1 {
        let addr = SocketAddrV4::new(args.bind_ip, args.base_port);
        #[cfg(target_os = "linux")]
        {
            for slot in &mut worker_sockets {
                let s = platform::bind_udp_reuseport(addr, SOCKET_BUF_BYTES)
                    .map_err(|e| format!("bind peer {addr}: {e}"))?;
                s.set_nonblocking(true)
                    .map_err(|e| format!("set_nonblocking: {e}"))?;
                slot.push(s);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let s = platform::bind_udp_reuseport(addr, SOCKET_BUF_BYTES)
                .map_err(|e| format!("bind peer {addr}: {e}"))?;
            s.set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {e}"))?;
            for slot in worker_sockets.iter_mut().skip(1) {
                let cloned = s.try_clone().map_err(|e| format!("try_clone: {e}"))?;
                slot.push(cloned);
            }
            worker_sockets[0].push(s);
        }
    } else {
        for p in 0..ports {
            let addr = SocketAddrV4::new(args.bind_ip, args.base_port.saturating_add(p));
            let s = platform::bind_udp_reuseport(addr, SOCKET_BUF_BYTES)
                .map_err(|e| format!("bind peer {addr}: {e}"))?;
            s.set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {e}"))?;
            worker_sockets[(p as usize) % threads].push(s);
        }
    }

    let mut handles = Vec::with_capacity(threads);
    for sockets in worker_sockets {
        if sockets.is_empty() {
            continue;
        }
        let stop_flag = Arc::clone(&stop);
        let rx_pkts_acc = Arc::clone(&total_rx_pkts);
        let rx_bytes_acc = Arc::clone(&total_rx_bytes);
        let tx_pkts_acc = Arc::clone(&total_tx_pkts);
        let mode = args.mode;
        let batch_size = args.batch_size;
        handles.push(thread::spawn(move || {
            let mut batch = platform::RecvBatchBuf::new(batch_size, 2048);
            let mut local_rx_pkts = 0u64;
            let mut local_rx_bytes = 0u64;
            let mut local_tx_pkts = 0u64;
            let mut idle_spins = 0u32;
            while !stop_flag.load(Ordering::Relaxed) {
                let mut progressed = false;
                for sock in &sockets {
                    match mode {
                        TrafficMode::Echo => match batch.echo_once(sock) {
                            Ok((rp, rb, tp)) if rp > 0 => {
                                local_rx_pkts += rp as u64;
                                local_rx_bytes += rb as u64;
                                local_tx_pkts += tp as u64;
                                progressed = true;
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(_) => {}
                        },
                        TrafficMode::Sink => match batch.recv_discard(sock) {
                            Ok((rp, rb)) if rp > 0 => {
                                local_rx_pkts += rp as u64;
                                local_rx_bytes += rb as u64;
                                progressed = true;
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(_) => {}
                        },
                    }
                }
                if progressed {
                    idle_spins = 0;
                } else {
                    idle_spins = idle_spins.saturating_add(1);
                    if idle_spins < 64 {
                        std::hint::spin_loop();
                    } else if idle_spins < 256 {
                        thread::yield_now();
                    } else {
                        thread::sleep(Duration::from_micros(200));
                    }
                }
            }
            rx_pkts_acc.fetch_add(local_rx_pkts, Ordering::Relaxed);
            rx_bytes_acc.fetch_add(local_rx_bytes, Ordering::Relaxed);
            tx_pkts_acc.fetch_add(local_tx_pkts, Ordering::Relaxed);
        }));
    }

    println!("READY {}:{}", args.bind_ip, args.base_port);
    let _ = io::stdout().flush();

    let start = Instant::now();
    let deadline = if args.duration_s > 0.0 {
        Some(start + Duration::from_secs_f64(args.duration_s))
    } else {
        None
    };

    loop {
        if let Some(ref sf) = args.stop_file
            && sf.exists()
        {
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    let elapsed_s = start.elapsed().as_secs_f64();
    let json = format!(
        "{{\"role\":\"peer\",\"mode\":\"{}\",\"threads\":{},\"ports\":{},\"elapsed_s\":{:.6},\"packets_rx\":{},\"bytes_rx\":{},\"packets_tx\":{}}}",
        args.mode.as_str(),
        threads,
        ports,
        elapsed_s,
        total_rx_pkts.load(Ordering::Relaxed),
        total_rx_bytes.load(Ordering::Relaxed),
        total_tx_pkts.load(Ordering::Relaxed),
    );
    if let Some(ref path) = args.stats_file {
        fs::write(path, format!("{json}\n"))
            .map_err(|e| format!("write peer stats {}: {e}", path.display()))?;
    }
    println!("{json}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand: `client` (multi-core RFC 8656 ChannelData load generator)
// ---------------------------------------------------------------------------

struct ClientArgs {
    server: SocketAddrV4,
    client_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    peer_port: u16,
    peer_ports: u16,
    username: String,
    password: String,
    realm: String,
    allocations: usize,
    threads: usize,
    frame_bytes: usize,
    payload_override: Option<usize>,
    duration_s: f64,
    warmup_ms: u64,
    drain_ms: u64,
    batch_size: usize,
    window: u64,
    mode: TrafficMode,
    verify_integrity: bool,
    netns: Option<String>,
    steady_file: Option<PathBuf>,
}

struct ClientReport {
    mode: TrafficMode,
    allocations_requested: usize,
    allocations_established: usize,
    threads: usize,
    frame_bytes: usize,
    payload_bytes: usize,
    channel_data_bytes: usize,
    duration_s: f64,
    setup_ms: f64,
    integrity_verified: bool,
    tx_packets: u64,
    tx_bytes: u64,
    rx_packets: u64,
    rx_bytes: u64,
    relayed_packets: u64,
    relayed_mpps: f64,
    wire_gbps: f64,
    payload_gbps: f64,
    loss_pct: f64,
}

impl ClientReport {
    fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"role\":\"client\",\"mode\":\"{}\",\"allocations_requested\":{},",
                "\"allocations_established\":{},\"threads\":{},\"frame_bytes\":{},",
                "\"payload_bytes\":{},\"channel_data_bytes\":{},\"duration_s\":{:.6},",
                "\"setup_ms\":{:.3},\"integrity_verified\":{},\"tx_packets\":{},",
                "\"tx_bytes\":{},\"rx_packets\":{},\"rx_bytes\":{},\"relayed_packets\":{},",
                "\"relayed_mpps\":{:.6},\"wire_gbps\":{:.6},\"payload_gbps\":{:.6},",
                "\"loss_pct\":{:.4}}}"
            ),
            self.mode.as_str(),
            self.allocations_requested,
            self.allocations_established,
            self.threads,
            self.frame_bytes,
            self.payload_bytes,
            self.channel_data_bytes,
            self.duration_s,
            self.setup_ms,
            self.integrity_verified,
            self.tx_packets,
            self.tx_bytes,
            self.rx_packets,
            self.rx_bytes,
            self.relayed_packets,
            self.relayed_mpps,
            self.wire_gbps,
            self.payload_gbps,
            self.loss_pct,
        )
    }
}

fn run_client(args: ClientArgs) -> Result<(), String> {
    if let Some(ref ns) = args.netns {
        platform::enter_netns(ns).map_err(|e| format!("enter netns {ns}: {e}"))?;
    }

    let payload_bytes = args
        .payload_override
        .unwrap_or_else(|| payload_bytes_from_frame(args.frame_bytes))
        .clamp(MIN_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES);
    let channel_data_bytes = CHANNEL_DATA_HLEN + payload_bytes;
    let client_wire_bytes = CLIENT_FRAME_OVERHEAD + payload_bytes;
    let peer_wire_bytes = PEER_FRAME_OVERHEAD + payload_bytes;

    let allocations = args.allocations.max(1);
    let threads = args.threads.max(1).min(allocations);
    let peer_ports = args.peer_ports.max(1);

    // 1. Setup allocations in parallel across worker threads.
    let setup_t0 = Instant::now();
    let mut setup_groups: Vec<Vec<usize>> = (0..threads).map(|_| Vec::new()).collect();
    for idx in 0..allocations {
        setup_groups[idx % threads].push(idx);
    }

    let mut setup_handles = Vec::with_capacity(threads);
    for group in setup_groups {
        let server = args.server;
        let client_ip = args.client_ip;
        let peer_ip = args.peer_ip;
        let peer_port = args.peer_port;
        let username = args.username.clone();
        let password = args.password.clone();
        let realm = args.realm.clone();
        setup_handles.push(thread::spawn(move || -> Result<Vec<UdpSocket>, String> {
            let mut socks = Vec::with_capacity(group.len());
            for idx in group {
                let pport = peer_port.saturating_add((idx % (peer_ports as usize)) as u16);
                let peer = SocketAddrV4::new(peer_ip, pport);
                let sock = setup_allocation(
                    idx as u32, client_ip, server, peer, &username, &password, &realm,
                )?;
                socks.push(sock);
            }
            Ok(socks)
        }));
    }

    let mut worker_groups: Vec<Vec<UdpSocket>> = Vec::with_capacity(threads);
    for h in setup_handles {
        let socks = h
            .join()
            .map_err(|_| "allocation setup worker panicked".to_owned())??;
        worker_groups.push(socks);
    }
    let setup_ms = setup_t0.elapsed().as_secs_f64() * 1_000.0;
    let established: usize = worker_groups.iter().map(Vec::len).sum();

    // 2. Warmup packet per allocation so `turn-server` installs FastRoutes + eBPF BPF map entries,
    //    plus optional byte-for-byte echo integrity check across every allocation.
    let mut integrity_verified = false;
    let warmup_payload = vec![0x5Au8; payload_bytes];
    let warmup_frame = build_channel_data(CHANNEL_NUM, &warmup_payload);
    let mut rx_buf = [0u8; 2048];

    for (g_idx, group) in worker_groups.iter().enumerate() {
        for (s_idx, sock) in group.iter().enumerate() {
            sock.set_read_timeout(Some(Duration::from_millis(500)))
                .map_err(|e| format!("set_read_timeout warmup: {e}"))?;
            let mut warmed = false;
            for _ in 0..4 {
                let _ = sock.send(&warmup_frame);
                if args.mode == TrafficMode::Sink {
                    thread::sleep(Duration::from_millis(1));
                    let _ = sock.send(&warmup_frame);
                    warmed = true;
                    break;
                }
                if let Ok(n) = sock.recv(&mut rx_buf)
                    && n == warmup_frame.len()
                    && &rx_buf[..n] == warmup_frame.as_slice()
                {
                    warmed = true;
                    break;
                }
            }
            if !warmed {
                return Err(format!(
                    "warmup ChannelData echo failed on allocation group {g_idx} idx {s_idx}"
                ));
            }
        }
    }

    if args.warmup_ms > 0 {
        thread::sleep(Duration::from_millis(args.warmup_ms));
    }

    if args.verify_integrity && args.mode == TrafficMode::Echo {
        for (g_idx, group) in worker_groups.iter().enumerate() {
            for (s_idx, sock) in group.iter().enumerate() {
                for seq in 0u32..4 {
                    let mut body = vec![0u8; payload_bytes];
                    body[0..4].copy_from_slice(&seq.to_be_bytes());
                    for (i, b) in body[4..].iter_mut().enumerate() {
                        *b = ((g_idx + s_idx + (seq as usize) + i) & 0xFF) as u8;
                    }
                    let frame = build_channel_data(CHANNEL_NUM, &body);
                    sock.send(&frame)
                        .map_err(|e| format!("integrity send failed: {e}"))?;
                    let n = sock
                        .recv(&mut rx_buf)
                        .map_err(|e| format!("integrity recv failed (seq {seq}): {e}"))?;
                    if n != frame.len() || &rx_buf[..n] != frame.as_slice() {
                        return Err(format!(
                            "integrity mismatch on group {g_idx} alloc {s_idx} seq {seq}: got {n} B vs {} B",
                            frame.len()
                        ));
                    }
                }
            }
        }
        integrity_verified = true;
    }

    // Switch all sockets to non-blocking for batched steady-state saturation.
    for group in &worker_groups {
        for sock in group {
            sock.set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {e}"))?;
        }
    }

    // 3. Steady-state multi-core benchmark window.
    let template_payload = vec![0xABu8; payload_bytes];
    let template_frame = Arc::new(build_channel_data(CHANNEL_NUM, &template_payload));
    let stop_tx = Arc::new(AtomicBool::new(false));
    let stop_rx = Arc::new(AtomicBool::new(false));
    let total_tx_pkts = Arc::new(AtomicU64::new(0));
    let total_rx_pkts = Arc::new(AtomicU64::new(0));
    let total_rx_bytes = Arc::new(AtomicU64::new(0));

    let mut tx_handles = Vec::with_capacity(worker_groups.len());
    let mut rx_handles = Vec::with_capacity(worker_groups.len());

    if let Some(ref sf) = args.steady_file {
        let _ = fs::write(sf, "started\n");
    }
    eprintln!("STEADY_START");
    let bench_t0 = Instant::now();

    for group in worker_groups {
        let group_tx_pkts = Arc::new(AtomicU64::new(0));
        let group_rx_pkts = Arc::new(AtomicU64::new(0));

        if args.mode == TrafficMode::Echo {
            let mut rx_socks = Vec::with_capacity(group.len());
            for s in &group {
                rx_socks.push(s.try_clone().map_err(|e| format!("try_clone rx: {e}"))?);
            }
            let stop_rx_flag = Arc::clone(&stop_rx);
            let rx_acc = Arc::clone(&total_rx_pkts);
            let rx_bytes_acc = Arc::clone(&total_rx_bytes);
            let grp_rx = Arc::clone(&group_rx_pkts);
            let batch_size = args.batch_size.max(32);
            let expected_len = template_frame.len();
            rx_handles.push(thread::spawn(move || {
                let mut batch = platform::RecvBatchBuf::new(batch_size, expected_len + 64);
                let mut local_pkts = 0u64;
                let mut local_bytes = 0u64;
                let mut idle = 0u32;
                while !stop_rx_flag.load(Ordering::Relaxed) {
                    let mut got_any = false;
                    for sock in &rx_socks {
                        match batch.recv_discard(sock) {
                            Ok((p, b)) if p > 0 => {
                                local_pkts += p as u64;
                                local_bytes += b as u64;
                                grp_rx.fetch_add(p as u64, Ordering::Relaxed);
                                got_any = true;
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(_) => {}
                        }
                    }
                    if got_any {
                        idle = 0;
                    } else {
                        idle = idle.saturating_add(1);
                        if idle < 64 {
                            std::hint::spin_loop();
                        } else {
                            thread::yield_now();
                        }
                    }
                }
                rx_acc.fetch_add(local_pkts, Ordering::Relaxed);
                rx_bytes_acc.fetch_add(local_bytes, Ordering::Relaxed);
            }));
        }

        let stop_tx_flag = Arc::clone(&stop_tx);
        let tx_acc = Arc::clone(&total_tx_pkts);
        let frame = Arc::clone(&template_frame);
        let grp_tx = Arc::clone(&group_tx_pkts);
        let grp_rx = Arc::clone(&group_rx_pkts);
        let batch_size = args.batch_size;
        let window_limit = if args.mode == TrafficMode::Echo && args.window > 0 {
            args.window.saturating_mul(group.len() as u64)
        } else {
            0
        };
        tx_handles.push(thread::spawn(move || {
            let mut batch = platform::SendBatchBuf::new(batch_size);
            let mut local_tx = 0u64;
            while !stop_tx_flag.load(Ordering::Relaxed) {
                if window_limit > 0 {
                    let rx_now = grp_rx.load(Ordering::Relaxed);
                    if local_tx.saturating_sub(rx_now) >= window_limit {
                        thread::yield_now();
                        continue;
                    }
                }
                for sock in &group {
                    if stop_tx_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    match batch.send_connected(sock, &frame) {
                        Ok(n) => {
                            local_tx += n as u64;
                            grp_tx.store(local_tx, Ordering::Relaxed);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::yield_now();
                        }
                        Err(_) => {}
                    }
                }
            }
            tx_acc.fetch_add(local_tx, Ordering::Relaxed);
        }));
    }

    thread::sleep(Duration::from_secs_f64(args.duration_s.max(0.1)));
    stop_tx.store(true, Ordering::Relaxed);
    for h in tx_handles {
        let _ = h.join();
    }
    let steady_elapsed = bench_t0.elapsed().as_secs_f64().max(1e-6);
    eprintln!("STEADY_END");
    if let Some(ref sf) = args.steady_file {
        let _ = fs::remove_file(sf);
    }

    if args.mode == TrafficMode::Echo {
        if args.drain_ms > 0 {
            thread::sleep(Duration::from_millis(args.drain_ms));
        }
        stop_rx.store(true, Ordering::Relaxed);
        for h in rx_handles {
            let _ = h.join();
        }
    }

    let tx_packets = total_tx_pkts.load(Ordering::Relaxed);
    let tx_bytes = tx_packets.saturating_mul(channel_data_bytes as u64);
    let rx_packets = total_rx_pkts.load(Ordering::Relaxed);
    let rx_bytes = total_rx_bytes.load(Ordering::Relaxed);

    // In `echo` mode, every echoed packet was relayed twice by TURN:
    //   1) client -> peer (`client_wire_bytes`)
    //   2) peer -> client (`peer_wire_bytes`)
    // In `sink` mode, packets traverse client -> peer once (`tx_packets` is sender-side upper bound;
    // the harness combines with peer `packets_rx` for true relayed count).
    let (relayed_packets, relayed_wire_bytes, relayed_payload_bytes, loss_pct) = match args.mode {
        TrafficMode::Echo => {
            let relayed = rx_packets.saturating_mul(2);
            let wire_b = rx_packets.saturating_mul((client_wire_bytes + peer_wire_bytes) as u64);
            let payload_b = relayed.saturating_mul(payload_bytes as u64);
            let loss = if tx_packets > 0 {
                ((tx_packets.saturating_sub(rx_packets)) as f64 * 100.0) / (tx_packets as f64)
            } else {
                0.0
            };
            (relayed, wire_b, payload_b, loss)
        }
        TrafficMode::Sink => {
            let wire_b = tx_packets.saturating_mul(client_wire_bytes as u64);
            let payload_b = tx_packets.saturating_mul(payload_bytes as u64);
            (tx_packets, wire_b, payload_b, 0.0)
        }
    };

    let relayed_mpps = (relayed_packets as f64) / steady_elapsed / 1_000_000.0;
    let wire_gbps = ((relayed_wire_bytes as f64) * 8.0) / steady_elapsed / 1_000_000_000.0;
    let payload_gbps = ((relayed_payload_bytes as f64) * 8.0) / steady_elapsed / 1_000_000_000.0;

    let report = ClientReport {
        mode: args.mode,
        allocations_requested: allocations,
        allocations_established: established,
        threads,
        frame_bytes: client_wire_bytes,
        payload_bytes,
        channel_data_bytes,
        duration_s: steady_elapsed,
        setup_ms,
        integrity_verified,
        tx_packets,
        tx_bytes,
        rx_packets,
        rx_bytes,
        relayed_packets,
        relayed_mpps,
        wire_gbps,
        payload_gbps,
        loss_pct,
    };
    println!("{}", report.to_json());
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand: `rewrite-bench` (portable CPU microbenchmark on macOS/Linux/Win)
// ---------------------------------------------------------------------------

fn build_synthetic_ipv4_udp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    udp_payload: &[u8],
) -> Vec<u8> {
    let udp_len = (UDP_HLEN + udp_payload.len()) as u16;
    let ip_tot_len = (IPV4_HLEN + UDP_HLEN + udp_payload.len()) as u16;
    let mut frame = vec![0u8; ETH_HLEN + IPV4_HLEN + UDP_HLEN + udp_payload.len()];
    // Ethernet header
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    let ip = &mut frame[ETH_HLEN..ETH_HLEN + IPV4_HLEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_tot_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    // UDP header
    let udp = &mut frame[ETH_HLEN + IPV4_HLEN..ETH_HLEN + IPV4_HLEN + UDP_HLEN];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    frame[ETH_HLEN + IPV4_HLEN + UDP_HLEN..].copy_from_slice(udp_payload);
    frame
}

fn run_rewrite_bench(iterations: usize) -> Result<(), String> {
    let c2p_val = ClientToPeerVal::new(
        Ipv4Addr::new(10, 110, 2, 1),
        Ipv4Addr::new(10, 110, 2, 2),
        49_152,
        45_555,
        0,
    );
    let p2c_val = PeerToClientVal::new(
        Ipv4Addr::new(10, 110, 1, 1),
        Ipv4Addr::new(10, 110, 1, 2),
        3478,
        50_000,
        CHANNEL_NUM,
        0,
    );

    let mut entries = Vec::new();
    for frame_bytes in [64usize, 1024usize] {
        let payload_len = payload_bytes_from_frame(frame_bytes);
        let payload = vec![0xCDu8; payload_len];
        let cd = build_channel_data(CHANNEL_NUM, &payload);
        let base_c2p = build_synthetic_ipv4_udp_frame(
            Ipv4Addr::new(10, 110, 1, 2),
            Ipv4Addr::new(10, 110, 1, 1),
            50_000,
            3478,
            &cd,
        );
        let smac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
        let dmac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
        let mut work = base_c2p.clone();
        let t0 = Instant::now();
        let mut checksum_acc = 0u64;
        for _ in 0..iterations {
            let p2c_frame = rewrite_client_to_peer(&work, &c2p_val, smac, dmac)
                .ok_or_else(|| "rewrite_client_to_peer returned None".to_owned())?;
            let back = rewrite_peer_to_client(&p2c_frame, &p2c_val, dmac, smac)
                .ok_or_else(|| "rewrite_peer_to_client returned None".to_owned())?;
            checksum_acc = checksum_acc.wrapping_add(back[ETH_HLEN + 10] as u64);
            work = back;
        }
        let elapsed_s = t0.elapsed().as_secs_f64().max(1e-9);
        let total_rewrites = (iterations as f64) * 2.0;
        let mpps = total_rewrites / elapsed_s / 1_000_000.0;
        let ns_per_rewrite = (elapsed_s * 1e9) / total_rewrites;
        entries.push(format!(
            "{{\"frame_bytes\":{frame_bytes},\"payload_bytes\":{payload_len},\"iterations\":{iterations},\"rewrites_mpps\":{mpps:.4},\"ns_per_rewrite\":{ns_per_rewrite:.2},\"sink\":{checksum_acc}}}"
        ));
    }
    println!(
        "{{\"role\":\"rewrite-bench\",\"platform\":\"{}\",\"results\":[{}]}}",
        env::consts::OS,
        entries.join(",")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 ebpf_bench peer   --bind-ip <ip> --port <p> [--ports <n>] [--threads <t>]\n\
         \x20                   [--mode echo|sink] [--batch-size <k>] [--netns <name>]\n\
         \x20                   [--duration <secs>] [--stop-file <path>] [--stats-file <path>]\n\
         \x20 ebpf_bench client --server <ip:port> --peer <ip:port> [--peer-ports <n>]\n\
         \x20                   [--client-ip <ip>] [--username <u>] [--password <p>] [--realm <r>]\n\
         \x20                   [--allocations <n>] [--threads <t>] [--frame-bytes 64|1024]\n\
         \x20                   [--payload-bytes <n>] [--duration <secs>] [--warmup-ms <ms>]\n\
         \x20                   [--drain-ms <ms>] [--batch-size <k>] [--window <w>]\n\
         \x20                   [--mode echo|sink] [--verify-integrity] [--netns <name>]\n\
         \x20                   [--steady-file <path>]\n\
         \x20 ebpf_bench rewrite-bench [--iterations <n>]"
    );
}

fn next_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn default_threads() -> usize {
    thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

fn parse_sockaddr_v4(raw: &str, flag: &str) -> Result<SocketAddrV4, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid {flag} {raw:?}: {e}"))?;
    match addr {
        SocketAddr::V4(v4) => Ok(v4),
        SocketAddr::V6(_) => Err(format!("{flag} requires an IPv4 socket address, got {raw}")),
    }
}

fn run_main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        "peer" => {
            let mut p = PeerArgs {
                bind_ip: Ipv4Addr::LOCALHOST,
                base_port: 45_555,
                ports: 1,
                threads: default_threads(),
                mode: TrafficMode::Echo,
                batch_size: 64,
                netns: None,
                duration_s: 0.0,
                stop_file: None,
                stats_file: None,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--bind-ip" => {
                        let v = next_arg(&args, &mut i, "--bind-ip")?;
                        p.bind_ip = v.parse().map_err(|e| format!("invalid --bind-ip: {e}"))?;
                    }
                    "--port" => {
                        let v = next_arg(&args, &mut i, "--port")?;
                        p.base_port = v.parse().map_err(|e| format!("invalid --port: {e}"))?;
                    }
                    "--ports" => {
                        let v = next_arg(&args, &mut i, "--ports")?;
                        p.ports = v.parse().map_err(|e| format!("invalid --ports: {e}"))?;
                    }
                    "--threads" => {
                        let v = next_arg(&args, &mut i, "--threads")?;
                        p.threads = v.parse().map_err(|e| format!("invalid --threads: {e}"))?;
                    }
                    "--mode" => {
                        let v = next_arg(&args, &mut i, "--mode")?;
                        p.mode = TrafficMode::parse(&v)?;
                    }
                    "--batch-size" => {
                        let v = next_arg(&args, &mut i, "--batch-size")?;
                        p.batch_size = v
                            .parse()
                            .map_err(|e| format!("invalid --batch-size: {e}"))?;
                    }
                    "--netns" => {
                        p.netns = Some(next_arg(&args, &mut i, "--netns")?);
                    }
                    "--duration" => {
                        let v = next_arg(&args, &mut i, "--duration")?;
                        p.duration_s = v.parse().map_err(|e| format!("invalid --duration: {e}"))?;
                    }
                    "--stop-file" => {
                        p.stop_file = Some(PathBuf::from(next_arg(&args, &mut i, "--stop-file")?));
                    }
                    "--stats-file" => {
                        p.stats_file =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--stats-file")?));
                    }
                    other => return Err(format!("unknown peer option: {other}")),
                }
                i += 1;
            }
            run_peer(p)
        }
        "client" => {
            let mut c = ClientArgs {
                server: SocketAddrV4::new(Ipv4Addr::new(10, 110, 1, 1), 3478),
                client_ip: Ipv4Addr::UNSPECIFIED,
                peer_ip: Ipv4Addr::new(10, 110, 2, 2),
                peer_port: 45_555,
                peer_ports: 1,
                username: "bench".to_owned(),
                password: "secret".to_owned(),
                realm: "test".to_owned(),
                allocations: 1,
                threads: default_threads(),
                frame_bytes: 64,
                payload_override: None,
                duration_s: 5.0,
                warmup_ms: 300,
                drain_ms: 50,
                batch_size: 32,
                window: 0,
                mode: TrafficMode::Echo,
                verify_integrity: false,
                netns: None,
                steady_file: None,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--server" => {
                        let v = next_arg(&args, &mut i, "--server")?;
                        c.server = parse_sockaddr_v4(&v, "--server")?;
                    }
                    "--client-ip" => {
                        let v = next_arg(&args, &mut i, "--client-ip")?;
                        c.client_ip = v.parse().map_err(|e| format!("invalid --client-ip: {e}"))?;
                    }
                    "--peer" => {
                        let v = next_arg(&args, &mut i, "--peer")?;
                        let p = parse_sockaddr_v4(&v, "--peer")?;
                        c.peer_ip = *p.ip();
                        c.peer_port = p.port();
                    }
                    "--peer-ports" => {
                        let v = next_arg(&args, &mut i, "--peer-ports")?;
                        c.peer_ports = v
                            .parse()
                            .map_err(|e| format!("invalid --peer-ports: {e}"))?;
                    }
                    "--username" => c.username = next_arg(&args, &mut i, "--username")?,
                    "--password" => c.password = next_arg(&args, &mut i, "--password")?,
                    "--realm" => c.realm = next_arg(&args, &mut i, "--realm")?,
                    "--allocations" => {
                        let v = next_arg(&args, &mut i, "--allocations")?;
                        c.allocations = v
                            .parse()
                            .map_err(|e| format!("invalid --allocations: {e}"))?;
                    }
                    "--threads" => {
                        let v = next_arg(&args, &mut i, "--threads")?;
                        c.threads = v.parse().map_err(|e| format!("invalid --threads: {e}"))?;
                    }
                    "--frame-bytes" => {
                        let v = next_arg(&args, &mut i, "--frame-bytes")?;
                        c.frame_bytes = v
                            .parse()
                            .map_err(|e| format!("invalid --frame-bytes: {e}"))?;
                    }
                    "--payload-bytes" => {
                        let v = next_arg(&args, &mut i, "--payload-bytes")?;
                        c.payload_override = Some(
                            v.parse()
                                .map_err(|e| format!("invalid --payload-bytes: {e}"))?,
                        );
                    }
                    "--duration" => {
                        let v = next_arg(&args, &mut i, "--duration")?;
                        c.duration_s = v.parse().map_err(|e| format!("invalid --duration: {e}"))?;
                    }
                    "--warmup-ms" => {
                        let v = next_arg(&args, &mut i, "--warmup-ms")?;
                        c.warmup_ms = v.parse().map_err(|e| format!("invalid --warmup-ms: {e}"))?;
                    }
                    "--drain-ms" => {
                        let v = next_arg(&args, &mut i, "--drain-ms")?;
                        c.drain_ms = v.parse().map_err(|e| format!("invalid --drain-ms: {e}"))?;
                    }
                    "--batch-size" => {
                        let v = next_arg(&args, &mut i, "--batch-size")?;
                        c.batch_size = v
                            .parse()
                            .map_err(|e| format!("invalid --batch-size: {e}"))?;
                    }
                    "--window" => {
                        let v = next_arg(&args, &mut i, "--window")?;
                        c.window = v.parse().map_err(|e| format!("invalid --window: {e}"))?;
                    }
                    "--mode" => {
                        let v = next_arg(&args, &mut i, "--mode")?;
                        c.mode = TrafficMode::parse(&v)?;
                    }
                    "--verify-integrity" => c.verify_integrity = true,
                    "--netns" => c.netns = Some(next_arg(&args, &mut i, "--netns")?),
                    "--steady-file" => {
                        c.steady_file =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--steady-file")?));
                    }
                    other => return Err(format!("unknown client option: {other}")),
                }
                i += 1;
            }
            run_client(c)
        }
        "rewrite-bench" => {
            let mut iterations = 100_000usize;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--iterations" => {
                        let v = next_arg(&args, &mut i, "--iterations")?;
                        iterations = v
                            .parse()
                            .map_err(|e| format!("invalid --iterations: {e}"))?;
                    }
                    other => return Err(format!("unknown rewrite-bench option: {other}")),
                }
                i += 1;
            }
            run_rewrite_bench(iterations)
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
}

fn main() {
    if let Err(err) = run_main() {
        eprintln!("ebpf_bench error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn rfc1321_md5_vectors() {
        assert_eq!(to_hex(&md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            to_hex(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            to_hex(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn rfc3174_sha1_and_rfc2202_hmac_sha1_vectors() {
        assert_eq!(
            to_hex(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // RFC 2202 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            to_hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn stun_message_and_frame_sizing_round_trip() {
        assert_eq!(payload_bytes_from_frame(64), 18);
        assert_eq!(payload_bytes_from_frame(1024), 978);

        let key = md5_digest(b"bench:test:secret");
        let txn = make_txn_id(7, 2);
        let msg = build_stun_message(
            0x0003,
            &[
                stun_attr(0x0019, &[17, 0, 0, 0]),
                stun_attr(0x0006, b"bench"),
                stun_attr(0x0014, b"test"),
                xor_peer_addr_attr(SocketAddrV4::new(Ipv4Addr::new(10, 110, 2, 2), 45_555)),
            ],
            Some(&key),
            txn,
        );
        let (mtype, attrs) = parse_stun_attrs(&msg).unwrap();
        assert_eq!(mtype, 0x0003);
        // 4 attributes + MESSAGE-INTEGRITY (0x0008)
        assert_eq!(attrs.len(), 5);
        assert_eq!(attrs[4].0, 0x0008);
        assert_eq!(attrs[4].1.len(), 20);
    }
}
