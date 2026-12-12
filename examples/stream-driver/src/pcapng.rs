//! A pcapng writer for the plaintext an `rtci` connection captures
//! (`RTCPeerConnection::enable_plaintext_capture`, docs/observability.md), so that Wireshark
//! can read a call.
//!
//! **What it writes is the call in the clear**: media, RTCP and data channel messages. Keep
//! the file as you would the call.
//!
//! Each packet becomes an Enhanced Packet Block on one interface of link type `RAW` (101, a
//! bare IPv4 or IPv6 packet) with a synthetic IP header between the packet's 5-tuple
//! addresses: RTP and RTCP in UDP, SCTP directly in IP (protocol 132, its own ports in its
//! common header). The block's `epb_flags` says inbound or outbound, and a comment says what
//! the packet is. Times are the capture instants placed on the wall clock by one anchor the
//! application gives (an `Instant` and the `SystemTime` of the same moment); this module reads
//! no clock either.
//!
//! Wireshark decodes SCTP and the data channel protocol (DCEP, PPIDs 50 to 57) as it is. RTP
//! and RTCP over UDP on arbitrary ports need its heuristics turned on:
//!
//! ```text
//! wireshark --enable-heuristic rtp_udp --enable-heuristic rtcp_udp call.pcapng
//! ```
//!
//! (or *Analyze > Enabled Protocols*, `rtp_udp` and `rtcp_udp`; or *Decode As... RTP* on the
//! port). *Telephony > RTP > RTP Streams* then analyses the streams.
//!
//! ```no_run
//! # #[cfg(feature = "peer")]
//! # fn example(pc: &mut rtci::peer_connection::RTCPeerConnection) -> std::io::Result<()> {
//! use rtci_stream_driver::pcapng::PcapngWriter;
//! use std::time::{Instant, SystemTime};
//!
//! pc.enable_plaintext_capture(10_000); // the call's plaintext from here on
//! let file = std::io::BufWriter::new(std::fs::File::create("call.pcapng")?);
//! let mut pcap = PcapngWriter::new(file, Instant::now(), SystemTime::now())?;
//! // ... after each round of the connection's poll loop:
//! while let Some(packet) = pc.poll_plaintext_capture() {
//!     pcap.write_captured(&packet)?;
//! }
//! # Ok(())
//! # }
//! ```

use std::io::{self, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The link type of the interface: a raw IPv4 or IPv6 packet (`LINKTYPE_RAW`).
pub const LINKTYPE_RAW: u16 = 101;

const BLOCK_SECTION_HEADER: u32 = 0x0A0D_0D0A;
const BLOCK_INTERFACE_DESCRIPTION: u32 = 0x0000_0001;
const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const OPT_END: u16 = 0;
const OPT_COMMENT: u16 = 1;
const OPT_SHB_USERAPPL: u16 = 4;
const OPT_IF_NAME: u16 = 2;
const OPT_IF_TSRESOL: u16 = 9;
const OPT_EPB_FLAGS: u16 = 2;
const IP_PROTOCOL_UDP: u8 = 17;
const IP_PROTOCOL_SCTP: u8 = 132;

/// What a packet is carried in, in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PcapngPayload {
    /// RTP or RTCP: in UDP between the two addresses' ports.
    Udp,
    /// An SCTP packet: directly in IP; its common header has its own ports.
    Sctp,
}

/// One packet to write.
#[derive(Debug, Clone, Copy)]
pub struct PcapngPacket<'a> {
    /// When it was captured, on the application's clock.
    pub now: Instant,
    /// Received (`true`) or sent.
    pub inbound: bool,
    /// What it is carried in.
    pub payload: PcapngPayload,
    /// The sender's address.
    pub source: SocketAddr,
    /// The receiver's address.
    pub destination: SocketAddr,
    /// The packet.
    pub data: &'a [u8],
    /// A comment for the block (Wireshark shows it with the packet).
    pub comment: Option<&'a str>,
}

/// Writes a pcapng file: a section header and one interface description at creation, then a
/// block per packet.
#[derive(Debug)]
pub struct PcapngWriter<W: Write> {
    out: W,
    anchor: Instant,
    anchor_since_epoch: Duration,
}

impl<W: Write> PcapngWriter<W> {
    /// Starts a file on `out`. `anchor` and `anchor_wall` are the same moment on the
    /// application's monotonic clock and on the wall clock: every packet's time is placed
    /// relative to them.
    pub fn new(mut out: W, anchor: Instant, anchor_wall: SystemTime) -> io::Result<Self> {
        let mut options = Vec::new();
        put_option(&mut options, OPT_SHB_USERAPPL, b"rtci-stream-driver");
        put_option(&mut options, OPT_END, &[]);
        let mut body = Vec::new();
        body.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        // Section length unknown.
        body.extend_from_slice(&(-1i64).to_le_bytes());
        body.extend_from_slice(&options);
        write_block(&mut out, BLOCK_SECTION_HEADER, &body)?;

        let mut options = Vec::new();
        put_option(&mut options, OPT_IF_NAME, b"rtci-plaintext");
        // Microseconds (10^-6), the default, said explicitly.
        put_option(&mut options, OPT_IF_TSRESOL, &[6]);
        put_option(&mut options, OPT_END, &[]);
        let mut body = Vec::new();
        body.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        // No snapshot length limit.
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&options);
        write_block(&mut out, BLOCK_INTERFACE_DESCRIPTION, &body)?;

        Ok(Self {
            out,
            anchor,
            anchor_since_epoch: anchor_wall.duration_since(UNIX_EPOCH).unwrap_or_default(),
        })
    }

    /// Writes one packet. Fails with `InvalidInput` for a packet too large for an IP packet.
    pub fn write_packet(&mut self, packet: &PcapngPacket<'_>) -> io::Result<()> {
        let ip = ip_packet(packet)?;
        let since_epoch = if packet.now >= self.anchor {
            self.anchor_since_epoch + packet.now.duration_since(self.anchor)
        } else {
            self.anchor_since_epoch
                .saturating_sub(self.anchor.duration_since(packet.now))
        };
        let micros = u64::try_from(since_epoch.as_micros()).unwrap_or(u64::MAX);
        let length = u32::try_from(ip.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;

        let mut options = Vec::new();
        // epb_flags bits 0-1: 01 inbound, 10 outbound.
        let flags: u32 = if packet.inbound { 0b01 } else { 0b10 };
        put_option(&mut options, OPT_EPB_FLAGS, &flags.to_le_bytes());
        if let Some(comment) = packet.comment {
            put_option(&mut options, OPT_COMMENT, comment.as_bytes());
        }
        put_option(&mut options, OPT_END, &[]);

        let mut body = Vec::with_capacity(20 + ip.len() + 3 + options.len());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&((micros >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(micros as u32).to_le_bytes());
        body.extend_from_slice(&length.to_le_bytes());
        body.extend_from_slice(&length.to_le_bytes());
        body.extend_from_slice(&ip);
        body.resize(body.len().next_multiple_of(4), 0);
        body.extend_from_slice(&options);
        write_block(&mut self.out, BLOCK_ENHANCED_PACKET, &body)
    }

    /// Writes a packet `RTCPeerConnection::poll_plaintext_capture` handed out: inbound from the
    /// peer's address to the local one, outbound the other way; RTP and RTCP in UDP, SCTP in
    /// IP.
    #[cfg(feature = "peer")]
    pub fn write_captured(
        &mut self,
        packet: &rtci::observability::RTCCapturedPacket,
    ) -> io::Result<()> {
        use rtci::observability::{RTCCaptureDirection, RTCCapturedKind};
        let inbound = packet.direction == RTCCaptureDirection::Inbound;
        let (source, destination) = if inbound {
            (packet.transport.peer_addr, packet.transport.local_addr)
        } else {
            (packet.transport.local_addr, packet.transport.peer_addr)
        };
        let (payload, comment) = match packet.kind {
            RTCCapturedKind::Rtp => (PcapngPayload::Udp, "rtci plaintext: RTP"),
            RTCCapturedKind::Rtcp => (PcapngPayload::Udp, "rtci plaintext: RTCP"),
            RTCCapturedKind::Sctp => (PcapngPayload::Sctp, "rtci plaintext: SCTP over DTLS"),
            _ => (PcapngPayload::Udp, "rtci plaintext"),
        };
        self.write_packet(&PcapngPacket {
            now: packet.now,
            inbound,
            payload,
            source,
            destination,
            data: &packet.data,
            comment: Some(comment),
        })
    }

    /// Flushes the writer.
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    /// Flushes and returns the writer.
    pub fn into_inner(mut self) -> io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

fn put_option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn write_block(out: &mut impl Write, block_type: u32, body: &[u8]) -> io::Result<()> {
    let total = u32::try_from(12 + body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "block too large"))?;
    out.write_all(&block_type.to_le_bytes())?;
    out.write_all(&total.to_le_bytes())?;
    out.write_all(body)?;
    out.write_all(&total.to_le_bytes())
}

/// Both addresses in one family: IPv4 when both are, else IPv6 (an IPv4 address mapped).
fn same_family(source: IpAddr, destination: IpAddr) -> (IpAddr, IpAddr) {
    let v6 = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        v6 => v6,
    };
    match (source, destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => (source, destination),
        _ => (v6(source), v6(destination)),
    }
}

/// The packet in its synthetic IP (and UDP) headers.
fn ip_packet(packet: &PcapngPacket<'_>) -> io::Result<Vec<u8>> {
    let too_large = || io::Error::new(io::ErrorKind::InvalidInput, "packet too large");
    let (protocol, transport) = match packet.payload {
        PcapngPayload::Udp => {
            let length = u16::try_from(8 + packet.data.len()).map_err(|_| too_large())?;
            let mut udp = Vec::with_capacity(8 + packet.data.len());
            udp.extend_from_slice(&packet.source.port().to_be_bytes());
            udp.extend_from_slice(&packet.destination.port().to_be_bytes());
            udp.extend_from_slice(&length.to_be_bytes());
            udp.extend_from_slice(&[0, 0]);
            udp.extend_from_slice(packet.data);
            (IP_PROTOCOL_UDP, udp)
        }
        PcapngPayload::Sctp => (IP_PROTOCOL_SCTP, packet.data.to_vec()),
    };
    let (source, destination) = same_family(packet.source.ip(), packet.destination.ip());
    let mut ip = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = u16::try_from(20 + transport.len()).map_err(|_| too_large())?;
            let mut header = vec![0x45, 0];
            header.extend_from_slice(&total.to_be_bytes());
            // Identification 0, don't fragment.
            header.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            let checksum = internet_checksum(&[&header]);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            header
        }
        (source, destination) => {
            let to_v6 = |ip: IpAddr| match ip {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let (source, destination): (Ipv6Addr, Ipv6Addr) = (to_v6(source), to_v6(destination));
            let payload = u16::try_from(transport.len()).map_err(|_| too_large())?;
            let mut header = vec![0x60, 0, 0, 0];
            header.extend_from_slice(&payload.to_be_bytes());
            header.extend_from_slice(&[protocol, 64]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            header
        }
    };
    let header_len = ip.len();
    ip.extend_from_slice(&transport);
    if protocol == IP_PROTOCOL_UDP {
        let checksum = udp_checksum(&ip[..header_len], &ip[header_len..]);
        ip[header_len + 6..header_len + 8].copy_from_slice(&checksum.to_be_bytes());
    }
    Ok(ip)
}

/// The UDP checksum over the pseudo-header of `ip_header` (RFC 768, RFC 8200 section 8.1); 0
/// computed is sent as 0xffff.
fn udp_checksum(ip_header: &[u8], udp: &[u8]) -> u16 {
    let length = (udp.len() as u32).to_be_bytes();
    let checksum = if ip_header[0] >> 4 == 4 {
        let pseudo = [0, IP_PROTOCOL_UDP, length[2], length[3]];
        internet_checksum(&[&ip_header[12..20], &pseudo, udp])
    } else {
        let pseudo = [
            length[0],
            length[1],
            length[2],
            length[3],
            0,
            0,
            0,
            IP_PROTOCOL_UDP,
        ];
        internet_checksum(&[&ip_header[8..40], &pseudo, udp])
    };
    if checksum == 0 { 0xffff } else { checksum }
}

/// The ones' complement of the ones' complement sum of `parts` as one byte string (RFC 1071).
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in part.iter() {
            match odd.take() {
                Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
                None => odd = Some(byte),
            }
        }
    }
    if let Some(high) = odd {
        sum += u32::from(u16::from_be_bytes([high, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The blocks of a file: (type, body).
    fn blocks(file: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut blocks = Vec::new();
        let mut at = 0;
        while at < file.len() {
            let word = |i: usize| u32::from_le_bytes(file[i..i + 4].try_into().unwrap());
            let block_type = word(at);
            let total = word(at + 4) as usize;
            assert_eq!(total % 4, 0, "blocks are 32-bit aligned");
            assert_eq!(word(at + total - 4) as usize, total, "trailing length");
            blocks.push((block_type, file[at + 8..at + total - 4].to_vec()));
            at += total;
        }
        assert_eq!(at, file.len());
        blocks
    }

    /// The options after `skip` bytes of a block body: (code, value).
    fn options(body: &[u8], skip: usize) -> Vec<(u16, Vec<u8>)> {
        let mut options = Vec::new();
        let mut at = skip;
        loop {
            let code = u16::from_le_bytes([body[at], body[at + 1]]);
            let length = u16::from_le_bytes([body[at + 2], body[at + 3]]) as usize;
            if code == OPT_END {
                assert_eq!(at + 4, body.len(), "end of options ends the block");
                return options;
            }
            options.push((code, body[at + 4..at + 4 + length].to_vec()));
            at += 4 + length.next_multiple_of(4);
        }
    }

    fn written(packets: &[PcapngPacket<'_>], anchor: Instant) -> Vec<u8> {
        let wall = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut writer = PcapngWriter::new(Vec::new(), anchor, wall).unwrap();
        for packet in packets {
            writer.write_packet(packet).unwrap();
        }
        writer.into_inner().unwrap()
    }

    #[test]
    fn the_file_starts_with_a_section_header_and_a_raw_ip_interface() {
        let file = written(&[], Instant::now());
        let blocks = blocks(&file);
        assert_eq!(blocks.len(), 2);
        let (block_type, shb) = &blocks[0];
        assert_eq!(*block_type, BLOCK_SECTION_HEADER);
        assert_eq!(shb[0..4], BYTE_ORDER_MAGIC.to_le_bytes());
        assert_eq!(shb[4..8], [1, 0, 0, 0], "version 1.0");
        assert_eq!(shb[8..16], [0xff; 8], "section length unknown");
        assert_eq!(
            options(shb, 16),
            vec![(OPT_SHB_USERAPPL, b"rtci-stream-driver".to_vec())]
        );
        let (block_type, idb) = &blocks[1];
        assert_eq!(*block_type, BLOCK_INTERFACE_DESCRIPTION);
        assert_eq!(idb[0..2], LINKTYPE_RAW.to_le_bytes());
        assert_eq!(
            options(idb, 8),
            vec![
                (OPT_IF_NAME, b"rtci-plaintext".to_vec()),
                (OPT_IF_TSRESOL, vec![6]),
            ]
        );
    }

    /// An RTP packet in UDP in IPv4: valid header and UDP checksums, the addresses and ports
    /// of the 5-tuple, the time on the anchor's wall clock, the direction flag and comment.
    #[test]
    fn a_udp_packet_over_ipv4_has_valid_headers() {
        let anchor = Instant::now();
        let data = b"\x80\x60\x00\x01rtp payload, odd length";
        let file = written(
            &[PcapngPacket {
                now: anchor + Duration::from_micros(1_500_250),
                inbound: true,
                payload: PcapngPayload::Udp,
                source: "192.0.2.1:5004".parse().unwrap(),
                destination: "198.51.100.7:6000".parse().unwrap(),
                data,
                comment: Some("rtci plaintext: RTP"),
            }],
            anchor,
        );
        let blocks = blocks(&file);
        let (block_type, epb) = &blocks[2];
        assert_eq!(*block_type, BLOCK_ENHANCED_PACKET);
        let word = |i: usize| u32::from_le_bytes(epb[i..i + 4].try_into().unwrap());
        assert_eq!(word(0), 0, "interface 0");
        let micros = (u64::from(word(4)) << 32) | u64::from(word(8));
        assert_eq!(micros, 1_700_000_001_500_250);
        let length = word(12) as usize;
        assert_eq!(length, word(16) as usize);
        assert_eq!(length, 20 + 8 + data.len());
        let ip = &epb[20..20 + length];
        assert_eq!(ip[0], 0x45);
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]) as usize, length);
        assert_eq!(ip[9], IP_PROTOCOL_UDP);
        assert_eq!(internet_checksum(&[&ip[..20]]), 0, "IPv4 header checksum");
        assert_eq!(ip[12..16], [192, 0, 2, 1]);
        assert_eq!(ip[16..20], [198, 51, 100, 7]);
        let udp = &ip[20..];
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), 5004);
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 6000);
        assert_eq!(
            u16::from_be_bytes([udp[4], udp[5]]) as usize,
            8 + data.len()
        );
        assert_ne!(u16::from_be_bytes([udp[6], udp[7]]), 0, "a checksum is set");
        let pseudo = [0, IP_PROTOCOL_UDP, 0, udp.len() as u8];
        assert_eq!(
            internet_checksum(&[&ip[12..20], &pseudo, udp]),
            0,
            "UDP checksum"
        );
        assert_eq!(&udp[8..], data);
        assert_eq!(
            options(epb, 20 + length.next_multiple_of(4)),
            vec![
                (OPT_EPB_FLAGS, 1u32.to_le_bytes().to_vec()),
                (OPT_COMMENT, b"rtci plaintext: RTP".to_vec()),
            ]
        );
    }

    /// SCTP goes directly in IP, here IPv6, outbound; a packet captured before the anchor is
    /// placed before it.
    #[test]
    fn an_sctp_packet_over_ipv6_goes_directly_in_ip() {
        let anchor = Instant::now() + Duration::from_secs(10);
        let data = [0x13, 0x88, 0x13, 0x88, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0xdd];
        let file = written(
            &[PcapngPacket {
                now: anchor - Duration::from_secs(2),
                inbound: false,
                payload: PcapngPayload::Sctp,
                source: "[2001:db8::1]:9".parse().unwrap(),
                destination: "[2001:db8::2]:10".parse().unwrap(),
                data: &data,
                comment: None,
            }],
            anchor,
        );
        let blocks = blocks(&file);
        let epb = &blocks[2].1;
        let word = |i: usize| u32::from_le_bytes(epb[i..i + 4].try_into().unwrap());
        let micros = (u64::from(word(4)) << 32) | u64::from(word(8));
        assert_eq!(micros, 1_699_999_998_000_000);
        let length = word(12) as usize;
        assert_eq!(length, 40 + data.len());
        let ip = &epb[20..20 + length];
        assert_eq!(ip[0] >> 4, 6);
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]) as usize, data.len());
        assert_eq!(ip[6], IP_PROTOCOL_SCTP);
        assert_eq!(
            ip[8..24],
            "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&ip[40..], &data);
        assert_eq!(
            options(epb, 20 + length.next_multiple_of(4)),
            vec![(OPT_EPB_FLAGS, 2u32.to_le_bytes().to_vec())]
        );
    }

    /// Mixed families become IPv6 with the IPv4 address mapped; the UDP checksum is over the
    /// IPv6 pseudo-header.
    #[test]
    fn mixed_families_are_written_as_ipv6() {
        let anchor = Instant::now();
        let data = b"rtcp";
        let file = written(
            &[PcapngPacket {
                now: anchor,
                inbound: true,
                payload: PcapngPayload::Udp,
                source: "0.0.0.0:0".parse().unwrap(),
                destination: "[2001:db8::2]:10".parse().unwrap(),
                data,
                comment: None,
            }],
            anchor,
        );
        let epb = &blocks(&file)[2].1;
        let length = u32::from_le_bytes(epb[12..16].try_into().unwrap()) as usize;
        let ip = &epb[20..20 + length];
        assert_eq!(ip[0] >> 4, 6);
        assert_eq!(
            ip[8..24],
            std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets()
        );
        let udp = &ip[40..];
        let pseudo = [0, 0, 0, udp.len() as u8, 0, 0, 0, IP_PROTOCOL_UDP];
        assert_eq!(internet_checksum(&[&ip[8..40], &pseudo, udp]), 0);
    }

    #[test]
    fn a_packet_too_large_for_ip_is_refused() {
        let anchor = Instant::now();
        let data = vec![0u8; 70_000];
        let mut writer =
            PcapngWriter::new(Vec::new(), anchor, UNIX_EPOCH + Duration::from_secs(1)).unwrap();
        let error = writer
            .write_packet(&PcapngPacket {
                now: anchor,
                inbound: true,
                payload: PcapngPayload::Udp,
                source: "192.0.2.1:1".parse().unwrap(),
                destination: "192.0.2.2:2".parse().unwrap(),
                data: &data,
                comment: None,
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    /// RFC 1071's example: the checksum of 00 01 f2 03 f4 f5 f6 f7 is !0xddf2.
    #[test]
    fn the_internet_checksum_is_rfc_1071s() {
        assert_eq!(
            internet_checksum(&[&[0x00, 0x01, 0xf2], &[0x03, 0xf4, 0xf5, 0xf6, 0xf7]]),
            !0xddf2
        );
    }

    /// A captured packet of the connection: inbound from the peer to the local address,
    /// outbound the other way, SCTP in IP.
    #[cfg(feature = "peer")]
    #[test]
    fn captured_packets_take_their_direction_and_kind() {
        use rtci::observability::{RTCCaptureDirection, RTCCapturedKind, RTCCapturedPacket};
        let anchor = Instant::now();
        let transport = shared::TransportContext {
            local_addr: "192.0.2.1:5000".parse().unwrap(),
            peer_addr: "192.0.2.2:6000".parse().unwrap(),
            ..Default::default()
        };
        let mut writer =
            PcapngWriter::new(Vec::new(), anchor, UNIX_EPOCH + Duration::from_secs(1)).unwrap();
        for (direction, kind) in [
            (RTCCaptureDirection::Inbound, RTCCapturedKind::Rtp),
            (RTCCaptureDirection::Outbound, RTCCapturedKind::Sctp),
        ] {
            writer
                .write_captured(&RTCCapturedPacket {
                    now: anchor,
                    direction,
                    kind,
                    transport,
                    data: bytes::Bytes::from_static(b"\x13\x88\x13\x88plaintext"),
                })
                .unwrap();
        }
        let file = writer.into_inner().unwrap();
        let blocks = blocks(&file);
        let ip_of = |epb: &[u8]| {
            let length = u32::from_le_bytes(epb[12..16].try_into().unwrap()) as usize;
            epb[20..20 + length].to_vec()
        };
        let inbound = ip_of(&blocks[2].1);
        assert_eq!(inbound[9], IP_PROTOCOL_UDP);
        assert_eq!(inbound[12..16], [192, 0, 2, 2], "from the peer");
        assert_eq!(u16::from_be_bytes([inbound[22], inbound[23]]), 5000);
        let outbound = ip_of(&blocks[3].1);
        assert_eq!(outbound[9], IP_PROTOCOL_SCTP);
        assert_eq!(outbound[12..16], [192, 0, 2, 1], "from this side");
        assert_eq!(&outbound[20..], b"\x13\x88\x13\x88plaintext");
    }
}
