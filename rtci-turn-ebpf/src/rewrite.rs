//! Pure-Rust reference implementation of the eBPF packet-rewrite and RFC 1624
//! incremental checksum mathematics used in `bpf/turn_offload.c`.
//!
//! This module runs on all platforms (Linux, macOS, Windows, WASM, FreeBSD, iOS,
//! Android) so unit tests verify the exact incremental checksum and ChannelData
//! framing logic without needing a Linux kernel.

use std::net::Ipv4Addr;

use crate::abi::{
    CHANNEL_MAX, CHANNEL_MIN, ClientToPeerVal, PeerToClientVal, TURN_FLAG_ZERO_UDP_CSUM,
};

const ETH_LEN: usize = 14;
const IP_LEN: usize = 20;
const UDP_LEN: usize = 8;
const HDR_LEN: usize = ETH_LEN + IP_LEN + UDP_LEN;
const CD_LEN: usize = 4;

/// Folds a 32-bit one's-complement accumulator into a 16-bit checksum (RFC 1071).
#[inline]
#[must_use]
pub const fn csum_fold_16(mut csum: u32) -> u16 {
    csum = (csum & 0xFFFF) + (csum >> 16);
    csum = (csum & 0xFFFF) + (csum >> 16);
    !(csum as u16)
}

/// Computes the one's-complement sum of big-endian 16-bit words (native-endian
/// memory representation of `u16`, matching Linux `csum_partial`).
#[inline]
fn csum_partial_words(bytes: &[u8], mut seed: u32) -> u32 {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    for &[lo, hi] in pairs {
        let word = u16::from_ne_bytes([lo, hi]);
        seed = seed.wrapping_add(u32::from(word));
        seed = (seed & 0xFFFF) + (seed >> 16);
    }
    if let &[last] = remainder {
        let word = u16::from_ne_bytes([last, 0]);
        seed = seed.wrapping_add(u32::from(word));
        seed = (seed & 0xFFFF) + (seed >> 16);
    }
    seed
}

/// Pure-Rust equivalent of Linux `bpf_csum_diff(from, to, seed)` over slices of `__be32`.
#[must_use]
pub fn csum_diff_be32(from: &[u32], to: &[u32], seed: u32) -> u32 {
    let mut acc = seed;
    for &w in from {
        let inv = !w;
        acc = csum_partial_words(&inv.to_ne_bytes(), acc);
    }
    for &w in to {
        acc = csum_partial_words(&w.to_ne_bytes(), acc);
    }
    acc
}

/// Computes a full RFC 791 IPv4 header checksum (returned as `__sum16` in network byte order).
#[must_use]
pub fn ipv4_checksum_be(ip_hdr: &[u8; IP_LEN]) -> u16 {
    let mut copy = *ip_hdr;
    copy[10] = 0;
    copy[11] = 0;
    csum_fold_16(csum_partial_words(&copy, 0))
}

/// Computes a full RFC 768 UDP-over-IPv4 checksum (returned as `__sum16` in network byte order).
///
/// Maps a computed checksum of `0x0000` to `0xFFFF` per RFC 768.
#[must_use]
pub fn udp_ipv4_checksum_be(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = 17; // IPPROTO_UDP
    pseudo[10..12].copy_from_slice(&(udp_segment.len() as u16).to_be_bytes());

    let mut acc = csum_partial_words(&pseudo, 0);
    // Zero out the checksum field (bytes 6..8) before summing.
    let mut hdr = [0u8; UDP_LEN];
    hdr.copy_from_slice(&udp_segment[..UDP_LEN]);
    hdr[6] = 0;
    hdr[7] = 0;
    acc = csum_partial_words(&hdr, acc);
    acc = csum_partial_words(&udp_segment[UDP_LEN..], acc);
    let res = csum_fold_16(acc);
    if res == 0 { 0xFFFF } else { res }
}

/// Incremental RFC 1624 IPv4 header checksum update matching `update_ip_csum` in `turn_offload.c`.
#[must_use]
pub fn incremental_ip_csum_be(
    old_check_be: u16,
    old_tot_len_be: u16,
    new_tot_len_be: u16,
    old_saddr_be: u32,
    new_saddr_be: u32,
    old_daddr_be: u32,
    new_daddr_be: u32,
) -> u16 {
    let old_vals = [u32::from(old_tot_len_be), old_saddr_be, old_daddr_be];
    let new_vals = [u32::from(new_tot_len_be), new_saddr_be, new_daddr_be];
    let seed = (!u32::from(old_check_be)) & 0xFFFF;
    csum_fold_16(csum_diff_be32(&old_vals, &new_vals, seed))
}

/// Incremental RFC 1624 UDP checksum update matching `update_udp_csum` in `turn_offload.c`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn incremental_udp_csum_be(
    old_check_be: u16,
    flags: u16,
    old_saddr_be: u32,
    new_saddr_be: u32,
    old_daddr_be: u32,
    new_daddr_be: u32,
    old_sport_be: u16,
    new_sport_be: u16,
    old_dport_be: u16,
    new_dport_be: u16,
    old_len_be: u16,
    new_len_be: u16,
    old_cd0_be: u16,
    new_cd0_be: u16,
    old_cd1_be: u16,
    new_cd1_be: u16,
) -> u16 {
    if old_check_be == 0 || (flags & TURN_FLAG_ZERO_UDP_CSUM) != 0 {
        return 0;
    }

    let old_vals = [
        old_saddr_be,
        old_daddr_be,
        u32::from(old_sport_be) | (u32::from(old_dport_be) << 16),
        u32::from(old_len_be) | (u32::from(old_len_be) << 16),
        u32::from(old_cd0_be) | (u32::from(old_cd1_be) << 16),
    ];
    let new_vals = [
        new_saddr_be,
        new_daddr_be,
        u32::from(new_sport_be) | (u32::from(new_dport_be) << 16),
        u32::from(new_len_be) | (u32::from(new_len_be) << 16),
        u32::from(new_cd0_be) | (u32::from(new_cd1_be) << 16),
    ];

    let seed = (!u32::from(old_check_be)) & 0xFFFF;
    let res = csum_fold_16(csum_diff_be32(&old_vals, &new_vals, seed));
    if res == 0 { 0xFFFF } else { res }
}

/// Reference client-to-peer frame rewrite: strips the 4-byte TURN ChannelData header,
/// rewrites Eth/IPv4/UDP headers, and updates checksums incrementally.
#[must_use]
pub fn rewrite_client_to_peer(
    frame: &[u8],
    val: &ClientToPeerVal,
    smac: [u8; 6],
    dmac: [u8; 6],
) -> Option<Vec<u8>> {
    if frame.len() < HDR_LEN + CD_LEN {
        return None;
    }
    if frame[12..14] != [0x08, 0x00] || frame[ETH_LEN] != 0x45 || frame[ETH_LEN + 9] != 17 {
        return None;
    }
    let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
    let udp_len = u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);
    let cd_ch = u16::from_be_bytes([frame[HDR_LEN], frame[HDR_LEN + 1]]);
    let cd_len = u16::from_be_bytes([frame[HDR_LEN + 2], frame[HDR_LEN + 3]]);
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&cd_ch) {
        return None;
    }
    if usize::from(udp_len) != UDP_LEN + CD_LEN + usize::from(cd_len) {
        return None;
    }
    if frame.len() < ETH_LEN + usize::from(ip_tot_len) {
        return None;
    }

    let old_ip_check_be = u16::from_ne_bytes([frame[ETH_LEN + 10], frame[ETH_LEN + 11]]);
    let old_tot_len_be = u16::from_ne_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
    let new_tot_len_be = (ip_tot_len - 4).to_be();
    let old_saddr_be = u32::from_ne_bytes(frame[ETH_LEN + 12..ETH_LEN + 16].try_into().ok()?);
    let old_daddr_be = u32::from_ne_bytes(frame[ETH_LEN + 16..ETH_LEN + 20].try_into().ok()?);

    let old_sport_be = u16::from_ne_bytes([frame[ETH_LEN + IP_LEN], frame[ETH_LEN + IP_LEN + 1]]);
    let old_dport_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 2], frame[ETH_LEN + IP_LEN + 3]]);
    let old_udp_len_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);
    let new_udp_len_be = (udp_len - 4).to_be();
    let old_udp_check_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 6], frame[ETH_LEN + IP_LEN + 7]]);

    let cd0_be = u16::from_ne_bytes([frame[HDR_LEN], frame[HDR_LEN + 1]]);
    let cd1_be = u16::from_ne_bytes([frame[HDR_LEN + 2], frame[HDR_LEN + 3]]);

    let new_ip_check_be = incremental_ip_csum_be(
        old_ip_check_be,
        old_tot_len_be,
        new_tot_len_be,
        old_saddr_be,
        val.relay_ip,
        old_daddr_be,
        val.peer_ip,
    );
    let new_udp_check_be = incremental_udp_csum_be(
        old_udp_check_be,
        val.flags,
        old_saddr_be,
        val.relay_ip,
        old_daddr_be,
        val.peer_ip,
        old_sport_be,
        val.relay_port,
        old_dport_be,
        val.peer_port,
        old_udp_len_be,
        new_udp_len_be,
        cd0_be,
        0,
        cd1_be,
        0,
    );

    let payload = &frame[HDR_LEN + CD_LEN..HDR_LEN + CD_LEN + usize::from(cd_len)];
    let mut out = Vec::with_capacity(HDR_LEN + payload.len());
    out.extend_from_slice(&dmac);
    out.extend_from_slice(&smac);
    out.extend_from_slice(&[0x08, 0x00]);
    out.extend_from_slice(&frame[ETH_LEN..ETH_LEN + IP_LEN]);
    out[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&new_tot_len_be.to_ne_bytes());
    out[ETH_LEN + 10..ETH_LEN + 12].copy_from_slice(&new_ip_check_be.to_ne_bytes());
    out[ETH_LEN + 12..ETH_LEN + 16].copy_from_slice(&val.relay_ip.to_ne_bytes());
    out[ETH_LEN + 16..ETH_LEN + 20].copy_from_slice(&val.peer_ip.to_ne_bytes());
    out.extend_from_slice(&val.relay_port.to_ne_bytes());
    out.extend_from_slice(&val.peer_port.to_ne_bytes());
    out.extend_from_slice(&new_udp_len_be.to_ne_bytes());
    out.extend_from_slice(&new_udp_check_be.to_ne_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// Reference peer-to-client frame rewrite: prepends the 4-byte TURN ChannelData header,
/// rewrites Eth/IPv4/UDP headers, and updates checksums incrementally.
#[must_use]
pub fn rewrite_peer_to_client(
    frame: &[u8],
    val: &PeerToClientVal,
    smac: [u8; 6],
    dmac: [u8; 6],
) -> Option<Vec<u8>> {
    if frame.len() < HDR_LEN {
        return None;
    }
    if frame[12..14] != [0x08, 0x00] || frame[ETH_LEN] != 0x45 || frame[ETH_LEN + 9] != 17 {
        return None;
    }
    let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
    let udp_len = u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);
    if usize::from(udp_len) < UDP_LEN || ip_tot_len > u16::MAX - 4 || udp_len > u16::MAX - 4 {
        return None;
    }
    let payload_len = usize::from(udp_len) - UDP_LEN;
    if frame.len() < HDR_LEN + payload_len {
        return None;
    }

    let old_ip_check_be = u16::from_ne_bytes([frame[ETH_LEN + 10], frame[ETH_LEN + 11]]);
    let old_tot_len_be = u16::from_ne_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
    let new_tot_len_be = (ip_tot_len + 4).to_be();
    let old_saddr_be = u32::from_ne_bytes(frame[ETH_LEN + 12..ETH_LEN + 16].try_into().ok()?);
    let old_daddr_be = u32::from_ne_bytes(frame[ETH_LEN + 16..ETH_LEN + 20].try_into().ok()?);

    let old_sport_be = u16::from_ne_bytes([frame[ETH_LEN + IP_LEN], frame[ETH_LEN + IP_LEN + 1]]);
    let old_dport_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 2], frame[ETH_LEN + IP_LEN + 3]]);
    let old_udp_len_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);
    let new_udp_len_be = (udp_len + 4).to_be();
    let old_udp_check_be =
        u16::from_ne_bytes([frame[ETH_LEN + IP_LEN + 6], frame[ETH_LEN + IP_LEN + 7]]);

    let cd0_be = val.channel_num;
    let cd1_be = (payload_len as u16).to_be();

    let new_ip_check_be = incremental_ip_csum_be(
        old_ip_check_be,
        old_tot_len_be,
        new_tot_len_be,
        old_saddr_be,
        val.server_ip,
        old_daddr_be,
        val.client_ip,
    );
    let new_udp_check_be = incremental_udp_csum_be(
        old_udp_check_be,
        val.flags,
        old_saddr_be,
        val.server_ip,
        old_daddr_be,
        val.client_ip,
        old_sport_be,
        val.server_port,
        old_dport_be,
        val.client_port,
        old_udp_len_be,
        new_udp_len_be,
        0,
        cd0_be,
        0,
        cd1_be,
    );

    let payload = &frame[HDR_LEN..HDR_LEN + payload_len];
    let mut out = Vec::with_capacity(HDR_LEN + CD_LEN + payload.len());
    out.extend_from_slice(&dmac);
    out.extend_from_slice(&smac);
    out.extend_from_slice(&[0x08, 0x00]);
    out.extend_from_slice(&frame[ETH_LEN..ETH_LEN + IP_LEN]);
    out[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&new_tot_len_be.to_ne_bytes());
    out[ETH_LEN + 10..ETH_LEN + 12].copy_from_slice(&new_ip_check_be.to_ne_bytes());
    out[ETH_LEN + 12..ETH_LEN + 16].copy_from_slice(&val.server_ip.to_ne_bytes());
    out[ETH_LEN + 16..ETH_LEN + 20].copy_from_slice(&val.client_ip.to_ne_bytes());
    out.extend_from_slice(&val.server_port.to_ne_bytes());
    out.extend_from_slice(&val.client_port.to_ne_bytes());
    out.extend_from_slice(&new_udp_len_be.to_ne_bytes());
    out.extend_from_slice(&new_udp_check_be.to_ne_bytes());
    out.extend_from_slice(&cd0_be.to_ne_bytes());
    out.extend_from_slice(&cd1_be.to_ne_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_udp_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        compute_udp_csum: bool,
    ) -> Vec<u8> {
        let udp_len = (UDP_LEN + payload.len()) as u16;
        let ip_tot_len = (IP_LEN + usize::from(udp_len)) as u16;
        let mut ip = [0u8; IP_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&ip_tot_len.to_be_bytes());
        ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[8] = 64; // TTL
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src_ip.octets());
        ip[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = ipv4_checksum_be(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_ne_bytes());

        let mut udp = Vec::with_capacity(UDP_LEN + payload.len());
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        if compute_udp_csum {
            let udp_csum = udp_ipv4_checksum_be(src_ip, dst_ip, &udp);
            udp[6..8].copy_from_slice(&udp_csum.to_ne_bytes());
        }

        let mut frame = Vec::with_capacity(ETH_LEN + IP_LEN + udp.len());
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // dst mac
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // src mac
        frame.extend_from_slice(&[0x08, 0x00]); // ETH_P_IP
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&udp);
        frame
    }

    fn verify_frame_checksums(frame: &[u8], expected_src: Ipv4Addr, expected_dst: Ipv4Addr) {
        let ip_hdr: [u8; IP_LEN] = frame[ETH_LEN..ETH_LEN + IP_LEN].try_into().unwrap();
        let stored_ip = u16::from_ne_bytes([ip_hdr[10], ip_hdr[11]]);
        assert_eq!(
            stored_ip,
            ipv4_checksum_be(&ip_hdr),
            "IPv4 incremental checksum mismatch"
        );
        assert_eq!(&ip_hdr[12..16], &expected_src.octets());
        assert_eq!(&ip_hdr[16..20], &expected_dst.octets());

        let udp = &frame[ETH_LEN + IP_LEN..];
        let stored_udp = u16::from_ne_bytes([udp[6], udp[7]]);
        if stored_udp != 0 {
            assert_eq!(
                stored_udp,
                udp_ipv4_checksum_be(expected_src, expected_dst, udp),
                "UDP incremental checksum mismatch"
            );
        }
    }

    #[test]
    fn client_to_peer_and_peer_to_client_round_trip_checksums_exact() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(10, 10, 0, 1);
        let relay_ip = Ipv4Addr::new(10, 20, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 20, 0, 2);
        let client_port = 51234;
        let server_port = 3478;
        let relay_port = 50000;
        let peer_port = 40000;
        let channel = 0x4005u16;

        let c2p_val = ClientToPeerVal::new(relay_ip, peer_ip, relay_port, peer_port, 0);
        let p2c_val =
            PeerToClientVal::new(server_ip, client_ip, server_port, client_port, channel, 0);
        let smac = [0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01];
        let dmac = [0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x02];

        // Test empty, odd, even, and MTU-sized payloads.
        for len in [0usize, 1, 2, 3, 4, 5, 17, 64, 172, 1199, 1200, 1400] {
            let media: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();

            // Client -> TURN: ChannelData(channel, media)
            let mut cd = Vec::with_capacity(4 + media.len());
            cd.extend_from_slice(&channel.to_be_bytes());
            cd.extend_from_slice(&(media.len() as u16).to_be_bytes());
            cd.extend_from_slice(&media);

            let c2s_frame =
                build_udp_frame(client_ip, server_ip, client_port, server_port, &cd, true);
            let r2p_frame = rewrite_client_to_peer(&c2s_frame, &c2p_val, smac, dmac)
                .expect("valid C2P rewrite");
            verify_frame_checksums(&r2p_frame, relay_ip, peer_ip);
            assert_eq!(&r2p_frame[HDR_LEN..], media.as_slice());

            // Peer -> TURN: raw media payload -> TURN -> Client: ChannelData(channel, media)
            let p2r_frame = build_udp_frame(peer_ip, relay_ip, peer_port, relay_port, &media, true);
            let s2c_frame = rewrite_peer_to_client(&p2r_frame, &p2c_val, smac, dmac)
                .expect("valid P2C rewrite");
            verify_frame_checksums(&s2c_frame, server_ip, client_ip);
            assert_eq!(&s2c_frame[HDR_LEN..], cd.as_slice());
        }
    }

    #[test]
    fn zero_udp_checksum_is_preserved_and_flag_works() {
        let client_ip = Ipv4Addr::new(192, 0, 2, 10);
        let server_ip = Ipv4Addr::new(192, 0, 2, 1);
        let relay_ip = Ipv4Addr::new(198, 51, 100, 1);
        let peer_ip = Ipv4Addr::new(198, 51, 100, 20);
        let smac = [0x02, 0, 0, 0, 0, 1];
        let dmac = [0x02, 0, 0, 0, 0, 2];

        let mut cd = vec![0x40, 0x00, 0x00, 0x05];
        cd.extend_from_slice(b"hello");

        // Incoming UDP checksum == 0 stays 0.
        let frame_no_csum = build_udp_frame(client_ip, server_ip, 5000, 3478, &cd, false);
        let c2p = ClientToPeerVal::new(relay_ip, peer_ip, 55000, 6000, 0);
        let out = rewrite_client_to_peer(&frame_no_csum, &c2p, smac, dmac).unwrap();
        assert_eq!(&out[ETH_LEN + IP_LEN + 6..ETH_LEN + IP_LEN + 8], &[0, 0]);
        verify_frame_checksums(&out, relay_ip, peer_ip);

        // TURN_FLAG_ZERO_UDP_CSUM forces outgoing UDP checksum to 0.
        let frame_with_csum = build_udp_frame(client_ip, server_ip, 5000, 3478, &cd, true);
        let mut c2p_zero = c2p;
        c2p_zero.flags = TURN_FLAG_ZERO_UDP_CSUM;
        let out_zero = rewrite_client_to_peer(&frame_with_csum, &c2p_zero, smac, dmac).unwrap();
        assert_eq!(
            &out_zero[ETH_LEN + IP_LEN + 6..ETH_LEN + IP_LEN + 8],
            &[0, 0]
        );
        verify_frame_checksums(&out_zero, relay_ip, peer_ip);
    }

    #[test]
    fn rejects_non_channel_data_and_truncated_frames() {
        let client_ip = Ipv4Addr::new(10, 0, 0, 2);
        let server_ip = Ipv4Addr::new(10, 0, 0, 1);
        let c2p = ClientToPeerVal::new(
            Ipv4Addr::new(10, 0, 1, 1),
            Ipv4Addr::new(10, 0, 1, 2),
            50000,
            60000,
            0,
        );
        let smac = [0; 6];
        let dmac = [0; 6];

        // STUN Binding request (first two bits 0b00) must not be rewritten.
        let stun_frame =
            build_udp_frame(client_ip, server_ip, 5000, 3478, &[0x00, 0x01, 0, 0], true);
        assert!(rewrite_client_to_peer(&stun_frame, &c2p, smac, dmac).is_none());

        // Truncated ChannelData (claims 100 bytes, only 4 present).
        let trunc_frame = build_udp_frame(
            client_ip,
            server_ip,
            5000,
            3478,
            &[0x40, 0x00, 0x00, 0x64, 1, 2, 3, 4],
            true,
        );
        assert!(rewrite_client_to_peer(&trunc_frame, &c2p, smac, dmac).is_none());
    }
}
