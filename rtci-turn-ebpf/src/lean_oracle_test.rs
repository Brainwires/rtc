//! Differential oracle tests comparing `rtci-turn-ebpf`'s RFC 1624 incremental
//! IPv4/UDP checksums and TURN ChannelData frame rewrites against the formally
//! verified Lean 4 specification (`formal/lean/RtciFormal/TurnEbpf.lean` via
//! `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::abi::{
    CHANNEL_MAX, CHANNEL_MIN, ClientToPeerVal, PeerToClientVal, TURN_FLAG_STATIC_L2,
    TURN_FLAG_ZERO_UDP_CSUM,
};
use crate::rewrite::{
    incremental_ip_csum_be, incremental_udp_csum_be, ipv4_checksum_be, rewrite_client_to_peer,
    rewrite_peer_to_client, udp_ipv4_checksum_be,
};
use crate::{ChannelOffloadRoute, OffloadError};

const ETH_LEN: usize = 14;
const IP_LEN: usize = 20;
const UDP_LEN: usize = 8;
const HDR_LEN: usize = ETH_LEN + IP_LEN + UDP_LEN;

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    fn gen_range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

fn find_oracle() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RTCI_LEAN_ORACLE") {
        let p = PathBuf::from(&path);
        assert!(
            p.exists(),
            "RTCI_LEAN_ORACLE={path} was set but does not exist"
        );
        return Some(p);
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../formal/lean/.lake/build/bin/rtci-oracle");
    fallback.exists().then_some(fallback)
}

fn run_oracle_batch(oracle: &PathBuf, commands: &[String]) -> Vec<String> {
    let mut child = Command::new(oracle)
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn rtci-oracle");

    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");

    let lines = std::thread::scope(|s| {
        s.spawn(move || {
            let mut writer = BufWriter::new(stdin);
            for cmd in commands {
                writeln!(writer, "{cmd}").expect("write command");
            }
            writer.flush().expect("flush commands");
        });

        BufReader::new(stdout)
            .lines()
            .map(|l| l.expect("read oracle line"))
            .collect::<Vec<String>>()
    });

    let status = child.wait().expect("wait rtci-oracle");
    assert!(status.success(), "rtci-oracle exited with {status}");
    assert_eq!(lines.len(), commands.len(), "oracle line count mismatch");
    lines
}

fn build_udp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    compute_udp_csum: bool,
    id: u16,
) -> Vec<u8> {
    let udp_len = (UDP_LEN + payload.len()) as u16;
    let ip_tot_len = (IP_LEN + usize::from(udp_len)) as u16;
    let mut ip = [0u8; IP_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_tot_len.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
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
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x08, 0x00]);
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

fn random_nonzero_ipv4(rng: &mut SplitMix64) -> Ipv4Addr {
    let raw = rng.next_u32() | 0x0100_0001;
    Ipv4Addr::from(raw)
}

#[test]
fn lean_oracle_turn_ebpf_boundary_checksums_and_lengths() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_turn_ebpf_boundary_checksums_and_lengths (rtci-oracle not built)"
        );
        return;
    };

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    // 1. Boundary IPv4 incremental checksums (including 0x0000 and 0xFFFF edge values).
    let ip_checks: &[u16] = &[0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    let ip_lens: &[(u16, u16)] = &[
        (0x0000, 0x0000),
        (28u16.to_be(), 24u16.to_be()),
        (1500u16.to_be(), 1496u16.to_be()),
        (0xFFFF, 0x0000),
    ];
    for &old_c in ip_checks {
        for &(old_len, new_len) in ip_lens {
            let old_s = 0x0A00_0001u32;
            let new_s = 0xC633_6401u32;
            let old_d = 0x0A00_0002u32;
            let new_d = 0xCB00_7102u32;
            let res = incremental_ip_csum_be(old_c, old_len, new_len, old_s, new_s, old_d, new_d);
            commands.push(format!(
                "turn-ip-csum {old_c} {old_len} {new_len} {old_s} {new_s} {old_d} {new_d}"
            ));
            rust_outputs.push(res.to_string());
        }
    }

    // 2. Boundary UDP incremental checksums: old_check == 0, TURN_FLAG_ZERO_UDP_CSUM,
    //    TURN_FLAG_STATIC_L2, and 0x0000 -> 0xFFFF RFC 768 mapping.
    let udp_cases: &[(u16, u16, u16, u16)] = &[
        // old_check == 0 always stays 0
        (0x0000, 0, 12u16.to_be(), 8u16.to_be()),
        // TURN_FLAG_ZERO_UDP_CSUM forces 0
        (0x1234, TURN_FLAG_ZERO_UDP_CSUM, 12u16.to_be(), 8u16.to_be()),
        // Combined flags with ZERO bit forces 0
        (
            0xFFFF,
            TURN_FLAG_STATIC_L2 | TURN_FLAG_ZERO_UDP_CSUM,
            100u16.to_be(),
            96u16.to_be(),
        ),
        // STATIC_L2 alone preserves non-zero checksum
        (0xFFFF, TURN_FLAG_STATIC_L2, 100u16.to_be(), 100u16.to_be()),
        // Identity update on 0xFFFF yields raw fold 0x0000 -> mapped to 0xFFFF
        (0xFFFF, 0, 0x1234, 0x1234),
        // Checksum 0x0001 with unchanged fields stays 0x0001
        (0x0001, 0, 0x0000, 0x0000),
    ];
    for &(old_c, flags, old_len, new_len) in udp_cases {
        let res = incremental_udp_csum_be(
            old_c,
            flags,
            0x0102_0304,
            0x0102_0304,
            0x0506_0708,
            0x0506_0708,
            0x1111,
            0x1111,
            0x2222,
            0x2222,
            old_len,
            new_len,
            0,
            0,
            0,
            0,
        );
        if old_c == 0 || (flags & TURN_FLAG_ZERO_UDP_CSUM) != 0 {
            assert_eq!(res, 0);
        } else {
            assert_ne!(res, 0);
        }
        commands.push(format!(
            "turn-udp-csum {old_c} {flags} {} {} {} {} {} {} {} {} {old_len} {new_len} 0 0 0 0",
            0x0102_0304u32,
            0x0102_0304u32,
            0x0506_0708u32,
            0x0506_0708u32,
            0x1111u16,
            0x1111u16,
            0x2222u16,
            0x2222u16
        ));
        rust_outputs.push(res.to_string());
    }

    // 3. Boundary ChannelData length & channel-number checks (C2P and P2C).
    let client = Ipv4Addr::new(10, 0, 0, 2);
    let server = Ipv4Addr::new(10, 0, 0, 1);
    let relay = Ipv4Addr::new(10, 0, 1, 1);
    let peer = Ipv4Addr::new(10, 0, 1, 2);
    let c2p_val = ClientToPeerVal::new(relay, peer, 50000, 60000, 0);
    let smac = [0x02, 0, 0, 0, 0, 1];
    let dmac = [0x02, 0, 0, 0, 0, 2];

    let c2p_boundaries: &[(u16, u16, usize)] = &[
        (0x0001, 0, 0),          // STUN Binding (0b00)
        (CHANNEL_MIN - 1, 0, 0), // 0x3FFF invalid
        (CHANNEL_MIN, 0, 0),     // 0x4000 valid empty payload
        (CHANNEL_MIN, 1, 1),     // odd 1-byte payload
        (CHANNEL_MAX, 16, 16),   // 0x7FFF valid
        (CHANNEL_MAX + 1, 4, 4), // 0x8000 RTP invalid
        (0xFFFF, 4, 4),          // 0xFFFF invalid
        (CHANNEL_MIN, 10, 4),    // cd_len mismatch (claims 10, actual 4)
        (CHANNEL_MIN, 2, 4),     // cd_len mismatch (claims 2, actual 4)
    ];
    for &(ch, claimed_cd_len, actual_media_len) in c2p_boundaries {
        let mut cd = Vec::with_capacity(4 + actual_media_len);
        cd.extend_from_slice(&ch.to_be_bytes());
        cd.extend_from_slice(&claimed_cd_len.to_be_bytes());
        cd.extend(std::iter::repeat_n(0x5Au8, actual_media_len));

        let frame = build_udp_frame(client, server, 51000, 3478, &cd, true, 0x1001);
        let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
        let udp_len =
            u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);

        commands.push(format!(
            "turn-lengths-c2p {ip_tot_len} {udp_len} {ch} {claimed_cd_len}"
        ));
        match rewrite_client_to_peer(&frame, &c2p_val, smac, dmac) {
            None => rust_outputs.push("none".to_owned()),
            Some(out) => {
                verify_frame_checksums(&out, relay, peer);
                let out_ip = u16::from_be_bytes([out[ETH_LEN + 2], out[ETH_LEN + 3]]);
                let out_udp =
                    u16::from_be_bytes([out[ETH_LEN + IP_LEN + 4], out[ETH_LEN + IP_LEN + 5]]);
                let payload_len = out.len() - HDR_LEN;
                rust_outputs.push(format!("ok {out_ip} {out_udp} {payload_len}"));
            }
        }
    }

    // ChannelOffloadRoute::to_abi rejects invalid channels just like turn-lengths-p2c.
    for bad_ch in [0x0000u16, 0x0001, CHANNEL_MIN - 1, CHANNEL_MAX + 1, 0xFFFF] {
        let route = ChannelOffloadRoute::new(
            SocketAddrV4::new(client, 51000),
            SocketAddrV4::new(server, 3478),
            SocketAddrV4::new(relay, 50000),
            SocketAddrV4::new(peer, 60000),
            bad_ch,
            0,
        );
        assert!(matches!(
            route.to_abi(),
            Err(OffloadError::InvalidChannel { channel }) if channel == bad_ch
        ));
    }

    // P2C boundary cases: empty payload, odd payload, udp_len < 8, ip_tot_len > 65531.
    let p2c_val = PeerToClientVal::new(server, client, 3478, 51000, CHANNEL_MIN, 0);
    for media_len in [0usize, 1, 2, 3, 1400] {
        let media = vec![0xA5u8; media_len];
        let frame = build_udp_frame(peer, relay, 60000, 50000, &media, true, 0x2002);
        let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
        let udp_len =
            u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);
        commands.push(format!(
            "turn-lengths-p2c {ip_tot_len} {udp_len} {CHANNEL_MIN}"
        ));
        match rewrite_peer_to_client(&frame, &p2c_val, smac, dmac) {
            None => rust_outputs.push("none".to_owned()),
            Some(out) => {
                verify_frame_checksums(&out, server, client);
                let out_ip = u16::from_be_bytes([out[ETH_LEN + 2], out[ETH_LEN + 3]]);
                let out_udp =
                    u16::from_be_bytes([out[ETH_LEN + IP_LEN + 4], out[ETH_LEN + IP_LEN + 5]]);
                let cd_len = u16::from_be_bytes([out[HDR_LEN + 2], out[HDR_LEN + 3]]);
                rust_outputs.push(format!("ok {out_ip} {out_udp} {cd_len}"));
            }
        }
    }

    for &(ip_tot_len, udp_len) in &[
        (27u16, 7u16),       // udp_len < 8
        (20u16, 0u16),       // udp_len == 0
        (65_532u16, 65_512), // ip_tot_len > 65531
        (65_535u16, 65_515), // ip_tot_len == u16::MAX
    ] {
        let mut frame = build_udp_frame(peer, relay, 60000, 50000, &[], true, 0x2003);
        frame[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&ip_tot_len.to_be_bytes());
        frame[ETH_LEN + IP_LEN + 4..ETH_LEN + IP_LEN + 6].copy_from_slice(&udp_len.to_be_bytes());
        commands.push(format!(
            "turn-lengths-p2c {ip_tot_len} {udp_len} {CHANNEL_MIN}"
        ));
        assert!(rewrite_peer_to_client(&frame, &p2c_val, smac, dmac).is_none());
        rust_outputs.push("none".to_owned());
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "turn-ebpf boundary mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_turn_ebpf_ip_csum() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_turn_ebpf_ip_csum (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x7052_4E01_2026);
    let mut commands = Vec::with_capacity(4_000);
    let mut rust_outputs = Vec::with_capacity(4_000);

    // 3,000 real 20-byte IPv4 headers: verify incremental_ip_csum_be == ipv4_checksum_be == Lean.
    for _ in 0..3_000 {
        let mut hdr = [0u8; IP_LEN];
        hdr[0] = 0x45;
        hdr[1] = (rng.next_u64() & 0xFF) as u8;
        let old_len_host = 28u16 + (rng.gen_range(1473) as u16);
        let new_len_host = 24u16 + (rng.gen_range(1477) as u16);
        hdr[2..4].copy_from_slice(&old_len_host.to_be_bytes());
        hdr[4..6].copy_from_slice(&rng.next_u16().to_be_bytes());
        hdr[6..8].copy_from_slice(&rng.next_u16().to_be_bytes());
        hdr[8] = (rng.gen_range(255) + 1) as u8;
        hdr[9] = 17;
        let old_src = random_nonzero_ipv4(&mut rng);
        let old_dst = random_nonzero_ipv4(&mut rng);
        let new_src = random_nonzero_ipv4(&mut rng);
        let new_dst = random_nonzero_ipv4(&mut rng);
        hdr[12..16].copy_from_slice(&old_src.octets());
        hdr[16..20].copy_from_slice(&old_dst.octets());

        let old_check_be = ipv4_checksum_be(&hdr);
        let old_tot_len_be = old_len_host.to_be();
        let new_tot_len_be = new_len_host.to_be();
        let old_saddr_be = u32::from_ne_bytes(old_src.octets());
        let new_saddr_be = u32::from_ne_bytes(new_src.octets());
        let old_daddr_be = u32::from_ne_bytes(old_dst.octets());
        let new_daddr_be = u32::from_ne_bytes(new_dst.octets());

        let inc = incremental_ip_csum_be(
            old_check_be,
            old_tot_len_be,
            new_tot_len_be,
            old_saddr_be,
            new_saddr_be,
            old_daddr_be,
            new_daddr_be,
        );

        let mut new_hdr = hdr;
        new_hdr[2..4].copy_from_slice(&new_len_host.to_be_bytes());
        new_hdr[12..16].copy_from_slice(&new_src.octets());
        new_hdr[16..20].copy_from_slice(&new_dst.octets());
        let full = ipv4_checksum_be(&new_hdr);
        assert_eq!(
            inc, full,
            "IPv4 incremental checksum diverged from full RFC 791"
        );

        commands.push(format!(
            "turn-ip-csum {old_check_be} {old_tot_len_be} {new_tot_len_be} {old_saddr_be} {new_saddr_be} {old_daddr_be} {new_daddr_be}"
        ));
        rust_outputs.push(inc.to_string());
    }

    // 1,000 arbitrary old_check_be / length / IPv4 tuples including 0x0000 and 0xFFFF edges.
    const CHECK_EDGES: &[u16] = &[0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    for i in 0..1_000 {
        let old_check_be = if i % 4 == 0 {
            CHECK_EDGES[rng.gen_range(CHECK_EDGES.len() as u64) as usize]
        } else {
            rng.next_u16()
        };
        let old_tot_len_be = rng.next_u16();
        let new_tot_len_be = rng.next_u16();
        let old_saddr_be = rng.next_u32();
        let new_saddr_be = rng.next_u32();
        let old_daddr_be = rng.next_u32();
        let new_daddr_be = rng.next_u32();

        let inc = incremental_ip_csum_be(
            old_check_be,
            old_tot_len_be,
            new_tot_len_be,
            old_saddr_be,
            new_saddr_be,
            old_daddr_be,
            new_daddr_be,
        );
        commands.push(format!(
            "turn-ip-csum {old_check_be} {old_tot_len_be} {new_tot_len_be} {old_saddr_be} {new_saddr_be} {old_daddr_be} {new_daddr_be}"
        ));
        rust_outputs.push(inc.to_string());
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized turn-ip-csum mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_turn_ebpf_ip_csum: {} queries matched in {:.2?}",
        commands.len(),
        started.elapsed()
    );
}

#[test]
fn lean_oracle_randomized_turn_ebpf_udp_csum_and_rewrites() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_randomized_turn_ebpf_udp_csum_and_rewrites (rtci-oracle not built)"
        );
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x7052_4E02_2026);
    let mut commands = Vec::with_capacity(6_000);
    let mut rust_outputs = Vec::with_capacity(6_000);

    // 1. 4,000 random incremental_udp_csum_be queries (covering old_check == 0,
    //    TURN_FLAG_ZERO_UDP_CSUM, 0x0000 -> 0xFFFF wrap, and arbitrary 16-tuples).
    for i in 0..4_000 {
        let (
            old_c,
            flags,
            old_s,
            new_s,
            old_d,
            new_d,
            old_sp,
            new_sp,
            old_dp,
            new_dp,
            old_len,
            new_len,
            old_cd0,
            new_cd0,
            old_cd1,
            new_cd1,
        ) = match i % 10 {
            0 => (
                0x0000u16,
                0u16,
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
            ),
            1 => (
                rng.next_u16() | 1,
                TURN_FLAG_ZERO_UDP_CSUM | (rng.next_u16() & 0x0005),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
            ),
            2 => {
                // Force identity update on 0xFFFF -> raw fold 0x0000 -> mapped to 0xFFFF.
                let s = rng.next_u32();
                let d = rng.next_u32();
                let sp = rng.next_u16();
                let dp = rng.next_u16();
                let l = rng.next_u16();
                let c0 = rng.next_u16();
                let c1 = rng.next_u16();
                (
                    0xFFFF,
                    if i % 20 == 2 { TURN_FLAG_STATIC_L2 } else { 0 },
                    s,
                    s,
                    d,
                    d,
                    sp,
                    sp,
                    dp,
                    dp,
                    l,
                    l,
                    c0,
                    c0,
                    c1,
                    c1,
                )
            }
            _ => (
                rng.next_u16(),
                rng.next_u16() & !TURN_FLAG_ZERO_UDP_CSUM,
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u32(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
                rng.next_u16(),
            ),
        };

        let res = incremental_udp_csum_be(
            old_c, flags, old_s, new_s, old_d, new_d, old_sp, new_sp, old_dp, new_dp, old_len,
            new_len, old_cd0, new_cd0, old_cd1, new_cd1,
        );
        if old_c == 0 || (flags & TURN_FLAG_ZERO_UDP_CSUM) != 0 {
            assert_eq!(res, 0);
        } else {
            assert_ne!(res, 0, "RFC 768 non-zero UDP checksum must never become 0");
        }

        commands.push(format!(
            "turn-udp-csum {old_c} {flags} {old_s} {new_s} {old_d} {new_d} {old_sp} {new_sp} {old_dp} {new_dp} {old_len} {new_len} {old_cd0} {new_cd0} {old_cd1} {new_cd1}"
        ));
        rust_outputs.push(res.to_string());
    }

    let smac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    let dmac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];

    // 2. 1,000 random end-to-end rewrite_client_to_peer cases vs turn-lengths-c2p.
    for i in 0..1_000 {
        let client_ip = random_nonzero_ipv4(&mut rng);
        let server_ip = random_nonzero_ipv4(&mut rng);
        let relay_ip = random_nonzero_ipv4(&mut rng);
        let peer_ip = random_nonzero_ipv4(&mut rng);
        let client_port = 1024 + (rng.gen_range(60_000) as u16);
        let server_port = 3478;
        let relay_port = 1024 + (rng.gen_range(60_000) as u16);
        let peer_port = 1024 + (rng.gen_range(60_000) as u16);

        let mut c2p_val = ClientToPeerVal::new(relay_ip, peer_ip, relay_port, peer_port, 0);
        if i % 9 == 0 {
            c2p_val.flags = TURN_FLAG_ZERO_UDP_CSUM;
        }

        let media_len = match i % 8 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            _ => rng.gen_range(1200) as usize,
        };
        let media: Vec<u8> = (0..media_len)
            .map(|k| ((rng.next_u64() as usize ^ k) & 0xFF) as u8)
            .collect();

        let (ch, claimed_cd_len) = match i % 10 {
            // Invalid channel (STUN / RTP / below min / above max)
            8 => {
                let bad_ch = match rng.gen_range(4) {
                    0 => rng.gen_range(u64::from(CHANNEL_MIN)) as u16,
                    1 => CHANNEL_MIN - 1,
                    2 => CHANNEL_MAX + 1,
                    _ => CHANNEL_MAX + 1 + (rng.gen_range(0x8000) as u16),
                };
                (bad_ch, media_len as u16)
            }
            // Mismatched ChannelData length
            9 => {
                let ch =
                    CHANNEL_MIN + (rng.gen_range(u64::from(CHANNEL_MAX - CHANNEL_MIN + 1)) as u16);
                let bad_len = (media_len as u16).wrapping_add(1 + (rng.gen_range(32) as u16));
                (ch, bad_len)
            }
            // Valid ChannelData packet
            _ => {
                let ch =
                    CHANNEL_MIN + (rng.gen_range(u64::from(CHANNEL_MAX - CHANNEL_MIN + 1)) as u16);
                (ch, media_len as u16)
            }
        };

        let mut cd = Vec::with_capacity(4 + media.len());
        cd.extend_from_slice(&ch.to_be_bytes());
        cd.extend_from_slice(&claimed_cd_len.to_be_bytes());
        cd.extend_from_slice(&media);

        let compute_udp = i % 7 != 0;
        let frame = build_udp_frame(
            client_ip,
            server_ip,
            client_port,
            server_port,
            &cd,
            compute_udp,
            rng.next_u16(),
        );
        let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
        let udp_len =
            u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);

        commands.push(format!(
            "turn-lengths-c2p {ip_tot_len} {udp_len} {ch} {claimed_cd_len}"
        ));
        match rewrite_client_to_peer(&frame, &c2p_val, smac, dmac) {
            None => rust_outputs.push("none".to_owned()),
            Some(out) => {
                verify_frame_checksums(&out, relay_ip, peer_ip);
                assert_eq!(&out[HDR_LEN..], media.as_slice());
                let out_ip = u16::from_be_bytes([out[ETH_LEN + 2], out[ETH_LEN + 3]]);
                let out_udp =
                    u16::from_be_bytes([out[ETH_LEN + IP_LEN + 4], out[ETH_LEN + IP_LEN + 5]]);
                let payload_len = out.len() - HDR_LEN;
                rust_outputs.push(format!("ok {out_ip} {out_udp} {payload_len}"));
            }
        }
    }

    // 3. 1,000 random end-to-end rewrite_peer_to_client cases vs turn-lengths-p2c.
    for i in 0..1_000 {
        let client_ip = random_nonzero_ipv4(&mut rng);
        let server_ip = random_nonzero_ipv4(&mut rng);
        let relay_ip = random_nonzero_ipv4(&mut rng);
        let peer_ip = random_nonzero_ipv4(&mut rng);
        let client_port = 1024 + (rng.gen_range(60_000) as u16);
        let server_port = 3478;
        let relay_port = 1024 + (rng.gen_range(60_000) as u16);
        let peer_port = 1024 + (rng.gen_range(60_000) as u16);
        let ch = CHANNEL_MIN + (rng.gen_range(u64::from(CHANNEL_MAX - CHANNEL_MIN + 1)) as u16);

        let mut p2c_val =
            PeerToClientVal::new(server_ip, client_ip, server_port, client_port, ch, 0);
        if i % 9 == 0 {
            p2c_val.flags = TURN_FLAG_ZERO_UDP_CSUM;
        }

        if i % 10 == 9 {
            // Invalid length cases: udp_len < 8 or ip_tot_len > 65531.
            let (ip_tot_len, udp_len) = if i % 20 == 9 {
                let u = rng.gen_range(8) as u16;
                (20 + u, u)
            } else {
                let ip_l = 65_532 + (rng.gen_range(4) as u16);
                (ip_l, ip_l - 20)
            };
            let mut frame = build_udp_frame(
                peer_ip,
                relay_ip,
                peer_port,
                relay_port,
                &[],
                true,
                rng.next_u16(),
            );
            frame[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&ip_tot_len.to_be_bytes());
            frame[ETH_LEN + IP_LEN + 4..ETH_LEN + IP_LEN + 6]
                .copy_from_slice(&udp_len.to_be_bytes());
            commands.push(format!("turn-lengths-p2c {ip_tot_len} {udp_len} {ch}"));
            assert!(rewrite_peer_to_client(&frame, &p2c_val, smac, dmac).is_none());
            rust_outputs.push("none".to_owned());
        } else {
            let media_len = match i % 8 {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                _ => rng.gen_range(1200) as usize,
            };
            let media: Vec<u8> = (0..media_len)
                .map(|k| ((rng.next_u64() as usize ^ k) & 0xFF) as u8)
                .collect();
            let compute_udp = i % 7 != 0;
            let frame = build_udp_frame(
                peer_ip,
                relay_ip,
                peer_port,
                relay_port,
                &media,
                compute_udp,
                rng.next_u16(),
            );
            let ip_tot_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]);
            let udp_len =
                u16::from_be_bytes([frame[ETH_LEN + IP_LEN + 4], frame[ETH_LEN + IP_LEN + 5]]);

            commands.push(format!("turn-lengths-p2c {ip_tot_len} {udp_len} {ch}"));
            match rewrite_peer_to_client(&frame, &p2c_val, smac, dmac) {
                None => rust_outputs.push("none".to_owned()),
                Some(out) => {
                    verify_frame_checksums(&out, server_ip, client_ip);
                    let out_ip = u16::from_be_bytes([out[ETH_LEN + 2], out[ETH_LEN + 3]]);
                    let out_udp =
                        u16::from_be_bytes([out[ETH_LEN + IP_LEN + 4], out[ETH_LEN + IP_LEN + 5]]);
                    let out_ch = u16::from_be_bytes([out[HDR_LEN], out[HDR_LEN + 1]]);
                    let out_cd_len = u16::from_be_bytes([out[HDR_LEN + 2], out[HDR_LEN + 3]]);
                    assert_eq!(out_ch, ch);
                    assert_eq!(&out[HDR_LEN + 4..], media.as_slice());
                    rust_outputs.push(format!("ok {out_ip} {out_udp} {out_cd_len}"));
                }
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(
            r, l,
            "randomized turn-ebpf UDP/rewrite mismatch for `{cmd}`"
        );
    }

    eprintln!(
        "lean_oracle_randomized_turn_ebpf_udp_csum_and_rewrites: {} queries matched in {:.2?}",
        commands.len(),
        started.elapsed()
    );
}
