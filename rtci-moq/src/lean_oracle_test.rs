//! Differential oracle tests comparing `rtci-moq`'s RFC 9000 §16 varint codec
//! and bounded `GroupCache` against the formally verified Lean 4 specification
//! (`formal/lean/RtciFormal/Moq.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use bytes::Bytes;

use crate::cache::{GroupCache, GroupCacheConfig};
use crate::varint::{
    MAX_1BYTE_VARINT, MAX_2BYTE_VARINT, MAX_4BYTE_VARINT, MAX_VARINT, decode_varint, encode_varint,
    encoded_len,
};
use crate::wire::MoqObject;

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

fn bytes_to_hex(bs: &[u8]) -> String {
    if bs.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::with_capacity(bs.len() * 2);
    for &b in bs {
        use std::fmt::Write as _;
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn fmt_rust_encode(val: u64) -> String {
    let mut buf = Vec::new();
    match encode_varint(val, &mut buf) {
        Ok(len) => {
            assert_eq!(Some(len), encoded_len(val));
            assert_eq!(buf.len(), len);
            bytes_to_hex(&buf)
        }
        Err(_) => {
            assert_eq!(encoded_len(val), None);
            "overflow".to_owned()
        }
    }
}

fn fmt_rust_decode(bytes: &[u8]) -> String {
    match decode_varint(bytes) {
        Ok((val, len)) => {
            assert!(val <= MAX_VARINT);
            format!("ok {val} {len}")
        }
        Err(_) => "err".to_owned(),
    }
}

fn retained_group_ids(cache: &GroupCache) -> Vec<u64> {
    let mut gids = Vec::new();
    for obj in cache.objects_from(0, 0) {
        if let Some(&last) = gids.last() {
            assert!(
                obj.group_id >= last,
                "retained groups not in ascending order: {last} -> {}",
                obj.group_id
            );
            if obj.group_id == last {
                continue;
            }
        }
        gids.push(obj.group_id);
    }
    assert_eq!(gids.len(), cache.stats().groups_stored);
    gids
}

fn run_cache_trace(
    max_groups: usize,
    max_objects_per_group: usize,
    max_total_bytes: usize,
    ops: &[(u64, u64, usize)],
) -> (String, String) {
    let mut cmd = format!("moq-cache-trace {max_groups} {max_objects_per_group} {max_total_bytes}");
    for &(g, o, l) in ops {
        cmd.push_str(&format!(" {g}:{o}:{l}"));
    }

    let cfg = GroupCacheConfig::new()
        .with_max_groups(max_groups)
        .with_max_objects_per_group(max_objects_per_group)
        .with_max_total_bytes(max_total_bytes);

    let mut cache = match GroupCache::new(cfg) {
        Ok(c) => c,
        Err(_) => return (cmd, "err".to_owned()),
    };

    for &(gid, oid, payload_len) in ops {
        let obj = MoqObject::new(1, gid, 0, oid, 128, Bytes::from(vec![0xAB; payload_len]));
        if cache.insert(obj).is_err() {
            return (cmd, "err rejected".to_owned());
        }
        let stats = cache.stats();
        assert!(
            stats.groups_stored <= max_groups,
            "groups_stored {} exceeded max_groups {}",
            stats.groups_stored,
            max_groups
        );
        assert!(
            stats.bytes_stored <= max_total_bytes,
            "bytes_stored {} exceeded max_total_bytes {}",
            stats.bytes_stored,
            max_total_bytes
        );
    }

    let stats = cache.stats();
    let gids = retained_group_ids(&cache);
    let out = if gids.is_empty() {
        format!("ok {}", stats.groups_evicted)
    } else {
        let joined = gids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!("ok {} {joined}", stats.groups_evicted)
    };
    (cmd, out)
}

#[test]
fn lean_oracle_moq_varint_boundaries() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_moq_varint_boundaries (rtci-oracle not built)");
        return;
    };

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    // Exact varint encode boundaries across all 4 length classes + overflow.
    let encode_boundaries: &[u64] = &[
        0,
        1,
        MAX_1BYTE_VARINT,
        MAX_1BYTE_VARINT + 1,
        MAX_2BYTE_VARINT,
        MAX_2BYTE_VARINT + 1,
        MAX_4BYTE_VARINT,
        MAX_4BYTE_VARINT + 1,
        MAX_VARINT - 1,
        MAX_VARINT,
        MAX_VARINT + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &val in encode_boundaries {
        commands.push(format!("moq-varint-encode {val}"));
        rust_outputs.push(fmt_rust_encode(val));
    }

    // Exact decode boundaries: empty, RFC 9000 A.1 vectors, non-minimal, truncated, trailing.
    let decode_cases: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0x25],
        &[0x3F],
        &[0x40],
        &[0x40, 0x00],
        &[0x40, 0x25],
        &[0x7B, 0xBD],
        &[0x7F, 0xFF],
        &[0x80],
        &[0x80, 0x01, 0x02],
        &[0x80, 0x00, 0x00, 0x00],
        &[0x9D, 0x7F, 0x3E, 0x7D],
        &[0xBF, 0xFF, 0xFF, 0xFF],
        &[0xC0],
        &[0xC0, 1, 2, 3, 4, 5, 6],
        &[0xC0, 0, 0, 0, 0, 0, 0, 0],
        &[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        // Prefix independence with trailing bytes
        &[0x25, 0xDE, 0xAD, 0xBE, 0xEF],
        &[0x7B, 0xBD, 0xAA, 0xBB],
        &[0x9D, 0x7F, 0x3E, 0x7D, 0x01, 0x02],
        &[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C, 0x99],
    ];
    for &raw in decode_cases {
        commands.push(format!("moq-varint-decode {}", bytes_to_hex(raw)));
        rust_outputs.push(fmt_rust_decode(raw));
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "moq varint boundary mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_moq_varint() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_moq_varint (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x4D09_0001_2026);
    let mut commands = Vec::with_capacity(8_000);
    let mut rust_outputs = Vec::with_capacity(8_000);

    // 1. 4,000 random encode_varint queries across all 4 length classes + overflow.
    for i in 0..4_000 {
        let val = match i % 5 {
            0 => rng.gen_range(MAX_1BYTE_VARINT + 1),
            1 => MAX_1BYTE_VARINT + 1 + rng.gen_range(MAX_2BYTE_VARINT - MAX_1BYTE_VARINT),
            2 => MAX_2BYTE_VARINT + 1 + rng.gen_range(MAX_4BYTE_VARINT - MAX_2BYTE_VARINT),
            3 => MAX_4BYTE_VARINT + 1 + rng.gen_range(MAX_VARINT - MAX_4BYTE_VARINT),
            _ => (1u64 << 62) | rng.next_u64(),
        };
        commands.push(format!("moq-varint-encode {val}"));
        rust_outputs.push(fmt_rust_encode(val));
    }

    // 2. 4,000 random decode_varint queries: raw bytes, non-minimal encodings,
    //    truncated prefixes, and valid encodings with random trailing bytes.
    for i in 0..4_000 {
        let bytes: Vec<u8> = match i % 4 {
            // Valid minimal encoding + 0..=4 random trailing bytes
            0 => {
                let val = rng.next_u64() & MAX_VARINT;
                let mut buf = Vec::new();
                encode_varint(val, &mut buf).unwrap();
                let extra = rng.gen_range(5) as usize;
                for _ in 0..extra {
                    buf.push((rng.next_u64() & 0xFF) as u8);
                }
                buf
            }
            // Non-minimal 2-, 4-, or 8-byte encoding of a small value
            1 => {
                let small = rng.gen_range(MAX_1BYTE_VARINT + 1);
                match rng.gen_range(3) {
                    0 => ((small as u16) | 0x4000).to_be_bytes().to_vec(),
                    1 => ((small as u32) | 0x8000_0000).to_be_bytes().to_vec(),
                    _ => (small | 0xC000_0000_0000_0000).to_be_bytes().to_vec(),
                }
            }
            // Truncated input (empty or shorter than 2MSB prefix requires)
            2 => match rng.gen_range(4) {
                0 => Vec::new(),
                1 => vec![0x40 | ((rng.next_u64() & 0x3F) as u8)],
                2 => {
                    let len = 1 + (rng.gen_range(3) as usize);
                    let mut v = vec![0x80 | ((rng.next_u64() & 0x3F) as u8)];
                    for _ in 1..len {
                        v.push((rng.next_u64() & 0xFF) as u8);
                    }
                    v
                }
                _ => {
                    let len = 1 + (rng.gen_range(7) as usize);
                    let mut v = vec![0xC0 | ((rng.next_u64() & 0x3F) as u8)];
                    for _ in 1..len {
                        v.push((rng.next_u64() & 0xFF) as u8);
                    }
                    v
                }
            },
            // Arbitrary random byte slices of length 0..=10
            _ => {
                let len = rng.gen_range(11) as usize;
                (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect()
            }
        };

        commands.push(format!("moq-varint-decode {}", bytes_to_hex(&bytes)));
        rust_outputs.push(fmt_rust_decode(&bytes));
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized moq varint mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_moq_varint: {} queries matched in {:.2?}",
        commands.len(),
        started.elapsed()
    );
}

#[test]
fn lean_oracle_randomized_moq_group_cache() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_moq_group_cache (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x4D09_0002_2026);
    let mut commands = Vec::with_capacity(60);
    let mut rust_outputs = Vec::with_capacity(60);

    // 1. Boundary cache traces (invalid zero config, payload rejection, eviction edges).
    type CacheTraceCase<'a> = (usize, usize, usize, &'a [(u64, u64, usize)]);
    let boundary_cases: &[CacheTraceCase<'_>] = &[
        (0, 4, 100, &[]),
        (4, 0, 100, &[]),
        (4, 4, 0, &[]),
        (2, 4, 100, &[(1, 0, 101)]),
        (
            2,
            2,
            100,
            &[(1, 0, 10), (1, 1, 10), (1, 2, 10), (2, 0, 10), (3, 0, 10)],
        ),
        (4, 4, 60, &[(1, 0, 40), (1, 1, 15), (2, 0, 30), (3, 0, 35)]),
        // Single-group object eviction under byte budget
        (2, 4, 50, &[(5, 0, 20), (5, 1, 20), (5, 2, 25), (5, 3, 50)]),
        // Duplicate object replacement with smaller/larger payloads
        (3, 3, 60, &[(1, 0, 40), (1, 0, 10), (2, 0, 45), (2, 0, 55)]),
    ];
    for &(mg, mo, mb, ops) in boundary_cases {
        let (cmd, out) = run_cache_trace(mg, mo, mb, ops);
        commands.push(cmd);
        rust_outputs.push(out);
    }

    // 2. 50 randomized GroupCache traces x 50 inserts = 2,500 cache ops.
    let mut total_ops = 0usize;
    for trace_idx in 0..50usize {
        let max_groups = 1 + (rng.gen_range(8) as usize);
        let max_objs = 1 + (rng.gen_range(8) as usize);
        let max_bytes = 16 + (rng.gen_range(497) as usize);
        let inject_oversize = trace_idx >= 45;
        let reject_step = if inject_oversize {
            rng.gen_range(50) as usize
        } else {
            usize::MAX
        };

        let mut ops = Vec::with_capacity(50);
        let mut cur_group = rng.gen_range(5);
        for step in 0..50usize {
            let gid = match rng.gen_range(5) {
                0 => {
                    cur_group += 1;
                    cur_group
                }
                1 => cur_group,
                2 => cur_group.saturating_sub(rng.gen_range(4)),
                3 => cur_group + rng.gen_range(3),
                _ => rng.gen_range(16),
            };
            let oid = rng.gen_range(10);
            let len = if step == reject_step {
                max_bytes + 1 + (rng.gen_range(32) as usize)
            } else {
                match rng.gen_range(8) {
                    0 => 0,
                    1 => max_bytes,
                    _ => rng.gen_range((max_bytes + 1) as u64) as usize,
                }
            };
            ops.push((gid, oid, len));
        }

        total_ops += ops.len();
        let (cmd, out) = run_cache_trace(max_groups, max_objs, max_bytes, &ops);
        if inject_oversize {
            assert_eq!(out, "err rejected");
        }
        commands.push(cmd);
        rust_outputs.push(out);
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "moq GroupCache mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_moq_group_cache: {} cache ops across {} traces matched in {:.2?}",
        total_ops,
        commands.len(),
        started.elapsed()
    );
}
