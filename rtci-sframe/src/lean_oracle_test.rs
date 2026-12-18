//! Differential oracle tests comparing `rtci-sframe` against the formally verified
//! Lean 4 specification (`formal/lean/RtciFormal/Sframe.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::error::Error;
use crate::header::{Header, MAX_HEADER_LEN};
use crate::replay::ReplayWindow;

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

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn lean_oracle_sframe_header_encode_and_decode() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_sframe_header_encode_and_decode (rtci-oracle not built)");
        return;
    };

    // Every RFC 9605 §4.3 byte-width boundary from 0 through u64::MAX.
    let boundaries: &[u64] = &[
        0,
        1,
        7,
        8,
        15,
        255,
        256,
        65_535,
        65_536,
        (1 << 24) - 1,
        1 << 24,
        u32::MAX as u64,
        (u32::MAX as u64) + 1,
        (1 << 40) - 1,
        1 << 40,
        (1 << 48) - 1,
        1 << 48,
        (1 << 56) - 1,
        1 << 56,
        u64::MAX,
    ];

    let mut commands = Vec::new();
    let mut encode_cases = Vec::new();
    for &kid in boundaries {
        for &ctr in boundaries {
            commands.push(format!("sframe-encode {kid} {ctr}"));
            encode_cases.push((kid, ctr));
        }
    }

    // Crafted decode cases: empty, truncated, valid with trailing AEAD suffix, and non-minimal.
    let decode_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x80],                   // ext KID len=1, missing byte
        vec![0x08],                   // ext CTR len=1, missing byte
        vec![0x88, 0x09],             // ext KID len=1, ext CTR len=1, missing CTR byte
        vec![0x80, 0x05],             // non-minimal KID=5 encoded in 1 ext byte
        vec![0x08, 0x07],             // non-minimal CTR=7 encoded in 1 ext byte
        vec![0x90, 0x00, 0x10],       // non-minimal KID=16 with leading zero
        vec![0x09, 0x00, 0xff],       // non-minimal CTR=255 with leading zero
        vec![0x00, 0xde, 0xad, 0xbe], // valid 1-byte header + trailing ciphertext
        vec![0x77, 0xaa],             // kid=7, ctr=7 + trailing byte
        vec![0x88, 0x08, 0x08, 0xff], // kid=8, ctr=8 + trailing byte
        vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x42,
        ], // max 17-byte header + trailing ciphertext
    ];
    for bytes in &decode_cases {
        let hex = if bytes.is_empty() {
            "-".to_string()
        } else {
            to_hex(bytes)
        };
        commands.push(format!("sframe-decode {hex}"));
    }

    let outputs = run_oracle_batch(&oracle, &commands);
    let mut idx = 0;

    for &(kid, ctr) in &encode_cases {
        let mut buf = [0u8; MAX_HEADER_LEN];
        let len = Header { kid, ctr }.encode(&mut buf);
        let rust_hex = to_hex(&buf[..len]);
        assert_eq!(
            rust_hex, outputs[idx],
            "Header::encode mismatch vs Lean oracle for kid={kid} ctr={ctr}"
        );
        let (decoded, dec_len) = Header::decode(&buf[..len]).expect("decode roundtrip");
        assert_eq!(decoded, Header { kid, ctr });
        assert_eq!(dec_len, len);
        idx += 1;
    }

    for bytes in &decode_cases {
        let rust_res = match Header::decode(bytes) {
            Ok((h, len)) => format!("ok {} {} {}", h.kid, h.ctr, len),
            Err(Error::TruncatedHeader) => "err truncated".to_string(),
            Err(Error::NonMinimalHeader) => "err non_minimal".to_string(),
            Err(other) => panic!("unexpected decode error: {other:?}"),
        };
        assert_eq!(
            rust_res,
            outputs[idx],
            "Header::decode mismatch vs Lean oracle for bytes={}",
            to_hex(bytes)
        );
        idx += 1;
    }
}

#[test]
fn lean_oracle_sframe_replay_window() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_sframe_replay_window (rtci-oracle not built)");
        return;
    };

    let traces: &[(usize, &[u64])] = &[
        (
            64,
            &[
                0, 0, 1, 2, 1, 63, 0, 64, 0, 1, 64, 65, 2, 1, 200, 136, 137, 200,
            ],
        ),
        (
            128,
            &[
                10, 5, 5, 0, 10, 138, 10, 11, 12, 138, 1000, 872, 873, 999, 999, 873,
            ],
        ),
        (
            64,
            &[
                1_000_000, 999_999, 999_937, 999_936, 999_937, 1_000_000, 1_000_063, 1_000_000,
                999_999,
            ],
        ),
    ];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &(size, ctrs) in traces {
        let mut win = ReplayWindow::new(size);
        let mut ops = Vec::new();
        let mut rust_bits = Vec::new();
        for &c in ctrs {
            let fresh = win.is_fresh(c);
            ops.push(format!("c:{c}"));
            rust_bits.push(if fresh { "1" } else { "0" });
            if fresh {
                win.accept(c);
                ops.push(format!("a:{c}"));
            }
        }
        commands.push(format!("sframe-replay {size} {}", ops.join(" ")));
        rust_outputs.push(rust_bits.join(" "));
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (i, (rust_out, lean_out)) in rust_outputs.iter().zip(oracle_outputs.iter()).enumerate() {
        assert_eq!(
            rust_out, lean_out,
            "ReplayWindow trace {i} diverged from Lean oracle"
        );
    }
}

fn gen_sframe_varint(rng: &mut SplitMix64) -> u64 {
    match rng.gen_range(10) {
        0 => rng.gen_range(8),
        1 => {
            const EDGES: &[u64] = &[
                0,
                7,
                8,
                255,
                256,
                65_535,
                65_536,
                (1 << 24) - 1,
                1 << 24,
                u32::MAX as u64,
                (u32::MAX as u64) + 1,
                (1 << 40) - 1,
                1 << 40,
                (1 << 48) - 1,
                1 << 48,
                (1 << 56) - 1,
                1 << 56,
                u64::MAX - 1,
                u64::MAX,
            ];
            EDGES[rng.gen_range(EDGES.len() as u64) as usize]
        }
        2..=8 => {
            let bytes = (rng.gen_range(7) + 1) as u32;
            let mask = (1u64 << (bytes * 8)) - 1;
            rng.next_u64() & mask
        }
        _ => rng.next_u64(),
    }
}

#[test]
fn lean_oracle_randomized_sframe_header_and_replay() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_randomized_sframe_header_and_replay (rtci-oracle not built)"
        );
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x005F_2A4E_0001_2026);
    let mut commands = Vec::with_capacity(6_040);

    // 1. 4,000 random (kid, ctr) encode/decode roundtrips spanning 1..8-byte varint boundaries.
    let mut encode_cases = Vec::with_capacity(4_000);
    for _ in 0..4_000 {
        let kid = gen_sframe_varint(&mut rng);
        let ctr = gen_sframe_varint(&mut rng);
        commands.push(format!("sframe-encode {kid} {ctr}"));
        encode_cases.push((kid, ctr));
    }

    // 2. 2,000 random raw byte slices (random, crafted non-minimal, truncated, valid + suffix).
    let mut decode_cases: Vec<Vec<u8>> = Vec::with_capacity(2_000);
    for i in 0..2_000 {
        let bytes = match i % 5 {
            0 | 1 => {
                // Uniform random bytes of length 0..=20.
                let len = rng.gen_range(21) as usize;
                (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect()
            }
            2 => {
                // Crafted non-minimal header: extended flag set with leading 0x00 or value < 8.
                let ext_kid = rng.gen_range(2) == 1;
                let ext_ctr = !ext_kid || rng.gen_range(2) == 1;
                let mut v = Vec::with_capacity(20);
                let kid_bits = if ext_kid {
                    0x80 | ((rng.gen_range(8) as u8) << 4)
                } else {
                    (rng.gen_range(8) as u8) << 4
                };
                let ctr_bits = if ext_ctr {
                    0x08 | (rng.gen_range(8) as u8)
                } else {
                    rng.gen_range(8) as u8
                };
                v.push(kid_bits | ctr_bits);
                if ext_kid {
                    let klen = ((kid_bits >> 4) & 0x07) as usize + 1;
                    v.push(if klen == 1 {
                        rng.gen_range(8) as u8
                    } else {
                        0x00
                    });
                    for _ in 1..klen {
                        v.push((rng.next_u64() & 0xff) as u8);
                    }
                }
                if ext_ctr {
                    let clen = (ctr_bits & 0x07) as usize + 1;
                    v.push(if clen == 1 {
                        rng.gen_range(8) as u8
                    } else {
                        0x00
                    });
                    for _ in 1..clen {
                        v.push((rng.next_u64() & 0xff) as u8);
                    }
                }
                let trail = rng.gen_range(5) as usize;
                for _ in 0..trail {
                    v.push((rng.next_u64() & 0xff) as u8);
                }
                v
            }
            3 => {
                // Truncated valid header.
                let kid = gen_sframe_varint(&mut rng);
                let ctr = gen_sframe_varint(&mut rng);
                let mut buf = [0u8; MAX_HEADER_LEN];
                let len = Header { kid, ctr }.encode(&mut buf);
                let cut = rng.gen_range(len as u64) as usize;
                buf[..cut].to_vec()
            }
            _ => {
                // Valid header + random trailing ciphertext suffix.
                let kid = gen_sframe_varint(&mut rng);
                let ctr = gen_sframe_varint(&mut rng);
                let mut buf = [0u8; MAX_HEADER_LEN];
                let len = Header { kid, ctr }.encode(&mut buf);
                let mut v = buf[..len].to_vec();
                let trail = rng.gen_range(9) as usize;
                for _ in 0..trail {
                    v.push((rng.next_u64() & 0xff) as u8);
                }
                v
            }
        };
        let hex = if bytes.is_empty() {
            "-".to_string()
        } else {
            to_hex(&bytes)
        };
        commands.push(format!("sframe-decode {hex}"));
        decode_cases.push(bytes);
    }

    // 3. 40 random multi-step stateful replay traces * 250 ops each = 10,000 ops.
    const WINDOW_SIZES: &[usize] = &[64, 128, 256, 512, 1024];
    let mut replay_rust_outputs = Vec::with_capacity(40);
    for trace_idx in 0..40usize {
        let size = WINDOW_SIZES[trace_idx % WINDOW_SIZES.len()];
        let size_u64 = size as u64;
        let mut win = ReplayWindow::new(size);
        let mut ops = Vec::with_capacity(500);
        let mut rust_bits = Vec::with_capacity(250);
        let mut accepted_ring: Vec<u64> = Vec::with_capacity(64);
        let mut top: u64 = match trace_idx % 5 {
            0 => 0,
            1 => rng.gen_range(500),
            2 => 1_000_000 + rng.gen_range(10_000),
            3 => (1u64 << 40) + rng.gen_range(100_000),
            _ => (1u64 << 61) + rng.gen_range(100_000),
        };
        let mut started_trace = false;

        for _ in 0..250 {
            let ctr = if !started_trace {
                top
            } else {
                match rng.gen_range(10) {
                    // Burst / sequential forward
                    0..=2 => top.saturating_add(1 + rng.gen_range(4)),
                    // Drops / moderate forward skip inside window
                    3 => top.saturating_add(5 + rng.gen_range(size_u64)),
                    // Out-of-order inside window (possibly unseen, possibly seen)
                    4..=5 => top.saturating_sub(rng.gen_range(size_u64)),
                    // Exact replay of a previously accepted counter
                    6..=7 if !accepted_ring.is_empty() => {
                        let pick = rng.gen_range(accepted_ring.len() as u64) as usize;
                        accepted_ring[pick]
                    }
                    // Stale counter strictly outside window
                    8 => top.saturating_sub(size_u64 + rng.gen_range(128)),
                    // Huge forward jump well beyond window size
                    _ => {
                        let jump = size_u64 + 1 + rng.gen_range(1_000_000);
                        top.min(u64::MAX - jump - 10_000).saturating_add(jump)
                    }
                }
            };

            let fresh = win.is_fresh(ctr);
            ops.push(format!("c:{ctr}"));
            rust_bits.push(if fresh { "1" } else { "0" });
            if fresh {
                win.accept(ctr);
                ops.push(format!("a:{ctr}"));
                if !started_trace || ctr > top {
                    top = ctr;
                    started_trace = true;
                }
                if accepted_ring.len() < 64 {
                    accepted_ring.push(ctr);
                } else {
                    let slot = rng.gen_range(64) as usize;
                    accepted_ring[slot] = ctr;
                }
            }
        }
        commands.push(format!("sframe-replay {size} {}", ops.join(" ")));
        replay_rust_outputs.push(rust_bits.join(" "));
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    let mut idx = 0;

    for &(kid, ctr) in &encode_cases {
        let mut buf = [0u8; MAX_HEADER_LEN];
        let len = Header { kid, ctr }.encode(&mut buf);
        let rust_hex = to_hex(&buf[..len]);
        assert_eq!(
            rust_hex, oracle_outputs[idx],
            "randomized Header::encode mismatch vs Lean oracle for kid={kid} ctr={ctr}"
        );
        let (decoded, dec_len) = Header::decode(&buf[..len]).expect("decode roundtrip");
        assert_eq!(decoded, Header { kid, ctr });
        assert_eq!(dec_len, len);
        idx += 1;
    }

    for bytes in &decode_cases {
        let rust_res = match Header::decode(bytes) {
            Ok((h, len)) => format!("ok {} {} {}", h.kid, h.ctr, len),
            Err(Error::TruncatedHeader) => "err truncated".to_string(),
            Err(Error::NonMinimalHeader) => "err non_minimal".to_string(),
            Err(other) => panic!("unexpected decode error: {other:?}"),
        };
        assert_eq!(
            rust_res,
            oracle_outputs[idx],
            "randomized Header::decode mismatch vs Lean oracle for bytes={}",
            to_hex(bytes)
        );
        idx += 1;
    }

    for (trace_idx, rust_out) in replay_rust_outputs.iter().enumerate() {
        assert_eq!(
            rust_out, &oracle_outputs[idx],
            "randomized ReplayWindow trace {trace_idx} diverged from Lean oracle"
        );
        idx += 1;
    }

    eprintln!(
        "rtci-sframe randomized oracle: 4,000 encode + 2,000 decode + 10,000 replay ops (40x250) verified in {:?}",
        started.elapsed()
    );
}
