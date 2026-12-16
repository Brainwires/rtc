//! Differential oracle tests comparing `rtci-sframe` against the formally verified
//! Lean 4 specification (`formal/lean/RtciFormal/Sframe.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::Error;
use crate::header::{Header, MAX_HEADER_LEN};
use crate::replay::ReplayWindow;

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

    {
        let mut stdin = child.stdin.take().expect("stdin");
        for cmd in commands {
            writeln!(stdin, "{cmd}").expect("write command");
        }
    }

    let stdout = child.stdout.take().expect("stdout");
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.expect("read oracle line"))
        .collect();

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
