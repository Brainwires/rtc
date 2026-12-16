//! Differential oracle tests comparing `rtci-sctp`'s RFC 1982 serial-number
//! arithmetic (`sna32*`, `sna16lt`) against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Sctp.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::util::{sna16lt, sna32gt, sna32gte, sna32lt, sna32lte};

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

#[test]
fn lean_oracle_sctp_serial_number_arithmetic() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_sctp_serial_number_arithmetic (rtci-oracle not built)");
        return;
    };

    let vals32: &[u32] = &[
        0,
        1,
        2,
        1000,
        0x7FFF_FFFE,
        0x7FFF_FFFF,
        0x8000_0000,
        0x8000_0001,
        0x8000_0002,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];

    let vals16: &[u16] = &[0, 1, 2, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &a in vals32 {
        for &b in vals32 {
            commands.push(format!("sctp-sna32 {a} {b}"));
            let b0 = |x: bool| if x { 1 } else { 0 };
            rust_outputs.push(format!(
                "{} {} {} {}",
                b0(sna32lt(a, b)),
                b0(sna32lte(a, b)),
                b0(sna32gt(a, b)),
                b0(sna32gte(a, b)),
            ));
        }
    }

    for &a in vals16 {
        for &b in vals16 {
            commands.push(format!("sctp-sna16 {a} {b}"));
            rust_outputs.push(if sna16lt(a, b) { "1" } else { "0" }.to_string());
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "SCTP SNA mismatch for `{cmd}`");
    }
}
