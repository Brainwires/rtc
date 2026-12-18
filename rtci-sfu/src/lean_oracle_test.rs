//! Differential oracle tests comparing `rtci-sfu`'s `HopPath` cycle-prevention
//! and split-horizon invariants against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/SfuFederation.lean` via `rtci-oracle`).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::federation::{HopPath, RegionId};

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

fn region(id: usize) -> RegionId {
    RegionId::from(format!("region-{id}"))
}

fn assert_hop_path_nodup(path: &HopPath, max_universe: usize) {
    let uniq: HashSet<&RegionId> = path.as_slice().iter().collect();
    assert_eq!(
        uniq.len(),
        path.len(),
        "HopPath contained duplicate region: {:?}",
        path.as_slice()
    );
    assert!(
        path.len() <= max_universe,
        "HopPath length {} exceeded universe size {}",
        path.len(),
        max_universe
    );
}

fn run_hop_trace(origin: usize, steps: &[usize], universe_size: usize) -> (String, String) {
    let origin_id = region(origin);
    let mut path = HopPath::new(origin_id.clone());
    assert_hop_path_nodup(&path, universe_size);

    let mut cmd = format!("sfu-hop-trace {origin}");
    let mut bits = Vec::with_capacity(steps.len());

    for &r in steps {
        cmd.push(' ');
        cmd.push_str(&r.to_string());
        let prev_len = path.len();
        let target = region(r);
        let already_in = path.contains(&target);
        match path.extend(target) {
            Some(next) => {
                assert!(
                    !already_in,
                    "extend succeeded on already-visited region {r}"
                );
                assert_eq!(next.len(), prev_len + 1);
                path = next;
                bits.push("1");
            }
            None => {
                assert!(already_in, "extend rejected unvisited region {r}");
                bits.push("0");
            }
        }
        assert_eq!(path.origin(), Some(&origin_id));
        assert_hop_path_nodup(&path, universe_size);
    }

    (cmd, bits.join(" "))
}

#[test]
fn lean_oracle_sfu_hop_path_boundaries() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_sfu_hop_path_boundaries (rtci-oracle not built)");
        return;
    };

    let boundary_cases: &[(usize, &[usize], usize)] = &[
        // Immediate self-loop attempts
        (0, &[0, 0, 1, 0, 1, 2, 2], 4),
        // 2-cycle & diamond revisit
        (0, &[1, 0, 2, 1, 3, 2, 0, 3], 4),
        // Triangle loop rejection
        (1, &[2, 0, 1, 2, 0], 3),
        // Full saturation of 8-region universe followed by revisits
        (0, &[1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7], 8),
        // Reverse order traversal
        (5, &[4, 3, 2, 1, 0, 5, 4, 3], 6),
    ];

    let mut commands = Vec::with_capacity(boundary_cases.len());
    let mut rust_outputs = Vec::with_capacity(boundary_cases.len());

    for &(origin, steps, universe) in boundary_cases {
        let (cmd, out) = run_hop_trace(origin, steps, universe);
        commands.push(cmd);
        rust_outputs.push(out);
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "sfu-hop-trace boundary mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_sfu_hop_traces() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_sfu_hop_traces (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x5F00_FEDE_2026);

    let mut commands = Vec::with_capacity(100);
    let mut rust_outputs = Vec::with_capacity(100);
    let mut total_ops = 0usize;

    // 100 randomized multi-region traces x 100 steps = 10,000 HopPath::extend ops
    // across region universes of size 2..=32.
    for trace_idx in 0..100usize {
        let universe_size = 2 + (trace_idx % 31); // sweeps 2..=32
        let origin = rng.gen_range(universe_size as u64) as usize;
        let mut steps = Vec::with_capacity(100);
        for _ in 0..100 {
            let r = rng.gen_range(universe_size as u64) as usize;
            steps.push(r);
        }

        total_ops += steps.len();
        let (cmd, out) = run_hop_trace(origin, &steps, universe_size);
        commands.push(cmd);
        rust_outputs.push(out);
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized sfu-hop-trace mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_sfu_hop_traces: {} extend ops across {} traces matched in {:.2?}",
        total_ops,
        commands.len(),
        started.elapsed()
    );
}
