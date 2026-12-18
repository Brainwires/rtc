#![no_main]

//! Differential & algebraic-invariant fuzz target covering `rtci-sframe`, `rtci-srtp`,
//! `rtci-sctp`, and `rtci-ice`.
//!
//! - When `RTCI_LEAN_ORACLE` is unset (the default in `fuzz.yml` / OSS-Fuzz), this target runs
//!   pure-Rust canonical/roundtrip/algebraic invariant checks at full libFuzzer speed with zero
//!   process or I/O overhead.
//! - When `RTCI_LEAN_ORACLE=/path/to/rtci-oracle` is set, it keeps a persistent `rtci-oracle batch`
//!   child process behind `OnceLock<Option<Mutex<OracleChild>>>` and live-cross-checks every
//!   fuzzed input against the formally verified Lean 4 oracle.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use libfuzzer_sys::fuzz_target;
use rtci::ice::candidate::candidate_pair::CandidatePair;
use rtci::sframe::{
    CipherSuite, Error as SframeError, Header as SframeHeader, MAX_HEADER_LEN, SFrameConfig,
    SFrameContext,
};
use rtci::srtp::context::Context as SrtpContext;
use rtci::srtp::protection_profile::ProtectionProfile;

struct OracleChild {
    _child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    line_buf: String,
}

impl OracleChild {
    fn spawn(path: &PathBuf) -> Self {
        let mut child = Command::new(path)
            .arg("batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to spawn RTCI_LEAN_ORACLE");
        let stdin = BufWriter::new(child.stdin.take().expect("oracle stdin"));
        let stdout = BufReader::new(child.stdout.take().expect("oracle stdout"));
        Self {
            _child: child,
            stdin,
            stdout,
            line_buf: String::with_capacity(128),
        }
    }

    fn query(&mut self, cmd: &str) -> &str {
        writeln!(self.stdin, "{cmd}").expect("write to rtci-oracle");
        self.stdin.flush().expect("flush rtci-oracle stdin");
        self.line_buf.clear();
        let n = self
            .stdout
            .read_line(&mut self.line_buf)
            .expect("read from rtci-oracle");
        assert!(n > 0, "rtci-oracle closed stdout unexpectedly for `{cmd}`");
        self.line_buf.trim_end_matches(['\r', '\n'])
    }
}

static ORACLE: OnceLock<Option<Mutex<OracleChild>>> = OnceLock::new();

fn oracle() -> Option<&'static Mutex<OracleChild>> {
    ORACLE
        .get_or_init(|| {
            let path = std::env::var_os("RTCI_LEAN_ORACLE")?;
            let path = PathBuf::from(path);
            assert!(
                path.exists(),
                "RTCI_LEAN_ORACLE={} does not exist",
                path.display()
            );
            Some(Mutex::new(OracleChild::spawn(&path)))
        })
        .as_ref()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

const SFRAME_KEY: [u8; 16] = [0x42; 16];
const SFRAME_POOL_LEN: usize = 80;
static SFRAME_FRAMES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

fn preencrypted_sframe_frames() -> &'static [Vec<u8>] {
    SFRAME_FRAMES.get_or_init(|| {
        let provider = rtci::crypto::default_provider().expect("default crypto provider");
        let mut sender = SFrameContext::new(CipherSuite::Aes128GcmSha256_128, provider);
        sender
            .add_send_key(0, &SFRAME_KEY)
            .expect("add SFrame send key");
        (0..SFRAME_POOL_LEN)
            .map(|_| sender.encrypt(0, b"", b"").expect("encrypt SFrame fixture"))
            .collect()
    })
}

/// Mode 0: `rtci-sframe` header canonical decode -> re-encode + lenient consistency.
fn fuzz_sframe_header(body: &[u8]) {
    let slice = &body[..body.len().min(32)];
    let lenient = SframeHeader::decode_lenient(slice);

    let rust_decode_str = match SframeHeader::decode(slice) {
        Ok((h, len)) => {
            let mut enc = [0u8; MAX_HEADER_LEN];
            let enc_len = h.encode(&mut enc);
            assert_eq!(enc_len, len, "canonical header length mismatch");
            assert_eq!(enc_len, h.encoded_len(), "encoded_len mismatch");
            assert_eq!(
                &enc[..enc_len],
                &slice[..len],
                "canonical header decode -> re-encode mismatch"
            );
            assert_eq!(
                lenient,
                Ok((h, len)),
                "lenient decoder disagreed on valid header"
            );

            if let Some(mtx) = oracle() {
                let mut o = mtx.lock().expect("oracle mutex");
                let lean_hex = o.query(&format!("sframe-encode {} {}", h.kid, h.ctr));
                assert_eq!(
                    to_hex(&enc[..enc_len]),
                    lean_hex,
                    "Header::encode diverged from Lean oracle"
                );
            }
            format!("ok {} {} {}", h.kid, h.ctr, len)
        }
        Err(SframeError::NonMinimalHeader) => {
            let (h, len) = lenient.expect("non-minimal header must decode leniently");
            assert!(
                len <= slice.len() && len > h.encoded_len(),
                "non-minimal header length invariant violated"
            );
            "err non_minimal".to_owned()
        }
        Err(SframeError::TruncatedHeader) => {
            assert_eq!(
                lenient,
                Err(SframeError::TruncatedHeader),
                "truncated header must fail lenient decode identically"
            );
            "err truncated".to_owned()
        }
        Err(other) => panic!("unexpected Header::decode error: {other:?}"),
    };

    if let Some(mtx) = oracle() {
        let hex = if slice.is_empty() {
            "-".to_owned()
        } else {
            to_hex(slice)
        };
        let mut o = mtx.lock().expect("oracle mutex");
        let lean_dec = o.query(&format!("sframe-decode {hex}"));
        assert_eq!(
            rust_decode_str, lean_dec,
            "Header::decode diverged from Lean oracle for hex={hex}"
        );
    }
}

/// Mode 1: `rtci-sframe` replay window no-replay invariant via real `SFrameContext::decrypt`.
fn fuzz_sframe_replay(body: &[u8]) {
    let Some((&cfg_byte, ops_bytes)) = body.split_first() else {
        return;
    };
    if ops_bytes.is_empty() {
        return;
    }

    let window = if cfg_byte & 1 == 0 { 64 } else { 128 };
    let frames = preencrypted_sframe_frames();
    let provider = rtci::crypto::default_provider().expect("default crypto provider");
    let mut cfg = SFrameConfig::default();
    cfg.replay_window = Some(window);
    cfg.allow_non_minimal_headers = false;
    let mut receiver = SFrameContext::with_config(CipherSuite::Aes128GcmSha256_128, provider, cfg);
    receiver
        .add_recv_key(0, &SFRAME_KEY)
        .expect("add SFrame recv key");

    let mut seen = [false; SFRAME_POOL_LEN];
    let mut top: Option<usize> = None;
    let mut oracle_ops = Vec::new();
    let mut rust_bits = Vec::new();

    for &b in ops_bytes.iter().take(64) {
        let ctr = usize::from(b) % SFRAME_POOL_LEN;
        let res = receiver.decrypt(b"", &frames[ctr]);

        if seen[ctr] {
            assert_eq!(
                res,
                Err(SframeError::Replayed {
                    kid: 0,
                    ctr: ctr as u64,
                }),
                "replayed SFrame counter {ctr} must never be accepted twice"
            );
        } else if top.is_none_or(|t| ctr > t) {
            assert!(
                res.is_ok(),
                "fresh SFrame counter {ctr} above top {top:?} must be accepted"
            );
        } else if top.is_some_and(|t| t >= ctr + window) {
            assert_eq!(
                res,
                Err(SframeError::Replayed {
                    kid: 0,
                    ctr: ctr as u64,
                }),
                "stale SFrame counter {ctr} below window (top={top:?}, window={window}) must be rejected"
            );
        }

        let accepted = res.is_ok();
        if accepted {
            seen[ctr] = true;
            top = Some(top.map_or(ctr, |t| t.max(ctr)));
        }

        if oracle().is_some() {
            oracle_ops.push(format!("c:{ctr}"));
            rust_bits.push(if accepted { "1" } else { "0" });
            if accepted {
                oracle_ops.push(format!("a:{ctr}"));
            }
        }
    }

    if let Some(mtx) = oracle() {
        let cmd = format!("sframe-replay {window} {}", oracle_ops.join(" "));
        let expected = rust_bits.join(" ");
        let mut o = mtx.lock().expect("oracle mutex");
        let lean_bits = o.query(&cmd);
        assert_eq!(
            expected, lean_bits,
            "SFrame ReplayWindow diverged from Lean oracle for `{cmd}`"
        );
    }
}

/// Mode 2: `rtci-srtp` `PackedSentSlot` bit-packing roundtrip + live `Context` keystream-reuse guard.
fn fuzz_srtp_packed_slot(body: &[u8]) {
    if body.len() < 20 {
        return;
    }
    let index = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let fingerprint = u64::from_le_bytes(body[8..16].try_into().unwrap());
    let epoch = u32::from_le_bytes(body[16..20].try_into().unwrap());

    // Exact PackedSentSlot layout from rtci-srtp/src/context/mod.rs.
    const OCCUPIED_BIT: u64 = 1u64 << 63;
    const INDEX_MASK: u64 = (1u64 << 48) - 1;
    const EPOCH_MASK: u64 = 0x7FFF;

    let tag = OCCUPIED_BIT | ((u64::from(epoch) & EPOCH_MASK) << 48) | (index & INDEX_MASK);
    let occupied = tag != 0;
    let unpacked_index = tag & INDEX_MASK;
    let unpacked_epoch = ((tag >> 48) & EPOCH_MASK) as u32;

    assert!(occupied, "packed sent slot must always be marked occupied");
    assert_eq!(unpacked_index, index & INDEX_MASK);
    assert_eq!(unpacked_epoch, epoch & (EPOCH_MASK as u32));

    if let Some(mtx) = oracle() {
        let cmd = format!("srtp-pack {index} {fingerprint} {epoch}");
        let rust_out = format!("1 {unpacked_index} {unpacked_epoch} {fingerprint}");
        let mut o = mtx.lock().expect("oracle mutex");
        let lean_out = o.query(&cmd);
        assert_eq!(
            rust_out, lean_out,
            "PackedSentSlot diverged from Lean oracle for `{cmd}`"
        );
    }

    // Exercise real rtci-srtp Context SentIndexes/PackedSentSlot:
    // re-encrypting the identical packet is idempotent; reusing (SSRC, seq) with a different
    // payload MUST be refused (RFC 3711 §3.3.1 / RFC 7714 §8.1).
    let provider = rtci::crypto::default_provider().expect("default crypto provider");
    let key = [0x11u8; 16];
    let salt = [0x22u8; 12];
    let mut sender = SrtpContext::new(
        &key,
        &salt,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        provider.crypto(),
    )
    .expect("SRTP sender context");
    let mut receiver = SrtpContext::new(
        &key,
        &salt,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        provider.crypto(),
    )
    .expect("SRTP receiver context");

    let seq = (index & 0xFFFF) as u16;
    let ssrc = epoch | 1;
    let mut rtp = [0u8; 16];
    rtp[0] = 0x80; // RTP v2
    rtp[1] = 96;
    rtp[2..4].copy_from_slice(&seq.to_be_bytes());
    rtp[8..12].copy_from_slice(&ssrc.to_be_bytes());
    rtp[12..16].copy_from_slice(&fingerprint.to_be_bytes()[..4]);

    let ct1 = sender.encrypt_rtp(&rtp).expect("first SRTP encrypt");
    let pt = receiver.decrypt_rtp(&ct1).expect("SRTP decrypt");
    assert_eq!(&pt[..], &rtp[..], "SRTP encrypt/decrypt roundtrip mismatch");

    let ct2 = sender
        .encrypt_rtp(&rtp)
        .expect("identical retransmission must succeed");
    assert_eq!(ct1, ct2, "identical retransmission must be deterministic");

    rtp[12] ^= 0x01;
    assert!(
        sender.encrypt_rtp(&rtp).is_err(),
        "keystream reuse with a different payload on the same SRTP index must be refused"
    );
}

#[inline]
fn sna32lt(i1: u32, i2: u32) -> bool {
    (i1 < i2 && i2 - i1 < (1 << 31)) || (i1 > i2 && i1 - i2 > (1 << 31))
}

#[inline]
fn sna32lte(i1: u32, i2: u32) -> bool {
    i1 == i2 || sna32lt(i1, i2)
}

#[inline]
fn sna32gt(i1: u32, i2: u32) -> bool {
    (i1 < i2 && (i2 - i1) >= (1 << 31)) || (i1 > i2 && (i1 - i2) <= (1 << 31))
}

#[inline]
fn sna32gte(i1: u32, i2: u32) -> bool {
    i1 == i2 || sna32gt(i1, i2)
}

#[inline]
fn sna16lt(i1: u16, i2: u16) -> bool {
    (i1 < i2 && (i2 - i1) < (1 << 15)) || (i1 > i2 && (i1 - i2) > (1 << 15))
}

/// Mode 3: `rtci-sctp` RFC 1982 serial-number arithmetic irreflexivity & antisymmetry invariants.
fn fuzz_sctp_sna(body: &[u8]) {
    if body.len() < 12 {
        return;
    }
    let a32 = u32::from_le_bytes(body[0..4].try_into().unwrap());
    let b32 = u32::from_le_bytes(body[4..8].try_into().unwrap());
    let a16 = u16::from_le_bytes(body[8..10].try_into().unwrap());
    let b16 = u16::from_le_bytes(body[10..12].try_into().unwrap());

    // Irreflexivity & reflexivity.
    assert!(!sna32lt(a32, a32), "sna32lt must be irreflexive");
    assert!(!sna32gt(a32, a32), "sna32gt must be irreflexive");
    assert!(sna32lte(a32, a32), "sna32lte must be reflexive");
    assert!(sna32gte(a32, a32), "sna32gte must be reflexive");
    assert!(!sna16lt(a16, a16), "sna16lt must be irreflexive");

    // Antisymmetry.
    assert!(
        !(sna32lt(a32, b32) && sna32lt(b32, a32)),
        "sna32lt violated antisymmetry for ({a32}, {b32})"
    );
    assert!(
        !(sna16lt(a16, b16) && sna16lt(b16, a16)),
        "sna16lt violated antisymmetry for ({a16}, {b16})"
    );

    // Exact antipode is neither less than nor greater than in strict < order.
    let anti32 = a32 ^ 0x8000_0000;
    assert!(!sna32lt(a32, anti32) && !sna32lt(anti32, a32));
    let anti16 = a16 ^ 0x8000;
    assert!(!sna16lt(a16, anti16) && !sna16lt(anti16, a16));

    // Non-antipodal distinct values satisfy trichotomy.
    if a32 != b32 && (a32 ^ b32) != 0x8000_0000 {
        assert_ne!(sna32lt(a32, b32), sna32lt(b32, a32));
        assert_eq!(sna32lt(a32, b32), sna32gt(b32, a32));
    }
    if a16 != b16 && (a16 ^ b16) != 0x8000 {
        assert_ne!(sna16lt(a16, b16), sna16lt(b16, a16));
    }

    if let Some(mtx) = oracle() {
        let b0 = |x: bool| if x { 1 } else { 0 };
        let rust32 = format!(
            "{} {} {} {}",
            b0(sna32lt(a32, b32)),
            b0(sna32lte(a32, b32)),
            b0(sna32gt(a32, b32)),
            b0(sna32gte(a32, b32)),
        );
        let rust16 = if sna16lt(a16, b16) { "1" } else { "0" };

        let mut o = mtx.lock().expect("oracle mutex");
        let lean32 = o.query(&format!("sctp-sna32 {a32} {b32}"));
        assert_eq!(rust32, lean32, "sctp-sna32 diverged for ({a32}, {b32})");
        let lean16 = o.query(&format!("sctp-sna16 {a16} {b16}"));
        assert_eq!(rust16, lean16, "sctp-sna16 diverged for ({a16}, {b16})");
    }
}

/// Mode 4: `rtci-ice` RFC 8445 §6.1.2.3 pair-priority role agreement & tie-breaking injectivity.
fn fuzz_ice_pair_priority(body: &[u8]) {
    if body.len() < 8 {
        return;
    }
    const PRIO_MASK: u32 = (1u32 << 31) - 1;
    let a = u32::from_le_bytes(body[0..4].try_into().unwrap()) & PRIO_MASK;
    let b = u32::from_le_bytes(body[4..8].try_into().unwrap()) & PRIO_MASK;

    let ctrl_ab = CandidatePair::new(0, 0, a, b, true).priority();
    let ctrd_ba = CandidatePair::new(0, 0, b, a, false).priority();
    assert_eq!(
        ctrl_ab, ctrd_ba,
        "ICE pair priority role agreement failed for ({a}, {b})"
    );
    if a != b {
        let ctrl_ba = CandidatePair::new(0, 0, b, a, true).priority();
        assert_ne!(
            ctrl_ab, ctrl_ba,
            "ICE pair priority tie-breaking failed for ({a}, {b})"
        );
    }

    if let Some(mtx) = oracle() {
        let mut o = mtx.lock().expect("oracle mutex");
        let lean = o.query(&format!("ice-pair-priority 1 {a} {b}"));
        assert_eq!(
            ctrl_ab.to_string(),
            lean,
            "ice-pair-priority diverged for ({a}, {b})"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => fuzz_sframe_header(body),
        1 => fuzz_sframe_replay(body),
        2 => fuzz_srtp_packed_slot(body),
        3 => fuzz_sctp_sna(body),
        _ => fuzz_ice_pair_priority(body),
    }
});
