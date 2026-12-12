//! `MockRuntime::deterministic`: the runtime hands the engine a seeded random source and a
//! fixed wall clock, so two peer connections on it exchange the same datagrams, byte for byte
//! and at the same virtual instants, every time they run with the same seed: in one process,
//! and in another process (where every `HashMap` is keyed differently and the system clock
//! reads another time). Another seed gives other bytes.
//!
//! The call: a data channel and a video track (VP8 with RTX, the default interceptors) from
//! A to B, ICE, DTLS, SCTP, SRTP and the RTCP session's reports, over a 20 ms link. The trace
//! is every datagram the mock network carried: its virtual send time, its addresses and its
//! bytes.
//!
//! The same seed in another process: `the_same_seed_gives_the_same_trace_in_another_process`
//! runs this test binary again for `trace_digest_for_another_process` with the seed in
//! `RTCI_DETERMINISTIC_SEED`, and compares the digest that process prints with its own. By
//! hand (each line printed once per process, so `uniq` leaves one when they agree):
//!
//! ```text
//! for i in 1 2; do RTCI_DETERMINISTIC_SEED=7 cargo test -p rtci-stream-driver \
//!   --features runtime-mock --test deterministic trace_digest_for_another_process \
//!   -- --exact --nocapture | grep RTCI-TRACE-DIGEST; done | uniq
//! ```

mod common;

use bytes::Bytes;
use common::{Peer, Result, run_until};
use rtci::interceptor::Registry;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_stream_driver::peer::{PeerDriver, PeerDriverConfig};
use rtci_stream_driver::runtime::mock::LinkConfig;
use rtci_stream_driver::runtime::{MockRuntime, Runtime};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
/// The longest a driver waits in one step.
const STEP: Duration = Duration::from_millis(5);
/// RTP packets A sends, one every 20 ms.
const PACKETS: u16 = 100;
/// How long the call runs on after the last packet, for the RTCP session's reports.
const TAIL: Duration = Duration::from_secs(3);
/// The environment variable that carries the seed to the other process.
const SEED_VAR: &str = "RTCI_DETERMINISTIC_SEED";
/// The prefix of the line the other process prints its digest on.
const DIGEST_LINE: &str = "RTCI-TRACE-DIGEST";

/// One datagram of the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    /// Its virtual send time, from the runtime's start.
    at: Duration,
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

/// What one run left: its datagrams.
struct Trace(Vec<Sent>);

impl Trace {
    /// A 64-bit FNV-1a digest of every datagram in order: send time, addresses, bytes.
    fn digest(&self) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |bytes: &[u8]| {
            for byte in bytes {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for sent in &self.0 {
            eat(&sent.at.as_nanos().to_le_bytes());
            eat(sent.from.to_string().as_bytes());
            eat(sent.to.to_string().as_bytes());
            eat(&(sent.data.len() as u64).to_le_bytes());
            eat(&sent.data);
        }
        hash
    }

    /// Where two traces part, for the failure message.
    fn first_difference(&self, other: &Trace) -> String {
        match self.0.iter().zip(&other.0).position(|(a, b)| a != b) {
            Some(i) => format!(
                "datagram {i} differs:\n  {:?}\n  {:?}",
                summary(&self.0[i]),
                summary(&other.0[i])
            ),
            None => format!(
                "one is a prefix of the other ({} and {} datagrams)",
                self.0.len(),
                other.0.len()
            ),
        }
    }
}

fn summary(sent: &Sent) -> String {
    let head: Vec<String> = sent
        .data
        .iter()
        .take(24)
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "{:?} {} -> {} {} bytes {}",
        sent.at,
        sent.from,
        sent.to,
        sent.data.len(),
        head.join("")
    )
}

/// A peer on `runtime` with VP8 and RTX, the default interceptors and a host candidate on
/// `ip`.
fn media_peer(runtime: &MockRuntime, ip: IpAddr) -> Result<Peer> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_setting_engine(SettingEngineBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(shared.now())?;
    Ok(Peer {
        driver: PeerDriver::with_runtime(shared, pc, PeerDriverConfig::on(vec![ip])),
        outgoing: vec![],
        open: None,
        received: vec![],
        states: vec![],
        ice_states: vec![],
        relay_end_of_candidates: false,
    })
}

/// A offers a data channel and a send-only video track, B answers.
fn negotiate(a: &mut Peer, b: &mut Peer) -> Result<RTCRtpSenderId> {
    a.driver
        .pc_mut()
        .create_data_channel("deterministic", None)?;
    let transceiver = a.driver.pc_mut().add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(
            RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                .with_streams(vec![])
                .with_send_encodings(vec![RTCRtpEncodingParameters {
                    active: true,
                    ..Default::default()
                }]),
        ),
    )?;
    let sender = a
        .driver
        .pc_mut()
        .rtp_transceiver(transceiver)
        .and_then(|t| t.sender())
        .ok_or("a send-only transceiver has a sender")?;
    let offer = a.driver.pc_mut().create_offer(None)?;
    let now = a.now();
    a.driver
        .pc_mut()
        .set_local_description(now, offer.clone())?;
    let now = b.now();
    b.driver.pc_mut().set_remote_description(now, offer)?;
    let answer = b.driver.pc_mut().create_answer(None)?;
    b.driver
        .pc_mut()
        .set_local_description(now, answer.clone())?;
    let now = a.now();
    a.driver.pc_mut().set_remote_description(now, answer)?;
    a.driver.flush()?;
    b.driver.flush()?;
    Ok(sender)
}

/// Writes one VP8-numbered RTP packet on `sender`.
fn send_rtp(a: &mut Peer, sender: RTCRtpSenderId, n: u16) -> Result<()> {
    let now = a.now();
    let mut rtp_sender = a.driver.pc_mut().rtp_sender(sender).ok_or("the sender")?;
    let parameters = rtp_sender.get_parameters();
    let ssrc = parameters.encodings[0]
        .rtp_coding_parameters
        .ssrc
        .ok_or("an SSRC")?;
    let payload_type = parameters
        .rtp_parameters
        .codecs
        .first()
        .ok_or("a negotiated codec")?
        .payload_type;
    rtp_sender.write_rtp(
        now,
        rtci::rtp::Packet {
            header: rtci::rtp::header::Header {
                version: 2,
                payload_type,
                sequence_number: 1000u16.wrapping_add(n),
                timestamp: u32::from(n) * 1800,
                ssrc,
                marker: true,
                ..Default::default()
            },
            payload: Bytes::from(vec![0x10u8; 200]),
        },
    )?;
    a.driver.flush()?;
    Ok(())
}

/// Runs the call on a deterministic runtime seeded with `seed` and returns its datagrams.
fn run(seed: u64) -> Result<Trace> {
    let runtime = MockRuntime::deterministic(seed);
    assert_eq!(
        runtime.deterministic_source().map(|source| source.seed()),
        Some(seed)
    );
    let base = runtime.now();
    runtime.net().set_links(
        A,
        B,
        LinkConfig::new().with_delay(Duration::from_millis(20)),
    );
    let trace = Arc::new(Mutex::new(Vec::new()));
    let sink = trace.clone();
    runtime.net().set_filter(Box::new(move |datagram| {
        sink.lock().unwrap_or_else(|e| e.into_inner()).push(Sent {
            at: datagram.at.saturating_duration_since(base),
            from: datagram.from,
            to: datagram.to,
            data: datagram.data.to_vec(),
        });
        true
    }));
    let mut a = media_peer(&runtime, A)?;
    let mut b = media_peer(&runtime, B)?;
    let sender = negotiate(&mut a, &mut b)?;
    runtime.run(async {
        let open = run_until(&mut a, &mut b, STEP, 20_000, |a, b| {
            a.open.is_some() && b.open.is_some() && a.connected() && b.connected()
        })
        .await?;
        assert!(open, "connected, the data channel open on both sides");
        a.send(b"from a")?;
        b.send(b"from b")?;
        for n in 0..PACKETS {
            send_rtp(&mut a, sender, n)?;
            let next = a.now() + Duration::from_millis(20);
            run_until(&mut a, &mut b, STEP, 1_000, |a, _| a.now() >= next).await?;
        }
        let end = a.now() + TAIL;
        run_until(&mut a, &mut b, STEP, 100_000, |a, _| a.now() >= end).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(a.received, vec![b"from b".to_vec()]);
    assert_eq!(b.received, vec![b"from a".to_vec()]);
    runtime.net().clear_filter();
    let datagrams = std::mem::take(&mut *trace.lock().unwrap_or_else(|e| e.into_inner()));
    Ok(Trace(datagrams))
}

#[test]
fn the_same_seed_gives_the_same_datagrams_byte_for_byte() -> Result<()> {
    let first = run(7)?;
    let second = run(7)?;
    // ICE, DTLS, SCTP, SRTP and SRTCP all crossed: a trace of a few hundred datagrams.
    assert!(
        first.0.len() > usize::from(PACKETS),
        "{} datagrams",
        first.0.len()
    );
    assert!(
        first.0 == second.0,
        "seed 7 twice: {}",
        first.first_difference(&second)
    );
    assert_eq!(first.digest(), second.digest());
    Ok(())
}

#[test]
fn another_seed_gives_other_datagrams() -> Result<()> {
    let seven = run(7)?;
    let eight = run(8)?;
    assert_ne!(seven.digest(), eight.digest());
    // Not only the digest: the datagrams themselves (STUN transaction IDs, ICE credentials,
    // DTLS randoms and keys, SSRCs are all drawn from the seed).
    assert!(seven.0 != eight.0, "seeds 7 and 8 gave the same datagrams");
    Ok(())
}

/// Prints the digest of the seed in `RTCI_DETERMINISTIC_SEED` for the process that started
/// this one (`the_same_seed_gives_the_same_trace_in_another_process`, or a person comparing
/// two runs); without the variable it does nothing.
#[test]
fn trace_digest_for_another_process() -> Result<()> {
    let Ok(seed) = std::env::var(SEED_VAR) else {
        return Ok(());
    };
    let seed: u64 = seed.parse()?;
    let trace = run(seed)?;
    println!(
        "{DIGEST_LINE} seed={seed} datagrams={} digest={:016x}",
        trace.0.len(),
        trace.digest()
    );
    Ok(())
}

#[test]
fn the_same_seed_gives_the_same_trace_in_another_process() -> Result<()> {
    if std::env::var_os(SEED_VAR).is_some() {
        // This is the other process.
        return Ok(());
    }
    let here = run(11)?;
    let expected = format!(
        "{DIGEST_LINE} seed=11 datagrams={} digest={:016x}",
        here.0.len(),
        here.digest()
    );
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "trace_digest_for_another_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(SEED_VAR, "11")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the other process failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let there = stdout
        .lines()
        .find_map(|line| {
            line.find(DIGEST_LINE)
                .map(|at| line[at..].trim().to_owned())
        })
        .ok_or_else(|| format!("no digest from the other process: {stdout}"))?;
    assert_eq!(there, expected, "seed 11 here and in another process");
    Ok(())
}
