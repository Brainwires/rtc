//! Live TURN relay load generator & latency/allocation-scale measurer.
//!
//! Works identically against `rtci-turn` (`examples/turn-server`) and `coturn` (`turnserver`)
//! over TURN-UDP, TURN-TCP, and TURN-TLS using RFC 8656 ChannelData.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_crypto::RTCCryptoProvider;
use rtci_shared::turn_framing::TurnStreamDecoder;
use rtci_shared::{TransportContext, TransportMessage, TransportProtocol};
use rtci_turn::client::{Client, ClientConfig, Event};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sansio::Protocol;
use serde::Serialize;

const PAYLOAD_BYTES: usize = 1_200;
const MAGIC: [u8; 4] = *b"RTBN";

#[derive(Debug)]
struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

#[derive(Debug, Serialize)]
struct RelayResult {
    scenario: String,
    transport: String,
    streams: usize,
    duration_s: f64,
    packets_sent: u64,
    packets_received: u64,
    bytes_received: u64,
    throughput_mbit_s: f64,
    pps_received: f64,
    latency_p50_us: f64,
    latency_p99_us: f64,
}

#[derive(Debug, Serialize)]
struct AllocScaleResult {
    scenario: String,
    requested: usize,
    established: usize,
    setup_ms: f64,
    allocs_per_s: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn make_provider() -> Arc<dyn RTCCryptoProvider> {
    Arc::new(rtci_crypto::providers::RingProvider::new())
}

fn gen_cert(cert_path: &str, key_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    fs::write(cert_path, ck.cert.pem())?;
    fs::write(key_path, ck.signing_key.serialize_pem())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// TURN-UDP session setup (Allocate + CreatePermission + ChannelBind)

struct UdpTurnSession {
    sock: UdpSocket,
    server_addr: SocketAddr,
    relayed_addr: SocketAddr,
    client: Client,
}

fn setup_udp_turn(
    server_addr: SocketAddr,
    peer_addr: Option<SocketAddr>,
    username: &str,
    password: &str,
    realm: &str,
    provider: Arc<dyn RTCCryptoProvider>,
) -> Result<UdpTurnSession, Box<dyn std::error::Error>> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))?;
    let local_addr = sock.local_addr()?;

    let cfg = ClientConfig {
        stun_serv_addr: server_addr.to_string(),
        turn_serv_addr: server_addr.to_string(),
        local_addr,
        transport_protocol: TransportProtocol::UDP,
        username: username.to_owned(),
        password: password.to_owned(),
        realm: realm.to_owned(),
        software: String::new(),
        rto_in_ms: 50,
        allocation_refresh_interval_cap: None,
        ..Default::default()
    };
    let mut client = Client::new(cfg, provider)?;
    client.allocate(Instant::now())?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut relayed_addr: Option<SocketAddr> = None;
    let mut perm_sent = false;
    let mut channel_bound = peer_addr.is_none();
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline {
        while let Some(tx) = client.poll_write() {
            let _ = sock.send_to(&tx.message, tx.transport.peer_addr);
        }
        while let Some(ev) = client.poll_event() {
            match ev {
                Event::AllocateResponse(_, addr) => {
                    relayed_addr = Some(addr);
                    if let Some(p) = peer_addr
                        && !perm_sent
                    {
                        client.relay(addr)?.create_permission(Instant::now(), p)?;
                        perm_sent = true;
                    }
                }
                Event::CreatePermissionResponse(_, _) => {
                    if let (Some(r_addr), Some(p)) = (relayed_addr, peer_addr) {
                        client.relay(r_addr)?.bind_channel(Instant::now(), p)?;
                    }
                }
                Event::AllocateError(_, e) => return Err(format!("allocate error: {e}").into()),
                Event::CreatePermissionError(_, e) => {
                    return Err(format!("create_permission error: {e}").into());
                }
                _ => {}
            }
        }
        while let Some(tx) = client.poll_write() {
            let _ = sock.send_to(&tx.message, tx.transport.peer_addr);
        }
        if let Some(r_addr) = relayed_addr {
            if let Some(p) = peer_addr
                && client.relay(r_addr)?.channel_ready(Instant::now(), p)
            {
                channel_bound = true;
            }
            if channel_bound {
                return Ok(UdpTurnSession {
                    sock,
                    server_addr,
                    relayed_addr: r_addr,
                    client,
                });
            }
        }

        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                client.handle_read(TransportMessage {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr,
                        peer_addr: from,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                let _ = client.handle_timeout(Instant::now());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err("TURN-UDP setup timed out".into())
}

// ---------------------------------------------------------------------------
// TURN-TCP / TURN-TLS stream session setup

trait StreamIo: Read + Write + Send {}
impl<T: Read + Write + Send> StreamIo for T {}

struct StreamTurnSession<S: StreamIo> {
    stream: S,
    relayed_addr: SocketAddr,
    client: Client,
    decoder: TurnStreamDecoder,
}

#[allow(clippy::too_many_arguments)]
fn setup_stream_turn<S: StreamIo>(
    mut stream: S,
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    peer_addr: SocketAddr,
    username: &str,
    password: &str,
    realm: &str,
    provider: Arc<dyn RTCCryptoProvider>,
) -> Result<StreamTurnSession<S>, Box<dyn std::error::Error>> {
    let cfg = ClientConfig {
        stun_serv_addr: server_addr.to_string(),
        turn_serv_addr: server_addr.to_string(),
        local_addr,
        transport_protocol: TransportProtocol::TCP,
        username: username.to_owned(),
        password: password.to_owned(),
        realm: realm.to_owned(),
        software: String::new(),
        rto_in_ms: 50,
        allocation_refresh_interval_cap: None,
        ..Default::default()
    };
    let mut client = Client::new(cfg, provider)?;
    client.allocate(Instant::now())?;
    let mut decoder = TurnStreamDecoder::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut relayed_addr: Option<SocketAddr> = None;
    let mut perm_sent = false;
    let mut buf = [0u8; 8192];

    while Instant::now() < deadline {
        while let Some(tx) = client.poll_write() {
            stream.write_all(&tx.message)?;
        }
        stream.flush()?;
        while let Some(ev) = client.poll_event() {
            match ev {
                Event::AllocateResponse(_, addr) => {
                    relayed_addr = Some(addr);
                    if !perm_sent {
                        client
                            .relay(addr)?
                            .create_permission(Instant::now(), peer_addr)?;
                        perm_sent = true;
                    }
                }
                Event::CreatePermissionResponse(_, _) => {
                    if let Some(r_addr) = relayed_addr {
                        client
                            .relay(r_addr)?
                            .bind_channel(Instant::now(), peer_addr)?;
                    }
                }
                Event::AllocateError(_, e) => return Err(format!("allocate error: {e}").into()),
                Event::CreatePermissionError(_, e) => {
                    return Err(format!("create_permission error: {e}").into());
                }
                _ => {}
            }
        }
        while let Some(tx) = client.poll_write() {
            stream.write_all(&tx.message)?;
        }
        stream.flush()?;
        if let Some(r_addr) = relayed_addr
            && client
                .relay(r_addr)?
                .channel_ready(Instant::now(), peer_addr)
        {
            return Ok(StreamTurnSession {
                stream,
                relayed_addr: r_addr,
                client,
                decoder,
            });
        }

        match stream.read(&mut buf) {
            Ok(0) => return Err("TURN stream closed during setup".into()),
            Ok(n) => {
                decoder.extend_from_slice(&buf[..n]);
                while let Some(frame) = decoder.next_message()? {
                    client.handle_read(TransportMessage {
                        now: Instant::now(),
                        transport: TransportContext {
                            local_addr,
                            peer_addr: server_addr,
                            ecn: None,
                            transport_protocol: TransportProtocol::TCP,
                        },
                        message: BytesMut::from(frame.as_slice()),
                    })?;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                let _ = client.handle_timeout(Instant::now());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err("TURN stream setup timed out".into())
}

// ---------------------------------------------------------------------------
// Scenarios

fn encode_packet(buf: &mut [u8], seq: u64, sent_ns: u64) {
    buf[0..4].copy_from_slice(&MAGIC);
    buf[4..12].copy_from_slice(&seq.to_le_bytes());
    buf[12..20].copy_from_slice(&sent_ns.to_le_bytes());
}

fn decode_sent_ns(buf: &[u8]) -> Option<u64> {
    if buf.len() >= 20 && buf[0..4] == MAGIC {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&buf[12..20]);
        Some(u64::from_le_bytes(arr))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn run_udp_relay(
    scenario: &str,
    server_addr: SocketAddr,
    username: &str,
    password: &str,
    realm: &str,
    streams: usize,
    pps_per_stream: Option<u64>,
    duration_secs: f64,
) -> Result<RelayResult, Box<dyn std::error::Error>> {
    let provider = make_provider();
    let epoch = Instant::now();
    let start_gate = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_recv = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(streams);

    for _ in 0..streams {
        let peer_sock = UdpSocket::bind("127.0.0.1:0")?;
        peer_sock.set_read_timeout(Some(Duration::from_millis(20)))?;
        let peer_addr = peer_sock.local_addr()?;

        let mut sess = setup_udp_turn(
            server_addr,
            Some(peer_addr),
            username,
            password,
            realm,
            provider.clone(),
        )?;

        let gate_rx = start_gate.clone();
        let stop_rx = stop.clone();
        let recv_cnt = total_recv.clone();
        let recv_bytes = total_bytes.clone();

        // Peer receiver thread measuring one-way relay latency (same-host monotonic clock) & throughput.
        let rx_handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut lats = Vec::with_capacity(4096);
            let mut sample_idx = 0u64;
            while !stop_rx.load(Ordering::Relaxed) {
                match peer_sock.recv_from(&mut buf) {
                    Ok((n, _from)) => {
                        if !gate_rx.load(Ordering::Relaxed) {
                            continue;
                        }
                        let now_ns = epoch.elapsed().as_nanos() as u64;
                        recv_cnt.fetch_add(1, Ordering::Relaxed);
                        recv_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        sample_idx += 1;
                        if sample_idx.is_multiple_of(4)
                            && lats.len() < 16_384
                            && let Some(sent_ns) = decode_sent_ns(&buf[..n])
                        {
                            let delta_us = now_ns.saturating_sub(sent_ns) as f64 / 1_000.0;
                            lats.push(delta_us);
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) => {}
                    Err(_) => break,
                }
            }
            lats
        });

        // Capture the 4-byte ChannelData header once so saturated mode avoids per-packet protocol overhead.
        let mut probe_payload = vec![0x5Au8; PAYLOAD_BYTES];
        encode_packet(&mut probe_payload, 0, epoch.elapsed().as_nanos() as u64);
        sess.client
            .relay(sess.relayed_addr)?
            .send_to(Instant::now(), &probe_payload, peer_addr)?;
        let first_frame = sess
            .client
            .poll_write()
            .ok_or("expected ChannelData frame")?
            .message;
        assert!(first_frame.len() >= 4 + PAYLOAD_BYTES);
        let ch_header: [u8; 4] = [
            first_frame[0],
            first_frame[1],
            first_frame[2],
            first_frame[3],
        ];
        let _ = sess.sock.send_to(&first_frame, sess.server_addr);

        let gate_tx = start_gate.clone();
        let stop_tx = stop.clone();
        let sent_cnt = total_sent.clone();
        let tx_handle = thread::spawn(move || {
            while !gate_tx.load(Ordering::Acquire) && !stop_tx.load(Ordering::Relaxed) {
                thread::yield_now();
            }
            let mut frame = vec![0x5Au8; 4 + PAYLOAD_BYTES];
            frame[0..4].copy_from_slice(&ch_header);
            let mut seq = 1u64;
            let start = Instant::now();
            let interval_ns = pps_per_stream.map(|p| 1_000_000_000u64 / p.max(1));

            while !stop_tx.load(Ordering::Relaxed) {
                if let Some(int_ns) = interval_ns {
                    let target = Duration::from_nanos(seq.saturating_mul(int_ns));
                    let elapsed = start.elapsed();
                    if target > elapsed {
                        let wait = target - elapsed;
                        if wait > Duration::from_micros(250) {
                            thread::sleep(wait - Duration::from_micros(100));
                        } else {
                            thread::yield_now();
                        }
                        continue;
                    }
                }
                let now_ns = epoch.elapsed().as_nanos() as u64;
                encode_packet(&mut frame[4..], seq, now_ns);
                if sess.sock.send_to(&frame, sess.server_addr).is_ok() {
                    sent_cnt.fetch_add(1, Ordering::Relaxed);
                }
                seq += 1;
            }
            // Keep `sess.client` alive until the end so the allocation stays valid.
            drop(sess);
        });

        handles.push((tx_handle, rx_handle));
    }

    // Brief pause so the initial warmup probes finish populating server fast-path routes.
    thread::sleep(Duration::from_millis(5));
    let run_start = Instant::now();
    start_gate.store(true, Ordering::Release);
    thread::sleep(Duration::from_secs_f64(duration_secs));
    stop.store(true, Ordering::Relaxed);
    let actual_secs = run_start.elapsed().as_secs_f64();

    let mut all_lats = Vec::new();
    for (tx, rx) in handles {
        let _ = tx.join();
        if let Ok(mut l) = rx.join() {
            all_lats.append(&mut l);
        }
    }
    all_lats.sort_by(f64::total_cmp);

    let pkts_sent = total_sent.load(Ordering::Relaxed);
    let pkts_recv = total_recv.load(Ordering::Relaxed);
    let bytes_recv = total_bytes.load(Ordering::Relaxed);

    Ok(RelayResult {
        scenario: scenario.to_owned(),
        transport: "udp".to_owned(),
        streams,
        duration_s: actual_secs,
        packets_sent: pkts_sent,
        packets_received: pkts_recv,
        bytes_received: bytes_recv,
        throughput_mbit_s: (bytes_recv as f64 * 8.0) / actual_secs / 1e6,
        pps_received: pkts_recv as f64 / actual_secs,
        latency_p50_us: percentile(&all_lats, 0.50),
        latency_p99_us: percentile(&all_lats, 0.99),
    })
}

fn run_stream_relay(
    scenario: &str,
    use_tls: bool,
    server_addr: SocketAddr,
    username: &str,
    password: &str,
    realm: &str,
    duration_secs: f64,
) -> Result<RelayResult, Box<dyn std::error::Error>> {
    let provider = make_provider();
    let epoch = Instant::now();
    let peer_sock = UdpSocket::bind("127.0.0.1:0")?;
    peer_sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    let peer_addr = peer_sock.local_addr()?;

    let tcp = TcpStream::connect(server_addr)?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_millis(20)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let local_addr = tcp.local_addr()?;

    let stream: Box<dyn StreamIo> = if use_tls {
        #[allow(deprecated)]
        let tls_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(tls_provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth();
        let server_name = ServerName::try_from("localhost")?;
        let conn = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name)?;
        Box::new(rustls::StreamOwned::new(conn, tcp))
    } else {
        Box::new(tcp)
    };

    let mut sess = setup_stream_turn(
        stream,
        local_addr,
        server_addr,
        peer_addr,
        username,
        password,
        realm,
        provider,
    )?;

    // Capture the 4-byte ChannelData framing header (padded to 4-byte boundary per RFC 8656 §12.5).
    let mut probe_payload = vec![0x5Au8; PAYLOAD_BYTES];
    encode_packet(&mut probe_payload, 0, epoch.elapsed().as_nanos() as u64);
    sess.client
        .relay(sess.relayed_addr)?
        .send_to(Instant::now(), &probe_payload, peer_addr)?;
    let first_frame = sess
        .client
        .poll_write()
        .ok_or("expected stream ChannelData frame")?
        .message;
    let frame_len = first_frame.len(); // 4 + 1200 = 1204 (already 4-byte aligned)
    let ch_header: [u8; 4] = [
        first_frame[0],
        first_frame[1],
        first_frame[2],
        first_frame[3],
    ];

    let stop = Arc::new(AtomicBool::new(false));
    let total_recv = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));

    let stop_rx = stop.clone();
    let recv_cnt = total_recv.clone();
    let recv_bytes = total_bytes.clone();

    let rx_handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut lats = Vec::with_capacity(8192);
        let mut idx = 0u64;
        while !stop_rx.load(Ordering::Relaxed) {
            match peer_sock.recv_from(&mut buf) {
                Ok((n, _)) => {
                    let now_ns = epoch.elapsed().as_nanos() as u64;
                    recv_cnt.fetch_add(1, Ordering::Relaxed);
                    recv_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    idx += 1;
                    if idx.is_multiple_of(4)
                        && lats.len() < 16_384
                        && let Some(sent_ns) = decode_sent_ns(&buf[..n])
                    {
                        lats.push(now_ns.saturating_sub(sent_ns) as f64 / 1_000.0);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
        lats
    });

    // Write ChannelData frames continuously for `duration_secs`.
    let mut frame = vec![0x5Au8; frame_len];
    frame[0..4].copy_from_slice(&ch_header);
    let run_start = Instant::now();
    let deadline = run_start + Duration::from_secs_f64(duration_secs);
    let mut sent = 0u64;
    while Instant::now() < deadline {
        let now_ns = epoch.elapsed().as_nanos() as u64;
        encode_packet(&mut frame[4..], sent, now_ns);
        if sess.stream.write_all(&frame).is_err() {
            break;
        }
        sent += 1;
    }
    let _ = sess.stream.flush();
    // Brief drain so in-flight packets arrive at peer_sock.
    thread::sleep(Duration::from_millis(40));
    let actual_secs = run_start.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);

    let mut all_lats = rx_handle.join().unwrap_or_default();
    all_lats.sort_by(f64::total_cmp);

    let pkts_recv = total_recv.load(Ordering::Relaxed);
    let bytes_recv = total_bytes.load(Ordering::Relaxed);
    let _ = sess.decoder;

    Ok(RelayResult {
        scenario: scenario.to_owned(),
        transport: if use_tls { "tls" } else { "tcp" }.to_owned(),
        streams: 1,
        duration_s: actual_secs,
        packets_sent: sent,
        packets_received: pkts_recv,
        bytes_received: bytes_recv,
        throughput_mbit_s: (bytes_recv as f64 * 8.0) / actual_secs / 1e6,
        pps_received: pkts_recv as f64 / actual_secs,
        latency_p50_us: percentile(&all_lats, 0.50),
        latency_p99_us: percentile(&all_lats, 0.99),
    })
}

fn run_alloc_scale(
    server_addr: SocketAddr,
    username: &str,
    password: &str,
    realm: &str,
    count: usize,
    hold_ms: u64,
) -> Result<AllocScaleResult, Box<dyn std::error::Error>> {
    let provider = make_provider();
    let start = Instant::now();
    let mut sessions = Vec::with_capacity(count);

    // Parallelize allocation setup across up to 8 worker threads for fast scale-up.
    let workers = 8usize.min(count.max(1));
    let per_worker = count.div_ceil(workers);
    let mut handles = Vec::new();
    for w in 0..workers {
        let lo = w * per_worker;
        let hi = (lo + per_worker).min(count);
        if lo >= hi {
            continue;
        }
        let u = username.to_owned();
        let p = password.to_owned();
        let r = realm.to_owned();
        let prov = provider.clone();
        handles.push(thread::spawn(move || {
            let mut local = Vec::with_capacity(hi - lo);
            for _ in lo..hi {
                // Retry once on 437 Allocation Mismatch (ephemeral local UDP port reused from a
                // prior scenario whose allocation has not yet expired on the server).
                for _attempt in 0..3 {
                    match setup_udp_turn(server_addr, None, &u, &p, &r, prov.clone()) {
                        Ok(s) => {
                            local.push(s);
                            break;
                        }
                        Err(e) if e.to_string().contains("437") => continue,
                        Err(_) => break,
                    }
                }
            }
            local
        }));
    }
    for h in handles {
        if let Ok(mut v) = h.join() {
            sessions.append(&mut v);
        }
    }
    let setup_ms = start.elapsed().as_secs_f64() * 1_000.0;
    let established = sessions.len();

    let res = AllocScaleResult {
        scenario: format!("alloc_scale_{count}"),
        requested: count,
        established,
        setup_ms,
        allocs_per_s: if setup_ms > 0.0 {
            (established as f64) / (setup_ms / 1_000.0)
        } else {
            0.0
        },
    };
    // Emit JSON immediately while all allocations remain live so the parent harness can sample RSS!
    println!("{}", serde_json::to_string(&res)?);
    std::io::stdout().flush()?;
    if hold_ms > 0 {
        thread::sleep(Duration::from_millis(hold_ms));
    }
    drop(sessions);
    Ok(res)
}

fn get_arg(args: &[String], flag: &str, default: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| default.to_owned())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    match cmd {
        "gen-cert" => {
            let cert = get_arg(&args, "--cert", "turn-cert.pem");
            let key = get_arg(&args, "--key", "turn-key.pem");
            gen_cert(&cert, &key)?;
        }
        "udp-paced" => {
            let host = get_arg(&args, "--host", "127.0.0.1");
            let port: u16 = get_arg(&args, "--port", "3478").parse()?;
            let user = get_arg(&args, "--user", "bench");
            let pass = get_arg(&args, "--pass", "benchpass");
            let realm = get_arg(&args, "--realm", "bench.local");
            let streams: usize = get_arg(&args, "--streams", "1").parse()?;
            let pps: u64 = get_arg(&args, "--pps", "1000").parse()?;
            let secs: f64 = get_arg(&args, "--secs", "3.0").parse()?;
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let res = run_udp_relay(
                &format!("udp_{streams}x{pps}pps"),
                addr,
                &user,
                &pass,
                &realm,
                streams,
                Some(pps),
                secs,
            )?;
            println!("{}", serde_json::to_string(&res)?);
        }
        "udp-sat" => {
            let host = get_arg(&args, "--host", "127.0.0.1");
            let port: u16 = get_arg(&args, "--port", "3478").parse()?;
            let user = get_arg(&args, "--user", "bench");
            let pass = get_arg(&args, "--pass", "benchpass");
            let realm = get_arg(&args, "--realm", "bench.local");
            let streams: usize = get_arg(&args, "--streams", "4").parse()?;
            let secs: f64 = get_arg(&args, "--secs", "3.0").parse()?;
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let res = run_udp_relay(
                "udp_saturated",
                addr,
                &user,
                &pass,
                &realm,
                streams,
                None,
                secs,
            )?;
            println!("{}", serde_json::to_string(&res)?);
        }
        "tcp-sat" => {
            let host = get_arg(&args, "--host", "127.0.0.1");
            let port: u16 = get_arg(&args, "--port", "3478").parse()?;
            let user = get_arg(&args, "--user", "bench");
            let pass = get_arg(&args, "--pass", "benchpass");
            let realm = get_arg(&args, "--realm", "bench.local");
            let secs: f64 = get_arg(&args, "--secs", "3.0").parse()?;
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let res = run_stream_relay("tcp_saturated", false, addr, &user, &pass, &realm, secs)?;
            println!("{}", serde_json::to_string(&res)?);
        }
        "tls-sat" => {
            let host = get_arg(&args, "--host", "127.0.0.1");
            let port: u16 = get_arg(&args, "--port", "5349").parse()?;
            let user = get_arg(&args, "--user", "bench");
            let pass = get_arg(&args, "--pass", "benchpass");
            let realm = get_arg(&args, "--realm", "bench.local");
            let secs: f64 = get_arg(&args, "--secs", "3.0").parse()?;
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let res = run_stream_relay("tls_saturated", true, addr, &user, &pass, &realm, secs)?;
            println!("{}", serde_json::to_string(&res)?);
        }
        "alloc-scale" => {
            let host = get_arg(&args, "--host", "127.0.0.1");
            let port: u16 = get_arg(&args, "--port", "3478").parse()?;
            let user = get_arg(&args, "--user", "bench");
            let pass = get_arg(&args, "--pass", "benchpass");
            let realm = get_arg(&args, "--realm", "bench.local");
            let count: usize = get_arg(&args, "--count", "100").parse()?;
            let hold_ms: u64 = get_arg(&args, "--hold-ms", "600").parse()?;
            let addr: SocketAddr = format!("{host}:{port}").parse()?;
            let _ = run_alloc_scale(addr, &user, &pass, &realm, count, hold_ms)?;
        }
        _ => {
            eprintln!(
                "usage: turn-bench <gen-cert|udp-paced|udp-sat|tcp-sat|tls-sat|alloc-scale> [options]"
            );
            std::process::exit(2);
        }
    }
    Ok(())
}
