//! End-to-end WebRTC session trace conformance tests validated by the formally verified
//! Lean 4 `TraceMonitor` (`formal/lean/RtciFormal/TraceMonitor.lean`, invoked via
//! `rtci-oracle trace-check`).
//!
//! Each test drives real sans-I/O `RTCPeerConnection` ↔ `RTCPeerConnection` sessions over an
//! in-memory simulated network on a virtual clock — exercising real JSEP offer/answer and ICE
//! restart, real STUN connectivity checks and RFC 7675 consent refreshes, real DTLS handshakes,
//! real SRTP media with NACK/RTX, real SCTP DataChannels, and real RFC 9605 SFrame
//! encryption/decryption — records the observed protocol events directly from the peers and the
//! wire, and feeds the resulting traces into the Lean 4 `TraceMonitor`.

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use rtci::crypto::{CryptoError, RTCCrypto, RTCCryptoProvider, RTCRandom, default_provider};
use rtci::data_channel::RTCDataChannelId;
use rtci::interceptor::Registry;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::{RTCPeerConnectionState, RTCSignalingState};
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsTransportState, RTCIceCandidate,
    RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp::codec::opaque::{OpaqueDepacketizer, OpaquePayloader};
use rtci::rtp::header::Header as RtpHeader;
use rtci::rtp::packetizer::{Depacketizer, Payloader};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol;
use rtci::sframe::{CipherSuite, Header as SFrameHeader, SFrameContext};
use rtci::shared::marshal::Unmarshal;
use rtci::shared::time::SystemInstant;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::attributes::{ATTR_MESSAGE_INTEGRITY, ATTR_MESSAGE_INTEGRITY_SHA256};
use rtci::stun::message::{BINDING_SUCCESS, Message as StunMessage};
use std::collections::HashSet;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SFRAME_KID: u64 = 1;
const SFRAME_KEY: [u8; 16] = [0x42; 16];
const SFRAME_WINDOW: usize = 128;

/// Locates the `rtci-oracle` Lean 4 binary.
///
/// If `RTCI_LEAN_ORACLE` is set (as in `.github/workflows/formal-lean.yml`), asserts that the
/// binary exists so CI never silently skips Lean verification. Otherwise falls back to the
/// standard Lake build output inside `formal/lean/.lake/build/bin/rtci-oracle` and returns
/// `None` when Lean is not installed (e.g. generic `cargo test --workspace` CI jobs).
fn find_oracle() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RTCI_LEAN_ORACLE") {
        let p = PathBuf::from(&path);
        assert!(
            p.exists(),
            "RTCI_LEAN_ORACLE is set to {}, but that file does not exist",
            p.display()
        );
        return Some(p);
    }
    let fallback =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("formal/lean/.lake/build/bin/rtci-oracle");
    fallback.exists().then_some(fallback)
}

/// Runs `rtci-oracle trace-check <win_size>` with `trace_lines` on stdin.
/// Returns `(exit_success, trimmed_stdout)`.
fn run_trace_check(oracle: &Path, win_size: usize, trace_lines: &[String]) -> (bool, String) {
    let mut child = Command::new(oracle)
        .arg("trace-check")
        .arg(win_size.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", oracle.display()));

    {
        let mut stdin = child.stdin.take().expect("oracle stdin pipe");
        for line in trace_lines {
            writeln!(stdin, "{line}").expect("write trace line to oracle stdin");
        }
    }

    let output = child
        .wait_with_output()
        .expect("wait for rtci-oracle trace-check");
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() && output.status.success() {
        eprintln!("rtci-oracle stderr: {stderr}");
    }
    let combined = if stdout.is_empty() { stderr } else { stdout };
    (output.status.success(), combined)
}

/// Deterministic SplitMix64 PRNG so network impairments and crypto RNG are 100% reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `[0.0, 1.0)`.
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

struct SeededProvider {
    inner: Arc<dyn RTCCryptoProvider>,
    rng: Mutex<Rng>,
}

impl RTCCryptoProvider for SeededProvider {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn crypto(&self) -> &dyn RTCCrypto {
        self.inner.crypto()
    }

    fn random(&self) -> &dyn RTCRandom {
        self
    }
}

impl RTCRandom for SeededProvider {
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        let mut rng = self.rng.lock().map_err(|_| CryptoError::RandomnessFailed)?;
        for chunk in output.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

/// RFC 7983 demultiplexing: SRTP or SRTCP (`128..=191`).
fn is_srtp_or_srtcp(data: &[u8]) -> bool {
    matches!(data.first(), Some(128..=191))
}

/// Parses the clear RTP header of an SRTP packet (RFC 5761 §4 excludes RTCP payload types 192..=223).
fn parse_srtp_rtp_header(data: &[u8]) -> Option<RtpHeader> {
    if !is_srtp_or_srtcp(data) || data.len() < 12 || (192..=223).contains(&data[1]) {
        return None;
    }
    RtpHeader::unmarshal(&mut &data[..]).ok()
}

/// Parses a STUN Binding Success response and returns `Some(authenticated)`.
fn parse_stun_binding_success(data: &[u8]) -> Option<bool> {
    // RFC 7983: STUN first byte is 0..=3, and STUN header is at least 20 bytes with magic cookie.
    if data.len() < 20 || data[0] > 3 || data[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let mut msg = StunMessage::new();
    msg.unmarshal_binary(data).ok()?;
    if msg.typ != BINDING_SUCCESS {
        return None;
    }
    let authenticated =
        msg.contains(ATTR_MESSAGE_INTEGRITY) || msg.contains(ATTR_MESSAGE_INTEGRITY_SHA256);
    Some(authenticated)
}

/// Observes DTLS record headers in a UDP datagram (RFC 6347 plaintext/1.2 or RFC 9147 1.3 unified).
///
/// Returns `(plaintext_records: Vec<(epoch, seq)>, highest_observed_epoch: u64)`.
fn inspect_dtls_datagram(data: &[u8]) -> (Vec<(u64, u64)>, u64) {
    let mut plaintext_records = Vec::new();
    let mut max_epoch = 0u64;
    let mut offset = 0usize;

    while offset < data.len() {
        let first = data[offset];
        if (20..=26).contains(&first) {
            // Standard 13-byte DTLS record header (DTLS 1.2 or DTLS 1.3 plaintext epoch 0).
            if offset + 13 > data.len() {
                break;
            }
            let epoch = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as u64;
            let seq = u64::from_be_bytes([
                0,
                0,
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
                data[offset + 8],
                data[offset + 9],
                data[offset + 10],
            ]);
            let body_len = u16::from_be_bytes([data[offset + 11], data[offset + 12]]) as usize;
            if offset + 13 + body_len > data.len() {
                break;
            }
            max_epoch = max_epoch.max(epoch);
            plaintext_records.push((epoch, seq));
            offset += 13 + body_len;
        } else if (first & 0b1110_0000) == 0b0010_0000 {
            // DTLS 1.3 unified ciphertext header (RFC 9147 §4): low 2 bits carry epoch mod 4.
            // Handshake encrypted records use epoch 2; application data records use epoch 3.
            let epoch_low2 = (first & 0x03) as u64;
            max_epoch = max_epoch.max(epoch_low2);
            let has_cid = (first & 0x10) != 0;
            let seq_len = if (first & 0x08) != 0 { 2 } else { 1 };
            let has_len = (first & 0x04) != 0;
            if has_cid || !has_len {
                // Remaining datagram is a single record (or carries CID whose length isn't fixed).
                break;
            }
            let len_pos = offset + 1 + seq_len;
            if len_pos + 2 > data.len() {
                break;
            }
            let body_len = u16::from_be_bytes([data[len_pos], data[len_pos + 1]]) as usize;
            let next = len_pos + 2 + body_len;
            if next > data.len() {
                break;
            }
            offset = next;
        } else {
            break;
        }
    }

    (plaintext_records, max_epoch)
}

/// Simulated network impairment parameters between two sans-I/O peers.
#[derive(Clone, Copy)]
struct LinkProfile {
    /// Base one-way propagation delay.
    delay: Duration,
    /// Probability of dropping a media (SRTP/SRTCP) datagram.
    media_loss: f64,
    /// Probability of holding back a media datagram for extra jitter (reordering).
    media_reorder_prob: f64,
    /// Maximum extra delay for a reordered datagram.
    media_max_jitter: Duration,
    /// Probability of duplicating a delivered media datagram on the wire.
    media_dup_prob: f64,
}

impl LinkProfile {
    const CLEAN: Self = Self {
        delay: Duration::from_millis(5),
        media_loss: 0.0,
        media_reorder_prob: 0.0,
        media_max_jitter: Duration::ZERO,
        media_dup_prob: 0.0,
    };

    const IMPAIRED: Self = Self {
        delay: Duration::from_millis(20),
        media_loss: 0.05,
        media_reorder_prob: 0.45,
        media_max_jitter: Duration::from_millis(60),
        media_dup_prob: 0.04,
    };
}

struct InFlight {
    deliver_at: Instant,
    order: u64,
    from: SocketAddr,
    to: SocketAddr,
    data: BytesMut,
    is_duplicate: bool,
}

struct TracedPeer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    connected: bool,
    dtls_connected: bool,
    dtls_established_emitted: bool,
    observed_dtls_epoch: u64,
    observed_dtls_plaintext: HashSet<(u64, u64)>,
    channel: Option<RTCDataChannelId>,
    dc_received: Vec<Vec<u8>>,
    rtp_received: Vec<rtci::rtp::Packet>,
    /// Primary media SSRC tracked for SRTP `(roc, seq)` uniqueness.
    primary_send_ssrc: Option<u32>,
    srtp_last_seq: Option<u16>,
    srtp_roc: u32,
    /// Recorded `TraceMonitor` event lines for this peer.
    trace: Vec<String>,
}

impl TracedPeer {
    fn new(addr: &str, seed: u64, start: Instant) -> Result<Self> {
        let provider: Arc<dyn RTCCryptoProvider> = Arc::new(SeededProvider {
            inner: default_provider()?,
            rng: Mutex::new(Rng(seed)),
        });
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        let mut options = DefaultInterceptorOptions::default();
        options.rtcp_random = Some(provider.clone());
        options.wall_clock = Some(SystemInstant::at(start, Duration::from_secs(1_700_000_000)));
        let (registry, _) = register_default_interceptors_with_options(
            Registry::new(),
            &mut media_engine,
            &options,
        )?;
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_crypto_provider(provider)
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(start)?;

        Ok(Self {
            pc,
            addr: addr.parse()?,
            connected: false,
            dtls_connected: false,
            dtls_established_emitted: false,
            observed_dtls_epoch: 0,
            observed_dtls_plaintext: HashSet::new(),
            channel: None,
            dc_received: Vec::new(),
            rtp_received: Vec::new(),
            primary_send_ssrc: None,
            srtp_last_seq: None,
            srtp_roc: 0,
            trace: Vec::new(),
        })
    }

    fn candidate(&self) -> Result<RTCIceCandidateInit> {
        let candidate = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.addr.ip().to_string(),
                port: self.addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        Ok(RTCIceCandidate::from(&candidate).to_json()?)
    }

    fn record_signaling(&mut self, op: &str, sdp_type: &str) {
        self.trace.push(format!("sig {op} {sdp_type}"));
    }

    fn record_close(&mut self) -> Result<()> {
        self.pc.close()?;
        assert_eq!(self.pc.signaling_state(), RTCSignalingState::Closed);
        self.trace.push("sig-close".to_owned());
        Ok(())
    }

    fn drain_events(&mut self) -> Result<()> {
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    if state == RTCPeerConnectionState::Failed {
                        bail!("peer {} entered Failed connection state", self.addr);
                    }
                    self.connected = state == RTCPeerConnectionState::Connected;
                }
                RTCPeerConnectionEvent::OnDtlsTransportStateChange(
                    RTCDtlsTransportState::Connected,
                ) => {
                    self.dtls_connected = true;
                    if !self.dtls_established_emitted {
                        let epoch = self.observed_dtls_epoch.max(1);
                        self.trace.push(format!("dtls-established {epoch}"));
                        self.dtls_established_emitted = true;
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    self.channel = Some(id);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn drain_reads(&mut self) {
        while let Some(msg) = self.pc.poll_read() {
            match msg.message {
                RTCMessage::DataChannelMessage(_, m) => {
                    self.dc_received.push(m.data.to_vec());
                }
                RTCMessage::RtpPacket(_, packet) => {
                    self.rtp_received.push(packet);
                }
                _ => {}
            }
        }
    }

    fn observe_inbound_datagram(&mut self, now_ms: u64, data: &[u8], is_duplicate: bool) {
        if let Some(authenticated) = parse_stun_binding_success(data) {
            let auth_bit = if authenticated { 1 } else { 0 };
            self.trace.push(format!("ice-consent {now_ms} {auth_bit}"));
        } else if !is_srtp_or_srtcp(data) {
            let (records, max_ep) = inspect_dtls_datagram(data);
            self.observed_dtls_epoch = self.observed_dtls_epoch.max(max_ep);
            if !is_duplicate && !self.dtls_established_emitted {
                for (epoch, seq) in records {
                    if self.observed_dtls_plaintext.insert((epoch, seq)) {
                        self.trace.push(format!("dtls-recv {epoch} {seq}"));
                    }
                }
            }
        }
    }

    fn observe_outbound_datagram(&mut self, now_ms: u64, data: &[u8]) {
        if !is_srtp_or_srtcp(data) {
            let (_, max_ep) = inspect_dtls_datagram(data);
            self.observed_dtls_epoch = self.observed_dtls_epoch.max(max_ep);
            return;
        }
        // Any outgoing SRTP or SRTCP datagram is checked against DTLS establishment and
        // RFC 7675 consent freshness by the Lean 4 TraceMonitor.
        if let Some(hdr) = parse_srtp_rtp_header(data)
            && Some(hdr.ssrc) == self.primary_send_ssrc
        {
            if let Some(prev) = self.srtp_last_seq
                && prev > 0x8000
                && hdr.sequence_number < 0x8000
            {
                self.srtp_roc = self.srtp_roc.wrapping_add(1);
            }
            self.srtp_last_seq = Some(hdr.sequence_number);
            self.trace.push(format!(
                "srtp-protect {} {}",
                self.srtp_roc, hdr.sequence_number
            ));
        }
        self.trace.push(format!("ice-media {now_ms}"));
    }
}

struct SimWorld {
    peers: [TracedPeer; 2],
    start: Instant,
    now: Instant,
    link: LinkProfile,
    impairment_active: bool,
    rng: Rng,
    in_flight: Vec<InFlight>,
    order: u64,
    media_packets_sent: u64,
    media_packets_dropped: u64,
    media_packets_reordered: u64,
    media_packets_duplicated: u64,
}

impl SimWorld {
    fn new(link: LinkProfile, seed: u64) -> Result<Self> {
        let start = Instant::now();
        Ok(Self {
            peers: [
                TracedPeer::new("10.0.0.1:5000", seed ^ 0x1111_2222, start)?,
                TracedPeer::new("10.0.0.2:5000", seed ^ 0x3333_4444, start)?,
            ],
            start,
            now: start,
            link,
            impairment_active: false,
            rng: Rng(seed ^ 0x5555_6666),
            in_flight: Vec::new(),
            order: 0,
            media_packets_sent: 0,
            media_packets_dropped: 0,
            media_packets_reordered: 0,
            media_packets_duplicated: 0,
        })
    }

    fn now_ms(&self) -> u64 {
        self.now.duration_since(self.start).as_millis() as u64
    }

    fn negotiate_offer_answer(&mut self, restart_ice: bool) -> Result<()> {
        let now = self.now;
        if restart_ice {
            self.peers[0].pc.restart_ice();
        }
        let offer = self.peers[0].pc.create_offer(None)?;
        self.peers[0].pc.set_local_description(now, offer.clone())?;
        assert_eq!(
            self.peers[0].pc.signaling_state(),
            RTCSignalingState::HaveLocalOffer
        );
        self.peers[0].record_signaling("local", "offer");

        self.peers[1].pc.set_remote_description(now, offer)?;
        assert_eq!(
            self.peers[1].pc.signaling_state(),
            RTCSignalingState::HaveRemoteOffer
        );
        self.peers[1].record_signaling("remote", "offer");

        let answer = self.peers[1].pc.create_answer(None)?;
        self.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        assert_eq!(
            self.peers[1].pc.signaling_state(),
            RTCSignalingState::Stable
        );
        self.peers[1].record_signaling("local", "answer");

        self.peers[0].pc.set_remote_description(now, answer)?;
        assert_eq!(
            self.peers[0].pc.signaling_state(),
            RTCSignalingState::Stable
        );
        self.peers[0].record_signaling("remote", "answer");

        Ok(())
    }

    fn trickle_host_candidates(&mut self) -> Result<()> {
        for i in 0..2 {
            let candidate = self.peers[i].candidate()?;
            self.peers[i].pc.add_local_candidate(candidate.clone())?;
            self.peers[1 - i].pc.add_remote_candidate(candidate)?;
        }
        Ok(())
    }

    fn pump(&mut self) -> Result<()> {
        let now = self.now;
        let now_ms = self.now_ms();

        // 1. Drain any pending events/reads before polling writes so state transitions
        //    (notably DTLS Connected) are recorded strictly before subsequent outbound media.
        for peer in &mut self.peers {
            peer.drain_events()?;
            peer.drain_reads();
        }

        // 2. Collect outgoing datagrams from both peers and apply simulated link impairments.
        for i in 0..2 {
            while let Some(msg) = self.peers[i].pc.poll_write() {
                self.peers[i].observe_outbound_datagram(now_ms, &msg.message);

                let media = is_srtp_or_srtcp(&msg.message);
                let mut deliver_at = now + self.link.delay;
                let mut dup_at = None;

                if self.impairment_active && media {
                    self.media_packets_sent += 1;
                    if self.rng.unit() < self.link.media_loss {
                        self.media_packets_dropped += 1;
                        continue;
                    }
                    if self.rng.unit() < self.link.media_reorder_prob {
                        let extra = self.link.media_max_jitter.mul_f64(self.rng.unit());
                        deliver_at += extra;
                        self.media_packets_reordered += 1;
                    }
                    if self.rng.unit() < self.link.media_dup_prob {
                        let extra = Duration::from_millis(5)
                            + self.link.media_max_jitter.mul_f64(self.rng.unit());
                        dup_at = Some(deliver_at + extra);
                        self.media_packets_duplicated += 1;
                    }
                }

                self.order += 1;
                let from = msg.transport.local_addr;
                let to = msg.transport.peer_addr;
                if let Some(dup_time) = dup_at {
                    let dup_data = msg.message.clone();
                    self.order += 1;
                    self.in_flight.push(InFlight {
                        deliver_at: dup_time,
                        order: self.order,
                        from,
                        to,
                        data: dup_data,
                        is_duplicate: true,
                    });
                }
                self.in_flight.push(InFlight {
                    deliver_at,
                    order: self.order,
                    from,
                    to,
                    data: msg.message,
                    is_duplicate: false,
                });
            }
        }

        // 3. Deliver every datagram whose arrival time has arrived.
        let mut due = Vec::new();
        let mut idx = 0;
        while idx < self.in_flight.len() {
            if self.in_flight[idx].deliver_at <= now {
                due.push(self.in_flight.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        due.sort_by_key(|d| (d.deliver_at, d.order));

        for d in due {
            let Some(peer) = self.peers.iter_mut().find(|p| p.addr == d.to) else {
                continue;
            };
            peer.observe_inbound_datagram(now_ms, &d.data, d.is_duplicate);
            let _ = peer.pc.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: d.to,
                    peer_addr: d.from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: d.data,
            });
            peer.drain_events()?;
            peer.drain_reads();
        }

        Ok(())
    }

    fn advance_until(
        &mut self,
        target: Instant,
        stop: impl Fn(&[TracedPeer; 2]) -> bool,
    ) -> Result<()> {
        self.pump()?;
        while self.now < target && !stop(&self.peers) {
            let mut next = target;
            for peer in &mut self.peers {
                if let Some(deadline) = peer.pc.poll_timeout() {
                    next = next.min(deadline);
                }
            }
            if let Some(at) = self.in_flight.iter().map(|d| d.deliver_at).min() {
                next = next.min(at);
            }
            self.now = next.max(self.now + Duration::from_millis(1)).min(target);
            for peer in &mut self.peers {
                peer.pc.handle_timeout(self.now)?;
                peer.drain_events()?;
            }
            self.pump()?;
        }
        Ok(())
    }

    fn dc_roundtrip(&mut self, tag: &str) -> Result<()> {
        for from in 0..2 {
            let to = 1 - from;
            let payload = format!("{tag}:{from}->{to}").into_bytes();
            let before = self.peers[to].dc_received.len();
            let ch = self.peers[from]
                .channel
                .with_context(|| format!("peer {from} has no open DataChannel"))?;
            self.peers[from]
                .pc
                .data_channel(ch)
                .context("data channel handle")?
                .send(self.now, BytesMut::from(&payload[..]))?;
            let deadline = self.now + Duration::from_secs(5);
            self.advance_until(deadline, |peers| peers[to].dc_received.len() > before)?;
            assert_eq!(
                self.peers[to].dc_received.last(),
                Some(&payload),
                "DataChannel message {tag} ({from}->{to}) did not arrive intact"
            );
        }
        Ok(())
    }
}

/// Deterministic video frame payload for SFrame end-to-end verification.
fn test_frame_bytes(frame_idx: u32) -> Vec<u8> {
    (0..1800u32)
        .map(|i| ((i.wrapping_mul(3) + frame_idx.wrapping_mul(17)) % 251) as u8)
        .collect()
}

struct VideoStream {
    sender: RTCRtpSenderId,
    ssrc: u32,
    payload_type: u8,
    next_seq: u16,
    next_frame: u32,
}

/// Sends `count` SFrame-encrypted frames over `stream`, advancing `stream.next_seq` and
/// `stream.next_frame`.
fn send_sframe_video_frames(
    world: &mut SimWorld,
    stream: &mut VideoStream,
    encryptor: &mut SFrameContext,
    count: u32,
    frame_interval: Duration,
) -> Result<()> {
    for _ in 0..count {
        let frame_idx = stream.next_frame;
        let plaintext = test_frame_bytes(frame_idx);
        let ciphertext: Bytes = encryptor.encrypt(SFRAME_KID, b"", &plaintext)?.into();
        let chunks = OpaquePayloader.payload(1000, &ciphertext)?;
        let chunk_count = chunks.len();
        for (idx, payload) in chunks.into_iter().enumerate() {
            let now = world.now;
            world.peers[0]
                .pc
                .rtp_sender(stream.sender)
                .context("rtp sender")?
                .write_rtp(
                    now,
                    rtci::rtp::Packet {
                        header: RtpHeader {
                            version: 2,
                            payload_type: stream.payload_type,
                            sequence_number: stream.next_seq,
                            timestamp: 3000u32.wrapping_mul(frame_idx),
                            ssrc: stream.ssrc,
                            marker: idx + 1 == chunk_count,
                            ..Default::default()
                        },
                        payload,
                    },
                )?;
            stream.next_seq = stream.next_seq.wrapping_add(1);
        }
        stream.next_frame += 1;
        world.pump()?;
        let next = world.now + frame_interval;
        world.advance_until(next, |_| false)?;
    }
    Ok(())
}

/// Reassembles received RTP packets for `ssrc` on peer 1, decrypts each SFrame ciphertext with
/// `decryptor`, verifies plaintext integrity, and records `sframe-recv <ctr>` into peer 1's trace.
fn decrypt_received_sframes(
    peer: &mut TracedPeer,
    ssrc: u32,
    decryptor: &mut SFrameContext,
    start_seq: u16,
    expected_frames: u32,
) -> Result<usize> {
    let mut packets: Vec<rtci::rtp::Packet> = peer
        .rtp_received
        .iter()
        .filter(|p| p.header.ssrc == ssrc)
        .cloned()
        .collect();
    // Order by modular distance from `start_seq` so 16-bit sequence number wraparound sorts cleanly.
    packets.sort_by_key(|p| p.header.sequence_number.wrapping_sub(start_seq));
    packets.dedup_by_key(|p| p.header.sequence_number);

    let mut depacketizer = OpaqueDepacketizer::default();
    let mut decrypted_count = 0usize;
    for pkt in &packets {
        let unit = depacketizer.depacketize(&pkt.payload)?;
        if !unit.is_empty() {
            let (hdr, _) = SFrameHeader::decode(&unit)?;
            let plaintext = decryptor.decrypt(b"", &unit)?;
            assert_eq!(
                plaintext,
                test_frame_bytes(hdr.ctr as u32),
                "SFrame decrypted payload mismatch for counter {}",
                hdr.ctr
            );
            peer.trace.push(format!("sframe-recv {}", hdr.ctr));
            decrypted_count += 1;
        }
    }
    assert_eq!(
        decrypted_count, expected_frames as usize,
        "expected {expected_frames} SFrame frames decrypted, got {decrypted_count}"
    );
    Ok(decrypted_count)
}

/// Drives a complete clean offerer ↔ answerer session with media, DataChannel, SFrame, and
/// ICE restart, returning `(offerer_trace, answerer_trace)`.
fn run_clean_session_with_ice_restart() -> Result<(Vec<String>, Vec<String>)> {
    let mut world = SimWorld::new(LinkProfile::CLEAN, 0xCAFE_BABE_0001)?;

    // Configure video media track + DataChannel on offerer.
    let transceiver = world.peers[0].pc.add_transceiver_from_kind(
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
    let sender = RTCRtpSenderId::from(transceiver);
    world.peers[0].pc.create_data_channel("trace-dc", None)?;

    // Initial JSEP Offer/Answer + host candidates.
    world.negotiate_offer_answer(false)?;
    world.trickle_host_candidates()?;

    let connect_deadline = world.now + Duration::from_secs(10);
    world.advance_until(connect_deadline, |peers| {
        peers
            .iter()
            .all(|p| p.connected && p.dtls_connected && p.channel.is_some())
    })?;
    assert!(
        world
            .peers
            .iter()
            .all(|p| p.connected && p.dtls_connected && p.channel.is_some()),
        "both peers must reach Connected + DTLS Connected + open DataChannel"
    );

    let (ssrc, pt) = {
        let mut s = world.peers[0].pc.rtp_sender(sender).context("rtp sender")?;
        let params = s.get_parameters();
        (
            params.encodings[0]
                .rtp_coding_parameters
                .ssrc
                .context("video sender SSRC")?,
            params.rtp_parameters.codecs[0].payload_type,
        )
    };
    world.peers[0].primary_send_ssrc = Some(ssrc);

    let mut encryptor = SFrameContext::with_default_provider(CipherSuite::Aes128GcmSha256_128)?;
    encryptor.add_send_key(SFRAME_KID, &SFRAME_KEY)?;
    let mut decryptor = SFrameContext::with_default_provider(CipherSuite::Aes128GcmSha256_128)?;
    decryptor.add_recv_key(SFRAME_KID, &SFRAME_KEY)?;

    // Phase 1: send SFrame-protected RTP media + DataChannel roundtrip.
    let start_seq: u16 = 1000;
    let mut stream = VideoStream {
        sender,
        ssrc,
        payload_type: pt,
        next_seq: start_seq,
        next_frame: 0,
    };
    send_sframe_video_frames(
        &mut world,
        &mut stream,
        &mut encryptor,
        10,
        Duration::from_millis(33),
    )?;
    world.dc_roundtrip("before-ice-restart")?;

    // Phase 2: ICE restart renegotiation (second offer/answer cycle returning to stable).
    world.negotiate_offer_answer(true)?;
    world.trickle_host_candidates()?;
    let post_restart_settle = world.now + Duration::from_secs(2);
    world.advance_until(post_restart_settle, |_| false)?;

    // Phase 3: continue media + DataChannel flow after ICE restart.
    send_sframe_video_frames(
        &mut world,
        &mut stream,
        &mut encryptor,
        10,
        Duration::from_millis(33),
    )?;
    world.dc_roundtrip("after-ice-restart")?;

    let flush_until = world.now + Duration::from_secs(1);
    world.advance_until(flush_until, |_| false)?;

    decrypt_received_sframes(
        &mut world.peers[1],
        ssrc,
        &mut decryptor,
        start_seq,
        stream.next_frame,
    )?;

    // Graceful close on both peers.
    world.peers[0].record_close()?;
    world.peers[1].record_close()?;

    Ok((world.peers[0].trace.clone(), world.peers[1].trace.clone()))
}

/// Test 1: Clean real `RTCPeerConnection` ↔ `RTCPeerConnection` session with media track,
/// DataChannel, SFrame, ICE restart renegotiation, and graceful close. Both peers' observed
/// traces must pass the Lean 4 `TraceMonitor`.
#[test]
fn lean_trace_conformance_rtc2rtc_clean_and_ice_restart() -> Result<()> {
    let (offerer_trace, answerer_trace) = run_clean_session_with_ice_restart()?;

    // Sanity-check that real protocol events were actually recorded on both peers.
    assert!(
        offerer_trace
            .iter()
            .filter(|l| l.starts_with("srtp-protect "))
            .count()
            >= 20,
        "expected >= 20 real SRTP protect events on offerer"
    );
    assert!(
        offerer_trace
            .iter()
            .filter(|l| l.starts_with("sig "))
            .count()
            == 4,
        "expected 4 JSEP signaling transitions (initial + ICE restart) on offerer"
    );
    assert!(
        answerer_trace
            .iter()
            .filter(|l| l.starts_with("sframe-recv "))
            .count()
            == 20,
        "expected 20 real SFrame decrypted frames on answerer"
    );

    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping Lean 4 trace-check in lean_trace_conformance_rtc2rtc_clean_and_ice_restart (rtci-oracle not built)"
        );
        return Ok(());
    };

    let (ok_offerer, out_offerer) = run_trace_check(&oracle, SFRAME_WINDOW, &offerer_trace);
    assert!(
        ok_offerer,
        "Lean 4 TraceMonitor rejected offerer trace ({} events): {out_offerer}",
        offerer_trace.len()
    );
    assert!(
        out_offerer.starts_with("ok closed "),
        "unexpected offerer monitor summary: {out_offerer}"
    );

    let (ok_answerer, out_answerer) = run_trace_check(&oracle, SFRAME_WINDOW, &answerer_trace);
    assert!(
        ok_answerer,
        "Lean 4 TraceMonitor rejected answerer trace ({} events): {out_answerer}",
        answerer_trace.len()
    );
    assert!(
        out_answerer.starts_with("ok closed "),
        "unexpected answerer monitor summary: {out_answerer}"
    );

    println!(
        "[clean+ice-restart] offerer: {} events -> {out_offerer} | answerer: {} events -> {out_answerer}",
        offerer_trace.len(),
        answerer_trace.len()
    );
    Ok(())
}

/// Test 2: Real `RTCPeerConnection` ↔ `RTCPeerConnection` session over a deterministically
/// impaired simulated network (~5% packet loss, ~45% reordering up to 60 ms, ~4% duplication)
/// spanning >32 seconds of virtual time (exercising real RFC 7675 consent refreshes and a 16-bit
/// SRTP sequence number wraparound / ROC increment `0 -> 1`). Both peers' traces must be accepted
/// by the Lean 4 `TraceMonitor`.
#[test]
fn lean_trace_conformance_simnet_impaired_loss_and_reordering() -> Result<()> {
    let mut world = SimWorld::new(LinkProfile::IMPAIRED, 0xDEAD_BEEF_1337)?;

    let transceiver = world.peers[0].pc.add_transceiver_from_kind(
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
    let sender = RTCRtpSenderId::from(transceiver);
    world.peers[0].pc.create_data_channel("impaired-dc", None)?;

    world.negotiate_offer_answer(false)?;
    world.trickle_host_candidates()?;

    let connect_deadline = world.now + Duration::from_secs(10);
    world.advance_until(connect_deadline, |peers| {
        peers
            .iter()
            .all(|p| p.connected && p.dtls_connected && p.channel.is_some())
    })?;
    assert!(
        world
            .peers
            .iter()
            .all(|p| p.connected && p.dtls_connected && p.channel.is_some()),
        "peers failed to connect before enabling link impairment"
    );

    // Enable packet loss, reordering, and duplication on media datagrams.
    world.impairment_active = true;

    let (ssrc, pt) = {
        let mut s = world.peers[0].pc.rtp_sender(sender).context("rtp sender")?;
        let params = s.get_parameters();
        (
            params.encodings[0]
                .rtp_coding_parameters
                .ssrc
                .context("video sender SSRC")?,
            params.rtp_parameters.codecs[0].payload_type,
        )
    };
    world.peers[0].primary_send_ssrc = Some(ssrc);

    let mut encryptor = SFrameContext::with_default_provider(CipherSuite::Aes128GcmSha256_128)?;
    encryptor.add_send_key(SFRAME_KID, &SFRAME_KEY)?;
    let mut decryptor = SFrameContext::with_default_provider(CipherSuite::Aes128GcmSha256_128)?;
    decryptor.add_recv_key(SFRAME_KID, &SFRAME_KEY)?;

    // Start near u16::MAX so real SRTP traffic crosses the 16-bit sequence wrap (ROC 0 -> 1),
    // and pace 36 frames across ~36 seconds of virtual time (> RFC 7675 30 s consent window)
    // so genuine periodic STUN consent refreshes are exercised and verified by Lean 4.
    const TOTAL_FRAMES: u32 = 36;
    let start_seq: u16 = 65_520;
    let mut stream = VideoStream {
        sender,
        ssrc,
        payload_type: pt,
        next_seq: start_seq,
        next_frame: 0,
    };
    send_sframe_video_frames(
        &mut world,
        &mut stream,
        &mut encryptor,
        TOTAL_FRAMES,
        Duration::from_secs(1),
    )?;
    assert_eq!(stream.next_frame, TOTAL_FRAMES);
    assert!(
        world.now_ms() >= 35_000,
        "expected >= 35 s virtual time to exceed 30 s RFC 7675 consent window, got {} ms",
        world.now_ms()
    );

    // Allow NACK + RTX to recover any final lost packets.
    let settle = world.now + Duration::from_secs(3);
    world.advance_until(settle, |_| false)?;
    world.dc_roundtrip("impaired-session")?;

    assert!(
        world.media_packets_dropped > 0,
        "expected simulated loss to drop at least one media packet"
    );
    assert!(
        world.media_packets_reordered > 0,
        "expected simulated jitter to reorder at least one media packet"
    );
    assert!(
        world.peers[0].srtp_roc >= 1,
        "expected SRTP ROC to advance across 16-bit wraparound"
    );

    decrypt_received_sframes(
        &mut world.peers[1],
        ssrc,
        &mut decryptor,
        start_seq,
        TOTAL_FRAMES,
    )?;

    world.peers[0].record_close()?;
    world.peers[1].record_close()?;

    let offerer_consents = world.peers[0]
        .trace
        .iter()
        .filter(|l| l.starts_with("ice-consent ") && l.ends_with(" 1"))
        .count();
    assert!(
        offerer_consents >= 4,
        "expected multiple RFC 7675 consent refreshes over 36s virtual time, got {offerer_consents}"
    );

    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping Lean 4 trace-check in lean_trace_conformance_simnet_impaired_loss_and_reordering (rtci-oracle not built)"
        );
        return Ok(());
    };

    let (ok_offerer, out_offerer) = run_trace_check(&oracle, SFRAME_WINDOW, &world.peers[0].trace);
    assert!(
        ok_offerer,
        "Lean 4 TraceMonitor rejected impaired offerer trace ({} events): {out_offerer}",
        world.peers[0].trace.len()
    );
    assert!(
        out_offerer.starts_with("ok closed "),
        "unexpected impaired offerer monitor summary: {out_offerer}"
    );

    let (ok_answerer, out_answerer) =
        run_trace_check(&oracle, SFRAME_WINDOW, &world.peers[1].trace);
    assert!(
        ok_answerer,
        "Lean 4 TraceMonitor rejected impaired answerer trace ({} events): {out_answerer}",
        world.peers[1].trace.len()
    );
    assert!(
        out_answerer.starts_with("ok closed "),
        "unexpected impaired answerer monitor summary: {out_answerer}"
    );

    println!(
        "[impaired loss/reorder/dup] virtual={}ms sent={} dropped={} reordered={} dup={} roc={} consents={} | offerer: {} events -> {out_offerer} | answerer: {} events -> {out_answerer}",
        world.now_ms(),
        world.media_packets_sent,
        world.media_packets_dropped,
        world.media_packets_reordered,
        world.media_packets_duplicated,
        world.peers[0].srtp_roc,
        offerer_consents,
        world.peers[0].trace.len(),
        world.peers[1].trace.len()
    );
    Ok(())
}

/// Test 3: Takes real recorded traces from Test 1 and injects 6 distinct RFC security violations,
/// asserting that the formally verified Lean 4 `TraceMonitor` rejects every single one.
#[test]
fn lean_trace_monitor_rejects_adversarial_violations() -> Result<()> {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_trace_monitor_rejects_adversarial_violations (rtci-oracle not built)"
        );
        return Ok(());
    };
    let (offerer_trace, answerer_trace) = run_clean_session_with_ice_restart()?;

    // Baseline sanity: both unmutated traces pass.
    let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &offerer_trace);
    assert!(ok, "baseline offerer trace must pass: {out}");
    let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &answerer_trace);
    assert!(ok, "baseline answerer trace must pass: {out}");

    let dtls_pos = offerer_trace
        .iter()
        .position(|l| l.starts_with("dtls-established "))
        .context("dtls-established event in offerer trace")?;
    let established_epoch: u64 = offerer_trace[dtls_pos]
        .split_whitespace()
        .nth(1)
        .context("dtls-established epoch")?
        .parse()?;

    // Violation 1a: SRTP protect before DTLS established.
    {
        let mut mutated = offerer_trace.clone();
        let srtp_ev = mutated
            .iter()
            .find(|l| l.starts_with("srtp-protect "))
            .context("srtp-protect event")?
            .clone();
        mutated.insert(dtls_pos, srtp_ev);
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for SRTP before DTLS established");
        assert!(
            out.contains("SRTP protect before DTLS established"),
            "unexpected error for violation 1a: {out}"
        );
    }

    // Violation 1b: Media send before DTLS established.
    {
        let mut mutated = offerer_trace.clone();
        let media_ev = mutated
            .iter()
            .find(|l| l.starts_with("ice-media "))
            .context("ice-media event")?
            .clone();
        mutated.insert(dtls_pos, media_ev);
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(
            !ok,
            "expected rejection for ice-media before DTLS established"
        );
        assert!(
            out.contains("media send before DTLS established"),
            "unexpected error for violation 1b: {out}"
        );
    }

    // Violation 2: SRTP nonce reuse (duplicate `srtp-protect <roc> <seq>`).
    {
        let mut mutated = offerer_trace.clone();
        let pos = mutated
            .iter()
            .position(|l| l.starts_with("srtp-protect "))
            .context("srtp-protect position")?;
        let dup = mutated[pos].clone();
        mutated.insert(pos + 1, dup);
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for SRTP nonce reuse");
        assert!(
            out.contains("SRTP nonce reuse detected"),
            "unexpected error for violation 2: {out}"
        );
    }

    // Violation 3a: DTLS epoch regression / non-increasing `dtls-key-update`.
    {
        let mut mutated = offerer_trace.clone();
        mutated.insert(dtls_pos + 1, format!("dtls-key-update {established_epoch}"));
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(
            !ok,
            "expected rejection for non-increasing DTLS KeyUpdate epoch"
        );
        assert!(
            out.contains("DTLS KeyUpdate epoch did not strictly increase"),
            "unexpected error for violation 3a: {out}"
        );
    }

    // Violation 3b: Stale-epoch DTLS record after `dtls-established` (and replay of existing DTLS record).
    {
        let mut mutated = offerer_trace.clone();
        mutated.insert(dtls_pos + 1, "dtls-recv 0 9999".to_owned());
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for stale-epoch DTLS record");
        assert!(
            out.contains("DTLS record received under stale epoch"),
            "unexpected error for violation 3b: {out}"
        );

        if let Some(pos) = offerer_trace
            .iter()
            .position(|l| l.starts_with("dtls-recv "))
        {
            let mut replay_mut = offerer_trace.clone();
            let dup = replay_mut[pos].clone();
            replay_mut.insert(pos + 1, dup);
            let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &replay_mut);
            assert!(!ok, "expected rejection for DTLS record replay");
            assert!(
                out.contains("DTLS record replay detected"),
                "unexpected error for violation 3c: {out}"
            );
        }
    }

    // Violation 4: Expired RFC 7675 consent (`ice-media` at `lastAuth + 30001` ms).
    {
        let mut mutated = offerer_trace.clone();
        let last_consent_pos = mutated
            .iter()
            .rposition(|l| l.starts_with("ice-consent ") && l.ends_with(" 1"))
            .context("authenticated ice-consent event")?;
        let last_auth_ms: u64 = mutated[last_consent_pos]
            .split_whitespace()
            .nth(1)
            .context("ice-consent timestamp")?
            .parse()?;
        // Insert after the final consent refresh (and after DTLS establishment).
        let insert_at = last_consent_pos.max(dtls_pos) + 1;
        mutated.insert(insert_at, format!("ice-media {}", last_auth_ms + 30_001));
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for expired RFC 7675 consent");
        assert!(
            out.contains("media send after RFC 7675 consent expiry"),
            "unexpected error for violation 4: {out}"
        );
    }

    // Violation 5: SFrame replay (duplicate `sframe-recv <counter>`).
    {
        let mut mutated = answerer_trace.clone();
        let pos = mutated
            .iter()
            .position(|l| l.starts_with("sframe-recv "))
            .context("sframe-recv event in answerer trace")?;
        let dup = mutated[pos].clone();
        mutated.insert(pos + 1, dup);
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for SFrame replay");
        assert!(
            out.contains("SFrame replay detected"),
            "unexpected error for violation 5: {out}"
        );
    }

    // Violation 6: Post-close JSEP resurrection (`sig local offer` after `sig-close`).
    {
        let mut mutated = offerer_trace.clone();
        assert_eq!(mutated.last().map(String::as_str), Some("sig-close"));
        mutated.push("sig local offer".to_owned());
        let (ok, out) = run_trace_check(&oracle, SFRAME_WINDOW, &mutated);
        assert!(!ok, "expected rejection for post-close JSEP resurrection");
        assert!(
            out.contains("invalid JSEP signaling transition"),
            "unexpected error for violation 6: {out}"
        );
    }

    println!("[adversarial] all 6 RFC security violation classes rejected by Lean 4 TraceMonitor");
    Ok(())
}
