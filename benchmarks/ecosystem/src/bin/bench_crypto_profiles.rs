//! PQ / CNSA 2.0 / FIPS 140-3 Crypto Cost Benchmark.
//!
//! Measures end-to-end sans-I/O DTLS handshake latency (`p50`, `p99`, mean ms), total wire bytes,
//! handshakes/core-s, and SRTP 1,200 B encrypt+decrypt throughput (Mbit/s, ns/pkt) across:
//!   1. DTLS 1.2 ECDHE-ECDSA (P-256)
//!   2. DTLS 1.3 X25519 + ECDSA
//!   3. DTLS 1.3 X25519MLKEM768 + ECDSA (default rtci)
//!   4. CNSA 2.0 (DTLS 1.3 + SecP384r1MLKEM1024 + ML-DSA-87 + AES-256-GCM)
//!
//! Compiles identically with `--no-default-features --features crypto-ring`,
//! `--features crypto-aws-lc`, or `--features crypto-aws-lc-fips`.

use std::fmt::Write as _;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_bench_ecosystem::{BenchArgs, SummaryStats, active_crypto_provider, emit_outputs};
use rtci_crypto::RTCCryptoProvider;
#[cfg(feature = "crypto-aws-lc")]
use rtci_dtls::config::Cnsa20Policy;
use rtci_dtls::config::{ClientAuthType, ConfigBuilder, DtlsVersion, HandshakeConfig};
use rtci_dtls::crypto::Certificate;
use rtci_dtls::endpoint::{Endpoint, EndpointEvent};
use rtci_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use rtci_rtp::header::Header as RtpHeader;
use rtci_rtp::packet::Packet as RtpPacket;
use rtci_shared::TransportProtocol;
use rtci_shared::marshal::Marshal;
use rtci_srtp::context::Context as SrtpContext;
use rtci_srtp::option::{srtcp_no_replay_protection, srtp_no_replay_protection};
use rtci_srtp::protection_profile::ProtectionProfile;
use serde::Serialize;

const SRTP_KEY_128: &[u8] = &[0x11; 16];
const SRTP_KEY_256: &[u8] = &[0x22; 32];
const SRTP_SALT_GCM: &[u8] = &[0x33; 12];

#[derive(Debug, Clone, Copy)]
enum CryptoProfile {
    Dtls12EcdheP256,
    Dtls13X25519Ecdsa,
    Dtls13X25519MlKem768Ecdsa,
    Cnsa20Strict,
}

impl CryptoProfile {
    const ALL: [Self; 4] = [
        Self::Dtls12EcdheP256,
        Self::Dtls13X25519Ecdsa,
        Self::Dtls13X25519MlKem768Ecdsa,
        Self::Cnsa20Strict,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::Dtls12EcdheP256 => "dtls12_ecdhe_p256",
            Self::Dtls13X25519Ecdsa => "dtls13_x25519_ecdsa",
            Self::Dtls13X25519MlKem768Ecdsa => "dtls13_x25519mlkem768_ecdsa",
            Self::Cnsa20Strict => "cnsa20_secp384r1mlkem1024_mldsa87_aes256gcm",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Dtls12EcdheP256 => "DTLS 1.2 ECDHE-ECDSA (P-256)",
            Self::Dtls13X25519Ecdsa => "DTLS 1.3 Classical ECDHE + ECDSA",
            Self::Dtls13X25519MlKem768Ecdsa => "DTLS 1.3 X25519MLKEM768 + ECDSA (default)",
            Self::Cnsa20Strict => {
                "CNSA 2.0 (DTLS 1.3 + SecP384r1MLKEM1024 + ML-DSA-87 + AES-256-GCM)"
            }
        }
    }

    fn srtp_profile(self) -> ProtectionProfile {
        match self {
            Self::Cnsa20Strict => ProtectionProfile::AeadAes256Gcm,
            _ => ProtectionProfile::AeadAes128Gcm,
        }
    }
}

#[derive(Debug, Serialize)]
struct ProfileResult {
    id: String,
    label: String,
    supported: bool,
    skip_reason: Option<String>,
    negotiated_version: Option<String>,
    negotiated_cipher_suite: Option<String>,
    negotiated_key_exchange: Option<String>,
    handshake_ms: Option<SummaryStats>,
    handshakes_per_core_s: Option<f64>,
    wire_bytes_total: Option<usize>,
    wire_bytes_client_to_server: Option<usize>,
    wire_bytes_server_to_client: Option<usize>,
    wire_datagrams_total: Option<usize>,
    srtp_profile: String,
    srtp_payload_bytes: usize,
    srtp_encrypt_ns_per_pkt: Option<f64>,
    srtp_decrypt_ns_per_pkt: Option<f64>,
    srtp_roundtrip_ns_per_pkt: Option<f64>,
    srtp_roundtrip_mbit_s: Option<f64>,
}

#[derive(Debug, Serialize)]
struct CryptoSuiteReport {
    suite: &'static str,
    provider: &'static str,
    fips_mode: bool,
    handshake_iterations: usize,
    srtp_packets: usize,
    profiles: Vec<ProfileResult>,
}

fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 40_001))
}

fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 40_002))
}

fn take_datagrams(ep: &mut Endpoint) -> Vec<BytesMut> {
    let mut out = Vec::new();
    while let Some(tx) = ep.poll_transmit() {
        out.push(tx.message);
    }
    out
}

fn build_configs(
    profile: CryptoProfile,
    provider: &Arc<dyn RTCCryptoProvider>,
) -> Result<(Arc<HandshakeConfig>, Arc<HandshakeConfig>), String> {
    match profile {
        CryptoProfile::Dtls12EcdheP256 => {
            let c_cert = Certificate::generate_self_signed(
                vec!["client.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("client cert: {e}"))?;
            let s_cert = Certificate::generate_self_signed(
                vec!["server.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("server cert: {e}"))?;
            let client = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![c_cert])
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(true, None)
                .map_err(|e| format!("client cfg: {e}"))?;
            let server = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![s_cert])
                .with_client_auth(ClientAuthType::RequireAnyClientCert)
                .with_cookie_exchange(false)
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(false, None)
                .map_err(|e| format!("server cfg: {e}"))?;
            Ok((Arc::new(client), Arc::new(server)))
        }
        CryptoProfile::Dtls13X25519Ecdsa => {
            let c_cert = Certificate::generate_self_signed(
                vec!["client.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("client cert: {e}"))?;
            let s_cert = Certificate::generate_self_signed(
                vec!["server.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("server cert: {e}"))?;
            let client = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![c_cert])
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
                .with_post_quantum_key_share(false)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(true, None)
                .map_err(|e| format!("client cfg: {e}"))?;
            let server = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![s_cert])
                .with_client_auth(ClientAuthType::RequireAnyClientCert)
                .with_cookie_exchange(false)
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
                .with_post_quantum_key_share(false)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(false, None)
                .map_err(|e| format!("server cfg: {e}"))?;
            Ok((Arc::new(client), Arc::new(server)))
        }
        CryptoProfile::Dtls13X25519MlKem768Ecdsa => {
            let c_cert = Certificate::generate_self_signed(
                vec!["client.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("client cert: {e}"))?;
            let s_cert = Certificate::generate_self_signed(
                vec!["server.bench.local".to_owned()],
                provider.crypto(),
            )
            .map_err(|e| format!("server cert: {e}"))?;
            let client = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![c_cert])
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
                .with_post_quantum_key_share(true)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(true, None)
                .map_err(|e| format!("client cfg: {e}"))?;
            let server = ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![s_cert])
                .with_client_auth(ClientAuthType::RequireAnyClientCert)
                .with_cookie_exchange(false)
                .with_insecure_skip_verify(true)
                .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
                .with_post_quantum_key_share(true)
                .with_srtp_protection_profiles(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])
                .with_mtu(1200)
                .build(false, None)
                .map_err(|e| format!("server cfg: {e}"))?;
            Ok((Arc::new(client), Arc::new(server)))
        }
        CryptoProfile::Cnsa20Strict => {
            #[cfg(not(feature = "crypto-aws-lc"))]
            {
                let _ = provider;
                Err("CNSA 2.0 (ML-DSA-87 + SecP384r1MLKEM1024) requires crypto-aws-lc or crypto-aws-lc-fips".to_owned())
            }
            #[cfg(feature = "crypto-aws-lc")]
            {
                let c_cert = Certificate::generate_self_signed_with_alg(
                    vec!["client.cnsa.local".to_owned()],
                    &rcgen::PKCS_ML_DSA_87,
                    provider.crypto(),
                )
                .map_err(|e| format!("ML-DSA-87 unavailable on this provider: {e}"))?;
                let s_cert = Certificate::generate_self_signed_with_alg(
                    vec!["server.cnsa.local".to_owned()],
                    &rcgen::PKCS_ML_DSA_87,
                    provider.crypto(),
                )
                .map_err(|e| format!("ML-DSA-87 unavailable on this provider: {e}"))?;

                let s_der = s_cert.certificate[0].as_ref().to_vec();
                let c_der = c_cert.certificate[0].as_ref().to_vec();

                let client = ConfigBuilder::default()
                    .with_crypto_provider(provider.clone())
                    .with_certificates(vec![c_cert])
                    .with_insecure_skip_verify(true)
                    .with_verify_peer_certificate(Some(Arc::new(
                        move |raw_certs: &[Vec<u8>], _| {
                            if raw_certs.first().map(|c| c.as_slice()) == Some(s_der.as_slice()) {
                                Ok(())
                            } else {
                                Err(rtci_dtls::error::Error::ErrCertificateVerifyNoCertificate)
                            }
                        },
                    )))
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .with_mtu(1200)
                    .build(true, None)
                    .map_err(|e| format!("CNSA 2.0 client cfg: {e}"))?;
                let server = ConfigBuilder::default()
                    .with_crypto_provider(provider.clone())
                    .with_certificates(vec![s_cert])
                    .with_client_auth(ClientAuthType::RequireAnyClientCert)
                    .with_cookie_exchange(false)
                    .with_insecure_skip_verify(true)
                    .with_verify_peer_certificate(Some(Arc::new(
                        move |raw_certs: &[Vec<u8>], _| {
                            if raw_certs.first().map(|c| c.as_slice()) == Some(c_der.as_slice()) {
                                Ok(())
                            } else {
                                Err(rtci_dtls::error::Error::ErrCertificateVerifyNoCertificate)
                            }
                        },
                    )))
                    .with_cnsa_2_0(Cnsa20Policy::strict())
                    .with_mtu(1200)
                    .build(false, None)
                    .map_err(|e| format!("CNSA 2.0 server cfg: {e}"))?;
                Ok((Arc::new(client), Arc::new(server)))
            }
        }
    }
}

struct HandshakeSample {
    elapsed_ms: f64,
    c2s_bytes: usize,
    s2c_bytes: usize,
    datagrams: usize,
    version: String,
    cipher_suite: String,
    key_exchange: String,
}

fn run_single_handshake(
    client_cfg: &Arc<HandshakeConfig>,
    server_cfg: &Arc<HandshakeConfig>,
) -> Result<HandshakeSample, String> {
    let wall_start = Instant::now();
    let mut now = wall_start;

    let mut client = Endpoint::new(client_addr(), TransportProtocol::UDP, None);
    let mut server = Endpoint::new(
        server_addr(),
        TransportProtocol::UDP,
        Some(server_cfg.clone()),
    );
    client
        .connect(now, server_addr(), client_cfg.clone(), None)
        .map_err(|e| format!("connect: {e}"))?;

    let mut client_done = false;
    let mut server_done = false;
    let mut c2s_bytes = 0usize;
    let mut s2c_bytes = 0usize;
    let mut datagrams = 0usize;

    for _ in 0..128 {
        let to_server = take_datagrams(&mut client);
        let progress_c = !to_server.is_empty();
        for d in to_server {
            c2s_bytes += d.len();
            datagrams += 1;
            let events = server
                .read(now, client_addr(), None, d)
                .map_err(|e| format!("server read: {e}"))?;
            for ev in events {
                if matches!(ev, EndpointEvent::HandshakeComplete) {
                    server_done = true;
                }
            }
        }

        let to_client = take_datagrams(&mut server);
        let progress_s = !to_client.is_empty();
        for d in to_client {
            s2c_bytes += d.len();
            datagrams += 1;
            let events = client
                .read(now, server_addr(), None, d)
                .map_err(|e| format!("client read: {e}"))?;
            for ev in events {
                if matches!(ev, EndpointEvent::HandshakeComplete) {
                    client_done = true;
                }
            }
        }

        if client_done && server_done {
            break;
        }
        if !progress_c && !progress_s {
            let next = match (
                client.poll_timeout(&server_addr()),
                server.poll_timeout(&client_addr()),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(t) = next else {
                break;
            };
            now = t.max(now + Duration::from_micros(1));
            let _ = client.handle_timeout(server_addr(), now);
            let _ = server.handle_timeout(client_addr(), now);
        }
    }

    let elapsed_ms = wall_start.elapsed().as_secs_f64() * 1_000.0;
    if !(client_done && server_done) {
        return Err(format!(
            "handshake incomplete (client_done={client_done}, server_done={server_done})"
        ));
    }

    let state = client
        .get_connection_state(server_addr())
        .ok_or_else(|| "missing client connection state".to_owned())?;
    let version = state
        .negotiated_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "Dtls1_2".to_owned());
    let cipher_suite = state
        .cipher_suite()
        .map(|c| format!("{:?}", c.id()))
        .unwrap_or_else(|| "unknown".to_owned());
    let key_exchange = state
        .key_exchange_group()
        .map(|g| format!("{g:?}"))
        .unwrap_or_else(|| "ECDHE-P256".to_owned());

    Ok(HandshakeSample {
        elapsed_ms,
        c2s_bytes,
        s2c_bytes,
        datagrams,
        version,
        cipher_suite,
        key_exchange,
    })
}

fn bench_srtp(
    profile: ProtectionProfile,
    provider: &Arc<dyn RTCCryptoProvider>,
    packets: usize,
) -> Result<(f64, f64, f64, f64), String> {
    let key = match profile {
        ProtectionProfile::AeadAes256Gcm => SRTP_KEY_256,
        _ => SRTP_KEY_128,
    };
    let mut enc = SrtpContext::new(
        key,
        SRTP_SALT_GCM,
        profile,
        Some(srtp_no_replay_protection()),
        Some(srtcp_no_replay_protection()),
        provider.crypto(),
    )
    .map_err(|e| format!("srtp enc ctx: {e}"))?;
    let mut dec = SrtpContext::new(
        key,
        SRTP_SALT_GCM,
        profile,
        Some(srtp_no_replay_protection()),
        Some(srtcp_no_replay_protection()),
        provider.crypto(),
    )
    .map_err(|e| format!("srtp dec ctx: {e}"))?;

    let payload = BytesMut::from(&vec![0x5Au8; 1_200][..]);
    let raw_packets: Vec<BytesMut> = (0..packets)
        .map(|i| {
            let pkt = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    payload_type: 96,
                    sequence_number: (i as u16).wrapping_add(1),
                    timestamp: (i as u32).wrapping_mul(3_000),
                    ssrc: 0xDEAD_BEEF,
                    marker: false,
                    ..Default::default()
                },
                payload: payload.clone().freeze(),
            };
            pkt.marshal().expect("marshal rtp")
        })
        .collect();

    let mut encrypted: Vec<BytesMut> = Vec::with_capacity(packets);
    let enc_start = Instant::now();
    for raw in &raw_packets {
        let ct = enc
            .encrypt_rtp(black_box(raw))
            .map_err(|e| format!("{e}"))?;
        encrypted.push(ct);
    }
    let enc_elapsed = enc_start.elapsed();

    let dec_start = Instant::now();
    for ct in &encrypted {
        let pt = dec.decrypt_rtp(black_box(ct)).map_err(|e| format!("{e}"))?;
        black_box(pt.len());
    }
    let dec_elapsed = dec_start.elapsed();

    let enc_ns = enc_elapsed.as_secs_f64() * 1e9 / packets as f64;
    let dec_ns = dec_elapsed.as_secs_f64() * 1e9 / packets as f64;
    let rt_ns = enc_ns + dec_ns;
    let total_bits = (packets as f64) * 1_200.0 * 8.0;
    let rt_mbit_s = total_bits / (enc_elapsed + dec_elapsed).as_secs_f64() / 1e6;
    Ok((enc_ns, dec_ns, rt_ns, rt_mbit_s))
}

fn render_markdown(report: &CryptoSuiteReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "### PQ / CNSA 2.0 / FIPS 140-3 Crypto Cost (`{}` — FIPS active: `{}`)\n",
        report.provider, report.fips_mode
    );
    let _ = writeln!(
        md,
        "| Profile | Negotiated | Handshake p50 (ms) | Handshake p99 (ms) | Handshakes / core-s | Wire bytes (C→S / S→C) | SRTP 1200B enc+dec (ns/pkt) | SRTP 1200B (Mbit/s) |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|");
    for p in &report.profiles {
        if !p.supported {
            let reason = p.skip_reason.as_deref().unwrap_or("unsupported");
            let _ = writeln!(
                md,
                "| {} | *unsupported ({})* | — | — | — | — | — | — |",
                p.label, reason
            );
            continue;
        }
        let hs = p.handshake_ms.unwrap();
        let neg = format!(
            "{} / {}",
            p.negotiated_key_exchange.as_deref().unwrap_or("?"),
            p.negotiated_cipher_suite.as_deref().unwrap_or("?")
        );
        let _ = writeln!(
            md,
            "| {} | `{}` | {:.2} | {:.2} | {:.1} | {} ({} / {}) | {:.0} | {:.1} |",
            p.label,
            neg,
            hs.p50,
            hs.p99,
            p.handshakes_per_core_s.unwrap_or(0.0),
            p.wire_bytes_total.unwrap_or(0),
            p.wire_bytes_client_to_server.unwrap_or(0),
            p.wire_bytes_server_to_client.unwrap_or(0),
            p.srtp_roundtrip_ns_per_pkt.unwrap_or(0.0),
            p.srtp_roundtrip_mbit_s.unwrap_or(0.0),
        );
    }
    md.push('\n');
    md
}

fn main() {
    let args = BenchArgs::parse();
    let (provider_name, fips_mode, provider) = active_crypto_provider();
    let hs_iters = if args.quick { 15 } else { 80 };
    let srtp_packets = if args.quick { 5_000 } else { 40_000 };

    let mut profiles = Vec::new();
    for profile in CryptoProfile::ALL {
        let srtp_profile = profile.srtp_profile();
        match build_configs(profile, &provider) {
            Err(reason) => {
                profiles.push(ProfileResult {
                    id: profile.id().to_owned(),
                    label: profile.label().to_owned(),
                    supported: false,
                    skip_reason: Some(reason),
                    negotiated_version: None,
                    negotiated_cipher_suite: None,
                    negotiated_key_exchange: None,
                    handshake_ms: None,
                    handshakes_per_core_s: None,
                    wire_bytes_total: None,
                    wire_bytes_client_to_server: None,
                    wire_bytes_server_to_client: None,
                    wire_datagrams_total: None,
                    srtp_profile: format!("{srtp_profile:?}"),
                    srtp_payload_bytes: 1_200,
                    srtp_encrypt_ns_per_pkt: None,
                    srtp_decrypt_ns_per_pkt: None,
                    srtp_roundtrip_ns_per_pkt: None,
                    srtp_roundtrip_mbit_s: None,
                });
            }
            Ok((client_cfg, server_cfg)) => {
                let warm = match run_single_handshake(&client_cfg, &server_cfg) {
                    Ok(s) => s,
                    Err(reason) => {
                        profiles.push(ProfileResult {
                            id: profile.id().to_owned(),
                            label: profile.label().to_owned(),
                            supported: false,
                            skip_reason: Some(reason),
                            negotiated_version: None,
                            negotiated_cipher_suite: None,
                            negotiated_key_exchange: None,
                            handshake_ms: None,
                            handshakes_per_core_s: None,
                            wire_bytes_total: None,
                            wire_bytes_client_to_server: None,
                            wire_bytes_server_to_client: None,
                            wire_datagrams_total: None,
                            srtp_profile: format!("{srtp_profile:?}"),
                            srtp_payload_bytes: 1_200,
                            srtp_encrypt_ns_per_pkt: None,
                            srtp_decrypt_ns_per_pkt: None,
                            srtp_roundtrip_ns_per_pkt: None,
                            srtp_roundtrip_mbit_s: None,
                        });
                        continue;
                    }
                };

                let mut samples = Vec::with_capacity(hs_iters);
                for _ in 0..hs_iters {
                    let s = run_single_handshake(&client_cfg, &server_cfg)
                        .expect("handshake succeeded in warmup");
                    samples.push(s.elapsed_ms);
                }
                let stats = SummaryStats::from_values(samples);
                let hs_per_s = if stats.mean > 0.0 {
                    1_000.0 / stats.mean
                } else {
                    0.0
                };

                let (enc_ns, dec_ns, rt_ns, rt_mbit) =
                    bench_srtp(srtp_profile, &provider, srtp_packets)
                        .expect("SRTP benchmark succeeded");

                profiles.push(ProfileResult {
                    id: profile.id().to_owned(),
                    label: profile.label().to_owned(),
                    supported: true,
                    skip_reason: None,
                    negotiated_version: Some(warm.version),
                    negotiated_cipher_suite: Some(warm.cipher_suite),
                    negotiated_key_exchange: Some(warm.key_exchange),
                    handshake_ms: Some(stats),
                    handshakes_per_core_s: Some(hs_per_s),
                    wire_bytes_total: Some(warm.c2s_bytes + warm.s2c_bytes),
                    wire_bytes_client_to_server: Some(warm.c2s_bytes),
                    wire_bytes_server_to_client: Some(warm.s2c_bytes),
                    wire_datagrams_total: Some(warm.datagrams),
                    srtp_profile: format!("{srtp_profile:?}"),
                    srtp_payload_bytes: 1_200,
                    srtp_encrypt_ns_per_pkt: Some(enc_ns),
                    srtp_decrypt_ns_per_pkt: Some(dec_ns),
                    srtp_roundtrip_ns_per_pkt: Some(rt_ns),
                    srtp_roundtrip_mbit_s: Some(rt_mbit),
                });
            }
        }
    }

    let report = CryptoSuiteReport {
        suite: "crypto_profiles",
        provider: provider_name,
        fips_mode,
        handshake_iterations: hs_iters,
        srtp_packets,
        profiles,
    };
    let md = render_markdown(&report);
    emit_outputs(&args, &report, &md);
}
