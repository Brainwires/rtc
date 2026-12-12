use super::*;
use shared::stream::{Framing, StreamCommand, StreamConfig, StreamEvent, StreamId, StreamTable};

/// A server certificate for `name`, self-signed, and the client roots that trust it.
fn server(name: &str) -> (Arc<rustls::ServerConfig>, Arc<rustls::RootCertStore>) {
    server_on(name, rustls_provider().unwrap())
}

/// The same on a given rustls provider.
fn server_on(
    name: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> (Arc<rustls::ServerConfig>, Arc<rustls::RootCertStore>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![der],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN_STUN_TURN.to_vec()];
    (Arc::new(config), Arc::new(roots))
}

/// A STUN message of 20 + `n` bytes.
fn stun(n: u16, fill: u8) -> Vec<u8> {
    let mut m = vec![0x01, 0x01];
    m.extend_from_slice(&n.to_be_bytes());
    m.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    m.extend_from_slice(&[fill; 12]);
    m.extend(std::iter::repeat_n(fill, n as usize));
    m
}

struct Pipe {
    table: StreamTable,
    id: StreamId,
    server: rustls::ServerConnection,
    seed: u64,
}

impl Pipe {
    fn new(client: Arc<rustls::ClientConfig>, server: Arc<rustls::ServerConfig>) -> Self {
        let mut table = StreamTable::new(StreamConfig::default());
        let layer = TlsLayer::new(client, "turn.rtc.test").unwrap();
        let id = table
            .connect(
                "10.0.0.1:0".parse().unwrap(),
                "203.0.113.10:5349".parse().unwrap(),
                Framing::Turn,
                2,
                false,
                Some(Box::new(layer)),
            )
            .unwrap();
        table
            .handle_event(StreamEvent::Connected {
                id,
                local: "10.0.0.1:40000".parse().unwrap(),
            })
            .unwrap();
        Self {
            table,
            id,
            server: rustls::ServerConnection::new(server).unwrap(),
            seed: 0x51_7cc1_b727_220a,
        }
    }

    fn piece(&mut self, max: usize) -> usize {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        1 + (self.seed as usize) % max
    }

    /// Moves bytes both ways, cut into random pieces, until nothing moves. Returns the
    /// messages the client got and the plaintext the server got.
    fn pump(&mut self) -> shared::error::Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let mut client_got = vec![];
        let mut server_got = vec![];
        for _ in 0..200 {
            let mut moved = false;
            while let Some(t) = self.table.poll_transmit() {
                let len = t.data.len();
                let mut rest = &t.data[..];
                while !rest.is_empty() {
                    let n = self.piece(97).min(rest.len());
                    let mut chunk = &rest[..n];
                    while !chunk.is_empty() {
                        self.server.read_tls(&mut chunk).unwrap();
                    }
                    self.server
                        .process_new_packets()
                        .map_err(tls_stream_error)?;
                    rest = &rest[n..];
                }
                self.table
                    .handle_event(StreamEvent::Written {
                        id: self.id,
                        bytes: len,
                    })
                    .unwrap();
                moved = true;
            }
            let _ = self.server.reader().read_to_end(&mut server_got);
            let mut wire = vec![];
            while self.server.wants_write() {
                self.server.write_tls(&mut wire).unwrap();
            }
            let mut rest = &wire[..];
            while !rest.is_empty() {
                let n = self.piece(131).min(rest.len());
                client_got.extend(self.table.read(self.id, &rest[..n])?);
                rest = &rest[n..];
                moved = true;
            }
            if !moved {
                break;
            }
        }
        Ok((client_got, server_got))
    }
}

#[test]
fn turn_messages_cross_tls_with_alpn_stun_turn_whatever_the_segmentation() {
    let (server_config, roots) = server("turn.rtc.test");
    let client = TurnTlsConfig {
        roots: Some(roots),
        ..Default::default()
    }
    .client_config()
    .unwrap()
    .expect("a client configuration");
    let mut pipe = Pipe::new(client, server_config);
    // Sent before the handshake: it waits for it.
    let allocate = stun(40, 7);
    pipe.table.send(pipe.id, &allocate).unwrap();
    let (_, server_got) = pipe.pump().unwrap();
    assert_eq!(
        pipe.server.alpn_protocol(),
        Some(ALPN_STUN_TURN),
        "RFC 7443"
    );
    assert_eq!(server_got, allocate);
    // The server's answer, two messages in one write.
    let (a, b) = (stun(8, 1), stun(0, 2));
    pipe.server
        .writer()
        .write_all(&[a.clone(), b.clone()].concat())
        .unwrap();
    let (client_got, _) = pipe.pump().unwrap();
    assert_eq!(client_got, vec![a, b]);
}

#[test]
fn a_server_the_roots_do_not_vouch_for_resets_the_connection() {
    let (server_config, _) = server("turn.rtc.test");
    let (_, other_roots) = server("turn.rtc.test");
    let client = TurnTlsConfig {
        roots: Some(other_roots),
        ..Default::default()
    }
    .client_config()
    .unwrap()
    .unwrap();
    let mut pipe = Pipe::new(client, server_config);
    pipe.table.send(pipe.id, &stun(0, 0)).unwrap();
    assert!(pipe.pump().is_err(), "the certificate is refused");
    let mut reset = false;
    while let Some(c) = pipe.table.poll_command() {
        reset |= c == StreamCommand::Reset { id: pipe.id };
    }
    assert!(reset);
}

/// RFC 8489 section 6.2.3: "the client MUST verify the identity of the server" (RFC 6125)
/// before it sends anything. A certificate the roots vouch for, but for another name than the
/// URI's host (`turn.rtc.test`), is refused: the connection is reset and no TURN message
/// reaches the server.
#[test]
fn a_certificate_for_another_name_resets_the_connection() {
    let (server_config, roots) = server("other.rtc.test");
    let client = TurnTlsConfig {
        roots: Some(roots),
        ..Default::default()
    }
    .client_config()
    .unwrap()
    .unwrap();
    let mut pipe = Pipe::new(client, server_config);
    pipe.table.send(pipe.id, &stun(0, 0)).unwrap();
    let result = pipe.pump();
    assert!(result.is_err(), "the name does not match");
    let mut reset = false;
    while let Some(c) = pipe.table.poll_command() {
        reset |= c == StreamCommand::Reset { id: pipe.id };
    }
    assert!(reset);
}

#[test]
fn without_roots_or_a_verifier_no_tls_configuration_is_made() {
    assert!(TurnTlsConfig::default().client_config().unwrap().is_none());
    #[cfg(not(feature = "turn-tls-webpki-roots"))]
    assert!(
        TurnTlsConfig {
            webpki_roots: true,
            ..Default::default()
        }
        .client_config()
        .unwrap()
        .is_none()
    );
}

/// The parts of a TLS ClientHello that RFC 9325 (BCP 195, which RFC 8656 section 3.1 asks
/// for through RFC 7525) puts requirements on.
struct Hello {
    legacy_version: u16,
    suites: Vec<u16>,
    compression: Vec<u8>,
    /// (type, body) of every extension.
    extensions: Vec<(u16, Vec<u8>)>,
}

fn client_hello(config: Arc<rustls::ClientConfig>, name: &str) -> Hello {
    let mut layer = TlsLayer::new(config, name).unwrap();
    let mut wire = vec![];
    layer.write_wire(&mut wire).unwrap();
    assert_eq!(wire[0], 22, "a handshake record");
    let h = &wire[5..];
    assert_eq!(h[0], 1, "a ClientHello");
    let body = &h[4..];
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut at = 2 + 32;
    at += 1 + body[at] as usize; // session id
    let n = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    let suites = body[at + 2..at + 2 + n]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    at += 2 + n;
    let n = body[at] as usize;
    let compression = body[at + 1..at + 1 + n].to_vec();
    at += 1 + n;
    let end = at + 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 2;
    let mut extensions = vec![];
    while at < end {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
        extensions.push((kind, body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    Hello {
        legacy_version,
        suites,
        compression,
        extensions,
    }
}

/// RFC 8656 section 3.1 (RFC 7525 / RFC 9325) for what this client sends: TLS 1.3 and 1.2
/// only (`supported_versions`, 9325 3.1.1; with `disable_tls12` 1.3 alone), no compression
/// (3.3), SNI with the URI's host (3.7), only forward-secret AEAD suites (4.1: ECDHE with GCM
/// or ChaCha20-Poly1305 for 1.2, no NULL / RC4 / CBC / static RSA), and the renegotiation
/// signal of RFC 5746 (3.5: rustls never renegotiates; it sends the SCSV or extension).
#[test]
fn the_turn_tls_client_hello_meets_bcp_195() {
    let (_, roots) = server("turn.rtc.test");
    for disable_tls12 in [false, true] {
        let config = TurnTlsConfig {
            roots: Some(roots.clone()),
            disable_tls12,
            ..Default::default()
        }
        .client_config()
        .unwrap()
        .unwrap();
        let hello = client_hello(config, "turn.rtc.test");
        assert_eq!(hello.legacy_version, 0x0303, "legacy_version TLS 1.2");
        let versions = hello
            .extensions
            .iter()
            .find(|(k, _)| *k == 43)
            .map(|(_, b)| {
                b[1..]
                    .chunks(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>()
            })
            .expect("supported_versions");
        let expected = if disable_tls12 {
            vec![0x0304]
        } else {
            vec![0x0304, 0x0303]
        };
        assert_eq!(versions, expected, "nothing below TLS 1.2");
        assert_eq!(
            hello.compression,
            vec![0],
            "the null compression method only"
        );
        let sni = hello
            .extensions
            .iter()
            .find(|(k, _)| *k == 0)
            .map(|(_, b)| b[5..].to_vec())
            .expect("server_name");
        assert_eq!(sni, b"turn.rtc.test");
        // TLS 1.3 suites (0x13xx) and ECDHE AEAD TLS 1.2 suites only, or the SCSVs.
        const ALLOWED_TLS12: [u16; 6] = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];
        for s in &hello.suites {
            assert!(
                (0x1301..=0x1305).contains(s) || ALLOWED_TLS12.contains(s) || *s == 0x00ff,
                "suite {s:#06x} is not a forward-secret AEAD one"
            );
        }
        if !disable_tls12 {
            assert!(
                hello.suites.contains(&0xc02f),
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (RFC 7350 section 4, RFC 9325 4.2)"
            );
            assert!(
                hello.suites.contains(&0x00ff)
                    || hello.extensions.iter().any(|(k, _)| *k == 0xff01),
                "RFC 5746 signalled"
            );
        }
    }
}

/// RFC 5764 section 9: "The use_srtp extension MUST only be used with DTLS, not TLS." The
/// engine's one TLS stack, the TURN-over-TLS client (rustls), offers no use_srtp extension
/// (type 14) in either version's ClientHello.
#[test]
fn the_turn_tls_client_hello_carries_no_use_srtp() {
    let (_, roots) = server("turn.rtc.test");
    for disable_tls12 in [false, true] {
        let config = TurnTlsConfig {
            roots: Some(roots.clone()),
            disable_tls12,
            ..Default::default()
        }
        .client_config()
        .unwrap()
        .unwrap();
        let hello = client_hello(config, "turn.rtc.test");
        assert!(
            !hello.extensions.is_empty(),
            "the ClientHello's extensions were read"
        );
        assert!(
            hello.extensions.iter().all(|(kind, _)| *kind != 14),
            "use_srtp in a TLS ClientHello"
        );
    }
}

/// The key_share entries of a ClientHello (RFC 8446 section 4.2.8): (group, share length).
fn key_shares(hello: &Hello) -> Vec<(u16, usize)> {
    let body = &hello
        .extensions
        .iter()
        .find(|(k, _)| *k == 51)
        .expect("key_share")
        .1;
    let mut at = 2;
    let mut shares = vec![];
    while at < body.len() {
        let group = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
        shares.push((group, len));
        at += 4 + len;
    }
    shares
}

/// The engine's rustls providers of this build, by backend, and whether rustls sends the
/// hybrid's X25519 half as a key share of its own beside the hybrid (rustls's aws-lc-rs group
/// implements `hybrid_component`; the ring one over `rtci-crypto` does not).
#[allow(clippy::vec_init_then_push)]
fn backends() -> Vec<(&'static str, Arc<rustls::crypto::CryptoProvider>, bool)> {
    let mut backends: Vec<(&'static str, Arc<rustls::crypto::CryptoProvider>, bool)> = vec![];
    #[cfg(feature = "crypto-ring")]
    backends.push(("ring", ring_rustls_provider(), true));
    #[cfg(feature = "crypto-aws-lc-rs")]
    backends.push(("aws-lc-rs", aws_lc_rs_rustls_provider(), true));
    assert!(!backends.is_empty());
    backends
}

/// `provider` without its hybrid groups (X25519MLKEM768, SecP384r1MLKEM1024): a server that
/// has only the curves.
fn without_hybrid(
    provider: &rustls::crypto::CryptoProvider,
) -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: provider
            .kx_groups
            .iter()
            .copied()
            .filter(|group| {
                group.name() != rustls::NamedGroup::X25519MLKEM768
                    && group.name() != rustls::NamedGroup::from(0x11ed)
            })
            .collect(),
        ..provider.clone()
    })
}

/// TURN over TLS runs on the engine's own rustls provider on either backend (ring:
/// `rtci_dtls::rustls_provider`, the hybrids from `rtci-crypto`'s ring provider, ML-KEM from
/// RustCrypto's `ml-kem` beside ring's X25519 and P-384; aws-lc-rs: rustls's provider with the
/// groups of `rtci_dtls::rustls_provider::AWS_LC_RS_KX_GROUPS`), which offers X25519MLKEM768
/// (RFC 10024, 0x11EC) first, then SecP384r1MLKEM1024 (0x11ED) without a key share, then X25519
/// and the NIST curves, and the ClientHello carries the hybrid's 1216-byte share first and its
/// X25519 half as a share of its own after it (on ring since 0.6.6). rustls's own ring
/// provider, deprecated in 0.23.48 for lacking a post-quantum key exchange, is not used.
#[test]
fn the_turn_tls_provider_offers_the_hybrid_post_quantum_group_first() {
    for (name, provider, hybrid_component) in backends() {
        let groups: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            vec![
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::from(0x11ed),
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp384r1,
            ],
            "{name}"
        );
        let (_, roots) = server_on("turn.rtc.test", provider.clone());
        for disable_tls12 in [false, true] {
            let config = TurnTlsConfig {
                roots: Some(roots.clone()),
                disable_tls12,
                ..Default::default()
            }
            .client_config_on(provider.clone())
            .unwrap()
            .unwrap();
            let hello = client_hello(config, "turn.rtc.test");
            let groups = hello
                .extensions
                .iter()
                .find(|(k, _)| *k == 10)
                .map(|(_, b)| {
                    b[2..]
                        .chunks(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect::<Vec<_>>()
                })
                .expect("supported_groups");
            assert_eq!(
                groups,
                vec![0x11ec, 0x11ed, 0x001d, 0x0017, 0x0018],
                "{name}"
            );
            let expected = if hybrid_component {
                vec![(0x11ec, 1216), (0x001d, 32)]
            } else {
                vec![(0x11ec, 1216)]
            };
            assert_eq!(
                key_shares(&hello),
                expected,
                "{name}: the presumptive key share is the hybrid's"
            );
        }
    }
}

/// A TURN-over-TLS connection to a server with the same provider negotiates X25519MLKEM768 in
/// TLS 1.3 with no HelloRetryRequest, on either backend, and TURN messages cross the connection.
#[test]
fn turn_over_tls_negotiates_the_hybrid_post_quantum_group() {
    for (name, provider, _) in backends() {
        let (server_config, roots) = server_on("turn.rtc.test", provider.clone());
        let client = TurnTlsConfig {
            roots: Some(roots),
            ..Default::default()
        }
        .client_config_on(provider)
        .unwrap()
        .unwrap();
        let mut pipe = Pipe::new(client, server_config);
        let allocate = stun(24, 5);
        pipe.table.send(pipe.id, &allocate).unwrap();
        let (_, server_got) = pipe.pump().unwrap();
        assert_eq!(server_got, allocate, "{name}");
        assert_eq!(
            pipe.server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "{name}"
        );
        assert_eq!(
            pipe.server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{name}"
        );
        assert_eq!(
            pipe.server.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "{name}"
        );
        pipe.server.writer().write_all(&stun(4, 6)).unwrap();
        let (client_got, _) = pipe.pump().unwrap();
        assert_eq!(client_got, vec![stun(4, 6)], "{name}");
    }
}

/// A server without the hybrid (the same provider's curves alone: X25519 and the NIST curves)
/// gets a handshake on X25519 (RFC 8446 section 4.1.4) at once, with no HelloRetryRequest, on
/// either backend: the ClientHello carries the hybrid's X25519 half as a share of its own (on ring
/// since 0.6.6; before, ring's took a HelloRetryRequest). TURN messages cross the connection.
#[test]
fn turn_over_tls_falls_back_to_x25519_where_the_server_lacks_the_hybrid() {
    for (name, provider, hybrid_component) in backends() {
        // rustls 0.23.49 servers rank secp384r1 above X25519 regardless of the client's
        // presumptive key share; omit secp384r1 here so the server picks X25519 and exercises
        // 1-RTT fallback to the hybrid's X25519 share.
        let mut classical = (*without_hybrid(&provider)).clone();
        classical
            .kx_groups
            .retain(|group| group.name() != rustls::NamedGroup::secp384r1);
        let (server_config, roots) = server_on("turn.rtc.test", Arc::new(classical));
        let client = TurnTlsConfig {
            roots: Some(roots),
            ..Default::default()
        }
        .client_config_on(provider)
        .unwrap()
        .unwrap();
        let mut pipe = Pipe::new(client, server_config);
        let allocate = stun(24, 9);
        pipe.table.send(pipe.id, &allocate).unwrap();
        let (_, server_got) = pipe.pump().unwrap();
        assert_eq!(server_got, allocate, "{name}");
        assert_eq!(
            pipe.server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "{name}"
        );
        assert_eq!(
            pipe.server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519),
            "{name}"
        );
        let expected = if hybrid_component {
            rustls::HandshakeKind::Full
        } else {
            rustls::HandshakeKind::FullWithHelloRetryRequest
        };
        assert_eq!(pipe.server.handshake_kind(), Some(expected), "{name}");
        pipe.server.writer().write_all(&stun(0, 1)).unwrap();
        let (client_got, _) = pipe.pump().unwrap();
        assert_eq!(client_got, vec![stun(0, 1)], "{name}");
    }
}

/// The groups of a ClientHello's `supported_groups` (RFC 8446 section 4.2.7).
fn supported_groups(hello: &Hello) -> Vec<u16> {
    hello
        .extensions
        .iter()
        .find(|(k, _)| *k == 10)
        .map(|(_, b)| {
            b[2..]
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect()
        })
        .expect("supported_groups")
}

/// The versions of a ClientHello's `supported_versions` (RFC 8446 section 4.2.1).
fn supported_versions(hello: &Hello) -> Vec<u16> {
    hello
        .extensions
        .iter()
        .find(|(k, _)| *k == 43)
        .map(|(_, b)| {
            b[1..]
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect()
        })
        .expect("supported_versions")
}

/// `SettingEngineBuilder::with_require_post_quantum_key_exchange` for TURN over TLS: the
/// engine's configuration (`client_config_with`, as the peer connection builds it for `turns:`
/// and `stuns:`) offers TLS 1.3 alone, lists the two hybrids alone (X25519MLKEM768 0x11EC, then
/// SecP384r1MLKEM1024 0x11ED; the other way round when SecP384r1MLKEM1024 is preferred) and
/// carries no classical key share, not even the hybrid's X25519 half. The same on each backend's
/// provider through `hybrids_only`, the filter `rtci_dtls::rustls_provider` exports too.
#[test]
fn requiring_post_quantum_offers_the_hybrids_alone_over_tls13() {
    let (_, roots) = server("turn.rtc.test");
    let tls = TurnTlsConfig {
        roots: Some(roots.clone()),
        ..Default::default()
    };
    for (prefer_1024, groups, shares) in [
        (false, vec![0x11ec, 0x11ed], vec![(0x11ec, 1216)]),
        (
            true,
            vec![0x11ed, 0x11ec],
            vec![(0x11ed, 1665), (0x11ec, 1216)],
        ),
    ] {
        let hello = client_hello(
            tls.client_config_with(prefer_1024, true).unwrap().unwrap(),
            "turn.rtc.test",
        );
        assert_eq!(supported_versions(&hello), vec![0x0304], "TLS 1.3 alone");
        assert_eq!(
            supported_groups(&hello),
            groups,
            "prefer 1024: {prefer_1024}"
        );
        assert_eq!(key_shares(&hello), shares, "prefer 1024: {prefer_1024}");
        // Not required: TLS 1.2 is offered and the curves are listed.
        let hello = client_hello(
            tls.client_config_with(prefer_1024, false).unwrap().unwrap(),
            "turn.rtc.test",
        );
        assert_eq!(supported_versions(&hello), vec![0x0304, 0x0303]);
        assert!(supported_groups(&hello).contains(&0x001d));
    }
    for (name, provider, _) in backends() {
        let required = Arc::new(hybrids_only((*provider).clone()));
        let names: Vec<rustls::NamedGroup> = required.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::from(0x11ed)
            ],
            "{name}"
        );
        let hello = client_hello(
            tls.client_config_versions(required, true).unwrap().unwrap(),
            "turn.rtc.test",
        );
        assert_eq!(supported_groups(&hello), vec![0x11ec, 0x11ed], "{name}");
        assert_eq!(key_shares(&hello), vec![(0x11ec, 1216)], "{name}");
    }
}

/// With the requirement, a server that has the hybrids negotiates X25519MLKEM768 in TLS 1.3 and
/// TURN messages cross; a server with the curves alone gets no handshake at all (no group in
/// common, where the default falls back to X25519), and the connection is reset before any TURN
/// message reaches it. On either backend.
#[test]
fn requiring_post_quantum_refuses_a_server_without_the_hybrids() {
    for (name, provider, _) in backends() {
        let required = Arc::new(hybrids_only((*provider).clone()));

        let (server_config, roots) = server_on("turn.rtc.test", provider.clone());
        let client = TurnTlsConfig {
            roots: Some(roots),
            ..Default::default()
        }
        .client_config_versions(required.clone(), true)
        .unwrap()
        .unwrap();
        let mut pipe = Pipe::new(client, server_config);
        let allocate = stun(24, 3);
        pipe.table.send(pipe.id, &allocate).unwrap();
        let (_, server_got) = pipe.pump().unwrap();
        assert_eq!(server_got, allocate, "{name}");
        assert_eq!(
            pipe.server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{name}"
        );
        assert_eq!(
            pipe.server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
            "{name}"
        );

        let (server_config, roots) = server_on("turn.rtc.test", without_hybrid(&provider));
        let client = TurnTlsConfig {
            roots: Some(roots),
            ..Default::default()
        }
        .client_config_versions(required, true)
        .unwrap()
        .unwrap();
        let mut pipe = Pipe::new(client, server_config);
        pipe.table.send(pipe.id, &stun(24, 4)).unwrap();
        assert!(
            pipe.pump().is_err(),
            "{name}: the server finds no group in common"
        );
        assert!(
            pipe.server.negotiated_key_exchange_group().is_none(),
            "{name}"
        );
        // The server's alert reaches the client, which fails and resets the connection.
        let mut alert = vec![];
        while pipe.server.wants_write() {
            pipe.server.write_tls(&mut alert).unwrap();
        }
        assert!(!alert.is_empty(), "{name}: an alert");
        assert!(pipe.table.read(pipe.id, &alert).is_err(), "{name}");
        let mut reset = false;
        while let Some(c) = pipe.table.poll_command() {
            reset |= c == StreamCommand::Reset { id: pipe.id };
        }
        assert!(reset, "{name}");
    }
}
