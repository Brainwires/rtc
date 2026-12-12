//! DTLS 1.3 handshakes between two endpoints of this crate: version negotiation, the cookie
//! exchange, every suite and group, client authentication, and what each authentication step
//! refuses.

use super::conn::*;
use super::messages::alert;
use super::record::*;
use crate::cipher_suite::CipherSuiteId;
use crate::config::{ClientAuthType, ConfigBuilder, DtlsVersion, HandshakeConfig};
use crate::crypto::Certificate;
use crate::endpoint::{Endpoint, EndpointEvent};
use crate::error::{Error, Result};
use crate::extension::extension_use_srtp::SrtpProtectionProfile;
use bytes::BytesMut;
use crypto::RTCCryptoProvider;
use shared::TransportProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) fn client_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 6444))
}

pub(crate) fn server_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 6445))
}

pub(crate) fn provider() -> Arc<dyn RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider is enabled for tests")
}

pub(crate) fn client_builder() -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(provider())
        .with_insecure_skip_verify(true)
        // The hybrid key share makes a ClientHello two datagrams long, with the provider
        // that has it; the tests that look at flights are written for one. It has its own
        // tests below.
        .with_post_quantum_key_share(false)
}

pub(crate) fn server_builder() -> ConfigBuilder {
    let provider = provider();
    ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .with_certificates(vec![
            Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
                .expect("a self-signed certificate"),
        ])
}

/// A client and a server endpoint, the client connected (its ClientHello is queued).
pub(crate) struct Pair {
    pub(crate) client: Endpoint,
    pub(crate) server: Endpoint,
    pub(crate) now: Instant,
    pub(crate) client_complete: bool,
    pub(crate) server_complete: bool,
    pub(crate) client_error: Option<Error>,
    pub(crate) server_error: Option<Error>,
    pub(crate) to_client: Vec<EndpointEvent>,
    pub(crate) to_server: Vec<EndpointEvent>,
}

pub(crate) fn take(endpoint: &mut Endpoint) -> Vec<BytesMut> {
    let mut datagrams = vec![];
    while let Some(transmit) = endpoint.poll_transmit() {
        datagrams.push(transmit.message);
    }
    datagrams
}

impl Pair {
    pub(crate) fn new(client: ConfigBuilder, server: ConfigBuilder) -> Result<Self> {
        Self::with(
            Arc::new(client.build(true, None)?),
            Arc::new(server.build(false, None)?),
        )
    }

    pub(crate) fn with(client: Arc<HandshakeConfig>, server: Arc<HandshakeConfig>) -> Result<Self> {
        let now = Instant::now();
        let mut pair = Self {
            client: Endpoint::new(client_addr(), TransportProtocol::UDP, None),
            server: Endpoint::new(server_addr(), TransportProtocol::UDP, Some(server)),
            now,
            client_complete: false,
            server_complete: false,
            client_error: None,
            server_error: None,
            to_client: vec![],
            to_server: vec![],
        };
        pair.client.connect(now, server_addr(), client, None)?;
        Ok(pair)
    }

    pub(crate) fn deliver_to_server(&mut self, datagrams: Vec<BytesMut>) {
        for datagram in datagrams {
            match self.server.read(self.now, client_addr(), None, datagram) {
                Ok(events) => {
                    for event in events {
                        self.server_complete |= matches!(event, EndpointEvent::HandshakeComplete);
                        self.to_server.push(event);
                    }
                }
                Err(err) => self.server_error = Some(err),
            }
        }
    }

    pub(crate) fn deliver_to_client(&mut self, datagrams: Vec<BytesMut>) {
        for datagram in datagrams {
            match self.client.read(self.now, server_addr(), None, datagram) {
                Ok(events) => {
                    for event in events {
                        self.client_complete |= matches!(event, EndpointEvent::HandshakeComplete);
                        self.to_client.push(event);
                    }
                }
                Err(err) => self.client_error = Some(err),
            }
        }
    }

    /// One exchange: what the client has queued goes to the server, and its answer back.
    /// Returns the datagrams of each direction.
    pub(crate) fn round(&mut self) -> (Vec<BytesMut>, Vec<BytesMut>) {
        let up = take(&mut self.client);
        self.deliver_to_server(up.clone());
        let down = take(&mut self.server);
        self.deliver_to_client(down.clone());
        (up, down)
    }

    /// Exchanges datagrams until nothing more is sent.
    pub(crate) fn run(&mut self) {
        for _ in 0..32 {
            let (up, down) = self.round();
            if up.is_empty() && down.is_empty() {
                return;
            }
        }
        panic!("the endpoints never stopped talking");
    }

    pub(crate) fn complete(mut self) -> Self {
        self.run();
        assert!(
            self.client_complete && self.server_complete,
            "the handshake did not complete (client: {} {:?}, server: {} {:?})",
            self.client_complete,
            self.client_error,
            self.server_complete,
            self.server_error
        );
        self
    }

    pub(crate) fn client_conn(&mut self) -> &mut Conn13 {
        self.client
            .connection_mut(&server_addr())
            .and_then(|conn| conn.v13.as_deref_mut())
            .expect("the client's association is DTLS 1.3")
    }

    pub(crate) fn server_conn(&mut self) -> &mut Conn13 {
        self.server
            .connection_mut(&client_addr())
            .and_then(|conn| conn.v13.as_deref_mut())
            .expect("the server's association is DTLS 1.3")
    }

    pub(crate) fn versions(&self) -> (Option<DtlsVersion>, Option<DtlsVersion>) {
        (
            self.client
                .get_connection_state(server_addr())
                .and_then(|state| state.negotiated_version()),
            self.server
                .get_connection_state(client_addr())
                .and_then(|state| state.negotiated_version()),
        )
    }

    /// Sends `data` from the client and returns what the server delivers.
    pub(crate) fn client_sends(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.to_server.clear();
        self.client
            .write(self.now, server_addr(), data)
            .expect("the client writes");
        self.run();
        application_data(&self.to_server)
    }

    pub(crate) fn server_sends(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.to_client.clear();
        self.server
            .write(self.now, client_addr(), data)
            .expect("the server writes");
        self.run();
        application_data(&self.to_client)
    }
}

pub(crate) fn application_data(events: &[EndpointEvent]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|event| match event {
            EndpointEvent::ApplicationData(data) => Some(data.to_vec()),
            _ => None,
        })
        .collect()
}

/// The first byte of every record of `datagram`: the content type of a plaintext record, the
/// unified header's first byte for a protected one.
pub(crate) fn record_first_bytes(datagram: &[u8]) -> Vec<u8> {
    let mut rest = datagram;
    let mut first_bytes = vec![];
    while !rest.is_empty() {
        let (_, taken) = next_record(rest, 0).expect("a datagram of whole records");
        first_bytes.push(rest[0]);
        rest = &rest[taken..];
    }
    first_bytes
}

/// The alerts in the plaintext records of `datagrams`: (level, description).
pub(crate) fn plaintext_alerts(datagrams: &[BytesMut]) -> Vec<(u8, u8)> {
    let mut alerts = vec![];
    for datagram in datagrams {
        let mut rest = &datagram[..];
        while let Ok((record, taken)) = next_record(rest, 0) {
            if let DatagramRecord::Plaintext {
                content_type: CONTENT_TYPE_ALERT,
                fragment: [level, description],
                ..
            } = record
            {
                alerts.push((*level, *description));
            }
            rest = &rest[taken..];
        }
    }
    alerts
}

const SRTP_LABEL: &str = "EXTRACTOR-dtls_srtp";

#[test]
fn the_default_configuration_negotiates_dtls_1_3() -> Result<()> {
    let profile = SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm;
    let mut pair = Pair::new(
        client_builder().with_srtp_protection_profiles(vec![profile]),
        server_builder().with_srtp_protection_profiles(vec![profile]),
    )?
    .complete();
    assert_eq!(
        pair.versions(),
        (Some(DtlsVersion::Dtls1_3), Some(DtlsVersion::Dtls1_3))
    );
    assert_eq!(DtlsVersion::Dtls1_3.protocol_version().major, 0xfe);
    assert_eq!(DtlsVersion::Dtls1_3.protocol_version().minor, 0xfc);

    assert_eq!(
        pair.client_sends(b"to the server"),
        vec![b"to the server".to_vec()]
    );
    assert_eq!(
        pair.server_sends(b"to the client"),
        vec![b"to the client".to_vec()]
    );

    let client = pair.client.get_connection_state(server_addr()).unwrap();
    let server = pair.server.get_connection_state(client_addr()).unwrap();
    for state in [client, server] {
        assert_eq!(
            state.cipher_suite().map(|suite| suite.id()),
            Some(CipherSuiteId::Tls_Aes_128_Gcm_Sha256)
        );
        assert_eq!(state.srtp_protection_profile(), profile);
    }
    assert_eq!(client.peer_certificates.len(), 1);
    assert!(client.is_client() && !server.is_client());

    // RFC 8446 section 7.5, RFC 5764 section 4.2: both ends export the same keying material,
    // and it depends on the label and the context.
    let exported = client.export_keying_material(SRTP_LABEL, &[], 60)?;
    assert_eq!(exported.len(), 60);
    assert_eq!(
        exported.as_ref(),
        server.export_keying_material(SRTP_LABEL, &[], 60)?.as_ref()
    );
    assert_ne!(
        exported.as_ref(),
        client
            .export_keying_material(SRTP_LABEL, b"context", 60)?
            .as_ref()
    );
    assert_ne!(
        exported.as_ref(),
        client
            .export_keying_material("EXTRACTOR-other", &[], 60)?
            .as_ref()
    );
    // The serialized form is a DTLS 1.2 session; a DTLS 1.3 association has none.
    assert!(client.marshal_binary().is_err());
    Ok(())
}

/// RFC 9147 sections 5.1 and 6.1: ClientHello, HelloRetryRequest with a cookie, ClientHello
/// again, the server's flight (ServerHello in the clear, the rest in epoch 2), the client's
/// (epoch 2), and the server's ACK in epoch 3.
#[test]
fn the_flights_of_a_handshake_with_the_cookie_exchange() -> Result<()> {
    let mut pair = Pair::new(client_builder(), server_builder())?;

    let (client_hello, hello_retry_request) = pair.round();
    assert_eq!(client_hello.len(), 1);
    assert_eq!(
        record_first_bytes(&client_hello[0]),
        [CONTENT_TYPE_HANDSHAKE]
    );
    // ClientHello (1): legacy_version {254, 253}, an empty legacy_cookie after the empty
    // session id.
    assert_eq!(client_hello[0][13], 1);
    assert_eq!(&client_hello[0][25..27], &[254, 253]);
    assert_eq!(&client_hello[0][59..61], &[0, 0]);
    assert_eq!(hello_retry_request.len(), 1);
    assert_eq!(
        record_first_bytes(&hello_retry_request[0]),
        [CONTENT_TYPE_HANDSHAKE]
    );
    // A ServerHello (2) with message_seq 0 whose random is the HelloRetryRequest's, in a
    // record that takes the ClientHello's sequence number.
    assert_eq!(hello_retry_request[0][13], 2);
    assert_eq!(&hello_retry_request[0][17..19], &[0, 0]);
    assert_eq!(
        &hello_retry_request[0][27..59],
        &super::messages::HELLO_RETRY_REQUEST_RANDOM
    );
    assert_eq!(hello_retry_request[0][5..11], client_hello[0][5..11]);
    // The server kept nothing for the client.
    assert!(pair.server.connection_mut(&client_addr()).is_none());
    assert!(hello_retry_request[0].len() < client_hello[0].len());

    let (second_client_hello, server_flight) = pair.round();
    assert_eq!(second_client_hello.len(), 1);
    assert_eq!(second_client_hello[0][13], 1);
    assert_eq!(&second_client_hello[0][17..19], &[0, 1], "message_seq 1");
    assert!(
        second_client_hello[0].len() > client_hello[0].len(),
        "the cookie is added"
    );
    let server_records: Vec<u8> = server_flight
        .iter()
        .flat_map(|datagram| record_first_bytes(datagram))
        .collect();
    // ServerHello, then EncryptedExtensions, Certificate, CertificateVerify and Finished,
    // each in a record of epoch 2 with a 16-bit sequence number and a length.
    assert_eq!(
        server_records,
        [CONTENT_TYPE_HANDSHAKE, 0x2e, 0x2e, 0x2e, 0x2e]
    );
    assert_eq!(
        &server_flight[0][17..19],
        &[0, 1],
        "ServerHello has message_seq 1"
    );
    assert!(
        pair.client_complete,
        "the client completes on the server's Finished"
    );
    assert!(!pair.server_complete);

    let (client_flight, ack) = pair.round();
    let client_records: Vec<u8> = client_flight
        .iter()
        .flat_map(|datagram| record_first_bytes(datagram))
        .collect();
    assert_eq!(client_records, [0x2e], "the client's Finished, in epoch 2");
    assert!(pair.server_complete);
    assert_eq!(ack.len(), 1);
    assert_eq!(record_first_bytes(&ack[0]), [0x2f], "an ACK, in epoch 3");

    // The ACK ends the client's retransmission.
    assert!(pair.client_conn().flight.is_none());
    assert_eq!(pair.client.poll_timeout(&server_addr()), None);
    let (up, down) = pair.round();
    assert!(up.is_empty() && down.is_empty());
    Ok(())
}

/// The ClientHello in `datagram` (one plaintext record, the whole message): its message_seq,
/// random and whether it carries a cookie extension.
fn client_hello_of(datagram: &[u8]) -> (u16, Vec<u8>, bool) {
    assert_eq!(datagram[13], 1, "a ClientHello");
    let length = usize::from(datagram[14]) << 16
        | usize::from(datagram[15]) << 8
        | usize::from(datagram[16]);
    let hello = super::messages::ClientHello::parse(&datagram[25..25 + length])
        .expect("the ClientHello parses");
    (
        u16::from_be_bytes([datagram[17], datagram[18]]),
        hello.random.to_vec(),
        hello.extension(super::messages::EXT_COOKIE).is_some(),
    )
}

/// The cookie exchange of `pair` up to the second ClientHello, which reaches the server
/// `late` after its first: the server's answer to it.
fn second_client_hello_arrives_late(pair: &mut Pair, late: Duration) -> Vec<BytesMut> {
    let (client_hello, hello_retry_request) = pair.round();
    assert_eq!(client_hello.len(), 1);
    assert_eq!(hello_retry_request.len(), 1);
    let second = take(&mut pair.client);
    assert!(
        client_hello_of(&second[0]).2,
        "the second ClientHello has the cookie"
    );
    pair.now += late;
    pair.deliver_to_server(second);
    take(&mut pair.server)
}

/// RFC 9147 section 5.1: "If the server receives a ClientHello with an invalid cookie [...]
/// it SHOULD terminate the handshake with an "illegal_parameter" alert. This allows the
/// client to restart the connection from scratch without a cookie." A server endpoint's
/// cookie is good for one to two lifetimes of its secret (60 to 120 s): a second ClientHello
/// that reaches it later is refused. The client starts over with a new ClientHello (message
/// 0, a new random, no cookie), and the handshake completes.
#[test]
fn a_client_whose_cookie_expired_starts_over_with_a_new_client_hello() -> Result<()> {
    use crate::cookie::COOKIE_SECRET_LIFETIME;

    let mut pair = Pair::new(client_builder(), server_builder())?;
    let first = take(&mut pair.client);
    let (_, first_random, _) = client_hello_of(&first[0]);
    pair.deliver_to_server(first);
    let hello_retry_request = take(&mut pair.server);
    pair.deliver_to_client(hello_retry_request);
    let second = take(&mut pair.client);
    pair.now += 2 * COOKIE_SECRET_LIFETIME + Duration::from_secs(1);
    pair.deliver_to_server(second);
    let refusal = take(&mut pair.server);
    assert_eq!(
        plaintext_alerts(&refusal),
        vec![(2, alert::ILLEGAL_PARAMETER)],
        "the expired cookie is refused"
    );

    pair.deliver_to_client(refusal);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    let fresh = take(&mut pair.client);
    assert_eq!(fresh.len(), 1, "a new ClientHello");
    let (message_seq, random, cookie) = client_hello_of(&fresh[0]);
    assert_eq!(message_seq, 0, "from scratch");
    assert!(!cookie, "without a cookie");
    assert_ne!(random, first_random, "a new random");

    pair.deliver_to_server(fresh);
    let mut pair = pair.complete();
    assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3));
    assert_eq!(pair.client_sends(b"fresh"), vec![b"fresh".to_vec()]);
    Ok(())
}

/// The illegal_parameter that makes a client start over comes in the clear, so it is taken
/// a bounded number of times (`MAX_FRESH_CLIENT_HELLOS`); one more and the handshake fails as
/// before.
#[test]
fn a_client_starts_over_a_bounded_number_of_times() -> Result<()> {
    use crate::conn::MAX_FRESH_CLIENT_HELLOS;
    use crate::cookie::COOKIE_SECRET_LIFETIME;

    let late = 2 * COOKIE_SECRET_LIFETIME + Duration::from_secs(1);
    let mut pair = Pair::new(client_builder(), server_builder())?;
    for attempt in 0..=MAX_FRESH_CLIENT_HELLOS {
        let refusal = second_client_hello_arrives_late(&mut pair, late);
        assert_eq!(
            plaintext_alerts(&refusal),
            vec![(2, alert::ILLEGAL_PARAMETER)]
        );
        pair.deliver_to_client(refusal);
        if attempt < MAX_FRESH_CLIENT_HELLOS {
            assert!(pair.client_error.is_none(), "attempt {attempt}");
        }
    }
    assert!(
        pair.client_error.is_some(),
        "the last refusal ends the handshake"
    );
    assert!(take(&mut pair.client).is_empty(), "no further ClientHello");
    assert!(!pair.client_complete);
    Ok(())
}

/// RFC 9147 section 5.1: where the application says the client's address is verified (ICE
/// does that), the cookie exchange can be switched off, and the handshake is one round trip.
#[test]
fn without_the_cookie_exchange_the_handshake_is_one_round_trip() -> Result<()> {
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )?;
    let (_, server_flight) = pair.round();
    assert_eq!(server_flight[0][13], 2);
    assert_ne!(
        &server_flight[0][27..59],
        &super::messages::HELLO_RETRY_REQUEST_RANDOM
    );
    assert_eq!(
        &server_flight[0][17..19],
        &[0, 0],
        "ServerHello has message_seq 0"
    );
    assert!(pair.client_complete);
    pair.round();
    assert!(pair.server_complete);
    assert_eq!(pair.client_sends(b"data"), vec![b"data".to_vec()]);
    Ok(())
}

#[test]
fn every_tls_1_3_suite_completes_and_carries_data() -> Result<()> {
    for suite in [
        CipherSuiteId::Tls_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Aes_256_Gcm_Sha384,
        CipherSuiteId::Tls_ChaCha20_Poly1305_Sha256,
        CipherSuiteId::Tls_Aes_128_Ccm_Sha256,
        CipherSuiteId::Tls_Aes_128_Ccm_8_Sha256,
    ] {
        let mut pair = Pair::new(
            client_builder().with_cipher_suites(vec![suite]),
            server_builder().with_cipher_suites(vec![suite]),
        )?
        .complete();
        let state = pair.client.get_connection_state(server_addr()).unwrap();
        assert_eq!(state.cipher_suite().map(|s| s.id()), Some(suite));
        assert_eq!(
            state.cipher_suite().map(|s| s.to_string()),
            Some(format!("{suite}"))
        );
        assert_eq!(pair.client_sends(b"x"), vec![b"x".to_vec()], "{suite}");
        assert_eq!(
            pair.server_sends(&[7; 1000]),
            vec![vec![7; 1000]],
            "{suite}"
        );
        let exported = state_export(&mut pair);
        assert_eq!(exported.0, exported.1, "{suite}");
    }
    Ok(())
}

fn state_export(pair: &mut Pair) -> (Vec<u8>, Vec<u8>) {
    let export = |endpoint: &Endpoint, remote| {
        endpoint
            .get_connection_state(remote)
            .unwrap()
            .export_keying_material(SRTP_LABEL, &[], 60)
            .unwrap()
            .as_ref()
            .to_vec()
    };
    (
        export(&pair.client, server_addr()),
        export(&pair.server, client_addr()),
    )
}

/// RFC 9147 section 5.3, RFC 8446 section 4.2.1: the version is the highest both ends have.
#[test]
fn the_version_is_negotiated_between_dtls_1_2_and_1_3() -> Result<()> {
    use DtlsVersion::{Dtls1_2, Dtls1_3};
    // (client min, client max, server min, server max, the version negotiated)
    let cases = [
        (Dtls1_2, Dtls1_3, Dtls1_2, Dtls1_3, Some(Dtls1_3)),
        (Dtls1_2, Dtls1_3, Dtls1_2, Dtls1_2, Some(Dtls1_2)),
        (Dtls1_2, Dtls1_2, Dtls1_2, Dtls1_3, Some(Dtls1_2)),
        (Dtls1_3, Dtls1_3, Dtls1_2, Dtls1_3, Some(Dtls1_3)),
        (Dtls1_2, Dtls1_3, Dtls1_3, Dtls1_3, Some(Dtls1_3)),
        (Dtls1_2, Dtls1_2, Dtls1_2, Dtls1_2, Some(Dtls1_2)),
        (Dtls1_3, Dtls1_3, Dtls1_2, Dtls1_2, None),
        (Dtls1_2, Dtls1_2, Dtls1_3, Dtls1_3, None),
    ];
    for (client_min, client_max, server_min, server_max, expected) in cases {
        for cookie_exchange in [true, false] {
            let mut pair = Pair::new(
                client_builder().with_protocol_versions(client_min, client_max),
                server_builder()
                    .with_protocol_versions(server_min, server_max)
                    .with_cookie_exchange(cookie_exchange),
            )?;
            pair.run();
            let case = format!(
                "client {client_min:?}..{client_max:?}, server {server_min:?}..{server_max:?}, cookies {cookie_exchange}"
            );
            match expected {
                Some(version) => {
                    assert!(pair.client_complete && pair.server_complete, "{case}");
                    assert_eq!(pair.versions(), (Some(version), Some(version)), "{case}");
                    assert_eq!(pair.client_sends(b"data"), vec![b"data".to_vec()], "{case}");
                }
                None => {
                    assert!(!pair.client_complete && !pair.server_complete, "{case}");
                    assert!(
                        pair.client.is_connection_failed(&server_addr()),
                        "{case}: the client was told (protocol_version)"
                    );
                }
            }
        }
    }
    Ok(())
}

/// RFC 8446 appendix D.2: "If the "supported_versions"
/// extension is absent and the server only supports versions greater than
/// ClientHello.legacy_version, the server MUST abort the handshake with a
/// "protocol_version" alert": a server of DTLS 1.3 only, to a client of DTLS 1.2 only.
///
/// Both places a server judges a ClientHello: the endpoint, before any association, for a
/// ClientHello whole in one datagram (`Endpoint::admit_dtls13`); and the association, for one
/// cut into several records, which an association puts together first
/// (`DTLSConn::negotiate_version`).
#[test]
fn a_server_of_greater_versions_only_answers_protocol_version() -> Result<()> {
    use DtlsVersion::{Dtls1_2, Dtls1_3};
    // (client MTU, server cookie exchange, whether the ClientHello is cut)
    for (mtu, cookie_exchange, cut) in [
        (None, false, false),
        (None, true, false),
        (Some(128), true, true),
    ] {
        let mut client = client_builder().with_protocol_versions(Dtls1_2, Dtls1_2);
        if let Some(mtu) = mtu {
            // The smallest MTU, and a long server name to make the ClientHello larger than it.
            client = client.with_mtu(mtu).with_server_name(
                "a-client-hello-fragmented-by-its-server-name.example".to_owned(),
            );
        }
        // The server refuses the client's DTLS 1.2.
        let mut pair = Pair::new(
            client,
            server_builder()
                .with_protocol_versions(Dtls1_3, Dtls1_3)
                .with_cookie_exchange(cookie_exchange),
        )?;
        let hello = take(&mut pair.client);
        let case = format!("mtu {mtu:?}, cookie exchange {cookie_exchange}");
        assert_eq!(
            hello.len() > 1,
            cut,
            "{case}: precondition: {} datagrams",
            hello.len()
        );
        pair.deliver_to_server(hello);
        let answer = take(&mut pair.server);
        assert_eq!(
            plaintext_alerts(&answer),
            vec![(2, super::messages::alert::PROTOCOL_VERSION)],
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn a_configuration_that_cannot_negotiate_its_versions_is_refused() {
    use DtlsVersion::{Dtls1_2, Dtls1_3};
    // The minimum above the maximum.
    assert!(
        client_builder()
            .with_protocol_versions(Dtls1_3, Dtls1_2)
            .build(true, None)
            .is_err()
    );
    // DTLS 1.3 only, with nothing but DTLS 1.2 suites, or with a pre-shared key.
    assert!(
        client_builder()
            .with_protocol_versions(Dtls1_3, Dtls1_3)
            .with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
            .build(true, None)
            .is_err()
    );
    assert!(
        client_builder()
            .with_protocol_versions(Dtls1_3, Dtls1_3)
            .with_psk(Some(Arc::new(|_| Ok(vec![1, 2, 3]))))
            .with_psk_identity_hint(Some(b"hint".to_vec()))
            .build(true, None)
            .is_err()
    );
    // A list of suites is exact: the versions are those its suites belong to.
    let only_1_2 = client_builder()
        .with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
        .build(true, None)
        .unwrap();
    assert!(only_1_2.supports_dtls12() && !only_1_2.supports_dtls13());
    let only_1_3 = client_builder()
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_128_Gcm_Sha256])
        .build(true, None)
        .unwrap();
    assert!(!only_1_3.supports_dtls12() && only_1_3.supports_dtls13());
    let both = client_builder().build(true, None).unwrap();
    assert!(both.supports_dtls12() && both.supports_dtls13());
    // The CCM suites are never defaults (RFC 9147 section 4.5.3 for CCM_8).
    assert!(
        !both
            .local_tls13_cipher_suites
            .contains(&CipherSuiteId::Tls_Aes_128_Ccm_8_Sha256)
    );
}

/// A server asks for a key share of a group the client sent none for with a
/// HelloRetryRequest (RFC 8446 section 4.1.4), with or without the cookie exchange.
#[test]
fn a_hello_retry_request_asks_for_another_key_share() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;
    for cookie_exchange in [true, false] {
        let client = Arc::new(client_builder().build(true, None)?);
        let mut server = server_builder()
            .with_cookie_exchange(cookie_exchange)
            .build(false, None)?;
        // The client sends shares for its first two groups; the server has the third only.
        assert_eq!(client.local_tls13_groups.len(), 3);
        server.local_tls13_groups = vec![NamedCurve::P384];
        let mut pair = Pair::with(client, Arc::new(server))?;
        let (_, hello_retry_request) = pair.round();
        assert_eq!(
            &hello_retry_request[0][27..59],
            &super::messages::HELLO_RETRY_REQUEST_RANDOM
        );
        let mut pair = pair.complete();
        assert_eq!(pair.client_sends(b"p384"), vec![b"p384".to_vec()]);
    }
    Ok(())
}

#[test]
fn a_client_certificate_is_requested_and_verified() -> Result<()> {
    let certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let der = certificate.certificate[0].as_ref().to_vec();
    let mut pair = Pair::new(
        client_builder().with_certificates(vec![certificate]),
        server_builder().with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?
    .complete();
    let state = pair.server.get_connection_state(client_addr()).unwrap();
    assert_eq!(state.peer_certificates, vec![der]);

    // A client that authenticates is not done at its own Finished: the server can still
    // refuse its certificate. It completes when the server has acknowledged the flight.
    let certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let mut waiting = Pair::new(
        client_builder().with_certificates(vec![certificate]),
        server_builder()
            .with_cookie_exchange(false)
            .with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?;
    let client_hello = take(&mut waiting.client);
    waiting.deliver_to_server(client_hello);
    let flight = take(&mut waiting.server);
    waiting.deliver_to_client(flight);
    assert!(
        !waiting.client_complete,
        "the server has not seen the certificate yet"
    );
    waiting.client.write(waiting.now, server_addr(), b"held")?;
    let client_flight = take(&mut waiting.client);
    assert_eq!(client_flight.len(), 1, "no application data before that");
    waiting.deliver_to_server(client_flight);
    assert!(waiting.server_complete);
    let ack = take(&mut waiting.server);
    waiting.deliver_to_client(ack);
    assert!(waiting.client_complete);
    waiting.run();
    assert_eq!(application_data(&waiting.to_server), vec![b"held".to_vec()]);
    assert_eq!(
        pair.client_sends(b"authenticated"),
        vec![b"authenticated".to_vec()]
    );

    // RFC 8446 section 4.4.2.4: a client without a certificate sends an empty Certificate,
    // which a server that requires one answers with certificate_required; one that only
    // asks goes on.
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_client_auth(ClientAuthType::RequestClientCert),
    )?
    .complete();
    assert!(
        pair.server
            .get_connection_state(client_addr())
            .unwrap()
            .peer_certificates
            .is_empty()
    );
    assert_eq!(pair.client_sends(b"anonymous"), vec![b"anonymous".to_vec()]);

    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?;
    pair.run();
    assert!(!pair.server_complete);
    assert!(pair.server.is_connection_failed(&client_addr()));
    assert!(matches!(
        pair.server_error,
        Some(Error::ErrClientCertificateRequired)
    ));
    // The alert reached the client, protected, and failed its association too.
    assert!(pair.client.is_connection_failed(&server_addr()));
    assert_eq!(
        pair.client_conn().fatal_alerts().1,
        Some(alert::CERTIFICATE_REQUIRED)
    );

    // RFC 8122 section 6.2 (the SDP offer/answer model, as the peer connection sets it):
    // bad_certificate instead.
    let mut pair = Pair::new(
        client_builder(),
        server_builder()
            .with_client_auth(ClientAuthType::RequireAnyClientCert)
            .with_bad_certificate_for_a_missing_client_certificate(true),
    )?;
    pair.run();
    assert!(matches!(
        pair.server_error,
        Some(Error::ErrClientCertificateRequired)
    ));
    assert_eq!(
        pair.client_conn().fatal_alerts().1,
        Some(alert::BAD_CERTIFICATE)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// What each client-authentication step refuses (RFC 8446 sections 4.3.2, 4.4.2, 4.4.3). The
// association is brought to the state under test by a real handshake; the message that does
// not belong is then handed to the handshake's dispatch, as the record layer would hand it,
// and the alert it is refused with is the one asserted. Each refusal has a control: the
// message that does belong, taken in the same state.
// ---------------------------------------------------------------------------------------------

/// A server that has answered the ClientHello and waits for the client's flight.
fn server_after_its_flight(server: ConfigBuilder, client: ConfigBuilder) -> Result<Pair> {
    let mut pair = Pair::new(client, server.with_cookie_exchange(false))?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    Ok(pair)
}

/// A client that has taken the ServerHello (and holds the handshake keys), put in `state`
/// as the rest of the server's flight would have put it.
fn client_after_server_hello(client: ConfigBuilder, state: HandshakeState) -> Result<Pair> {
    let mut pair = Pair::new(
        client,
        server_builder()
            .with_cookie_exchange(false)
            .with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let flight = take(&mut pair.server);
    let split = 13 + u16::from_be_bytes([flight[0][11], flight[0][12]]) as usize;
    pair.deliver_to_client(vec![BytesMut::from(&flight[0][..split])]);
    assert_eq!(
        pair.client_conn().state,
        HandshakeState::ClientWaitEncryptedExtensions
    );
    pair.client_conn().state = state;
    Ok(pair)
}

fn refusal_of(result: std::result::Result<(), super::messages::Refusal>) -> Option<u8> {
    result.err().map(|refusal| refusal.alert)
}

fn der_of(certificate: &Certificate) -> Vec<u8> {
    certificate.certificate[0].as_ref().to_vec()
}

/// RFC 8446 section 4.3.2: "certificate_request_context [...] SHALL be zero length unless
/// used for the post-handshake authentication exchanges". A CertificateRequest in the
/// handshake with a context is an illegal_parameter; the same request without one is taken.
#[test]
fn a_certificate_request_with_a_context_in_the_handshake_is_an_illegal_parameter() -> Result<()> {
    use super::messages::{CERTIFICATE_REQUEST, certificate_request};
    for context in [&[0x01][..], &[0x01, 0x02, 0x03, 0x04]] {
        let mut pair = client_after_server_hello(
            client_builder(),
            HandshakeState::ClientWaitCertificateOrRequest,
        )?;
        let conn = pair.client_conn();
        assert_eq!(
            refusal_of(conn.on_handshake_message(
                CERTIFICATE_REQUEST,
                &certificate_request(context, &[0x0403]),
                EPOCH_HANDSHAKE
            )),
            Some(alert::ILLEGAL_PARAMETER),
            "a context of {} bytes",
            context.len()
        );
        assert!(
            conn.hs()
                .is_none_or(|hs| hs.certificate_requested.is_none())
        );
        assert_eq!(conn.state, HandshakeState::ClientWaitCertificateOrRequest);
    }
    let mut pair = client_after_server_hello(
        client_builder(),
        HandshakeState::ClientWaitCertificateOrRequest,
    )?;
    let conn = pair.client_conn();
    assert_eq!(
        refusal_of(conn.on_handshake_message(
            CERTIFICATE_REQUEST,
            &certificate_request(&[], &[0x0403]),
            EPOCH_HANDSHAKE
        )),
        None
    );
    assert_eq!(
        conn.hs()
            .and_then(|hs| hs.certificate_requested.as_deref())
            .map(|(schemes, _, _)| schemes.clone()),
        Some(vec![0x0403])
    );
    assert_eq!(conn.state, HandshakeState::ClientWaitCertificate);
    Ok(())
}

/// RFC 8446 section 4.3.2: "The "signature_algorithms" extension MUST be specified". A
/// CertificateRequest without it (with no extension, or with another one only) is refused
/// with missing_extension.
#[test]
fn a_certificate_request_without_signature_algorithms_is_a_missing_extension() -> Result<()> {
    use super::messages::CERTIFICATE_REQUEST;
    let no_extension: &[u8] = &[0x00, 0x00, 0x00];
    // One extension of an unassigned type, empty.
    let another_extension: &[u8] = &[0x00, 0x00, 0x04, 0x7a, 0x7a, 0x00, 0x00];
    for body in [no_extension, another_extension] {
        let mut pair = client_after_server_hello(
            client_builder(),
            HandshakeState::ClientWaitCertificateOrRequest,
        )?;
        let conn = pair.client_conn();
        assert_eq!(
            refusal_of(conn.on_handshake_message(CERTIFICATE_REQUEST, body, EPOCH_HANDSHAKE)),
            Some(alert::MISSING_EXTENSION),
            "{body:02x?}"
        );
        assert!(
            conn.hs()
                .is_none_or(|hs| hs.certificate_requested.is_none())
        );
    }
    // The control: the same unassigned extension next to signature_algorithms is ignored.
    let with_both: &[u8] = &[
        0x00, 0x00, 0x0e, // no context; 14 bytes of extensions
        0x7a, 0x7a, 0x00, 0x00, // the unassigned one
        0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07, // signature_algorithms
    ];
    let mut pair = client_after_server_hello(
        client_builder(),
        HandshakeState::ClientWaitCertificateOrRequest,
    )?;
    let conn = pair.client_conn();
    assert_eq!(
        refusal_of(conn.on_handshake_message(CERTIFICATE_REQUEST, with_both, EPOCH_HANDSHAKE)),
        None
    );
    assert_eq!(
        conn.hs()
            .and_then(|hs| hs.certificate_requested.as_deref())
            .map(|(schemes, _, _)| schemes.clone()),
        Some(vec![0x0403, 0x0807])
    );
    Ok(())
}

/// RFC 8446 section 4.4.2: "The client MUST send a Certificate message if and only if the
/// server has requested client authentication via a CertificateRequest message". A client
/// that holds a certificate does not send it to a server that did not ask (that server
/// would refuse it: the handshake completing shows it was not sent), and a server that did
/// not ask refuses a Certificate with unexpected_message.
#[test]
fn a_certificate_that_was_not_requested_is_neither_sent_nor_taken() -> Result<()> {
    use super::messages::{CERTIFICATE, certificate};
    let client_certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let der = der_of(&client_certificate);

    let mut pair = Pair::new(
        client_builder().with_certificates(vec![client_certificate.clone()]),
        server_builder(),
    )?
    .complete();
    assert!(pair.server_error.is_none() && pair.client_error.is_none());
    assert!(pair.server_conn().peer_certificates().is_empty());
    assert_eq!(
        pair.client_sends(b"no certificate"),
        vec![b"no certificate".to_vec()]
    );

    let mut pair = server_after_its_flight(
        server_builder(),
        client_builder().with_certificates(vec![client_certificate]),
    )?;
    let conn = pair.server_conn();
    assert_eq!(conn.state, HandshakeState::ServerWaitFinished);
    assert_eq!(
        refusal_of(conn.on_handshake_message(
            CERTIFICATE,
            &certificate(&[], &[der.as_slice()]),
            EPOCH_HANDSHAKE
        )),
        Some(alert::UNEXPECTED_MESSAGE)
    );
    assert!(conn.peer_certificates().is_empty());
    // An empty Certificate is no different: none was asked for.
    assert_eq!(
        refusal_of(conn.on_handshake_message(CERTIFICATE, &certificate(&[], &[]), EPOCH_HANDSHAKE)),
        Some(alert::UNEXPECTED_MESSAGE)
    );

    // The control: a server that asked takes the same Certificate.
    let client_certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let der = der_of(&client_certificate);
    let mut pair = server_after_its_flight(
        server_builder().with_client_auth(ClientAuthType::RequireAnyClientCert),
        client_builder().with_certificates(vec![client_certificate]),
    )?;
    let conn = pair.server_conn();
    assert_eq!(conn.state, HandshakeState::ServerWaitCertificate);
    assert_eq!(
        refusal_of(conn.on_handshake_message(
            CERTIFICATE,
            &certificate(&[], &[der.as_slice()]),
            EPOCH_HANDSHAKE
        )),
        None
    );
    assert_eq!(conn.peer_certificates(), vec![der].as_slice());
    Ok(())
}

/// RFC 8446 section 4.4.3: CertificateVerify, "when sent, [...] MUST appear immediately
/// after the Certificate message and immediately prior to the Finished message". After a
/// non-empty Certificate, a Finished or another Certificate in its place is an
/// unexpected_message, at the server (the client's flight) and at the client (the server's).
#[test]
fn only_a_certificate_verify_follows_a_certificate() -> Result<()> {
    use super::messages::{CERTIFICATE, FINISHED, certificate};
    let client_certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let der = der_of(&client_certificate);
    for (handshake_type, body) in [
        (FINISHED, vec![0u8; 32]),
        (CERTIFICATE, certificate(&[], &[der.as_slice()])),
    ] {
        let mut pair = server_after_its_flight(
            server_builder().with_client_auth(ClientAuthType::RequireAnyClientCert),
            client_builder().with_certificates(vec![client_certificate.clone()]),
        )?;
        let conn = pair.server_conn();
        assert_eq!(
            refusal_of(conn.on_handshake_message(
                CERTIFICATE,
                &certificate(&[], &[der.as_slice()]),
                EPOCH_HANDSHAKE
            )),
            None
        );
        assert_eq!(conn.state, HandshakeState::ServerWaitCertificateVerify);
        assert_eq!(
            refusal_of(conn.on_handshake_message(handshake_type, &body, EPOCH_HANDSHAKE)),
            Some(alert::UNEXPECTED_MESSAGE),
            "message type {handshake_type} after the client's Certificate"
        );
        assert!(conn.peer_signature_scheme.is_none());

        let mut pair = client_after_server_hello(
            client_builder(),
            HandshakeState::ClientWaitCertificateVerify,
        )?;
        assert_eq!(
            refusal_of(pair.client_conn().on_handshake_message(
                handshake_type,
                &body,
                EPOCH_HANDSHAKE
            )),
            Some(alert::UNEXPECTED_MESSAGE),
            "message type {handshake_type} after the server's Certificate"
        );
    }
    // The control: in a whole handshake the CertificateVerify is taken in that place.
    let mut pair = Pair::new(
        client_builder().with_certificates(vec![client_certificate]),
        server_builder().with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?
    .complete();
    assert!(pair.server_conn().peer_signature_scheme.is_some());
    Ok(())
}

/// RFC 8446 section 4.4.3: "If sent by a client, the signature algorithm used in the
/// signature MUST be one of those present in the supported_signature_algorithms field of the
/// "signature_algorithms" extension in the CertificateRequest message." The client picks
/// from the request's list, and has no certificate to send when nothing in it fits its key;
/// the server, whose request lists its own schemes, refuses a CertificateVerify under any
/// other scheme with illegal_parameter before looking at the signature, and checks the
/// signature of one it listed.
#[test]
fn a_client_signs_with_a_scheme_the_certificate_request_listed() -> Result<()> {
    use super::messages::{CERTIFICATE, CERTIFICATE_VERIFY, certificate, certificate_verify};
    use crate::signature_hash_algorithm::SignatureScheme;
    let client_certificate =
        Certificate::generate_self_signed(vec!["client".to_owned()], provider().crypto())?;
    let der = der_of(&client_certificate);

    // The client side: an ECDSA P-256 key answers a request that lists its scheme, and only
    // such a request.
    let mut pair = client_after_server_hello(
        client_builder().with_certificates(vec![client_certificate.clone()]),
        HandshakeState::ClientWaitCertificateOrRequest,
    )?;
    let conn = pair.client_conn();
    assert!(conn.client_credentials_for_test(&[0x0807, 0x0403], &[]));
    assert!(!conn.client_credentials_for_test(&[0x0807], &[]));
    assert!(!conn.client_credentials_for_test(&[0x0503, 0x0804], &[]));

    // A whole handshake against a server that lists one scheme: the client signs with it.
    let mut pair = Pair::new(
        client_builder().with_certificates(vec![client_certificate.clone()]),
        server_builder()
            .with_signature_schemes(vec![SignatureScheme::EcdsaWithP256AndSha256])
            .with_client_auth(ClientAuthType::RequireAnyClientCert),
    )?
    .complete();
    assert_eq!(
        pair.server_conn()
            .peer_signature_scheme
            .map(|scheme| scheme.scheme_code()),
        Some(0x0403)
    );

    // The server side: a scheme it did not list, though one TLS 1.3 signs with, is refused
    // whatever the signature; one it listed has its signature checked (a wrong one is a
    // decrypt_error).
    for (scheme, expected) in [
        (0x0503u16, alert::ILLEGAL_PARAMETER),
        (0x0807, alert::ILLEGAL_PARAMETER),
        (0x0403, alert::DECRYPT_ERROR),
    ] {
        let mut pair = server_after_its_flight(
            server_builder()
                .with_signature_schemes(vec![SignatureScheme::EcdsaWithP256AndSha256])
                .with_client_auth(ClientAuthType::RequireAnyClientCert),
            client_builder().with_certificates(vec![client_certificate.clone()]),
        )?;
        let conn = pair.server_conn();
        assert_eq!(
            refusal_of(conn.on_handshake_message(
                CERTIFICATE,
                &certificate(&[], &[der.as_slice()]),
                EPOCH_HANDSHAKE
            )),
            None
        );
        assert_eq!(
            refusal_of(conn.on_handshake_message(
                CERTIFICATE_VERIFY,
                &certificate_verify(scheme, &[0x30; 70]),
                EPOCH_HANDSHAKE
            )),
            Some(expected),
            "scheme {scheme:#06x}"
        );
        assert!(conn.peer_signature_scheme.is_none());
    }
    Ok(())
}

#[test]
fn the_certificate_can_be_ed25519_or_ecdsa() -> Result<()> {
    let provider = provider();
    for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
        let certificate = Certificate::generate_self_signed_with_alg(
            vec!["localhost".to_owned()],
            alg,
            provider.crypto(),
        )?;
        let mut pair = Pair::new(
            client_builder(),
            ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_certificates(vec![certificate]),
        )?
        .complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3));
        assert_eq!(pair.client_sends(b"signed"), vec![b"signed".to_vec()]);
    }
    Ok(())
}

/// An ECDSA P-384 certificate key (what rcgen 0.14.11's `KeyPair::generate()` returns, imported
/// by `CryptoPrivateKey::from_key_pair`) signs the handshake with `ecdsa_secp384r1_sha384` (RFC
/// 8446 section 4.2.3) in DTLS 1.3, and the ServerKeyExchange with the ECDSA / SHA-384 pair in
/// DTLS 1.2 (RFC 5246 section 7.4.1.4.1, RFC 8422 section 5.4), with each built-in provider
/// at each end; the client verifies it and data crosses.
#[test]
fn a_p384_certificate_signs_dtls_1_3_and_1_2() -> Result<()> {
    for (server_name, server_provider) in &built_in_providers() {
        for (client_name, client_provider) in &built_in_providers() {
            let what = format!("{client_name} client, {server_name} server");
            let certificate = Certificate::generate_self_signed_with_alg(
                vec!["localhost".to_owned()],
                &rcgen::PKCS_ECDSA_P384_SHA384,
                server_provider.crypto(),
            )?;
            assert!(
                certificate
                    .private_key
                    .signing_key
                    .supports(crypto::SignatureScheme::EcdsaP384Sha384),
                "{what}"
            );
            for version in [DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_2] {
                let mut pair = Pair::new(
                    hybrid_client(client_provider).with_post_quantum_key_share(false),
                    ConfigBuilder::default()
                        .with_crypto_provider(server_provider.clone())
                        .with_certificates(vec![certificate.clone()])
                        .with_protocol_versions(DtlsVersion::Dtls1_2, version),
                )?
                .complete();
                assert_eq!(pair.versions().0, Some(version), "{what}");
                assert_eq!(
                    pair.client_sends(b"P-384"),
                    vec![b"P-384".to_vec()],
                    "{what}, {version:?}"
                );
            }
        }
    }
    Ok(())
}

/// DTLS 1.2 (RFC 5246 section 7.4.1.4.1, RFC 8422 section 5.10): a server whose P-256 key signs
/// only with SHA-384 signs its ServerKeyExchange with the `(ECDSA, SHA-384)` pair, and a client
/// whose P-256 key does the same signs its CertificateVerify so; each side verifies the other
/// with the certificate's curve and the pair's hash, with every pair of built-in providers. A
/// P-384 key signing only with SHA-256 likewise.
#[test]
fn a_dtls12_ecdsa_key_may_sign_with_the_other_curves_hash() -> Result<()> {
    use crate::signature_hash_algorithm::tls12_ecdsa_test::{
        built_in_providers, certificate_signing,
    };
    use crypto::SignatureScheme as Scheme;

    for (server_name, server_provider) in &built_in_providers() {
        for (client_name, client_provider) in &built_in_providers() {
            for (alg, scheme) in [
                (&rcgen::PKCS_ECDSA_P256_SHA256, Scheme::EcdsaP256Sha384),
                (&rcgen::PKCS_ECDSA_P384_SHA384, Scheme::EcdsaP384Sha256),
            ] {
                let what = format!("{client_name} client, {server_name} server, {scheme:?}");
                let mut pair = Pair::new(
                    ConfigBuilder::default()
                        .with_crypto_provider(client_provider.clone())
                        .with_insecure_skip_verify(true)
                        .with_post_quantum_key_share(false)
                        .with_certificates(vec![certificate_signing(
                            alg,
                            vec![scheme],
                            client_provider,
                        )]),
                    ConfigBuilder::default()
                        .with_crypto_provider(server_provider.clone())
                        .with_insecure_skip_verify(true)
                        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
                        .with_client_auth(ClientAuthType::RequireAnyClientCert)
                        .with_certificates(vec![certificate_signing(
                            alg,
                            vec![scheme],
                            server_provider,
                        )]),
                )?;
                pair.run();
                assert!(
                    pair.client_complete && pair.server_complete,
                    "{what}: {:?} {:?}",
                    pair.client_error,
                    pair.server_error
                );
                assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_2), "{what}");
                assert_eq!(pair.client_sends(b"1.2"), vec![b"1.2".to_vec()], "{what}");
            }
        }
    }
    Ok(())
}

/// DTLS 1.3 is unaffected: `ecdsa_secp384r1_sha384` names the curve and the hash (RFC 8446
/// section 4.2.3), so a server whose CertificateVerify claims it while its certificate's key is
/// P-256 (signing P-256 with SHA-384, which DTLS 1.2 would allow) is refused by the client with
/// decrypt_error: the signature is checked as P-384 / SHA-384 and does not verify.
#[test]
fn a_dtls13_ecdsa_scheme_that_does_not_match_the_certificates_curve_is_refused() -> Result<()> {
    use crate::signature_hash_algorithm::tls12_ecdsa_test::{
        built_in_providers, certificate_signing,
    };
    use crypto::SignatureScheme as Scheme;

    for (name, provider) in &built_in_providers() {
        let mut pair = Pair::new(
            hybrid_client(provider).with_post_quantum_key_share(false),
            ConfigBuilder::default()
                .with_crypto_provider(provider.clone())
                .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
                .with_certificates(vec![certificate_signing(
                    &rcgen::PKCS_ECDSA_P256_SHA256,
                    vec![Scheme::EcdsaP384Sha384],
                    provider,
                )]),
        )?;
        pair.run();
        assert!(!pair.client_complete, "{name}");
        assert!(
            matches!(pair.client_error, Some(Error::ErrKeySignatureMismatch)),
            "{name}: {:?}",
            pair.client_error
        );
        assert!(pair.client.is_connection_failed(&server_addr()), "{name}");
    }
    Ok(())
}

#[test]
fn the_peer_certificate_callback_decides() -> Result<()> {
    // The WebRTC fingerprint check: the callback sees the certificate and its word is final.
    let seen = Arc::new(std::sync::Mutex::new(vec![]));
    let record = seen.clone();
    let mut pair = Pair::new(
        client_builder().with_verify_peer_certificate(Some(Arc::new(move |certificates, _| {
            record.lock().unwrap().extend_from_slice(certificates);
            Ok(())
        }))),
        server_builder(),
    )?
    .complete();
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(pair.client_sends(b"ok"), vec![b"ok".to_vec()]);

    let mut pair = Pair::new(
        client_builder().with_verify_peer_certificate(Some(Arc::new(|_, _| {
            Err(Error::PeerCertificateRejected(
                "fingerprint mismatch".to_owned(),
            ))
        }))),
        server_builder(),
    )?;
    pair.run();
    assert!(!pair.client_complete && !pair.server_complete);
    assert!(pair.client.is_connection_failed(&server_addr()));
    // bad_certificate, protected under the handshake keys, ends the server's side too.
    assert!(pair.server.is_connection_failed(&client_addr()));

    // Without the callback and without insecure_skip_verify, a self-signed certificate does
    // not chain to anything.
    let mut pair = Pair::new(
        ConfigBuilder::default()
            .with_crypto_provider(provider())
            .with_server_name("localhost".to_owned()),
        server_builder(),
    )?;
    pair.run();
    assert!(!pair.client_complete);
    assert!(pair.client.is_connection_failed(&server_addr()));
    Ok(())
}

/// What `tamper` does to the association that is about to verify its peer's Finished makes
/// the verify_data it expects differ: decrypt_error (RFC 8446 section 4.4.4).
#[test]
fn a_finished_that_does_not_verify_is_a_decrypt_error() -> Result<()> {
    // The client's view of the server's Finished.
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let flight = take(&mut pair.server);
    // The ServerHello alone first, so that the client holds the handshake secrets.
    let split = 13 + u16::from_be_bytes([flight[0][11], flight[0][12]]) as usize;
    pair.deliver_to_client(vec![BytesMut::from(&flight[0][..split])]);
    let schedule = pair.client_conn().schedule.as_mut().unwrap();
    schedule.server_handshake_traffic = Some(crypto::SecretVec::new(vec![0x5a; 32]));
    pair.deliver_to_client(vec![BytesMut::from(&flight[0][split..])]);
    assert!(!pair.client_complete);
    assert!(matches!(
        pair.client_error,
        Some(Error::ErrVerifyDataMismatch)
    ));
    assert!(pair.client.is_connection_failed(&server_addr()));
    let alerts = take(&mut pair.client);
    assert_eq!(alerts.len(), 1);
    pair.deliver_to_server(alerts);
    assert!(pair.server.is_connection_failed(&client_addr()));

    // The server's view of the client's Finished.
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let schedule = pair.server_conn().schedule.as_mut().unwrap();
    schedule.client_handshake_traffic = Some(crypto::SecretVec::new(vec![0x5a; 32]));
    pair.run();
    assert!(pair.client_complete && !pair.server_complete);
    assert!(matches!(
        pair.server_error,
        Some(Error::ErrVerifyDataMismatch)
    ));
    assert!(pair.server.is_connection_failed(&client_addr()));
    assert!(
        pair.client.is_connection_failed(&server_addr()),
        "told by the alert"
    );
    let _ = alert::DECRYPT_ERROR;
    Ok(())
}

#[test]
fn the_handshake_survives_a_small_mtu() -> Result<()> {
    let mut pair = Pair::new(
        client_builder().with_mtu(200),
        server_builder().with_mtu(200),
    )?;
    for _ in 0..32 {
        let (up, down) = pair.round();
        for datagram in up.iter().chain(down.iter()) {
            assert!(
                datagram.len() <= 200,
                "a datagram of {} bytes",
                datagram.len()
            );
        }
        if up.is_empty() && down.is_empty() {
            break;
        }
    }
    assert!(pair.client_complete && pair.server_complete);
    assert_eq!(
        pair.client_sends(b"fragmented"),
        vec![b"fragmented".to_vec()]
    );
    Ok(())
}

#[test]
fn a_handshake_nobody_answers_fails_at_its_deadline() -> Result<()> {
    let mut pair = Pair::new(
        client_builder().with_handshake_timeout(Some(Duration::from_secs(5))),
        server_builder(),
    )?;
    let _lost = take(&mut pair.client);
    let mut now = pair.now;
    let mut failed = false;
    for _ in 0..16 {
        let Some(at) = pair.client.poll_timeout(&server_addr()) else {
            break;
        };
        now = at;
        if pair.client.handle_timeout(server_addr(), now).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed && pair.client.is_connection_failed(&server_addr()));
    assert!(now.duration_since(pair.now) >= Duration::from_secs(5));
    Ok(())
}

/// A self-signed certificate over the RSA test key.
fn rsa_certificate() -> Certificate {
    let key_pair = rcgen::KeyPair::from_pem(include_str!("testdata/rsa-2048.pkcs8.pem"))
        .expect("an RSA key pair");
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate parameters")
        .self_signed(&key_pair)
        .expect("a self-signed certificate");
    Certificate {
        certificate: vec![certificate.der().to_owned()],
        private_key: crate::crypto::CryptoPrivateKey::from_key_pair(&key_pair, provider().crypto())
            .expect("the key imports"),
    }
}

/// RFC 8446 section 4.2.3: an RSA key signs the handshake with RSASSA-PSS, always in DTLS 1.3
/// and, where both ends list it and the server prefers it, in DTLS 1.2.
#[test]
fn an_rsa_certificate_signs_with_rsassa_pss() -> Result<()> {
    use crate::signature_hash_algorithm::{SignatureAlgorithm, SignatureScheme};

    let server = || {
        ConfigBuilder::default()
            .with_crypto_provider(provider())
            .with_certificates(vec![rsa_certificate()])
    };
    let mut pair = Pair::new(client_builder(), server())?.complete();
    assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3));
    assert_eq!(
        pair.client_conn()
            .peer_signature_scheme
            .map(|scheme| scheme.signature),
        Some(SignatureAlgorithm::RsaPssRsaeSha256)
    );
    assert_eq!(pair.client_sends(b"pss"), vec![b"pss".to_vec()]);

    // A client that lists only PKCS#1 v1.5 for RSA cannot be served in DTLS 1.3, which has
    // no such CertificateVerify: handshake_failure.
    let mut pair = Pair::new(
        client_builder()
            .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
            .with_signature_schemes(vec![
                SignatureScheme::Pkcs1WithSha256,
                SignatureScheme::EcdsaWithP256AndSha256,
            ]),
        server().with_cookie_exchange(false),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let answer = take(&mut pair.server);
    assert_eq!(plaintext_alerts(&answer), [(2, alert::HANDSHAKE_FAILURE)]);
    pair.deliver_to_client(answer);
    assert!(!pair.client_complete && !pair.server_complete);
    assert!(pair.client.is_connection_failed(&server_addr()));

    // DTLS 1.2, ECDHE_RSA: the ServerKeyExchange is signed with the pair the server prefers
    // among those the client lists.
    let suite = CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256;
    for (schemes, expected) in [
        (
            vec![
                SignatureScheme::PssWithSha256,
                SignatureScheme::Pkcs1WithSha256,
            ],
            SignatureAlgorithm::RsaPssRsaeSha256,
        ),
        (
            vec![
                SignatureScheme::Pkcs1WithSha256,
                SignatureScheme::PssWithSha256,
            ],
            SignatureAlgorithm::Rsa,
        ),
    ] {
        let mut pair = Pair::new(
            client_builder().with_cipher_suites(vec![suite]),
            server()
                .with_cipher_suites(vec![suite])
                .with_signature_schemes(schemes),
        )?
        .complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_2));
        let scheme = pair
            .server
            .connection_mut(&client_addr())
            .unwrap()
            .state
            .local_signature_scheme;
        assert_eq!(scheme.map(|scheme| scheme.signature), Some(expected));
        assert_eq!(pair.client_sends(b"rsa"), vec![b"rsa".to_vec()]);
    }
    Ok(())
}

/// RFC 8446 section 4.4.2.2: of its certificates a server sends one whose chain is signed
/// with algorithms the client lists, when it has one, and otherwise one the client can at
/// least verify the handshake signature of.
#[test]
fn the_server_sends_a_chain_signed_with_algorithms_the_client_lists() -> Result<()> {
    use crate::signature_hash_algorithm::SignatureScheme;

    let provider = provider();
    // A P-256 leaf issued by an Ed25519 authority, and a self-signed P-256 certificate.
    let authority_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let authority = rcgen::Issuer::new(
        rcgen::CertificateParams::new(vec!["authority".to_owned()]).unwrap(),
        authority_key,
    );
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &authority)
        .unwrap();
    let issued = Certificate {
        certificate: vec![leaf.der().to_owned()],
        private_key: crate::crypto::CryptoPrivateKey::from_key_pair(&leaf_key, provider.crypto())?,
    };
    let self_signed =
        Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())?;
    let issued_der = issued.certificate[0].as_ref().to_vec();
    let self_signed_der = self_signed.certificate[0].as_ref().to_vec();
    let server = |certificates: Vec<Certificate>| {
        ConfigBuilder::default()
            .with_crypto_provider(provider.clone())
            .with_certificates(certificates)
    };
    let ecdsa_only =
        || client_builder().with_signature_schemes(vec![SignatureScheme::EcdsaWithP256AndSha256]);
    let sent = |pair: &Pair| {
        pair.client
            .get_connection_state(server_addr())
            .unwrap()
            .peer_certificates
            .clone()
    };

    // The client does not list Ed25519: the certificate issued under it is passed over for
    // the one signed with ECDSA, although it comes first.
    let pair = Pair::new(ecdsa_only(), server(vec![issued.clone(), self_signed]))?.complete();
    assert_eq!(sent(&pair), vec![self_signed_der]);
    // A client that lists Ed25519 too gets the first.
    let pair = Pair::new(client_builder(), server(vec![issued.clone()]))?.complete();
    assert_eq!(sent(&pair), vec![issued_der.clone()]);
    // With nothing better to offer the server sends what it has, and the client decides.
    let pair = Pair::new(ecdsa_only(), server(vec![issued]))?.complete();
    assert_eq!(sent(&pair), vec![issued_der]);
    Ok(())
}

/// The built-in providers, which both have ML-KEM (aws-lc-rs through AWS-LC, ring through
/// RustCrypto's `ml-kem`).
#[allow(clippy::vec_init_then_push)]
fn built_in_providers() -> Vec<(&'static str, Arc<dyn RTCCryptoProvider>)> {
    let mut providers: Vec<(&'static str, Arc<dyn RTCCryptoProvider>)> = Vec::new();
    #[cfg(feature = "crypto-ring")]
    providers.push(("ring", Arc::new(crypto::providers::RingProvider::new())));
    #[cfg(feature = "crypto-aws-lc-rs")]
    providers.push((
        "aws-lc-rs",
        Arc::new(crypto::providers::AwsLcRsProvider::new()),
    ));
    providers
}

fn hybrid_client(provider: &Arc<dyn RTCCryptoProvider>) -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
}

fn hybrid_server(provider: &Arc<dyn RTCCryptoProvider>) -> ConfigBuilder {
    ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_insecure_skip_verify(true)
        .with_certificates(vec![
            Certificate::generate_self_signed(vec!["localhost".to_owned()], provider.crypto())
                .expect("a certificate"),
        ])
}

/// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, 0x11EC) with each built-in provider (both have
/// ML-KEM: aws-lc-rs through AWS-LC, ring through RustCrypto's `ml-kem`): it is offered first
/// and negotiated, its 1216-byte share makes the ClientHello two fragments, and a peer without
/// it still gets a handshake.
#[test]
fn the_hybrid_post_quantum_group_is_negotiated_where_the_provider_has_it() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;

    let providers = built_in_providers();
    assert!(!providers.is_empty());
    for (name, provider) in &providers {
        let config = hybrid_client(provider).build(true, None)?;
        assert_eq!(
            config.local_tls13_groups[0],
            NamedCurve::X25519MlKem768,
            "{name}"
        );
        // SecP384r1MLKEM1024 is listed second (without a key share: its own test below).
        assert_eq!(
            config.local_tls13_groups[1],
            NamedCurve::SecP384r1MlKem1024,
            "{name}"
        );
        assert_eq!(config.local_tls13_groups.len(), 5, "{name}");
        // Not curves of DTLS 1.2.
        for hybrid in [NamedCurve::X25519MlKem768, NamedCurve::SecP384r1MlKem1024] {
            assert!(!config.local_named_curves.contains(&hybrid));
        }
        let off = hybrid_client(provider)
            .with_post_quantum_key_share(false)
            .build(true, None)?;
        assert!(!off.local_tls13_groups.contains(&NamedCurve::X25519MlKem768));
        assert!(
            !off.local_tls13_groups
                .contains(&NamedCurve::SecP384r1MlKem1024)
        );

        for cookie_exchange in [true, false] {
            let mut pair = Pair::new(
                hybrid_client(provider),
                hybrid_server(provider).with_cookie_exchange(cookie_exchange),
            )?;
            let client_hello = take(&mut pair.client);
            // Two fragments of one ClientHello (message_seq 0), each within the MTU.
            assert_eq!(client_hello.len(), 2, "{name}, cookies: {cookie_exchange}");
            for datagram in &client_hello {
                assert!(datagram.len() <= 1200);
                assert_eq!((datagram[13], &datagram[17..19]), (1, &[0u8, 0][..]));
            }
            assert!(client_hello[0].len() + client_hello[1].len() > 1216 + 65);
            pair.deliver_to_server(client_hello);
            let mut pair = pair.complete();
            assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3), "{name}");
            // The ServerHello's key share was the hybrid's: an ML-KEM ciphertext and an X25519
            // key. The secret both ends derived from it carries data.
            assert_eq!(pair.client_sends(b"hybrid"), vec![b"hybrid".to_vec()]);
            assert_eq!(pair.server_sends(b"back"), vec![b"back".to_vec()]);
        }

        // A server that does not have the group takes the client's other share (P-256), with
        // no HelloRetryRequest for it.
        let mut pair = Pair::new(
            hybrid_client(provider),
            hybrid_server(provider)
                .with_cookie_exchange(false)
                .with_post_quantum_key_share(false),
        )?;
        let client_hello = take(&mut pair.client);
        pair.deliver_to_server(client_hello);
        let flight = take(&mut pair.server);
        assert_ne!(
            &flight[0][27..59],
            &super::messages::HELLO_RETRY_REQUEST_RANDOM
        );
        pair.deliver_to_client(flight);
        let mut pair = pair.complete();
        assert_eq!(pair.client_sends(b"p256"), vec![b"p256".to_vec()]);

        // A client that has only curves and a server that prefers the hybrid.
        let mut pair = Pair::new(
            hybrid_client(provider).with_post_quantum_key_share(false),
            hybrid_server(provider),
        )?
        .complete();
        assert_eq!(pair.client_sends(b"curve"), vec![b"curve".to_vec()]);

        // DTLS 1.2 with the same ClientHello: the group is not one of its curves.
        let mut pair = Pair::new(
            hybrid_client(provider),
            hybrid_server(provider)
                .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2),
        )?
        .complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_2), "{name}");
        assert_eq!(pair.client_sends(b"1.2"), vec![b"1.2".to_vec()]);
    }
    Ok(())
}

/// The key exchange group each end reports (`State::key_exchange_group`), client then server.
fn key_exchange_groups(
    pair: &Pair,
) -> (
    Option<crate::curve::named_curve::NamedCurve>,
    Option<crate::curve::named_curve::NamedCurve>,
) {
    (
        pair.client
            .get_connection_state(server_addr())
            .and_then(|state| state.key_exchange_group()),
        pair.server
            .get_connection_state(client_addr())
            .and_then(|state| state.key_exchange_group()),
    )
}

/// `State::key_exchange_group`, what webrtc-provisional-stats reports as
/// `RTCTransportStats.tlsGroup` ("Descriptive name of the group used for the encryption", the
/// IANA TLS Supported Groups description): in DTLS 1.3 the group of the ServerHello's
/// key_share (RFC 8446 section 4.2.8), in DTLS 1.2 the curve of the ServerKeyExchange (RFC 8422
/// section 5.4), the same at both ends, with each built-in provider. The hybrid where both
/// ends have it; with the post-quantum share off the classical group the server took instead
/// (P-256, the first of the default curves); none before the handshake.
#[test]
fn the_key_exchange_group_is_the_one_the_handshake_used() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;

    for (name, provider) in &built_in_providers() {
        let pair = Pair::new(
            hybrid_client(provider),
            hybrid_server(provider).with_cookie_exchange(false),
        )?;
        assert_eq!(key_exchange_groups(&pair), (None, None), "{name}");
        let pair = pair.complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3), "{name}");
        let hybrid = Some(NamedCurve::X25519MlKem768);
        assert_eq!(key_exchange_groups(&pair), (hybrid, hybrid), "{name}");
        assert_eq!(
            NamedCurve::X25519MlKem768.iana_name(),
            Some("X25519MLKEM768")
        );

        // The post-quantum share off at either end: a classical group, by name.
        for (client_pq, server_pq) in [(false, true), (true, false)] {
            let pair = Pair::new(
                hybrid_client(provider).with_post_quantum_key_share(client_pq),
                hybrid_server(provider)
                    .with_cookie_exchange(false)
                    .with_post_quantum_key_share(server_pq),
            )?
            .complete();
            let what = format!("{name}, client pq {client_pq}, server pq {server_pq}");
            assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3), "{what}");
            let p256 = Some(NamedCurve::P256);
            assert_eq!(key_exchange_groups(&pair), (p256, p256), "{what}");
            assert_eq!(NamedCurve::P256.iana_name(), Some("secp256r1"));
        }

        // DTLS 1.2: the ECDHE curve.
        let pair = Pair::new(
            hybrid_client(provider),
            hybrid_server(provider)
                .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2),
        )?
        .complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_2), "{name}");
        let p256 = Some(NamedCurve::P256);
        assert_eq!(key_exchange_groups(&pair), (p256, p256), "{name}: DTLS 1.2");
    }
    assert_eq!(NamedCurve::X25519.iana_name(), Some("x25519"));
    assert_eq!(NamedCurve::P384.iana_name(), Some("secp384r1"));
    assert_eq!(NamedCurve::Unsupported.iana_name(), None);
    Ok(())
}

/// What one DTLS 1.3 handshake did: the client's first flight, whether the server answered it
/// with a HelloRetryRequest (the cookie exchange is off, so only a missing key share draws
/// one), and the key exchange group each end reports.
struct Negotiated {
    client_hello: Vec<BytesMut>,
    retry: bool,
    groups: (
        Option<crate::curve::named_curve::NamedCurve>,
        Option<crate::curve::named_curve::NamedCurve>,
    ),
}

fn negotiate13(client: HandshakeConfig, server: HandshakeConfig) -> Result<Negotiated> {
    assert!(!server.cookie_exchange);
    let mut pair = Pair::with(Arc::new(client), Arc::new(server))?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello.clone());
    let flight = take(&mut pair.server);
    let retry = flight[0][27..59] == super::messages::HELLO_RETRY_REQUEST_RANDOM;
    pair.deliver_to_client(flight);
    let mut pair = pair.complete();
    assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3));
    assert_eq!(pair.client_sends(b"up"), vec![b"up".to_vec()]);
    assert_eq!(pair.server_sends(b"down"), vec![b"down".to_vec()]);
    Ok(Negotiated {
        client_hello,
        retry,
        groups: key_exchange_groups(&pair),
    })
}

/// The ClientHello's body length, from the handshake header of its first fragment (13 bytes of
/// record header, then msg_type and a 24-bit length).
fn client_hello_length(first_fragment: &[u8]) -> usize {
    assert_eq!(first_fragment[13], 1, "a ClientHello");
    usize::from(first_fragment[14]) << 16
        | usize::from(first_fragment[15]) << 8
        | usize::from(first_fragment[16])
}

/// SecP384r1MLKEM1024 (RFC 10024, 0x11ED) in DTLS 1.3, with each built-in provider. By default
/// it is listed second, after X25519MLKEM768, without a key share (the shares are
/// X25519MLKEM768's and secp256r1's), so two default ends negotiate X25519MLKEM768 from a
/// two-fragment ClientHello with no HelloRetryRequest. `with_prefer_post_quantum_1024` puts it
/// first with its share and keeps X25519MLKEM768's second; the server takes the first of the
/// client's groups that it has and has a share for (`hello.rs` `negotiate`), so:
///
/// | client  | server  | group              | HelloRetryRequest |
/// |---------|---------|--------------------|-------------------|
/// | default | default | X25519MLKEM768     | no                |
/// | prefer  | prefer  | SecP384r1MLKEM1024 | no                |
/// | prefer  | default | SecP384r1MLKEM1024 | no (a default server has the group) |
/// | default | prefer  | X25519MLKEM768     | no (the client's order decides) |
/// | prefer  | X25519MLKEM768 and curves | X25519MLKEM768 | no (the second share) |
/// | prefer  | curves only | secp256r1      | yes                |
/// | default | SecP384r1MLKEM1024 and secp384r1 | SecP384r1MLKEM1024 | yes (listed without a share, RFC 8446 4.2.8) |
///
/// The ClientHello that prefers the group is 1600 bytes longer (SecP384r1MLKEM1024's 4 + 1665
/// bytes of key share entry in place of secp256r1's 4 + 65; supported_groups is the same
/// length) and three fragments at the default MTU of 1200, where the default's is two.
#[test]
fn secp384r1mlkem1024_is_listed_by_default_and_negotiated_when_preferred() -> Result<()> {
    use crate::curve::named_curve::NamedCurve::{self, *};

    for (name, provider) in &built_in_providers() {
        let client = |prefer: bool| {
            hybrid_client(provider)
                .with_prefer_post_quantum_1024(prefer)
                .build(true, None)
        };
        let server = |prefer: bool| {
            hybrid_server(provider)
                .with_cookie_exchange(false)
                .with_prefer_post_quantum_1024(prefer)
                .build(false, None)
        };

        let default = client(false)?;
        assert_eq!(
            default.local_tls13_groups,
            vec![X25519MlKem768, SecP384r1MlKem1024, P256, X25519, P384],
            "{name}"
        );
        assert_eq!(
            default.local_tls13_key_share_groups,
            vec![X25519MlKem768, P256],
            "{name}"
        );
        let prefer = client(true)?;
        assert_eq!(
            prefer.local_tls13_groups,
            vec![SecP384r1MlKem1024, X25519MlKem768, P256, X25519, P384],
            "{name}"
        );
        assert_eq!(
            prefer.local_tls13_key_share_groups,
            vec![SecP384r1MlKem1024, X25519MlKem768],
            "{name}"
        );
        // Without the post-quantum groups the setting does nothing.
        let off = hybrid_client(provider)
            .with_post_quantum_key_share(false)
            .with_prefer_post_quantum_1024(true)
            .build(true, None)?;
        assert_eq!(off.local_tls13_groups, vec![P256, X25519, P384], "{name}");
        assert_eq!(
            off.local_tls13_key_share_groups,
            vec![P256, X25519],
            "{name}"
        );

        let mut curves_only = server(false)?;
        curves_only.local_tls13_groups = vec![P256, X25519, P384];
        let mut with_768 = server(false)?;
        with_768.local_tls13_groups = vec![X25519MlKem768, P256, X25519, P384];
        let mut with_1024 = server(false)?;
        with_1024.local_tls13_groups = vec![SecP384r1MlKem1024, P384];
        let s1024 = Some(SecP384r1MlKem1024);
        let s768 = Some(X25519MlKem768);
        let p256 = Some(P256);
        let cases: Vec<(
            &str,
            HandshakeConfig,
            HandshakeConfig,
            Option<NamedCurve>,
            bool,
        )> = vec![
            (
                "default / default",
                client(false)?,
                server(false)?,
                s768,
                false,
            ),
            (
                "prefer / prefer",
                client(true)?,
                server(true)?,
                s1024,
                false,
            ),
            (
                "prefer / default",
                client(true)?,
                server(false)?,
                s1024,
                false,
            ),
            (
                "default / prefer",
                client(false)?,
                server(true)?,
                s768,
                false,
            ),
            (
                "prefer / X25519MLKEM768 and curves",
                client(true)?,
                with_768,
                s768,
                false,
            ),
            (
                "prefer / curves only",
                client(true)?,
                curves_only,
                p256,
                true,
            ),
            (
                "default / SecP384r1MLKEM1024 and secp384r1",
                client(false)?,
                with_1024,
                s1024,
                true,
            ),
        ];
        let mut lengths = vec![];
        for (what, client, server, group, retry) in cases {
            let negotiated = negotiate13(client, server)?;
            assert_eq!(negotiated.groups, (group, group), "{name}: {what}");
            assert_eq!(negotiated.retry, retry, "{name}: {what}: HelloRetryRequest");
            for datagram in &negotiated.client_hello {
                assert!(datagram.len() <= 1200, "{name}: {what}");
            }
            lengths.push((
                what,
                negotiated.client_hello.len(),
                client_hello_length(&negotiated.client_hello[0]),
                negotiated
                    .client_hello
                    .iter()
                    .map(|datagram| datagram.len())
                    .sum::<usize>(),
            ));
        }
        // The ClientHello sizes: (case, datagrams, body bytes, bytes on the wire).
        println!("{name}: ClientHello (case, datagrams, body, wire): {lengths:?}");
        let default_hello = lengths[0];
        let prefer_hello = lengths[1];
        assert_eq!(
            default_hello.1, 2,
            "{name}: the default ClientHello is two fragments"
        );
        assert_eq!(
            prefer_hello.1, 3,
            "{name}: preferring 1024, three fragments"
        );
        assert_eq!(
            prefer_hello.2 - default_hello.2,
            (4 + 1665) - (4 + 65),
            "{name}: the SecP384r1MLKEM1024 share in place of secp256r1's"
        );
        // On the wire: the same difference, and each further datagram's 13-byte record
        // header and 12-byte handshake fragment header. Measured (ring, CI): default body 1422,
        // wire 1472, two datagrams; preferring body 3022, wire 3097, three.
        assert_eq!(
            prefer_hello.3 - default_hello.3,
            (prefer_hello.2 - default_hello.2) + (prefer_hello.1 - default_hello.1) * (13 + 12),
            "{name}: on the wire"
        );
    }
    assert_eq!(
        NamedCurve::SecP384r1MlKem1024.iana_name(),
        Some("SecP384r1MLKEM1024")
    );
    assert_eq!(NamedCurve::from(0x11ed), NamedCurve::SecP384r1MlKem1024);
    Ok(())
}

/// SecP384r1MLKEM1024 across the providers (ring: RustCrypto's ML-KEM-1024 and ring's P-384;
/// aws-lc-rs: AWS-LC's), both preferring it: a ring client against an aws-lc-rs server and the
/// other way round negotiate it with no HelloRetryRequest, and the secret both derived carries
/// data both ways.
#[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn secp384r1mlkem1024_is_negotiated_across_the_providers() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;
    let ring: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::RingProvider::new());
    let aws: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::AwsLcRsProvider::new());
    for (name, client, server) in [
        ("ring client, aws-lc-rs server", &ring, &aws),
        ("aws-lc-rs client, ring server", &aws, &ring),
    ] {
        let negotiated = negotiate13(
            hybrid_client(client)
                .with_prefer_post_quantum_1024(true)
                .build(true, None)?,
            hybrid_server(server)
                .with_cookie_exchange(false)
                .with_prefer_post_quantum_1024(true)
                .build(false, None)?,
        )?;
        let group = Some(NamedCurve::SecP384r1MlKem1024);
        assert_eq!(negotiated.groups, (group, group), "{name}");
        assert!(!negotiated.retry, "{name}");
        assert_eq!(negotiated.client_hello.len(), 3, "{name}");
    }
    Ok(())
}

/// The hybrid across the providers: a ring client (its ML-KEM-768 is RustCrypto's `ml-kem`)
/// against an aws-lc-rs server (AWS-LC's) and the other way round negotiate X25519MLKEM768
/// in DTLS 1.3 from the two-fragment ClientHello, with no HelloRetryRequest, and the secret
/// both derived carries data both ways.
#[cfg(all(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn the_hybrid_group_is_negotiated_across_the_providers() -> Result<()> {
    let ring: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::RingProvider::new());
    let aws: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::AwsLcRsProvider::new());
    for (name, client, server) in [
        ("ring client, aws-lc-rs server", &ring, &aws),
        ("aws-lc-rs client, ring server", &aws, &ring),
    ] {
        let mut pair = Pair::new(
            hybrid_client(client),
            hybrid_server(server).with_cookie_exchange(false),
        )?;
        let client_hello = take(&mut pair.client);
        assert_eq!(client_hello.len(), 2, "{name}");
        pair.deliver_to_server(client_hello);
        let flight = take(&mut pair.server);
        assert_ne!(
            &flight[0][27..59],
            &super::messages::HELLO_RETRY_REQUEST_RANDOM,
            "{name}: the server took the hybrid share"
        );
        pair.deliver_to_client(flight);
        let mut pair = pair.complete();
        assert_eq!(pair.versions().0, Some(DtlsVersion::Dtls1_3), "{name}");
        assert_eq!(
            pair.client_sends(b"hybrid"),
            vec![b"hybrid".to_vec()],
            "{name}"
        );
        assert_eq!(pair.server_sends(b"back"), vec![b"back".to_vec()], "{name}");
    }
    Ok(())
}

/// A provider without ML-KEM (one that answers `supports` with no for the hybrid; both
/// built-ins have it now, so a wrapper stands in) is not offered the group, whatever the
/// setting.
#[test]
fn the_hybrid_group_is_not_offered_without_a_provider_for_it() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;

    let without: Arc<dyn RTCCryptoProvider> = Arc::new(PassThrough {
        inner: provider(),
        header_mask: true,
        respond: true,
        hybrid: false,
        failing_completion: Default::default(),
    });
    let config = ConfigBuilder::default()
        .with_crypto_provider(without)
        .with_insecure_skip_verify(true)
        .with_post_quantum_key_share(true)
        .build(true, None)?;
    assert!(
        !config
            .local_tls13_groups
            .contains(&NamedCurve::X25519MlKem768)
    );
    assert_eq!(config.local_tls13_groups, config.local_named_curves);
    Ok(())
}

/// A provider that wraps another and passes `supports` and the older operations through,
/// but leaves the operations only DTLS 1.3 uses at the trait's defaults unless told to
/// forward them: what an application's wrapper written before DTLS 1.3 looks like.
pub(crate) struct PassThrough {
    pub(crate) inner: Arc<dyn RTCCryptoProvider>,
    pub(crate) header_mask: bool,
    pub(crate) respond: bool,
    /// Whether `supports` says yes for the hybrids, X25519MLKEM768 and SecP384r1MLKEM1024 (a
    /// provider without ML-KEM says no).
    pub(crate) hybrid: bool,
    /// Once set, a hybrid exchange started from then on fails to complete with a provider
    /// error, as an ML-KEM decapsulation that failed for another reason than the ciphertext's
    /// length would (RFC 10024 section 4.2). Set after the configuration is built, whose
    /// check of the hybrids must succeed.
    pub(crate) failing_completion: std::sync::atomic::AtomicBool,
}

/// A key exchange whose completion fails with a provider error (`PassThrough::failing_completion`).
struct FailingCompletion(Box<dyn crypto::ActiveKeyExchange>);

impl crypto::ActiveKeyExchange for FailingCompletion {
    fn algorithm(&self) -> crypto::KeyExchangeAlgorithm {
        self.0.algorithm()
    }
    fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }
    fn complete(
        self: Box<Self>,
        _peer_public_key: &[u8],
    ) -> std::result::Result<crypto::SecretVec, crypto::CryptoError> {
        Err(crypto::CryptoError::Provider(
            "ML-KEM decapsulation failed (test)".into(),
        ))
    }
}

impl RTCCryptoProvider for PassThrough {
    fn name(&self) -> &'static str {
        "pass-through"
    }
    fn crypto(&self) -> &dyn crypto::RTCCrypto {
        self
    }
    fn random(&self) -> &dyn crypto::RTCRandom {
        self.inner.random()
    }
}

impl crypto::RTCCrypto for PassThrough {
    fn supports(&self, algorithm: crypto::CryptoAlgorithm) -> bool {
        if !self.hybrid
            && matches!(
                algorithm,
                crypto::CryptoAlgorithm::KeyExchange(
                    crypto::KeyExchangeAlgorithm::X25519MlKem768
                        | crypto::KeyExchangeAlgorithm::SecP384r1MlKem1024,
                )
            )
        {
            return false;
        }
        self.inner.crypto().supports(algorithm)
    }
    fn hash(
        &self,
        algorithm: crypto::HashAlgorithm,
        data: &[u8],
    ) -> std::result::Result<Vec<u8>, crypto::CryptoError> {
        self.inner.crypto().hash(algorithm, data)
    }
    fn block_encrypt(
        &self,
        algorithm: crypto::BlockCipherAlgorithm,
        key: &[u8],
        block: &mut [u8],
    ) -> std::result::Result<(), crypto::CryptoError> {
        self.inner.crypto().block_encrypt(algorithm, key, block)
    }
    fn new_hmac(
        &self,
        algorithm: crypto::HmacAlgorithm,
        key: &[u8],
    ) -> std::result::Result<Box<dyn crypto::Mac>, crypto::CryptoError> {
        self.inner.crypto().new_hmac(algorithm, key)
    }
    fn new_stream_cipher(
        &self,
        algorithm: crypto::StreamCipherAlgorithm,
        key: &[u8],
    ) -> std::result::Result<Box<dyn crypto::StreamCipher>, crypto::CryptoError> {
        self.inner.crypto().new_stream_cipher(algorithm, key)
    }
    fn new_aead(
        &self,
        algorithm: crypto::AeadAlgorithm,
        key: &[u8],
    ) -> std::result::Result<Box<dyn crypto::AeadCipher>, crypto::CryptoError> {
        self.inner.crypto().new_aead(algorithm, key)
    }
    fn new_header_mask(
        &self,
        algorithm: crypto::HeaderMaskAlgorithm,
        key: &[u8],
    ) -> std::result::Result<Box<dyn crypto::HeaderMask>, crypto::CryptoError> {
        if !self.header_mask {
            return Err(crypto::CryptoError::UnsupportedAlgorithm(
                crypto::CryptoAlgorithm::HeaderMask(algorithm),
            ));
        }
        self.inner.crypto().new_header_mask(algorithm, key)
    }
    fn new_cbc(
        &self,
        algorithm: crypto::CbcAlgorithm,
        key: &[u8],
    ) -> std::result::Result<Box<dyn crypto::CbcCipher>, crypto::CryptoError> {
        self.inner.crypto().new_cbc(algorithm, key)
    }
    fn start_key_exchange(
        &self,
        algorithm: crypto::KeyExchangeAlgorithm,
    ) -> std::result::Result<Box<dyn crypto::ActiveKeyExchange>, crypto::CryptoError> {
        let exchange = self.inner.crypto().start_key_exchange(algorithm)?;
        if self
            .failing_completion
            .load(std::sync::atomic::Ordering::SeqCst)
            && matches!(
                algorithm,
                crypto::KeyExchangeAlgorithm::X25519MlKem768
                    | crypto::KeyExchangeAlgorithm::SecP384r1MlKem1024
            )
        {
            return Ok(Box::new(FailingCompletion(exchange)));
        }
        Ok(exchange)
    }
    fn key_exchange_respond(
        &self,
        algorithm: crypto::KeyExchangeAlgorithm,
        peer_share: &[u8],
    ) -> std::result::Result<(Vec<u8>, crypto::SecretVec), crypto::CryptoError> {
        if self.respond {
            return self
                .inner
                .crypto()
                .key_exchange_respond(algorithm, peer_share);
        }
        // The trait's default: a key pair and an agreement.
        let exchange = self.start_key_exchange(algorithm)?;
        let share = exchange.public_key().to_vec();
        Ok((share, exchange.complete(peer_share)?))
    }
    fn generate_signing_key(
        &self,
        scheme: crypto::SignatureScheme,
    ) -> std::result::Result<Arc<dyn crypto::SigningKey>, crypto::CryptoError> {
        self.inner.crypto().generate_signing_key(scheme)
    }
    fn import_signing_key(
        &self,
        scheme: crypto::SignatureScheme,
        pkcs8_der: &[u8],
    ) -> std::result::Result<Arc<dyn crypto::SigningKey>, crypto::CryptoError> {
        self.inner.crypto().import_signing_key(scheme, pkcs8_der)
    }
    fn verify_signature(
        &self,
        scheme: crypto::SignatureScheme,
        public_key: crypto::PublicKey<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), crypto::CryptoError> {
        self.inner
            .crypto()
            .verify_signature(scheme, public_key, message, signature)
    }
}

/// A provider that says it has a TLS 1.3 suite's algorithms but cannot make its
/// record-number mask is not offered DTLS 1.3, and connects with DTLS 1.2, rather than
/// negotiating DTLS 1.3 and failing every record (the train's
/// `isolates_crypto_providers_across_simultaneous_peer_connections` did that).
#[test]
fn a_provider_without_record_number_masks_falls_back_to_dtls_1_2() -> Result<()> {
    for header_mask in [false, true] {
        let wrapped: Arc<dyn RTCCryptoProvider> = Arc::new(PassThrough {
            inner: provider(),
            header_mask,
            respond: true,
            hybrid: true,
            failing_completion: Default::default(),
        });
        let client = client_builder().with_crypto_provider(wrapped);
        assert_eq!(
            client
                .clone()
                .build(true, None)?
                .local_tls13_cipher_suites
                .is_empty(),
            !header_mask
        );
        let pair = Pair::new(client, server_builder())?.complete();
        let expected = if header_mask {
            DtlsVersion::Dtls1_3
        } else {
            DtlsVersion::Dtls1_2
        };
        assert_eq!(pair.versions(), (Some(expected), Some(expected)));
    }
    Ok(())
}

/// Likewise a provider that says it has X25519MLKEM768 and SecP384r1MLKEM1024 but answers a
/// share with the Diffie-Hellman default of `key_exchange_respond` is offered neither.
#[test]
fn a_provider_that_cannot_answer_a_hybrid_share_is_not_offered_the_group() -> Result<()> {
    use crate::curve::named_curve::NamedCurve;
    for respond in [false, true] {
        let wrapped: Arc<dyn RTCCryptoProvider> = Arc::new(PassThrough {
            inner: provider(),
            header_mask: true,
            respond,
            hybrid: true,
            failing_completion: Default::default(),
        });
        let config = ConfigBuilder::default()
            .with_crypto_provider(wrapped)
            .with_insecure_skip_verify(true)
            .build(true, None)?;
        for hybrid in [NamedCurve::X25519MlKem768, NamedCurve::SecP384r1MlKem1024] {
            assert_eq!(
                config.local_tls13_groups.contains(&hybrid),
                respond,
                "{hybrid:?}"
            );
        }
    }
    Ok(())
}

/// RFC 5764 section 4.1.1: the server chooses the profile, one the client offered. By default
/// it takes the first of its own that the client offered (BoringSSL's rule,
/// `ssl/extensions.cc::ext_srtp_parse_clienthello`); with
/// `ConfigBuilder::with_srtp_server_preference(false)` the first of the client's it supports.
/// The client offers libwebrtc's order (AES_CM_128_HMAC_SHA1_80 first, then the AES-GCM
/// profiles), the server the engine's (AES-GCM first): the default answers AEAD_AES_256_GCM,
/// the client's order AES_CM_128_HMAC_SHA1_80. DTLS 1.2 and DTLS 1.3; both ends agree.
#[test]
fn a_server_answers_use_srtp_with_its_own_most_preferred_profile() -> Result<()> {
    let libwebrtc_order = vec![
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
    ];
    let engine_order = vec![
        SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
    ];
    for version in [DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_3] {
        for (server_preference, expected) in [
            (None, SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm),
            (Some(true), SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm),
            (
                Some(false),
                SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
            ),
        ] {
            let what = format!("{version:?}, server preference {server_preference:?}");
            let mut server = server_builder()
                .with_protocol_versions(version, version)
                .with_srtp_protection_profiles(engine_order.clone());
            if let Some(server_preference) = server_preference {
                server = server.with_srtp_server_preference(server_preference);
            }
            let pair = Pair::new(
                client_builder()
                    .with_protocol_versions(version, version)
                    .with_srtp_protection_profiles(libwebrtc_order.clone()),
                server,
            )?
            .complete();
            assert_eq!(pair.versions(), (Some(version), Some(version)), "{what}");
            let client = pair.client.get_connection_state(server_addr()).unwrap();
            let server = pair.server.get_connection_state(client_addr()).unwrap();
            assert_eq!(client.srtp_protection_profile(), expected, "{what}: client");
            assert_eq!(server.srtp_protection_profile(), expected, "{what}: server");
        }
    }
    Ok(())
}

/// `ConfigBuilder::with_require_post_quantum_key_exchange`: a handshake that would not
/// negotiate a hybrid post-quantum group fails instead of falling back. Off (the default,
/// above: `secp384r1mlkem1024_is_listed_by_default_and_negotiated_when_preferred` and its
/// "prefer / curves only" case) a classical-only server gets secp256r1. On, the groups are the
/// hybrids alone with a share for each and DTLS 1.3 the only version: two ends with it on
/// negotiate X25519MLKEM768 (SecP384r1MLKEM1024 when preferred), one end with it on and a
/// default peer too (a default peer has the hybrids), a server with it on answers a client
/// without the hybrids with insufficient_security (RFC 8446 section 6.2), a client with it on
/// is refused by a classical-only server (handshake_failure, no group in common) and by a DTLS
/// 1.2-only server (protocol_version), and a configuration that cannot offer the hybrids does
/// not build.
#[test]
fn a_required_post_quantum_key_exchange_is_negotiated_or_the_handshake_fails() -> Result<()> {
    use crate::curve::named_curve::NamedCurve::*;

    for (name, provider) in &built_in_providers() {
        let required = hybrid_client(provider)
            .with_require_post_quantum_key_exchange(true)
            .build(true, None)?;
        assert_eq!(
            required.local_tls13_groups,
            vec![X25519MlKem768, SecP384r1MlKem1024],
            "{name}: the hybrids alone"
        );
        assert_eq!(
            required.local_tls13_key_share_groups,
            vec![X25519MlKem768, SecP384r1MlKem1024],
            "{name}: a share for each"
        );
        assert_eq!(required.min_version, DtlsVersion::Dtls1_3, "{name}");
        assert!(required.require_post_quantum_key_exchange);
        let preferred = hybrid_client(provider)
            .with_require_post_quantum_key_exchange(true)
            .with_prefer_post_quantum_1024(true)
            .build(true, None)?;
        assert_eq!(
            preferred.local_tls13_key_share_groups,
            vec![SecP384r1MlKem1024, X25519MlKem768],
            "{name}"
        );
        // psk_ke would be a handshake with no key exchange at all: not with the setting.
        let no_psk_ke = hybrid_client(provider)
            .with_require_post_quantum_key_exchange(true)
            .with_psk_without_key_exchange(true)
            .build(true, None)?;
        assert!(!no_psk_ke.psk_without_key_exchange, "{name}");

        // What cannot be met does not build.
        assert!(
            hybrid_client(provider)
                .with_require_post_quantum_key_exchange(true)
                .with_post_quantum_key_share(false)
                .build(true, None)
                .is_err(),
            "{name}: without the hybrids"
        );
        assert!(
            hybrid_client(provider)
                .with_require_post_quantum_key_exchange(true)
                .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
                .build(true, None)
                .is_err(),
            "{name}: without DTLS 1.3"
        );
        assert!(
            hybrid_server(provider)
                .with_require_post_quantum_key_exchange(true)
                .with_post_quantum_key_share(false)
                .build(false, None)
                .is_err(),
            "{name}: a server without the hybrids"
        );

        // Negotiated: both required, one required, preferred and required.
        let client = |require: bool, prefer: bool| {
            hybrid_client(provider)
                .with_require_post_quantum_key_exchange(require)
                .with_prefer_post_quantum_1024(prefer)
                .build(true, None)
        };
        let server = |require: bool, prefer: bool| {
            hybrid_server(provider)
                .with_cookie_exchange(false)
                .with_require_post_quantum_key_exchange(require)
                .with_prefer_post_quantum_1024(prefer)
                .build(false, None)
        };
        for (what, client, server, group) in [
            (
                "required / required",
                client(true, false)?,
                server(true, false)?,
                X25519MlKem768,
            ),
            (
                "required / default",
                client(true, false)?,
                server(false, false)?,
                X25519MlKem768,
            ),
            (
                "default / required",
                client(false, false)?,
                server(true, false)?,
                X25519MlKem768,
            ),
            (
                "required+prefer / required+prefer",
                client(true, true)?,
                server(true, true)?,
                SecP384r1MlKem1024,
            ),
            (
                "required+prefer / required",
                client(true, true)?,
                server(true, false)?,
                SecP384r1MlKem1024,
            ),
        ] {
            let negotiated = negotiate13(client, server)?;
            assert_eq!(
                negotiated.groups,
                (Some(group), Some(group)),
                "{name}: {what}"
            );
            assert!(!negotiated.retry, "{name}: {what}: no HelloRetryRequest");
        }

        // A server that requires it, a client that offers no hybrid: insufficient_security
        // in the clear, and no handshake.
        let classical_client = hybrid_client(provider)
            .with_post_quantum_key_share(false)
            .build(true, None)?;
        let mut pair = Pair::with(Arc::new(classical_client), Arc::new(server(true, false)?))?;
        let client_hello = take(&mut pair.client);
        pair.deliver_to_server(client_hello);
        let down = take(&mut pair.server);
        assert_eq!(
            plaintext_alerts(&down),
            vec![(2, alert::INSUFFICIENT_SECURITY)],
            "{name}"
        );
        pair.deliver_to_client(down);
        assert!(pair.client.is_connection_failed(&server_addr()), "{name}");
        assert!(!pair.client_complete && !pair.server_complete, "{name}");

        // A client that requires it, a server with the curves alone: no group in common.
        let mut classical_server = server(false, false)?;
        classical_server.local_tls13_groups = vec![P256, X25519, P384];
        let mut pair = Pair::with(Arc::new(client(true, false)?), Arc::new(classical_server))?;
        let client_hello = take(&mut pair.client);
        pair.deliver_to_server(client_hello);
        let down = take(&mut pair.server);
        assert_eq!(
            plaintext_alerts(&down),
            vec![(2, alert::HANDSHAKE_FAILURE)],
            "{name}"
        );
        pair.deliver_to_client(down);
        assert!(pair.client.is_connection_failed(&server_addr()), "{name}");
        assert!(!pair.client_complete && !pair.server_complete, "{name}");

        // A client that requires it, a DTLS 1.2-only server: the ClientHello offers DTLS 1.3
        // alone, so the handshake ends as between a DTLS 1.3-only client and that server
        // (`the_version_is_negotiated_between_dtls_1_2_and_1_3`): the client fails it.
        let dtls12_server = hybrid_server(provider)
            .with_cookie_exchange(false)
            .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
            .build(false, None)?;
        let mut pair = Pair::with(Arc::new(client(true, false)?), Arc::new(dtls12_server))?;
        pair.run();
        assert!(!pair.client_complete && !pair.server_complete, "{name}");
        assert!(pair.client.is_connection_failed(&server_addr()), "{name}");
    }
    Ok(())
}

/// Mutual-authentication DTLS 1.3 handshake with FIPS 204 ML-DSA-87 (`0x0906`) certificates
/// and `SecP384r1MLKEM1024` key exchange over a 1200-byte MTU: verifies that the ~14 KB
/// post-quantum flights (2,592-byte public keys + 4,627-byte `CertificateVerify` signatures +
/// 1,665-byte key shares) fragment, reassemble, verify, and exchange protected application data.
#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn ml_dsa_87_mutual_auth_handshake_over_mtu_1200() -> Result<()> {
    use crate::cipher_suite::CipherSuiteId;
    use crate::config::ClientAuthType;
    use crate::crypto::Certificate;
    use crate::curve::named_curve::NamedCurve;
    use crate::signature_hash_algorithm::SignatureScheme;

    let provider: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::AwsLcRsProvider::new());
    let client_cert = Certificate::generate_self_signed_with_alg(
        vec!["client.cnsa.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;
    let server_cert = Certificate::generate_self_signed_with_alg(
        vec!["server.cnsa.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;

    // PEM round-trip for ML-DSA-87 certificates must preserve the key.
    let pem = server_cert.serialize_pem()?;
    let reloaded = Certificate::from_pem(&pem, provider.crypto())?;
    assert_eq!(reloaded, server_cert);

    let client_cfg = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![client_cert])
        .with_insecure_skip_verify(true)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![SignatureScheme::MlDsa87])
        .with_prefer_post_quantum_1024(true)
        .with_require_post_quantum_key_exchange(true)
        .with_mtu(1200)
        .build(true, None)?;

    let server_cfg = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![server_cert])
        .with_client_auth(ClientAuthType::RequireAnyClientCert)
        .with_cookie_exchange(false)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![SignatureScheme::MlDsa87])
        .with_prefer_post_quantum_1024(true)
        .with_require_post_quantum_key_exchange(true)
        .with_mtu(1200)
        .build(false, None)?;

    let mut pair = Pair::with(Arc::new(client_cfg), Arc::new(server_cfg))?;
    let mut server_flight_bytes = 0usize;
    let mut max_datagram = 0usize;
    for _ in 0..64 {
        let to_server = take(&mut pair.client);
        for d in &to_server {
            max_datagram = max_datagram.max(d.len());
            assert!(d.len() <= 1200, "client datagram exceeded MTU: {}", d.len());
        }
        let progress_c = !to_server.is_empty();
        pair.deliver_to_server(to_server);

        let to_client = take(&mut pair.server);
        for d in &to_client {
            max_datagram = max_datagram.max(d.len());
            server_flight_bytes += d.len();
            assert!(d.len() <= 1200, "server datagram exceeded MTU: {}", d.len());
        }
        let progress_s = !to_client.is_empty();
        pair.deliver_to_client(to_client);

        if pair.client_complete && pair.server_complete {
            break;
        }
        if !progress_c && !progress_s {
            // Flights exceeding RFC 9147 §5.8.3's 10-record burst cap (such as a ~10+ KB
            // ML-DSA-87 + SecP384r1MLKEM1024 flight at MTU 1200) complete once the client's
            // delayed ACK or the server's next pacing/retransmit timer fires.
            let next = match (
                pair.client.poll_timeout(&server_addr()),
                pair.server.poll_timeout(&client_addr()),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(t) = next else {
                break;
            };
            pair.now = t;
            let _ = pair.client.handle_timeout(server_addr(), t);
            let _ = pair.server.handle_timeout(client_addr(), t);
        }
    }

    assert!(
        pair.client_complete,
        "client handshake did not complete (client_error={:?}, server_error={:?}, server_flight_bytes={server_flight_bytes})",
        pair.client_error, pair.server_error,
    );
    assert!(
        pair.server_complete,
        "server handshake did not complete (client_error={:?}, server_error={:?})",
        pair.client_error, pair.server_error,
    );
    assert!(
        server_flight_bytes > 7000,
        "expected fragmented PQ server flight (>7 KB), got {server_flight_bytes} B"
    );
    assert!(max_datagram <= 1200);

    let c_state = pair.client.get_connection_state(server_addr()).unwrap();
    let s_state = pair.server.get_connection_state(client_addr()).unwrap();
    assert_eq!(c_state.negotiated_version(), Some(DtlsVersion::Dtls1_3));
    assert_eq!(s_state.negotiated_version(), Some(DtlsVersion::Dtls1_3));
    assert_eq!(
        c_state.cipher_suite().unwrap().id(),
        CipherSuiteId::Tls_Aes_256_Gcm_Sha384
    );
    assert_eq!(
        s_state.cipher_suite().unwrap().id(),
        CipherSuiteId::Tls_Aes_256_Gcm_Sha384
    );
    assert_eq!(
        c_state.key_exchange_group(),
        Some(NamedCurve::SecP384r1MlKem1024)
    );
    assert_eq!(
        s_state.key_exchange_group(),
        Some(NamedCurve::SecP384r1MlKem1024)
    );

    // Bidirectional application data after handshake.
    assert_eq!(
        pair.client_sends(b"cnsa-2.0-mldsa87-client-to-server"),
        vec![b"cnsa-2.0-mldsa87-client-to-server".to_vec()]
    );
    assert_eq!(
        pair.server_sends(b"cnsa-2.0-mldsa87-server-to-client"),
        vec![b"cnsa-2.0-mldsa87-server-to-client".to_vec()]
    );
    Ok(())
}

/// CNSA 2.0 hard-refuses `X25519MLKEM768`-only peers (only `SecP384r1MLKEM1024` is permitted).
#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn cnsa_2_0_refuses_x25519_mlkem768_only_peer() -> Result<()> {
    use crate::cipher_suite::CipherSuiteId;
    use crate::config::{ClientAuthType, Cnsa20Policy};
    use crate::crypto::Certificate;
    use crate::curve::named_curve::NamedCurve;
    use crate::signature_hash_algorithm::SignatureScheme;

    let provider: Arc<dyn RTCCryptoProvider> = Arc::new(crypto::providers::AwsLcRsProvider::new());
    let client_cert = Certificate::generate_self_signed_with_alg(
        vec!["mlkem768-client.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;
    let server_cert = Certificate::generate_self_signed_with_alg(
        vec!["cnsa-server.local".to_owned()],
        &rcgen::PKCS_ML_DSA_87,
        provider.crypto(),
    )?;

    let mut mlkem768_client = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_certificates(vec![client_cert])
        .with_insecure_skip_verify(true)
        .with_protocol_versions(DtlsVersion::Dtls1_3, DtlsVersion::Dtls1_3)
        .with_cipher_suites(vec![CipherSuiteId::Tls_Aes_256_Gcm_Sha384])
        .with_signature_schemes(vec![SignatureScheme::MlDsa87])
        .with_require_post_quantum_key_exchange(true)
        .build(true, None)?;
    mlkem768_client.local_tls13_groups = vec![NamedCurve::X25519MlKem768];
    mlkem768_client.local_tls13_key_share_groups = vec![NamedCurve::X25519MlKem768];

    let cnsa_server = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![server_cert])
        .with_client_auth(ClientAuthType::RequireAnyClientCert)
        .with_cookie_exchange(false)
        .with_cnsa_2_0(Cnsa20Policy::strict())
        .build(false, None)?;
    assert_eq!(
        cnsa_server.local_tls13_groups,
        vec![NamedCurve::SecP384r1MlKem1024]
    );

    let mut pair = Pair::with(Arc::new(mlkem768_client), Arc::new(cnsa_server))?;
    pair.run();
    assert!(!pair.client_complete && !pair.server_complete);
    assert!(pair.client.is_connection_failed(&server_addr()));
    Ok(())
}
