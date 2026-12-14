//! The server core, driven without sockets: every exchange is bytes in, [`Output`]s out, at
//! instants the test chooses.
use super::*;
use crate::proto::chandata::ChannelData;

use std::time::UNIX_EPOCH;

use stun::uattrs::UnknownAttributes;

use crate::proto::PROTO_TCP;
use crate::proto::evenport::EvenPort;
use crate::proto::reqfamily::RequestedAddressFamily;

const USER: &str = "alice";
const PASSWORD: &str = "wonderland";
const REALM: &str = "example.org";
const SECRET: &[u8] = b"north";

fn provider() -> Arc<dyn RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider for tests")
}

/// The wall clock when each test's server starts: REST usernames are timed against it.
fn unix_start() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("a socket address")
}

fn client_addr() -> SocketAddr {
    addr("192.0.2.1:40000")
}

fn listener() -> SocketAddr {
    addr("192.0.2.100:3478")
}

fn relayed_v4() -> SocketAddr {
    addr("192.0.2.100:49152")
}

fn relayed_v6() -> SocketAddr {
    addr("[2001:db8::100]:49152")
}

/// A peer in the range the test configuration allows.
fn peer() -> SocketAddr {
    addr("198.51.100.20:6000")
}

fn udp(client: SocketAddr) -> FiveTuple {
    FiveTuple {
        client,
        server: listener(),
        protocol: TransportProtocol::UDP,
    }
}

fn tcp(client: SocketAddr) -> FiveTuple {
    FiveTuple {
        client,
        server: listener(),
        protocol: TransportProtocol::TCP,
    }
}

/// A user, a REST secret, the server's own listener, and the default policy with
/// 198.51.100.0/24 allowed (a documentation range, denied by default) for the test peers.
fn config() -> ServerConfig {
    ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new()
            .with_user(USER, PASSWORD)
            .with_rest_secret(SECRET.to_vec()),
        own_addresses: vec![listener()],
        peer_policy: PeerPolicy::new().allow("198.51.100.0/24".parse().unwrap()),
        ..Default::default()
    }
}

fn key(username: &str, password: &str) -> Vec<u8> {
    long_term_key(
        PASSWORD_ALGORITHM_MD5,
        username,
        REALM,
        password,
        provider().crypto(),
    )
    .unwrap()
}

/// A request of `method` with `attrs`, then (when `auth` is given) USERNAME, REALM, NONCE and
/// MESSAGE-INTEGRITY (or -SHA256), then FINGERPRINT.
fn build_request(
    method: Method,
    tid: TransactionId,
    attrs: Vec<Box<dyn Setter>>,
    auth: Option<(&str, &str, &str, &[u8], bool)>,
) -> Vec<u8> {
    let p = provider();
    let mut setters: Vec<Box<dyn Setter + '_>> = vec![
        Box::new(MessageType::new(method, CLASS_REQUEST)),
        Box::new(tid),
    ];
    setters.extend(attrs);
    if let Some((username, realm, nonce, key, sha256)) = auth {
        setters.push(Box::new(TextAttribute::new(ATTR_USERNAME, username.into())));
        setters.push(Box::new(TextAttribute::new(ATTR_REALM, realm.into())));
        setters.push(Box::new(TextAttribute::new(ATTR_NONCE, nonce.into())));
        if sha256 {
            setters.push(Box::new(MessageIntegritySha256::new_raw(
                key.to_vec(),
                p.crypto(),
            )));
        } else {
            setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
                key.to_vec(),
                p.crypto(),
            )));
        }
    }
    setters.push(Box::new(FINGERPRINT));
    let mut m = Message::new();
    m.build(&setters).unwrap();
    m.raw
}

/// An attribute copied as it is, for a request re-signed under the same transaction id
/// ([`Harness::exchange`]).
struct RawAttr(AttrType, Vec<u8>);

impl Setter for RawAttr {
    fn add_to(&self, m: &mut Message) -> stun::Result<()> {
        m.add(self.0, &self.1);
        Ok(())
    }
}

fn decode(data: &[u8]) -> Message {
    let mut m = Message::new();
    m.unmarshal_binary(data)
        .expect("the server's message decodes");
    m
}

fn code_of(m: &Message) -> Option<u16> {
    let mut e = ErrorCodeAttribute::default();
    e.get_from(m).ok().map(|()| e.code.0)
}

fn requested_transport(protocol: crate::proto::Protocol) -> Box<dyn Setter> {
    Box::new(RequestedTransport { protocol })
}

fn peer_attr(peer: SocketAddr) -> Box<dyn Setter> {
    Box::new(PeerAddress {
        ip: peer.ip(),
        port: peer.port(),
    })
}

/// One client of the server under test, and the clock.
struct Harness {
    server: Server,
    now: Instant,
    tuple: FiveTuple,
    username: String,
    key: Vec<u8>,
    nonce: String,
    sha256: bool,
}

impl Harness {
    fn new(config: ServerConfig) -> Self {
        let start = Instant::now();
        let server = Server::new(config, provider(), start, unix_start()).unwrap();
        Self {
            server,
            now: start,
            tuple: udp(client_addr()),
            username: USER.to_owned(),
            key: key(USER, PASSWORD),
            nonce: String::new(),
            sha256: false,
        }
    }

    fn standard() -> Self {
        Self::new(config())
    }

    fn drain(&mut self) -> Vec<Output> {
        std::iter::from_fn(|| self.server.poll_output()).collect()
    }

    /// The messages sent to this client, raw.
    fn to_client(outputs: &[Output], tuple: FiveTuple) -> Vec<Vec<u8>> {
        outputs
            .iter()
            .filter_map(|o| match o {
                Output::ToClient { tuple: t, data } if *t == tuple => Some(data.clone()),
                _ => None,
            })
            .collect()
    }

    /// Sends `data` from this client; returns every output.
    fn input(&mut self, data: &[u8]) -> Vec<Output> {
        self.server.handle_client(self.now, self.tuple, data);
        self.drain()
    }

    /// Sends a request and returns the one STUN response, with every output.
    fn exchange_raw(&mut self, request: &[u8]) -> (Message, Vec<Output>) {
        let outputs = self.input(request);
        let sent = Self::to_client(&outputs, self.tuple);
        assert_eq!(sent.len(), 1, "one response: {outputs:?}");
        (decode(&sent[0]), outputs)
    }

    fn signed(&self, method: Method, tid: TransactionId, attrs: Vec<Box<dyn Setter>>) -> Vec<u8> {
        build_request(
            method,
            tid,
            attrs,
            Some((
                &self.username,
                &self.server.config().realm,
                &self.nonce,
                &self.key,
                self.sha256,
            )),
        )
    }

    /// A signed request; the response and every output.
    fn exchange_once(
        &mut self,
        method: Method,
        attrs: Vec<Box<dyn Setter>>,
    ) -> (Message, Vec<Output>) {
        let request = self.signed(method, TransactionId::new(), attrs);
        self.exchange_raw(&request)
    }

    /// A signed request, sent again with the fresh nonce of a 438 as a client does.
    fn exchange(&mut self, method: Method, attrs: Vec<Box<dyn Setter>>) -> (Message, Vec<Output>) {
        let request = self.signed(method, TransactionId::new(), attrs);
        let (response, outputs) = self.exchange_raw(&request);
        if code_of(&response) != Some(438) {
            return (response, outputs);
        }
        self.nonce = TextAttribute::get_from_as(&response, ATTR_NONCE)
            .expect("a 438 carries NONCE")
            .text;
        // The same transaction id: the copied XOR-PEER-ADDRESS values are XORed with it.
        let retry = decode(&request);
        // Rebuilt from the decoded request's attributes, re-signed with the new nonce.
        let attrs: Vec<Box<dyn Setter>> = retry
            .attributes
            .0
            .iter()
            .filter(|a| {
                ![
                    ATTR_USERNAME,
                    ATTR_REALM,
                    ATTR_NONCE,
                    ATTR_MESSAGE_INTEGRITY,
                    ATTR_MESSAGE_INTEGRITY_SHA256,
                    ATTR_FINGERPRINT,
                ]
                .contains(&a.typ)
            })
            .map(|a| Box::new(RawAttr(a.typ, a.value.clone())) as Box<dyn Setter>)
            .collect();
        let request = self.signed(method, retry.transaction_id, attrs);
        self.exchange_raw(&request)
    }

    /// The 401 to an unauthenticated Allocate; keeps its nonce.
    fn fetch_nonce(&mut self) -> Message {
        let request = build_request(
            METHOD_ALLOCATE,
            TransactionId::new(),
            vec![requested_transport(PROTO_UDP)],
            None,
        );
        let (response, _) = self.exchange_raw(&request);
        assert_eq!(code_of(&response), Some(401));
        self.nonce = TextAttribute::get_from_as(&response, ATTR_NONCE)
            .expect("a 401 carries NONCE")
            .text;
        response
    }

    /// Checks `response`'s integrity with the client's key.
    fn verify(&self, response: &Message) -> ValidatedMessage {
        Validator::new()
            .require_fingerprint()
            .authenticate(response, &self.key, provider().crypto())
            .expect("the response is signed with the client's key")
    }

    /// Allocates with extra attributes; returns the relay socket the server asked for.
    fn begin_allocate(
        &mut self,
        attrs: Vec<Box<dyn Setter>>,
    ) -> (TransactionId, RelayId, AddressFamily) {
        if self.nonce.is_empty() {
            self.fetch_nonce();
        }
        let tid = TransactionId::new();
        let mut all = vec![requested_transport(PROTO_UDP)];
        all.extend(attrs);
        let request = self.signed(METHOD_ALLOCATE, tid, all);
        let outputs = self.input(&request);
        let open = outputs
            .iter()
            .find_map(|o| match o {
                Output::OpenRelay {
                    relay,
                    family,
                    tuple,
                } if *tuple == self.tuple => Some((*relay, *family)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("a relay socket is asked for: {outputs:?}"));
        assert!(
            Self::to_client(&outputs, self.tuple).is_empty(),
            "no answer before the relay socket is open"
        );
        (tid, open.0, open.1)
    }

    /// A whole IPv4 allocation at [`relayed_v4`].
    fn allocate(&mut self) -> RelayId {
        let (tid, relay, family) = self.begin_allocate(vec![]);
        assert_eq!(family, AddressFamily::Ipv4);
        self.server
            .relay_opened(self.now, relay, Some(relayed_v4()));
        let outputs = self.drain();
        let sent = Self::to_client(&outputs, self.tuple);
        assert_eq!(sent.len(), 1, "{outputs:?}");
        let response = decode(&sent[0]);
        assert_eq!(
            response.typ,
            MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE)
        );
        assert_eq!(response.transaction_id, tid);
        let valid = self.verify(&response);
        let mut relayed = RelayedAddress::default();
        relayed.get_from(&valid).unwrap();
        assert_eq!(SocketAddr::new(relayed.ip, relayed.port), relayed_v4());
        let mut lifetime = Lifetime::default();
        lifetime.get_from(&valid).unwrap();
        assert_eq!(lifetime.0, DEFAULT_LIFETIME);
        let mut mapped = XorMappedAddress::default();
        mapped.get_from(&valid).unwrap();
        assert_eq!(SocketAddr::new(mapped.ip, mapped.port), self.tuple.client);
        assert!(outputs.iter().any(|o| matches!(
            o,
            Output::Event(ServerEvent::AllocationCreated { relay: r, .. }) if *r == relay
        )));
        relay
    }

    fn permit(&mut self, peers: &[SocketAddr]) -> Message {
        let attrs = peers.iter().map(|p| peer_attr(*p)).collect();
        self.exchange(METHOD_CREATE_PERMISSION, attrs).0
    }

    fn bind(&mut self, number: u16, peer: SocketAddr) -> Message {
        self.exchange(
            METHOD_CHANNEL_BIND,
            vec![Box::new(ChannelNumber(number)), peer_attr(peer)],
        )
        .0
    }

    fn send_indication(&mut self, peer: SocketAddr, data: &[u8]) -> Vec<Output> {
        let mut m = Message::new();
        m.build(&[
            Box::new(MessageType::new(METHOD_SEND, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
            peer_attr(peer),
            Box::new(Data(data.to_vec())),
            Box::new(FINGERPRINT),
        ])
        .unwrap();
        self.input(&m.raw)
    }

    fn channel_data(&mut self, number: u16, data: &[u8]) -> Vec<Output> {
        let mut c = ChannelData {
            data: data.to_vec(),
            number: ChannelNumber(number),
            raw: vec![],
        };
        c.encode().unwrap();
        self.input(&c.raw)
    }

    fn peer_sends(&mut self, relay: RelayId, peer: SocketAddr, data: &[u8]) -> Vec<Output> {
        self.server.handle_peer(self.now, relay, peer, data);
        self.drain()
    }

    fn advance(&mut self, by: Duration) {
        self.now += by;
        self.server.handle_timeout(self.now);
    }
}

fn to_peer(outputs: &[Output]) -> Vec<(RelayId, SocketAddr, Vec<u8>)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::ToPeer { relay, peer, data } => Some((*relay, *peer, data.clone())),
            _ => None,
        })
        .collect()
}

fn is_success(m: &Message, method: Method) -> bool {
    m.typ == MessageType::new(method, CLASS_SUCCESS_RESPONSE)
}

#[test]
fn an_allocate_without_integrity_is_challenged_with_realm_and_nonce() {
    let mut h = Harness::standard();
    let response = h.fetch_nonce();
    assert_eq!(
        response.typ,
        MessageType::new(METHOD_ALLOCATE, CLASS_ERROR_RESPONSE)
    );
    assert_eq!(
        TextAttribute::get_from_as(&response, ATTR_REALM)
            .unwrap()
            .text,
        REALM
    );
    assert!(!h.nonce.is_empty());
    assert!(!response.contains(ATTR_MESSAGE_INTEGRITY));
    assert!(!response.contains(ATTR_MESSAGE_INTEGRITY_SHA256));
    assert!(response.contains(ATTR_FINGERPRINT));
    assert_eq!(h.server.metrics().challenges, 1);
    assert_eq!(h.server.allocation_count(), 0);
}

#[test]
fn allocate_permission_send_and_data_round_trip() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    assert_eq!(h.server.relayed_address(&h.tuple), Some(relayed_v4()));

    let response = h.permit(&[peer()]);
    assert!(is_success(&response, METHOD_CREATE_PERMISSION));
    h.verify(&response);

    let outputs = h.send_indication(peer(), b"ping");
    assert_eq!(to_peer(&outputs), vec![(relay, peer(), b"ping".to_vec())]);

    let outputs = h.peer_sends(relay, peer(), b"pong");
    let sent = Harness::to_client(&outputs, h.tuple);
    assert_eq!(sent.len(), 1);
    let indication = decode(&sent[0]);
    assert_eq!(
        indication.typ,
        MessageType::new(METHOD_DATA, CLASS_INDICATION)
    );
    let mut from = PeerAddress::default();
    from.get_from(&indication).unwrap();
    assert_eq!(SocketAddr::new(from.ip, from.port), peer());
    let mut data = Data::default();
    data.get_from(&indication).unwrap();
    assert_eq!(data.0, b"pong");

    // Any port of a permitted IP address is let through (RFC 8656 section 9).
    let other_port = SocketAddr::new(peer().ip(), 7000);
    assert_eq!(to_peer(&h.send_indication(other_port, b"x")).len(), 1);
    assert_eq!(h.peer_sends(relay, other_port, b"y").len(), 1);

    let m = h.server.metrics();
    assert_eq!(m.allocations_created, 1);
    assert_eq!(m.packets_to_peers, 2);
    assert_eq!(m.bytes_to_peers, 5);
    assert_eq!(m.packets_to_clients, 2);
}

#[test]
fn channel_data_flows_both_ways_once_bound() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    let response = h.bind(0x4000, peer());
    assert!(is_success(&response, METHOD_CHANNEL_BIND));
    h.verify(&response);

    let outputs = h.channel_data(0x4000, b"hello");
    assert_eq!(to_peer(&outputs), vec![(relay, peer(), b"hello".to_vec())]);

    // Towards a UDP client the padding is left off (RFC 8656 section 12.5).
    let outputs = h.peer_sends(relay, peer(), b"world");
    let sent = Harness::to_client(&outputs, h.tuple);
    assert_eq!(
        sent,
        vec![vec![0x40, 0x00, 0x00, 0x05, b'w', b'o', b'r', b'l', b'd']]
    );

    // The binding installed a permission: a Send indication to the peer goes through too.
    assert_eq!(to_peer(&h.send_indication(peer(), b"i")).len(), 1);

    // An unbound channel carries nothing.
    assert!(to_peer(&h.channel_data(0x4001, b"lost")).is_empty());
}

#[test]
fn channel_data_to_a_tcp_client_is_padded() {
    let mut h = Harness::standard();
    h.tuple = tcp(client_addr());
    let relay = h.allocate();
    h.bind(0x4abc, peer());
    let outputs = h.peer_sends(relay, peer(), b"world");
    let sent = Harness::to_client(&outputs, h.tuple);
    assert_eq!(
        sent,
        vec![vec![
            0x4a, 0xbc, 0x00, 0x05, b'w', b'o', b'r', b'l', b'd', 0, 0, 0
        ]]
    );
    // And the stream framer reads the same length.
    assert_eq!(
        stream_frame_len(&sent[0], MAX_STREAM_FRAME).unwrap(),
        Some(12)
    );
}

#[test]
fn a_retransmitted_allocate_is_answered_again_and_another_is_437() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let tid = TransactionId::new();
    let request = h.signed(METHOD_ALLOCATE, tid, vec![requested_transport(PROTO_UDP)]);
    let outputs = h.input(&request);
    let relay = outputs
        .iter()
        .find_map(|o| match o {
            Output::OpenRelay { relay, .. } => Some(*relay),
            _ => None,
        })
        .unwrap();
    // Retransmitted while the socket is being opened: no second socket, no answer yet.
    let outputs = h.input(&request);
    assert!(outputs.is_empty(), "{outputs:?}");

    h.server.relay_opened(h.now, relay, Some(relayed_v4()));
    let first = Harness::to_client(&h.drain(), h.tuple);
    assert_eq!(first.len(), 1);

    let (again, outputs) = h.exchange_raw(&request);
    assert!(is_success(&again, METHOD_ALLOCATE));
    assert_eq!(again.transaction_id, tid);
    assert!(
        !outputs
            .iter()
            .any(|o| matches!(o, Output::OpenRelay { .. }))
    );

    let (other, _) = h.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&other), Some(437));
    h.verify(&other);
    assert_eq!(h.server.allocation_count(), 1);
}

#[test]
fn refresh_extends_clamps_and_zero_deletes() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    let lifetime_of = |m: &Message| {
        let mut l = Lifetime::default();
        l.get_from(m).unwrap();
        l.0
    };

    let (r, _) = h.exchange(
        METHOD_REFRESH,
        vec![Box::new(Lifetime(Duration::from_secs(1200)))],
    );
    assert!(is_success(&r, METHOD_REFRESH));
    assert_eq!(lifetime_of(&r), Duration::from_secs(1200));

    let (r, _) = h.exchange(
        METHOD_REFRESH,
        vec![Box::new(Lifetime(Duration::from_secs(100_000)))],
    );
    assert_eq!(lifetime_of(&r), DEFAULT_MAX_LIFETIME);

    let (r, _) = h.exchange(
        METHOD_REFRESH,
        vec![Box::new(Lifetime(Duration::from_secs(5)))],
    );
    assert_eq!(
        lifetime_of(&r),
        DEFAULT_LIFETIME,
        "less than the default gets the default"
    );

    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert_eq!(lifetime_of(&r), DEFAULT_LIFETIME);

    let (r, outputs) = h.exchange(METHOD_REFRESH, vec![Box::new(Lifetime(Duration::ZERO))]);
    assert!(is_success(&r, METHOD_REFRESH));
    assert_eq!(lifetime_of(&r), Duration::ZERO);
    assert!(outputs.contains(&Output::CloseRelay { relay }));
    assert!(outputs.iter().any(|o| matches!(
        o,
        Output::Event(ServerEvent::AllocationDeleted {
            reason: DeleteReason::Released,
            ..
        })
    )));
    assert_eq!(h.server.allocation_count(), 0);
    assert_eq!(h.server.poll_timeout(), None);

    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert_eq!(code_of(&r), Some(437));
}

#[test]
fn an_allocation_expires_at_its_lifetime() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    assert!(h.server.poll_timeout().is_some());
    h.advance(Duration::from_secs(599));
    assert!(h.drain().is_empty());
    assert_eq!(h.server.allocation_count(), 1);

    h.advance(Duration::from_secs(2));
    let outputs = h.drain();
    assert!(outputs.contains(&Output::CloseRelay { relay }));
    assert!(outputs.iter().any(|o| matches!(
        o,
        Output::Event(ServerEvent::AllocationDeleted {
            reason: DeleteReason::Expired,
            ..
        })
    )));
    assert_eq!(h.server.allocation_count(), 0);
    assert_eq!(h.server.poll_timeout(), None);
    assert!(h.peer_sends(relay, peer(), b"late").is_empty());
}

#[test]
fn a_refreshed_allocation_outlives_its_first_lifetime() {
    let mut h = Harness::standard();
    h.allocate();
    h.advance(Duration::from_secs(500));
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert!(is_success(&r, METHOD_REFRESH));
    h.advance(Duration::from_secs(500));
    assert_eq!(h.server.allocation_count(), 1);
    h.advance(Duration::from_secs(101));
    assert_eq!(h.server.allocation_count(), 0);
}

#[test]
fn permissions_last_five_minutes_unless_refreshed() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    h.permit(&[peer()]);
    h.advance(Duration::from_secs(299));
    assert_eq!(h.peer_sends(relay, peer(), b"a").len(), 1);
    h.advance(Duration::from_secs(2));
    assert!(h.peer_sends(relay, peer(), b"b").is_empty());
    assert!(to_peer(&h.send_indication(peer(), b"c")).is_empty());
    assert_eq!(h.server.metrics().permission_drops, 2);

    // Created again, it lasts from now.
    h.permit(&[peer()]);
    h.advance(Duration::from_secs(200));
    assert_eq!(h.peer_sends(relay, peer(), b"d").len(), 1);
}

#[test]
fn channels_last_ten_minutes_and_a_rebind_refreshes() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    let (r, _) = h.exchange(
        METHOD_REFRESH,
        vec![Box::new(Lifetime(Duration::from_secs(3600)))],
    );
    assert!(is_success(&r, METHOD_REFRESH));
    h.bind(0x4000, peer());
    // The permission the binding made lapses at 300 s unless refreshed; refresh it.
    h.advance(Duration::from_secs(290));
    h.permit(&[peer()]);
    h.advance(Duration::from_secs(290));
    h.permit(&[peer()]);
    // 580 s: the channel still holds.
    assert_eq!(to_peer(&h.channel_data(0x4000, b"a")).len(), 1);
    h.advance(Duration::from_secs(30));
    // 610 s: it has expired; the permission has not.
    assert!(to_peer(&h.channel_data(0x4000, b"b")).is_empty());
    let sent = Harness::to_client(&h.peer_sends(relay, peer(), b"c"), h.tuple);
    assert_eq!(
        decode(&sent[0]).typ.method,
        METHOD_DATA,
        "a Data indication again"
    );

    // Bound again, then refreshed before it lapses.
    assert!(is_success(&h.bind(0x4000, peer()), METHOD_CHANNEL_BIND));
    h.advance(Duration::from_secs(500));
    assert!(is_success(&h.bind(0x4000, peer()), METHOD_CHANNEL_BIND));
    h.advance(Duration::from_secs(200));
    assert_eq!(to_peer(&h.channel_data(0x4000, b"d")).len(), 1);
}

#[test]
fn channel_bind_rules() {
    let mut h = Harness::standard();
    h.allocate();
    let other = addr("198.51.100.21:6000");
    for number in [0x3fff, 0x5000, 0xffff] {
        assert_eq!(code_of(&h.bind(number, peer())), Some(400), "{number:#x}");
    }
    assert!(is_success(&h.bind(0x4000, peer()), METHOD_CHANNEL_BIND));
    assert_eq!(
        code_of(&h.bind(0x4000, other)),
        Some(400),
        "the channel is taken"
    );
    assert_eq!(
        code_of(&h.bind(0x4001, peer())),
        Some(400),
        "the peer is bound"
    );
    assert!(is_success(&h.bind(0x4001, other), METHOD_CHANNEL_BIND));
    assert!(
        is_success(&h.bind(0x4000, peer()), METHOD_CHANNEL_BIND),
        "a refresh"
    );

    // No CHANNEL-NUMBER, or no XOR-PEER-ADDRESS: 400.
    let (r, _) = h.exchange(METHOD_CHANNEL_BIND, vec![peer_attr(peer())]);
    assert_eq!(code_of(&r), Some(400));
    let (r, _) = h.exchange(METHOD_CHANNEL_BIND, vec![Box::new(ChannelNumber(0x4002))]);
    assert_eq!(code_of(&r), Some(400));
}

#[test]
fn create_permission_without_a_peer_is_400_and_without_an_allocation_437() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    assert_eq!(code_of(&h.permit(&[peer()])), Some(437));
    assert_eq!(code_of(&h.bind(0x4000, peer())), Some(437));
    h.allocate();
    assert_eq!(code_of(&h.permit(&[])), Some(400));
    // Several peers at once, all granted.
    let both = [peer(), addr("198.51.100.30:1")];
    assert!(is_success(&h.permit(&both), METHOD_CREATE_PERMISSION));
}

#[test]
fn wrong_credentials_get_401_without_integrity() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    h.key = key(USER, "not the password");
    let (r, _) = h.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(401));
    assert!(!r.contains(ATTR_MESSAGE_INTEGRITY));
    assert!(TextAttribute::get_from_as(&r, ATTR_NONCE).is_ok());
    assert!(TextAttribute::get_from_as(&r, ATTR_REALM).is_ok());

    h.username = "mallory".to_owned();
    h.key = key("mallory", PASSWORD);
    let (r, _) = h.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(401));
    assert_eq!(h.server.metrics().auth_failures, 2);
    assert_eq!(h.server.allocation_count(), 0);
}

#[test]
fn a_request_with_integrity_but_no_username_realm_or_nonce_is_400() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let p = provider();
    for missing in [ATTR_USERNAME, ATTR_REALM, ATTR_NONCE] {
        let mut setters: Vec<Box<dyn Setter + '_>> = vec![
            Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
            Box::new(TransactionId::new()),
            requested_transport(PROTO_UDP),
        ];
        for (t, v) in [
            (ATTR_USERNAME, USER.to_owned()),
            (ATTR_REALM, REALM.to_owned()),
            (ATTR_NONCE, h.nonce.clone()),
        ] {
            if t != missing {
                setters.push(Box::new(TextAttribute::new(t, v)));
            }
        }
        setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
            h.key.clone(),
            p.crypto(),
        )));
        setters.push(Box::new(FINGERPRINT));
        let mut m = Message::new();
        m.build(&setters).unwrap();
        let (r, _) = h.exchange_raw(&m.raw);
        assert_eq!(code_of(&r), Some(400), "without {missing}");
    }
}

#[test]
fn a_stale_nonce_is_438_with_a_fresh_one() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let old = h.nonce.clone();
    h.advance(DEFAULT_NONCE_LIFETIME + Duration::from_secs(1));
    let (r, _) = h.exchange_once(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(438));
    assert!(!r.contains(ATTR_MESSAGE_INTEGRITY));
    let fresh = TextAttribute::get_from_as(&r, ATTR_NONCE).unwrap().text;
    assert_ne!(fresh, old);
    assert_eq!(
        TextAttribute::get_from_as(&r, ATTR_REALM).unwrap().text,
        REALM
    );
    assert_eq!(h.server.metrics().stale_nonces, 1);

    h.nonce = fresh;
    h.allocate();
}

#[test]
fn a_forged_nonce_or_one_from_another_client_is_438() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let genuine = h.nonce.clone();
    for forged in [
        "nonce".to_owned(),
        String::new(),
        // The expiry moved forward, the MAC kept.
        format!("{:016x}{}", u64::MAX, &genuine[16..]),
        // One MAC digit changed.
        format!(
            "{}{}",
            &genuine[..39],
            if genuine.ends_with('0') { "1" } else { "0" }
        ),
    ] {
        h.nonce = forged.clone();
        let (r, _) = h.exchange_once(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
        assert_eq!(code_of(&r), Some(438), "{forged:?}");
    }
    // A nonce is bound to the 5-tuple it was given to.
    h.nonce = genuine;
    h.tuple = udp(addr("192.0.2.2:40000"));
    let (r, _) = h.exchange_once(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(438));
}

#[test]
fn message_integrity_sha256_is_answered_in_kind() {
    let mut h = Harness::standard();
    h.sha256 = true;
    h.allocate();
    let response = h.permit(&[peer()]);
    assert!(response.contains(ATTR_MESSAGE_INTEGRITY_SHA256));
    assert!(!response.contains(ATTR_MESSAGE_INTEGRITY));
    let valid = h.verify(&response);
    assert_eq!(valid.integrity(), Some(IntegrityAlgorithm::Sha256));
}

#[test]
fn an_unknown_comprehension_required_attribute_is_420_signed() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let (r, _) = h.exchange(
        METHOD_ALLOCATE,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(EvenPort {
                reserve_port: false,
            }),
        ],
    );
    assert_eq!(code_of(&r), Some(420));
    h.verify(&r);
    let mut unknown = UnknownAttributes(vec![]);
    unknown.get_from(&r).unwrap();
    assert_eq!(unknown.0, vec![ATTR_EVEN_PORT]);
    assert_eq!(h.server.allocation_count(), 0);
}

#[test]
fn allocate_transport_and_family_errors() {
    let mut h = Harness::standard();
    h.fetch_nonce();
    let (r, _) = h.exchange(METHOD_ALLOCATE, vec![]);
    assert_eq!(code_of(&r), Some(400), "no REQUESTED-TRANSPORT");
    let (r, _) = h.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_TCP)]);
    assert_eq!(code_of(&r), Some(442), "TCP relaying is not implemented");
    let (r, _) = h.exchange(
        METHOD_ALLOCATE,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(RequestedAddressFamily(0x03)),
        ],
    );
    assert_eq!(code_of(&r), Some(440));
    h.verify(&r);

    let mut v4_only = Harness::new(ServerConfig {
        relay_ipv6: false,
        ..config()
    });
    v4_only.fetch_nonce();
    let (r, _) = v4_only.exchange(
        METHOD_ALLOCATE,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(REQUESTED_FAMILY_IPV6),
        ],
    );
    assert_eq!(code_of(&r), Some(440));
}

#[test]
fn an_ipv6_allocation_refuses_ipv4_peers_with_443() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::new().allow("2001:db8:1::/48".parse().unwrap()),
        ..config()
    });
    let (_, relay, family) = h.begin_allocate(vec![Box::new(REQUESTED_FAMILY_IPV6)]);
    assert_eq!(family, AddressFamily::Ipv6);
    h.server.relay_opened(h.now, relay, Some(relayed_v6()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert!(is_success(&decode(&sent[0]), METHOD_ALLOCATE));

    assert_eq!(code_of(&h.permit(&[peer()])), Some(443));
    let v6_peer = addr("[2001:db8:1::7]:6000");
    assert!(is_success(&h.permit(&[v6_peer]), METHOD_CREATE_PERMISSION));
    assert_eq!(code_of(&h.bind(0x4000, peer())), Some(443));

    // A Refresh naming the other family: 443.
    let (r, _) = h.exchange(METHOD_REFRESH, vec![Box::new(REQUESTED_FAMILY_IPV4)]);
    assert_eq!(code_of(&r), Some(443));
}

#[test]
fn another_user_on_the_allocation_gets_441() {
    let mut h = Harness::new(ServerConfig {
        credentials: Credentials::new()
            .with_user(USER, PASSWORD)
            .with_user("bob", "builder"),
        ..config()
    });
    h.allocate();
    h.username = "bob".to_owned();
    h.key = key("bob", "builder");
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert_eq!(code_of(&r), Some(441));
    assert!(!r.contains(ATTR_MESSAGE_INTEGRITY));
    assert_eq!(code_of(&h.permit(&[peer()])), Some(441));
}

#[test]
fn a_precomputed_key_is_coturns_turnadmin_key() {
    // vector-set coturn-turnadmin-key: 1 case
    // turnserver.conf: `turnadmin -k -u ninefingers -r north.gov -p youhavetoberealistic`
    // prints 0xbc807ee29df3c9ffa736523fb2c4e8ee.
    let expected = [
        0xbc, 0x80, 0x7e, 0xe2, 0x9d, 0xf3, 0xc9, 0xff, 0xa7, 0x36, 0x52, 0x3f, 0xb2, 0xc4, 0xe8,
        0xee,
    ];
    let derived = long_term_key(
        PASSWORD_ALGORITHM_MD5,
        "ninefingers",
        "north.gov",
        "youhavetoberealistic",
        provider().crypto(),
    )
    .unwrap();
    assert_eq!(derived, expected);

    let mut h = Harness::new(ServerConfig {
        realm: "north.gov".to_owned(),
        credentials: Credentials::new().with_user_key("ninefingers", expected.to_vec()),
        ..config()
    });
    h.username = "ninefingers".to_owned();
    h.key = expected.to_vec();
    h.fetch_nonce();
    // build_request signs with REALM example.org; the key is what matters to the check, and
    // the server derives nothing from the request's REALM.
    let (_, relay, _) = h.begin_allocate(vec![]);
    h.server.relay_opened(h.now, relay, Some(relayed_v4()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert!(is_success(&decode(&sent[0]), METHOD_ALLOCATE));
}

#[test]
fn rest_password_matches_an_independent_hmac() {
    // base64(HMAC-SHA1("north", "1800000600:bob")), computed with Python's hmac module.
    let password = rest_password(SECRET, "1800000600:bob", provider().crypto()).unwrap();
    assert_eq!(password.as_ref(), b"ISV9tI77F+yyTLSgCYoQb0PydmM=");
}

fn rest_login(h: &mut Harness, username: &str, secret: &[u8]) {
    let password = rest_password(secret, username, provider().crypto()).unwrap();
    h.username = username.to_owned();
    h.key = key(username, std::str::from_utf8(password.as_ref()).unwrap());
}

#[test]
fn rest_credentials_are_accepted_until_they_expire() {
    // The server's wall clock starts at 1 800 000 000.
    let mut h = Harness::standard();
    rest_login(&mut h, "1800000600:bob", SECRET);
    h.allocate();

    // Refused once the wall clock passes the expiry, on any request (coturn checks them all).
    h.advance(Duration::from_secs(300));
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert!(is_success(&r, METHOD_REFRESH));
    h.server
        .set_unix_time(h.now, unix_start() + Duration::from_secs(601));
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert_eq!(code_of(&r), Some(401));

    // An expired username, and the wrong secret, from the start.
    let mut late = Harness::standard();
    rest_login(&mut late, "1799999999:bob", SECRET);
    late.fetch_nonce();
    let (r, _) = late.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(401));

    let mut wrong = Harness::standard();
    rest_login(&mut wrong, "1800000600:bob", b"south");
    wrong.fetch_nonce();
    let (r, _) = wrong.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(401));

    // A username that is not a REST one.
    let mut plain = Harness::standard();
    rest_login(&mut plain, "bob", SECRET);
    plain.fetch_nonce();
    let (r, _) = plain.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_UDP)]);
    assert_eq!(code_of(&r), Some(401));
}

#[test]
fn the_unix_time_advances_with_the_instants_passed_in() {
    let mut h = Harness::standard();
    rest_login(&mut h, "1800000100:bob", SECRET);
    h.allocate();
    h.advance(Duration::from_secs(99));
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert!(is_success(&r, METHOD_REFRESH));
    h.advance(Duration::from_secs(2));
    let (r, _) = h.exchange(METHOD_REFRESH, vec![]);
    assert_eq!(code_of(&r), Some(401));
}

/// Allocates for `username` (REST) from a fresh client address; the response code, or `None`
/// for a relay socket asked for.
fn try_allocate(h: &mut Harness, client: SocketAddr, username: Option<&str>) -> Option<u16> {
    h.tuple = udp(client);
    match username {
        Some(username) => rest_login(h, username, SECRET),
        None => {
            h.username = USER.to_owned();
            h.key = key(USER, PASSWORD);
        }
    }
    h.fetch_nonce();
    let request = h.signed(
        METHOD_ALLOCATE,
        TransactionId::new(),
        vec![requested_transport(PROTO_UDP)],
    );
    let outputs = h.input(&request);
    if let Some(relay) = outputs.iter().find_map(|o| match o {
        Output::OpenRelay { relay, .. } => Some(*relay),
        _ => None,
    }) {
        h.server.relay_opened(h.now, relay, Some(relayed_v4()));
        h.drain();
        return None;
    }
    let sent = Harness::to_client(&outputs, h.tuple);
    code_of(&decode(&sent[0]))
}

#[test]
fn the_user_quota_answers_486_and_counts_a_rest_users_id() {
    let mut h = Harness::new(ServerConfig {
        user_quota: 1,
        ..config()
    });
    assert_eq!(
        try_allocate(&mut h, addr("192.0.2.1:1"), Some("1800000600:bob")),
        None
    );
    // A fresh credential for the same id does not reset the quota.
    assert_eq!(
        try_allocate(&mut h, addr("192.0.2.1:2"), Some("1800000700:bob")),
        Some(486)
    );
    assert_eq!(
        try_allocate(&mut h, addr("192.0.2.1:3"), Some("1800000600:carol")),
        None
    );
    assert_eq!(try_allocate(&mut h, addr("192.0.2.1:4"), None), None);
    assert_eq!(try_allocate(&mut h, addr("192.0.2.1:5"), None), Some(486));
    assert_eq!(h.server.metrics().quota_refusals, 2);

    // Released, the slot is free again.
    h.tuple = udp(addr("192.0.2.1:4"));
    h.fetch_nonce();
    let (r, _) = h.exchange(METHOD_REFRESH, vec![Box::new(Lifetime(Duration::ZERO))]);
    assert!(is_success(&r, METHOD_REFRESH));
    assert_eq!(try_allocate(&mut h, addr("192.0.2.1:5"), None), None);
}

#[test]
fn the_total_quota_answers_486() {
    let mut h = Harness::new(ServerConfig {
        total_quota: 2,
        ..config()
    });
    assert_eq!(try_allocate(&mut h, addr("192.0.2.1:1"), None), None);
    assert_eq!(
        try_allocate(&mut h, addr("192.0.2.1:2"), Some("1800000600:x")),
        None
    );
    let mut events = vec![];
    h.tuple = udp(addr("192.0.2.1:3"));
    h.fetch_nonce();
    let request = h.signed(
        METHOD_ALLOCATE,
        TransactionId::new(),
        vec![requested_transport(PROTO_UDP)],
    );
    let outputs = h.input(&request);
    events.extend(
        outputs
            .iter()
            .filter(|o| matches!(o, Output::Event(ServerEvent::QuotaReached { .. }))),
    );
    assert_eq!(events.len(), 1);
    let sent = Harness::to_client(&outputs, h.tuple);
    let r = decode(&sent[0]);
    assert_eq!(code_of(&r), Some(486));
    h.verify(&r);
}

#[test]
fn a_relay_socket_that_cannot_be_opened_is_508_and_frees_the_quota() {
    let mut h = Harness::new(ServerConfig {
        total_quota: 1,
        ..config()
    });
    let (tid, relay, _) = h.begin_allocate(vec![]);
    h.server.relay_opened(h.now, relay, None);
    let outputs = h.drain();
    let sent = Harness::to_client(&outputs, h.tuple);
    let r = decode(&sent[0]);
    assert_eq!(code_of(&r), Some(508));
    assert_eq!(r.transaction_id, tid);
    h.verify(&r);
    assert_eq!(h.server.allocation_count(), 0);
    assert_eq!(h.server.metrics().allocations_created, 0);
    h.allocate();

    // A socket opened for an allocation that is gone is closed again.
    h.server
        .relay_opened(h.now, RelayId(9999), Some(relayed_v4()));
    assert_eq!(
        h.drain(),
        vec![Output::CloseRelay {
            relay: RelayId(9999)
        }]
    );
}

#[test]
fn the_bandwidth_limit_drops_what_does_not_fit_each_direction() {
    let mut h = Harness::new(ServerConfig {
        max_bps: 1000,
        ..config()
    });
    let relay = h.allocate();
    h.bind(0x4000, peer());
    let payload = vec![7u8; 600];
    assert_eq!(to_peer(&h.channel_data(0x4000, &payload)).len(), 1);
    assert!(to_peer(&h.channel_data(0x4000, &payload)).is_empty());
    assert_eq!(h.server.metrics().bandwidth_drops, 1);
    // The other direction has its own allowance.
    assert_eq!(h.peer_sends(relay, peer(), &payload).len(), 1);
    assert!(h.peer_sends(relay, peer(), &payload).is_empty());
    // Refilled at 1000 bytes a second.
    h.now += Duration::from_millis(300);
    assert_eq!(to_peer(&h.channel_data(0x4000, &payload)).len(), 1);
    assert!(to_peer(&h.channel_data(0x4000, &payload)).is_empty());
    h.now += Duration::from_secs(5);
    assert_eq!(to_peer(&h.channel_data(0x4000, &payload)).len(), 1);
    assert_eq!(h.server.metrics().bandwidth_drops, 3);
}

/// Every IPv4 address here is in a range the default policy denies.
const DENIED_V4: &[&str] = &[
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "10.255.255.255",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.1",
    "255.255.255.254",
    "255.255.255.255",
];

/// Every IPv6 address here is denied: by an IPv6 range, or by the IPv4 address it carries.
const DENIED_V6: &[&str] = &[
    "::",
    "::1",
    "::a00:1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:0.0.0.0",
    "64:ff9b::7f00:1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::c0a8:101",
    "64:ff9b:1::1",
    "100::1",
    "2001::1",
    "2001:0:4136:e378::1",
    "2001:1ff:ffff::1",
    "2001:db8::1",
    "2002:a00:1::1",
    "2002:7f00:1::1",
    "3fff::1",
    "fc00::1",
    "fd12:3456:789a::1",
    "fe80::1",
    "febf::1",
    "fec0::1",
    "ff02::1",
    "ff0e::1",
];

#[test]
fn every_denied_ipv4_range_is_refused_with_403() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::new(),
        ..config()
    });
    let relay = h.allocate();
    for (i, ip) in DENIED_V4.iter().enumerate() {
        let target = SocketAddr::new(ip.parse().unwrap(), 6000);
        let r = h.permit(&[target]);
        assert_eq!(code_of(&r), Some(403), "CreatePermission {ip}");
        h.verify(&r);
        let r = h.bind(0x4000 + i as u16, target);
        assert_eq!(code_of(&r), Some(403), "ChannelBind {ip}");
        assert!(
            to_peer(&h.send_indication(target, b"x")).is_empty(),
            "Send {ip}"
        );
        assert!(h.peer_sends(relay, target, b"x").is_empty(), "Data {ip}");
    }
    // All or nothing: one denied peer among allowed ones fails the request.
    let r = h.permit(&[addr("1.2.3.4:1"), addr("10.0.0.1:1")]);
    assert_eq!(code_of(&r), Some(403));
    assert!(to_peer(&h.send_indication(addr("1.2.3.4:1"), b"x")).is_empty());
    // A public address is allowed.
    assert!(is_success(
        &h.permit(&[addr("1.2.3.4:1")]),
        METHOD_CREATE_PERMISSION
    ));
    assert_eq!(
        h.server.metrics().peers_denied,
        2 * DENIED_V4.len() as u64 + 1
    );
}

#[test]
fn every_denied_ipv6_range_is_refused_with_403() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::new(),
        ..config()
    });
    let (_, relay, _) = h.begin_allocate(vec![Box::new(REQUESTED_FAMILY_IPV6)]);
    h.server.relay_opened(h.now, relay, Some(relayed_v6()));
    h.drain();
    for (i, ip) in DENIED_V6.iter().enumerate() {
        let target = SocketAddr::new(ip.parse().unwrap(), 6000);
        assert_eq!(
            code_of(&h.permit(&[target])),
            Some(403),
            "CreatePermission {ip}"
        );
        assert_eq!(
            code_of(&h.bind(0x4000 + i as u16, target)),
            Some(403),
            "ChannelBind {ip}"
        );
    }
    for ip in [
        "2a00:1450:4001::1",
        // IPv4-mapped, NAT64 and 6to4 forms of a public IPv4 address.
        "::ffff:1.2.3.4",
        "64:ff9b::102:304",
        "2002:102:304::1",
    ] {
        let target = SocketAddr::new(ip.parse().unwrap(), 6000);
        assert!(
            is_success(&h.permit(&[target]), METHOD_CREATE_PERMISSION),
            "{ip}"
        );
    }
}

#[test]
fn the_allow_list_overrides_a_denied_range() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::new().allow("10.1.0.0/16".parse().unwrap()),
        ..config()
    });
    h.allocate();
    assert!(is_success(
        &h.permit(&[addr("10.1.2.3:1")]),
        METHOD_CREATE_PERMISSION
    ));
    assert_eq!(code_of(&h.permit(&[addr("10.2.0.1:1")])), Some(403));
}

#[test]
fn nothing_is_relayed_to_the_servers_own_addresses() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::permissive(),
        ..config()
    });
    let relay = h.allocate();
    // A permission is for an IP address: the server's own one is a legitimate peer (another
    // client's relayed address on the same host).
    assert!(is_success(
        &h.permit(&[listener()]),
        METHOD_CREATE_PERMISSION
    ));
    assert!(to_peer(&h.send_indication(listener(), b"loop")).is_empty());
    assert_eq!(h.server.metrics().loop_drops, 1);
    assert_eq!(code_of(&h.bind(0x4000, listener())), Some(403));
    let other_port = SocketAddr::new(listener().ip(), 49153);
    assert_eq!(
        to_peer(&h.send_indication(other_port, b"relay to relay")),
        vec![(relay, other_port, b"relay to relay".to_vec())]
    );
}

#[test]
fn malformed_and_unexpected_input_is_dropped_without_an_answer() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    h.permit(&[peer()]);
    let mut bad_fingerprint = h.signed(METHOD_REFRESH, TransactionId::new(), vec![]);
    let last = bad_fingerprint.len() - 1;
    bad_fingerprint[last] ^= 1;
    let mut response_class = Message::new();
    response_class
        .build(&[
            Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_SUCCESS_RESPONSE)),
            Box::new(TransactionId::new()),
        ])
        .unwrap();
    let mut data_indication = Message::new();
    data_indication
        .build(&[
            Box::new(MessageType::new(METHOD_DATA, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
            peer_attr(peer()),
            Box::new(Data(b"x".to_vec())),
        ])
        .unwrap();
    // Connect (RFC 6062, not implemented) and Data as a request.
    let connect = build_request(METHOD_CONNECT, TransactionId::new(), vec![], None);
    let data_request = build_request(METHOD_DATA, TransactionId::new(), vec![], None);
    let send_without_data = {
        let mut m = Message::new();
        m.build(&[
            Box::new(MessageType::new(METHOD_SEND, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
            peer_attr(peer()),
        ])
        .unwrap();
        m.raw
    };
    let inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0xff; 40],
        vec![0x80, 0x01, 0x00, 0x00],
        bad_fingerprint,
        response_class.raw[..10].to_vec(),
        response_class.raw,
        data_indication.raw,
        connect,
        data_request,
        send_without_data,
        // ChannelData: claims more than it holds, an unbound channel, a reserved number.
        vec![0x40, 0x00, 0x00, 0x10, 1, 2],
        vec![0x40, 0x07, 0x00, 0x01, 1],
        vec![0x50, 0x00, 0x00, 0x01, 1],
    ];
    for input in inputs {
        let outputs = h.input(&input);
        assert!(outputs.is_empty(), "{input:02x?}: {outputs:?}");
    }
    // Data for a relay that does not exist.
    assert!(h.peer_sends(RelayId(424_242), peer(), b"x").is_empty());
    assert!(h.server.metrics().malformed >= 10);
    // The allocation is untouched.
    assert_eq!(h.peer_sends(relay, peer(), b"ok").len(), 1);
}

#[test]
fn a_send_indication_without_an_allocation_is_dropped() {
    let mut h = Harness::standard();
    assert!(h.send_indication(peer(), b"x").is_empty());
    assert!(h.channel_data(0x4000, b"x").is_empty());
}

#[test]
fn binding_requests_are_answered_on_the_turn_port() {
    let mut h = Harness::standard();
    let request = build_request(METHOD_BINDING, TransactionId::new(), vec![], None);
    let (r, _) = h.exchange_raw(&request);
    assert_eq!(r.typ, BINDING_SUCCESS);
    let mut mapped = XorMappedAddress::default();
    mapped.get_from(&r).unwrap();
    assert_eq!(SocketAddr::new(mapped.ip, mapped.port), client_addr());
    assert_eq!(h.server.metrics().bindings, 1);

    // Under the per-source limit.
    let mut limited = Harness::new(ServerConfig {
        binding_burst: 2,
        binding_rate: 1,
        ..config()
    });
    let answered = (0..5)
        .filter(|_| !limited.input(&request).is_empty())
        .count();
    assert_eq!(answered, 2);
}

#[test]
fn closing_a_tcp_connection_deletes_its_allocation() {
    let mut h = Harness::standard();
    h.tuple = tcp(client_addr());
    let relay = h.allocate();
    h.server.client_closed(h.tuple);
    let outputs = h.drain();
    assert!(outputs.contains(&Output::CloseRelay { relay }));
    assert!(outputs.iter().any(|o| matches!(
        o,
        Output::Event(ServerEvent::AllocationDeleted {
            reason: DeleteReason::ConnectionClosed,
            ..
        })
    )));
    assert_eq!(h.server.allocation_count(), 0);
    assert_eq!(h.server.metrics().allocations_deleted, 1);
}

#[test]
fn the_permission_cap_answers_508() {
    let mut h = Harness::new(ServerConfig {
        max_permissions: 2,
        ..config()
    });
    h.allocate();
    let a = addr("198.51.100.1:1");
    let b = addr("198.51.100.2:1");
    let c = addr("198.51.100.3:1");
    assert!(is_success(&h.permit(&[a, b]), METHOD_CREATE_PERMISSION));
    // Refreshing what is held is fine.
    assert!(is_success(&h.permit(&[a]), METHOD_CREATE_PERMISSION));
    assert_eq!(code_of(&h.permit(&[c])), Some(508));
    assert_eq!(code_of(&h.bind(0x4000, c)), Some(508));
    // Once they lapse there is room again.
    h.advance(PERMISSION_LIFETIME + Duration::from_secs(1));
    assert!(is_success(&h.permit(&[c]), METHOD_CREATE_PERMISSION));
}

#[test]
fn the_credentials_and_server_never_print_secrets() {
    let credentials = Credentials::new()
        .with_user("alice", "hunter2")
        .with_rest_secret(b"topsecret".to_vec());
    let printed = format!("{credentials:?} {:?}", config());
    assert!(!printed.contains("hunter2"));
    assert!(!printed.contains("topsecret"));
    assert!(!printed.contains("wonderland"));
    let h = Harness::standard();
    assert!(!format!("{:?}", h.server).contains("wonderland"));
}

#[test]
fn a_server_needs_a_relay_family() {
    let result = Server::new(
        ServerConfig {
            relay_ipv4: false,
            relay_ipv6: false,
            ..config()
        },
        provider(),
        Instant::now(),
        unix_start(),
    );
    assert!(result.is_err());
}

#[test]
fn stream_frames_are_stun_or_padded_channel_data() {
    let mut binding = Message::new();
    binding
        .build(&[Box::new(BINDING_REQUEST), Box::new(TransactionId::new())])
        .unwrap();
    assert_eq!(
        stream_frame_len(&binding.raw, MAX_STREAM_FRAME).unwrap(),
        Some(20)
    );
    assert_eq!(
        stream_frame_len(&binding.raw[..19], MAX_STREAM_FRAME).unwrap(),
        None
    );
    assert_eq!(stream_frame_len(&[], MAX_STREAM_FRAME).unwrap(), None);
    assert_eq!(
        stream_frame_len(&[0x40, 0x00, 0x00], MAX_STREAM_FRAME).unwrap(),
        None
    );
    assert_eq!(
        stream_frame_len(&[0x40, 0x00, 0x00, 0x05], MAX_STREAM_FRAME).unwrap(),
        Some(12)
    );
    assert_eq!(
        stream_frame_len(&[0x40, 0x00, 0x00, 0x08], MAX_STREAM_FRAME).unwrap(),
        Some(12)
    );
    assert_eq!(
        stream_frame_len(&[0x40, 0x00, 0x00, 0x00], MAX_STREAM_FRAME).unwrap(),
        Some(4)
    );
    assert_eq!(
        stream_frame_len(&[0x40, 0x00, 0xff, 0xff], MAX_STREAM_FRAME).unwrap(),
        Some(65_540)
    );
    assert!(matches!(
        stream_frame_len(&[0x40, 0x00, 0x00, 0x40], 32),
        Err(StreamError::TooLong)
    ));
    assert!(matches!(
        stream_frame_len(&[0x80, 0, 0, 0], MAX_STREAM_FRAME),
        Err(StreamError::NotStun)
    ));
    assert!(matches!(
        stream_frame_len(&[0xc0, 0, 0, 0], MAX_STREAM_FRAME),
        Err(StreamError::NotStun)
    ));
    let mut not_stun = binding.raw.clone();
    not_stun[4] ^= 0xff;
    assert!(matches!(
        stream_frame_len(&not_stun, MAX_STREAM_FRAME),
        Err(StreamError::NotStun)
    ));
}

#[test]
fn dual_stack_allocation_opens_v4_and_v6_relays_and_refreshes_independently() {
    let mut h = Harness::new(ServerConfig {
        peer_policy: PeerPolicy::new()
            .allow("198.51.100.0/24".parse().unwrap())
            .allow("2001:db8:1::/48".parse().unwrap()),
        ..config()
    });
    h.fetch_nonce();
    // REQUESTED-ADDRESS-FAMILY + ADDITIONAL-ADDRESS-FAMILY together is 400 (RFC 8656 §7.2).
    let (r, _) = h.exchange(
        METHOD_ALLOCATE,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(REQUESTED_FAMILY_IPV4),
            Box::new(AdditionalAddressFamily(REQUESTED_FAMILY_IPV6)),
        ],
    );
    assert_eq!(code_of(&r), Some(400));

    // Dual-stack Allocate opens both IPv4 and IPv6 relays.
    let tid = TransactionId::new();
    let req = h.signed(
        METHOD_ALLOCATE,
        tid,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(AdditionalAddressFamily(REQUESTED_FAMILY_IPV6)),
        ],
    );
    let outs = h.input(&req);
    let opens: Vec<(RelayId, AddressFamily)> = outs
        .iter()
        .filter_map(|o| match *o {
            Output::OpenRelay { relay, family, .. } => Some((relay, family)),
            _ => None,
        })
        .collect();
    assert_eq!(opens.len(), 2);
    let r_v4 = opens
        .iter()
        .find(|(_, f)| *f == AddressFamily::Ipv4)
        .unwrap()
        .0;
    let r_v6 = opens
        .iter()
        .find(|(_, f)| *f == AddressFamily::Ipv6)
        .unwrap()
        .0;

    // Opening only v4 does not emit the success response yet.
    h.server.relay_opened(h.now, r_v4, Some(relayed_v4()));
    assert!(Harness::to_client(&h.drain(), h.tuple).is_empty());

    // Opening v6 emits the dual-stack success response with both XOR-RELAYED-ADDRESSes.
    h.server.relay_opened(h.now, r_v6, Some(relayed_v6()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert_eq!(sent.len(), 1);
    let resp = decode(&sent[0]);
    assert!(is_success(&resp, METHOD_ALLOCATE));
    let relayed_attrs: Vec<_> = resp
        .attributes
        .0
        .iter()
        .filter(|a| a.typ == ATTR_XOR_RELAYED_ADDRESS)
        .collect();
    assert_eq!(relayed_attrs.len(), 2);
    assert_eq!(
        h.server.relayed_addresses(&h.tuple),
        vec![relayed_v4(), relayed_v6()]
    );

    // Permissions work for both IPv4 and IPv6 peers.
    let v6_peer = addr("[2001:db8:1::7]:6000");
    assert!(is_success(
        &h.permit(&[peer(), v6_peer]),
        METHOD_CREATE_PERMISSION
    ));

    // Refresh with LIFETIME 0 for IPv6 closes only the IPv6 relay; IPv4 stays active.
    let (r, outs) = h.exchange(
        METHOD_REFRESH,
        vec![
            Box::new(REQUESTED_FAMILY_IPV6),
            Box::new(Lifetime(Duration::ZERO)),
        ],
    );
    assert!(is_success(&r, METHOD_REFRESH));
    assert!(
        outs.iter()
            .any(|o| matches!(o, Output::CloseRelay { relay } if *relay == r_v6))
    );
    assert_eq!(h.server.relayed_addresses(&h.tuple), vec![relayed_v4()]);
    assert_eq!(code_of(&h.permit(&[v6_peer])), Some(443));
}

#[test]
fn dual_stack_partial_failure_emits_address_error_code() {
    let mut h = Harness::new(ServerConfig {
        relay_ipv6: false,
        ..config()
    });
    h.fetch_nonce();
    let tid = TransactionId::new();
    let req = h.signed(
        METHOD_ALLOCATE,
        tid,
        vec![
            requested_transport(PROTO_UDP),
            Box::new(AdditionalAddressFamily(REQUESTED_FAMILY_IPV6)),
        ],
    );
    let outs = h.input(&req);
    let (r_v4, family) = outs
        .iter()
        .find_map(|o| match *o {
            Output::OpenRelay { relay, family, .. } => Some((relay, family)),
            _ => None,
        })
        .expect("v4 relay opened");
    assert_eq!(family, AddressFamily::Ipv4);

    h.server.relay_opened(h.now, r_v4, Some(relayed_v4()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    let resp = decode(&sent[0]);
    assert!(is_success(&resp, METHOD_ALLOCATE));
    let mut err_code = AddressErrorCode::default();
    err_code
        .get_from(&resp)
        .expect("ADDRESS-ERROR-CODE present");
    assert_eq!(err_code.family, REQUESTED_FAMILY_IPV6);
    assert_eq!(err_code.code, CODE_ADDR_FAMILY_NOT_SUPPORTED);
}

#[test]
fn rfc6062_tcp_allocation_connect_and_connection_bind_roundtrip() {
    let mut h = Harness::standard();
    h.server = h.server.with_tcp_relay(true);

    // TCP allocation over UDP is rejected with 400 (RFC 6062 §5.1).
    h.fetch_nonce();
    let (r, _) = h.exchange(METHOD_ALLOCATE, vec![requested_transport(PROTO_TCP)]);
    assert_eq!(code_of(&r), Some(400));

    // Switch to TCP control connection.
    h.tuple = tcp(client_addr());
    h.nonce.clear();
    h.fetch_nonce();
    let tid = TransactionId::new();
    let req = h.signed(METHOD_ALLOCATE, tid, vec![requested_transport(PROTO_TCP)]);
    let outs = h.input(&req);
    let relay = outs
        .iter()
        .find_map(|o| match *o {
            Output::OpenTcpRelay { relay, family, .. } => {
                assert_eq!(family, AddressFamily::Ipv4);
                Some(relay)
            }
            _ => None,
        })
        .expect("OpenTcpRelay emitted");
    h.server.relay_opened(h.now, relay, Some(relayed_v4()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert!(is_success(&decode(&sent[0]), METHOD_ALLOCATE));

    // Connect to permitted peer.
    let tid = TransactionId::new();
    let req = h.signed(METHOD_CONNECT, tid, vec![peer_attr(peer())]);
    let outs = h.input(&req);
    let cid = outs
        .iter()
        .find_map(|o| match *o {
            Output::ConnectPeer {
                relay: r,
                connection_id,
                peer: p,
                ..
            } => {
                assert_eq!(r, relay);
                assert_eq!(p, peer());
                Some(connection_id)
            }
            _ => None,
        })
        .expect("ConnectPeer emitted");

    // Duplicate Connect to the same peer gets 446 Connection Already Exists.
    let (dup, _) = h.exchange(METHOD_CONNECT, vec![peer_attr(peer())]);
    assert_eq!(code_of(&dup), Some(446));

    // Complete outbound peer TCP connect.
    h.server.peer_connect_result(h.now, h.tuple, cid, true);
    let sent = Harness::to_client(&h.drain(), h.tuple);
    let resp = decode(&sent[0]);
    assert!(is_success(&resp, METHOD_CONNECT));
    let mut got_cid = ConnectionId::default();
    got_cid.get_from(&resp).unwrap();
    assert_eq!(got_cid.0, cid);

    // Client opens a second TCP connection and sends ConnectionBind.
    let data_tuple = tcp(addr("192.0.2.1:40001"));
    let control_tuple = h.tuple;
    h.tuple = data_tuple;
    h.nonce.clear();
    h.fetch_nonce();
    let (bind_resp, bind_outs) =
        h.exchange(METHOD_CONNECTION_BIND, vec![Box::new(ConnectionId(cid))]);
    assert!(is_success(&bind_resp, METHOD_CONNECTION_BIND));
    assert!(bind_outs.iter().any(|o| matches!(
        *o,
        Output::BindDataConnection {
            data_tuple: dt,
            control_tuple: ct,
            relay: r,
            connection_id,
            peer: p,
        } if dt == data_tuple && ct == control_tuple && r == relay && connection_id == cid && p == peer()
    )));
    assert_eq!(h.server.metrics().tcp_connections_created, 1);
}

#[test]
fn rfc6062_inbound_peer_connection_emits_connection_attempt_and_expires_if_unbound() {
    let mut h = Harness::standard();
    h.server = h.server.with_tcp_relay(true);
    h.tuple = tcp(client_addr());
    h.fetch_nonce();
    let req = h.signed(
        METHOD_ALLOCATE,
        TransactionId::new(),
        vec![requested_transport(PROTO_TCP)],
    );
    let outs = h.input(&req);
    let relay = outs
        .iter()
        .find_map(|o| match *o {
            Output::OpenTcpRelay { relay, .. } => Some(relay),
            _ => None,
        })
        .unwrap();
    h.server.relay_opened(h.now, relay, Some(relayed_v4()));
    let _ = h.drain();

    // Unpermitted peer is rejected.
    assert!(h.server.peer_connected(h.now, relay, peer()).is_none());

    // Create permission and accept inbound peer TCP connection.
    assert!(is_success(&h.permit(&[peer()]), METHOD_CREATE_PERMISSION));
    let cid = h
        .server
        .peer_connected(h.now, relay, peer())
        .expect("accepted");
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert_eq!(sent.len(), 1);
    let ind = decode(&sent[0]);
    assert_eq!(
        ind.typ,
        MessageType::new(METHOD_CONNECTION_ATTEMPT, CLASS_INDICATION)
    );
    let mut got_cid = ConnectionId::default();
    got_cid.get_from(&ind).unwrap();
    assert_eq!(got_cid.0, cid);

    // Advance past 30 s bind timer -> emits ClosePeerConnection.
    h.now += Duration::from_secs(31);
    h.server.handle_timeout(h.now);
    let outs = h.drain();
    assert!(outs.iter().any(|o| matches!(
        *o,
        Output::ClosePeerConnection { relay: r, connection_id } if r == relay && connection_id == cid
    )));
    assert_eq!(h.server.metrics().tcp_connections_failed, 1);
}

#[test]
fn wrong_realm_is_rejected_with_401_and_pending_allocation_expires() {
    let mut h = Harness::new(ServerConfig {
        total_quota: 1,
        ..config()
    });
    h.server = h
        .server
        .with_pending_allocation_timeout(Duration::from_secs(5));
    h.fetch_nonce();

    // Wrong REALM is rejected with 401.
    let bad_realm_req = build_request(
        METHOD_ALLOCATE,
        TransactionId::new(),
        vec![requested_transport(PROTO_UDP)],
        Some((&h.username, "wrong.example", &h.nonce, &h.key, false)),
    );
    let (r, _) = h.exchange_raw(&bad_realm_req);
    assert_eq!(code_of(&r), Some(401));
    assert_eq!(h.server.metrics().auth_failures, 1);

    // Start an allocation and never call relay_opened -> expires after 5 s and frees quota.
    let _ = h.begin_allocate(vec![]);
    assert_eq!(h.server.allocation_count(), 1);
    h.now += Duration::from_secs(6);
    h.server.handle_timeout(h.now);
    let outs = h.drain();
    assert_eq!(h.server.allocation_count(), 0);
    assert!(outs.iter().any(|o| matches!(
        o,
        Output::Event(ServerEvent::AllocationDeleted {
            reason: DeleteReason::Expired,
            ..
        })
    )));
}

#[test]
fn password_algorithm_sha256_and_userhash_authentication() {
    let mut h = Harness::standard();
    h.server = h.server.with_username_anonymity(true);
    let challenge = h.fetch_nonce();
    let features = SecurityFeatures::from_nonce(&h.nonce).expect("RFC 8489 nonce cookie");
    assert!(features.password_algorithms());
    assert!(features.username_anonymity());
    let mut algs = PasswordAlgorithms::default();
    algs.get_from(&challenge)
        .expect("PASSWORD-ALGORITHMS in 401");
    assert_eq!(algs.0[0].algorithm, PASSWORD_ALGORITHM_SHA256);

    // Authenticate with USERHASH + PASSWORD-ALGORITHM(SHA-256) + MESSAGE-INTEGRITY-SHA256.
    let p = provider();
    let sha_key =
        long_term_key(PASSWORD_ALGORITHM_SHA256, USER, REALM, PASSWORD, p.crypto()).unwrap();
    let uh = Userhash::new(USER, REALM, p.crypto()).unwrap();
    let tid = TransactionId::new();
    let mut m = Message::new();
    m.build(&[
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
        Box::new(tid),
        Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        }),
        Box::new(uh),
        Box::new(TextAttribute::new(ATTR_REALM, REALM.to_owned())),
        Box::new(TextAttribute::new(ATTR_NONCE, h.nonce.clone())),
        Box::new(PasswordAlgorithm::new(PASSWORD_ALGORITHM_SHA256)),
        Box::new(MessageIntegritySha256::new_raw(sha_key, p.crypto())),
        Box::new(FINGERPRINT),
    ])
    .unwrap();
    let outs = h.input(&m.raw);
    let relay = outs
        .iter()
        .find_map(|o| match *o {
            Output::OpenRelay { relay, .. } => Some(relay),
            _ => None,
        })
        .expect("USERHASH + SHA-256 auth opens relay");
    h.server.relay_opened(h.now, relay, Some(relayed_v4()));
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert!(is_success(&decode(&sent[0]), METHOD_ALLOCATE));
}

#[test]
fn dont_fragment_and_icmp_relaying() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    assert!(is_success(&h.permit(&[peer()]), METHOD_CREATE_PERMISSION));

    // Send indication with DONT-FRAGMENT emits ToPeerDontFragment.
    let mut ind = Message::new();
    ind.build(&[
        Box::new(MessageType::new(METHOD_SEND, CLASS_INDICATION)),
        Box::new(TransactionId::new()),
        Box::new(PeerAddress {
            ip: peer().ip(),
            port: peer().port(),
        }),
        Box::new(Data(b"pmtu-probe".to_vec())),
        Box::new(crate::proto::dontfrag::DontFragmentAttr),
        Box::new(FINGERPRINT),
    ])
    .unwrap();
    let outs = h.input(&ind.raw);
    assert!(outs.iter().any(|o| matches!(
        o,
        Output::ToPeerDontFragment { relay: r, peer: p, data }
            if *r == relay && *p == peer() && data == b"pmtu-probe"
    )));

    // handle_icmp emits Data indication carrying ICMP attribute for permitted peer.
    let icmp = Icmp {
        icmp_type: 3,
        code: 4,
        error_data: 1280,
    };
    h.server.handle_icmp(h.now, relay, peer(), icmp);
    let sent = Harness::to_client(&h.drain(), h.tuple);
    assert_eq!(sent.len(), 1);
    let data_ind = decode(&sent[0]);
    assert_eq!(
        data_ind.typ,
        MessageType::new(METHOD_DATA, CLASS_INDICATION)
    );
    let mut got_icmp = Icmp::default();
    got_icmp.get_from(&data_ind).unwrap();
    assert_eq!(got_icmp, icmp);
    assert_eq!(h.server.metrics().icmp_indications, 1);
}

#[test]
fn channel_data_fast_path_matches_standard_relay() {
    let mut h = Harness::standard();
    let relay = h.allocate();
    assert!(is_success(&h.bind(0x4000, peer()), METHOD_CHANNEL_BIND));

    // channel_route returns the bound relay, peer, and expiry when max_bps == 0.
    let (r, p, valid_until) = h
        .server
        .channel_route(h.now, h.tuple, 0x4000)
        .expect("channel route must exist");
    assert_eq!(r, relay);
    assert_eq!(p, peer());
    assert!(valid_until > h.now);
    assert!(h.server.channel_route(h.now, h.tuple, 0x4001).is_none());

    // Zero-copy client -> peer relay_channel_data.
    let payload = b"hello-fast-path";
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    let (got_relay, got_peer, got_slice) = h
        .server
        .relay_channel_data(h.now, h.tuple, &frame)
        .expect("fast-path relay succeeds");
    assert_eq!(got_relay, relay);
    assert_eq!(got_peer, peer());
    assert_eq!(got_slice, payload);
    assert_eq!(h.server.metrics().packets_to_peers, 1);
    assert_eq!(h.server.metrics().bytes_to_peers, payload.len() as u64);
    assert!(
        h.drain().is_empty(),
        "fast path must not queue Output::ToPeer"
    );

    // Zero-alloc peer -> client relay_peer_into.
    let mut out = Vec::new();
    let got_tuple = h
        .server
        .relay_peer_into(h.now, relay, peer(), b"reply", &mut out)
        .expect("fast-path peer relay succeeds");
    assert_eq!(got_tuple, h.tuple);
    assert_eq!(&out[..4], &[0x40, 0x00, 0x00, 0x05]);
    assert_eq!(&out[4..], b"reply");
    assert_eq!(h.server.metrics().packets_to_clients, 1);

    // Expired time rejects channel_route and relay_channel_data.
    let expired = valid_until + Duration::from_secs(1);
    assert!(h.server.channel_route(expired, h.tuple, 0x4000).is_none());
    assert!(
        h.server
            .relay_channel_data(expired, h.tuple, &frame)
            .is_none()
    );

    // When max_bps > 0, channel_route disables bypass so bandwidth limits stay enforced.
    let mut limited_cfg = config();
    limited_cfg.max_bps = 1000;
    let mut hl = Harness::new(limited_cfg);
    let _ = hl.allocate();
    assert!(is_success(&hl.bind(0x4000, peer()), METHOD_CHANNEL_BIND));
    assert!(hl.server.channel_route(hl.now, hl.tuple, 0x4000).is_none());
}
