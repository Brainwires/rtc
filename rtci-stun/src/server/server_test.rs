use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypto::RTCCryptoProvider;

use super::*;
use crate::attributes::RawAttribute;
use crate::error_code::{CODE_UNKNOWN_ATTRIBUTE, ErrorCodeAttribute};
use crate::fingerprint::FINGERPRINT;
use crate::integrity::{MessageIntegrity, MessageIntegritySha256};
use crate::uattrs::UnknownAttributes;

fn provider() -> Arc<dyn RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider must be enabled for tests")
}

fn v4() -> SocketAddr {
    "198.51.100.7:40000".parse().unwrap()
}

fn v6() -> SocketAddr {
    "[2001:db8::7]:40001".parse().unwrap()
}

fn request(extra: Vec<Box<dyn Setter>>) -> Message {
    let mut setters: Vec<Box<dyn Setter>> =
        vec![Box::new(BINDING_REQUEST), Box::new(TransactionId::new())];
    setters.extend(extra);
    let mut m = Message::new();
    m.build(&setters).unwrap();
    m
}

fn decode(raw: &[u8]) -> Message {
    let mut m = Message::new();
    m.unmarshal_binary(raw).expect("the response decodes");
    m
}

fn mapped(m: &Message) -> String {
    let mut a = XorMappedAddress::default();
    a.get_from(m).expect("XOR-MAPPED-ADDRESS");
    a.to_string()
}

fn error_code(m: &Message) -> u16 {
    let mut e = ErrorCodeAttribute::default();
    e.get_from(m).expect("ERROR-CODE");
    e.code.0
}

/// RFC 5769 section 2.1: the sample request, byte for byte (an ICE check: PRIORITY,
/// ICE-CONTROLLED, USERNAME "evtj:h6vY", MESSAGE-INTEGRITY, FINGERPRINT).
#[rustfmt::skip]
const RFC5769_REQUEST: &[u8] = &[
    0x00, 0x01, 0x00, 0x58, 0x21, 0x12, 0xa4, 0x42,
    0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    0x80, 0x22, 0x00, 0x10,
    0x53, 0x54, 0x55, 0x4e, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e,
    0x74,
    0x00, 0x24, 0x00, 0x04, 0x6e, 0x00, 0x01, 0xff,
    0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36,
    0x00, 0x06, 0x00, 0x09,
    0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76, 0x59, 0x20, 0x20, 0x20,
    0x00, 0x08, 0x00, 0x14,
    0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e, 0xf2, 0xb5, 0xb2, 0xd3, 0xf2,
    0x49, 0xc1, 0xb5, 0x71, 0xa2,
    0x80, 0x28, 0x00, 0x04, 0xe5, 0x7a, 0x3b, 0xcf,
];

/// RFC 5769 section 2.2, up to MESSAGE-INTEGRITY: header, SOFTWARE "test vector" and
/// XOR-MAPPED-ADDRESS 192.0.2.1:32853. The RFC pads SOFTWARE with a space; this encoder pads
/// with zero (RFC 8489 section 14: any value), so the padding byte here is zero.
#[rustfmt::skip]
const RFC5769_IPV4_RESPONSE_HEAD: &[u8] = &[
    0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42,
    0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    0x80, 0x22, 0x00, 0x0b,
    0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x00,
    0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
];

/// RFC 5769 section 2.3, up to MESSAGE-INTEGRITY, likewise: XOR-MAPPED-ADDRESS
/// [2001:db8:1234:5678:11:2233:4455:6677]:32853.
#[rustfmt::skip]
const RFC5769_IPV6_RESPONSE_HEAD: &[u8] = &[
    0x01, 0x01, 0x00, 0x48, 0x21, 0x12, 0xa4, 0x42,
    0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    0x80, 0x22, 0x00, 0x0b,
    0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x00,
    0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47,
    0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9,
    0xd9,
];

// vector-set rfc5769-server: 3 cases
/// RFC 5769 sections 2.1 to 2.3 run through the server: with the sample's short-term
/// credentials (and ICE's PRIORITY known) the sample request is accepted, and the responses to
/// it from 192.0.2.1:32853 and [2001:db8:1234:5678:11:2233:4455:6677]:32853 are the RFC's
/// byte for byte up to MESSAGE-INTEGRITY, whose HMAC and the FINGERPRINT verify.
#[test]
fn test_rfc5769_sample_request_gets_the_sample_responses() {
    let provider = provider();
    let server = BindingServer::new()
        .with_software(Some("test vector".to_owned()))
        .unwrap()
        .with_known_attributes(&[ATTR_PRIORITY])
        .with_short_term_credentials("evtj:h6vY", "VOkJxbRl1RmTxUk/WvJxBt", provider.clone())
        .unwrap();
    for (source, head) in [
        ("192.0.2.1:32853", RFC5769_IPV4_RESPONSE_HEAD),
        (
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853",
            RFC5769_IPV6_RESPONSE_HEAD,
        ),
    ] {
        let response = server
            .handle(RFC5769_REQUEST, source.parse().unwrap())
            .expect("the sample request is answered");
        assert_eq!(&response[..head.len()], head, "from {source}");
        let m = decode(&response);
        assert_eq!(m.typ, BINDING_SUCCESS);
        // OpaqueString leaves this ASCII password as it is: the key is its bytes.
        let valid = Validator::new()
            .require_fingerprint()
            .authenticate(&m, b"VOkJxbRl1RmTxUk/WvJxBt", provider.crypto())
            .expect("the response's integrity and FINGERPRINT verify");
        assert_eq!(mapped(&valid), source);
        assert!(!m.contains(ATTR_USERNAME), "a response carries no USERNAME");
    }
}

/// Without ICE's attributes known, the same request is answered 420 listing PRIORITY, the one
/// comprehension-required attribute STUN itself does not define, with integrity.
#[test]
fn test_rfc5769_sample_request_without_ice_attributes_is_answered_420() {
    let provider = provider();
    let server = BindingServer::new()
        .with_short_term_credentials("evtj:h6vY", "VOkJxbRl1RmTxUk/WvJxBt", provider.clone())
        .unwrap();
    let m = decode(&server.handle(RFC5769_REQUEST, v4()).unwrap());
    assert_eq!(m.typ, BINDING_ERROR);
    assert_eq!(error_code(&m), CODE_UNKNOWN_ATTRIBUTE.0);
    let mut unknown = UnknownAttributes(vec![]);
    unknown.get_from(&m).unwrap();
    assert_eq!(unknown.0, vec![ATTR_PRIORITY]);
    assert!(m.contains(ATTR_MESSAGE_INTEGRITY));
}

#[test]
fn test_binding_request_is_answered_with_the_source_ipv4_and_ipv6() {
    let server = BindingServer::new();
    for source in [v4(), v6()] {
        let req = request(vec![]);
        let m = decode(&server.handle(&req.raw, source).unwrap());
        assert_eq!(m.typ, BINDING_SUCCESS);
        assert_eq!(m.transaction_id, req.transaction_id);
        assert_eq!(mapped(&m), source.to_string());
        assert_eq!(
            TextAttribute::get_from_as(&m, ATTR_SOFTWARE).unwrap().text,
            DEFAULT_SOFTWARE
        );
        FINGERPRINT.check(&m).expect("FINGERPRINT is right");
        assert_eq!(m.attributes.0.last().unwrap().typ, ATTR_FINGERPRINT);
        assert!(!m.contains(ATTR_MAPPED_ADDRESS));
    }
}

#[test]
fn test_an_ipv4_mapped_source_is_reported_as_ipv4() {
    let server = BindingServer::new();
    let source: SocketAddr = "[::ffff:198.51.100.7]:40000".parse().unwrap();
    let m = decode(&server.handle(&request(vec![]).raw, source).unwrap());
    assert_eq!(mapped(&m), "198.51.100.7:40000");
}

#[test]
fn test_software_can_be_turned_off_and_is_bounded() {
    let server = BindingServer::new().with_software(None).unwrap();
    let m = decode(&server.handle(&request(vec![]).raw, v4()).unwrap());
    assert!(!m.contains(ATTR_SOFTWARE));
    assert!(
        BindingServer::new()
            .with_software(Some("x".repeat(200)))
            .is_err()
    );
}

/// The success response is header, SOFTWARE, XOR-MAPPED-ADDRESS and FINGERPRINT whatever the
/// request carries: a large request is not echoed back, and the largest answer (IPv6, the
/// default SOFTWARE) is 60 bytes.
#[test]
fn test_the_response_never_carries_the_requests_attributes() {
    let server = BindingServer::new();
    let padding = RawAttribute {
        typ: AttrType(0x8123),
        length: 0,
        value: vec![0x55; 1200],
    };
    let req = request(vec![Box::new(padding)]);
    let response = server.handle(&req.raw, v6()).unwrap();
    assert_eq!(response.len(), 20 + 24 + 8 + 8);
    let m = decode(&response);
    assert!(
        !m.contains(AttrType(0x8123)),
        "comprehension-optional ignored"
    );
    assert_eq!(server.handle(&request(vec![]).raw, v4()).unwrap().len(), 48);
}

#[test]
fn test_unknown_comprehension_required_attributes_are_answered_420() {
    let server = BindingServer::new();
    let req = request(vec![
        Box::new(RawAttribute {
            typ: AttrType(0x0003), // CHANGE-REQUEST (RFC 5780): not supported here
            length: 0,
            value: vec![0, 0, 0, 6],
        }),
        Box::new(RawAttribute {
            typ: AttrType(0x7f01),
            length: 0,
            value: vec![1, 2, 3, 4],
        }),
    ]);
    let m = decode(&server.handle(&req.raw, v4()).unwrap());
    assert_eq!(m.typ, BINDING_ERROR);
    assert_eq!(m.transaction_id, req.transaction_id);
    assert_eq!(error_code(&m), 420);
    let mut unknown = UnknownAttributes(vec![]);
    unknown.get_from(&m).unwrap();
    assert_eq!(unknown.0, vec![AttrType(0x0003), AttrType(0x7f01)]);
    FINGERPRINT.check(&m).unwrap();
    assert!(!m.contains(ATTR_XORMAPPED_ADDRESS));

    let known = BindingServer::new().with_known_attributes(&[AttrType(0x0003), AttrType(0x7f01)]);
    let m = decode(&known.handle(&req.raw, v4()).unwrap());
    assert_eq!(m.typ, BINDING_SUCCESS);
}

#[test]
fn test_what_is_not_a_binding_request_is_dropped() {
    let server = BindingServer::new();
    let good = request(vec![Box::new(FINGERPRINT)]).raw;

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("short", good[..19].to_vec()),
        ("not STUN", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()),
        ("trailing bytes", [&good[..], &[0, 0, 0, 0]].concat()),
        ("truncated", good[..good.len() - 4].to_vec()),
    ];
    let mut cookie = good.clone();
    cookie[4] ^= 1;
    cases.push(("wrong magic cookie", cookie));
    let mut bits = good.clone();
    bits[0] |= 0x40;
    cases.push(("first two bits set", bits));
    let mut fingerprint = good.clone();
    let last = fingerprint.len() - 1;
    fingerprint[last] ^= 1;
    cases.push(("wrong FINGERPRINT", fingerprint));
    // RFC 3489: no magic cookie (a random transaction id in its place).
    let mut classic = good[..20].to_vec();
    classic[2..4].copy_from_slice(&[0, 0]);
    classic[4..8].copy_from_slice(&[1, 2, 3, 4]);
    cases.push(("RFC 3489 request", classic));
    for typ in [
        MessageType::new(METHOD_BINDING, CLASS_INDICATION),
        BINDING_SUCCESS,
        BINDING_ERROR,
        MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST),
    ] {
        let mut m = Message::new();
        m.build(&[Box::new(typ), Box::new(TransactionId::new())])
            .unwrap();
        cases.push(("another type", m.raw));
    }
    for (what, input) in cases {
        assert_eq!(server.handle(&input, v4()), None, "{what}");
    }
}

fn credentialed() -> (BindingServer, Arc<dyn RTCCryptoProvider>) {
    let provider = provider();
    let server = BindingServer::new()
        .with_short_term_credentials("alice", "secret", provider.clone())
        .unwrap();
    (server, provider)
}

#[test]
fn test_short_term_credentials_missing_parts_are_400_and_wrong_ones_401() {
    let (server, provider) = credentialed();
    let crypto = provider.crypto();
    let user = |name: &str| -> Box<dyn Setter> {
        Box::new(TextAttribute::new(ATTR_USERNAME, name.to_owned()))
    };
    let mi = |password: &str| -> Box<dyn Setter + '_> {
        Box::new(MessageIntegrity::short_term(password, crypto).unwrap())
    };
    let cases: Vec<(&str, Vec<u8>, u16)> = vec![
        ("no USERNAME, no integrity", request(vec![]).raw, 400),
        ("no integrity", request(vec![user("alice")]).raw, 400),
        (
            "no USERNAME",
            {
                let mut m = Message::new();
                m.build(&[
                    Box::new(BINDING_REQUEST),
                    Box::new(TransactionId::new()),
                    mi("secret"),
                ])
                .unwrap();
                m.raw
            },
            400,
        ),
        (
            "another user",
            {
                let mut m = Message::new();
                m.build(&[
                    Box::new(BINDING_REQUEST),
                    Box::new(TransactionId::new()),
                    user("mallory"),
                    mi("secret"),
                ])
                .unwrap();
                m.raw
            },
            401,
        ),
        (
            "wrong password",
            {
                let mut m = Message::new();
                m.build(&[
                    Box::new(BINDING_REQUEST),
                    Box::new(TransactionId::new()),
                    user("alice"),
                    mi("guess"),
                ])
                .unwrap();
                m.raw
            },
            401,
        ),
    ];
    for (what, raw, code) in cases {
        let m = decode(
            &server
                .handle(&raw, v4())
                .unwrap_or_else(|| panic!("{what}")),
        );
        assert_eq!(m.typ, BINDING_ERROR, "{what}");
        assert_eq!(error_code(&m), code, "{what}");
        assert!(!m.contains(ATTR_MESSAGE_INTEGRITY), "{what}: no integrity");
        assert!(!m.contains(ATTR_MESSAGE_INTEGRITY_SHA256), "{what}");
        assert!(!m.contains(ATTR_USERNAME), "{what}");
        assert!(!m.contains(ATTR_XORMAPPED_ADDRESS), "{what}");
    }
}

#[test]
fn test_short_term_success_carries_the_requests_integrity_algorithm() {
    let (server, provider) = credentialed();
    let crypto = provider.crypto();
    let key = b"secret";

    let mut sha1 = Message::new();
    sha1.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(TextAttribute::new(ATTR_USERNAME, "alice".to_owned())),
        Box::new(MessageIntegrity::short_term("secret", crypto).unwrap()),
        Box::new(FINGERPRINT),
    ])
    .unwrap();
    let m = decode(&server.handle(&sha1.raw, v4()).unwrap());
    assert_eq!(m.typ, BINDING_SUCCESS);
    assert!(!m.contains(ATTR_MESSAGE_INTEGRITY_SHA256));
    let valid = Validator::new()
        .require_fingerprint()
        .authenticate_with(&m, IntegrityAlgorithm::Sha1, key, crypto)
        .expect("MESSAGE-INTEGRITY verifies");
    assert_eq!(mapped(&valid), v4().to_string());

    let mut sha256 = Message::new();
    sha256
        .build(&[
            Box::new(BINDING_REQUEST),
            Box::new(TransactionId::new()),
            Box::new(TextAttribute::new(ATTR_USERNAME, "alice".to_owned())),
            Box::new(MessageIntegritySha256::short_term("secret", crypto).unwrap()),
        ])
        .unwrap();
    let m = decode(&server.handle(&sha256.raw, v6()).unwrap());
    assert_eq!(m.typ, BINDING_SUCCESS);
    assert!(!m.contains(ATTR_MESSAGE_INTEGRITY));
    Validator::new()
        .authenticate_with(&m, IntegrityAlgorithm::Sha256, key, crypto)
        .expect("MESSAGE-INTEGRITY-SHA256 verifies");
}

#[test]
fn test_stream_message_len_frames_stun_over_tcp() {
    let m = request(vec![Box::new(FINGERPRINT)]).raw;
    let max = DEFAULT_MAX_STREAM_MESSAGE;
    assert_eq!(stream_message_len(&m[..19], max).unwrap(), None);
    assert_eq!(stream_message_len(&m[..20], max).unwrap(), Some(m.len()));
    let two = [&m[..], &m[..]].concat();
    assert_eq!(stream_message_len(&two, max).unwrap(), Some(m.len()));
    assert!(matches!(
        stream_message_len(&m, m.len() - 1),
        Err(crate::Error::TooLong)
    ));
    assert!(matches!(
        stream_message_len(b"GET / HTTP/1.1\r\nHost: x", max),
        Err(crate::Error::NotStun)
    ));
    let mut odd = m.clone();
    odd[3] |= 1;
    assert!(matches!(
        stream_message_len(&odd, max),
        Err(crate::Error::NotStun)
    ));
}

#[test]
fn test_token_bucket_bursts_then_refills_at_its_rate() {
    let t0 = Instant::now();
    let mut bucket = TokenBucket::new(3, 2, t0);
    assert!(bucket.try_take(t0));
    assert!(bucket.try_take(t0));
    assert!(bucket.try_take(t0));
    assert!(!bucket.try_take(t0));
    assert!(!bucket.try_take(t0 + Duration::from_millis(400)));
    assert!(bucket.try_take(t0 + Duration::from_millis(500)));
    // Time that goes backwards adds nothing and breaks nothing.
    assert!(!bucket.try_take(t0));
    assert!(!bucket.is_full(t0 + Duration::from_millis(1000)));
    assert!(bucket.is_full(t0 + Duration::from_secs(2)));
    // Never more than the burst.
    let later = t0 + Duration::from_secs(3600);
    for _ in 0..3 {
        assert!(bucket.try_take(later));
    }
    assert!(!bucket.try_take(later));
}

#[test]
fn test_per_source_limiter_keys_sources_and_bounds_its_table() {
    let t0 = Instant::now();
    let mut limiter = PerSourceRateLimiter::new(2, 1, 2);
    let a: SocketAddr = "198.51.100.1:1000".parse().unwrap();
    let a_other_port: SocketAddr = "198.51.100.1:2000".parse().unwrap();
    assert!(limiter.allow(a, t0));
    assert!(limiter.allow(a_other_port, t0), "same IP, same bucket");
    assert!(!limiter.allow(a, t0));

    // IPv6 sources in one /64 share a bucket.
    let b1: SocketAddr = "[2001:db8:0:1::1]:1".parse().unwrap();
    let b2: SocketAddr = "[2001:db8:0:1:ffff::2]:2".parse().unwrap();
    assert!(limiter.allow(b1, t0));
    assert!(limiter.allow(b2, t0));
    assert!(!limiter.allow(b1, t0));
    assert_eq!(limiter.tracked(), 2);

    // The table is full: a new source is refused until a tracked one has refilled.
    let c: SocketAddr = "203.0.113.9:1".parse().unwrap();
    assert!(!limiter.allow(c, t0));
    assert!(
        !limiter.allow(c, t0 + Duration::from_millis(500)),
        "one sweep a second"
    );
    assert!(limiter.allow(c, t0 + Duration::from_secs(3)));
    assert_eq!(limiter.tracked(), 1);
}

/// Input that gets no answer does not reach the limiter; a request that would be answered
/// and is refused gets nothing.
#[test]
fn test_handle_limited_consults_the_limiter_only_for_answers() {
    let t0 = Instant::now();
    let server = BindingServer::new();
    let mut limiter = PerSourceRateLimiter::new(1, 1, 16);
    for _ in 0..10 {
        assert_eq!(
            server.handle_limited(b"not stun at all, not at all", v4(), t0, &mut limiter),
            None
        );
    }
    assert_eq!(limiter.tracked(), 0);
    let req = request(vec![]).raw;
    assert!(
        server
            .handle_limited(&req, v4(), t0, &mut limiter)
            .is_some()
    );
    assert!(
        server
            .handle_limited(&req, v4(), t0, &mut limiter)
            .is_none()
    );
    assert!(
        server
            .handle_limited(&req, v6(), t0, &mut limiter)
            .is_some()
    );
    assert!(
        server
            .handle_limited(&req, v4(), t0 + Duration::from_secs(1), &mut limiter)
            .is_some()
    );
}
