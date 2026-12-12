use super::*;

#[test]
fn test_parse_url_success() -> Result<()> {
    let tests = vec![
        (
            "stun:google.de",
            "stun:google.de:3478",
            SchemeType::Stun,
            false,
            "google.de",
            3478,
            ProtoType::Udp,
        ),
        (
            "stun:google.de:1234",
            "stun:google.de:1234",
            SchemeType::Stun,
            false,
            "google.de",
            1234,
            ProtoType::Udp,
        ),
        (
            "stuns:google.de",
            "stuns:google.de:5349",
            SchemeType::Stuns,
            true,
            "google.de",
            5349,
            ProtoType::Tcp,
        ),
        (
            "stun:[::1]:123",
            "stun:[::1]:123",
            SchemeType::Stun,
            false,
            "::1",
            123,
            ProtoType::Udp,
        ),
        (
            "turn:google.de",
            "turn:google.de:3478?transport=udp",
            SchemeType::Turn,
            false,
            "google.de",
            3478,
            ProtoType::Udp,
        ),
        (
            "turns:google.de",
            "turns:google.de:5349?transport=tcp",
            SchemeType::Turns,
            true,
            "google.de",
            5349,
            ProtoType::Tcp,
        ),
        (
            "turn:google.de?transport=udp",
            "turn:google.de:3478?transport=udp",
            SchemeType::Turn,
            false,
            "google.de",
            3478,
            ProtoType::Udp,
        ),
        (
            "turns:google.de?transport=tcp",
            "turns:google.de:5349?transport=tcp",
            SchemeType::Turns,
            true,
            "google.de",
            5349,
            ProtoType::Tcp,
        ),
    ];

    for (
        raw_url,
        expected_url_string,
        expected_scheme,
        expected_secure,
        expected_host,
        expected_port,
        expected_proto,
    ) in tests
    {
        let url = Url::parse_url(raw_url)?;

        assert_eq!(url.scheme, expected_scheme, "testCase: {raw_url:?}");
        assert_eq!(
            expected_url_string,
            url.to_string(),
            "testCase: {raw_url:?}"
        );
        assert_eq!(url.is_secure(), expected_secure, "testCase: {raw_url:?}");
        assert_eq!(url.host, expected_host, "testCase: {raw_url:?}");
        assert_eq!(url.port, expected_port, "testCase: {raw_url:?}");
        assert_eq!(url.proto, expected_proto, "testCase: {raw_url:?}");
    }

    Ok(())
}

#[test]
fn test_parse_url_failure() -> Result<()> {
    let tests = vec![
        ("", Error::ErrSchemeType),
        (
            ":::",
            Error::UrlParse(url::ParseError::RelativeUrlWithoutBase),
        ),
        ("stun:[::1]:123:", Error::ErrPort),
        ("stun:[::1]:123a", Error::ErrPort),
        ("google.de", Error::ErrSchemeType),
        ("stun:", Error::ErrHost),
        ("stun:google.de:abc", Error::ErrPort),
        ("stun:google.de?transport=udp", Error::ErrStunQuery),
        ("stuns:google.de?transport=udp", Error::ErrStunQuery),
        ("turn:google.de?trans=udp", Error::ErrInvalidQuery),
        ("turns:google.de?trans=udp", Error::ErrInvalidQuery),
        (
            "turns:google.de?transport=udp&another=1",
            Error::ErrInvalidQuery,
        ),
        ("turn:google.de?transport=ip", Error::ErrProtoType),
    ];

    for (raw_url, expected_err) in tests {
        let result = Url::parse_url(raw_url);
        if let Err(err) = result {
            assert_eq!(
                err.to_string(),
                expected_err.to_string(),
                "testCase: '{raw_url}', expected err '{expected_err}', but got err '{err}'"
            );
        } else {
            panic!("expected error, but got ok");
        }
    }

    Ok(())
}

/// An IPv6 host is written in brackets, with or without a `::` in it, so the text parses back.
#[test]
fn test_ipv6_host_is_written_in_brackets() {
    for host in ["2001:db8:1:2:3:4:5:6", "2001:db8::1", "::1"] {
        let url = Url {
            scheme: SchemeType::Stun,
            host: host.to_owned(),
            port: 3478,
            username: String::new(),
            password: String::new(),
            proto: ProtoType::Udp,
            explicit_port: true,
        };
        assert_eq!(url.to_string(), format!("stun:[{host}]:3478"));
        let parsed = Url::parse_url(&url.to_string()).unwrap();
        assert_eq!(parsed.host, host);
        assert_eq!(parsed.port, 3478);
    }
}

/// RFC 8489 section 8.1: "A 'stuns' URI containing an IP address MUST be rejected" (the
/// certificate is checked against a name); `parse_url_lenient` takes it, as browsers do. A
/// `stun` URI may name an address.
#[test]
fn test_a_stuns_url_with_an_ip_address_is_rejected() -> Result<()> {
    for raw in [
        "stuns:192.0.2.1",
        "stuns:192.0.2.1:5349",
        "stuns:[2001:db8::1]:5349",
    ] {
        assert!(matches!(Url::parse_url(raw), Err(Error::ErrHost)), "{raw}");
        assert_eq!(
            Url::parse_url_lenient(raw)?.scheme,
            SchemeType::Stuns,
            "{raw}"
        );
    }
    assert_eq!(Url::parse_url("stun:192.0.2.1")?.host, "192.0.2.1");
    assert_eq!(Url::parse_url("stuns:example.org")?.host, "example.org");
    Ok(())
}

/// RFC 5928 section 3, RFC 7064 section 3.2: whether the URI gives the port decides how the
/// server is found (SRV / NAPTR without one), so the parser records it.
#[test]
fn the_parser_records_whether_the_port_was_given() {
    for (raw, explicit, port) in [
        ("stun:stun.example.org", false, 3478),
        ("stun:stun.example.org:3478", true, 3478),
        ("turns:turn.example.org?transport=tcp", false, 5349),
        ("turn:turn.example.org:443?transport=tcp", true, 443),
        ("stuns:stun.example.org", false, 5349),
        ("stun:[2001:db8::1]", false, 3478),
    ] {
        let url = Url::parse_url(raw).unwrap();
        assert_eq!((url.explicit_port, url.port), (explicit, port), "{raw}");
    }
}
