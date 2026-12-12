//! A forged ChangeCipherSpec (sec-9). The handshake's ChangeCipherSpec is sent under the cipher
//! state it changes from (RFC 5246 section 7.1): in DTLS 1.2 it is an epoch-0 record, and this
//! stack does not renegotiate, so no ChangeCipherSpec of a later epoch is ever the peer's. One
//! that claims a protected epoch has to authenticate like any other record of that epoch, and
//! one that does not is invalid and silently discarded (RFC 6347 sections 4.1.2.1 and 4.1.2.7):
//! no alert, no failure, no move of the replay window, no effect on the newest authenticated
//! record that RFC 9146 section 6 address migration compares against. The record ciphers used
//! to hand a ChangeCipherSpec back unopened, so one forged at the current epoch counted as
//! authenticated: with any body but `01` it drew a fatal decode_error and ended the association;
//! with `01` and the largest sequence number it pinned the newest authenticated record, so the
//! association could never follow its peer to a new address.
//!
//! Every DTLS 1.2 cipher family (AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM-8, AES-CBC), the
//! PSK suites, both roles, with and without connection ids, after a full and after a resumed
//! handshake, and during the handshake.

use crate::cipher_suite::CipherSuiteId;
use crate::config::{ConfigBuilder, DtlsVersion};
use crate::content::ContentType;
use crate::dtls13::handshake_test::{
    Pair, application_data, client_addr, client_builder, provider, server_addr, server_builder,
    take,
};
use crate::endpoint::Endpoint;
use crate::error::Result;
use crate::session::{MemorySessionCache, MemorySessionStore};
use bytes::BytesMut;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

const CERTIFICATE_SUITES: [CipherSuiteId; 5] = [
    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Ccm,
    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Ccm_8,
    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
];

const PSK_SUITES: [CipherSuiteId; 3] = [
    CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256,
    CipherSuiteId::Tls_Psk_With_Aes_128_Ccm,
    CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8,
];

/// The largest DTLS record sequence number (48 bits).
const LAST_SEQUENCE_NUMBER: u64 = (1 << 48) - 1;

const TLS12_CID: u8 = 25;

fn psk(_identity_hint: &[u8]) -> Result<Vec<u8>> {
    Ok(vec![0xab, 0xcd, 0xef])
}

fn is_psk(suite: CipherSuiteId) -> bool {
    PSK_SUITES.contains(&suite)
}

/// A DTLS 1.2 client and server that offer only `suite`, with `connection_id` asked for on
/// both sides.
fn builders(suite: CipherSuiteId, connection_id: Option<usize>) -> (ConfigBuilder, ConfigBuilder) {
    let (client, server) = if is_psk(suite) {
        (
            client_builder()
                .with_psk(Some(Arc::new(psk)))
                .with_psk_identity_hint(Some(b"sec-9".to_vec())),
            ConfigBuilder::default()
                .with_crypto_provider(provider())
                .with_psk(Some(Arc::new(psk))),
        )
    } else {
        (client_builder(), server_builder())
    };
    let dtls12 = |builder: ConfigBuilder| {
        builder
            .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
            .with_cipher_suites(vec![suite])
            .with_connection_id(connection_id)
    };
    (dtls12(client), dtls12(server))
}

fn completed(suite: CipherSuiteId, connection_id: Option<usize>) -> Result<Pair> {
    let (client, server) = builders(suite, connection_id);
    Ok(Pair::new(client, server)?.complete())
}

/// A ChangeCipherSpec record in the ordinary DTLS 1.2 format: content type 20, DTLS 1.2,
/// `epoch`, `sequence_number`, then `body` (a genuine one is the single byte 1).
fn change_cipher_spec(epoch: u16, sequence_number: u64, body: &[u8]) -> BytesMut {
    let mut record = vec![ContentType::ChangeCipherSpec as u8, 0xfe, 0xfd];
    record.extend_from_slice(&epoch.to_be_bytes());
    record.extend_from_slice(&sequence_number.to_be_bytes()[2..]);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(body);
    BytesMut::from(&record[..])
}

/// A `tls12_cid` record under `connection_id` (RFC 9146 section 4) whose protected part is
/// `body`: what anyone who saw the association's records can address to it.
fn tls12_cid_record(connection_id: &[u8], sequence_number: u64, body: &[u8]) -> BytesMut {
    let mut record = vec![TLS12_CID, 0xfe, 0xfd, 0x00, 0x01];
    record.extend_from_slice(&sequence_number.to_be_bytes()[2..]);
    record.extend_from_slice(connection_id);
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(body);
    BytesMut::from(&record[..])
}

/// The forged ChangeCipherSpecs: every body (malformed `02`, the genuine `01`, empty, longer
/// than one byte with a valid or an invalid first byte) at the current epoch, the epoch before
/// (0), the next (2) and the last (65535), each with a fresh sequence number far ahead of the
/// genuine records; and the genuine body at the current epoch with the largest sequence number.
fn forgeries() -> Vec<(String, BytesMut)> {
    let bodies: [(&str, Vec<u8>); 5] = [
        ("malformed body 02", vec![0x02]),
        ("valid body 01", vec![0x01]),
        ("empty body", vec![]),
        ("48-byte body starting 01", vec![0x01; 48]),
        ("300-byte body of 02", vec![0x02; 300]),
    ];
    let mut forged = vec![];
    let mut sequence_number = 1_000_000;
    for epoch in [1u16, 0, 2, u16::MAX] {
        for (name, body) in &bodies {
            forged.push((
                format!("ChangeCipherSpec, epoch {epoch}, {name}"),
                change_cipher_spec(epoch, sequence_number, body),
            ));
            sequence_number += 1;
        }
    }
    forged.push((
        "ChangeCipherSpec, epoch 1, body 01, the largest sequence number".to_owned(),
        change_cipher_spec(1, LAST_SEQUENCE_NUMBER, &[0x01]),
    ));
    forged
}

/// The victim of a forgery and the peer it is associated with: the server (its peer is the
/// client), or the client.
struct Sides<'a> {
    now: Instant,
    victim: &'a mut Endpoint,
    victim_addr: SocketAddr,
    sender: &'a mut Endpoint,
    sender_addr: SocketAddr,
}

fn sides(pair: &mut Pair, into_server: bool) -> Sides<'_> {
    if into_server {
        Sides {
            now: pair.now,
            victim: &mut pair.server,
            victim_addr: server_addr(),
            sender: &mut pair.client,
            sender_addr: client_addr(),
        }
    } else {
        Sides {
            now: pair.now,
            victim: &mut pair.client,
            victim_addr: client_addr(),
            sender: &mut pair.server,
            sender_addr: server_addr(),
        }
    }
}

/// What a discarded record must leave as it was.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    newest_authenticated_record: Option<(u16, u64)>,
    authenticated_records: u64,
    remote_epoch: u16,
    failed: bool,
}

fn snapshot(endpoint: &mut Endpoint, peer: SocketAddr, what: &str) -> Snapshot {
    let conn = endpoint
        .connection_mut(&peer)
        .unwrap_or_else(|| panic!("{what}: the association is gone"));
    Snapshot {
        newest_authenticated_record: conn.newest_authenticated_record,
        authenticated_records: conn.authenticated_records,
        remote_epoch: conn.state.remote_epoch,
        failed: conn.is_failed(),
    }
}

/// Reads `forged` at `victim` from `peer` and checks it was discarded: no error, no event, no
/// datagram sent (no alert), the association still there and in the state it was in.
fn assert_discarded(
    now: Instant,
    victim: &mut Endpoint,
    peer: SocketAddr,
    forged: BytesMut,
    what: &str,
) {
    let before = snapshot(victim, peer, what);
    match victim.read(now, peer, None, forged) {
        Ok(events) => assert!(
            events.is_empty(),
            "{what}: reported as {} event(s)",
            events.len()
        ),
        Err(err) => panic!("{what}: the read failed: {err}"),
    }
    let answered = take(victim);
    assert!(
        answered.is_empty(),
        "{what}: answered with {} datagram(s), first bytes {:?}",
        answered.len(),
        answered
            .iter()
            .map(|d| d.first().copied())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        snapshot(victim, peer, what),
        before,
        "{what}: changed the association"
    );
}

/// Injects `forged` into one side of a completed association, then checks the association
/// still carries data both ways, and that the replay window did not move: a genuine record
/// sent before one already read, still inside the window, is delivered after the forgeries.
fn inject_after_handshake(
    pair: &mut Pair,
    into_server: bool,
    forged: Vec<(String, BytesMut)>,
    label: &str,
) -> Result<()> {
    let role = if into_server { "server" } else { "client" };
    let s = sides(pair, into_server);
    s.sender.write(s.now, s.victim_addr, b"older")?;
    let older = take(s.sender);
    s.sender.write(s.now, s.victim_addr, b"newer")?;
    let newer = take(s.sender);
    let mut delivered = vec![];
    for datagram in newer {
        delivered.extend(s.victim.read(s.now, s.sender_addr, None, datagram)?);
    }
    assert_eq!(application_data(&delivered), vec![b"newer".to_vec()]);

    for (name, record) in forged {
        assert_discarded(
            s.now,
            s.victim,
            s.sender_addr,
            record,
            &format!("{label}, into the {role}: {name}"),
        );
    }

    let mut delivered = vec![];
    for datagram in older {
        delivered.extend(s.victim.read(s.now, s.sender_addr, None, datagram)?);
    }
    assert_eq!(
        application_data(&delivered),
        vec![b"older".to_vec()],
        "{label}, into the {role}: a record inside the replay window was refused after the \
         forgeries"
    );

    assert_eq!(
        pair.client_sends(b"up"),
        vec![b"up".to_vec()],
        "{label}, into the {role}"
    );
    assert_eq!(
        pair.server_sends(b"down"),
        vec![b"down".to_vec()],
        "{label}, into the {role}"
    );
    assert!(
        pair.client_error.is_none() && pair.server_error.is_none(),
        "{label}, into the {role}: {:?} {:?}",
        pair.client_error,
        pair.server_error
    );
    Ok(())
}

/// RFC 6347 4.1.2.7, RFC 5246 7.1: after the handshake a forged ChangeCipherSpec, at any
/// epoch and with any body, is discarded without an alert by either side, for every cipher
/// family and the PSK suites, and the association goes on.
#[test]
fn a_forged_change_cipher_spec_does_not_end_an_established_association() -> Result<()> {
    for suite in CERTIFICATE_SUITES.into_iter().chain(PSK_SUITES) {
        for into_server in [true, false] {
            let mut pair = completed(suite, None)?;
            inject_after_handshake(&mut pair, into_server, forgeries(), &format!("{suite}"))?;
        }
    }
    Ok(())
}

/// RFC 9146 section 3: once connection ids are in use, a protected record without the id is
/// invalid; a ChangeCipherSpec is no exception. A forged `tls12_cid` record under the right id
/// fails authentication and is discarded too.
#[test]
fn with_connection_ids_a_forged_change_cipher_spec_does_not_end_the_association() -> Result<()> {
    for suite in CERTIFICATE_SUITES.into_iter().chain(PSK_SUITES) {
        for into_server in [true, false] {
            let mut pair = completed(suite, Some(4))?;
            let peer = if into_server {
                client_addr()
            } else {
                server_addr()
            };
            let victim = if into_server {
                &mut pair.server
            } else {
                &mut pair.client
            };
            let connection_id = victim
                .connection_mut(&peer)
                .and_then(|conn| conn.state.receive_connection_id().map(<[u8]>::to_vec))
                .expect("a connection id was negotiated");
            // A protected record without the id is not this association's: it is discarded
            // before it is opened, so it is not even counted as a record that failed
            // authentication (`invalid_records`, what `with_invalid_record_limit` bounds).
            let invalid_before = victim.connection_mut(&peer).unwrap().invalid_records;
            for (n, body) in [vec![0x01], vec![0x02], vec![]].into_iter().enumerate() {
                assert_discarded(
                    pair.now,
                    victim,
                    peer,
                    change_cipher_spec(1, 3_000_000 + n as u64, &body),
                    &format!("{suite}: ChangeCipherSpec without the connection id"),
                );
            }
            assert_eq!(
                victim.connection_mut(&peer).unwrap().invalid_records,
                invalid_before,
                "{suite}: a ChangeCipherSpec without the connection id was opened as this \
                 association's record"
            );
            let mut forged = forgeries();
            for (n, body) in [vec![0x01], vec![0x02], vec![0x5a; 40]]
                .into_iter()
                .enumerate()
            {
                forged.push((
                    format!("tls12_cid record under the right id, {} bytes", body.len()),
                    tls12_cid_record(&connection_id, 2_000_000 + n as u64, &body),
                ));
            }
            inject_after_handshake(
                &mut pair,
                into_server,
                forged,
                &format!("{suite} with connection ids"),
            )?;
        }
    }
    Ok(())
}

/// RFC 9146 section 6: the association follows its peer to a new address for an authentic
/// record newer than any before. A forged ChangeCipherSpec with the largest sequence number
/// must not count as that newest record, or no genuine record would ever be newer.
#[test]
fn a_forged_change_cipher_spec_does_not_stop_connection_id_migration() -> Result<()> {
    let moved = SocketAddr::from(([127, 0, 0, 1], 7200));
    for suite in CERTIFICATE_SUITES.into_iter().chain(PSK_SUITES) {
        let (client, server) = builders(suite, Some(4));
        let mut pair = Pair::new(client, server.with_connection_id_migration(true))?.complete();
        for forged in [
            change_cipher_spec(1, LAST_SEQUENCE_NUMBER, &[0x01]),
            change_cipher_spec(1, LAST_SEQUENCE_NUMBER - 1, &[0x02]),
        ] {
            assert_discarded(
                pair.now,
                &mut pair.server,
                client_addr(),
                forged,
                &format!("{suite}: forged ChangeCipherSpec before migration"),
            );
        }
        pair.client
            .write(pair.now, server_addr(), b"from elsewhere")?;
        let datagram = take(&mut pair.client).remove(0);
        let events = pair.server.read(pair.now, moved, None, datagram)?;
        assert_eq!(
            application_data(&events),
            vec![b"from elsewhere".to_vec()],
            "{suite}"
        );
        assert!(
            pair.server.connection_mut(&moved).is_some(),
            "{suite}: the association did not follow its peer after a forged ChangeCipherSpec"
        );
        assert!(
            pair.server.connection_mut(&client_addr()).is_none(),
            "{suite}"
        );
    }
    Ok(())
}

/// The same after an abbreviated (resumed) handshake, where the server sends its
/// ChangeCipherSpec and Finished first.
#[test]
fn after_a_resumed_handshake_a_forged_change_cipher_spec_does_not_end_the_association() -> Result<()>
{
    for suite in [
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
    ] {
        for into_server in [true, false] {
            let store = Arc::new(MemorySessionStore::new());
            let cache = Arc::new(MemorySessionCache::default());
            let (client, server) = builders(suite, None);
            let client = Arc::new(
                client
                    .with_server_name("localhost".to_owned())
                    .with_session_store(Some(store))
                    .build(true, None)?,
            );
            let server = Arc::new(server.with_session_cache(Some(cache)).build(false, None)?);
            // A full handshake leaves a session to resume.
            Pair::with(client.clone(), server.clone())?.complete();
            let mut pair = Pair::with(client.clone(), server.clone())?.complete();
            assert!(
                pair.client
                    .connection_mut(&server_addr())
                    .is_some_and(|conn| conn.state.resumed),
                "{suite}: the second handshake resumed the session"
            );
            inject_after_handshake(
                &mut pair,
                into_server,
                forgeries(),
                &format!("{suite}, resumed"),
            )?;
        }
    }
    Ok(())
}

/// Alert records (content type 21) in `datagrams`, which carry no `tls12_cid` record.
fn alert_records(datagrams: &[BytesMut]) -> usize {
    let mut alerts = 0;
    for datagram in datagrams {
        let mut rest = &datagram[..];
        while rest.len() >= 13 {
            if rest[0] == ContentType::Alert as u8 {
                alerts += 1;
            }
            let length = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
            rest = &rest[(13 + length).min(rest.len())..];
        }
    }
    alerts
}

/// The handshake-time forgeries: a malformed ChangeCipherSpec in epoch 0 (unauthenticated in
/// any case), and ChangeCipherSpecs that claim epoch 1 or 2 (held until the keys exist, then
/// opened, and failing).
fn handshake_forgeries() -> Vec<(String, BytesMut)> {
    let mut forged = vec![];
    for (n, (epoch, body)) in [
        (0u16, vec![0x02]),
        (0, vec![]),
        (0, vec![0x02; 300]),
        (1, vec![0x02]),
        (1, vec![0x01]),
        (1, vec![]),
        (1, vec![0x02; 300]),
        (2, vec![0x02]),
    ]
    .into_iter()
    .enumerate()
    {
        forged.push((
            format!("ChangeCipherSpec, epoch {epoch}, {} byte(s)", body.len()),
            change_cipher_spec(epoch, 500 + n as u64, &body),
        ));
    }
    forged
}

/// Reads each handshake-time forgery at `victim` and checks it drew nothing and failed
/// nothing.
fn inject_during_handshake(now: Instant, victim: &mut Endpoint, peer: SocketAddr, label: &str) {
    for (name, forged) in handshake_forgeries() {
        if let Err(err) = victim.read(now, peer, None, forged) {
            panic!("{label}: {name}: the read failed: {err}");
        }
        let answered = take(victim);
        assert_eq!(
            alert_records(&answered),
            0,
            "{label}: {name} was answered with an alert"
        );
        assert!(
            victim
                .connection_mut(&peer)
                .is_some_and(|conn| !conn.is_failed()),
            "{label}: {name} failed the handshake"
        );
    }
}

/// RFC 6347 4.1.2.7: during the handshake a malformed ChangeCipherSpec in epoch 0 is
/// discarded without an alert, and one that claims a protected epoch, held until the keys
/// exist, fails authentication and is discarded too; the handshake completes and carries data.
/// At the client (before the server's ChangeCipherSpec and Finished) and at the server
/// (before the client's key exchange, ChangeCipherSpec and Finished), every cipher family.
#[test]
fn a_forged_change_cipher_spec_during_the_handshake_is_discarded() -> Result<()> {
    for suite in CERTIFICATE_SUITES {
        for into_server in [true, false] {
            let (client, server) = builders(suite, None);
            let mut pair = Pair::new(client, server.with_cookie_exchange(false))?;
            // ClientHello up, the server's first flight down.
            pair.round();
            let client_final = take(&mut pair.client);
            if into_server {
                let now = pair.now;
                inject_during_handshake(now, &mut pair.server, client_addr(), &format!("{suite}"));
            }
            pair.deliver_to_server(client_final);
            let server_final = take(&mut pair.server);
            assert_eq!(
                alert_records(&server_final),
                0,
                "{suite}: the server answered with an alert"
            );
            if !into_server {
                let now = pair.now;
                inject_during_handshake(now, &mut pair.client, server_addr(), &format!("{suite}"));
            }
            pair.deliver_to_client(server_final);
            pair.run();
            assert!(
                pair.client_complete && pair.server_complete,
                "{suite}, into the {}: the handshake did not complete ({:?} {:?})",
                if into_server { "server" } else { "client" },
                pair.client_error,
                pair.server_error
            );
            assert_eq!(pair.client_sends(b"up"), vec![b"up".to_vec()], "{suite}");
            assert_eq!(
                pair.server_sends(b"down"),
                vec![b"down".to_vec()],
                "{suite}"
            );
            for (endpoint, peer) in [
                (&mut pair.client, server_addr()),
                (&mut pair.server, client_addr()),
            ] {
                assert!(
                    endpoint
                        .connection_mut(&peer)
                        .is_some_and(|conn| !conn.is_failed()),
                    "{suite}: an association failed after the handshake-time forgeries"
                );
            }
        }
    }
    Ok(())
}
