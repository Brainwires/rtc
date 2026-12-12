//! What a sender who can spoof the peer's address can do to DTLS 1.3 reassembly with
//! unprotected records, and what the reassembly bounds can do to a genuine handshake: neither may
//! keep the genuine messages out for good (S13 c and d; RFC 9147 sections 5.5 and 7).

use super::handshake_test::*;
use super::messages::{self, HandshakeFragment};
use super::record::*;
use crate::curve::named_curve::NamedCurve;
use crate::error::Result;
use bytes::BytesMut;
use std::sync::Arc;

/// Fires the earliest timer of the client (`client`) or the server.
fn fire(pair: &mut Pair, client: bool) {
    let (endpoint, remote) = if client {
        (&mut pair.client, server_addr())
    } else {
        (&mut pair.server, client_addr())
    };
    let at = endpoint.poll_timeout(&remote).expect("a timer is armed");
    pair.now = pair.now.max(at);
    let _ = endpoint.handle_timeout(remote, at);
}

/// A server without the cookie exchange that has a group the client sent no key share for: the
/// endpoint answers the first ClientHello with a HelloRetryRequest (stateless; it keeps no
/// association), the client's association goes over to DTLS 1.3 with it and sends a second
/// ClientHello, and then reads the ServerHello, message 1, from unprotected records, as anyone
/// can send them. Returns the pair, the client waiting for the ServerHello, and the server's
/// flight, not yet delivered.
fn client_waiting_for_the_server_hello() -> Result<(Pair, Vec<BytesMut>)> {
    let client = Arc::new(client_builder().build(true, None)?);
    let mut server = server_builder()
        .with_cookie_exchange(false)
        .build(false, None)?;
    server.local_tls13_groups = vec![NamedCurve::P384];
    let mut pair = Pair::with(client, Arc::new(server))?;
    let (_, hello_retry_request) = pair.round();
    assert_eq!(
        &hello_retry_request[0][27..59],
        &messages::HELLO_RETRY_REQUEST_RANDOM
    );
    let second = take(&mut pair.client);
    assert!(!second.is_empty(), "the client answers with a ClientHello");
    pair.deliver_to_server(second);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    let flight = take(&mut pair.server);
    assert!(!flight.is_empty(), "the server answers with its flight");
    Ok((pair, flight))
}

/// A client whose datagrams are 128 bytes long, so that its ClientHellos come in fragments, and
/// a server with the cookie exchange: the fragmented first ClientHello gets an association for
/// the unverified address, which puts it together and answers with a HelloRetryRequest itself,
/// and then reads the second ClientHello, message 1, from unprotected records, as anyone can
/// send them (a whole first ClientHello is answered by the endpoint without an association).
/// Returns the pair and the client's second ClientHello, not yet delivered.
fn server_waiting_for_the_second_client_hello() -> Result<(Pair, Vec<BytesMut>)> {
    let mut pair = Pair::new(client_builder().with_mtu(128), server_builder())?;
    let (_, hello_retry_request) = pair.round();
    assert!(
        !hello_retry_request.is_empty(),
        "the server answers the first ClientHello"
    );
    let second = take(&mut pair.client);
    assert!(!second.is_empty(), "the client answers with a ClientHello");
    Ok((pair, second))
}

/// The record sequence number and the content of the first record of `datagram`, a plaintext
/// handshake record.
fn first_plaintext_record(datagram: &[u8]) -> (u64, Vec<u8>) {
    assert_eq!(datagram[0], CONTENT_TYPE_HANDSHAKE);
    let mut sequence = [0u8; 8];
    sequence[2..].copy_from_slice(&datagram[5..11]);
    let length = usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
    (
        u64::from_be_bytes(sequence),
        datagram[PLAINTEXT_HEADER_LEN..PLAINTEXT_HEADER_LEN + length].to_vec(),
    )
}

/// An unprotected fragment of the next expected message that disagrees with the genuine one,
/// in its type, its length or its bytes, arriving first, used to fix what the message was: the
/// genuine fragments were then dropped (or, past the replay window it moved, the genuine
/// record itself), and the handshake waited for a message that never came (S13 c). RFC 9147
/// section 5.5 lets a receiver check retransmitted bytes and abort on a change; for an
/// unprotected fragment, which anyone can send, that would let anyone end the handshake, and
/// BoringSSL (`dtls1_get_incoming_message`) does end it on another type or length. Here a
/// forged fragment of the hello's type is a reading of its own, the genuine one completes
/// beside it, and only a record that delivered a message moves the window for unprotected
/// records; a fragment of another type is not held at all, since only the hellos travel in
/// the clear (RFC 9147 section 5.1; security review F-1).
#[test]
fn a_forged_fragment_of_the_next_message_does_not_keep_the_genuine_one_out() -> Result<()> {
    for forgery in ["another length", "another type", "other bytes"] {
        let (mut pair, flight) = client_waiting_for_the_server_hello()?;
        let (sequence, content) = first_plaintext_record(&flight[0]);
        let fragments = HandshakeFragment::parse_all(&content)?;
        let hello = &fragments[0];
        assert_eq!(fragments.len(), 1);
        assert_eq!(hello.handshake_type, messages::SERVER_HELLO);
        assert_eq!(hello.fragment_offset, 0);
        assert_eq!(hello.fragment.len(), hello.length, "one whole ServerHello");
        assert_eq!(
            pair.client_conn().next_receive_seq_for_test(),
            hello.message_seq,
            "the client waits for the ServerHello, after the HelloRetryRequest"
        );

        let forged = match forgery {
            "another length" => messages::handshake_fragment(
                messages::SERVER_HELLO,
                hello.length + 5,
                hello.message_seq,
                0,
                &hello.fragment[..32],
            ),
            "another type" => messages::handshake_fragment(
                messages::ENCRYPTED_EXTENSIONS,
                hello.length,
                hello.message_seq,
                0,
                &hello.fragment[..32],
            ),
            _ => {
                let mut bytes = hello.fragment[..64].to_vec();
                bytes[40] ^= 0xff;
                messages::handshake_fragment(
                    messages::SERVER_HELLO,
                    hello.length,
                    hello.message_seq,
                    0,
                    &bytes,
                )
            }
        };
        // Its record number is far ahead of the genuine record's, more than the replay window
        // of unprotected records is wide.
        let forged = plaintext_record(CONTENT_TYPE_HANDSHAKE, sequence + 1000, &forged);
        pair.deliver_to_client(vec![BytesMut::from(&forged[..])]);
        assert!(pair.client_error.is_none(), "{forgery}: no alert for it");
        if forgery == "another type" {
            assert!(
                pair.client_conn().reassembly_seqs_for_test().is_empty(),
                "{forgery}: nothing but a hello is held from an unprotected record"
            );
        } else {
            assert_eq!(
                pair.client_conn().reassembly_seqs_for_test(),
                [hello.message_seq],
                "{forgery}: the forged fragment is held"
            );
        }

        pair.deliver_to_client(flight);
        assert!(
            pair.client_conn().next_receive_seq_for_test() > hello.message_seq,
            "{forgery}: the genuine ServerHello is taken"
        );
        assert!(
            !pair
                .client_conn()
                .reassembly_seqs_for_test()
                .contains(&hello.message_seq),
            "{forgery}: the forged reading went with it"
        );
        let _ = pair.complete();
    }
    Ok(())
}

/// A repeat of a message already taken needs nothing but an old message_seq, so anyone who
/// can spoof the peer's address can send one, with any record sequence number. Such a record
/// used to move the window of unprotected records: a forged repeat of the first ClientHello
/// far ahead pushed the genuine second ClientHello (after a HelloRetryRequest) out of the
/// window, and it, and every retransmission of it, was dropped as a replay (S14). RFC 9147
/// section 4.5.1: the window "MUST NOT be updated due to a received record until that record
/// has been deprotected successfully"; an unprotected record now moves it only when it
/// delivered a message.
#[test]
fn a_forged_repeat_of_the_first_client_hello_does_not_keep_the_second_out() -> Result<()> {
    let (mut pair, second) = server_waiting_for_the_second_client_hello()?;
    let (sequence, content) = first_plaintext_record(&second[0]);
    let fragments = HandshakeFragment::parse_all(&content)?;
    let hello = &fragments[0];
    assert_eq!(hello.handshake_type, messages::CLIENT_HELLO);
    assert_eq!(hello.message_seq, 1, "the second ClientHello");
    assert_eq!(
        pair.server_conn().next_receive_seq_for_test(),
        1,
        "the server waits for the second ClientHello"
    );

    // The first ClientHello again (message_seq 0), in a record far ahead of the genuine
    // ones, more than the replay window of unprotected records is wide.
    let repeat =
        messages::handshake_fragment(messages::CLIENT_HELLO, hello.length, 0, 0, hello.fragment);
    let repeat = plaintext_record(CONTENT_TYPE_HANDSHAKE, sequence + 1000, &repeat);
    pair.deliver_to_server(vec![BytesMut::from(&repeat[..])]);
    assert!(pair.server_error.is_none(), "no alert for it");
    assert_eq!(
        pair.server_conn().next_receive_seq_for_test(),
        1,
        "a repeat is not taken"
    );
    // Whatever the server sent again for it goes nowhere.
    let _ = take(&mut pair.server);

    pair.deliver_to_server(second);
    assert_eq!(
        pair.server_conn().next_receive_seq_for_test(),
        2,
        "the genuine second ClientHello is taken"
    );
    let _ = pair.complete();
    Ok(())
}

/// The same on the client: after a HelloRetryRequest it reads the ServerHello from
/// unprotected records, and a forged repeat of the HelloRetryRequest far ahead used to push
/// the genuine ServerHello out of the window (S14).
#[test]
fn a_forged_repeat_of_the_hello_retry_request_does_not_keep_the_server_hello_out() -> Result<()> {
    let (mut pair, flight) = client_waiting_for_the_server_hello()?;
    assert!(
        !flight.is_empty(),
        "the server answers the second ClientHello"
    );
    let (sequence, content) = first_plaintext_record(&flight[0]);
    let fragments = HandshakeFragment::parse_all(&content)?;
    let server_hello = &fragments[0];
    assert_eq!(server_hello.handshake_type, messages::SERVER_HELLO);
    assert_eq!(
        server_hello.message_seq, 1,
        "the ServerHello after the HelloRetryRequest"
    );
    assert_eq!(
        pair.client_conn().next_receive_seq_for_test(),
        1,
        "the client waits for the ServerHello"
    );

    // The HelloRetryRequest again (message_seq 0), far ahead.
    let repeat = messages::handshake_fragment(
        messages::SERVER_HELLO,
        server_hello.length,
        0,
        0,
        server_hello.fragment,
    );
    let repeat = plaintext_record(CONTENT_TYPE_HANDSHAKE, sequence + 1000, &repeat);
    pair.deliver_to_client(vec![BytesMut::from(&repeat[..])]);
    assert!(pair.client_error.is_none(), "no alert for it");
    let _ = take(&mut pair.client);

    pair.deliver_to_client(flight);
    assert!(
        pair.client_conn().next_receive_seq_for_test() > 1,
        "the genuine ServerHello is taken"
    );
    let _ = pair.complete();
    Ok(())
}

/// Whether the client's association has gone over to DTLS 1.3 (its ServerHello was taken).
fn client_is_dtls13(pair: &mut Pair) -> bool {
    pair.client
        .connection_mut(&server_addr())
        .is_some_and(|conn| conn.v13.is_some())
}

/// Records whose fragments were buffered used to be acknowledged at once. When the bytes were
/// then shed (the endpoint's bound takes from the association holding the most, and junk on
/// other associations can make that this one), the peer, which never sends an acknowledged
/// record again (RFC 9147 section 7.2), retransmitted only the rest, and the handshake waited
/// for good (S13 d). RFC 9147 section 7: "Implementations MUST NOT acknowledge records
/// containing handshake messages or fragments which have not been processed or buffered.
/// Otherwise, deadlock can ensue." A record is now acknowledged once everything in it has
/// been processed, so what was shed is sent again and the handshake completes.
#[test]
fn records_trimmed_from_reassembly_are_sent_again() -> Result<()> {
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false).with_mtu(300),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let mut flight = take(&mut pair.server).into_iter();
    // Up to the ServerHello.
    while !client_is_dtls13(&mut pair) {
        let datagram = flight.next().expect("the flight holds a ServerHello");
        pair.deliver_to_client(vec![datagram]);
    }
    // The datagram after it is lost; the rest arrives, and is buffered behind the gap.
    let _lost = flight
        .next()
        .expect("the flight goes on after the ServerHello");
    let rest: Vec<BytesMut> = flight.collect();
    assert!(
        !rest.is_empty(),
        "the flight goes on after the lost datagram"
    );
    pair.deliver_to_client(rest);
    assert!(!pair.client_complete);
    let buffered = pair.client_conn().reassembly_bytes();
    assert!(buffered > 0, "what came after the gap is buffered");

    // Records after a gap are out of order: an ACK at once (RFC 9147 section 7.1), or, had
    // they not been, a quarter of the timer later.
    let mut ack = take(&mut pair.client);
    if ack.is_empty() {
        fire(&mut pair, true);
        ack = take(&mut pair.client);
    }
    assert!(
        !ack.is_empty(),
        "the client acknowledges part of the flight"
    );

    // The endpoint's bound takes everything this association holds.
    while pair.client_conn().shed_least_wanted_reassembly() > 0 {}
    assert_eq!(pair.client_conn().reassembly_bytes(), 0);

    pair.deliver_to_server(ack);
    for _ in 0..8 {
        let down = take(&mut pair.server);
        if down.is_empty() {
            fire(&mut pair, false);
            continue;
        }
        pair.deliver_to_client(down);
        if pair.client_complete {
            break;
        }
        let up = take(&mut pair.client);
        pair.deliver_to_server(up);
    }
    assert!(
        pair.client_complete,
        "the server sent again what was shed (client error: {:?})",
        pair.client_error
    );
    let _ = pair.complete();
    Ok(())
}
