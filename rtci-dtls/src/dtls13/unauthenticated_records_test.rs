//! What a sender who can put the peer's address on a datagram can do to a DTLS 1.3 handshake
//! with unprotected (epoch 0) records once the hellos are over: nothing that ends or stalls
//! it. After the ServerHello "all remaining handshake messages" are protected (RFC 9147
//! section 5.1), and so are the peer's alerts and ACKs, so a plaintext handshake record, alert
//! or ACK after the hellos is not the peer's. A complete forged handshake message at the
//! expected message_seq used to be dispatched and end the handshake with unexpected_message
//! (security review F-1); a forged plaintext fatal alert used to fail the association (F-4); a
//! forged empty plaintext ACK used to draw the whole flight at once, each one out of the
//! flight's budget of retransmissions (F-3). RFC 9147 section 4.1 and RFC 6347 section 4.1.2.7:
//! invalid unprotected records are discarded; DTLS 1.2 here drops an out-of-place epoch-0
//! message the same way (`expects_handshake_type`).

use super::handshake_test::*;
use super::messages::{self, alert};
use super::record::*;
use crate::config::ConfigBuilder;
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

fn no_cookies() -> ConfigBuilder {
    server_builder().with_cookie_exchange(false)
}

/// A plaintext record of one whole (empty) handshake message of `handshake_type`, numbered
/// `message_seq`, in record `sequence`.
fn forged_message(handshake_type: u8, message_seq: u16, sequence: u64) -> BytesMut {
    let fragment = messages::handshake_fragment(handshake_type, 0, message_seq, 0, &[]);
    BytesMut::from(&plaintext_record(CONTENT_TYPE_HANDSHAKE, sequence, &fragment)[..])
}

fn forged_alert(sequence: u64) -> BytesMut {
    BytesMut::from(
        &plaintext_record(CONTENT_TYPE_ALERT, sequence, &[2, alert::HANDSHAKE_FAILURE])[..],
    )
}

fn plaintext_ack(numbers: &[RecordNumber], sequence: u64) -> BytesMut {
    BytesMut::from(&plaintext_record(CONTENT_TYPE_ACK, sequence, &encode_ack(numbers))[..])
}

/// How many datagrams of `datagrams` start a transmission of the server's flight: those that
/// begin with its plaintext ServerHello record.
fn flight_transmissions(datagrams: &[BytesMut]) -> usize {
    datagrams
        .iter()
        .filter(|datagram| datagram.first() == Some(&CONTENT_TYPE_HANDSHAKE))
        .count()
}

/// A server that has answered the ClientHello with its whole flight (no cookie exchange) and
/// waits for the client's second flight, which only protected records carry. Returns the pair
/// and the server's flight, taken and not yet delivered.
fn server_after_its_flight() -> Result<(Pair, Vec<BytesMut>)> {
    let mut pair = Pair::new(client_builder(), no_cookies())?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    let flight = take(&mut pair.server);
    assert!(!flight.is_empty(), "the server's flight");
    assert_eq!(
        pair.server_conn().state,
        super::conn::HandshakeState::ServerWaitFinished
    );
    Ok((pair, flight))
}

/// A client that has taken the ServerHello and nothing after it: it holds the handshake keys
/// and waits for EncryptedExtensions, which only a protected record carries. Returns the pair
/// and the rest of the server's flight (every datagram, the first one whole: its protected
/// records repeat nothing the client has not seen), not yet delivered.
fn client_after_server_hello() -> Result<(Pair, Vec<BytesMut>)> {
    let mut pair = Pair::new(client_builder(), no_cookies())?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    let flight = take(&mut pair.server);
    let split =
        PLAINTEXT_HEADER_LEN + usize::from(u16::from_be_bytes([flight[0][11], flight[0][12]]));
    pair.deliver_to_client(vec![BytesMut::from(&flight[0][..split])]);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    assert_eq!(
        pair.client_conn().state,
        super::conn::HandshakeState::ClientWaitEncryptedExtensions
    );
    // Whatever the client queued on the ServerHello (nothing is expected) is drained, so
    // that what the tests find queued is what the forgeries drew.
    let _ = take(&mut pair.client);
    Ok((pair, flight))
}

/// A client that reads the ServerHello from unprotected records (its association went over to
/// DTLS 1.3 with a HelloRetryRequest; the server has only a group the client sent no share
/// for). Returns the pair, the client waiting for the ServerHello, and the server's flight.
fn client_waiting_for_the_server_hello() -> Result<(Pair, Vec<BytesMut>)> {
    let client = Arc::new(client_builder().build(true, None)?);
    let mut server = no_cookies().build(false, None)?;
    server.local_tls13_groups = vec![NamedCurve::P384];
    let mut pair = Pair::with(client, Arc::new(server))?;
    let (_, hello_retry_request) = pair.round();
    assert_eq!(
        &hello_retry_request[0][27..59],
        &messages::HELLO_RETRY_REQUEST_RANDOM
    );
    let second = take(&mut pair.client);
    pair.deliver_to_server(second);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    let flight = take(&mut pair.server);
    assert!(!flight.is_empty());
    assert_eq!(
        pair.client_conn().state,
        super::conn::HandshakeState::ClientWaitServerHello
    );
    Ok((pair, flight))
}

/// A server whose association waits for the second ClientHello after a HelloRetryRequest of
/// its own (the first came in fragments, so an association was made for it). Returns the pair
/// and the client's second ClientHello, not yet delivered.
fn server_waiting_for_the_second_client_hello() -> Result<(Pair, Vec<BytesMut>)> {
    let mut pair = Pair::new(client_builder().with_mtu(128), server_builder())?;
    let (_, hello_retry_request) = pair.round();
    assert!(!hello_retry_request.is_empty());
    let second = take(&mut pair.client);
    assert!(!second.is_empty());
    assert_eq!(
        pair.server_conn().state,
        super::conn::HandshakeState::ServerWaitClientHello
    );
    Ok((pair, second))
}

/// F-1, server: once the server has sent its flight, a complete forged handshake message in
/// the clear, of any type and at the message_seq the server expects next, is dropped without
/// reaching the handshake: no alert, no error, nothing buffered, and the genuine protected
/// flight completes the handshake. A forged ClientHello used to hit the dispatch table's
/// "unexpected" arm and a forged Certificate or Finished its epoch check, both fatal.
#[test]
fn a_forged_plaintext_handshake_message_does_not_end_a_servers_handshake() -> Result<()> {
    let (mut pair, flight) = server_after_its_flight()?;
    let next = pair.server_conn().next_receive_seq_for_test();
    for (i, handshake_type) in [
        messages::CLIENT_HELLO,
        messages::SERVER_HELLO,
        messages::CERTIFICATE,
        messages::CERTIFICATE_VERIFY,
        messages::FINISHED,
        messages::KEY_UPDATE,
    ]
    .into_iter()
    .enumerate()
    {
        for message_seq in [next, next.wrapping_add(1)] {
            let sequence = 1000 + 10 * i as u64 + u64::from(message_seq);
            pair.deliver_to_server(vec![forged_message(handshake_type, message_seq, sequence)]);
            assert!(
                pair.server_error.is_none(),
                "type {handshake_type} at {message_seq}: {:?}",
                pair.server_error
            );
            assert!(
                !pair.server.is_connection_failed(&client_addr()),
                "type {handshake_type} at {message_seq}: the association failed"
            );
            assert_eq!(
                pair.server_conn().next_receive_seq_for_test(),
                next,
                "type {handshake_type}: nothing was taken"
            );
            assert!(
                pair.server_conn().reassembly_seqs_for_test().is_empty(),
                "type {handshake_type}: nothing is held"
            );
        }
    }
    assert!(
        plaintext_alerts(&take(&mut pair.server)).is_empty(),
        "no alert for any of them"
    );
    pair.deliver_to_client(flight);
    pair.complete();
    Ok(())
}

/// F-1, client: once the client has the ServerHello, a forged ServerHello, EncryptedExtensions
/// or Certificate in the clear at the next message_seq is dropped the same way, and the rest of
/// the server's flight, protected, completes the handshake.
#[test]
fn a_forged_plaintext_handshake_message_does_not_end_a_clients_handshake() -> Result<()> {
    let (mut pair, flight) = client_after_server_hello()?;
    let next = pair.client_conn().next_receive_seq_for_test();
    for (i, handshake_type) in [
        messages::SERVER_HELLO,
        messages::ENCRYPTED_EXTENSIONS,
        messages::CERTIFICATE,
        messages::FINISHED,
        messages::CLIENT_HELLO,
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = 1000 + i as u64;
        pair.deliver_to_client(vec![forged_message(handshake_type, next, sequence)]);
        assert!(
            pair.client_error.is_none(),
            "type {handshake_type}: {:?}",
            pair.client_error
        );
        assert!(!pair.client.is_connection_failed(&server_addr()));
        assert_eq!(pair.client_conn().next_receive_seq_for_test(), next);
        assert!(pair.client_conn().reassembly_seqs_for_test().is_empty());
    }
    assert!(plaintext_alerts(&take(&mut pair.client)).is_empty());
    pair.deliver_to_client(flight);
    pair.complete();
    Ok(())
}

/// F-1, the hello states: the one type each side takes in the clear is its peer's hello. A
/// forged ClientHello at a client waiting for the ServerHello, or a forged ServerHello at a
/// server waiting for the second ClientHello, is a hello the state does not expect: it used to
/// be answered with a fatal unexpected_message; now it is dropped as anyone's, and the genuine
/// hello that follows is taken.
#[test]
fn an_out_of_place_hello_in_the_clear_is_dropped_in_the_hello_states() -> Result<()> {
    let (mut pair, flight) = client_waiting_for_the_server_hello()?;
    let next = pair.client_conn().next_receive_seq_for_test();
    pair.deliver_to_client(vec![forged_message(messages::CLIENT_HELLO, next, 1000)]);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    assert!(!pair.client.is_connection_failed(&server_addr()));
    assert_eq!(
        pair.client_conn().next_receive_seq_for_test(),
        next,
        "its place is kept for the ServerHello"
    );
    assert!(plaintext_alerts(&take(&mut pair.client)).is_empty());
    pair.deliver_to_client(flight);
    pair.complete();

    let (mut pair, second) = server_waiting_for_the_second_client_hello()?;
    let next = pair.server_conn().next_receive_seq_for_test();
    pair.deliver_to_server(vec![forged_message(messages::SERVER_HELLO, next, 1000)]);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    assert!(!pair.server.is_connection_failed(&client_addr()));
    assert_eq!(pair.server_conn().next_receive_seq_for_test(), next);
    assert!(plaintext_alerts(&take(&mut pair.server)).is_empty());
    pair.deliver_to_server(second);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    pair.complete();
    Ok(())
}

/// F-4: a plaintext fatal alert after the hellos is ignored on both sides, where it used to
/// fail the association until the first protected record of the peer had been read. In the
/// hello states it is still the peer's word (a server with nothing in common answers the
/// ClientHello with one): a client waiting for the ServerHello takes it.
#[test]
fn a_forged_plaintext_fatal_alert_after_the_hellos_is_ignored() -> Result<()> {
    let (mut pair, flight) = server_after_its_flight()?;
    pair.deliver_to_server(vec![forged_alert(1000), forged_alert(1001)]);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    assert!(!pair.server.is_connection_failed(&client_addr()));
    assert!(plaintext_alerts(&take(&mut pair.server)).is_empty());
    pair.deliver_to_client(flight);
    pair.complete();

    let (mut pair, flight) = client_after_server_hello()?;
    pair.deliver_to_client(vec![forged_alert(1000)]);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    assert!(!pair.client.is_connection_failed(&server_addr()));
    pair.deliver_to_client(flight);
    pair.complete();

    // The hello state: the alert is taken.
    let (mut pair, _flight) = client_waiting_for_the_server_hello()?;
    pair.deliver_to_client(vec![forged_alert(1000)]);
    assert!(pair.client.is_connection_failed(&server_addr()));
    Ok(())
}

/// F-3: a flood of plaintext empty ACKs (the shape of RFC 9147 section 7.1's legitimate one)
/// draws the flight again once, not once per ACK, and spends none of the flight's budget of
/// retransmissions: the timer-driven retransmission still happens afterwards and the handshake
/// completes. The flood is twice the budget, each ACK in a record of its own number; an ACK
/// naming the ServerHello's record is the same request.
#[test]
fn a_flood_of_plaintext_acks_draws_the_flight_once_and_spends_no_budget() -> Result<()> {
    let (mut pair, flight) = server_after_its_flight()?;
    let budget = pair.server_conn().maximum_retransmit_number;
    assert!(budget >= 1);
    let server_hello = RecordNumber {
        epoch: 0,
        sequence: 0,
    };
    let mut acks = vec![];
    for i in 0..(2 * budget as u64) {
        acks.push(plaintext_ack(&[], 1000 + i));
        acks.push(plaintext_ack(&[server_hello], 5000 + i));
    }
    pair.deliver_to_server(acks);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    let again = take(&mut pair.server);
    assert_eq!(
        flight_transmissions(&again),
        1,
        "the flight went out again once: {} datagrams",
        again.len()
    );
    assert_eq!(
        pair.server.handshake_retransmissions(&client_addr()),
        Some(0),
        "none of the flight's budget was spent"
    );
    assert_eq!(
        again.len(),
        flight.len(),
        "the whole flight, nothing acknowledged"
    );

    // The timer still retransmits, out of its own budget.
    fire(&mut pair, false);
    let by_timer = take(&mut pair.server);
    assert_eq!(
        flight_transmissions(&by_timer),
        1,
        "the timer-driven retransmission"
    );
    assert_eq!(
        pair.server.handshake_retransmissions(&client_addr()),
        Some(1)
    );
    // Another ACK after the timer fired is a new request: once more, and once only.
    pair.deliver_to_server(vec![plaintext_ack(&[], 9000), plaintext_ack(&[], 9001)]);
    assert_eq!(flight_transmissions(&take(&mut pair.server)), 1);

    pair.deliver_to_client(flight);
    pair.complete();
    Ok(())
}

/// F-3, the client's side: once the client has the ServerHello, a plaintext ACK is nobody's
/// (the server acknowledges with the handshake keys from then on) and does nothing; before it,
/// an empty one asks for the ClientHello again, once.
#[test]
fn a_plaintext_ack_is_ignored_once_the_client_has_the_server_hello() -> Result<()> {
    let (mut pair, flight) = client_after_server_hello()?;
    let mut acks = vec![];
    for i in 0..8 {
        acks.push(plaintext_ack(&[], 1000 + i));
    }
    pair.deliver_to_client(acks);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    assert!(
        take(&mut pair.client).is_empty(),
        "nothing is sent for them"
    );
    pair.deliver_to_client(flight);
    pair.complete();

    let (mut pair, flight) = client_waiting_for_the_server_hello()?;
    let mut acks = vec![];
    for i in 0..8 {
        acks.push(plaintext_ack(&[], 1000 + i));
    }
    pair.deliver_to_client(acks);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    let again = take(&mut pair.client);
    assert_eq!(
        flight_transmissions(&again),
        1,
        "the ClientHello again, once: {} datagrams",
        again.len()
    );
    assert_eq!(
        pair.client.handshake_retransmissions(&server_addr()),
        Some(0)
    );
    pair.deliver_to_client(flight);
    pair.complete();
    Ok(())
}

/// A repeat of the peer's hello in the clear after the hellos (RFC 9147 section 5.8.1: the
/// peer sent its flight again, so this side's answer may be lost) still draws the flight, with
/// the same bound as a plaintext ACK: once until the timer fires, out of no budget. Anyone can
/// send it (a repeat needs only an old message_seq), so a flood of them is one transmission.
#[test]
fn a_repeated_hello_in_the_clear_draws_the_flight_once() -> Result<()> {
    let (mut pair, flight) = server_after_its_flight()?;
    let mut repeats = vec![];
    for i in 0..16 {
        repeats.push(forged_message(messages::CLIENT_HELLO, 0, 1000 + i));
    }
    pair.deliver_to_server(repeats);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    let again = take(&mut pair.server);
    assert_eq!(flight_transmissions(&again), 1, "{} datagrams", again.len());
    assert_eq!(
        pair.server.handshake_retransmissions(&client_addr()),
        Some(0)
    );
    pair.deliver_to_client(flight);
    pair.complete();
    Ok(())
}
