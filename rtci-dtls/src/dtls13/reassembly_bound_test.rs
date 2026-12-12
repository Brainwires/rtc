//! What a DTLS 1.3 association holds for handshake reassembly (RFC 9147 sections 5.2 and 5.5):
//! a message later than the next expected one is queued (5.2), a fragment of the next expected
//! one is buffered until the message is whole (5.5), within the bound a DTLS 1.2 association
//! has (`fragment_buffer::MAX_BUFFERED_BYTES`) and in the same order: past it the messages
//! furthest ahead go first, and what came in last is what is refused when it is the furthest.
//! A message holds its whole length from its first fragment on, so a fragment of one byte that
//! claims the longest length (`MAX_MESSAGE`) takes that much: the cheapest junk there is. What
//! the associations of an endpoint hold together is bounded in `endpoint.rs`
//! (`dtls12_and_dtls13_associations_together_hold_at_most_the_endpoint_bound`).

use super::conn::*;
use super::handshake_test::*;
use super::messages;
use super::record::RecordNumber;
use crate::error::Result;

/// A server that has sent its flight and waits for the client's: it takes the client's
/// protected handshake messages from `next_receive_seq_for_test()` on.
fn waiting_server() -> Result<Pair> {
    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )?;
    let client_hello = take(&mut pair.client);
    pair.deliver_to_server(client_hello);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    Ok(pair)
}

/// One byte, at offset 1, of a Certificate `message_seq` that claims `length` bytes: it never
/// completes, and holds `length` bytes from now on.
fn one_byte_of(message_seq: u16, length: usize) -> Vec<u8> {
    messages::handshake_fragment(messages::CERTIFICATE, length, message_seq, 1, &[0xee])
}

/// Protected fragments from the peer (they passed deprotection: only the peer has the keys)
/// for every message_seq the window takes, furthest ahead first, each claiming the longest
/// length taken. Each keeps the association within its bound; the messages furthest ahead go
/// to make room, so what is held at the end is the messages nearest the next expected one, as
/// many as fit. Then the next expected one comes: the furthest held goes for it. Then the
/// furthest message again: it is the least wanted, so it is refused, and nothing held goes for
/// it.
#[test]
fn a_dtls13_association_holds_at_most_its_bound_and_drops_the_messages_furthest_ahead_first()
-> Result<()> {
    let mut pair = waiting_server()?;
    let conn = pair.server_conn();
    let next = conn.next_receive_seq_for_test();
    assert_eq!(conn.reassembly_bytes(), 0);
    let mut sequence = 1000;
    let mut read = |conn: &mut Conn13, message_seq: u16| {
        sequence += 1;
        let number = RecordNumber {
            epoch: EPOCH_HANDSHAKE,
            sequence,
        };
        conn.read_handshake_record_for_test(number, &one_byte_of(message_seq, MAX_MESSAGE), true)
            .expect("a fragment of a message ahead draws no alert")
    };

    for ahead in (1..=MESSAGE_SEQ_WINDOW).rev() {
        read(conn, next + ahead);
        assert!(
            conn.reassembly_bytes() <= MAX_REASSEMBLY_BYTES,
            "{} bytes held, bound {MAX_REASSEMBLY_BYTES}",
            conn.reassembly_bytes()
        );
    }
    // How many messages of the longest length fit, and so are held.
    let fit = (MAX_REASSEMBLY_BYTES / MAX_MESSAGE) as u16;
    assert!(
        (2..MESSAGE_SEQ_WINDOW).contains(&fit),
        "the case needs eviction"
    );
    assert_eq!(
        conn.reassembly_seqs_for_test(),
        (next + 1..=next + fit).collect::<Vec<_>>(),
        "the messages nearest the next expected one are held, the further ones went"
    );
    assert!(conn.reassembly_bytes() >= usize::from(fit) * MAX_MESSAGE);

    // The next expected message comes: the furthest held goes for it.
    let kept = read(conn, next);
    assert!(kept, "the next expected message is taken");
    assert_eq!(
        conn.reassembly_seqs_for_test(),
        (next..next + fit).collect::<Vec<_>>()
    );
    assert!(conn.reassembly_bytes() <= MAX_REASSEMBLY_BYTES);

    // The message that just went comes again: it is the least wanted, so it is what goes.
    let kept = read(conn, next + fit);
    assert!(!kept, "the least wanted message, arriving last, is refused");
    assert_eq!(
        conn.reassembly_seqs_for_test(),
        (next..next + fit).collect::<Vec<_>>(),
        "nothing held went for it"
    );
    assert!(conn.reassembly_bytes() <= MAX_REASSEMBLY_BYTES);
    Ok(())
}

/// What a message holds is its length, the ranges of what has arrived, one per gap a sender
/// leaves between fragments, and the records it came in (the latest 64, acknowledged once it is
/// processed): fragments one byte apart cannot grow what is held past the bound by their
/// bookkeeping, unseen. Unprotected fragments (anyone's) of a message ahead: a ClientHello, the
/// one type a server takes in the clear (F-1).
#[test]
fn the_ranges_between_fragments_count_toward_what_is_held() -> Result<()> {
    const FRAGMENTS: usize = 100;
    let mut pair = waiting_server()?;
    let conn = pair.server_conn();
    let next = conn.next_receive_seq_for_test();
    let length = MAX_PLAINTEXT_MESSAGE;
    for (i, offset) in (1..length).step_by(2).take(FRAGMENTS).enumerate() {
        let number = RecordNumber {
            epoch: 0,
            sequence: 1000 + i as u64,
        };
        let fragment =
            messages::handshake_fragment(messages::CLIENT_HELLO, length, next + 1, offset, &[0xee]);
        assert_eq!(
            conn.read_handshake_record_for_test(number, &fragment, false),
            Ok(true)
        );
    }
    assert_eq!(
        conn.reassembly_bytes(),
        length
            + FRAGMENTS * std::mem::size_of::<(usize, usize)>()
            + 64 * std::mem::size_of::<RecordNumber>(),
        "the message's length, a range per fragment and the latest 64 records"
    );
    Ok(())
}

/// One-byte fragments with a gap after each, then the bytes in the gaps (S13 b): each fragment
/// costs a lookup and a step per range it joins, so the work is in proportion to the fragments,
/// not to their number times the ranges held. The ranges used to be re-sorted and rebuilt, and
/// every range compared with the fragment, on every fragment: 4,096 gapped fragments looked at
/// about 8 million ranges, and the bound allows some 57,000 ranges. Counted, not timed (as the
/// SCTP reassembly tests, S11): `range_steps` counts the ranges looked at on this thread.
#[test]
fn gapped_fragments_cost_work_in_proportion_to_their_number() -> Result<()> {
    const GAPPED: usize = 4096;
    let mut pair = waiting_server()?;
    let conn = pair.server_conn();
    let next = conn.next_receive_seq_for_test();
    let length = 2 * GAPPED;
    let mut sequence = 1000;
    let mut read = |conn: &mut Conn13, offset: usize| {
        sequence += 1;
        let number = RecordNumber { epoch: 0, sequence };
        let fragment =
            messages::handshake_fragment(messages::CLIENT_HELLO, length, next + 1, offset, &[0xee]);
        assert_eq!(
            conn.read_handshake_record_for_test(number, &fragment, false),
            Ok(true)
        );
    };

    let before = range_steps();
    for offset in (1..length).step_by(2) {
        read(conn, offset);
    }
    let gapped = range_steps() - before;
    assert!(
        conn.reassembly_bytes() >= length + GAPPED * std::mem::size_of::<(usize, usize)>(),
        "a range per gapped fragment is held"
    );
    eprintln!("{GAPPED} gapped fragments: {gapped} ranges looked at");
    assert!(
        gapped <= 2 * GAPPED,
        "{GAPPED} gapped fragments looked at {gapped} ranges"
    );

    // The gaps, each joining the ranges on both sides of it.
    let before = range_steps();
    for offset in (0..length).step_by(2) {
        read(conn, offset);
    }
    let filled = range_steps() - before;
    eprintln!("{GAPPED} fragments into the gaps: {filled} ranges looked at");
    assert!(
        filled <= 4 * GAPPED,
        "{GAPPED} fragments into the gaps looked at {filled} ranges"
    );
    // The message is whole: one range, its length and the latest records held.
    assert_eq!(
        conn.reassembly_bytes(),
        length + std::mem::size_of::<(usize, usize)>() + 64 * std::mem::size_of::<RecordNumber>()
    );
    Ok(())
}
