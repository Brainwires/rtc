use crate::error::{Error, Result};

use bytes::{Bytes, BytesMut};

///////////////////////////////////////////////////////////////////
//payload_queue_test
///////////////////////////////////////////////////////////////////
use super::payload_queue::*;
use crate::chunk::chunk_payload_data::{ChunkPayloadData, PayloadProtocolIdentifier};
use crate::chunk::chunk_selective_ack::GapAckBlock;

fn make_payload(tsn: u32, n_bytes: usize) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        user_data: {
            let mut b = BytesMut::new();
            b.resize(n_bytes, 0);
            b.freeze()
        },
        ..Default::default()
    }
}

#[test]
fn test_payload_queue_push_no_check() -> Result<()> {
    let mut pq = PayloadQueue::new();

    pq.push_no_check(make_payload(0, 10));
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(1, pq.len(), "item count mismatch");
    pq.push_no_check(make_payload(1, 11));
    assert_eq!(21, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(2, pq.len(), "item count mismatch");
    pq.push_no_check(make_payload(2, 12));
    assert_eq!(33, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(3, pq.len(), "item count mismatch");

    for i in 0..3 {
        assert!(pq.front().is_some(), "should not be empty");
        let c = pq.pop(i);
        assert!(c.is_some(), "pop should succeed");
        if let Some(c) = c {
            assert_eq!(i, c.tsn, "TSN should match");
        }
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(0, pq.len(), "item count mismatch");

    assert!(pq.front().is_none(), "should be empty");
    pq.push_no_check(make_payload(3, 13));
    assert_eq!(13, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_no_check(make_payload(4, 14));
    assert_eq!(27, pq.get_num_bytes(), "total bytes mismatch");

    for i in 3..5 {
        assert!(pq.front().is_some(), "should not be empty");
        let c = pq.pop(i);
        assert!(c.is_some(), "pop should succeed");
        if let Some(c) = c {
            assert_eq!(i, c.tsn, "TSN should match");
        }
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");
    assert_eq!(0, pq.len(), "item count mismatch");

    Ok(())
}

#[test]
fn test_payload_queue_get_gap_ack_block() -> Result<()> {
    let mut pq = PayloadQueue::new();

    pq.push(make_payload(1, 0), 0);
    pq.push(make_payload(2, 0), 0);
    pq.push(make_payload(3, 0), 0);
    pq.push(make_payload(4, 0), 0);
    pq.push(make_payload(5, 0), 0);
    pq.push(make_payload(6, 0), 0);

    let gab1 = [GapAckBlock { start: 1, end: 6 }];
    let gab2 = pq.get_gap_ack_blocks(0, usize::MAX);
    assert!(!gab2.is_empty());
    assert_eq!(gab2.len(), 1);

    assert_eq!(gab1[0].start, gab2[0].start);
    assert_eq!(gab1[0].end, gab2[0].end);

    pq.push(make_payload(8, 0), 0);
    pq.push(make_payload(9, 0), 0);

    let gab1 = [
        GapAckBlock { start: 1, end: 6 },
        GapAckBlock { start: 8, end: 9 },
    ];
    let gab2 = pq.get_gap_ack_blocks(0, usize::MAX);
    assert!(!gab2.is_empty());
    assert_eq!(gab2.len(), 2);

    assert_eq!(gab1[0].start, gab2[0].start);
    assert_eq!(gab1[0].end, gab2[0].end);
    assert_eq!(gab1[1].start, gab2[1].start);
    assert_eq!(gab1[1].end, gab2[1].end);

    Ok(())
}

#[test]
fn test_payload_queue_get_last_tsn_received() -> Result<()> {
    let mut pq = PayloadQueue::new();

    // empty queie should return false
    let ok = pq.get_last_tsn_received();
    assert!(ok.is_none(), "should be none");

    let ok = pq.push(make_payload(20, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(20), tsn, "should match");

    // append should work
    let ok = pq.push(make_payload(21, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(21), tsn, "should match");

    // check if sorting applied
    let ok = pq.push(make_payload(19, 0), 0);
    assert!(ok, "should be true");
    let tsn = pq.get_last_tsn_received();
    assert!(tsn.is_some(), "should be false");
    assert_eq!(Some(21), tsn, "should match");

    Ok(())
}

#[test]
fn test_payload_queue_mark_all_to_retrasmit() -> Result<()> {
    let mut pq = PayloadQueue::new();

    for i in 0..3 {
        pq.push(make_payload(i + 1, 10), 0);
    }
    pq.acknowledge(2);
    pq.mark_all_to_retrasmit();

    let c = pq.get(1);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(2);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");
    let c = pq.get(3);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");

    Ok(())
}

#[test]
fn test_payload_queue_reset_retransmit_flag_on_ack() -> Result<()> {
    let mut pq = PayloadQueue::new();

    for i in 0..4 {
        pq.push(make_payload(i + 1, 10), 0);
    }

    pq.mark_all_to_retrasmit();
    pq.acknowledge(2); // should cancel retransmission for TSN 2
    pq.acknowledge(4); // should cancel retransmission for TSN 4

    let c = pq.get(1);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(2);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");
    let c = pq.get(3);
    assert!(c.is_some(), "should be true");
    assert!(c.unwrap().retransmit, "should be marked as retransmit");
    let c = pq.get(4);
    assert!(c.is_some(), "should be true");
    assert!(!c.unwrap().retransmit, "should NOT be marked as retransmit");

    Ok(())
}

///////////////////////////////////////////////////////////////////
//pending_queue_test
///////////////////////////////////////////////////////////////////
use super::pending_queue::*;

const NO_FRAGMENT: usize = 0;
const FRAG_BEGIN: usize = 1;
const FRAG_MIDDLE: usize = 2;
const FRAG_END: usize = 3;

fn make_data_chunk(tsn: u32, unordered: bool, frag: usize) -> ChunkPayloadData {
    let mut b = false;
    let mut e = false;

    match frag {
        NO_FRAGMENT => {
            b = true;
            e = true;
        }
        FRAG_BEGIN => {
            b = true;
        }
        FRAG_END => e = true,
        _ => {}
    };

    ChunkPayloadData {
        tsn,
        unordered,
        beginning_fragment: b,
        ending_fragment: e,
        user_data: {
            let mut b = BytesMut::new();
            b.resize(10, 0); // always 10 bytes
            b.freeze()
        },
        ..Default::default()
    }
}

#[test]
fn test_pending_base_queue_push_and_pop() -> Result<()> {
    let mut pq = PendingBaseQueue::new();
    pq.push_back(make_data_chunk(0, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(1, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(2, false, NO_FRAGMENT));

    for i in 0..3 {
        let c = pq.get(i);
        assert!(c.is_some(), "should not be none");
        assert_eq!(i as u32, c.unwrap().tsn, "TSN should match");
    }

    for i in 0..3 {
        let c = pq.pop_front();
        assert!(c.is_some(), "should not be none");
        assert_eq!(i, c.unwrap().tsn, "TSN should match");
    }

    pq.push_back(make_data_chunk(3, false, NO_FRAGMENT));
    pq.push_back(make_data_chunk(4, false, NO_FRAGMENT));

    for i in 3..5 {
        let c = pq.pop_front();
        assert!(c.is_some(), "should not be none");
        assert_eq!(i, c.unwrap().tsn, "TSN should match");
    }
    Ok(())
}

#[test]
fn test_pending_base_queue_out_of_bounce() -> Result<()> {
    let mut pq = PendingBaseQueue::new();
    assert!(pq.pop_front().is_none(), "should be none");
    assert!(pq.front().is_none(), "should be none");

    pq.push_back(make_data_chunk(0, false, NO_FRAGMENT));
    assert!(pq.get(1).is_none(), "should be none");

    Ok(())
}

// NOTE: TSN is not used in pendingQueue in the actual usage.
//       Following tests use TSN field as a chunk ID.
#[test]
fn test_pending_queue_push_and_pop() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push_message(vec![make_data_chunk(0, false, NO_FRAGMENT)]);
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(1, false, NO_FRAGMENT)]);
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(2, false, NO_FRAGMENT)]);
    assert_eq!(30, pq.get_num_bytes(), "total bytes mismatch");

    for i in 0..3 {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(i, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);

        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", i);
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    pq.push_message(vec![make_data_chunk(3, false, NO_FRAGMENT)]);
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(4, false, NO_FRAGMENT)]);
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");

    for i in 3..5 {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(i, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);

        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", i);
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    Ok(())
}

/// Upstream's `append` of three messages is three `push_message` calls here.
#[test]
fn test_pending_queue_append() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push_message(vec![make_data_chunk(0, false, NO_FRAGMENT)]);
    pq.push_message(vec![make_data_chunk(1, false, NO_FRAGMENT)]);
    pq.push_message(vec![make_data_chunk(3, false, NO_FRAGMENT)]);
    assert_eq!(pq.get_num_bytes(), 30, "total bytes mismatch");
    assert_eq!(pq.len(), 3, "len mismatch");
    Ok(())
}

/// RFC 8260 3.1: first come, first served sends the messages in the order they were written.
/// Unordered messages used to go ahead of every ordered one (upstream's "unordered wins"),
/// which let a steady flow of them starve the ordered messages.
#[test]
fn test_pending_queue_unordered_wins() -> Result<()> {
    let mut pq = PendingQueue::new();

    pq.push_message(vec![make_data_chunk(0, false, NO_FRAGMENT)]);
    assert_eq!(10, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(1, true, NO_FRAGMENT)]);
    assert_eq!(20, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(2, false, NO_FRAGMENT)]);
    assert_eq!(30, pq.get_num_bytes(), "total bytes mismatch");
    pq.push_message(vec![make_data_chunk(3, true, NO_FRAGMENT)]);
    assert_eq!(40, pq.get_num_bytes(), "total bytes mismatch");

    for expected in 0..4 {
        let c = pq.peek().expect("peek error");
        assert_eq!(expected, c.tsn, "the order the messages were written in");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
        assert!(pq.pop(beginning_fragment, unordered).is_some());
    }

    assert_eq!(0, pq.get_num_bytes(), "total bytes mismatch");

    Ok(())
}

#[test]
fn test_pending_queue_fragments() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push_message(vec![
        make_data_chunk(0, false, FRAG_BEGIN),
        make_data_chunk(1, false, FRAG_MIDDLE),
        make_data_chunk(2, false, FRAG_END),
    ]);
    pq.push_message(vec![
        make_data_chunk(3, true, FRAG_BEGIN),
        make_data_chunk(4, true, FRAG_MIDDLE),
        make_data_chunk(5, true, FRAG_END),
    ]);

    // In the order written: the unordered message does not go ahead.
    let expects = vec![0, 1, 2, 3, 4, 5];

    for exp in expects {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(exp, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", exp);
    }

    Ok(())
}

// Once decided ordered or unordered, the decision should persist until
// it pops a chunk with ending_fragment flags set to true.
#[test]
fn test_pending_queue_selection_persistence() -> Result<()> {
    let mut pq = PendingQueue::new();
    pq.push_message(vec![
        make_data_chunk(0, false, FRAG_BEGIN),
        make_data_chunk(2, false, FRAG_MIDDLE),
        make_data_chunk(3, false, FRAG_END),
    ]);

    let c = pq.peek();
    assert!(c.is_some(), "peek error");
    let c = c.unwrap();
    assert_eq!(0, c.tsn, "TSN should match");
    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
    let result = pq.pop(beginning_fragment, unordered);
    assert!(result.is_some(), "should not error: {}", 0);

    pq.push_message(vec![make_data_chunk(1, true, NO_FRAGMENT)]);

    let expects = vec![2, 3, 1];

    for exp in expects {
        let c = pq.peek();
        assert!(c.is_some(), "peek error");
        let c = c.unwrap();
        assert_eq!(exp, c.tsn, "TSN should match");
        let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);
        let result = pq.pop(beginning_fragment, unordered);
        assert!(result.is_some(), "should not error: {}", exp);
    }

    Ok(())
}

///////////////////////////////////////////////////////////////////
//reassembly_queue_test
///////////////////////////////////////////////////////////////////
use super::reassembly_queue::*;

#[test]
fn test_reassembly_queue_ordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        ending_fragment: true,
        tsn: 2,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"DEFG"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(7, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 16];

    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(7, n, "should received 7 bytes");
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"ABCDEFG", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_to_payload() -> Result<()> {
    // A multi-fragment ordered message: "ABC" + "DEFG" == "ABCDEFG" (7 bytes).
    let mut rq = ReassemblyQueue::new(0);
    let org_ppi = PayloadProtocolIdentifier::Binary;

    rq.push(ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    });
    let complete = rq.push(ChunkPayloadData {
        payload_type: org_ppi,
        ending_fragment: true,
        tsn: 2,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"DEFG"),
        ..Default::default()
    });
    assert!(complete, "chunk set should be complete");

    let chunks = rq.read().expect("a complete message");

    // Ample buffer: all fragments concatenated in order with a single copy.
    let payload = chunks.to_payload(16)?;
    assert_eq!(
        &payload[..],
        b"ABCDEFG",
        "to_payload must concatenate fragments in order"
    );

    // Exact boundary (max_len == total) still succeeds.
    assert_eq!(
        &chunks.to_payload(7)?[..],
        b"ABCDEFG",
        "max_len == total must succeed"
    );

    // Too small (max_len < total) is rejected with ErrShortBuffer, matching read().
    assert!(
        matches!(chunks.to_payload(6), Err(Error::ErrShortBuffer)),
        "to_payload must reject oversized messages like read()"
    );

    Ok(())
}

#[test]
fn test_reassembly_queue_unordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 2,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"DEFG"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(7, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        ending_fragment: true,
        tsn: 3,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"H"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(8, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 16];

    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(8, n, "should received 8 bytes");
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"ABCDEFGH", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

/// An ordered and an unordered message both complete in the queue (upstream's test of the
/// same name).
#[test]
fn test_reassembly_queue_ordered_and_unordered_fragments() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);
    let org_ppi = PayloadProtocolIdentifier::Binary;
    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 1,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 2,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    //
    // Now we have two complete chunks ready to read in the reassemblyQueue.
    //

    let mut buf = vec![0u8; 16];

    // Messages are read in the order they completed (upstream read the unordered one first;
    // `test_reassembly_queue_read_prefers_earlier_completion` covers the reverse arrival).
    // The ordered "ABC" completed first.
    let chunks = rq.read().expect("the ordered message");
    let n = chunks.read(&mut buf)?;
    assert_eq!(3, n, "should received 3 bytes");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");
    assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
    assert_eq!(&buf[..n], b"ABC", "data should match");

    // Then the unordered "DEF".
    let chunks = rq.read().expect("the unordered message");
    let n = chunks.read(&mut buf)?;
    assert_eq!(3, n, "should received 3 bytes");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
    assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
    assert_eq!(&buf[..n], b"DEF", "data should match");

    Ok(())
}

/// When both an unordered and an ordered message are readable, `read`
/// returns the one that completed first (timestamp order).
#[test]
fn test_reassembly_queue_read_prefers_earlier_completion() -> Result<()> {
    let org_ppi = PayloadProtocolIdentifier::Binary;
    let make_chunk = |tsn: u32, ssn: u16, unordered: bool, data: &'static [u8]| ChunkPayloadData {
        payload_type: org_ppi,
        unordered,
        beginning_fragment: true,
        ending_fragment: true,
        tsn,
        stream_sequence_number: ssn,
        user_data: Bytes::from_static(data),
        ..Default::default()
    };
    let mut buf = vec![0u8; 16];

    // Ordered completes first -> read it first, unordered second.
    let mut rq = ReassemblyQueue::new(0);
    // No sleep between the pushes: `Chunks::arrival` is a monotonic counter incremented per
    // completed message, not a timestamp, so ordering follows insertion order. The sleep this
    // replaces dated from when `arrival` was an `Instant` and bought nothing but 2ms.
    assert!(rq.push(make_chunk(1, 0, false, b"ABC")));
    assert!(rq.push(make_chunk(2, 1, true, b"DEF")));

    let chunks = rq.read().expect("first read");
    assert_eq!(3, chunks.read(&mut buf)?);
    assert_eq!(&buf[..3], b"ABC", "older (ordered) message should win");
    let chunks = rq.read().expect("second read");
    assert_eq!(3, chunks.read(&mut buf)?);
    assert_eq!(&buf[..3], b"DEF");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");

    // Unordered completes first -> read it first, ordered second.
    let mut rq = ReassemblyQueue::new(0);
    assert!(rq.push(make_chunk(2, 1, true, b"DEF")));
    assert!(rq.push(make_chunk(1, 0, false, b"ABC")));

    let chunks = rq.read().expect("first read");
    assert_eq!(3, chunks.read(&mut buf)?);
    assert_eq!(&buf[..3], b"DEF", "older (unordered) message should win");
    let chunks = rq.read().expect("second read");
    assert_eq!(3, chunks.read(&mut buf)?);
    assert_eq!(&buf[..3], b"ABC");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_unordered_complete_skips_incomplete() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 10,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        ending_fragment: true,
        tsn: 12, // <- incongiguous
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"COMPLETE"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 13,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"GOOD"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(14, rq.get_num_bytes(), "num bytes mismatch");

    //
    // Now we have two complete chunks ready to read in the reassemblyQueue.
    //

    let mut buf = vec![0u8; 16];

    // Should pick the one that has "GOOD"
    if let Some(chunks) = rq.read() {
        let n = chunks.read(&mut buf)?;
        assert_eq!(4, n, "should receive 4 bytes");
        assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");
        assert_eq!(chunks.ppi, org_ppi, "should have valid ppi");
        assert_eq!(&buf[..n], b"GOOD", "data should match");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_ignores_chunk_with_wrong_si() -> Result<()> {
    let mut rq = ReassemblyQueue::new(123);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        stream_identifier: 124,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk should be ignored");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
    Ok(())
}

#[test]
fn test_reassembly_queue_ignores_chunk_with_stale_ssn() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);
    rq.set_next_ssn(7); // forcibly set expected SSN to 7

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: 6, // <-- stale
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk should not be ignored");
    assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_should_fail_to_read_incomplete_chunk() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 123,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "the set should not be complete");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let result = rq.read();
    assert!(result.is_none(), "read() should not succeed");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_should_fail_to_read_if_the_nex_ssn_is_not_ready() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 123,
        stream_sequence_number: 1,
        user_data: Bytes::from_static(b"IN"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "the set should be complete");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    let result = rq.read();
    assert!(result.is_none(), "read() should not succeed");
    assert_eq!(2, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_detect_buffer_too_short() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 123,
        stream_sequence_number: 0,
        user_data: Bytes::from_static(b"0123456789"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "the set should be complete");
    assert_eq!(10, rq.get_num_bytes(), "num bytes mismatch");

    let mut buf = vec![0u8; 8]; // <- passing buffer too short
    if let Some(chunks) = rq.read() {
        let result = chunks.read(&mut buf);
        assert!(result.is_err(), "read() should not succeed");
        if let Err(err) = result {
            assert_eq!(Error::ErrShortBuffer, err, "read() should not succeed");
        }
        assert_eq!(0, rq.get_num_bytes(), "num bytes mismatch");
    } else {
        panic!();
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_forward_tsn_for_ordered_framents() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let ssn_complete = 5u16;
    let ssn_dropped = 6u16;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        ending_fragment: true,
        tsn: 10,
        stream_sequence_number: ssn_complete,
        user_data: Bytes::from_static(b"123"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(complete, "chunk set should be complete");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        beginning_fragment: true,
        tsn: 11,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        tsn: 12,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(9, rq.get_num_bytes(), "num bytes mismatch");

    rq.forward_tsn_for_ordered(ssn_dropped);

    assert_eq!(1, rq.ordered_len(), "there should be one chunk left");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_reassembly_queue_forward_tsn_for_unordered_framents() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);

    let org_ppi = PayloadProtocolIdentifier::Binary;

    let ssn_dropped = 6u16;
    let ssn_kept = 7u16;

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        beginning_fragment: true,
        tsn: 11,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 12,
        stream_sequence_number: ssn_dropped,
        user_data: Bytes::from_static(b"DEF"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(6, rq.get_num_bytes(), "num bytes mismatch");

    let chunk = ChunkPayloadData {
        payload_type: org_ppi,
        unordered: true,
        tsn: 14,
        beginning_fragment: true,
        stream_sequence_number: ssn_kept,
        user_data: Bytes::from_static(b"SOS"),
        ..Default::default()
    };

    let complete = rq.push(chunk);
    assert!(!complete, "chunk set should not be complete yet");
    assert_eq!(9, rq.get_num_bytes(), "num bytes mismatch");

    // At this point, there are 3 chunks in the rq.unorderedChunks.
    // This call should remove chunks with tsn equals to 13 or older.
    rq.forward_tsn_for_unordered(13);

    // As a result, there should be one chunk (tsn=14)
    assert_eq!(
        1,
        rq.unordered_chunks_len(),
        "there should be one chunk kept"
    );
    assert_eq!(3, rq.get_num_bytes(), "num bytes mismatch");

    Ok(())
}

#[test]
fn test_chunk_set_empty_chunk_set() -> Result<()> {
    let cset = Assembly::new(0, 0, PayloadProtocolIdentifier::default());
    assert!(!cset.is_complete(), "empty chunkSet cannot be complete");
    Ok(())
}

#[test]
fn test_chunk_set_push_dup_chunks_to_chunk_set() -> Result<()> {
    let mut cset = Assembly::new(0, 0, PayloadProtocolIdentifier::default());
    cset.push(ChunkPayloadData {
        tsn: 100,
        beginning_fragment: true,
        ..Default::default()
    });
    let complete = cset.push(ChunkPayloadData {
        tsn: 100,
        ending_fragment: true,
        ..Default::default()
    });
    assert!(!complete, "chunk with dup TSN is not complete");
    assert_eq!(
        1,
        cset.fragment_count(),
        "chunk with dup TSN should be ignored"
    );
    Ok(())
}

#[test]
fn test_chunk_set_incomplete_chunk_set_no_beginning() -> Result<()> {
    let cset = Assembly::new(0, 0, PayloadProtocolIdentifier::default());
    assert!(
        !cset.is_complete(),
        "chunkSet not starting with B=1 cannot be complete"
    );
    Ok(())
}

#[test]
fn test_chunk_set_incomplete_chunk_set_no_contiguous_tsn() -> Result<()> {
    let mut cset = Assembly::new(0, 0, PayloadProtocolIdentifier::default());
    for chunk in [
        ChunkPayloadData {
            tsn: 100,
            beginning_fragment: true,
            ..Default::default()
        },
        ChunkPayloadData {
            tsn: 101,
            ..Default::default()
        },
        ChunkPayloadData {
            tsn: 103,
            ending_fragment: true,
            ..Default::default()
        },
    ] {
        cset.push(chunk);
    }
    assert!(
        !cset.is_complete(),
        "chunkSet not starting with incontiguous tsn cannot be complete"
    );
    Ok(())
}

#[test]
fn test_reassembly_queue_ssn_overflow() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);
    let org_ppi = PayloadProtocolIdentifier::Binary;

    for stream_sequence_number in 0..=u16::MAX {
        let chunk = ChunkPayloadData {
            payload_type: org_ppi,
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_sequence_number,
            user_data: Bytes::from_static(b"123"),
            ..Default::default()
        };
        assert!(rq.push(chunk));
        assert!(rq.read().is_some());
    }

    Ok(())
}

#[test]
fn test_reassembly_queue_ssn_overflow_in_forward_tsn_for_ordered() -> Result<()> {
    let mut rq = ReassemblyQueue::new(0);
    let org_ppi = PayloadProtocolIdentifier::Binary;

    for stream_sequence_number in 0..u16::MAX {
        let chunk = ChunkPayloadData {
            payload_type: org_ppi,
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_sequence_number,
            user_data: Bytes::from_static(b"123"),
            ..Default::default()
        };
        assert!(rq.push(chunk));
        assert!(rq.read().is_some());
    }
    rq.forward_tsn_for_ordered(u16::MAX);

    Ok(())
}

#[test]
fn test_message_index_survives_cumulative_prefix_and_tsn_wrap() {
    use crate::chunk::chunk_payload_data::{MessageId, MessageReliability};
    let mut queue = PayloadQueue::new();
    for (tsn, id, beginning, ending) in [
        (0, 11, false, true),
        (u32::MAX, 11, true, false),
        // A lone remaining tail still belongs to a fragmented message.
        (1, 12, false, true),
    ] {
        let mut chunk = make_payload(tsn, 10);
        chunk.message_id = MessageId::new(id);
        chunk.reliability = MessageReliability::Rexmit { max_retransmits: 1 };
        chunk.beginning_fragment = beginning;
        chunk.ending_fragment = ending;
        queue.push_no_check(chunk);
    }
    assert_eq!(
        vec![u32::MAX, 0],
        queue.message_tsns(MessageId::new(11).unwrap())
    );
    queue.pop(u32::MAX).unwrap();
    assert_eq!(vec![0], queue.message_tsns(MessageId::new(11).unwrap()));
    queue.pop(0).unwrap();
    assert!(queue.message_tsns(MessageId::new(11).unwrap()).is_empty());
    assert_eq!(vec![1], queue.message_tsns(MessageId::new(12).unwrap()));
}

/// DATA too far past the cumulative TSN to be reported in a SACK gap block is refused.
#[test]
fn test_payload_queue_refuses_tsns_beyond_the_receive_window() {
    let pq = PayloadQueue::new();
    let cumulative_tsn = 1000u32;
    let near = ChunkPayloadData {
        tsn: cumulative_tsn + MAX_RECEIVE_TSN_WINDOW,
        ..Default::default()
    };
    let far = ChunkPayloadData {
        tsn: cumulative_tsn + MAX_RECEIVE_TSN_WINDOW + 1,
        ..Default::default()
    };
    let very_far = ChunkPayloadData {
        tsn: cumulative_tsn.wrapping_add((1u32 << 31) - 1),
        ..Default::default()
    };
    assert!(pq.can_push(&near, cumulative_tsn));
    assert!(!pq.can_push(&far, cumulative_tsn));
    assert!(!pq.can_push(&very_far, cumulative_tsn));
}

/// TSNs are serial numbers: a fragmented message whose TSNs wrap past u32::MAX reassembles.
/// The contiguity check used to compute `u32::MAX + 1` and panic.
#[test]
fn test_reassembly_queue_fragments_across_the_tsn_wrap() -> Result<()> {
    for unordered in [false, true] {
        let mut rq = ReassemblyQueue::new(0);
        let first = ChunkPayloadData {
            unordered,
            payload_type: PayloadProtocolIdentifier::Binary,
            beginning_fragment: true,
            tsn: u32::MAX,
            stream_sequence_number: 0,
            user_data: Bytes::from_static(b"AB"),
            ..Default::default()
        };
        let last = ChunkPayloadData {
            unordered,
            payload_type: PayloadProtocolIdentifier::Binary,
            ending_fragment: true,
            tsn: 0,
            stream_sequence_number: 0,
            user_data: Bytes::from_static(b"CD"),
            ..Default::default()
        };
        // The end arrives first, so the start completes the set.
        rq.push(last);
        assert!(
            rq.push(first),
            "unordered={unordered}: set should be complete"
        );
        let chunks = rq.read().expect("a complete message");
        let mut buf = [0u8; 8];
        let n = chunks.read(&mut buf)?;
        assert_eq!(&buf[..n], b"ABCD", "unordered={unordered}");
    }
    Ok(())
}

fn unordered_fragment(tsn: u32, beginning: bool, ending: bool) -> ChunkPayloadData {
    ChunkPayloadData {
        payload_type: PayloadProtocolIdentifier::Binary,
        unordered: true,
        tsn,
        beginning_fragment: beginning,
        ending_fragment: ending,
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    }
}

/// The work a reassembly queue has done so far on this thread, by its counters: placements
/// (`placement_work`, one per insertion), fragments and messages walked
/// (`reassembly_queue::fragments_walked`), index entries written
/// (`reassembly_queue::index_writes`) and tree nodes entered (`aug_tree::visits`). The cost
/// tests below bound them instead of timing the pushes: a wall-clock bound flaked on slow
/// runners (S11: 200,000 ordered fragments took 5.133 s against 5 s under coverage).
fn queue_work(rq: &ReassemblyQueue) -> [usize; 4] {
    [
        rq.placement_work(),
        super::reassembly_queue::fragments_walked(),
        super::reassembly_queue::index_writes(),
        super::aug_tree::visits(),
    ]
}

/// The work done since `before` (see [`queue_work`]), printed for the log, then bounded per
/// counter: `bounds` in the order of [`queue_work`].
fn bound_queue_work(case: &str, rq: &ReassemblyQueue, before: [usize; 4], bounds: [usize; 4]) {
    const NAMES: [&str; 4] = [
        "placements",
        "fragments walked",
        "index writes",
        "tree nodes entered",
    ];
    let after = queue_work(rq);
    for i in 0..4 {
        let work = after[i] - before[i];
        eprintln!("{case}: {work} {} (bound {})", NAMES[i], bounds[i]);
        assert!(
            work <= bounds[i],
            "{case}: {work} {}, bound {} (a rescan of what is held per fragment is about n^2 / 2)",
            NAMES[i],
            bounds[i]
        );
    }
}

/// Unordered fragments that never form a message are held without rescanning everything
/// held on each arrival: pushing many costs work linear in their number (one placement each,
/// nothing walked, no index or tree for unordered DATA).
#[test]
fn test_reassembly_queue_unordered_fragments_are_linear() -> Result<()> {
    const N: u32 = 4096;
    let n = N as usize;
    let mut rq = ReassemblyQueue::new(0);
    let before = queue_work(&rq);
    for tsn in 1..=N {
        assert!(!rq.push(unordered_fragment(tsn, false, false)));
    }
    assert_eq!(n, rq.unordered_chunks_len());
    assert_eq!(n, rq.get_num_bytes());
    bound_queue_work(
        "unordered middle fragments in TSN order",
        &rq,
        before,
        [n, 0, 0, 0],
    );
    Ok(())
}

/// Unordered messages still complete whatever order their fragments arrive in, including
/// when the fragments of two messages interleave and when TSNs wrap.
#[test]
fn test_reassembly_queue_unordered_completes_in_any_order() -> Result<()> {
    for base in [10u32, u32::MAX - 2] {
        let t = |i: u32| base.wrapping_add(i);
        let mut rq = ReassemblyQueue::new(0);
        // Message A: t(0)..=t(2), message B: t(3)..=t(5).
        assert!(!rq.push(unordered_fragment(t(5), false, true)));
        assert!(!rq.push(unordered_fragment(t(1), false, false)));
        assert!(!rq.push(unordered_fragment(t(3), true, false)));
        assert!(!rq.push(unordered_fragment(t(2), false, true)));
        assert!(
            rq.push(unordered_fragment(t(0), true, false)),
            "A completes"
        );
        assert_eq!(rq.unordered_len(), 1);
        assert_eq!(rq.unordered_at(0).chunks.len(), 3);
        assert!(
            rq.push(unordered_fragment(t(4), false, false)),
            "B completes"
        );
        assert_eq!(rq.unordered_len(), 2);
        assert_eq!(rq.unordered_at(1).chunks.len(), 3);
        assert!(rq.unordered_chunks_is_empty());
        // A single-fragment message completes alone.
        assert!(rq.push(unordered_fragment(t(7), true, true)));
        // A message with a missing middle does not.
        assert!(!rq.push(unordered_fragment(t(8), true, false)));
        assert!(!rq.push(unordered_fragment(t(10), false, true)));
        assert_eq!(rq.unordered_len(), 3);
        assert!(rq.push(unordered_fragment(t(9), false, false)));
        assert_eq!(rq.unordered_len(), 4);
    }
    Ok(())
}

/// An ordered message of many fragments is reassembled without rescanning its fragments on
/// each arrival: its message found by its number and the fragment placed (two placements for
/// the first, one for each other), nothing walked, the message's facts rewritten only where
/// they changed (its highest TSN: about three index writes per fragment, bound four) and its
/// lowest TSN put in the tree once (bound one node per fragment).
#[test]
fn test_reassembly_queue_ordered_many_fragments_are_linear() -> Result<()> {
    const N: u32 = 4096;
    let n = N as usize;
    let mut rq = ReassemblyQueue::new(0);
    let before = queue_work(&rq);
    for tsn in 1..=N {
        let complete = rq.push(ChunkPayloadData {
            payload_type: PayloadProtocolIdentifier::Binary,
            tsn,
            beginning_fragment: tsn == 1,
            ending_fragment: tsn == N,
            user_data: Bytes::from_static(b"x"),
            ..Default::default()
        });
        assert_eq!(complete, tsn == N);
        assert_eq!(rq.is_readable(), tsn == N);
    }
    bound_queue_work(
        "one ordered message, fragments in TSN order",
        &rq,
        before,
        [2 * n, 0, 4 * n, n],
    );
    let msg = rq.read().expect("message is readable");
    assert_eq!(N as usize, msg.len());
    Ok(())
}
