//! Kani bounded model-checking proof harnesses for `rtci-sctp` chunk header framing,
//! packet unmarshaling, padding alignment, and RFC 1982 TSN/SSN serial arithmetic.
//!
//! Run with `./scripts/run-kani.sh rtci-sctp`.

use bytes::{BufMut, Bytes, BytesMut};

use crate::chunk::Chunk;
use crate::chunk::chunk_header::{CHUNK_HEADER_SIZE, ChunkHeader};
use crate::chunk::chunk_type::ChunkType;
use crate::packet::Packet;
use crate::util::{
    get_padding_size, sna16gt, sna16lt, sna16lte, sna32gt, sna32gte, sna32lt, sna32lte,
};

/// RFC 9260 §3.2: `ChunkHeader::unmarshal` never panics on arbitrary bounded byte slices,
/// and whenever it succeeds the declared chunk length fits inside the buffer.
#[kani::proof]
#[kani::unwind(6)]
fn kani_sctp_chunk_header_unmarshal_no_panic_and_bounds() {
    let raw: [u8; 24] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let buf = Bytes::copy_from_slice(&raw[..len]);

    if let Ok(hdr) = ChunkHeader::unmarshal(&buf) {
        assert!(CHUNK_HEADER_SIZE + hdr.value_length as usize <= len);
    }
}

/// RFC 9260 §3.2: marshaling a bounded `ChunkHeader` with zero-valued payload and padding
/// always roundtrips through `ChunkHeader::unmarshal`.
#[kani::proof]
#[kani::unwind(6)]
fn kani_sctp_chunk_header_roundtrip() {
    let typ = ChunkType(kani::any());
    let flags: u8 = kani::any();
    let value_length: u16 = kani::any();
    kani::assume(value_length <= 16);

    let hdr = ChunkHeader {
        typ,
        flags,
        value_length,
    };
    let mut wire = BytesMut::new();
    let written = hdr.marshal_to(&mut wire).expect("marshal_to");
    assert_eq!(written, CHUNK_HEADER_SIZE);
    wire.put_bytes(0, value_length as usize);
    let pad = get_padding_size(wire.len());
    wire.put_bytes(0, pad);

    let decoded = ChunkHeader::unmarshal(&wire.freeze()).expect("roundtrip unmarshal");
    assert_eq!(decoded.typ, hdr.typ);
    assert_eq!(decoded.flags, hdr.flags);
    assert_eq!(decoded.value_length, hdr.value_length);
}

/// RFC 9260 §3.1: `Packet::unmarshal` never panics on arbitrary bounded datagrams.
#[kani::proof]
#[kani::unwind(10)]
fn kani_sctp_packet_unmarshal_no_panic() {
    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let buf = Bytes::copy_from_slice(&raw[..len]);

    let _ = Packet::unmarshal(&buf);
}

/// RFC 1982 32-bit TSN serial arithmetic & 4-byte chunk padding alignment.
#[kani::proof]
fn kani_sctp_sna32_and_padding_invariants() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();

    assert!(!sna32lt(a, a));
    assert!(!sna32gt(a, a));
    assert!(sna32lte(a, a));
    assert!(sna32gte(a, a));

    if sna32lt(a, b) {
        assert!(!sna32lt(b, a));
    }
    assert_eq!(sna32lte(a, b), a == b || sna32lt(a, b));
    assert_eq!(sna32gte(a, b), a == b || sna32gt(a, b));

    let len: usize = kani::any();
    kani::assume(len <= 65_535);
    let pad = get_padding_size(len);
    assert!(pad < 4);
    assert_eq!((len + pad) % 4, 0);
}

/// RFC 1982 16-bit SSN serial arithmetic irreflexivity and antisymmetry.
#[kani::proof]
fn kani_sctp_sna16_invariants() {
    let a: u16 = kani::any();
    let b: u16 = kani::any();

    assert!(!sna16lt(a, a));
    assert!(!sna16gt(a, a));
    assert!(sna16lte(a, a));
    if sna16lt(a, b) {
        assert!(!sna16lt(b, a));
    }
    assert_eq!(sna16lte(a, b), a == b || sna16lt(a, b));
}
