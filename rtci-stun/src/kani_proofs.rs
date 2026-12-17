//! Kani bounded model-checking proof harnesses for `rtci-stun` message header & TLV
//! attribute parsing, padding alignment, and encode/decode roundtrip invariants.
//!
//! Run with `./scripts/run-kani.sh rtci-stun`.

use crate::attributes::{AttrType, nearest_padded_value_length};
use crate::message::{
    BINDING_REQUEST, MESSAGE_HEADER_SIZE, Message, TransactionId, is_stun_message,
};

/// RFC 8489 §5 / §14: `Message::unmarshal_binary` never panics on arbitrary bounded
/// datagrams, and every accepted message obeys the magic-cookie, 4-byte length alignment,
/// and exact frame-length invariants.
#[kani::proof]
#[kani::unwind(10)]
fn kani_stun_message_decode_no_panic_and_invariants() {
    let raw: [u8; 44] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let slice = &raw[..len];

    let mut msg = Message::new();
    if msg.unmarshal_binary(slice).is_ok() {
        assert!(is_stun_message(slice));
        assert_eq!(msg.length % 4, 0);
        assert_eq!(MESSAGE_HEADER_SIZE + msg.length as usize, len);
    }
}

/// RFC 8489 §14: encoding a STUN message with a symbolic transaction ID and bounded TLV
/// attribute value always roundtrips through `Message::decode` with identical header and
/// attribute value bytes.
#[kani::proof]
#[kani::unwind(6)]
fn kani_stun_message_tlv_roundtrip() {
    let tx_bytes: [u8; 12] = kani::any();
    let attr_type = AttrType(kani::any());
    let val_buf: [u8; 12] = kani::any();
    let val_len: usize = kani::any();
    kani::assume(val_len <= val_buf.len());

    let mut msg = Message::new();
    msg.set_type(BINDING_REQUEST);
    msg.transaction_id = TransactionId(tx_bytes);
    msg.write_header();
    msg.add(attr_type, &val_buf[..val_len]);

    let mut decoded = Message::new();
    decoded
        .unmarshal_binary(&msg.raw)
        .expect("encoded STUN message must decode");
    assert_eq!(decoded.typ, BINDING_REQUEST);
    assert_eq!(decoded.transaction_id.0, tx_bytes);
    assert_eq!(decoded.attributes.0.len(), 1);
    assert_eq!(
        decoded.attributes.0[0].value.as_slice(),
        &val_buf[..val_len]
    );
}

/// RFC 8489 §14: TLV attribute padding length is always 4-byte aligned and adds 0..=3
/// padding bytes.
#[kani::proof]
fn kani_stun_nearest_padded_value_length_aligned() {
    let len: usize = kani::any();
    kani::assume(len <= 65_532);

    let padded = nearest_padded_value_length(len);
    assert!(padded >= len);
    assert!(padded < len + 4);
    assert_eq!(padded % 4, 0);
}
