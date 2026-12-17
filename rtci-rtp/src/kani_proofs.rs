//! Kani bounded model-checking proof harnesses for `rtci-rtp` header & RFC 8285
//! extension parsing, packet unmarshaling, and marshal/unmarshal roundtrip invariants.
//!
//! Run with `./scripts/run-kani.sh rtci-rtp`.

use bytes::Bytes;
use shared::marshal::{Marshal, MarshalSize, Unmarshal};

use crate::header::{
    EXTENSION_PROFILE_ONE_BYTE, EXTENSION_PROFILE_TWO_BYTE, ExtensionForm, Header, RTP_VERSION,
};
use crate::packet::Packet;

/// RFC 3550 §5.1 / RFC 8285: `Header::unmarshal` never panics on arbitrary bounded byte
/// slices, always enforces `version == 2` and `csrc.len() <= 15`, and never consumes more
/// bytes than provided.
#[kani::proof]
#[kani::unwind(18)]
fn kani_rtp_header_unmarshal_no_panic_and_bounds() {
    let raw: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mut buf = Bytes::copy_from_slice(&raw[..len]);

    if let Ok(hdr) = Header::unmarshal(&mut buf) {
        assert_eq!(hdr.version, RTP_VERSION);
        assert!(hdr.csrc.len() <= 15);
        assert!(hdr.marshal_size() <= len);
    }
}

/// RFC 3550 §5.1: `Packet::unmarshal` never panics on arbitrary bounded datagrams and
/// preserves the version-2 invariant on every accepted packet.
#[kani::proof]
#[kani::unwind(18)]
fn kani_rtp_packet_unmarshal_no_panic() {
    let raw: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mut buf = Bytes::copy_from_slice(&raw[..len]);

    if let Ok(pkt) = Packet::unmarshal(&mut buf) {
        assert_eq!(pkt.header.version, RTP_VERSION);
    }
}

/// RFC 3550 / RFC 8285: marshaling a symbolic RTP `Header` with an optional one-byte
/// header extension always roundtrips identically through `Header::unmarshal`.
#[kani::proof]
#[kani::unwind(8)]
fn kani_rtp_header_roundtrip() {
    let mut hdr = Header {
        version: RTP_VERSION,
        padding: false,
        extension: false,
        marker: kani::any(),
        payload_type: kani::any::<u8>() & 0x7F,
        sequence_number: kani::any(),
        timestamp: kani::any(),
        ssrc: kani::any(),
        ..Header::default()
    };

    let with_ext: bool = kani::any();
    if with_ext {
        let ext_id: u8 = kani::any();
        kani::assume((1..=14).contains(&ext_id));
        let ext_buf: [u8; 4] = kani::any();
        let ext_len: usize = kani::any();
        kani::assume((1..=4).contains(&ext_len));
        hdr.set_extension(ext_id, Bytes::copy_from_slice(&ext_buf[..ext_len]))
            .expect("set valid one-byte extension");
    }

    let wire = hdr.marshal().expect("marshal valid RTP header");
    let mut reader = wire;
    let decoded = Header::unmarshal(&mut reader).expect("unmarshal marshaled RTP header");
    assert_eq!(decoded.version, hdr.version);
    assert_eq!(decoded.marker, hdr.marker);
    assert_eq!(decoded.payload_type, hdr.payload_type);
    assert_eq!(decoded.sequence_number, hdr.sequence_number);
    assert_eq!(decoded.timestamp, hdr.timestamp);
    assert_eq!(decoded.ssrc, hdr.ssrc);
    assert_eq!(decoded.extension, hdr.extension);
}

/// RFC 8285 §4.2–4.3: `ExtensionForm::of_profile` partitions the full 16-bit profile space
/// cleanly without panic.
#[kani::proof]
fn kani_rtp_extension_form_classification() {
    let profile: u16 = kani::any();
    let form = ExtensionForm::of_profile(profile);
    if profile == EXTENSION_PROFILE_ONE_BYTE {
        assert_eq!(form, ExtensionForm::OneByte);
    } else if (profile & 0xFFF0) == EXTENSION_PROFILE_TWO_BYTE {
        assert_eq!(form, ExtensionForm::TwoByte);
    } else {
        assert_eq!(form, ExtensionForm::Rfc3550);
    }
}
