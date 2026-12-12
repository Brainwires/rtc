use bytes::BytesMut;

use crate::codec::av1::leb128::{BytesMutExt, leb128_size, read_leb128};
use crate::codec::av1::obu::{
    OBU_HAS_EXTENSION_BIT, OBU_TYPE_FRAME, OBU_TYPE_FRAME_HEADER, OBU_TYPE_METADATA,
    OBU_TYPE_SEQUENCE_HEADER, OBU_TYPE_TEMPORAL_DELIMITER, OBU_TYPE_TILE_GROUP, OBU_TYPE_TILE_LIST,
};
use crate::error::Result;

use super::*;

pub(super) const OBU_EXTENSION_S1T1: u8 = 0b0010_1000;
const NEW_CODED_VIDEO_SEQUENCE_BIT: u8 = 0b0000_1000;

pub(super) struct Av1Obu {
    header: u8,
    extension: u8,
    payload: Vec<u8>,
}

impl Av1Obu {
    pub fn new(obu_type: u8) -> Self {
        Self {
            header: obu_type << 3 | OBU_HAS_SIZE_BIT,
            extension: 0,
            payload: vec![],
        }
    }

    pub fn with_extension(mut self, extension: u8) -> Self {
        self.extension = extension;
        self.header |= OBU_HAS_EXTENSION_BIT;
        self
    }

    pub fn without_size(mut self) -> Self {
        self.header &= !OBU_HAS_SIZE_BIT;
        self
    }

    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = payload;
        self
    }
}

pub(super) fn build_av1_frame(obus: &Vec<Av1Obu>) -> Bytes {
    let mut raw = vec![];
    for obu in obus {
        raw.push(obu.header);
        if obu.header & OBU_HAS_EXTENSION_BIT != 0 {
            raw.push(obu.extension);
        }
        if obu.header & OBU_HAS_SIZE_BIT != 0 {
            // write size in leb128 format.
            let mut payload_size = obu.payload.len();
            while payload_size >= 0b1000_0000 {
                raw.push(0b1000_0000 | (payload_size & 0b0111_1111) as u8);
                payload_size >>= 7;
            }
            raw.push(payload_size as u8);
        }
        raw.extend_from_slice(&obu.payload);
    }
    Bytes::from(raw)
}

#[test]
fn test_packetize_one_obu_without_size_and_extension() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME)
            .without_size()
            .with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0001_0000,         // aggregation header
            OBU_TYPE_FRAME << 3, // header
            1,
            2,
            3,
            4,
            5,
            6,
            7
        ]]
    );
    Ok(())
}

#[test]
fn test_packetize_one_obu_without_size_with_extension() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME)
            .without_size()
            .with_extension(OBU_EXTENSION_S1T1)
            .with_payload(vec![2, 3, 4, 5, 6, 7]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0001_0000,                                 // aggregation header
            OBU_TYPE_FRAME << 3 | OBU_HAS_EXTENSION_BIT, // header
            OBU_EXTENSION_S1T1,                          // extension header
            2,
            3,
            4,
            5,
            6,
            7
        ]]
    );
    Ok(())
}

#[test]
fn removes_obu_size_field_without_extension() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![11, 12, 13, 14, 15, 16, 17]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0001_0000,         // aggregation header
            OBU_TYPE_FRAME << 3, // header
            11,
            12,
            13,
            14,
            15,
            16,
            17
        ]]
    );
    Ok(())
}

#[test]
fn removes_obu_size_field_with_extension() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME)
            .with_extension(OBU_EXTENSION_S1T1)
            .with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0001_0000,                                 // aggregation header
            OBU_TYPE_FRAME << 3 | OBU_HAS_EXTENSION_BIT, // header
            OBU_EXTENSION_S1T1,                          // extension header
            1,
            2,
            3,
            4,
            5,
            6,
            7
        ]]
    );
    Ok(())
}

#[test]
fn test_omits_size_for_last_obu_when_three_obus_fits_into_the_packet() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6]),
        Av1Obu::new(OBU_TYPE_METADATA).with_payload(vec![11, 12, 13, 14]),
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![21, 22, 23, 24, 25, 26]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0011_1000,                   // aggregation header
            7,                             // size of the first OBU
            OBU_TYPE_SEQUENCE_HEADER << 3, // header of the first OBU
            1,
            2,
            3,
            4,
            5,
            6,
            5,                      // size of the second OBU
            OBU_TYPE_METADATA << 3, // header of the second OBU
            11,
            12,
            13,
            14,
            OBU_TYPE_FRAME << 3, // header of the third OBU
            21,
            22,
            23,
            24,
            25,
            26,
        ]]
    );
    Ok(())
}

#[test]
fn test_use_size_for_all_obus_when_four_obus_fits_into_the_packet() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6]),
        Av1Obu::new(OBU_TYPE_METADATA).with_payload(vec![11, 12, 13, 14]),
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![21, 22, 23]),
        Av1Obu::new(OBU_TYPE_TILE_GROUP).with_payload(vec![31, 32, 33, 34, 35, 36]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0000_1000,                   // aggregation header
            7,                             // size of the first OBU
            OBU_TYPE_SEQUENCE_HEADER << 3, // header of the first OBU
            1,
            2,
            3,
            4,
            5,
            6,
            5,                      // size of the second OBU
            OBU_TYPE_METADATA << 3, // header of the second OBU
            11,
            12,
            13,
            14,
            4,                   // size of the third OBU
            OBU_TYPE_FRAME << 3, // header of the third OBU
            21,
            22,
            23,
            7,                        // size of the fourth OBU
            OBU_TYPE_TILE_GROUP << 3, // header of the fourth OBU
            31,
            32,
            33,
            34,
            35,
            36
        ]]
    );
    Ok(())
}

#[test]
fn test_discards_temporal_delimiter_and_tile_list_obu() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_TEMPORAL_DELIMITER),
        Av1Obu::new(OBU_TYPE_METADATA),
        Av1Obu::new(OBU_TYPE_TILE_LIST).with_payload(vec![1, 2, 3, 4, 5, 6]),
        Av1Obu::new(OBU_TYPE_FRAME_HEADER).with_payload(vec![21, 22, 23]),
        Av1Obu::new(OBU_TYPE_TILE_GROUP).with_payload(vec![31, 32, 33, 34, 35, 36]),
    ]);
    let mut payloader = Av1Payloader::default();
    assert_eq!(
        payloader.payload(1200, &frame)?,
        vec![vec![
            0b0011_0000,                // aggregation header
            1,                          // size of the first OBU
            OBU_TYPE_METADATA << 3,     // header of the first OBU
            4,                          // size of the second OBU
            OBU_TYPE_FRAME_HEADER << 3, // header of the second OBU
            21,
            22,
            23,
            OBU_TYPE_TILE_GROUP << 3, // header of the fourth OBU
            31,
            32,
            33,
            34,
            35,
            36
        ]]
    );
    Ok(())
}

#[test]
fn test_split_two_obus_into_two_packet_force_split_obu_header() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME_HEADER)
            .with_extension(OBU_EXTENSION_S1T1)
            .with_payload(vec![21]),
        Av1Obu::new(OBU_TYPE_TILE_GROUP)
            .with_extension(OBU_EXTENSION_S1T1)
            .with_payload(vec![11, 12, 13, 14]),
    ]);
    let mut payloader = Av1Payloader::default();

    // Craft expected payloads so that there is only one way to split original
    // frame into two packets.
    assert_eq!(
        payloader.payload(6, &frame)?,
        vec![
            vec![
                0b0110_0000,                                        // aggregation header
                3,                                                  // size of the first OBU
                OBU_TYPE_FRAME_HEADER << 3 | OBU_HAS_EXTENSION_BIT, // header of the first OBU
                OBU_EXTENSION_S1T1,                                 // extension header
                21,
                OBU_TYPE_TILE_GROUP << 3 | OBU_HAS_EXTENSION_BIT, // header of the second OBU
            ],
            vec![
                0b1001_0000, // aggregation header
                OBU_EXTENSION_S1T1,
                11,
                12,
                13,
                14
            ]
        ]
    );
    Ok(())
}

/// The first frame header byte of a shown key frame: show_existing_frame 0, frame_type
/// KEY_FRAME (0), show_frame 1.
const SHOWN_KEY_FRAME: u8 = 0x10;
/// The same for a shown inter frame (frame_type 1).
const SHOWN_INTER_FRAME: u8 = 0x30;

#[test]
fn test_sets_n_bit_at_the_first_packet_of_a_key_frame_with_sequence_header() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![SHOWN_KEY_FRAME, 2, 3]),
    ]);
    let mut payloader = Av1Payloader::default();
    let result = payloader.payload(6, &frame)?;
    assert!(result.len() >= 2);
    assert_eq!(
        result[0][0] & NEW_CODED_VIDEO_SEQUENCE_BIT,
        NEW_CODED_VIDEO_SEQUENCE_BIT
    );
    for packet in &result[1..] {
        assert_eq!(packet[0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    }
    Ok(())
}

/// A sequence header with no frame header after it does not start a coded video sequence
/// (AV1 spec 7.5 needs the frame header to be a shown key frame).
#[test]
fn test_doesnt_set_n_bit_for_a_sequence_header_alone() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
    ]);
    let mut payloader = Av1Payloader::default();
    for packet in payloader.payload(6, &frame)? {
        assert_eq!(packet[0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    }
    Ok(())
}

#[test]
fn test_doesnt_set_n_bit_at_the_packets_of_a_key_frame_without_sequence_header() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
    ]);
    let mut payloader = Av1Payloader::default();
    let result = payloader.payload(6, &frame)?;
    assert_eq!(result.len(), 2);
    assert_eq!(result[0][0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    assert_eq!(result[1][0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    Ok(())
}

#[test]
fn test_doesnt_set_n_bit_at_the_packets_of_a_delta_frame() -> Result<()> {
    // A sequence header repeated on an inter frame starts nothing.
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![SHOWN_INTER_FRAME, 2, 3]),
    ]);
    let mut payloader = Av1Payloader::default();
    for packet in payloader.payload(6, &frame)? {
        assert_eq!(packet[0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    }
    Ok(())
}

#[test]
fn test_doesnt_set_n_bit_for_a_key_frame_of_a_higher_temporal_layer() -> Result<()> {
    // Extension header temporal_id 1 (bits 7-5).
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![1, 2, 3, 4, 5, 6, 7]),
        Av1Obu::new(OBU_TYPE_FRAME)
            .with_extension(0x20)
            .with_payload(vec![SHOWN_KEY_FRAME, 2, 3]),
    ]);
    let mut payloader = Av1Payloader::default();
    for packet in payloader.payload(6, &frame)? {
        assert_eq!(packet[0] & NEW_CODED_VIDEO_SEQUENCE_BIT, 0);
    }
    Ok(())
}

#[test]
fn test_split_single_obu_into_two_packets() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![11, 12, 13, 14, 15, 16, 17, 18, 19]),
    ]);
    let mut payloader = Av1Payloader::default();
    // let result = payloader.payload(8, &frame)?;
    // println!("{:?}", result[0].to_vec());
    // println!("{:?}", result[1].to_vec());
    assert_eq!(
        payloader.payload(8, &frame)?,
        vec![
            vec![
                0b0101_0000,         // aggregation header
                OBU_TYPE_FRAME << 3, // header
                11,
                12,
                13,
                14,
                15,
                16
            ],
            vec![
                0b1001_0000, // aggregation header
                17,
                18,
                19
            ],
        ]
    );

    Ok(())
}

#[test]
fn test_split_single_obu_into_many_packets() -> Result<()> {
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![27; 1200]),
    ]);
    let mut payloader = Av1Payloader::default();
    let result = payloader.payload(100, &frame)?;
    assert_eq!(result.len(), 13);
    assert_eq!(result[0], {
        let mut ret = vec![
            0b0101_0000,         // aggregation header
            OBU_TYPE_FRAME << 3, // header
        ];
        ret.extend(vec![27; 98]);
        ret
    });
    for packet in result.iter().take(12).skip(1) {
        assert_eq!(packet.to_vec(), {
            let mut ret = vec![
                0b1101_0000, // aggregation header
            ];
            ret.extend(vec![27; 99]);
            ret
        });
    }
    assert_eq!(result[12], {
        let mut ret = vec![
            0b1001_0000, // aggregation header
        ];
        ret.extend(vec![27; 13]);
        ret
    });

    Ok(())
}

#[test]
fn test_split_two_obus_into_two_packets() -> Result<()> {
    // 2nd OBU is too large to fit into one packet, so its head would be in the
    // same packet as the 1st OBU.
    let frame = build_av1_frame(&vec![
        Av1Obu::new(OBU_TYPE_SEQUENCE_HEADER).with_payload(vec![11, 12]),
        Av1Obu::new(OBU_TYPE_FRAME).with_payload(vec![1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ]);
    let mut payloader = Av1Payloader::default();
    let result = payloader.payload(8, &frame)?;
    assert_eq!(
        result,
        vec![
            vec![
                0b0110_1000,                   // aggregation header
                3,                             // size of the first OBU
                OBU_TYPE_SEQUENCE_HEADER << 3, // header
                11,
                12,
                OBU_TYPE_FRAME << 3, // header of the second OBU
                1,
                2
            ],
            vec![
                0b1001_0000, // aggregation header
                3,
                4,
                5,
                6,
                7,
                8,
                9
            ]
        ]
    );
    Ok(())
}

#[test]
fn read_leb128_0() {
    let bytes = vec![0u8];
    let (payload_size, leb128_size) = read_leb128(&bytes).unwrap();
    assert_eq!(payload_size, 0);
    assert_eq!(leb128_size, 1);
}

#[test]
fn read_leb128_5_byte() {
    let bytes = vec![0xC3, 0x80, 0x81, 0x80, 0x00];
    let (payload_size, leb128_size) = read_leb128(&bytes).unwrap();
    assert_eq!(leb128_size, 5);
    assert_eq!(payload_size, 16451);
}

#[test]
fn put_leb128_single_byte_values() {
    // Values that fit in 7 bits encode to a single unchanged byte.
    for &v in &[0u32, 1, 42, 127] {
        let mut buf = BytesMut::new();
        buf.put_leb128(v);
        assert_eq!(buf.as_ref(), &[v as u8][..]);
    }
}

#[test]
fn put_leb128_128_is_two_bytes() {
    // Regression test for https://github.com/webrtc-rs/rtc/issues/92: 128 must
    // encode as [0x80, 0x01], not the previously produced [129, 128, 2].
    let mut buf = BytesMut::new();
    buf.put_leb128(128);
    assert_eq!(buf.as_ref(), &[0x80u8, 0x01][..]);
}

#[test]
fn put_leb128_matches_size_and_roundtrips() {
    // Covers single-byte, multi-byte, and the full-width 5-byte cases. Values
    // >= 2^28 need five LEB128 bytes, which the previous u32-packing encoder
    // could not represent (it overflowed / panicked in debug builds).
    for &v in &[
        0u32,
        1,
        127,
        128,
        300,
        16451,
        0x0FFF_FFFF,
        0x1000_0000,
        u32::MAX,
    ] {
        let mut buf = BytesMut::new();
        buf.put_leb128(v);
        assert_eq!(buf.len(), leb128_size(v), "encoded length mismatch for {v}");

        let (decoded, size) = read_leb128(&buf).unwrap();
        assert_eq!(decoded, v, "round-trip failed for {v}");
        assert_eq!(size, leb128_size(v), "read size mismatch for {v}");
    }
}

/// AV1 4.10.5: a leb128 value ends within 8 bytes and fits 32 bits.
#[test]
fn read_leb128_refuses_what_is_not_a_value() {
    // No byte without the continuation bit.
    assert_eq!(read_leb128(&[]), None);
    assert_eq!(read_leb128(&[0x80]), None);
    assert_eq!(read_leb128(&[0xFF, 0xFF, 0xFF]), None);
    // u32::MAX is the largest value; 2^32 is one too many.
    assert_eq!(
        read_leb128(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        Some((u32::MAX, 5))
    );
    assert_eq!(read_leb128(&[0x80, 0x80, 0x80, 0x80, 0x10]), None);
    // Eight bytes is the longest form; the ninth byte is never read.
    assert_eq!(
        read_leb128(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x55]),
        Some((1, 8))
    );
    assert_eq!(
        read_leb128(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        None
    );
}
