//! RFC 9000 §16 QUIC variable-length integer (`varint`) encoder and decoder.
//!
//! QUIC encodes unsigned integers in `[0, 2^62 - 1]` using 1, 2, 4, or 8 bytes,
//! with the two most-significant bits of the first byte specifying `log2(length)`:
//!
//! | 2MSB | Length | Usable Bits | Range |
//! |---|---|---|---|
//! | `0b00` | 1 byte | 6 | `0..=63` |
//! | `0b01` | 2 bytes | 14 | `0..=16_383` |
//! | `0b10` | 4 bytes | 30 | `0..=1_073_741_823` |
//! | `0b11` | 8 bytes | 62 | `0..=4_611_686_018_427_387_903` |
//!
//! Every decoder in this module checks bounds strictly and returns typed
//! [`MoqError`] variants rather than panicking on truncated or malformed inputs.

use crate::error::{MoqError, Result};

/// Maximum value representable in a 1-byte QUIC varint (`2^6 - 1`).
pub const MAX_1BYTE_VARINT: u64 = (1u64 << 6) - 1;

/// Maximum value representable in a 2-byte QUIC varint (`2^14 - 1`).
pub const MAX_2BYTE_VARINT: u64 = (1u64 << 14) - 1;

/// Maximum value representable in a 4-byte QUIC varint (`2^30 - 1`).
pub const MAX_4BYTE_VARINT: u64 = (1u64 << 30) - 1;

/// Maximum value representable in an 8-byte QUIC varint (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Returns the minimal encoded byte length (`1`, `2`, `4`, or `8`) for `value`,
/// or `None` if `value > MAX_VARINT`.
#[must_use]
pub const fn encoded_len(value: u64) -> Option<usize> {
    if value <= MAX_1BYTE_VARINT {
        Some(1)
    } else if value <= MAX_2BYTE_VARINT {
        Some(2)
    } else if value <= MAX_4BYTE_VARINT {
        Some(4)
    } else if value <= MAX_VARINT {
        Some(8)
    } else {
        None
    }
}

/// Appends `value` encoded as a minimal RFC 9000 §16 QUIC varint to `out`.
///
/// Returns the number of bytes appended (`1`, `2`, `4`, or `8`).
pub fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<usize> {
    if value <= MAX_1BYTE_VARINT {
        out.push(value as u8);
        Ok(1)
    } else if value <= MAX_2BYTE_VARINT {
        let encoded = (value as u16) | 0x4000;
        out.extend_from_slice(&encoded.to_be_bytes());
        Ok(2)
    } else if value <= MAX_4BYTE_VARINT {
        let encoded = (value as u32) | 0x8000_0000;
        out.extend_from_slice(&encoded.to_be_bytes());
        Ok(4)
    } else if value <= MAX_VARINT {
        let encoded = value | 0xC000_0000_0000_0000;
        out.extend_from_slice(&encoded.to_be_bytes());
        Ok(8)
    } else {
        Err(MoqError::VarIntOverflow(value))
    }
}

/// Writes `value` encoded as a minimal RFC 9000 §16 QUIC varint into `dst`.
///
/// Returns the number of bytes written (`1`, `2`, `4`, or `8`).
pub fn encode_varint_to_slice(value: u64, dst: &mut [u8]) -> Result<usize> {
    let needed = encoded_len(value).ok_or(MoqError::VarIntOverflow(value))?;
    if dst.len() < needed {
        return Err(MoqError::BufferTooSmall {
            needed,
            available: dst.len(),
        });
    }
    match needed {
        1 => {
            dst[0] = value as u8;
        }
        2 => {
            let encoded = (value as u16) | 0x4000;
            dst[..2].copy_from_slice(&encoded.to_be_bytes());
        }
        4 => {
            let encoded = (value as u32) | 0x8000_0000;
            dst[..4].copy_from_slice(&encoded.to_be_bytes());
        }
        8 => {
            let encoded = value | 0xC000_0000_0000_0000;
            dst[..8].copy_from_slice(&encoded.to_be_bytes());
        }
        _ => unreachable!("encoded_len only returns 1, 2, 4, or 8"),
    }
    Ok(needed)
}

/// Decodes a single RFC 9000 §16 QUIC varint from the start of `input`.
///
/// Accepts both minimal and non-minimal encodings as required by RFC 9000 §16.
/// Returns `(value, bytes_consumed)`.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = input.first() else {
        return Err(MoqError::UnexpectedEof {
            needed: 1,
            available: 0,
        });
    };

    let prefix = first >> 6;
    let len = 1usize << prefix;
    if input.len() < len {
        return Err(MoqError::UnexpectedEof {
            needed: len,
            available: input.len(),
        });
    }

    let value = match len {
        1 => u64::from(first & 0x3F),
        2 => {
            let raw = u16::from_be_bytes([first & 0x3F, input[1]]);
            u64::from(raw)
        }
        4 => {
            let raw = u32::from_be_bytes([first & 0x3F, input[1], input[2], input[3]]);
            u64::from(raw)
        }
        8 => u64::from_be_bytes([
            first & 0x3F,
            input[1],
            input[2],
            input[3],
            input[4],
            input[5],
            input[6],
            input[7],
        ]),
        _ => unreachable!("1 << (u8 >> 6) is always 1, 2, 4, or 8"),
    };

    Ok((value, len))
}

/// Decodes a QUIC varint from `cursor`, advancing `cursor` past the consumed bytes.
pub fn decode_varint_cursor(cursor: &mut &[u8]) -> Result<u64> {
    let (val, used) = decode_varint(cursor)?;
    *cursor = &cursor[used..];
    Ok(val)
}

/// Encodes a varint-length-prefixed byte slice into `out`.
pub(crate) fn encode_bytes(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len_u64 = u64::try_from(data.len()).map_err(|_| MoqError::PayloadTooLarge {
        size: data.len(),
        max: usize::MAX,
    })?;
    encode_varint(len_u64, out)?;
    out.extend_from_slice(data);
    Ok(())
}

/// Decodes a varint-length-prefixed byte slice from `cursor`, enforcing `max_len`.
pub(crate) fn decode_bytes<'a>(cursor: &mut &'a [u8], max_len: usize) -> Result<&'a [u8]> {
    let len_u64 = decode_varint_cursor(cursor)?;
    let len = usize::try_from(len_u64).map_err(|_| MoqError::PayloadTooLarge {
        size: usize::MAX,
        max: max_len,
    })?;
    if len > max_len {
        return Err(MoqError::PayloadTooLarge {
            size: len,
            max: max_len,
        });
    }
    if cursor.len() < len {
        return Err(MoqError::UnexpectedEof {
            needed: len,
            available: cursor.len(),
        });
    }
    let (slice, rest) = cursor.split_at(len);
    *cursor = rest;
    Ok(slice)
}

/// Decodes a single byte from `cursor`.
pub(crate) fn decode_u8_cursor(cursor: &mut &[u8]) -> Result<u8> {
    let Some((&first, rest)) = cursor.split_first() else {
        return Err(MoqError::UnexpectedEof {
            needed: 1,
            available: 0,
        });
    };
    *cursor = rest;
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_appendix_test_vectors() {
        // RFC 9000 Section A.1 sample variable-length integers.
        let cases: &[(&[u8], u64)] = &[
            (&[0x25], 37),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
        ];

        for &(wire, expected) in cases {
            let (decoded, used) = decode_varint(wire).unwrap();
            assert_eq!(decoded, expected);
            assert_eq!(used, wire.len());

            let mut out = Vec::new();
            let written = encode_varint(expected, &mut out).unwrap();
            assert_eq!(written, wire.len());
            assert_eq!(out.as_slice(), wire);
        }
    }

    #[test]
    fn non_minimal_encoding_decodes_cleanly() {
        // RFC 9000 §A.1: 2-byte encoding of 37 (`0x4025`).
        let (val, used) = decode_varint(&[0x40, 0x25]).unwrap();
        assert_eq!(val, 37);
        assert_eq!(used, 2);

        // 8-byte encoding of 0.
        let (val, used) = decode_varint(&[0xC0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(val, 0);
        assert_eq!(used, 8);
    }

    #[test]
    fn boundary_values_roundtrip() {
        let boundaries = [
            0u64,
            1,
            MAX_1BYTE_VARINT,
            MAX_1BYTE_VARINT + 1,
            MAX_2BYTE_VARINT,
            MAX_2BYTE_VARINT + 1,
            MAX_4BYTE_VARINT,
            MAX_4BYTE_VARINT + 1,
            MAX_VARINT,
        ];

        for v in boundaries {
            let mut buf = Vec::new();
            let n = encode_varint(v, &mut buf).unwrap();
            assert_eq!(Some(n), encoded_len(v));

            let mut slice_buf = [0u8; 8];
            let m = encode_varint_to_slice(v, &mut slice_buf).unwrap();
            assert_eq!(n, m);
            assert_eq!(&slice_buf[..m], buf.as_slice());

            let (decoded, used) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(used, n);
        }
    }

    #[test]
    fn overflow_and_truncation_return_typed_errors() {
        assert_eq!(encoded_len(MAX_VARINT + 1), None);
        assert_eq!(
            encode_varint(MAX_VARINT + 1, &mut Vec::new()),
            Err(MoqError::VarIntOverflow(MAX_VARINT + 1))
        );
        assert_eq!(
            encode_varint(u64::MAX, &mut Vec::new()),
            Err(MoqError::VarIntOverflow(u64::MAX))
        );

        assert_eq!(
            decode_varint(&[]),
            Err(MoqError::UnexpectedEof {
                needed: 1,
                available: 0
            })
        );
        // 2-byte prefix with only 1 byte
        assert_eq!(
            decode_varint(&[0x40]),
            Err(MoqError::UnexpectedEof {
                needed: 2,
                available: 1
            })
        );
        // 4-byte prefix with only 3 bytes
        assert_eq!(
            decode_varint(&[0x80, 0x01, 0x02]),
            Err(MoqError::UnexpectedEof {
                needed: 4,
                available: 3
            })
        );
        // 8-byte prefix with only 7 bytes
        assert_eq!(
            decode_varint(&[0xC0, 1, 2, 3, 4, 5, 6]),
            Err(MoqError::UnexpectedEof {
                needed: 8,
                available: 7
            })
        );

        let mut tiny = [0u8; 1];
        assert_eq!(
            encode_varint_to_slice(MAX_1BYTE_VARINT + 1, &mut tiny),
            Err(MoqError::BufferTooSmall {
                needed: 2,
                available: 1
            })
        );
    }
}
