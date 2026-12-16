//! Pure-Rust EBML (Extensible Binary Meta Language, RFC 8794) variable-length integer
//! (VINT) and element encoders/decoders used by [`crate::webm`].

use crate::error::{RecordError, Result};

/// Maximum known data size representable in an 8-octet EBML VINT (`2^56 - 2`).
///
/// The all-ones payload (`2^56 - 1`) is reserved by RFC 8794 Section 6.2 to represent
/// an unknown-sized (streaming) element.
pub const MAX_VINT_DATA_SIZE: u64 = (1u64 << 56) - 2;

/// 8-octet EBML unknown-size marker (`0x01FFFFFFFFFFFFFF`), standard for streaming
/// Matroska/WebM `Segment` elements.
pub const UNKNOWN_SIZE_8: [u8; 8] = [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// 1-octet EBML unknown-size marker (`0xFF`).
pub const UNKNOWN_SIZE_1: [u8; 1] = [0xFF];

/// Decoded EBML element data size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VintSize {
    /// Known element payload length in bytes.
    Known(u64),
    /// Unknown / streaming element length (all VINT data bits set to `1`).
    Unknown,
}

/// Encodes an EBML element ID (`1..=4` octets) into `out`.
///
/// Element IDs already include their VINT marker bit (for example `0x1A45DFA3` for
/// `EBML`, `0x18538067` for `Segment`, `0xA3` for `SimpleBlock`).
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `id` is `0` or its leading marker
/// bit does not match its octet width.
pub fn write_element_id(out: &mut Vec<u8>, id: u32) -> Result<()> {
    if id == 0 {
        return Err(RecordError::InvalidEbmlParameter("element ID cannot be 0"));
    }
    if id <= 0xFF {
        if (id & 0x80) == 0 {
            return Err(RecordError::InvalidEbmlParameter(
                "1-byte EBML element ID missing leading 0x80 marker bit",
            ));
        }
        out.push(id as u8);
    } else if id <= 0xFFFF {
        if (id & 0xC000) != 0x4000 {
            return Err(RecordError::InvalidEbmlParameter(
                "2-byte EBML element ID missing leading 0x4000 marker bit",
            ));
        }
        out.extend_from_slice(&(id as u16).to_be_bytes());
    } else if id <= 0xFF_FFFF {
        if (id & 0xE0_0000) != 0x20_0000 {
            return Err(RecordError::InvalidEbmlParameter(
                "3-byte EBML element ID missing leading 0x200000 marker bit",
            ));
        }
        out.push((id >> 16) as u8);
        out.push((id >> 8) as u8);
        out.push(id as u8);
    } else {
        if (id & 0xF000_0000) != 0x1000_0000 {
            return Err(RecordError::InvalidEbmlParameter(
                "4-byte EBML element ID missing leading 0x10000000 marker bit",
            ));
        }
        out.extend_from_slice(&id.to_be_bytes());
    }
    Ok(())
}

/// Encodes an unsigned integer as a minimal-width EBML VINT data size (`1..=8` octets).
///
/// Follows RFC 8794 Section 4/6: all-ones data bit patterns are reserved for unknown
/// sizes, so each width `n` encodes values up to `(1 << (7 * n)) - 2`.
///
/// # Errors
///
/// Returns [`RecordError::EbmlValueOutOfRange`] if `value > MAX_VINT_DATA_SIZE`.
pub fn write_vint_size(out: &mut Vec<u8>, value: u64) -> Result<()> {
    let width = vint_size_width(value)?;
    write_vint_size_fixed(out, value, width)
}

/// Returns the minimum octet width (`1..=8`) required to encode `value` as an EBML VINT size.
///
/// # Errors
///
/// Returns [`RecordError::EbmlValueOutOfRange`] if `value > MAX_VINT_DATA_SIZE`.
pub fn vint_size_width(value: u64) -> Result<usize> {
    for width in 1..=8usize {
        let max_val = (1u64 << (7 * width)) - 2;
        if value <= max_val {
            return Ok(width);
        }
    }
    Err(RecordError::EbmlValueOutOfRange(value))
}

/// Encodes `value` as an EBML VINT data size using an exact fixed octet `width` (`1..=8`).
///
/// Useful when reserving a fixed-width size placeholder (such as 4 or 8 bytes) that will
/// later be patched in place once a master element's body length is known.
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `width` is not in `1..=8`, or
/// [`RecordError::EbmlValueOutOfRange`] if `value` does not fit in `width` octets.
pub fn write_vint_size_fixed(out: &mut Vec<u8>, value: u64, width: usize) -> Result<()> {
    let encoded = encode_vint_size_fixed(value, width)?;
    out.extend_from_slice(&encoded[8 - width..]);
    Ok(())
}

/// Encodes `value` into a fixed-width EBML VINT aligned to the tail of an 8-byte buffer.
///
/// The valid encoded bytes occupy `&buf[8 - width .. 8]`.
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `width` is not in `1..=8`, or
/// [`RecordError::EbmlValueOutOfRange`] if `value` exceeds `(1 << (7 * width)) - 2`.
pub fn encode_vint_size_fixed(value: u64, width: usize) -> Result<[u8; 8]> {
    if !(1..=8).contains(&width) {
        return Err(RecordError::InvalidEbmlParameter(
            "EBML VINT width must be between 1 and 8 bytes",
        ));
    }
    let marker = 1u64 << (7 * width);
    let max_val = marker - 2;
    if value > max_val {
        return Err(RecordError::EbmlValueOutOfRange(value));
    }
    Ok((value | marker).to_be_bytes())
}

/// Patches a previously reserved fixed-width VINT size slot in `buf` at `offset`.
///
/// # Errors
///
/// Returns an error if `offset + width > buf.len()`, `width` is out of `1..=8`, or
/// `value` does not fit in `width` octets.
pub fn patch_vint_size_fixed(
    buf: &mut [u8],
    offset: usize,
    width: usize,
    value: u64,
) -> Result<()> {
    let encoded = encode_vint_size_fixed(value, width)?;
    let end = offset
        .checked_add(width)
        .ok_or(RecordError::InvalidEbmlParameter("patch offset overflow"))?;
    let slot = buf
        .get_mut(offset..end)
        .ok_or(RecordError::InvalidEbmlParameter(
            "patch range out of bounds",
        ))?;
    slot.copy_from_slice(&encoded[8 - width..]);
    Ok(())
}

/// Appends an EBML unknown-size VINT marker of `width` octets (`1..=8`).
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `width` is not in `1..=8`.
pub fn write_vint_unknown_size(out: &mut Vec<u8>, width: usize) -> Result<()> {
    if !(1..=8).contains(&width) {
        return Err(RecordError::InvalidEbmlParameter(
            "EBML unknown-size VINT width must be between 1 and 8 bytes",
        ));
    }
    let marker = 1u64 << (7 * width);
    let all_ones = marker - 1;
    let bytes = (marker | all_ones).to_be_bytes();
    out.extend_from_slice(&bytes[8 - width..]);
    Ok(())
}

/// Decodes an EBML element ID (`1..=4` octets) from the start of `input`.
///
/// Returns `(element_id, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `input` is empty, truncated, or
/// has an invalid leading VINT marker.
pub fn decode_element_id(input: &[u8]) -> Result<(u32, usize)> {
    let first = *input.first().ok_or(RecordError::InvalidEbmlParameter(
        "unexpected EOF reading ID",
    ))?;
    let lz = first.leading_zeros() as usize;
    let width = lz + 1;
    if width > 4 || input.len() < width {
        return Err(RecordError::InvalidEbmlParameter(
            "invalid or truncated EBML element ID",
        ));
    }
    let mut id = 0u32;
    for &b in &input[..width] {
        id = (id << 8) | u32::from(b);
    }
    Ok((id, width))
}

/// Decodes an EBML VINT data size (`1..=8` octets) from the start of `input`.
///
/// Returns `(size, bytes_consumed)`.
///
/// # Errors
///
/// Returns [`RecordError::InvalidEbmlParameter`] if `input` is empty, truncated, or
/// starts with `0x00`.
pub fn decode_vint_size(input: &[u8]) -> Result<(VintSize, usize)> {
    let first = *input.first().ok_or(RecordError::InvalidEbmlParameter(
        "unexpected EOF reading VINT size",
    ))?;
    if first == 0 {
        return Err(RecordError::InvalidEbmlParameter(
            "EBML VINT leading byte cannot be 0x00",
        ));
    }
    let width = (first.leading_zeros() as usize) + 1;
    if input.len() < width {
        return Err(RecordError::InvalidEbmlParameter(
            "truncated EBML VINT size",
        ));
    }
    let first_mask = (1u8 << (8 - width)) - 1;
    let mut val = u64::from(first & first_mask);
    for &b in &input[1..width] {
        val = (val << 8) | u64::from(b);
    }
    let all_ones = (1u64 << (7 * width)) - 1;
    let size = if val == all_ones {
        VintSize::Unknown
    } else {
        VintSize::Known(val)
    };
    Ok((size, width))
}

/// Writes an EBML unsigned integer element using minimal big-endian representation (`1..=8` bytes).
///
/// # Errors
///
/// Propagates element ID encoding errors.
pub fn write_uint_element(out: &mut Vec<u8>, id: u32, value: u64) -> Result<()> {
    write_element_id(out, id)?;
    let be = value.to_be_bytes();
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &be[first_nonzero..];
    write_vint_size(out, slice.len() as u64)?;
    out.extend_from_slice(slice);
    Ok(())
}

/// Writes an EBML 64-bit IEEE 754 floating-point element.
///
/// # Errors
///
/// Propagates element ID encoding errors.
pub fn write_float64_element(out: &mut Vec<u8>, id: u32, value: f64) -> Result<()> {
    write_element_id(out, id)?;
    write_vint_size(out, 8)?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Writes an EBML UTF-8 / ASCII string element.
///
/// # Errors
///
/// Propagates element ID or VINT size errors.
pub fn write_string_element(out: &mut Vec<u8>, id: u32, value: &str) -> Result<()> {
    write_binary_element(out, id, value.as_bytes())
}

/// Writes an EBML binary (or pre-serialized master) element with an exact VINT size.
///
/// # Errors
///
/// Propagates element ID or VINT size errors.
pub fn write_binary_element(out: &mut Vec<u8>, id: u32, data: &[u8]) -> Result<()> {
    write_element_id(out, id)?;
    write_vint_size(out, data.len() as u64)?;
    out.extend_from_slice(data);
    Ok(())
}

/// Writes an EBML master element header with an 8-octet unknown (streaming) size.
///
/// # Errors
///
/// Propagates element ID encoding errors.
pub fn write_master_unknown_size(out: &mut Vec<u8>, id: u32) -> Result<()> {
    write_element_id(out, id)?;
    out.extend_from_slice(&UNKNOWN_SIZE_8);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vint_size_boundaries_all_8_widths() {
        // Test every single width boundary (max of width n, min of width n+1).
        let cases: &[(u64, usize)] = &[
            (0, 1),
            (1, 1),
            (126, 1), // 2^7 - 2 (0xFE)
            (127, 2), // 2^7 - 1 must move to 2 bytes (0x40 0x7F), NOT 0xFF!
            (16_382, 2),
            (16_383, 3),
            (2_097_150, 3),
            (2_097_151, 4),
            (268_435_454, 4),
            (268_435_455, 5),
            (34_359_738_366, 5),
            (34_359_738_367, 6),
            (4_398_046_511_102, 6),
            (4_398_046_511_103, 7),
            (562_949_953_421_310, 7),
            (562_949_953_421_311, 8),
            (MAX_VINT_DATA_SIZE, 8),
        ];

        for &(val, expected_width) in cases {
            let mut buf = Vec::new();
            write_vint_size(&mut buf, val).unwrap();
            assert_eq!(
                buf.len(),
                expected_width,
                "wrong VINT width for value {val}"
            );
            let (decoded, consumed) = decode_vint_size(&buf).unwrap();
            assert_eq!(consumed, expected_width);
            assert_eq!(decoded, VintSize::Known(val));
        }

        // Exact byte checks for critical boundaries.
        let mut b = Vec::new();
        write_vint_size(&mut b, 0).unwrap();
        assert_eq!(b, [0x80]);

        b.clear();
        write_vint_size(&mut b, 126).unwrap();
        assert_eq!(b, [0xFE]);

        b.clear();
        write_vint_size(&mut b, 127).unwrap();
        assert_eq!(b, [0x40, 0x7F]);

        // Overflow past MAX_VINT_DATA_SIZE (2^56 - 1 is unknown-size sentinel).
        assert!(matches!(
            write_vint_size(&mut b, MAX_VINT_DATA_SIZE + 1),
            Err(RecordError::EbmlValueOutOfRange(_))
        ));
    }

    #[test]
    fn vint_unknown_size_and_fixed_width_patching() {
        for width in 1..=8 {
            let mut buf = Vec::new();
            write_vint_unknown_size(&mut buf, width).unwrap();
            assert_eq!(buf.len(), width);
            let (decoded, consumed) = decode_vint_size(&buf).unwrap();
            assert_eq!(consumed, width);
            assert_eq!(decoded, VintSize::Unknown);
        }

        // Reserve 4-byte fixed VINT size, append body, then patch in place.
        let mut buf = Vec::new();
        write_element_id(&mut buf, 0x1F43_B675).unwrap();
        let size_offset = buf.len();
        write_vint_size_fixed(&mut buf, 0, 4).unwrap();
        buf.extend_from_slice(&[0xAA; 42]);
        patch_vint_size_fixed(&mut buf, size_offset, 4, 42).unwrap();

        let (id, id_len) = decode_element_id(&buf).unwrap();
        assert_eq!(id, 0x1F43_B675);
        let (sz, sz_len) = decode_vint_size(&buf[id_len..]).unwrap();
        assert_eq!(sz_len, 4);
        assert_eq!(sz, VintSize::Known(42));
    }

    #[test]
    fn element_id_roundtrip_all_classes() {
        for &id in &[0xA3u32, 0x4282, 0x2AD7B1, 0x1A45DFA3] {
            let mut buf = Vec::new();
            write_element_id(&mut buf, id).unwrap();
            let (decoded, len) = decode_element_id(&buf).unwrap();
            assert_eq!(decoded, id);
            assert_eq!(len, buf.len());
        }
        assert!(write_element_id(&mut Vec::new(), 0).is_err());
        assert!(write_element_id(&mut Vec::new(), 0x7F).is_err());
    }

    #[test]
    fn vint_error_paths() {
        assert!(decode_vint_size(&[]).is_err());
        assert!(decode_vint_size(&[0x00]).is_err());
        assert!(decode_vint_size(&[0x40]).is_err()); // 2-byte VINT truncated
        assert!(encode_vint_size_fixed(0, 0).is_err());
        assert!(encode_vint_size_fixed(0, 9).is_err());
        assert!(encode_vint_size_fixed(127, 1).is_err());
        assert!(patch_vint_size_fixed(&mut [0u8; 2], 1, 2, 10).is_err());
    }
}
