//! Endian-aware integer decoding and encoding.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Byte order used by a binary format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    Little,
    Big,
}

/// Supported integer widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerWidth {
    Bits8,
    Bits16,
    Bits32,
    Bits64,
}

impl IntegerWidth {
    /// Returns the width in bytes.
    pub fn bytes(self) -> usize {
        match self {
            Self::Bits8 => 1,
            Self::Bits16 => 2,
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }

    /// Returns the width in bits.
    pub fn bits(self) -> u8 {
        (self.bytes() * 8) as u8
    }
}

/// Integer decoding or encoding errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EndianError {
    #[error("insufficient bytes: required {required}, available {available}")]
    InsufficientBytes {
        required: usize,
        available: usize,
    },

    #[error("integer value does not fit in {bits} bits")]
    ValueOutOfRange {
        bits: u8,
    },

    #[error("unsupported integer width: {0}")]
    UnsupportedWidth(usize),
}

/// Decodes an unsigned integer from a byte slice.
pub fn read_unsigned(
    bytes: &[u8],
    endianness: Endianness,
    width: IntegerWidth,
) -> Result<u64, EndianError> {
    let required = width.bytes();

    if bytes.len() < required {
        return Err(EndianError::InsufficientBytes {
            required,
            available: bytes.len(),
        });
    }

    let value = match (endianness, width) {
        (Endianness::Little, IntegerWidth::Bits8) => {
            u64::from(bytes[0])
        }
        (Endianness::Big, IntegerWidth::Bits8) => {
            u64::from(bytes[0])
        }
        (Endianness::Little, IntegerWidth::Bits16) => {
            u64::from(u16::from_le_bytes([bytes[0], bytes[1]]))
        }
        (Endianness::Big, IntegerWidth::Bits16) => {
            u64::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        (Endianness::Little, IntegerWidth::Bits32) => {
            u64::from(u32::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ]))
        }
        (Endianness::Big, IntegerWidth::Bits32) => {
            u64::from(u32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ]))
        }
        (Endianness::Little, IntegerWidth::Bits64) => {
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
                bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        }
        (Endianness::Big, IntegerWidth::Bits64) => {
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
                bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        }
    };

    Ok(value)
}

/// Decodes a signed integer from a byte slice.
pub fn read_signed(
    bytes: &[u8],
    endianness: Endianness,
    width: IntegerWidth,
) -> Result<i64, EndianError> {
    let unsigned = read_unsigned(bytes, endianness, width)?;

    let signed = match width {
        IntegerWidth::Bits8 => (unsigned as u8 as i8) as i64,
        IntegerWidth::Bits16 => (unsigned as u16 as i16) as i64,
        IntegerWidth::Bits32 => (unsigned as u32 as i32) as i64,
        IntegerWidth::Bits64 => unsigned as i64,
    };

    Ok(signed)
}

/// Encodes an unsigned integer into a byte vector.
pub fn write_unsigned(
    value: u64,
    endianness: Endianness,
    width: IntegerWidth,
) -> Result<Vec<u8>, EndianError> {
    let bits = width.bits();

    if bits < 64 && value >= (1u64 << bits) {
        return Err(EndianError::ValueOutOfRange { bits });
    }

    let bytes = match (endianness, width) {
        (Endianness::Little, IntegerWidth::Bits8)
        | (Endianness::Big, IntegerWidth::Bits8) => {
            vec![value as u8]
        }

        (Endianness::Little, IntegerWidth::Bits16) => {
            (value as u16).to_le_bytes().to_vec()
        }
        (Endianness::Big, IntegerWidth::Bits16) => {
            (value as u16).to_be_bytes().to_vec()
        }

        (Endianness::Little, IntegerWidth::Bits32) => {
            (value as u32).to_le_bytes().to_vec()
        }
        (Endianness::Big, IntegerWidth::Bits32) => {
            (value as u32).to_be_bytes().to_vec()
        }

        (Endianness::Little, IntegerWidth::Bits64) => {
            value.to_le_bytes().to_vec()
        }
        (Endianness::Big, IntegerWidth::Bits64) => {
            value.to_be_bytes().to_vec()
        }
    };

    Ok(bytes)
}

/// Encodes a signed integer into a byte vector.
pub fn write_signed(
    value: i64,
    endianness: Endianness,
    width: IntegerWidth,
) -> Result<Vec<u8>, EndianError> {
    let bits = width.bits();

    if bits < 64 {
        let minimum = -(1i64 << (bits - 1));
        let maximum = (1i64 << (bits - 1)) - 1;

        if value < minimum || value > maximum {
            return Err(EndianError::ValueOutOfRange { bits });
        }
    }

    write_unsigned(value as u64, endianness, width)
}

/// Reverses byte order.
pub fn reverse_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().rev().copied().collect()
}

/// Converts bytes from one endian representation to another.
pub fn convert_endianness(
    bytes: &[u8],
    source: Endianness,
    destination: Endianness,
) -> Vec<u8> {
    if source == destination {
        return bytes.to_vec();
    }

    reverse_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_u16() {
        assert_eq!(
            read_unsigned(
                &[0x34, 0x12],
                Endianness::Little,
                IntegerWidth::Bits16,
            ),
            Ok(0x1234)
        );
    }

    #[test]
    fn reads_big_endian_u32() {
        assert_eq!(
            read_unsigned(
                &[0x12, 0x34, 0x56, 0x78],
                Endianness::Big,
                IntegerWidth::Bits32,
            ),
            Ok(0x12345678)
        );
    }

    #[test]
    fn reads_little_endian_u64() {
        assert_eq!(
            read_unsigned(
                &[1, 0, 0, 0, 0, 0, 0, 0],
                Endianness::Little,
                IntegerWidth::Bits64,
            ),
            Ok(1)
        );
    }

    #[test]
    fn reads_signed_negative_integer() {
        assert_eq!(
            read_signed(
                &[0xFF, 0xFF],
                Endianness::Little,
                IntegerWidth::Bits16,
            ),
            Ok(-1)
        );
    }

    #[test]
    fn writes_little_endian_integer() {
        assert_eq!(
            write_unsigned(
                0x1234,
                Endianness::Little,
                IntegerWidth::Bits16,
            ),
            Ok(vec![0x34, 0x12])
        );
    }

    #[test]
    fn writes_big_endian_integer() {
        assert_eq!(
            write_unsigned(
                0x12345678,
                Endianness::Big,
                IntegerWidth::Bits32,
            ),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
    }

    #[test]
    fn rejects_unsigned_overflow() {
        assert_eq!(
            write_unsigned(
                256,
                Endianness::Little,
                IntegerWidth::Bits8,
            ),
            Err(EndianError::ValueOutOfRange { bits: 8 })
        );
    }

    #[test]
    fn rejects_signed_overflow() {
        assert_eq!(
            write_signed(
                128,
                Endianness::Little,
                IntegerWidth::Bits8,
            ),
            Err(EndianError::ValueOutOfRange { bits: 8 })
        );
    }

    #[test]
    fn detects_insufficient_bytes() {
        assert_eq!(
            read_unsigned(
                &[0x12],
                Endianness::Big,
                IntegerWidth::Bits32,
            ),
            Err(EndianError::InsufficientBytes {
                required: 4,
                available: 1,
            })
        );
    }

    #[test]
    fn reverses_byte_order() {
        assert_eq!(
            reverse_bytes(&[1, 2, 3, 4]),
            vec![4, 3, 2, 1]
        );
    }

    #[test]
    fn converts_endianness() {
        assert_eq!(
            convert_endianness(
                &[0x12, 0x34],
                Endianness::Big,
                Endianness::Little,
            ),
            vec![0x34, 0x12]
        );
    }

    #[test]
    fn preserves_same_endianness() {
        assert_eq!(
            convert_endianness(
                &[1, 2, 3],
                Endianness::Little,
                Endianness::Little,
            ),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn round_trips_signed_integer() {
        let encoded = write_signed(
            -1234,
            Endianness::Big,
            IntegerWidth::Bits32,
        ).unwrap();

        assert_eq!(
            read_signed(
                &encoded,
                Endianness::Big,
                IntegerWidth::Bits32,
            ),
            Ok(-1234)
        );
    }
}
