//! Safe cursor-based binary reader.

use crate::{BinaryImage, ByteOrder};
use thiserror::Error;

/// Errors produced by binary reader operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReaderError {
    #[error("Unexpected end of input at offset {offset}: requested {requested} bytes")]
    UnexpectedEof { offset: usize, requested: usize },

    #[error("Invalid seek position: {position}, input length: {length}")]
    InvalidSeek { position: usize, length: usize },

    #[error("String exceeds maximum length of {maximum} bytes")]
    StringTooLong { maximum: usize },

    #[error("Offset arithmetic overflow")]
    OffsetOverflow,
}

/// Reader over an immutable binary image.
#[derive(Debug, Clone)]
pub struct BinaryReader {
    image: BinaryImage,
    cursor: usize,
    byte_order: ByteOrder,
}

impl BinaryReader {
    /// Creates a reader positioned at the beginning of an image.
    pub fn new(image: BinaryImage, byte_order: ByteOrder) -> Self {
        Self {
            image,
            cursor: 0,
            byte_order,
        }
    }

    /// Returns the current cursor position.
    pub fn position(&self) -> usize {
        self.cursor
    }

    /// Returns the total image length.
    pub fn len(&self) -> usize {
        self.image.len()
    }

    /// Returns whether the reader is empty.
    pub fn is_empty(&self) -> bool {
        self.image.is_empty()
    }

    /// Returns the number of remaining bytes.
    pub fn remaining(&self) -> usize {
        self.len().saturating_sub(self.cursor)
    }

    /// Moves the cursor to an absolute offset.
    pub fn seek(&mut self, position: usize) -> Result<(), ReaderError> {
        if position > self.len() {
            return Err(ReaderError::InvalidSeek {
                position,
                length: self.len(),
            });
        }

        self.cursor = position;
        Ok(())
    }

    /// Advances the cursor by a checked number of bytes.
    pub fn skip(&mut self, amount: usize) -> Result<(), ReaderError> {
        let position = self.cursor
            .checked_add(amount)
            .ok_or(ReaderError::OffsetOverflow)?;

        self.seek(position)
    }

    /// Reads a byte slice and advances the cursor.
    pub fn read_bytes(&mut self, count: usize) -> Result<Vec<u8>, ReaderError> {
        let end = self.cursor
            .checked_add(count)
            .ok_or(ReaderError::OffsetOverflow)?;

        if end > self.len() {
            return Err(ReaderError::UnexpectedEof {
                offset: self.cursor,
                requested: count,
            });
        }

        let bytes = self.image
            .read_bytes(self.cursor, count)
            .map_err(|_| ReaderError::UnexpectedEof {
                offset: self.cursor,
                requested: count,
            })?
            .to_vec();

        self.cursor = end;
        Ok(bytes)
    }

    /// Reads one unsigned byte.
    pub fn read_u8(&mut self) -> Result<u8, ReaderError> {
        Ok(self.read_bytes(1)?[0])
    }

    /// Reads an unsigned 16-bit integer.
    pub fn read_u16(&mut self) -> Result<u16, ReaderError> {
        let bytes: [u8; 2] = self.read_bytes(2)?
            .try_into()
            .expect("exactly two bytes were requested");

        Ok(match self.byte_order {
            ByteOrder::LittleEndian => u16::from_le_bytes(bytes),
            ByteOrder::BigEndian => u16::from_be_bytes(bytes),
        })
    }

    /// Reads an unsigned 32-bit integer.
    pub fn read_u32(&mut self) -> Result<u32, ReaderError> {
        let bytes: [u8; 4] = self.read_bytes(4)?
            .try_into()
            .expect("exactly four bytes were requested");

        Ok(match self.byte_order {
            ByteOrder::LittleEndian => u32::from_le_bytes(bytes),
            ByteOrder::BigEndian => u32::from_be_bytes(bytes),
        })
    }

    /// Reads an unsigned 64-bit integer.
    pub fn read_u64(&mut self) -> Result<u64, ReaderError> {
        let bytes: [u8; 8] = self.read_bytes(8)?
            .try_into()
            .expect("exactly eight bytes were requested");

        Ok(match self.byte_order {
            ByteOrder::LittleEndian => u64::from_le_bytes(bytes),
            ByteOrder::BigEndian => u64::from_be_bytes(bytes),
        })
    }

    /// Reads a null-terminated byte string.
    pub fn read_c_string(&mut self, maximum: usize) -> Result<Vec<u8>, ReaderError> {
        let start = self.cursor;
        let available = self.remaining().min(maximum);

        for index in 0..available {
            let byte = self.image
                .read_u8(start + index)
                .map_err(|_| ReaderError::UnexpectedEof {
                    offset: start + index,
                    requested: 1,
                })?;

            if byte == 0 {
                let result = self.read_bytes(index)?;
                self.skip(1)?;
                return Ok(result);
            }
        }

        if self.remaining() > maximum {
            return Err(ReaderError::StringTooLong { maximum });
        }

        Err(ReaderError::UnexpectedEof {
            offset: start,
            requested: self.remaining(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(data: &[u8], order: ByteOrder) -> BinaryReader {
        let image = BinaryImage::new(data.to_vec().into());
        BinaryReader::new(image, order)
    }

    #[test]
    fn reads_little_endian_integer() {
        let mut r = reader(&[0x34, 0x12], ByteOrder::LittleEndian);
        assert_eq!(r.read_u16().unwrap(), 0x1234);
        assert_eq!(r.position(), 2);
    }

    #[test]
    fn reads_big_endian_integer() {
        let mut r = reader(&[0x12, 0x34], ByteOrder::BigEndian);
        assert_eq!(r.read_u16().unwrap(), 0x1234);
    }

    #[test]
    fn reads_u32() {
        let mut r = reader(&[1, 0, 0, 0], ByteOrder::LittleEndian);
        assert_eq!(r.read_u32().unwrap(), 1);
    }

    #[test]
    fn reads_u64() {
        let mut r = reader(&[1, 0, 0, 0, 0, 0, 0, 0], ByteOrder::LittleEndian);
        assert_eq!(r.read_u64().unwrap(), 1);
    }

    #[test]
    fn rejects_out_of_bounds_read() {
        let mut r = reader(&[1, 2], ByteOrder::LittleEndian);
        assert!(matches!(
            r.read_u32(),
            Err(ReaderError::UnexpectedEof { .. })
        ));
        assert_eq!(r.position(), 0);
    }

    #[test]
    fn seek_and_skip_are_bounded() {
        let mut r = reader(&[1, 2, 3], ByteOrder::LittleEndian);

        r.seek(1).unwrap();
        assert_eq!(r.read_u8().unwrap(), 2);

        assert!(r.seek(10).is_err());
        assert!(r.skip(10).is_err());
    }

    #[test]
    fn reads_null_terminated_string() {
        let mut r = reader(b"hello\0world", ByteOrder::LittleEndian);

        assert_eq!(r.read_c_string(32).unwrap(), b"hello");
        assert_eq!(r.read_u8().unwrap(), b'w');
    }

    #[test]
    fn rejects_string_exceeding_limit() {
        let mut r = reader(b"abcdefgh\0", ByteOrder::LittleEndian);
        assert!(matches!(
            r.read_c_string(4),
            Err(ReaderError::StringTooLong { maximum: 4 })
        ));
    }

    #[test]
    fn reports_remaining_bytes() {
        let mut r = reader(&[1, 2, 3], ByteOrder::LittleEndian);

        assert_eq!(r.remaining(), 3);
        r.skip(2).unwrap();
        assert_eq!(r.remaining(), 1);
    }
}
