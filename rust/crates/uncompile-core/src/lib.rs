//! Core binary image abstractions for the uncompile framework.

use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Byte ordering used when decoding binary integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    /// Least significant byte comes first.
    LittleEndian,
    /// Most significant byte comes first.
    BigEndian,
}

/// Immutable binary image backed by shared memory.
#[derive(Debug, Clone)]
pub struct BinaryImage {
    name: Arc<str>,
    data: Arc<[u8]>,
    fingerprint: [u8; 32],
}

/// Errors produced by bounded binary reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BinaryReadError {
    /// The requested offset cannot be represented on this platform.
    #[error("offset is outside the supported address range")]
    InvalidOffset,

    /// The requested length cannot be represented on this platform.
    #[error("length is outside the supported address range")]
    InvalidLength,

    /// The requested range extends beyond the binary image.
    #[error("read out of bounds: offset={offset}, length={length}, image_size={image_size}")]
    OutOfBounds {
        /// Requested offset.
        offset: u64,
        /// Requested length.
        length: u64,
        /// Actual image size.
        image_size: u64,
    },
}

impl BinaryImage {
    /// Creates a binary image from owned bytes.
    pub fn new(name: impl Into<Arc<str>>, data: Vec<u8>) -> Self {
        let fingerprint: [u8; 32] = Sha256::digest(&data).into();

        Self {
            name: name.into(),
            data: Arc::from(data),
            fingerprint,
        }
    }

    /// Returns the image name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the image size in bytes.
    pub fn len(&self) -> u64 {
        self.data.len() as u64
    }

    /// Returns whether the image contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the SHA-256 fingerprint.
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Returns the fingerprint as lowercase hexadecimal.
    pub fn fingerprint_hex(&self) -> String {
        let mut output = String::with_capacity(64);

        for byte in self.fingerprint {
            use std::fmt::Write;
            let _ = write!(&mut output, "{byte:02x}");
        }

        output
    }

    /// Reads a bounded byte range without copying.
    pub fn read(
        &self,
        offset: u64,
        length: u64,
    ) -> Result<&[u8], BinaryReadError> {
        let start = usize::try_from(offset)
            .map_err(|_| BinaryReadError::InvalidOffset)?;

        let size = usize::try_from(length)
            .map_err(|_| BinaryReadError::InvalidLength)?;

        let end = start.checked_add(size).ok_or(
            BinaryReadError::OutOfBounds {
                offset,
                length,
                image_size: self.len(),
            },
        )?;

        self.data.get(start..end).ok_or(
            BinaryReadError::OutOfBounds {
                offset,
                length,
                image_size: self.len(),
            },
        )
    }

    /// Reads an unsigned 8-bit integer.
    pub fn read_u8(&self, offset: u64) -> Result<u8, BinaryReadError> {
        Ok(self.read(offset, 1)?[0])
    }

    /// Reads an unsigned 16-bit integer.
    pub fn read_u16(
        &self,
        offset: u64,
        order: ByteOrder,
    ) -> Result<u16, BinaryReadError> {
        let bytes: [u8; 2] = self.read(offset, 2)?
            .try_into()
            .expect("validated two-byte range");

        Ok(match order {
            ByteOrder::LittleEndian => u16::from_le_bytes(bytes),
            ByteOrder::BigEndian => u16::from_be_bytes(bytes),
        })
    }

    /// Reads an unsigned 32-bit integer.
    pub fn read_u32(
        &self,
        offset: u64,
        order: ByteOrder,
    ) -> Result<u32, BinaryReadError> {
        let bytes: [u8; 4] = self.read(offset, 4)?
            .try_into()
            .expect("validated four-byte range");

        Ok(match order {
            ByteOrder::LittleEndian => u32::from_le_bytes(bytes),
            ByteOrder::BigEndian => u32::from_be_bytes(bytes),
        })
    }

    /// Reads an unsigned 64-bit integer.
    pub fn read_u64(
        &self,
        offset: u64,
        order: ByteOrder,
    ) -> Result<u64, BinaryReadError> {
        let bytes: [u8; 8] = self.read(offset, 8)?
            .try_into()
            .expect("validated eight-byte range");

        Ok(match order {
            ByteOrder::LittleEndian => u64::from_le_bytes(bytes),
            ByteOrder::BigEndian => u64::from_be_bytes(bytes),
        })
    }

    /// Returns the complete immutable byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BinaryImage {
        BinaryImage::new(
            "sample.bin",
            vec![0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF],
        )
    }

    #[test]
    fn creates_binary_image() {
        let image = sample();

        assert_eq!(image.name(), "sample.bin");
        assert_eq!(image.len(), 8);
        assert!(!image.is_empty());
    }

    #[test]
    fn reads_bounded_bytes() {
        let image = sample();

        assert_eq!(image.read(1, 3).unwrap(), &[0x34, 0x56, 0x78]);
    }

    #[test]
    fn reads_little_endian_integer() {
        let image = sample();

        assert_eq!(
            image.read_u32(0, ByteOrder::LittleEndian).unwrap(),
            0x78563412
        );
    }

    #[test]
    fn reads_big_endian_integer() {
        let image = sample();

        assert_eq!(
            image.read_u32(0, ByteOrder::BigEndian).unwrap(),
            0x12345678
        );
    }

    #[test]
    fn rejects_out_of_bounds_read() {
        let image = sample();

        assert!(matches!(
            image.read(7, 2),
            Err(BinaryReadError::OutOfBounds { .. })
        ));
    }

    #[test]
    fn accepts_empty_range_at_end() {
        let image = sample();

        assert_eq!(image.read(8, 0).unwrap(), &[]);
    }

    #[test]
    fn calculates_sha256_fingerprint() {
        let image = BinaryImage::new("abc.bin", b"abc".to_vec());

        assert_eq!(
            image.fingerprint_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn cloned_images_share_identical_contents() {
        let image = sample();
        let cloned = image.clone();

        assert_eq!(image.as_bytes(), cloned.as_bytes());
        assert_eq!(image.fingerprint(), cloned.fingerprint());
    }
}
