//! Reconstructed virtual memory image.

use crate::address::{FileOffset, VirtualAddress};
use crate::segments::BinarySegment;
use serde::{Deserialize, Serialize};

/// Errors produced by memory image operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemoryImageError {
    #[error("requested address is outside the memory image")]
    AddressOutOfBounds,

    #[error("requested range overflows")]
    RangeOverflow,

    #[error("memory allocation exceeds configured limit")]
    AllocationLimitExceeded,

    #[error("segment data is smaller than its declared file size")]
    InsufficientSegmentData,

    #[error("segment data length cannot be represented")]
    InvalidDataLength,

    #[error("write operation is not permitted")]
    WriteNotPermitted,
}

/// Configuration for memory image construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryImageConfig {
    pub base_address: VirtualAddress,
    pub size: u64,
    pub maximum_size: u64,
}

impl MemoryImageConfig {
    pub fn new(
        base_address: VirtualAddress,
        size: u64,
        maximum_size: u64,
    ) -> Self {
        Self {
            base_address,
            size,
            maximum_size,
        }
    }
}

/// Virtual memory image backed by a byte buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryImage {
    base_address: VirtualAddress,
    data: Vec<u8>,
}

impl MemoryImage {
    /// Allocates a zero-initialized memory image.
    pub fn new(
        config: MemoryImageConfig,
    ) -> Result<Self, MemoryImageError> {
        if config.size > config.maximum_size {
            return Err(MemoryImageError::AllocationLimitExceeded);
        }

        let size = usize::try_from(config.size)
            .map_err(|_| MemoryImageError::InvalidDataLength)?;

        config.base_address.0
            .checked_add(config.size)
            .ok_or(MemoryImageError::RangeOverflow)?;

        let mut data = Vec::new();

        data.try_reserve_exact(size)
            .map_err(|_| MemoryImageError::AllocationLimitExceeded)?;

        data.resize(size, 0);

        Ok(Self {
            base_address: config.base_address,
            data,
        })
    }

    pub fn base_address(&self) -> VirtualAddress {
        self.base_address
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn end_address(&self) -> Option<VirtualAddress> {
        self.base_address.0
            .checked_add(self.data.len() as u64)
            .map(VirtualAddress)
    }

    fn range(
        &self,
        address: VirtualAddress,
        size: usize,
    ) -> Result<std::ops::Range<usize>, MemoryImageError> {
        let relative = address.0
            .checked_sub(self.base_address.0)
            .ok_or(MemoryImageError::AddressOutOfBounds)?;

        let start = usize::try_from(relative)
            .map_err(|_| MemoryImageError::AddressOutOfBounds)?;

        let end = start
            .checked_add(size)
            .ok_or(MemoryImageError::RangeOverflow)?;

        if end > self.data.len() {
            return Err(MemoryImageError::AddressOutOfBounds);
        }

        Ok(start..end)
    }

    /// Reads bytes from a virtual address.
    pub fn read(
        &self,
        address: VirtualAddress,
        size: usize,
    ) -> Result<&[u8], MemoryImageError> {
        let range = self.range(address, size)?;
        Ok(&self.data[range])
    }

    /// Writes bytes to a virtual address.
    pub fn write(
        &mut self,
        address: VirtualAddress,
        bytes: &[u8],
    ) -> Result<(), MemoryImageError> {
        let range = self.range(address, bytes.len())?;
        self.data[range].copy_from_slice(bytes);
        Ok(())
    }

    /// Returns the entire image as an immutable byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the entire image as a mutable byte slice.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Loads file-backed segment data into virtual memory.
    ///
    /// The segment's virtual address determines its destination.
    /// Remaining memory is left zero-initialized.
    pub fn load_segment(
        &mut self,
        segment: &BinarySegment,
        file_data: &[u8],
    ) -> Result<(), MemoryImageError> {
        let file_size = usize::try_from(segment.file_size)
            .map_err(|_| MemoryImageError::InvalidDataLength)?;

        if file_data.len() < file_size {
            return Err(MemoryImageError::InsufficientSegmentData);
        }

        let destination = self.range(
            segment.virtual_address,
            usize::try_from(segment.memory_size)
                .map_err(|_| MemoryImageError::InvalidDataLength)?,
        )?;

        let file_end = destination.start
            .checked_add(file_size)
            .ok_or(MemoryImageError::RangeOverflow)?;

        self.data[destination.start..file_end]
            .copy_from_slice(&file_data[..file_size]);

        self.data[file_end..destination.end].fill(0);

        Ok(())
    }

    /// Converts a virtual address into a buffer-relative offset.
    pub fn virtual_to_offset(
        &self,
        address: VirtualAddress,
    ) -> Option<usize> {
        let relative = address.0.checked_sub(self.base_address.0)?;
        let offset = usize::try_from(relative).ok()?;

        if offset >= self.data.len() {
            return None;
        }

        Some(offset)
    }

    /// Converts a buffer-relative offset into a virtual address.
    pub fn offset_to_virtual(
        &self,
        offset: usize,
    ) -> Option<VirtualAddress> {
        if offset >= self.data.len() {
            return None;
        }

        self.base_address.0
            .checked_add(offset as u64)
            .map(VirtualAddress)
    }

    /// Reads an unsigned little-endian integer.
    pub fn read_u32_le(
        &self,
        address: VirtualAddress,
    ) -> Result<u32, MemoryImageError> {
        let bytes = self.read(address, 4)?;

        Ok(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))
    }

    /// Writes an unsigned little-endian integer.
    pub fn write_u32_le(
        &mut self,
        address: VirtualAddress,
        value: u32,
    ) -> Result<(), MemoryImageError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Reads an unsigned little-endian 64-bit integer.
    pub fn read_u64_le(
        &self,
        address: VirtualAddress,
    ) -> Result<u64, MemoryImageError> {
        let bytes = self.read(address, 8)?;

        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Writes an unsigned little-endian 64-bit integer.
    pub fn write_u64_le(
        &mut self,
        address: VirtualAddress,
        value: u64,
    ) -> Result<(), MemoryImageError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Returns a copy of bytes at a file offset when a segment mapping is known.
    pub fn read_segment_file_data(
        &self,
        segment: &BinarySegment,
        file_offset: FileOffset,
        size: usize,
    ) -> Result<Vec<u8>, MemoryImageError> {
        let address = segment.file_to_virtual(file_offset)
            .ok_or(MemoryImageError::AddressOutOfBounds)?;

        Ok(self.read(address, size)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segments::SegmentKind;
    use crate::virtual_memory::MemoryPermissions;

    fn image() -> MemoryImage {
        MemoryImage::new(
            MemoryImageConfig::new(
                VirtualAddress(0x400000),
                0x4000,
                0x10000,
            )
        ).unwrap()
    }

    fn test_segment() -> BinarySegment {
        BinarySegment::new(
            ".text",
            SegmentKind::Load,
            FileOffset(0x400),
            4,
            VirtualAddress(0x400100),
            8,
            MemoryPermissions::READ_EXECUTE,
            0,
        ).unwrap()
    }

    #[test]
    fn creates_zero_initialized_image() {
        let memory = image();

        assert_eq!(memory.len(), 0x4000);
        assert!(memory.as_bytes().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn rejects_allocation_above_limit() {
        let result = MemoryImage::new(
            MemoryImageConfig::new(
                VirtualAddress(0x1000),
                0x2000,
                0x1000,
            )
        );

        assert_eq!(
            result.unwrap_err(),
            MemoryImageError::AllocationLimitExceeded
        );
    }

    #[test]
    fn reads_and_writes_bytes() {
        let mut memory = image();

        memory.write(
            VirtualAddress(0x400100),
            &[1, 2, 3, 4],
        ).unwrap();

        assert_eq!(
            memory.read(VirtualAddress(0x400100), 4).unwrap(),
            &[1, 2, 3, 4]
        );
    }

    #[test]
    fn rejects_out_of_bounds_read() {
        let memory = image();

        assert_eq!(
            memory.read(VirtualAddress(0x500000), 4),
            Err(MemoryImageError::AddressOutOfBounds)
        );
    }

    #[test]
    fn rejects_out_of_bounds_write() {
        let mut memory = image();

        assert_eq!(
            memory.write(VirtualAddress(0x403fff), &[1, 2]),
            Err(MemoryImageError::AddressOutOfBounds)
        );
    }

    #[test]
    fn loads_segment_and_zero_fills_memory() {
        let mut memory = image();
        let segment = test_segment();

        memory.load_segment(&segment, &[1, 2, 3, 4]).unwrap();

        assert_eq!(
            memory.read(VirtualAddress(0x400100), 8).unwrap(),
            &[1, 2, 3, 4, 0, 0, 0, 0]
        );
    }

    #[test]
    fn rejects_insufficient_segment_data() {
        let mut memory = image();
        let segment = test_segment();

        assert_eq!(
            memory.load_segment(&segment, &[1, 2]),
            Err(MemoryImageError::InsufficientSegmentData)
        );
    }

    #[test]
    fn translates_virtual_addresses() {
        let memory = image();

        assert_eq!(
            memory.virtual_to_offset(VirtualAddress(0x400100)),
            Some(0x100)
        );

        assert_eq!(
            memory.offset_to_virtual(0x100),
            Some(VirtualAddress(0x400100))
        );
    }

    #[test]
    fn rejects_invalid_offset_translation() {
        let memory = image();

        assert_eq!(memory.offset_to_virtual(0x4000), None);
        assert_eq!(
            memory.virtual_to_offset(VirtualAddress(0x500000)),
            None
        );
    }

    #[test]
    fn reads_and_writes_u32() {
        let mut memory = image();

        memory.write_u32_le(VirtualAddress(0x400100), 0x12345678).unwrap();

        assert_eq!(
            memory.read_u32_le(VirtualAddress(0x400100)).unwrap(),
            0x12345678
        );
    }

    #[test]
    fn reads_and_writes_u64() {
        let mut memory = image();

        memory.write_u64_le(
            VirtualAddress(0x400100),
            0x123456789abcdef0,
        ).unwrap();

        assert_eq!(
            memory.read_u64_le(VirtualAddress(0x400100)).unwrap(),
            0x123456789abcdef0
        );
    }

    #[test]
    fn reports_end_address() {
        let memory = image();

        assert_eq!(
            memory.end_address(),
            Some(VirtualAddress(0x404000))
        );
    }

    #[test]
    fn supports_empty_read_at_image_end() {
        let memory = image();

        assert_eq!(
            memory.read(VirtualAddress(0x404000), 0).unwrap(),
            &[]
        );
    }
}
