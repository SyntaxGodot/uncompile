//! Address and range abstractions for binary analysis.

use serde::{Deserialize, Serialize};

/// An offset within a binary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileOffset(pub u64);

/// A virtual address in a loaded binary image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VirtualAddress(pub u64);

/// A half-open address range: `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRange {
    pub start: u64,
    pub end: u64,
}

/// Errors produced by address conversions and range operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    #[error("address arithmetic overflow")]
    Overflow,

    #[error("address is outside the mapped range")]
    OutsideMappedRange,

    #[error("invalid address range")]
    InvalidRange,
}

impl AddressRange {
    /// Creates a range from a start address and length.
    pub fn new(start: u64, length: u64) -> Result<Self, AddressError> {
        let end = start.checked_add(length).ok_or(AddressError::Overflow)?;

        Ok(Self { start, end })
    }

    /// Creates a range from explicit boundaries.
    pub fn from_bounds(start: u64, end: u64) -> Result<Self, AddressError> {
        if end < start {
            return Err(AddressError::InvalidRange);
        }

        Ok(Self { start, end })
    }

    /// Returns the range length.
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Returns whether the range is empty.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Checks whether an address is contained in this range.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.end
    }

    /// Checks whether another range is fully contained.
    pub fn contains_range(&self, other: &Self) -> bool {
        other.start >= self.start && other.end <= self.end
    }

    /// Checks whether two ranges overlap.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Maps a file-backed region to its virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressMapping {
    pub file_offset: FileOffset,
    pub virtual_address: VirtualAddress,
    pub size: u64,
}

impl AddressMapping {
    /// Creates a validated mapping.
    pub fn new(
        file_offset: FileOffset,
        virtual_address: VirtualAddress,
        size: u64,
    ) -> Result<Self, AddressError> {
        file_offset.0.checked_add(size).ok_or(AddressError::Overflow)?;
        virtual_address.0.checked_add(size).ok_or(AddressError::Overflow)?;

        Ok(Self {
            file_offset,
            virtual_address,
            size,
        })
    }

    /// Converts a file offset into a virtual address.
    pub fn file_to_virtual(
        &self,
        offset: FileOffset,
    ) -> Result<VirtualAddress, AddressError> {
        let relative = offset
            .0
            .checked_sub(self.file_offset.0)
            .ok_or(AddressError::OutsideMappedRange)?;

        if relative >= self.size {
            return Err(AddressError::OutsideMappedRange);
        }

        let address = self
            .virtual_address
            .0
            .checked_add(relative)
            .ok_or(AddressError::Overflow)?;

        Ok(VirtualAddress(address))
    }

    /// Converts a virtual address into a file offset.
    pub fn virtual_to_file(
        &self,
        address: VirtualAddress,
    ) -> Result<FileOffset, AddressError> {
        let relative = address
            .0
            .checked_sub(self.virtual_address.0)
            .ok_or(AddressError::OutsideMappedRange)?;

        if relative >= self.size {
            return Err(AddressError::OutsideMappedRange);
        }

        let offset = self
            .file_offset
            .0
            .checked_add(relative)
            .ok_or(AddressError::Overflow)?;

        Ok(FileOffset(offset))
    }

    /// Returns the file-backed range.
    pub fn file_range(&self) -> Result<AddressRange, AddressError> {
        AddressRange::new(self.file_offset.0, self.size)
    }

    /// Returns the virtual address range.
    pub fn virtual_range(&self) -> Result<AddressRange, AddressError> {
        AddressRange::new(self.virtual_address.0, self.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_address_range() {
        let range = AddressRange::new(0x1000, 0x200).unwrap();

        assert_eq!(range.start, 0x1000);
        assert_eq!(range.end, 0x1200);
        assert_eq!(range.len(), 0x200);
    }

    #[test]
    fn rejects_range_overflow() {
        assert_eq!(
            AddressRange::new(u64::MAX - 2, 10),
            Err(AddressError::Overflow)
        );
    }

    #[test]
    fn checks_range_containment() {
        let range = AddressRange::new(100, 100).unwrap();

        assert!(range.contains(100));
        assert!(range.contains(199));
        assert!(!range.contains(200));
    }

    #[test]
    fn detects_overlapping_ranges() {
        let first = AddressRange::new(100, 50).unwrap();
        let second = AddressRange::new(120, 50).unwrap();
        let third = AddressRange::new(150, 20).unwrap();

        assert!(first.overlaps(&second));
        assert!(!first.overlaps(&third));
    }

    #[test]
    fn maps_file_offsets_to_virtual_addresses() {
        let mapping = AddressMapping::new(
            FileOffset(0x400),
            VirtualAddress(0x1400),
            0x200,
        ).unwrap();

        assert_eq!(
            mapping.file_to_virtual(FileOffset(0x450)).unwrap(),
            VirtualAddress(0x1450)
        );
    }

    #[test]
    fn maps_virtual_addresses_to_file_offsets() {
        let mapping = AddressMapping::new(
            FileOffset(0x400),
            VirtualAddress(0x1400),
            0x200,
        ).unwrap();

        assert_eq!(
            mapping.virtual_to_file(VirtualAddress(0x1450)).unwrap(),
            FileOffset(0x450)
        );
    }

    #[test]
    fn rejects_addresses_outside_mapping() {
        let mapping = AddressMapping::new(
            FileOffset(0x400),
            VirtualAddress(0x1400),
            0x200,
        ).unwrap();

        assert_eq!(
            mapping.file_to_virtual(FileOffset(0x600)),
            Err(AddressError::OutsideMappedRange)
        );
    }

    #[test]
    fn rejects_invalid_range_boundaries() {
        assert_eq!(
            AddressRange::from_bounds(200, 100),
            Err(AddressError::InvalidRange)
        );
    }
}
