//! Loadable binary segments and file-to-memory mapping.

use crate::address::{FileOffset, VirtualAddress};
use crate::virtual_memory::MemoryPermissions;
use serde::{Deserialize, Serialize};

/// Segment classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    Load,
    Dynamic,
    Interpreter,
    Note,
    Tls,
    Stack,
    Headers,
    Unknown,
}

/// A loadable binary segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySegment {
    pub name: String,
    pub kind: SegmentKind,
    pub file_offset: FileOffset,
    pub file_size: u64,
    pub virtual_address: VirtualAddress,
    pub memory_size: u64,
    pub permissions: MemoryPermissions,
    pub alignment: u64,
}

impl BinarySegment {
    pub fn new(
        name: impl Into<String>,
        kind: SegmentKind,
        file_offset: FileOffset,
        file_size: u64,
        virtual_address: VirtualAddress,
        memory_size: u64,
        permissions: MemoryPermissions,
        alignment: u64,
    ) -> Result<Self, SegmentError> {
        if memory_size == 0 {
            return Err(SegmentError::EmptyMemoryRegion);
        }

        if file_size > memory_size {
            return Err(SegmentError::FileSizeExceedsMemorySize {
                file_size,
                memory_size,
            });
        }

        if alignment != 0 && !alignment.is_power_of_two() {
            return Err(SegmentError::InvalidAlignment(alignment));
        }

        file_offset.0.checked_add(file_size)
            .ok_or(SegmentError::FileRangeOverflow)?;

        virtual_address.0.checked_add(memory_size)
            .ok_or(SegmentError::VirtualRangeOverflow)?;

        Ok(Self {
            name: name.into(),
            kind,
            file_offset,
            file_size,
            virtual_address,
            memory_size,
            permissions,
            alignment,
        })
    }

    pub fn file_end_exclusive(&self) -> Option<u64> {
        self.file_offset.0.checked_add(self.file_size)
    }

    pub fn virtual_end_exclusive(&self) -> Option<u64> {
        self.virtual_address.0.checked_add(self.memory_size)
    }

    pub fn contains_file_offset(&self, offset: FileOffset) -> bool {
        let Some(end) = self.file_end_exclusive() else {
            return false;
        };

        offset.0 >= self.file_offset.0 && offset.0 < end
    }

    pub fn contains_virtual_address(&self, address: VirtualAddress) -> bool {
        let Some(end) = self.virtual_end_exclusive() else {
            return false;
        };

        address.0 >= self.virtual_address.0 && address.0 < end
    }

    /// Maps a file offset to a virtual address.
    ///
    /// Returns None for offsets outside the file-backed portion.
    pub fn file_to_virtual(
        &self,
        offset: FileOffset,
    ) -> Option<VirtualAddress> {
        if !self.contains_file_offset(offset) {
            return None;
        }

        let relative = offset.0.checked_sub(self.file_offset.0)?;
        let address = self.virtual_address.0.checked_add(relative)?;

        Some(VirtualAddress(address))
    }

    /// Maps a virtual address to a file offset.
    ///
    /// Returns None for zero-initialized memory outside the file-backed range.
    pub fn virtual_to_file(
        &self,
        address: VirtualAddress,
    ) -> Option<FileOffset> {
        if !self.contains_virtual_address(address) {
            return None;
        }

        let relative = address.0.checked_sub(self.virtual_address.0)?;

        if relative >= self.file_size {
            return None;
        }

        Some(FileOffset(self.file_offset.0.checked_add(relative)?))
    }

    pub fn zero_fill_size(&self) -> u64 {
        self.memory_size - self.file_size
    }

    pub fn is_executable(&self) -> bool {
        self.permissions.execute
    }

    pub fn is_readable(&self) -> bool {
        self.permissions.read
    }

    pub fn is_writable(&self) -> bool {
        self.permissions.write
    }

    pub fn is_writable_executable(&self) -> bool {
        self.permissions.write && self.permissions.execute
    }

    pub fn is_aligned(&self) -> bool {
        self.alignment == 0
            || (
                self.file_offset.0 % self.alignment == 0
                && self.virtual_address.0 % self.alignment == 0
            )
    }
}

/// Segment validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SegmentError {
    #[error("segment memory size cannot be zero")]
    EmptyMemoryRegion,

    #[error("file size {file_size} exceeds memory size {memory_size}")]
    FileSizeExceedsMemorySize {
        file_size: u64,
        memory_size: u64,
    },

    #[error("invalid segment alignment: {0}")]
    InvalidAlignment(u64),

    #[error("segment file range overflows")]
    FileRangeOverflow,

    #[error("segment virtual range overflows")]
    VirtualRangeOverflow,

    #[error("segment overlaps another segment: {0}")]
    OverlappingSegment(String),
}

/// Collection of binary segments.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SegmentTable {
    segments: Vec<BinarySegment>,
}

impl SegmentTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        segment: BinarySegment,
    ) -> Result<(), SegmentError> {
        for existing in &self.segments {
            if ranges_overlap(
                existing.virtual_address.0,
                existing.memory_size,
                segment.virtual_address.0,
                segment.memory_size,
            ) {
                return Err(SegmentError::OverlappingSegment(
                    existing.name.clone()
                ));
            }
        }

        self.segments.push(segment);
        self.segments.sort_by_key(|item| item.virtual_address.0);

        Ok(())
    }

    pub fn segments(&self) -> &[BinarySegment] {
        &self.segments
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn find_virtual(
        &self,
        address: VirtualAddress,
    ) -> Option<&BinarySegment> {
        self.segments
            .iter()
            .find(|segment| segment.contains_virtual_address(address))
    }

    pub fn find_file(
        &self,
        offset: FileOffset,
    ) -> Option<&BinarySegment> {
        self.segments
            .iter()
            .find(|segment| segment.contains_file_offset(offset))
    }

    pub fn file_to_virtual(
        &self,
        offset: FileOffset,
    ) -> Option<VirtualAddress> {
        self.find_file(offset)?.file_to_virtual(offset)
    }

    pub fn virtual_to_file(
        &self,
        address: VirtualAddress,
    ) -> Option<FileOffset> {
        self.find_virtual(address)?.virtual_to_file(address)
    }

    pub fn executable_segments(
        &self,
    ) -> impl Iterator<Item = &BinarySegment> {
        self.segments.iter().filter(|segment| segment.is_executable())
    }

    pub fn writable_executable_segments(
        &self,
    ) -> impl Iterator<Item = &BinarySegment> {
        self.segments
            .iter()
            .filter(|segment| segment.is_writable_executable())
    }

    pub fn total_file_size(&self) -> Option<u64> {
        self.segments.iter().try_fold(0u64, |total, segment| {
            total.checked_add(segment.file_size)
        })
    }

    pub fn total_memory_size(&self) -> Option<u64> {
        self.segments.iter().try_fold(0u64, |total, segment| {
            total.checked_add(segment.memory_size)
        })
    }
}

fn ranges_overlap(
    first_start: u64,
    first_size: u64,
    second_start: u64,
    second_size: u64,
) -> bool {
    let Some(first_end) = first_start.checked_add(first_size) else {
        return true;
    };

    let Some(second_end) = second_start.checked_add(second_size) else {
        return true;
    };

    first_start < second_end && second_start < first_end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(
        name: &str,
        file_offset: u64,
        virtual_address: u64,
        file_size: u64,
        memory_size: u64,
    ) -> BinarySegment {
        BinarySegment::new(
            name,
            SegmentKind::Load,
            FileOffset(file_offset),
            file_size,
            VirtualAddress(virtual_address),
            memory_size,
            MemoryPermissions::READ_EXECUTE,
            0x1000,
        ).unwrap()
    }

    #[test]
    fn creates_valid_segment() {
        let item = segment(".text", 0x400, 0x1400, 0x600, 0x600);

        assert_eq!(item.file_size, 0x600);
        assert_eq!(item.memory_size, 0x600);
        assert!(item.is_executable());
    }

    #[test]
    fn rejects_zero_memory_size() {
        let result = BinarySegment::new(
            "empty",
            SegmentKind::Load,
            FileOffset(0),
            0,
            VirtualAddress(0x1000),
            0,
            MemoryPermissions::NONE,
            0,
        );

        assert_eq!(result.unwrap_err(), SegmentError::EmptyMemoryRegion);
    }

    #[test]
    fn rejects_file_size_larger_than_memory_size() {
        let result = BinarySegment::new(
            "invalid",
            SegmentKind::Load,
            FileOffset(0),
            0x2000,
            VirtualAddress(0x1000),
            0x1000,
            MemoryPermissions::READ_ONLY,
            0,
        );

        assert!(matches!(
            result,
            Err(SegmentError::FileSizeExceedsMemorySize { .. })
        ));
    }

    #[test]
    fn maps_file_offset_to_virtual_address() {
        let item = segment(".text", 0x400, 0x1400, 0x600, 0x600);

        assert_eq!(
            item.file_to_virtual(FileOffset(0x500)),
            Some(VirtualAddress(0x1500))
        );
    }

    #[test]
    fn maps_virtual_address_to_file_offset() {
        let item = segment(".text", 0x400, 0x1400, 0x600, 0x600);

        assert_eq!(
            item.virtual_to_file(VirtualAddress(0x1500)),
            Some(FileOffset(0x500))
        );
    }

    #[test]
    fn rejects_mapping_into_zero_filled_memory() {
        let item = segment(".bss", 0x400, 0x1400, 0x200, 0x800);

        assert_eq!(
            item.virtual_to_file(VirtualAddress(0x1700)),
            None
        );

        assert_eq!(item.zero_fill_size(), 0x600);
    }

    #[test]
    fn checks_alignment() {
        let item = segment(".text", 0x1000, 0x4000, 0x1000, 0x1000);

        assert!(item.is_aligned());
    }

    #[test]
    fn rejects_invalid_alignment() {
        let result = BinarySegment::new(
            "invalid",
            SegmentKind::Load,
            FileOffset(0),
            0x100,
            VirtualAddress(0x1000),
            0x100,
            MemoryPermissions::READ_ONLY,
            300,
        );

        assert_eq!(
            result.unwrap_err(),
            SegmentError::InvalidAlignment(300)
        );
    }

    #[test]
    fn rejects_file_range_overflow() {
        let result = BinarySegment::new(
            "overflow",
            SegmentKind::Load,
            FileOffset(u64::MAX - 5),
            10,
            VirtualAddress(0x1000),
            10,
            MemoryPermissions::READ_ONLY,
            0,
        );

        assert_eq!(result.unwrap_err(), SegmentError::FileRangeOverflow);
    }

    #[test]
    fn rejects_virtual_range_overflow() {
        let result = BinarySegment::new(
            "overflow",
            SegmentKind::Load,
            FileOffset(0),
            10,
            VirtualAddress(u64::MAX - 5),
            10,
            MemoryPermissions::READ_ONLY,
            0,
        );

        assert_eq!(result.unwrap_err(), SegmentError::VirtualRangeOverflow);
    }

    #[test]
    fn segment_table_maps_addresses() {
        let mut table = SegmentTable::new();

        table.add(segment(".text", 0x400, 0x1400, 0x600, 0x600)).unwrap();

        assert_eq!(
            table.file_to_virtual(FileOffset(0x500)),
            Some(VirtualAddress(0x1500))
        );

        assert_eq!(
            table.virtual_to_file(VirtualAddress(0x1500)),
            Some(FileOffset(0x500))
        );
    }

    #[test]
    fn segment_table_rejects_virtual_overlap() {
        let mut table = SegmentTable::new();

        table.add(segment(".text", 0x400, 0x1400, 0x600, 0x1000)).unwrap();

        let result = table.add(
            segment(".data", 0x2000, 0x1800, 0x200, 0x500)
        );

        assert!(matches!(
            result,
            Err(SegmentError::OverlappingSegment(_))
        ));
    }

    #[test]
    fn segment_table_sorts_by_virtual_address() {
        let mut table = SegmentTable::new();

        table.add(segment(".data", 0x2000, 0x5000, 0x100, 0x100)).unwrap();
        table.add(segment(".text", 0x400, 0x1000, 0x600, 0x600)).unwrap();

        assert_eq!(table.segments()[0].name, ".text");
        assert_eq!(table.segments()[1].name, ".data");
    }

    #[test]
    fn calculates_total_sizes() {
        let mut table = SegmentTable::new();

        table.add(segment(".text", 0x400, 0x1400, 0x600, 0x800)).unwrap();
        table.add(segment(".data", 0x2000, 0x3000, 0x200, 0x400)).unwrap();

        assert_eq!(table.total_file_size(), Some(0x800));
        assert_eq!(table.total_memory_size(), Some(0xc00));
    }

    #[test]
    fn finds_executable_segments() {
        let mut table = SegmentTable::new();

        table.add(segment(".text", 0x400, 0x1400, 0x600, 0x600)).unwrap();

        assert_eq!(table.executable_segments().count(), 1);
    }
}
