//! Virtual memory layout abstractions for executable binaries.

use crate::address::VirtualAddress;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Permissions assigned to a virtual memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MemoryPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl MemoryPermissions {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        execute: false,
    };

    pub const READ_ONLY: Self = Self {
        read: true,
        write: false,
        execute: false,
    };

    pub const READ_WRITE: Self = Self {
        read: true,
        write: true,
        execute: false,
    };

    pub const READ_EXECUTE: Self = Self {
        read: true,
        write: false,
        execute: true,
    };

    pub const READ_WRITE_EXECUTE: Self = Self {
        read: true,
        write: true,
        execute: true,
    };

    pub fn is_readable(self) -> bool {
        self.read
    }

    pub fn is_writable(self) -> bool {
        self.write
    }

    pub fn is_executable(self) -> bool {
        self.execute
    }

    pub fn is_writable_and_executable(self) -> bool {
        self.write && self.execute
    }

    pub fn is_valid_for_executable_code(self) -> bool {
        self.read && self.execute && !self.write
    }
}

impl fmt::Display for MemoryPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            if self.read { "R" } else { "-" },
            if self.write { "W" } else { "-" },
            if self.execute { "X" } else { "-" },
        )
    }
}

/// Classification of a virtual memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryRegionKind {
    Code,
    ReadOnlyData,
    WritableData,
    ZeroInitializedData,
    Stack,
    Heap,
    Dynamic,
    Headers,
    Unknown,
}

/// A contiguous virtual memory region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualMemoryRegion {
    pub name: String,
    pub start: VirtualAddress,
    pub size: u64,
    pub permissions: MemoryPermissions,
    pub kind: MemoryRegionKind,
    pub file_backed: bool,
    pub alignment: Option<u64>,
}

impl VirtualMemoryRegion {
    pub fn new(
        name: impl Into<String>,
        start: VirtualAddress,
        size: u64,
        permissions: MemoryPermissions,
        kind: MemoryRegionKind,
        file_backed: bool,
    ) -> Result<Self, MemoryLayoutError> {
        if size == 0 {
            return Err(MemoryLayoutError::EmptyRegion);
        }

        let end = start.0.checked_add(size)
            .ok_or(MemoryLayoutError::AddressOverflow)?;

        if end <= start.0 {
            return Err(MemoryLayoutError::AddressOverflow);
        }

        Ok(Self {
            name: name.into(),
            start,
            size,
            permissions,
            kind,
            file_backed,
            alignment: None,
        })
    }

    pub fn end_exclusive(&self) -> Option<u64> {
        self.start.0.checked_add(self.size)
    }

    pub fn contains(&self, address: VirtualAddress) -> bool {
        match self.end_exclusive() {
            Some(end) => address.0 >= self.start.0 && address.0 < end,
            None => false,
        }
    }

    pub fn contains_range(&self, start: VirtualAddress, size: u64) -> bool {
        if size == 0 {
            return false;
        }

        let Some(region_end) = self.end_exclusive() else {
            return false;
        };

        let Some(request_end) = start.0.checked_add(size) else {
            return false;
        };

        start.0 >= self.start.0 && request_end <= region_end
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        let Some(self_end) = self.end_exclusive() else {
            return true;
        };

        let Some(other_end) = other.end_exclusive() else {
            return true;
        };

        self.start.0 < other_end && other.start.0 < self_end
    }

    pub fn is_readable(&self) -> bool {
        self.permissions.read
    }

    pub fn is_writable(&self) -> bool {
        self.permissions.write
    }

    pub fn is_executable(&self) -> bool {
        self.permissions.execute
    }

    pub fn set_alignment(
        &mut self,
        alignment: u64,
    ) -> Result<(), MemoryLayoutError> {
        if alignment == 0 || !alignment.is_power_of_two() {
            return Err(MemoryLayoutError::InvalidAlignment(alignment));
        }

        if self.start.0 % alignment != 0 {
            return Err(MemoryLayoutError::MisalignedAddress {
                address: self.start.0,
                alignment,
            });
        }

        self.alignment = Some(alignment);
        Ok(())
    }
}

/// Errors encountered while constructing or validating memory layouts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemoryLayoutError {
    #[error("memory region cannot have zero size")]
    EmptyRegion,

    #[error("virtual address arithmetic overflow")]
    AddressOverflow,

    #[error("invalid memory alignment: {0}")]
    InvalidAlignment(u64),

    #[error("address {address:#x} is not aligned to {alignment}")]
    MisalignedAddress {
        address: u64,
        alignment: u64,
    },

    #[error("memory regions overlap: {first} and {second}")]
    OverlappingRegions {
        first: String,
        second: String,
    },
}

/// Collection of virtual memory regions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VirtualMemoryMap {
    regions: Vec<VirtualMemoryRegion>,
}

impl VirtualMemoryMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_region(
        &mut self,
        region: VirtualMemoryRegion,
    ) -> Result<(), MemoryLayoutError> {
        for existing in &self.regions {
            if existing.overlaps(&region) {
                return Err(MemoryLayoutError::OverlappingRegions {
                    first: existing.name.clone(),
                    second: region.name.clone(),
                });
            }
        }

        self.regions.push(region);
        self.regions.sort_by_key(|item| item.start.0);
        Ok(())
    }

    pub fn find_region(
        &self,
        address: VirtualAddress,
    ) -> Option<&VirtualMemoryRegion> {
        self.regions.iter().find(|region| region.contains(address))
    }

    pub fn find_region_mut(
        &mut self,
        address: VirtualAddress,
    ) -> Option<&mut VirtualMemoryRegion> {
        self.regions.iter_mut().find(|region| region.contains(address))
    }

    pub fn regions(&self) -> &[VirtualMemoryRegion] {
        &self.regions
    }

    pub fn len(&self) -> usize {
        self.regions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    pub fn total_virtual_size(&self) -> Option<u64> {
        self.regions.iter().try_fold(0u64, |total, region| {
            total.checked_add(region.size)
        })
    }

    pub fn executable_regions(&self) -> impl Iterator<Item = &VirtualMemoryRegion> {
        self.regions.iter().filter(|region| region.is_executable())
    }

    pub fn writable_regions(&self) -> impl Iterator<Item = &VirtualMemoryRegion> {
        self.regions.iter().filter(|region| region.is_writable())
    }

    pub fn writable_executable_regions(
        &self,
    ) -> impl Iterator<Item = &VirtualMemoryRegion> {
        self.regions.iter().filter(|region| {
            region.permissions.is_writable_and_executable()
        })
    }

    pub fn validate(&self) -> Result<(), MemoryLayoutError> {
        for pair in self.regions.windows(2) {
            if pair[0].overlaps(&pair[1]) {
                return Err(MemoryLayoutError::OverlappingRegions {
                    first: pair[0].name.clone(),
                    second: pair[1].name.clone(),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(
        name: &str,
        start: u64,
        size: u64,
    ) -> VirtualMemoryRegion {
        VirtualMemoryRegion::new(
            name,
            VirtualAddress(start),
            size,
            MemoryPermissions::READ_ONLY,
            MemoryRegionKind::ReadOnlyData,
            true,
        ).unwrap()
    }

    #[test]
    fn creates_memory_region() {
        let item = region(".text", 0x1000, 0x1000);

        assert_eq!(item.start.0, 0x1000);
        assert_eq!(item.size, 0x1000);
        assert!(item.contains(VirtualAddress(0x1800)));
    }

    #[test]
    fn region_end_is_exclusive() {
        let item = region(".text", 0x1000, 0x100);

        assert!(item.contains(VirtualAddress(0x10ff)));
        assert!(!item.contains(VirtualAddress(0x1100)));
    }

    #[test]
    fn rejects_empty_region() {
        let result = VirtualMemoryRegion::new(
            "empty",
            VirtualAddress(0x1000),
            0,
            MemoryPermissions::NONE,
            MemoryRegionKind::Unknown,
            false,
        );

        assert_eq!(result.unwrap_err(), MemoryLayoutError::EmptyRegion);
    }

    #[test]
    fn detects_region_overlap() {
        let first = region("first", 0x1000, 0x1000);
        let second = region("second", 0x1800, 0x1000);

        assert!(first.overlaps(&second));
    }

    #[test]
    fn detects_non_overlapping_regions() {
        let first = region("first", 0x1000, 0x1000);
        let second = region("second", 0x2000, 0x1000);

        assert!(!first.overlaps(&second));
    }

    #[test]
    fn rejects_overlapping_map_regions() {
        let mut map = VirtualMemoryMap::new();

        map.add_region(region("first", 0x1000, 0x1000)).unwrap();

        let result = map.add_region(region("second", 0x1800, 0x1000));

        assert!(matches!(
            result,
            Err(MemoryLayoutError::OverlappingRegions { .. })
        ));
    }

    #[test]
    fn finds_region_by_address() {
        let mut map = VirtualMemoryMap::new();

        map.add_region(region(".text", 0x1000, 0x1000)).unwrap();

        assert_eq!(
            map.find_region(VirtualAddress(0x1100)).unwrap().name,
            ".text"
        );

        assert!(map.find_region(VirtualAddress(0x3000)).is_none());
    }

    #[test]
    fn validates_alignment() {
        let mut item = region(".text", 0x1000, 0x1000);

        assert!(item.set_alignment(0x1000).is_ok());
        assert_eq!(item.alignment, Some(0x1000));
    }

    #[test]
    fn rejects_invalid_alignment() {
        let mut item = region(".text", 0x1000, 0x1000);

        assert_eq!(
            item.set_alignment(300),
            Err(MemoryLayoutError::InvalidAlignment(300))
        );
    }

    #[test]
    fn rejects_misaligned_address() {
        let mut item = region(".text", 0x1001, 0x1000);

        assert!(matches!(
            item.set_alignment(0x1000),
            Err(MemoryLayoutError::MisalignedAddress { .. })
        ));
    }

    #[test]
    fn finds_executable_regions() {
        let mut map = VirtualMemoryMap::new();

        let code = VirtualMemoryRegion::new(
            ".text",
            VirtualAddress(0x1000),
            0x1000,
            MemoryPermissions::READ_EXECUTE,
            MemoryRegionKind::Code,
            true,
        ).unwrap();

        map.add_region(code).unwrap();

        assert_eq!(map.executable_regions().count(), 1);
        assert_eq!(map.writable_regions().count(), 0);
    }

    #[test]
    fn checks_range_containment() {
        let item = region(".data", 0x1000, 0x1000);

        assert!(item.contains_range(VirtualAddress(0x1100), 0x100));
        assert!(!item.contains_range(VirtualAddress(0x1f00), 0x200));
        assert!(!item.contains_range(VirtualAddress(0x1100), 0));
    }

    #[test]
    fn calculates_total_virtual_size() {
        let mut map = VirtualMemoryMap::new();

        map.add_region(region("first", 0x1000, 0x1000)).unwrap();
        map.add_region(region("second", 0x3000, 0x2000)).unwrap();

        assert_eq!(map.total_virtual_size(), Some(0x3000));
    }

    #[test]
    fn displays_permissions() {
        assert_eq!(MemoryPermissions::READ_EXECUTE.to_string(), "R-X");
        assert_eq!(MemoryPermissions::READ_WRITE.to_string(), "RW-");
        assert_eq!(MemoryPermissions::NONE.to_string(), "---");
    }

    #[test]
    fn identifies_writable_executable_regions() {
        let mut map = VirtualMemoryMap::new();

        let item = VirtualMemoryRegion::new(
            "suspicious",
            VirtualAddress(0x1000),
            0x1000,
            MemoryPermissions::READ_WRITE_EXECUTE,
            MemoryRegionKind::Dynamic,
            false,
        ).unwrap();

        map.add_region(item).unwrap();

        assert_eq!(map.writable_executable_regions().count(), 1);
    }
}
