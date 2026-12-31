//! Executable entry-point metadata and validation.

use crate::address::{FileOffset, VirtualAddress};
use crate::virtual_memory::VirtualMemoryMap;
use serde::{Deserialize, Serialize};

/// Origin of an executable entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryPointOrigin {
    PeAddressOfEntryPoint,
    ElfEntryHeader,
    MachOStartCommand,
    WasmStartFunction,
    UserDefined,
    Reconstructed,
    Unknown,
}

/// Validation status of an entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryPointStatus {
    Unvalidated,
    Valid,
    OutsideExecutableRegion,
    Unmapped,
    InvalidAddress,
}

/// Executable entry-point description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub address: VirtualAddress,
    pub file_offset: Option<FileOffset>,
    pub origin: EntryPointOrigin,
    pub status: EntryPointStatus,
    pub name: Option<String>,
    pub confidence: Option<f32>,
}

impl EntryPoint {
    /// Creates an unvalidated entry point.
    pub fn new(
        address: VirtualAddress,
        origin: EntryPointOrigin,
    ) -> Self {
        Self {
            address,
            file_offset: None,
            origin,
            status: EntryPointStatus::Unvalidated,
            name: None,
            confidence: None,
        }
    }

    pub fn with_file_offset(mut self, offset: FileOffset) -> Self {
        self.file_offset = Some(offset);
        self
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_confidence(
        mut self,
        confidence: f32,
    ) -> Result<Self, EntryPointError> {
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(EntryPointError::InvalidConfidence(confidence));
        }

        self.confidence = Some(confidence);
        Ok(self)
    }

    /// Checks whether the address belongs to an executable memory region.
    pub fn validate(&mut self, memory: &VirtualMemoryMap) -> EntryPointStatus {
        let Some(region) = memory.find_region(self.address) else {
            self.status = EntryPointStatus::Unmapped;
            return self.status;
        };

        if !region.is_executable() {
            self.status = EntryPointStatus::OutsideExecutableRegion;
            return self.status;
        }

        self.status = EntryPointStatus::Valid;
        self.status
    }

    pub fn is_valid(&self) -> bool {
        self.status == EntryPointStatus::Valid
    }
}

/// Entry-point validation errors.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum EntryPointError {
    #[error("invalid entry-point confidence: {0}")]
    InvalidConfidence(f32),
}

/// Collection of entry points.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntryPointTable {
    entries: Vec<EntryPoint>,
}

impl EntryPointTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, entry: EntryPoint) {
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[EntryPoint] {
        &self.entries
    }

    pub fn entries_mut(&mut self) -> &mut [EntryPoint] {
        &mut self.entries
    }

    pub fn primary(&self) -> Option<&EntryPoint> {
        self.entries.first()
    }

    pub fn primary_mut(&mut self) -> Option<&mut EntryPoint> {
        self.entries.first_mut()
    }

    pub fn valid_entries(&self) -> impl Iterator<Item = &EntryPoint> {
        self.entries.iter().filter(|entry| entry.is_valid())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn validate_all(
        &mut self,
        memory: &VirtualMemoryMap,
    ) -> Vec<EntryPointStatus> {
        self.entries
            .iter_mut()
            .map(|entry| entry.validate(memory))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtual_memory::{
        MemoryPermissions,
        MemoryRegionKind,
        VirtualMemoryRegion,
    };

    fn executable_memory() -> VirtualMemoryMap {
        let mut memory = VirtualMemoryMap::new();

        memory.add_region(
            VirtualMemoryRegion::new(
                ".text",
                VirtualAddress(0x1000),
                0x1000,
                MemoryPermissions::READ_EXECUTE,
                MemoryRegionKind::Code,
                true,
            ).unwrap()
        ).unwrap();

        memory
    }

    #[test]
    fn creates_entry_point() {
        let entry = EntryPoint::new(
            VirtualAddress(0x1100),
            EntryPointOrigin::ElfEntryHeader,
        );

        assert_eq!(entry.address.0, 0x1100);
        assert_eq!(entry.status, EntryPointStatus::Unvalidated);
    }

    #[test]
    fn validates_executable_address() {
        let memory = executable_memory();

        let mut entry = EntryPoint::new(
            VirtualAddress(0x1100),
            EntryPointOrigin::PeAddressOfEntryPoint,
        );

        assert_eq!(entry.validate(&memory), EntryPointStatus::Valid);
        assert!(entry.is_valid());
    }

    #[test]
    fn rejects_unmapped_address() {
        let memory = executable_memory();

        let mut entry = EntryPoint::new(
            VirtualAddress(0x5000),
            EntryPointOrigin::UserDefined,
        );

        assert_eq!(entry.validate(&memory), EntryPointStatus::Unmapped);
        assert!(!entry.is_valid());
    }

    #[test]
    fn rejects_non_executable_address() {
        let mut memory = VirtualMemoryMap::new();

        memory.add_region(
            VirtualMemoryRegion::new(
                ".data",
                VirtualAddress(0x2000),
                0x1000,
                MemoryPermissions::READ_WRITE,
                MemoryRegionKind::WritableData,
                true,
            ).unwrap()
        ).unwrap();

        let mut entry = EntryPoint::new(
            VirtualAddress(0x2100),
            EntryPointOrigin::UserDefined,
        );

        assert_eq!(
            entry.validate(&memory),
            EntryPointStatus::OutsideExecutableRegion
        );
    }

    #[test]
    fn supports_optional_metadata() {
        let entry = EntryPoint::new(
            VirtualAddress(0x1000),
            EntryPointOrigin::Reconstructed,
        )
        .with_file_offset(FileOffset(0x400))
        .with_name("program_start")
        .with_confidence(0.95)
        .unwrap();

        assert_eq!(entry.file_offset.unwrap().0, 0x400);
        assert_eq!(entry.name.as_deref(), Some("program_start"));
        assert_eq!(entry.confidence, Some(0.95));
    }

    #[test]
    fn rejects_invalid_confidence() {
        let result = EntryPoint::new(
            VirtualAddress(0x1000),
            EntryPointOrigin::Unknown,
        ).with_confidence(1.5);

        assert!(matches!(
            result,
            Err(EntryPointError::InvalidConfidence(_))
        ));
    }

    #[test]
    fn rejects_nan_confidence() {
        let result = EntryPoint::new(
            VirtualAddress(0x1000),
            EntryPointOrigin::Unknown,
        ).with_confidence(f32::NAN);

        assert!(result.is_err());
    }

    #[test]
    fn manages_entry_point_table() {
        let mut table = EntryPointTable::new();

        table.add(EntryPoint::new(
            VirtualAddress(0x1000),
            EntryPointOrigin::ElfEntryHeader,
        ));

        table.add(EntryPoint::new(
            VirtualAddress(0x2000),
            EntryPointOrigin::UserDefined,
        ));

        assert_eq!(table.len(), 2);
        assert_eq!(table.primary().unwrap().address.0, 0x1000);
    }

    #[test]
    fn validates_all_entries() {
        let memory = executable_memory();
        let mut table = EntryPointTable::new();

        table.add(EntryPoint::new(
            VirtualAddress(0x1100),
            EntryPointOrigin::ElfEntryHeader,
        ));

        table.add(EntryPoint::new(
            VirtualAddress(0x5000),
            EntryPointOrigin::UserDefined,
        ));

        let statuses = table.validate_all(&memory);

        assert_eq!(
            statuses,
            vec![
                EntryPointStatus::Valid,
                EntryPointStatus::Unmapped
            ]
        );

        assert_eq!(table.valid_entries().count(), 1);
    }

    #[test]
    fn supports_empty_table() {
        let table = EntryPointTable::new();

        assert!(table.is_empty());
        assert!(table.primary().is_none());
    }
}
