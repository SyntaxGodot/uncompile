//! Section-based mapping between file offsets and virtual addresses.

use serde::{Deserialize, Serialize};

/// Describes the address layout of one binary section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionMapping {
    /// Section name.
    pub name: String,

    /// File offset where the section starts.
    pub file_offset: u64,

    /// Number of bytes occupied in the file.
    pub file_size: u64,

    /// Virtual address where the section starts.
    pub virtual_address: u64,

    /// Number of bytes occupied in memory.
    pub memory_size: u64,

    /// Original section index.
    pub index: u32,
}

impl SectionMapping {
    /// Creates a section mapping.
    pub fn new(
        name: impl Into<String>,
        file_offset: u64,
        file_size: u64,
        virtual_address: u64,
        memory_size: u64,
        index: u32,
    ) -> Self {
        Self {
            name: name.into(),
            file_offset,
            file_size,
            virtual_address,
            memory_size,
            index,
        }
    }

    /// Returns the exclusive file end, if it does not overflow.
    pub fn file_end(&self) -> Option<u64> {
        self.file_offset.checked_add(self.file_size)
    }

    /// Returns the exclusive virtual memory end, if it does not overflow.
    pub fn memory_end(&self) -> Option<u64> {
        self.virtual_address.checked_add(self.memory_size)
    }

    /// Tests whether a file offset belongs to this section.
    pub fn contains_file_offset(&self, offset: u64) -> bool {
        self.file_end()
            .is_some_and(|end| {
                offset >= self.file_offset && offset < end
            })
    }

    /// Tests whether a virtual address belongs to this section.
    pub fn contains_virtual_address(&self, address: u64) -> bool {
        self.memory_end()
            .is_some_and(|end| {
                address >= self.virtual_address && address < end
            })
    }

    /// Converts a file offset into a virtual address.
    ///
    /// Only bytes backed by the file can be translated this way.
    pub fn file_to_virtual(&self, offset: u64) -> Option<u64> {
        if !self.contains_file_offset(offset) {
            return None;
        }

        let relative = offset.checked_sub(self.file_offset)?;
        self.virtual_address.checked_add(relative)
    }

    /// Converts a virtual address into a file offset.
    ///
    /// Returns None for virtual-only memory such as zero-filled data.
    pub fn virtual_to_file(&self, address: u64) -> Option<u64> {
        if !self.contains_virtual_address(address) {
            return None;
        }

        let relative = address.checked_sub(self.virtual_address)?;

        if relative >= self.file_size {
            return None;
        }

        self.file_offset.checked_add(relative)
    }

    /// Returns the number of virtual-only bytes.
    pub fn virtual_only_size(&self) -> Option<u64> {
        self.memory_size.checked_sub(self.file_size)
    }
}

/// Address translation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingResult {
    /// Successfully translated file-backed data.
    FileBacked(u64),

    /// Address exists in memory but has no file representation.
    VirtualOnly,

    /// No section contains the requested address.
    Unmapped,
}

/// Collection of section mappings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SectionsMap {
    sections: Vec<SectionMapping>,
}

impl SectionsMap {
    /// Creates an empty section map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a section mapping.
    pub fn insert(&mut self, section: SectionMapping) {
        self.sections.push(section);
    }

    /// Returns all section mappings.
    pub fn sections(&self) -> &[SectionMapping] {
        &self.sections
    }

    /// Returns the number of sections.
    pub fn len(&self) -> usize {
        self.sections.len()
    }

    /// Returns true if no sections exist.
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// Finds a section by original index.
    pub fn by_index(&self, index: u32) -> Option<&SectionMapping> {
        self.sections
            .iter()
            .find(|section| section.index == index)
    }

    /// Finds a section by exact name.
    pub fn by_name(&self, name: &str) -> Option<&SectionMapping> {
        self.sections
            .iter()
            .find(|section| section.name == name)
    }

    /// Translates a file offset into a virtual address.
    pub fn file_to_virtual(&self, offset: u64) -> Option<u64> {
        self.sections
            .iter()
            .find_map(|section| section.file_to_virtual(offset))
    }

    /// Translates a virtual address into a file offset.
    pub fn virtual_to_file(&self, address: u64) -> Option<u64> {
        self.sections
            .iter()
            .find_map(|section| section.virtual_to_file(address))
    }

    /// Classifies a virtual address.
    pub fn classify_virtual_address(&self, address: u64) -> MappingResult {
        for section in &self.sections {
            if section.contains_virtual_address(address) {
                return match section.virtual_to_file(address) {
                    Some(offset) => MappingResult::FileBacked(offset),
                    None => MappingResult::VirtualOnly,
                };
            }
        }

        MappingResult::Unmapped
    }

    /// Returns every section containing the given virtual address.
    pub fn overlapping_virtual_sections(
        &self,
        address: u64,
    ) -> Vec<&SectionMapping> {
        self.sections
            .iter()
            .filter(|section| section.contains_virtual_address(address))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SectionMapping {
        SectionMapping::new(
            ".text",
            0x400,
            0x200,
            0x401000,
            0x300,
            1,
        )
    }

    #[test]
    fn calculates_section_ends() {
        let section = sample();

        assert_eq!(section.file_end(), Some(0x600));
        assert_eq!(section.memory_end(), Some(0x401300));
    }

    #[test]
    fn translates_file_offset_to_virtual_address() {
        let section = sample();

        assert_eq!(
            section.file_to_virtual(0x420),
            Some(0x401020)
        );
    }

    #[test]
    fn translates_virtual_address_to_file_offset() {
        let section = sample();

        assert_eq!(
            section.virtual_to_file(0x401020),
            Some(0x420)
        );
    }

    #[test]
    fn rejects_virtual_only_memory() {
        let section = sample();

        assert_eq!(section.virtual_to_file(0x401250), None);
        assert_eq!(section.virtual_only_size(), Some(0x100));
    }

    #[test]
    fn rejects_addresses_outside_section() {
        let section = sample();

        assert_eq!(section.file_to_virtual(0x700), None);
        assert_eq!(section.virtual_to_file(0x500000), None);
    }

    #[test]
    fn detects_file_offset_overflow() {
        let section = SectionMapping::new(
            ".overflow",
            u64::MAX - 5,
            10,
            0x1000,
            10,
            2,
        );

        assert_eq!(section.file_end(), None);
        assert!(!section.contains_file_offset(u64::MAX));
    }

    #[test]
    fn detects_virtual_address_overflow() {
        let section = SectionMapping::new(
            ".overflow",
            0,
            10,
            u64::MAX - 5,
            10,
            2,
        );

        assert_eq!(section.memory_end(), None);
        assert!(!section.contains_virtual_address(u64::MAX));
    }

    #[test]
    fn maps_addresses_using_section_table() {
        let mut map = SectionsMap::new();
        map.insert(sample());

        assert_eq!(
            map.file_to_virtual(0x420),
            Some(0x401020)
        );

        assert_eq!(
            map.virtual_to_file(0x401020),
            Some(0x420)
        );
    }

    #[test]
    fn classifies_virtual_only_addresses() {
        let mut map = SectionsMap::new();
        map.insert(sample());

        assert_eq!(
            map.classify_virtual_address(0x401250),
            MappingResult::VirtualOnly
        );

        assert_eq!(
            map.classify_virtual_address(0x500000),
            MappingResult::Unmapped
        );
    }

    #[test]
    fn finds_sections_by_name_and_index() {
        let mut map = SectionsMap::new();
        map.insert(sample());

        assert!(map.by_name(".text").is_some());
        assert!(map.by_index(1).is_some());
        assert!(map.by_index(99).is_none());
    }

    #[test]
    fn empty_map_is_valid() {
        let map = SectionsMap::new();

        assert!(map.is_empty());
        assert_eq!(map.len(), 0);
    }
}
