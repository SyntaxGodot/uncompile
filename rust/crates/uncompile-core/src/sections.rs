//! Generic binary section descriptors and validation.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Section access permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionPermissions {
    /// Section can be read.
    pub readable: bool,

    /// Section can be written.
    pub writable: bool,

    /// Section can be executed.
    pub executable: bool,
}

impl SectionPermissions {
    /// Read-only section.
    pub const READ_ONLY: Self = Self {
        readable: true,
        writable: false,
        executable: false,
    };

    /// Read and execute section.
    pub const READ_EXECUTE: Self = Self {
        readable: true,
        writable: false,
        executable: true,
    };

    /// Read and write section.
    pub const READ_WRITE: Self = Self {
        readable: true,
        writable: true,
        executable: false,
    };
}

/// Generic section classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionKind {
    Code,
    Data,
    ReadOnlyData,
    UninitializedData,
    Resource,
    Metadata,
    Debug,
    Relocation,
    SymbolTable,
    StringTable,
    Unknown,
}

/// Describes a binary section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySection {
    /// Section name.
    pub name: String,

    /// Section classification.
    pub kind: SectionKind,

    /// Offset within the input file.
    pub file_offset: u64,

    /// Size stored in the input file.
    pub file_size: u64,

    /// Virtual memory address, if available.
    pub virtual_address: Option<u64>,

    /// Size in virtual memory.
    pub virtual_size: Option<u64>,

    /// Section access permissions.
    pub permissions: SectionPermissions,

    /// Original format-specific section identifier.
    pub index: u32,
}

/// Section validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SectionError {
    #[error("Section file range overflows")]
    FileRangeOverflow,

    #[error("Section exceeds input: end {end}, input size {input_size}")]
    OutsideInput {
        end: u64,
        input_size: u64,
    },

    #[error("Section virtual range overflows")]
    VirtualRangeOverflow,

    #[error("Section count {requested} exceeds maximum {maximum}")]
    TooManySections {
        requested: usize,
        maximum: usize,
    },
}

impl BinarySection {
    /// Returns the exclusive end of the file range.
    pub fn file_end(&self) -> Result<u64, SectionError> {
        self.file_offset
            .checked_add(self.file_size)
            .ok_or(SectionError::FileRangeOverflow)
    }

    /// Returns the exclusive end of the virtual range.
    pub fn virtual_end(&self) -> Result<Option<u64>, SectionError> {
        match (self.virtual_address, self.virtual_size) {
            (Some(address), Some(size)) => {
                let end = address
                    .checked_add(size)
                    .ok_or(SectionError::VirtualRangeOverflow)?;
                Ok(Some(end))
            }
            _ => Ok(None),
        }
    }

    /// Validates the file range against the input size.
    pub fn validate_file_range(&self, input_size: u64) -> Result<(), SectionError> {
        let end = self.file_end()?;

        if end > input_size {
            return Err(SectionError::OutsideInput { end, input_size });
        }

        Ok(())
    }

    /// Returns true when the file-backed range overlaps another section.
    pub fn overlaps_file_range(&self, other: &Self) -> Result<bool, SectionError> {
        let self_end = self.file_end()?;
        let other_end = other.file_end()?;

        Ok(self.file_offset < other_end && other.file_offset < self_end)
    }

    /// Returns true when the section contains a file offset.
    pub fn contains_file_offset(&self, offset: u64) -> Result<bool, SectionError> {
        let end = self.file_end()?;

        Ok(offset >= self.file_offset && offset < end)
    }
}

/// Collection of validated binary sections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionTable {
    /// Sections in their original format order.
    pub sections: Vec<BinarySection>,
}

impl SectionTable {
    /// Creates an empty section table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a section after validating its file range.
    pub fn add(
        &mut self,
        section: BinarySection,
        input_size: u64,
        maximum_sections: usize,
    ) -> Result<(), SectionError> {
        if self.sections.len() >= maximum_sections {
            return Err(SectionError::TooManySections {
                requested: self.sections.len() + 1,
                maximum: maximum_sections,
            });
        }

        section.validate_file_range(input_size)?;
        self.sections.push(section);
        Ok(())
    }

    /// Returns the number of sections.
    pub fn len(&self) -> usize {
        self.sections.len()
    }

    /// Returns true when the table is empty.
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// Finds the section containing a file offset.
    pub fn find_by_file_offset(&self, offset: u64) -> Option<&BinarySection> {
        self.sections
            .iter()
            .find(|section| {
                section.contains_file_offset(offset).unwrap_or(false)
            })
    }

    /// Returns all pairs of sections with overlapping file ranges.
    pub fn overlapping_pairs(&self) -> Vec<(usize, usize)> {
        let mut pairs = Vec::new();

        for i in 0..self.sections.len() {
            for j in (i + 1)..self.sections.len() {
                if self.sections[i]
                    .overlaps_file_range(&self.sections[j])
                    .unwrap_or(false)
                {
                    pairs.push((i, j));
                }
            }
        }

        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(name: &str, offset: u64, size: u64) -> BinarySection {
        BinarySection {
            name: name.to_owned(),
            kind: SectionKind::Data,
            file_offset: offset,
            file_size: size,
            virtual_address: Some(0x1000),
            virtual_size: Some(size),
            permissions: SectionPermissions::READ_ONLY,
            index: 0,
        }
    }

    #[test]
    fn calculates_file_end() {
        assert_eq!(section(".data", 100, 50).file_end().unwrap(), 150);
    }

    #[test]
    fn rejects_file_range_overflow() {
        let item = section(".bad", u64::MAX - 2, 10);
        assert_eq!(item.file_end(), Err(SectionError::FileRangeOverflow));
    }

    #[test]
    fn validates_file_range() {
        assert!(section(".text", 10, 20).validate_file_range(100).is_ok());
        assert!(matches!(
            section(".bad", 90, 20).validate_file_range(100),
            Err(SectionError::OutsideInput { .. })
        ));
    }

    #[test]
    fn detects_overlapping_ranges() {
        let first = section(".one", 10, 30);
        let second = section(".two", 20, 30);

        assert!(first.overlaps_file_range(&second).unwrap());
    }

    #[test]
    fn adjacent_ranges_do_not_overlap() {
        let first = section(".one", 10, 10);
        let second = section(".two", 20, 10);

        assert!(!first.overlaps_file_range(&second).unwrap());
    }

    #[test]
    fn detects_contained_offset() {
        let item = section(".data", 100, 50);

        assert!(item.contains_file_offset(120).unwrap());
        assert!(!item.contains_file_offset(150).unwrap());
    }

    #[test]
    fn section_table_enforces_count_limit() {
        let mut table = SectionTable::new();

        table.add(section(".one", 0, 10), 100, 1).unwrap();

        assert!(matches!(
            table.add(section(".two", 20, 10), 100, 1),
            Err(SectionError::TooManySections { .. })
        ));
    }

    #[test]
    fn finds_section_by_offset() {
        let mut table = SectionTable::new();

        table.add(section(".text", 10, 20), 100, 10).unwrap();

        assert_eq!(
            table.find_by_file_offset(15).unwrap().name,
            ".text"
        );
        assert!(table.find_by_file_offset(50).is_none());
    }

    #[test]
    fn reports_overlapping_section_pairs() {
        let mut table = SectionTable::new();

        table.add(section(".one", 10, 30), 100, 10).unwrap();
        table.add(section(".two", 20, 30), 100, 10).unwrap();

        assert_eq!(table.overlapping_pairs(), vec![(0, 1)]);
    }
}
