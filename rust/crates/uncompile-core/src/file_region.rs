use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileRegionKind {
    Header,
    ProgramHeaders,
    SectionHeaders,
    Code,
    Data,
    ReadOnlyData,
    Resources,
    Relocations,
    Symbols,
    Strings,
    DebugInformation,
    Padding,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRegion {
    pub name: String,
    pub kind: FileRegionKind,
    pub start: u64,
    pub size: u64,
}

impl FileRegion {
    pub fn new(
        name: impl Into<String>,
        kind: FileRegionKind,
        start: u64,
        size: u64,
    ) -> Result<Self, FileRegionError> {
        start
            .checked_add(size)
            .ok_or(FileRegionError::AddressOverflow)?;

        Ok(Self {
            name: name.into(),
            kind,
            start,
            size,
        })
    }

    pub fn end(&self) -> u64 {
        self.start + self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub fn contains_offset(&self, offset: u64) -> bool {
        offset >= self.start && offset < self.end()
    }

    pub fn contains_region(&self, other: &FileRegion) -> bool {
        other.start >= self.start && other.end() <= self.end()
    }

    pub fn overlaps(&self, other: &FileRegion) -> bool {
        self.start < other.end() && other.start < self.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FileRegionError {
    #[error("file region address calculation overflow")]
    AddressOverflow,

    #[error("region extends beyond file size")]
    OutOfBounds,

    #[error("region name must not be empty")]
    EmptyName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRegionTable {
    file_size: u64,
    regions: Vec<FileRegion>,
}

impl FileRegionTable {
    pub fn new(file_size: u64) -> Self {
        Self {
            file_size,
            regions: Vec::new(),
        }
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn regions(&self) -> &[FileRegion] {
        &self.regions
    }

    pub fn add(
        &mut self,
        region: FileRegion,
    ) -> Result<(), FileRegionError> {
        if region.name.trim().is_empty() {
            return Err(FileRegionError::EmptyName);
        }

        if region.end() > self.file_size {
            return Err(FileRegionError::OutOfBounds);
        }

        self.regions.push(region);
        Ok(())
    }

    pub fn find_at(&self, offset: u64) -> Vec<&FileRegion> {
        self.regions
            .iter()
            .filter(|region| region.contains_offset(offset))
            .collect()
    }

    pub fn find_by_kind(
        &self,
        kind: FileRegionKind,
    ) -> Vec<&FileRegion> {
        self.regions
            .iter()
            .filter(|region| region.kind == kind)
            .collect()
    }

    pub fn overlapping_pairs(&self) -> Vec<(&FileRegion, &FileRegion)> {
        let mut result = Vec::new();

        for left in 0..self.regions.len() {
            for right in (left + 1)..self.regions.len() {
                let a = &self.regions[left];
                let b = &self.regions[right];

                if a.overlaps(b) {
                    result.push((a, b));
                }
            }
        }

        result
    }

    pub fn sort_by_offset(&mut self) {
        self.regions.sort_by_key(|region| {
            (region.start, region.end())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(
        name: &str,
        start: u64,
        size: u64,
    ) -> FileRegion {
        FileRegion::new(
            name,
            FileRegionKind::Data,
            start,
            size,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_region() {
        let item = region("data", 100, 50);

        assert_eq!(item.start, 100);
        assert_eq!(item.end(), 150);
        assert_eq!(item.size, 50);
    }

    #[test]
    fn detects_address_overflow() {
        let result = FileRegion::new(
            "overflow",
            FileRegionKind::Unknown,
            u64::MAX,
            1,
        );

        assert_eq!(result.unwrap_err(), FileRegionError::AddressOverflow);
    }

    #[test]
    fn checks_offset_containment() {
        let item = region("code", 10, 20);

        assert!(item.contains_offset(10));
        assert!(item.contains_offset(29));
        assert!(!item.contains_offset(30));
        assert!(!item.contains_offset(9));
    }

    #[test]
    fn checks_region_containment() {
        let outer = region("outer", 10, 100);
        let inner = region("inner", 20, 30);

        assert!(outer.contains_region(&inner));
        assert!(!inner.contains_region(&outer));
    }

    #[test]
    fn detects_overlapping_regions() {
        let left = region("left", 10, 20);
        let right = region("right", 25, 20);
        let separate = region("separate", 40, 10);

        assert!(left.overlaps(&right));
        assert!(!left.overlaps(&separate));
    }

    #[test]
    fn rejects_out_of_bounds_region() {
        let mut table = FileRegionTable::new(100);

        let result = table.add(region("outside", 90, 20));

        assert_eq!(result.unwrap_err(), FileRegionError::OutOfBounds);
    }

    #[test]
    fn finds_regions_at_offset() {
        let mut table = FileRegionTable::new(100);

        table.add(region("first", 0, 20)).unwrap();
        table.add(region("second", 10, 20)).unwrap();
        table.add(region("third", 40, 10)).unwrap();

        assert_eq!(table.find_at(15).len(), 2);
        assert_eq!(table.find_at(45).len(), 1);
        assert_eq!(table.find_at(80).len(), 0);
    }

    #[test]
    fn finds_regions_by_kind() {
        let mut table = FileRegionTable::new(100);

        table.add(
            FileRegion::new("code", FileRegionKind::Code, 0, 20).unwrap()
        ).unwrap();

        table.add(
            FileRegion::new("data", FileRegionKind::Data, 20, 20).unwrap()
        ).unwrap();

        assert_eq!(
            table.find_by_kind(FileRegionKind::Code).len(),
            1
        );
    }

    #[test]
    fn identifies_overlapping_pairs() {
        let mut table = FileRegionTable::new(100);

        table.add(region("a", 0, 20)).unwrap();
        table.add(region("b", 10, 20)).unwrap();
        table.add(region("c", 50, 10)).unwrap();

        assert_eq!(table.overlapping_pairs().len(), 1);
    }

    #[test]
    fn sorts_regions_by_offset() {
        let mut table = FileRegionTable::new(100);

        table.add(region("late", 50, 10)).unwrap();
        table.add(region("early", 0, 10)).unwrap();

        table.sort_by_offset();

        assert_eq!(table.regions()[0].name, "early");
        assert_eq!(table.regions()[1].name, "late");
    }

    #[test]
    fn rejects_empty_region_name() {
        let mut table = FileRegionTable::new(100);

        let result = table.add(region(" ", 0, 10));

        assert_eq!(result.unwrap_err(), FileRegionError::EmptyName);
    }
}
