use crate::file_region::{FileRegion, FileRegionError, FileRegionKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutGap {
    pub start: u64,
    pub end: u64,
}

impl LayoutGap {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileLayout {
    file_size: u64,
    regions: Vec<FileRegion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutStatistics {
    pub file_size: u64,
    pub classified_bytes: u64,
    pub unclassified_bytes: u64,
    pub coverage_ratio: f64,
    pub region_count: usize,
    pub gap_count: usize,
    pub overlapping_pair_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FileLayoutError {
    #[error("region extends beyond file boundaries")]
    RegionOutOfBounds,

    #[error("region boundaries overflow")]
    AddressOverflow,

    #[error("region name is empty")]
    EmptyName,
}

impl From<FileRegionError> for FileLayoutError {
    fn from(error: FileRegionError) -> Self {
        match error {
            FileRegionError::AddressOverflow => Self::AddressOverflow,
            FileRegionError::OutOfBounds => Self::RegionOutOfBounds,
            FileRegionError::EmptyName => Self::EmptyName,
        }
    }
}

impl FileLayout {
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

    pub fn add_region(
        &mut self,
        region: FileRegion,
    ) -> Result<(), FileLayoutError> {
        if region.name.trim().is_empty() {
            return Err(FileLayoutError::EmptyName);
        }

        let end = region.start
            .checked_add(region.size)
            .ok_or(FileLayoutError::AddressOverflow)?;

        if end > self.file_size {
            return Err(FileLayoutError::RegionOutOfBounds);
        }

        self.regions.push(region);
        Ok(())
    }

    pub fn gaps(&self) -> Vec<LayoutGap> {
        let mut intervals: Vec<(u64, u64)> = self.regions
            .iter()
            .filter(|region| region.size > 0)
            .map(|region| (region.start, region.end()))
            .collect();

        intervals.sort_unstable();

        let mut gaps = Vec::new();
        let mut cursor = 0u64;

        for (start, end) in intervals {
            if start > cursor {
                gaps.push(LayoutGap {
                    start: cursor,
                    end: start,
                });
            }

            cursor = cursor.max(end);
        }

        if cursor < self.file_size {
            gaps.push(LayoutGap {
                start: cursor,
                end: self.file_size,
            });
        }

        gaps
    }

    pub fn overlapping_pairs(&self) -> Vec<(usize, usize)> {
        let mut result = Vec::new();

        for left in 0..self.regions.len() {
            for right in (left + 1)..self.regions.len() {
                if self.regions[left].overlaps(&self.regions[right]) {
                    result.push((left, right));
                }
            }
        }

        result
    }

    pub fn statistics(&self) -> LayoutStatistics {
        let mut intervals: Vec<(u64, u64)> = self.regions
            .iter()
            .filter(|region| region.size > 0)
            .map(|region| (region.start, region.end()))
            .collect();

        intervals.sort_unstable();

        let mut classified_bytes = 0u64;
        let mut current: Option<(u64, u64)> = None;

        for (start, end) in intervals {
            match current {
                None => current = Some((start, end)),
                Some((current_start, current_end)) if start <= current_end => {
                    current = Some((current_start, current_end.max(end)));
                }
                Some((current_start, current_end)) => {
                    classified_bytes += current_end - current_start;
                    current = Some((start, end));
                }
            }
        }

        if let Some((start, end)) = current {
            classified_bytes += end - start;
        }

        let unclassified_bytes = self.file_size - classified_bytes;

        LayoutStatistics {
            file_size: self.file_size,
            classified_bytes,
            unclassified_bytes,
            coverage_ratio: if self.file_size == 0 {
                0.0
            } else {
                classified_bytes as f64 / self.file_size as f64
            },
            region_count: self.regions.len(),
            gap_count: self.gaps().len(),
            overlapping_pair_count: self.overlapping_pairs().len(),
        }
    }

    pub fn regions_by_kind(&self, kind: FileRegionKind) -> Vec<&FileRegion> {
        self.regions
            .iter()
            .filter(|region| region.kind == kind)
            .collect()
    }

    pub fn sort_regions(&mut self) {
        self.regions.sort_by_key(|region| {
            (region.start, region.end())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(name: &str, start: u64, size: u64) -> FileRegion {
        FileRegion::new(
            name,
            FileRegionKind::Data,
            start,
            size,
        )
        .unwrap()
    }

    #[test]
    fn detects_gaps_between_regions() {
        let mut layout = FileLayout::new(100);

        layout.add_region(region("header", 0, 10)).unwrap();
        layout.add_region(region("code", 20, 30)).unwrap();
        layout.add_region(region("data", 70, 10)).unwrap();

        assert_eq!(
            layout.gaps(),
            vec![
                LayoutGap { start: 10, end: 20 },
                LayoutGap { start: 50, end: 70 },
                LayoutGap { start: 80, end: 100 },
            ]
        );
    }

    #[test]
    fn merges_overlapping_regions_for_gap_detection() {
        let mut layout = FileLayout::new(50);

        layout.add_region(region("a", 0, 20)).unwrap();
        layout.add_region(region("b", 10, 20)).unwrap();

        assert_eq!(
            layout.gaps(),
            vec![LayoutGap { start: 30, end: 50 }]
        );
    }

    #[test]
    fn calculates_unique_classified_bytes() {
        let mut layout = FileLayout::new(100);

        layout.add_region(region("a", 0, 30)).unwrap();
        layout.add_region(region("b", 20, 30)).unwrap();

        let stats = layout.statistics();

        assert_eq!(stats.classified_bytes, 50);
        assert_eq!(stats.unclassified_bytes, 50);
        assert_eq!(stats.region_count, 2);
    }

    #[test]
    fn calculates_full_coverage() {
        let mut layout = FileLayout::new(100);

        layout.add_region(region("all", 0, 100)).unwrap();

        let stats = layout.statistics();

        assert_eq!(stats.coverage_ratio, 1.0);
        assert_eq!(stats.unclassified_bytes, 0);
        assert_eq!(stats.gap_count, 0);
    }

    #[test]
    fn handles_empty_file() {
        let layout = FileLayout::new(0);
        let stats = layout.statistics();

        assert_eq!(stats.file_size, 0);
        assert_eq!(stats.coverage_ratio, 0.0);
        assert_eq!(stats.classified_bytes, 0);
        assert!(layout.gaps().is_empty());
    }

    #[test]
    fn rejects_out_of_bounds_region() {
        let mut layout = FileLayout::new(20);

        assert_eq!(
            layout.add_region(region("outside", 15, 10)),
            Err(FileLayoutError::RegionOutOfBounds)
        );
    }

    #[test]
    fn identifies_overlapping_pairs() {
        let mut layout = FileLayout::new(100);

        layout.add_region(region("a", 0, 20)).unwrap();
        layout.add_region(region("b", 10, 20)).unwrap();
        layout.add_region(region("c", 50, 10)).unwrap();

        assert_eq!(layout.overlapping_pairs(), vec![(0, 1)]);
    }

    #[test]
    fn filters_regions_by_kind() {
        let mut layout = FileLayout::new(100);

        layout.add_region(
            FileRegion::new("code", FileRegionKind::Code, 0, 20).unwrap()
        ).unwrap();

        layout.add_region(
            FileRegion::new("data", FileRegionKind::Data, 20, 20).unwrap()
        ).unwrap();

        assert_eq!(
            layout.regions_by_kind(FileRegionKind::Code).len(),
            1
        );
    }

    #[test]
    fn sorts_regions_by_offset() {
        let mut layout = FileLayout::new(100);

        layout.add_region(region("late", 50, 10)).unwrap();
        layout.add_region(region("early", 0, 10)).unwrap();

        layout.sort_regions();

        assert_eq!(layout.regions()[0].name, "early");
        assert_eq!(layout.regions()[1].name, "late");
    }

    #[test]
    fn reports_no_gaps_when_regions_cover_file() {
        let mut layout = FileLayout::new(10);

        layout.add_region(region("first", 0, 5)).unwrap();
        layout.add_region(region("second", 5, 5)).unwrap();

        assert!(layout.gaps().is_empty());
    }
}
