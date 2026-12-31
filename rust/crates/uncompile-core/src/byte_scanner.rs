use crate::byte_pattern::{BytePattern, PatternDatabase};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    pub start_offset: usize,
    pub end_offset: Option<usize>,
    pub max_matches: usize,
    pub step: usize,
    pub overlapping: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            start_offset: 0,
            end_offset: None,
            max_matches: 10_000,
            step: 1,
            overlapping: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanHit {
    pub offset: usize,
    pub length: usize,
    pub matched_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseScanHit {
    pub pattern_name: String,
    pub hit: ScanHit,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScanError {
    #[error("scan start offset exceeds scan end offset")]
    InvalidRange,

    #[error("scan end offset exceeds input length")]
    RangeOutOfBounds,

    #[error("scan step must be greater than zero")]
    ZeroStep,
}

#[derive(Debug, Clone)]
pub struct ByteScanner {
    config: ScanConfig,
}

impl ByteScanner {
    pub fn new(config: ScanConfig) -> Result<Self, ScanError> {
        if config.step == 0 {
            return Err(ScanError::ZeroStep);
        }

        Ok(Self { config })
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    pub fn scan(
        &self,
        data: &[u8],
        pattern: &BytePattern,
    ) -> Result<Vec<ScanHit>, ScanError> {
        let start = self.config.start_offset;
        let end = self.config.end_offset.unwrap_or(data.len());

        if start > end {
            return Err(ScanError::InvalidRange);
        }

        if end > data.len() {
            return Err(ScanError::RangeOutOfBounds);
        }

        let pattern_len = pattern.len();

        if pattern_len == 0 || pattern_len > end.saturating_sub(start) {
            return Ok(Vec::new());
        }

        let mut hits = Vec::new();
        let mut offset = start;

        while offset
            .checked_add(pattern_len)
            .is_some_and(|match_end| match_end <= end)
        {
            let candidate = &data[offset..offset + pattern_len];

            if pattern.matches(candidate) {
                hits.push(ScanHit {
                    offset,
                    length: pattern_len,
                    matched_bytes: candidate.to_vec(),
                });

                if hits.len() >= self.config.max_matches {
                    break;
                }

                if !self.config.overlapping {
                    offset = offset.saturating_add(pattern_len);
                    continue;
                }
            }

            offset = offset.saturating_add(self.config.step);
        }

        Ok(hits)
    }

    pub fn scan_database(
        &self,
        data: &[u8],
        database: &PatternDatabase,
    ) -> Result<Vec<DatabaseScanHit>, ScanError> {
        let mut results = Vec::new();

        for pattern in database.patterns() {
            let hits = self.scan(data, &pattern.pattern)?;

            for hit in hits {
                results.push(DatabaseScanHit {
                    pattern_name: pattern.name.clone(),
                    hit,
                });

                if results.len() >= self.config.max_matches {
                    return Ok(results);
                }
            }
        }

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte_pattern::BytePattern;

    fn pattern(value: &str) -> BytePattern {
        BytePattern::parse(value).expect("valid test pattern")
    }

    #[test]
    fn finds_exact_matches() {
        let scanner = ByteScanner::new(ScanConfig::default()).unwrap();
        let data = [0x10, 0xAA, 0xBB, 0x20, 0xAA, 0xBB];

        let hits = scanner.scan(&data, &pattern("AA BB")).unwrap();

        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].offset, 1);
        assert_eq!(hits[1].offset, 4);
    }

    #[test]
    fn supports_wildcard_patterns() {
        let scanner = ByteScanner::new(ScanConfig::default()).unwrap();
        let data = [0xAA, 0x11, 0xBB, 0xAA, 0x22, 0xBB];

        let hits = scanner.scan(&data, &pattern("AA ?? BB")).unwrap();

        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn respects_scan_range() {
        let scanner = ByteScanner::new(ScanConfig {
            start_offset: 2,
            end_offset: Some(6),
            ..ScanConfig::default()
        })
        .unwrap();

        let data = [0xAA, 0xAA, 0xBB, 0xAA, 0xBB, 0xAA];

        let hits = scanner.scan(&data, &pattern("AA BB")).unwrap();

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 2);
    }

    #[test]
    fn respects_match_limit() {
        let scanner = ByteScanner::new(ScanConfig {
            max_matches: 2,
            ..ScanConfig::default()
        })
        .unwrap();

        let data = [0xAA, 0xAA, 0xAA, 0xAA];

        let hits = scanner.scan(&data, &pattern("AA")).unwrap();

        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn supports_non_overlapping_matches() {
        let scanner = ByteScanner::new(ScanConfig {
            overlapping: false,
            ..ScanConfig::default()
        })
        .unwrap();

        let data = [0xAA, 0xAA, 0xAA];

        let hits = scanner.scan(&data, &pattern("AA AA")).unwrap();

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 0);
    }

    #[test]
    fn rejects_zero_step() {
        let config = ScanConfig {
            step: 0,
            ..ScanConfig::default()
        };

        assert_eq!(
            ByteScanner::new(config).unwrap_err(),
            ScanError::ZeroStep
        );
    }

    #[test]
    fn rejects_invalid_range() {
        let scanner = ByteScanner::new(ScanConfig {
            start_offset: 5,
            end_offset: Some(2),
            ..ScanConfig::default()
        })
        .unwrap();

        assert_eq!(
            scanner.scan(&[0; 8], &pattern("AA")).unwrap_err(),
            ScanError::InvalidRange
        );
    }

    #[test]
    fn rejects_range_out_of_bounds() {
        let scanner = ByteScanner::new(ScanConfig {
            end_offset: Some(20),
            ..ScanConfig::default()
        })
        .unwrap();

        assert_eq!(
            scanner.scan(&[0; 8], &pattern("AA")).unwrap_err(),
            ScanError::RangeOutOfBounds
        );
    }

    #[test]
    fn returns_empty_when_pattern_is_not_found() {
        let scanner = ByteScanner::new(ScanConfig::default()).unwrap();

        let hits = scanner.scan(&[0x10, 0x20], &pattern("AA")).unwrap();

        assert!(hits.is_empty());
    }
}
