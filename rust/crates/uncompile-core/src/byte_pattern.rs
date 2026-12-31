//! Binary signature patterns and byte scanning.

use serde::{Deserialize, Serialize};

/// One byte in a signature pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternByte {
    pub value: u8,
    pub mask: u8,
}

impl PatternByte {
    pub const fn exact(value: u8) -> Self {
        Self {
            value,
            mask: 0xff,
        }
    }

    pub const fn wildcard() -> Self {
        Self {
            value: 0,
            mask: 0,
        }
    }

    pub const fn masked(value: u8, mask: u8) -> Self {
        Self {
            value,
            mask,
        }
    }

    pub fn matches(&self, candidate: u8) -> bool {
        (candidate & self.mask) == (self.value & self.mask)
    }

    pub fn is_wildcard(&self) -> bool {
        self.mask == 0
    }
}

/// A binary signature pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePattern {
    name: String,
    bytes: Vec<PatternByte>,
}

impl BytePattern {
    pub fn new(
        name: impl Into<String>,
        bytes: Vec<PatternByte>,
    ) -> Result<Self, PatternError> {
        if bytes.is_empty() {
            return Err(PatternError::EmptyPattern);
        }

        Ok(Self {
            name: name.into(),
            bytes,
        })
    }

    /// Parses hexadecimal signatures.
    ///
    /// Supported tokens:
    /// - `48`: exact byte
    /// - `??`: wildcard byte
    /// - `A?`: high nibble match
    /// - `?F`: low nibble match
    pub fn from_hex(
        name: impl Into<String>,
        signature: &str,
    ) -> Result<Self, PatternError> {
        let mut bytes = Vec::new();

        for token in signature.split_whitespace() {
            if token.len() != 2 {
                return Err(PatternError::InvalidToken(token.to_owned()));
            }

            let chars: Vec<char> = token.chars().collect();

            let high = parse_nibble(chars[0]);
            let low = parse_nibble(chars[1]);

            match (high, low) {
                (None, None) => bytes.push(PatternByte::wildcard()),

                (Some(high), Some(low)) => {
                    bytes.push(PatternByte::exact((high << 4) | low));
                }

                (Some(high), None) => {
                    bytes.push(PatternByte::masked(high << 4, 0xf0));
                }

                (None, Some(low)) => {
                    bytes.push(PatternByte::masked(low, 0x0f));
                }
            }
        }

        Self::new(name, bytes)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn bytes(&self) -> &[PatternByte] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Checks whether the pattern matches at a specific offset.
    pub fn matches_at(
        &self,
        data: &[u8],
        offset: usize,
    ) -> bool {
        let Some(end) = offset.checked_add(self.bytes.len()) else {
            return false;
        };

        if end > data.len() {
            return false;
        }

        self.bytes
            .iter()
            .zip(&data[offset..end])
            .all(|(pattern, candidate)| pattern.matches(*candidate))
    }

    /// Finds the first matching offset.
    pub fn find(&self, data: &[u8]) -> Option<usize> {
        if self.bytes.len() > data.len() {
            return None;
        }

        (0..=data.len() - self.bytes.len())
            .find(|offset| self.matches_at(data, *offset))
    }

    /// Finds all matching offsets.
    pub fn find_all(&self, data: &[u8]) -> Vec<usize> {
        if self.bytes.len() > data.len() {
            return Vec::new();
        }

        (0..=data.len() - self.bytes.len())
            .filter(|offset| self.matches_at(data, *offset))
            .collect()
    }

    /// Finds matching offsets with a maximum result count.
    pub fn find_limited(
        &self,
        data: &[u8],
        maximum_matches: usize,
    ) -> Vec<usize> {
        if maximum_matches == 0 || self.bytes.len() > data.len() {
            return Vec::new();
        }

        (0..=data.len() - self.bytes.len())
            .filter(|offset| self.matches_at(data, *offset))
            .take(maximum_matches)
            .collect()
    }
}

fn parse_nibble(value: char) -> Option<u8> {
    value.to_digit(16).map(|digit| digit as u8)
}

/// Pattern parsing errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("binary pattern cannot be empty")]
    EmptyPattern,

    #[error("invalid hexadecimal pattern token: {0}")]
    InvalidToken(String),
}

/// A named collection of binary signatures.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatternDatabase {
    patterns: Vec<BytePattern>,
}

impl PatternDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        pattern: BytePattern,
    ) {
        self.patterns.push(pattern);
    }

    pub fn patterns(&self) -> &[BytePattern] {
        &self.patterns
    }

    pub fn find_by_name(&self, name: &str) -> Option<&BytePattern> {
        self.patterns
            .iter()
            .find(|pattern| pattern.name() == name)
    }

    pub fn scan(
        &self,
        data: &[u8],
    ) -> Vec<PatternMatch> {
        self.patterns
            .iter()
            .flat_map(|pattern| {
                pattern.find_all(data)
                    .into_iter()
                    .map(move |offset| PatternMatch {
                        pattern_name: pattern.name().to_owned(),
                        offset,
                        length: pattern.len(),
                    })
            })
            .collect()
    }
}

/// A successful signature match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternMatch {
    pub pattern_name: String,
    pub offset: usize,
    pub length: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_exact_pattern() {
        let pattern = BytePattern::from_hex(
            "function",
            "48 89 E5",
        ).unwrap();

        assert_eq!(pattern.len(), 3);
        assert!(pattern.matches_at(&[0x48, 0x89, 0xe5], 0));
    }

    #[test]
    fn supports_wildcard_bytes() {
        let pattern = BytePattern::from_hex(
            "wildcard",
            "48 ?? E5",
        ).unwrap();

        assert!(pattern.matches_at(&[0x48, 0xaa, 0xe5], 0));
        assert!(!pattern.matches_at(&[0x49, 0xaa, 0xe5], 0));
    }

    #[test]
    fn supports_high_nibble_wildcard() {
        let pattern = BytePattern::from_hex(
            "high",
            "A?",
        ).unwrap();

        assert!(pattern.matches_at(&[0xa1], 0));
        assert!(pattern.matches_at(&[0xaf], 0));
        assert!(!pattern.matches_at(&[0xb1], 0));
    }

    #[test]
    fn supports_low_nibble_wildcard() {
        let pattern = BytePattern::from_hex(
            "low",
            "?F",
        ).unwrap();

        assert!(pattern.matches_at(&[0x1f], 0));
        assert!(pattern.matches_at(&[0xaf], 0));
        assert!(!pattern.matches_at(&[0xa0], 0));
    }

    #[test]
    fn finds_first_match() {
        let pattern = BytePattern::from_hex(
            "signature",
            "DE AD BE EF",
        ).unwrap();

        let data = [0, 1, 0xde, 0xad, 0xbe, 0xef, 2];

        assert_eq!(pattern.find(&data), Some(2));
    }

    #[test]
    fn finds_all_matches() {
        let pattern = BytePattern::from_hex(
            "signature",
            "AA BB",
        ).unwrap();

        let data = [0xaa, 0xbb, 0, 0xaa, 0xbb];

        assert_eq!(pattern.find_all(&data), vec![0, 3]);
    }

    #[test]
    fn supports_overlapping_matches() {
        let pattern = BytePattern::from_hex(
            "overlap",
            "AA AA",
        ).unwrap();

        let data = [0xaa, 0xaa, 0xaa];

        assert_eq!(pattern.find_all(&data), vec![0, 1]);
    }

    #[test]
    fn handles_pattern_larger_than_data() {
        let pattern = BytePattern::from_hex(
            "large",
            "AA BB CC",
        ).unwrap();

        assert_eq!(pattern.find(&[0xaa]), None);
        assert!(pattern.find_all(&[0xaa]).is_empty());
    }

    #[test]
    fn handles_out_of_bounds_offset() {
        let pattern = BytePattern::from_hex(
            "test",
            "AA BB",
        ).unwrap();

        assert!(!pattern.matches_at(&[0xaa, 0xbb], 1));
    }

    #[test]
    fn rejects_empty_pattern() {
        assert_eq!(
            BytePattern::from_hex("empty", "").unwrap_err(),
            PatternError::EmptyPattern
        );
    }

    #[test]
    fn rejects_invalid_token() {
        assert_eq!(
            BytePattern::from_hex("invalid", "GG").unwrap_err(),
            PatternError::InvalidToken("GG".to_owned())
        );
    }

    #[test]
    fn limits_match_count() {
        let pattern = BytePattern::from_hex(
            "limited",
            "AA",
        ).unwrap();

        let data = [0xaa, 0xaa, 0xaa];

        assert_eq!(pattern.find_limited(&data, 2), vec![0, 1]);
        assert!(pattern.find_limited(&data, 0).is_empty());
    }

    #[test]
    fn scans_pattern_database() {
        let mut database = PatternDatabase::new();

        database.add(
            BytePattern::from_hex("first", "AA BB").unwrap()
        );

        database.add(
            BytePattern::from_hex("second", "CC DD").unwrap()
        );

        let matches = database.scan(&[
            0xaa, 0xbb, 0, 0xcc, 0xdd,
        ]);

        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].pattern_name, "first");
        assert_eq!(matches[1].pattern_name, "second");
    }

    #[test]
    fn finds_pattern_by_name() {
        let mut database = PatternDatabase::new();

        database.add(
            BytePattern::from_hex("entry", "55 48").unwrap()
        );

        assert!(database.find_by_name("entry").is_some());
        assert!(database.find_by_name("missing").is_none());
    }

    #[test]
    fn exact_pattern_byte_matches() {
        let byte = PatternByte::exact(0x90);

        assert!(byte.matches(0x90));
        assert!(!byte.matches(0x91));
        assert!(!byte.is_wildcard());
    }
}
