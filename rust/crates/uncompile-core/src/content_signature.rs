use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureByte {
    pub value: u8,
    pub mask: u8,
}

impl SignatureByte {
    pub fn exact(value: u8) -> Self {
        Self { value, mask: 0xff }
    }

    pub fn wildcard() -> Self {
        Self { value: 0, mask: 0 }
    }

    pub fn matches(&self, candidate: u8) -> bool {
        (candidate & self.mask) == (self.value & self.mask)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSignature {
    pub id: String,
    pub description: String,
    pub category: String,
    pub pattern: Vec<SignatureByte>,
    pub minimum_offset: u64,
    pub maximum_offset: Option<u64>,
}

impl ContentSignature {
    pub fn new(
        id: impl Into<String>,
        description: impl Into<String>,
        category: impl Into<String>,
        pattern: Vec<SignatureByte>,
    ) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            category: category.into(),
            pattern,
            minimum_offset: 0,
            maximum_offset: None,
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.id.trim().is_empty()
            && !self.description.trim().is_empty()
            && !self.pattern.is_empty()
            && self.maximum_offset
                .is_none_or(|maximum| maximum >= self.minimum_offset)
    }

    pub fn matches_at(&self, data: &[u8], offset: usize) -> bool {
        if !self.is_valid() {
            return false;
        }

        let Ok(offset_u64) = u64::try_from(offset) else {
            return false;
        };

        if offset_u64 < self.minimum_offset {
            return false;
        }

        if self
            .maximum_offset
            .is_some_and(|maximum| offset_u64 > maximum)
        {
            return false;
        }

        let Some(end) = offset.checked_add(self.pattern.len()) else {
            return false;
        };

        if end > data.len() {
            return false;
        }

        self.pattern
            .iter()
            .zip(&data[offset..end])
            .all(|(expected, actual)| expected.matches(*actual))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureMatch {
    pub signature_id: String,
    pub description: String,
    pub category: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureDatabase {
    signatures: Vec<ContentSignature>,
}

impl SignatureDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        signature: ContentSignature,
    ) -> Result<(), SignatureDatabaseError> {
        if !signature.is_valid() {
            return Err(SignatureDatabaseError::InvalidSignature);
        }

        if self.signatures.iter().any(|item| item.id == signature.id) {
            return Err(SignatureDatabaseError::DuplicateId);
        }

        self.signatures.push(signature);
        Ok(())
    }

    pub fn signatures(&self) -> &[ContentSignature] {
        &self.signatures
    }

    pub fn scan(
        &self,
        data: &[u8],
        maximum_matches: usize,
    ) -> Vec<SignatureMatch> {
        let mut matches = Vec::new();

        for signature in &self.signatures {
            if signature.pattern.len() > data.len() {
                continue;
            }

            let last_offset = data.len() - signature.pattern.len();

            for offset in 0..=last_offset {
                if signature.matches_at(data, offset) {
                    if let Ok(offset) = u64::try_from(offset) {
                        matches.push(SignatureMatch {
                            signature_id: signature.id.clone(),
                            description: signature.description.clone(),
                            category: signature.category.clone(),
                            offset,
                        });
                    }

                    if matches.len() >= maximum_matches {
                        return matches;
                    }
                }
            }
        }

        matches
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureDatabaseError {
    InvalidSignature,
    DuplicateId,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature() -> ContentSignature {
        ContentSignature::new(
            "test-magic",
            "Test magic bytes",
            "format",
            vec![
                SignatureByte::exact(0x4d),
                SignatureByte::exact(0x5a),
                SignatureByte::wildcard(),
                SignatureByte::exact(0x00),
            ],
        )
    }

    #[test]
    fn matches_masked_pattern() {
        let signature = signature();

        assert!(signature.matches_at(&[0x4d, 0x5a, 0xff, 0x00], 0));
        assert!(!signature.matches_at(&[0x4d, 0x5a, 0xff, 0x01], 0));
    }

    #[test]
    fn rejects_out_of_bounds_match() {
        assert!(!signature().matches_at(&[0x4d, 0x5a], 0));
    }

    #[test]
    fn honors_offset_constraints() {
        let mut signature = signature();
        signature.minimum_offset = 4;
        signature.maximum_offset = Some(8);

        assert!(!signature.matches_at(
            &[0x4d, 0x5a, 0xff, 0x00],
            0
        ));
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut database = SignatureDatabase::new();

        database.add(signature()).unwrap();

        assert_eq!(
            database.add(signature()),
            Err(SignatureDatabaseError::DuplicateId)
        );
    }

    #[test]
    fn scans_binary_data() {
        let mut database = SignatureDatabase::new();
        database.add(signature()).unwrap();

        let data = [0x11, 0x4d, 0x5a, 0xaa, 0x00, 0x22];
        let matches = database.scan(&data, 10);

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].offset, 1);
        assert_eq!(matches[0].signature_id, "test-magic");
    }

    #[test]
    fn respects_match_limit() {
        let mut database = SignatureDatabase::new();
        database.add(ContentSignature::new(
            "zero",
            "Zero byte",
            "test",
            vec![SignatureByte::exact(0)],
        )).unwrap();

        let matches = database.scan(&[0, 0, 0, 0], 2);

        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn rejects_empty_patterns() {
        let invalid = ContentSignature::new(
            "empty",
            "Empty",
            "test",
            Vec::new(),
        );

        assert!(!invalid.is_valid());
    }
}
