use crate::byte_statistics::{analyze_byte_statistics, ByteStatistics};
use crate::entropy::{calculate_entropy, EntropyResult};
use crate::file_region::FileRegionKind;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegionClassification {
    Empty,
    LikelyCode,
    LikelyText,
    LikelyStructuredData,
    LikelyCompressedOrEncrypted,
    LikelyZeroPadding,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassificationEvidence {
    pub reason: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegionClassificationResult {
    pub classification: RegionClassification,
    pub confidence: f64,
    pub entropy: EntropyResult,
    pub statistics: ByteStatistics,
    pub evidence: Vec<ClassificationEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RegionClassifierConfig {
    pub high_entropy_threshold: f64,
    pub low_entropy_threshold: f64,
    pub printable_ratio_threshold: f64,
    pub zero_ratio_threshold: f64,
}

impl Default for RegionClassifierConfig {
    fn default() -> Self {
        Self {
            high_entropy_threshold: 7.2,
            low_entropy_threshold: 1.0,
            printable_ratio_threshold: 0.75,
            zero_ratio_threshold: 0.90,
        }
    }
}

pub struct RegionClassifier {
    config: RegionClassifierConfig,
}

impl RegionClassifier {
    pub fn new(config: RegionClassifierConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> RegionClassifierConfig {
        self.config
    }

    pub fn classify(&self, data: &[u8]) -> RegionClassificationResult {
        let entropy = calculate_entropy(data);
        let statistics = analyze_byte_statistics(data);
        let mut evidence = Vec::new();

        let classification = if data.is_empty() {
            RegionClassification::Empty
        } else if statistics.zero_ratio >= self.config.zero_ratio_threshold {
            evidence.push(ClassificationEvidence {
                reason: "Very high proportion of zero bytes".to_string(),
                confidence: statistics.zero_ratio,
            });

            RegionClassification::LikelyZeroPadding
        } else if statistics.printable_ratio
            >= self.config.printable_ratio_threshold
        {
            evidence.push(ClassificationEvidence {
                reason: "High proportion of printable ASCII bytes".to_string(),
                confidence: statistics.printable_ratio,
            });

            RegionClassification::LikelyText
        } else if entropy.entropy >= self.config.high_entropy_threshold {
            evidence.push(ClassificationEvidence {
                reason: "High byte-distribution entropy".to_string(),
                confidence: (entropy.entropy / 8.0).clamp(0.0, 1.0),
            });

            RegionClassification::LikelyCompressedOrEncrypted
        } else if entropy.entropy <= self.config.low_entropy_threshold {
            evidence.push(ClassificationEvidence {
                reason: "Low byte-distribution entropy".to_string(),
                confidence: 1.0 - (entropy.entropy / 8.0),
            });

            RegionClassification::LikelyStructuredData
        } else {
            evidence.push(ClassificationEvidence {
                reason: "No dominant heuristic classification".to_string(),
                confidence: 0.0,
            });

            RegionClassification::Unknown
        };

        let confidence = evidence
            .first()
            .map(|item| item.confidence)
            .unwrap_or(0.0);

        RegionClassificationResult {
            classification,
            confidence: confidence.clamp(0.0, 1.0),
            entropy,
            statistics,
            evidence,
        }
    }
}

impl Default for RegionClassifier {
    fn default() -> Self {
        Self::new(RegionClassifierConfig::default())
    }
}

pub fn suggested_region_kind(
    classification: RegionClassification,
) -> FileRegionKind {
    match classification {
        RegionClassification::LikelyCode => FileRegionKind::Code,
        RegionClassification::LikelyText => FileRegionKind::Strings,
        RegionClassification::LikelyStructuredData => FileRegionKind::Data,
        RegionClassification::LikelyCompressedOrEncrypted => {
            FileRegionKind::Resources
        }
        RegionClassification::LikelyZeroPadding => FileRegionKind::Padding,
        RegionClassification::Empty | RegionClassification::Unknown => {
            FileRegionKind::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_empty_data() {
        let result = RegionClassifier::default().classify(&[]);

        assert_eq!(result.classification, RegionClassification::Empty);
        assert_eq!(result.confidence, 0.0);
    }

    #[test]
    fn classifies_zero_padding() {
        let result = RegionClassifier::default().classify(&[0; 512]);

        assert_eq!(
            result.classification,
            RegionClassification::LikelyZeroPadding
        );
    }

    #[test]
    fn classifies_printable_text() {
        let data = b"This is a printable text section with readable words.";

        let result = RegionClassifier::default().classify(data);

        assert_eq!(
            result.classification,
            RegionClassification::LikelyText
        );
    }

    #[test]
    fn classifies_high_entropy_data() {
        let data: Vec<u8> = (0..=255).collect();

        let result = RegionClassifier::default().classify(&data);

        assert_eq!(
            result.classification,
            RegionClassification::LikelyCompressedOrEncrypted
        );
    }

    #[test]
    fn classifies_low_entropy_structured_data() {
        let result = RegionClassifier::default().classify(&[0x11, 0x22, 0x11, 0x22]);

        assert_eq!(
            result.classification,
            RegionClassification::LikelyStructuredData
        );
    }

    #[test]
    fn returns_statistics_and_entropy() {
        let result = RegionClassifier::default().classify(b"binary data");

        assert_eq!(result.statistics.total_bytes, 11);
        assert!(result.entropy.entropy > 0.0);
    }

    #[test]
    fn confidence_is_bounded() {
        let data: Vec<u8> = (0..=255).collect();

        let result = RegionClassifier::default().classify(&data);

        assert!((0.0..=1.0).contains(&result.confidence));
    }

    #[test]
    fn maps_text_to_string_region() {
        assert_eq!(
            suggested_region_kind(RegionClassification::LikelyText),
            FileRegionKind::Strings
        );
    }

    #[test]
    fn maps_padding_to_padding_region() {
        assert_eq!(
            suggested_region_kind(RegionClassification::LikelyZeroPadding),
            FileRegionKind::Padding
        );
    }

    #[test]
    fn maps_unknown_to_unknown_region() {
        assert_eq!(
            suggested_region_kind(RegionClassification::Unknown),
            FileRegionKind::Unknown
        );
    }
}
