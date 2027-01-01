use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityMetadata {
    pub input_fingerprint: String,
    pub configuration_fingerprint: String,
    pub analyzer_name: String,
    pub analyzer_version: String,
    pub deterministic: bool,
    pub seed: Option<u64>,
    pub environment_fingerprint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityDifference {
    pub field: String,
    pub expected: String,
    pub actual: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityComparison {
    pub reproducible: bool,
    pub differences: Vec<ReproducibilityDifference>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReproducibilityError {
    #[error("{0} cannot be empty")]
    EmptyField(&'static str),

    #[error("fingerprint must contain valid hexadecimal characters")]
    InvalidFingerprint,

    #[error("comparison field cannot be empty")]
    EmptyComparisonField,
}

impl ReproducibilityMetadata {
    pub fn validate(&self) -> Result<(), ReproducibilityError> {
        if self.input_fingerprint.trim().is_empty() {
            return Err(ReproducibilityError::EmptyField("input fingerprint"));
        }

        if self.configuration_fingerprint.trim().is_empty() {
            return Err(ReproducibilityError::EmptyField(
                "configuration fingerprint",
            ));
        }

        if self.analyzer_name.trim().is_empty() {
            return Err(ReproducibilityError::EmptyField("analyzer name"));
        }

        if self.analyzer_version.trim().is_empty() {
            return Err(ReproducibilityError::EmptyField("analyzer version"));
        }

        validate_fingerprint(&self.input_fingerprint)?;
        validate_fingerprint(&self.configuration_fingerprint)?;

        if let Some(fingerprint) = &self.environment_fingerprint {
            validate_fingerprint(fingerprint)?;
        }

        Ok(())
    }

    pub fn compare(
        &self,
        other: &Self,
    ) -> ReproducibilityComparison {
        let mut differences = Vec::new();

        compare_field(
            &mut differences,
            "input_fingerprint",
            &self.input_fingerprint,
            &other.input_fingerprint,
        );

        compare_field(
            &mut differences,
            "configuration_fingerprint",
            &self.configuration_fingerprint,
            &other.configuration_fingerprint,
        );

        compare_field(
            &mut differences,
            "analyzer_name",
            &self.analyzer_name,
            &other.analyzer_name,
        );

        compare_field(
            &mut differences,
            "analyzer_version",
            &self.analyzer_version,
            &other.analyzer_version,
        );

        compare_field(
            &mut differences,
            "deterministic",
            &self.deterministic.to_string(),
            &other.deterministic.to_string(),
        );

        compare_optional_field(
            &mut differences,
            "seed",
            self.seed,
            other.seed,
        );

        compare_field(
            &mut differences,
            "environment_fingerprint",
            &format!("{:?}", self.environment_fingerprint),
            &format!("{:?}", other.environment_fingerprint),
        );

        ReproducibilityComparison {
            reproducible: differences.is_empty(),
            differences,
        }
    }
}

impl ReproducibilityComparison {
    pub fn difference_count(&self) -> usize {
        self.differences.len()
    }

    pub fn validate(&self) -> Result<(), ReproducibilityError> {
        for difference in &self.differences {
            if difference.field.trim().is_empty() {
                return Err(ReproducibilityError::EmptyComparisonField);
            }
        }

        if self.reproducible != self.differences.is_empty() {
            return Err(ReproducibilityError::EmptyComparisonField);
        }

        Ok(())
    }

    pub fn grouped_by_field(
        &self,
    ) -> BTreeMap<String, Vec<ReproducibilityDifference>> {
        let mut grouped = BTreeMap::new();

        for difference in &self.differences {
            grouped
                .entry(difference.field.clone())
                .or_insert_with(Vec::new)
                .push(difference.clone());
        }

        grouped
    }
}

fn validate_fingerprint(
    fingerprint: &str,
) -> Result<(), ReproducibilityError> {
    if fingerprint.is_empty()
        || fingerprint.len() % 2 != 0
        || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ReproducibilityError::InvalidFingerprint);
    }

    Ok(())
}

fn compare_field(
    differences: &mut Vec<ReproducibilityDifference>,
    field: &str,
    expected: &str,
    actual: &str,
) {
    if expected != actual {
        differences.push(ReproducibilityDifference {
            field: field.to_string(),
            expected: expected.to_string(),
            actual: actual.to_string(),
        });
    }
}

fn compare_optional_field<T: ToString + PartialEq>(
    differences: &mut Vec<ReproducibilityDifference>,
    field: &str,
    expected: Option<T>,
    actual: Option<T>,
) {
    if expected != actual {
        differences.push(ReproducibilityDifference {
            field: field.to_string(),
            expected: expected.map(|value| value.to_string())
                .unwrap_or_else(|| "None".to_string()),
            actual: actual.map(|value| value.to_string())
                .unwrap_or_else(|| "None".to_string()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> ReproducibilityMetadata {
        ReproducibilityMetadata {
            input_fingerprint: "aabbccdd".to_string(),
            configuration_fingerprint: "11223344".to_string(),
            analyzer_name: "uncompile".to_string(),
            analyzer_version: "0.1.0".to_string(),
            deterministic: true,
            seed: Some(42),
            environment_fingerprint: Some("deadbeef".to_string()),
        }
    }

    #[test]
    fn validates_metadata() {
        assert!(metadata().validate().is_ok());
    }

    #[test]
    fn detects_identical_runs() {
        let first = metadata();
        let second = metadata();

        let comparison = first.compare(&second);

        assert!(comparison.reproducible);
        assert_eq!(comparison.difference_count(), 0);
        assert!(comparison.validate().is_ok());
    }

    #[test]
    fn detects_version_difference() {
        let first = metadata();
        let mut second = metadata();
        second.analyzer_version = "0.2.0".to_string();

        let comparison = first.compare(&second);

        assert!(!comparison.reproducible);
        assert_eq!(comparison.difference_count(), 1);
        assert_eq!(
            comparison.differences[0].field,
            "analyzer_version"
        );
    }

    #[test]
    fn rejects_invalid_fingerprint() {
        let mut value = metadata();
        value.input_fingerprint = "not-hex".to_string();

        assert_eq!(
            value.validate(),
            Err(ReproducibilityError::InvalidFingerprint)
        );
    }

    #[test]
    fn groups_differences_by_field() {
        let comparison = ReproducibilityComparison {
            reproducible: false,
            differences: vec![
                ReproducibilityDifference {
                    field: "version".to_string(),
                    expected: "1".to_string(),
                    actual: "2".to_string(),
                },
                ReproducibilityDifference {
                    field: "version".to_string(),
                    expected: "1".to_string(),
                    actual: "3".to_string(),
                },
            ],
        };

        let grouped = comparison.grouped_by_field();

        assert_eq!(grouped["version"].len(), 2);
    }
}
