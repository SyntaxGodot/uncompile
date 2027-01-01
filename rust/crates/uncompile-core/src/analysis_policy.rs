use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Controls how strictly analysis errors are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisStrictness {
    Permissive,
    Balanced,
    Strict,
}

/// Defines what happens when an analysis stage fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailurePolicy {
    Continue,
    SkipDependentStages,
    AbortAnalysis,
}

/// Controls handling of unsupported binary features.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnsupportedFeaturePolicy {
    Ignore,
    Warn,
    Reject,
}

/// Configurable policy for an analysis session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisPolicy {
    pub strictness: AnalysisStrictness,
    pub failure_policy: FailurePolicy,
    pub unsupported_feature_policy: UnsupportedFeaturePolicy,
    pub allow_partial_results: bool,
    pub require_valid_format: bool,
    pub enforce_resource_limits: bool,
    pub enforce_deadlines: bool,
    pub enabled_features: BTreeSet<String>,
    pub disabled_features: BTreeSet<String>,
}

impl Default for AnalysisPolicy {
    fn default() -> Self {
        Self {
            strictness: AnalysisStrictness::Balanced,
            failure_policy: FailurePolicy::SkipDependentStages,
            unsupported_feature_policy: UnsupportedFeaturePolicy::Warn,
            allow_partial_results: true,
            require_valid_format: true,
            enforce_resource_limits: true,
            enforce_deadlines: true,
            enabled_features: BTreeSet::new(),
            disabled_features: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AnalysisPolicyError {
    #[error("feature identifier cannot be empty")]
    EmptyFeature,

    #[error("feature is both enabled and disabled: {0}")]
    ConflictingFeature(String),
}

impl AnalysisPolicy {
    pub fn permissive() -> Self {
        Self {
            strictness: AnalysisStrictness::Permissive,
            failure_policy: FailurePolicy::Continue,
            unsupported_feature_policy: UnsupportedFeaturePolicy::Ignore,
            allow_partial_results: true,
            require_valid_format: false,
            enforce_resource_limits: true,
            enforce_deadlines: true,
            ..Self::default()
        }
    }

    pub fn strict() -> Self {
        Self {
            strictness: AnalysisStrictness::Strict,
            failure_policy: FailurePolicy::AbortAnalysis,
            unsupported_feature_policy: UnsupportedFeaturePolicy::Reject,
            allow_partial_results: false,
            require_valid_format: true,
            enforce_resource_limits: true,
            enforce_deadlines: true,
            ..Self::default()
        }
    }

    pub fn enable_feature(
        &mut self,
        feature: impl Into<String>,
    ) -> Result<(), AnalysisPolicyError> {
        let feature = feature.into().trim().to_owned();

        if feature.is_empty() {
            return Err(AnalysisPolicyError::EmptyFeature);
        }

        if self.disabled_features.contains(&feature) {
            return Err(AnalysisPolicyError::ConflictingFeature(feature));
        }

        self.enabled_features.insert(feature);
        Ok(())
    }

    pub fn disable_feature(
        &mut self,
        feature: impl Into<String>,
    ) -> Result<(), AnalysisPolicyError> {
        let feature = feature.into().trim().to_owned();

        if feature.is_empty() {
            return Err(AnalysisPolicyError::EmptyFeature);
        }

        if self.enabled_features.contains(&feature) {
            return Err(AnalysisPolicyError::ConflictingFeature(feature));
        }

        self.disabled_features.insert(feature);
        Ok(())
    }

    pub fn is_feature_enabled(&self, feature: &str) -> bool {
        if self.disabled_features.contains(feature) {
            return false;
        }

        if self.enabled_features.contains(feature) {
            return true;
        }

        true
    }

    pub fn validate(&self) -> Result<(), AnalysisPolicyError> {
        for feature in &self.enabled_features {
            if feature.trim().is_empty() {
                return Err(AnalysisPolicyError::EmptyFeature);
            }

            if self.disabled_features.contains(feature) {
                return Err(
                    AnalysisPolicyError::ConflictingFeature(feature.clone())
                );
            }
        }

        for feature in &self.disabled_features {
            if feature.trim().is_empty() {
                return Err(AnalysisPolicyError::EmptyFeature);
            }
        }

        Ok(())
    }

    pub fn should_abort_on_failure(&self) -> bool {
        self.failure_policy == FailurePolicy::AbortAnalysis
    }

    pub fn should_accept_partial_results(&self) -> bool {
        self.allow_partial_results
            && self.strictness != AnalysisStrictness::Strict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_balanced() {
        let policy = AnalysisPolicy::default();

        assert_eq!(policy.strictness, AnalysisStrictness::Balanced);
        assert!(policy.require_valid_format);
        assert!(policy.enforce_resource_limits);
    }

    #[test]
    fn permissive_policy_allows_partial_results() {
        let policy = AnalysisPolicy::permissive();

        assert_eq!(policy.strictness, AnalysisStrictness::Permissive);
        assert!(policy.should_accept_partial_results());
    }

    #[test]
    fn strict_policy_rejects_partial_results() {
        let policy = AnalysisPolicy::strict();

        assert!(!policy.should_accept_partial_results());
        assert!(policy.should_abort_on_failure());
    }

    #[test]
    fn enables_feature() {
        let mut policy = AnalysisPolicy::default();

        policy.enable_feature("symbol-recovery").unwrap();

        assert!(policy.is_feature_enabled("symbol-recovery"));
    }

    #[test]
    fn disables_feature() {
        let mut policy = AnalysisPolicy::default();

        policy.disable_feature("deep-scan").unwrap();

        assert!(!policy.is_feature_enabled("deep-scan"));
    }

    #[test]
    fn rejects_conflicting_feature_configuration() {
        let mut policy = AnalysisPolicy::default();

        policy.enable_feature("imports").unwrap();

        assert_eq!(
            policy.disable_feature("imports"),
            Err(AnalysisPolicyError::ConflictingFeature(
                "imports".to_owned()
            ))
        );
    }

    #[test]
    fn rejects_empty_feature_identifier() {
        let mut policy = AnalysisPolicy::default();

        assert_eq!(
            policy.enable_feature("  "),
            Err(AnalysisPolicyError::EmptyFeature)
        );
    }

    #[test]
    fn validates_feature_configuration() {
        let mut policy = AnalysisPolicy::default();

        policy.enable_feature("imports").unwrap();
        policy.disable_feature("strings").unwrap();

        assert!(policy.validate().is_ok());
    }

    #[test]
    fn detects_deserialized_feature_conflict() {
        let mut policy = AnalysisPolicy::default();

        policy.enabled_features.insert("imports".to_owned());
        policy.disabled_features.insert("imports".to_owned());

        assert_eq!(
            policy.validate(),
            Err(AnalysisPolicyError::ConflictingFeature(
                "imports".to_owned()
            ))
        );
    }
}
