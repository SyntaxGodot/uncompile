use crate::analysis_policy::{
    AnalysisPolicy,
    AnalysisPolicyError,
};
use crate::analysis_resource_guard::ResourceBudget;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Describes the intended analysis workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisProfileKind {
    QuickInspection,
    Standard,
    DeepAnalysis,
    Forensic,
    Custom,
}

/// A reusable analysis configuration profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisProfile {
    pub name: String,
    pub description: String,
    pub kind: AnalysisProfileKind,
    pub policy: AnalysisPolicy,
    pub resources: ResourceBudget,
    pub timeout_ms: Option<u64>,
    pub requested_features: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AnalysisProfileError {
    #[error("profile name cannot be empty")]
    EmptyName,

    #[error("profile timeout cannot be zero")]
    ZeroTimeout,

    #[error("invalid profile resource budget")]
    InvalidResourceBudget,

    #[error("invalid profile policy: {0}")]
    InvalidPolicy(#[from] AnalysisPolicyError),

    #[error("feature identifier cannot be empty")]
    EmptyFeature,
}

impl AnalysisProfile {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        kind: AnalysisProfileKind,
        policy: AnalysisPolicy,
        resources: ResourceBudget,
        timeout_ms: Option<u64>,
    ) -> Result<Self, AnalysisProfileError> {
        let profile = Self {
            name: name.into().trim().to_owned(),
            description: description.into(),
            kind,
            policy,
            resources,
            timeout_ms,
            requested_features: BTreeSet::new(),
        };

        profile.validate()?;
        Ok(profile)
    }

    /// A lightweight profile for quick binary inspection.
    pub fn quick_inspection() -> Self {
        Self::preset(
            "quick-inspection",
            "Fast initial inspection with conservative resource use.",
            AnalysisProfileKind::QuickInspection,
            AnalysisPolicy::permissive(),
            ResourceBudget {
                max_bytes_read: 32 * 1024 * 1024,
                max_bytes_allocated: 16 * 1024 * 1024,
                max_operations: 500_000,
                max_elapsed_ms: Some(30_000),
            },
            Some(30_000),
        )
    }

    /// General-purpose analysis profile.
    pub fn standard() -> Self {
        Self::preset(
            "standard",
            "General-purpose binary analysis.",
            AnalysisProfileKind::Standard,
            AnalysisPolicy::default(),
            ResourceBudget::default(),
            Some(300_000),
        )
    }

    /// A more resource-intensive analysis profile.
    pub fn deep_analysis() -> Self {
        Self::preset(
            "deep-analysis",
            "Extended analysis with larger resource budgets.",
            AnalysisProfileKind::DeepAnalysis,
            AnalysisPolicy::default(),
            ResourceBudget {
                max_bytes_read: 2 * 1024 * 1024 * 1024,
                max_bytes_allocated: 1024 * 1024 * 1024,
                max_operations: 100_000_000,
                max_elapsed_ms: Some(1_800_000),
            },
            Some(1_800_000),
        )
    }

    /// A strict profile for controlled forensic workflows.
    pub fn forensic() -> Self {
        Self::preset(
            "forensic",
            "Strict and auditable binary examination.",
            AnalysisProfileKind::Forensic,
            AnalysisPolicy::strict(),
            ResourceBudget {
                max_bytes_read: 1024 * 1024 * 1024,
                max_bytes_allocated: 512 * 1024 * 1024,
                max_operations: 50_000_000,
                max_elapsed_ms: Some(900_000),
            },
            Some(900_000),
        )
    }

    fn preset(
        name: &str,
        description: &str,
        kind: AnalysisProfileKind,
        policy: AnalysisPolicy,
        resources: ResourceBudget,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            kind,
            policy,
            resources,
            timeout_ms,
            requested_features: BTreeSet::new(),
        }
    }

    pub fn request_feature(
        &mut self,
        feature: impl Into<String>,
    ) -> Result<(), AnalysisProfileError> {
        let feature = feature.into().trim().to_owned();

        if feature.is_empty() {
            return Err(AnalysisProfileError::EmptyFeature);
        }

        self.requested_features.insert(feature);
        Ok(())
    }

    pub fn validate(&self) -> Result<(), AnalysisProfileError> {
        if self.name.trim().is_empty() {
            return Err(AnalysisProfileError::EmptyName);
        }

        if self.timeout_ms == Some(0) {
            return Err(AnalysisProfileError::ZeroTimeout);
        }

        if self.resources.max_bytes_read == 0
            || self.resources.max_bytes_allocated == 0
            || self.resources.max_operations == 0
            || self.resources.max_elapsed_ms == Some(0)
        {
            return Err(AnalysisProfileError::InvalidResourceBudget);
        }

        self.policy.validate()?;

        if self.requested_features.iter().any(|feature| {
            feature.trim().is_empty()
        }) {
            return Err(AnalysisProfileError::EmptyFeature);
        }

        for feature in &self.requested_features {
            if self.policy.disabled_features.contains(feature) {
                return Err(AnalysisProfileError::InvalidPolicy(
                    AnalysisPolicyError::ConflictingFeature(
                        feature.clone(),
                    ),
                ));
            }
        }

        Ok(())
    }

    pub fn is_feature_requested(&self, feature: &str) -> bool {
        self.requested_features.contains(feature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_quick_inspection_profile() {
        let profile = AnalysisProfile::quick_inspection();

        assert_eq!(profile.kind, AnalysisProfileKind::QuickInspection);
        assert!(profile.validate().is_ok());
    }

    #[test]
    fn creates_standard_profile() {
        let profile = AnalysisProfile::standard();

        assert_eq!(profile.kind, AnalysisProfileKind::Standard);
        assert_eq!(profile.timeout_ms, Some(300_000));
    }

    #[test]
    fn creates_deep_analysis_profile() {
        let profile = AnalysisProfile::deep_analysis();

        assert_eq!(profile.kind, AnalysisProfileKind::DeepAnalysis);
        assert!(
            profile.resources.max_bytes_read
                > AnalysisProfile::standard().resources.max_bytes_read
        );
    }

    #[test]
    fn creates_forensic_profile() {
        let profile = AnalysisProfile::forensic();

        assert_eq!(profile.kind, AnalysisProfileKind::Forensic);
        assert_eq!(
            profile.policy.strictness,
            crate::analysis_policy::AnalysisStrictness::Strict
        );
    }

    #[test]
    fn requests_feature() {
        let mut profile = AnalysisProfile::standard();

        profile.request_feature("control-flow").unwrap();

        assert!(profile.is_feature_requested("control-flow"));
        assert!(profile.validate().is_ok());
    }

    #[test]
    fn rejects_empty_feature() {
        let mut profile = AnalysisProfile::standard();

        assert_eq!(
            profile.request_feature("  "),
            Err(AnalysisProfileError::EmptyFeature)
        );
    }

    #[test]
    fn rejects_disabled_requested_feature() {
        let mut profile = AnalysisProfile::standard();

        profile.policy.disable_feature("imports").unwrap();
        profile.request_feature("imports").unwrap();

        assert!(matches!(
            profile.validate(),
            Err(AnalysisProfileError::InvalidPolicy(
                AnalysisPolicyError::ConflictingFeature(_)
            ))
        ));
    }

    #[test]
    fn rejects_zero_timeout() {
        let profile = AnalysisProfile {
            timeout_ms: Some(0),
            ..AnalysisProfile::standard()
        };

        assert_eq!(
            profile.validate(),
            Err(AnalysisProfileError::ZeroTimeout)
        );
    }

    #[test]
    fn rejects_zero_resource_budget() {
        let mut profile = AnalysisProfile::standard();
        profile.resources.max_operations = 0;

        assert_eq!(
            profile.validate(),
            Err(AnalysisProfileError::InvalidResourceBudget)
        );
    }

    #[test]
    fn rejects_empty_name() {
        let profile = AnalysisProfile {
            name: " ".to_owned(),
            ..AnalysisProfile::standard()
        };

        assert_eq!(
            profile.validate(),
            Err(AnalysisProfileError::EmptyName)
        );
    }
}
