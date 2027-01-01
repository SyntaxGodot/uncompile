use crate::analysis_policy::{
    AnalysisPolicy,
    AnalysisPolicyError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// A named analysis policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedAnalysisPolicy {
    pub name: String,
    pub description: String,
    pub policy: AnalysisPolicy,
}

impl NamedAnalysisPolicy {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        policy: AnalysisPolicy,
    ) -> Result<Self, PolicyRegistryError> {
        let entry = Self {
            name: name.into().trim().to_owned(),
            description: description.into(),
            policy,
        };

        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), PolicyRegistryError> {
        if self.name.is_empty() {
            return Err(PolicyRegistryError::EmptyName);
        }

        self.policy.validate()?;
        Ok(())
    }
}

/// Errors returned by the policy registry.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PolicyRegistryError {
    #[error("policy name cannot be empty")]
    EmptyName,

    #[error("policy already exists: {0}")]
    AlreadyExists(String),

    #[error("policy not found: {0}")]
    NotFound(String),

    #[error("invalid policy: {0}")]
    InvalidPolicy(#[from] AnalysisPolicyError),
}

/// Stores reusable analysis policies by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisPolicyRegistry {
    policies: BTreeMap<String, NamedAnalysisPolicy>,
}

impl AnalysisPolicyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry containing built-in policy presets.
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();

        let defaults = [
            (
                "balanced",
                "Balanced analysis with partial result support.",
                AnalysisPolicy::default(),
            ),
            (
                "permissive",
                "Permissive analysis for exploratory inspection.",
                AnalysisPolicy::permissive(),
            ),
            (
                "strict",
                "Strict analysis that rejects unsupported features.",
                AnalysisPolicy::strict(),
            ),
        ];

        for (name, description, policy) in defaults {
            let entry = NamedAnalysisPolicy {
                name: name.to_owned(),
                description: description.to_owned(),
                policy,
            };

            registry.policies.insert(name.to_owned(), entry);
        }

        registry
    }

    /// Registers a policy without replacing an existing entry.
    pub fn register(
        &mut self,
        entry: NamedAnalysisPolicy,
    ) -> Result<(), PolicyRegistryError> {
        entry.validate()?;

        if self.policies.contains_key(&entry.name) {
            return Err(
                PolicyRegistryError::AlreadyExists(entry.name)
            );
        }

        self.policies.insert(entry.name.clone(), entry);
        Ok(())
    }

    /// Replaces an existing policy or inserts a new one.
    pub fn upsert(
        &mut self,
        entry: NamedAnalysisPolicy,
    ) -> Result<(), PolicyRegistryError> {
        entry.validate()?;
        self.policies.insert(entry.name.clone(), entry);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&NamedAnalysisPolicy> {
        self.policies.get(name)
    }

    pub fn get_policy(&self, name: &str) -> Option<&AnalysisPolicy> {
        self.get(name).map(|entry| &entry.policy)
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Result<NamedAnalysisPolicy, PolicyRegistryError> {
        self.policies
            .remove(name)
            .ok_or_else(|| PolicyRegistryError::NotFound(name.to_owned()))
    }

    pub fn contains(&self, name: &str) -> bool {
        self.policies.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.policies.keys().map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &NamedAnalysisPolicy)> {
        self.policies
            .iter()
            .map(|(name, entry)| (name.as_str(), entry))
    }

    /// Validates all registry keys and entries.
    pub fn validate(&self) -> Result<(), PolicyRegistryError> {
        for (key, entry) in &self.policies {
            entry.validate()?;

            if key != &entry.name {
                return Err(PolicyRegistryError::EmptyName);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> NamedAnalysisPolicy {
        NamedAnalysisPolicy::new(
            name,
            "Test analysis policy",
            AnalysisPolicy::default(),
        )
        .unwrap()
    }

    #[test]
    fn creates_empty_registry() {
        let registry = AnalysisPolicyRegistry::new();

        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn loads_default_presets() {
        let registry = AnalysisPolicyRegistry::with_defaults();

        assert_eq!(registry.len(), 3);
        assert!(registry.contains("balanced"));
        assert!(registry.contains("permissive"));
        assert!(registry.contains("strict"));
    }

    #[test]
    fn registers_policy() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("custom")).unwrap();

        assert!(registry.contains("custom"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_duplicate_registration() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("custom")).unwrap();

        assert_eq!(
            registry.register(entry("custom")),
            Err(PolicyRegistryError::AlreadyExists(
                "custom".to_owned()
            ))
        );
    }

    #[test]
    fn retrieves_policy() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("custom")).unwrap();

        assert!(registry.get_policy("custom").is_some());
    }

    #[test]
    fn upsert_replaces_policy() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("custom")).unwrap();

        let replacement = NamedAnalysisPolicy::new(
            "custom",
            "Strict replacement",
            AnalysisPolicy::strict(),
        )
        .unwrap();

        registry.upsert(replacement).unwrap();

        assert_eq!(
            registry.get_policy("custom").unwrap().strictness,
            crate::analysis_policy::AnalysisStrictness::Strict
        );
    }

    #[test]
    fn removes_policy() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("temporary")).unwrap();

        let removed = registry.remove("temporary").unwrap();

        assert_eq!(removed.name, "temporary");
        assert!(!registry.contains("temporary"));
    }

    #[test]
    fn rejects_missing_removal() {
        let mut registry = AnalysisPolicyRegistry::new();

        assert_eq!(
            registry.remove("missing"),
            Err(PolicyRegistryError::NotFound(
                "missing".to_owned()
            ))
        );
    }

    #[test]
    fn lists_policy_names_in_sorted_order() {
        let mut registry = AnalysisPolicyRegistry::new();

        registry.register(entry("zeta")).unwrap();
        registry.register(entry("alpha")).unwrap();

        let names: Vec<&str> = registry.names().collect();

        assert_eq!(names, vec!["alpha", "zeta"]);
    }

    #[test]
    fn validates_registry() {
        let mut registry = AnalysisPolicyRegistry::with_defaults();

        registry.register(entry("custom")).unwrap();

        assert!(registry.validate().is_ok());
    }

    #[test]
    fn rejects_empty_policy_name() {
        assert_eq!(
            NamedAnalysisPolicy::new(
                "   ",
                "Invalid policy",
                AnalysisPolicy::default()
            ),
            Err(PolicyRegistryError::EmptyName)
        );
    }
}
