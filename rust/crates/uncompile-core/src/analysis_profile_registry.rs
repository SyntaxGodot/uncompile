use crate::analysis_profile::{
    AnalysisProfile,
    AnalysisProfileError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Errors returned by the profile registry.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProfileRegistryError {
    #[error("profile name cannot be empty")]
    EmptyName,

    #[error("profile already exists: {0}")]
    AlreadyExists(String),

    #[error("profile not found: {0}")]
    NotFound(String),

    #[error("invalid profile: {0}")]
    InvalidProfile(#[from] AnalysisProfileError),
}

/// Named reusable analysis profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedAnalysisProfile {
    pub name: String,
    pub profile: AnalysisProfile,
}

impl NamedAnalysisProfile {
    pub fn new(
        name: impl Into<String>,
        profile: AnalysisProfile,
    ) -> Result<Self, ProfileRegistryError> {
        let entry = Self {
            name: name.into().trim().to_owned(),
            profile,
        };

        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), ProfileRegistryError> {
        if self.name.is_empty() {
            return Err(ProfileRegistryError::EmptyName);
        }

        if self.name != self.profile.name {
            return Err(ProfileRegistryError::InvalidProfile(
                AnalysisProfileError::EmptyName,
            ));
        }

        self.profile.validate()?;
        Ok(())
    }
}

/// Stores named analysis profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisProfileRegistry {
    profiles: BTreeMap<String, NamedAnalysisProfile>,
}

impl AnalysisProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the standard built-in profiles.
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();

        for profile in [
            AnalysisProfile::quick_inspection(),
            AnalysisProfile::standard(),
            AnalysisProfile::deep_analysis(),
            AnalysisProfile::forensic(),
        ] {
            let entry = NamedAnalysisProfile {
                name: profile.name.clone(),
                profile,
            };

            registry.profiles.insert(entry.name.clone(), entry);
        }

        registry
    }

    /// Registers a profile without replacing an existing one.
    pub fn register(
        &mut self,
        entry: NamedAnalysisProfile,
    ) -> Result<(), ProfileRegistryError> {
        entry.validate()?;

        if self.profiles.contains_key(&entry.name) {
            return Err(ProfileRegistryError::AlreadyExists(
                entry.name,
            ));
        }

        self.profiles.insert(entry.name.clone(), entry);
        Ok(())
    }

    /// Inserts or replaces a profile.
    pub fn upsert(
        &mut self,
        entry: NamedAnalysisProfile,
    ) -> Result<(), ProfileRegistryError> {
        entry.validate()?;
        self.profiles.insert(entry.name.clone(), entry);
        Ok(())
    }

    pub fn get(
        &self,
        name: &str,
    ) -> Option<&NamedAnalysisProfile> {
        self.profiles.get(name)
    }

    pub fn get_profile(
        &self,
        name: &str,
    ) -> Option<&AnalysisProfile> {
        self.get(name).map(|entry| &entry.profile)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.profiles.contains_key(name)
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Result<NamedAnalysisProfile, ProfileRegistryError> {
        self.profiles
            .remove(name)
            .ok_or_else(|| {
                ProfileRegistryError::NotFound(name.to_owned())
            })
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.profiles.keys().map(String::as_str)
    }

    pub fn iter(
        &self,
    ) -> impl Iterator<Item = (&str, &NamedAnalysisProfile)> {
        self.profiles
            .iter()
            .map(|(name, entry)| (name.as_str(), entry))
    }

    pub fn validate(&self) -> Result<(), ProfileRegistryError> {
        for (key, entry) in &self.profiles {
            entry.validate()?;

            if key != &entry.name {
                return Err(ProfileRegistryError::EmptyName);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom_profile() -> AnalysisProfile {
        AnalysisProfile {
            name: "custom".to_owned(),
            ..AnalysisProfile::standard()
        }
    }

    fn custom_entry() -> NamedAnalysisProfile {
        NamedAnalysisProfile::new("custom", custom_profile()).unwrap()
    }

    #[test]
    fn creates_empty_registry() {
        let registry = AnalysisProfileRegistry::new();

        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn loads_builtin_profiles() {
        let registry = AnalysisProfileRegistry::with_defaults();

        assert_eq!(registry.len(), 4);
        assert!(registry.contains("quick-inspection"));
        assert!(registry.contains("standard"));
        assert!(registry.contains("deep-analysis"));
        assert!(registry.contains("forensic"));
    }

    #[test]
    fn registers_custom_profile() {
        let mut registry = AnalysisProfileRegistry::new();

        registry.register(custom_entry()).unwrap();

        assert!(registry.contains("custom"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_duplicate_profile() {
        let mut registry = AnalysisProfileRegistry::new();

        registry.register(custom_entry()).unwrap();

        assert_eq!(
            registry.register(custom_entry()),
            Err(ProfileRegistryError::AlreadyExists(
                "custom".to_owned()
            ))
        );
    }

    #[test]
    fn retrieves_profile() {
        let mut registry = AnalysisProfileRegistry::new();

        registry.register(custom_entry()).unwrap();

        assert_eq!(
            registry.get_profile("custom").unwrap().name,
            "custom"
        );
    }

    #[test]
    fn replaces_profile_with_upsert() {
        let mut registry = AnalysisProfileRegistry::new();

        registry.register(custom_entry()).unwrap();

        let mut replacement = custom_profile();
        replacement.description = "Updated configuration".to_owned();

        registry
            .upsert(NamedAnalysisProfile::new("custom", replacement).unwrap())
            .unwrap();

        assert_eq!(
            registry.get_profile("custom").unwrap().description,
            "Updated configuration"
        );
    }

    #[test]
    fn removes_profile() {
        let mut registry = AnalysisProfileRegistry::new();

        registry.register(custom_entry()).unwrap();

        let removed = registry.remove("custom").unwrap();

        assert_eq!(removed.name, "custom");
        assert!(!registry.contains("custom"));
    }

    #[test]
    fn rejects_removing_missing_profile() {
        let mut registry = AnalysisProfileRegistry::new();

        assert_eq!(
            registry.remove("missing"),
            Err(ProfileRegistryError::NotFound(
                "missing".to_owned()
            ))
        );
    }

    #[test]
    fn profile_names_are_sorted() {
        let mut registry = AnalysisProfileRegistry::new();

        let mut zeta = AnalysisProfile::standard();
        zeta.name = "zeta".to_owned();

        let mut alpha = AnalysisProfile::standard();
        alpha.name = "alpha".to_owned();

        registry
            .register(NamedAnalysisProfile::new("zeta", zeta).unwrap())
            .unwrap();

        registry
            .register(NamedAnalysisProfile::new("alpha", alpha).unwrap())
            .unwrap();

        assert_eq!(
            registry.names().collect::<Vec<_>>(),
            vec!["alpha", "zeta"]
        );
    }

    #[test]
    fn validates_registry() {
        let registry = AnalysisProfileRegistry::with_defaults();

        assert!(registry.validate().is_ok());
    }

    #[test]
    fn rejects_mismatched_profile_name() {
        let profile = AnalysisProfile::standard();

        let entry = NamedAnalysisProfile {
            name: "different-name".to_owned(),
            profile,
        };

        assert!(entry.validate().is_err());
    }
}
