use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnalysisRunId(String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunIdentity {
    pub id: AnalysisRunId,
    pub parent_id: Option<AnalysisRunId>,
    pub sequence: u64,
    pub created_at_unix_ms: u64,
    pub label: Option<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunIdentityError {
    #[error("run identifier cannot be empty")]
    EmptyId,

    #[error("run identifier contains invalid characters")]
    InvalidId,

    #[error("run label cannot be empty")]
    EmptyLabel,

    #[error("a run cannot be its own parent")]
    SelfParent,

    #[error("run sequence must be greater than zero")]
    InvalidSequence,
}

impl AnalysisRunId {
    pub fn new(value: impl Into<String>) -> Result<Self, RunIdentityError> {
        let value = value.into();

        if value.trim().is_empty() {
            return Err(RunIdentityError::EmptyId);
        }

        if !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'_'
                || byte == b'.'
        }) {
            return Err(RunIdentityError::InvalidId);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AnalysisRunId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AnalysisRunIdentity {
    pub fn new(
        id: AnalysisRunId,
        sequence: u64,
        created_at_unix_ms: u64,
    ) -> Result<Self, RunIdentityError> {
        if sequence == 0 {
            return Err(RunIdentityError::InvalidSequence);
        }

        Ok(Self {
            id,
            parent_id: None,
            sequence,
            created_at_unix_ms,
            label: None,
        })
    }

    pub fn set_parent(
        &mut self,
        parent_id: AnalysisRunId,
    ) -> Result<(), RunIdentityError> {
        if parent_id == self.id {
            return Err(RunIdentityError::SelfParent);
        }

        self.parent_id = Some(parent_id);
        Ok(())
    }

    pub fn set_label(
        &mut self,
        label: impl Into<String>,
    ) -> Result<(), RunIdentityError> {
        let label = label.into();

        if label.trim().is_empty() {
            return Err(RunIdentityError::EmptyLabel);
        }

        self.label = Some(label);
        Ok(())
    }

    pub fn validate(&self) -> Result<(), RunIdentityError> {
        if self.id.as_str().trim().is_empty() {
            return Err(RunIdentityError::EmptyId);
        }

        if !self.id.as_str().bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'_'
                || byte == b'.'
        }) {
            return Err(RunIdentityError::InvalidId);
        }

        if self.sequence == 0 {
            return Err(RunIdentityError::InvalidSequence);
        }

        if self.parent_id.as_ref() == Some(&self.id) {
            return Err(RunIdentityError::SelfParent);
        }

        if self.label.as_ref().is_some_and(|label| label.trim().is_empty()) {
            return Err(RunIdentityError::EmptyLabel);
        }

        Ok(())
    }

    pub fn is_child_run(&self) -> bool {
        self.parent_id.is_some()
    }

    pub fn age_ms_at(&self, now_unix_ms: u64) -> u64 {
        now_unix_ms.saturating_sub(self.created_at_unix_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> AnalysisRunIdentity {
        AnalysisRunIdentity::new(
            AnalysisRunId::new("run-001").unwrap(),
            1,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_identity() {
        let value = identity();

        assert!(value.validate().is_ok());
        assert_eq!(value.id.as_str(), "run-001");
        assert_eq!(value.sequence, 1);
        assert!(!value.is_child_run());
    }

    #[test]
    fn rejects_invalid_identifiers() {
        assert_eq!(
            AnalysisRunId::new(""),
            Err(RunIdentityError::EmptyId)
        );

        assert_eq!(
            AnalysisRunId::new("invalid/run"),
            Err(RunIdentityError::InvalidId)
        );
    }

    #[test]
    fn assigns_parent_run() {
        let mut value = identity();
        let parent = AnalysisRunId::new("run-parent").unwrap();

        value.set_parent(parent.clone()).unwrap();

        assert_eq!(value.parent_id, Some(parent));
        assert!(value.is_child_run());
        assert!(value.validate().is_ok());
    }

    #[test]
    fn rejects_self_parent() {
        let mut value = identity();

        assert_eq!(
            value.set_parent(value.id.clone()),
            Err(RunIdentityError::SelfParent)
        );
    }

    #[test]
    fn validates_optional_label() {
        let mut value = identity();

        assert_eq!(
            value.set_label("  "),
            Err(RunIdentityError::EmptyLabel)
        );

        value.set_label("baseline-analysis").unwrap();

        assert_eq!(
            value.label.as_deref(),
            Some("baseline-analysis")
        );
    }

    #[test]
    fn calculates_age_without_underflow() {
        let value = identity();

        assert_eq!(value.age_ms_at(1_500), 500);
        assert_eq!(value.age_ms_at(500), 0);
    }

    #[test]
    fn rejects_zero_sequence() {
        let result = AnalysisRunIdentity::new(
            AnalysisRunId::new("run-002").unwrap(),
            0,
            1_000,
        );

        assert_eq!(result, Err(RunIdentityError::InvalidSequence));
    }
}
