use crate::analysis_run_identity::{
    AnalysisRunId,
    AnalysisRunIdentity,
    RunIdentityError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunRegistry {
    runs: BTreeMap<String, AnalysisRunIdentity>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunRegistryError {
    #[error("analysis run already exists: {0}")]
    DuplicateRun(String),

    #[error("analysis run was not found: {0}")]
    RunNotFound(String),

    #[error("parent run does not exist: {0}")]
    ParentNotFound(String),

    #[error("run sequence is already assigned: {0}")]
    DuplicateSequence(u64),

    #[error("invalid run identity: {0}")]
    InvalidIdentity(#[from] RunIdentityError),

    #[error("run registry contains an invalid parent relationship")]
    InvalidParentRelationship,

    #[error("run registry contains duplicate sequences")]
    DuplicateSequences,
}

impl Default for AnalysisRunRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalysisRunRegistry {
    pub fn new() -> Self {
        Self {
            runs: BTreeMap::new(),
        }
    }

    pub fn register(
        &mut self,
        identity: AnalysisRunIdentity,
    ) -> Result<(), RunRegistryError> {
        identity.validate()?;

        let id = identity.id.to_string();

        if self.runs.contains_key(&id) {
            return Err(RunRegistryError::DuplicateRun(id));
        }

        if self.runs.values().any(|existing| {
            existing.sequence == identity.sequence
        }) {
            return Err(RunRegistryError::DuplicateSequence(
                identity.sequence,
            ));
        }

        if let Some(parent) = &identity.parent_id {
            if !self.runs.contains_key(parent.as_str()) {
                return Err(RunRegistryError::ParentNotFound(
                    parent.to_string(),
                ));
            }
        }

        self.runs.insert(id, identity);
        Ok(())
    }

    pub fn get(&self, id: &AnalysisRunId) -> Option<&AnalysisRunIdentity> {
        self.runs.get(id.as_str())
    }

    pub fn get_by_str(&self, id: &str) -> Option<&AnalysisRunIdentity> {
        self.runs.get(id)
    }

    pub fn remove(
        &mut self,
        id: &AnalysisRunId,
    ) -> Result<AnalysisRunIdentity, RunRegistryError> {
        if self.runs.values().any(|run| {
            run.parent_id.as_ref() == Some(id)
        }) {
            return Err(RunRegistryError::InvalidParentRelationship);
        }

        self.runs
            .remove(id.as_str())
            .ok_or_else(|| RunRegistryError::RunNotFound(id.to_string()))
    }

    pub fn children_of(
        &self,
        parent_id: &AnalysisRunId,
    ) -> Vec<&AnalysisRunIdentity> {
        self.runs
            .values()
            .filter(|run| run.parent_id.as_ref() == Some(parent_id))
            .collect()
    }

    pub fn ordered_runs(&self) -> Vec<&AnalysisRunIdentity> {
        let mut runs: Vec<_> = self.runs.values().collect();

        runs.sort_by_key(|run| run.sequence);
        runs
    }

    pub fn len(&self) -> usize {
        self.runs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    pub fn contains(&self, id: &AnalysisRunId) -> bool {
        self.runs.contains_key(id.as_str())
    }

    pub fn validate(&self) -> Result<(), RunRegistryError> {
        let mut sequences = HashSet::new();

        for (key, run) in &self.runs {
            run.validate()?;

            if key != run.id.as_str() {
                return Err(RunRegistryError::InvalidParentRelationship);
            }

            if !sequences.insert(run.sequence) {
                return Err(RunRegistryError::DuplicateSequences);
            }

            if let Some(parent) = &run.parent_id {
                if !self.runs.contains_key(parent.as_str()) {
                    return Err(RunRegistryError::ParentNotFound(
                        parent.to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        id: &str,
        sequence: u64,
    ) -> AnalysisRunIdentity {
        AnalysisRunIdentity::new(
            AnalysisRunId::new(id).unwrap(),
            sequence,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn registers_and_retrieves_runs() {
        let mut registry = AnalysisRunRegistry::new();
        let identity = run("run-001", 1);
        let id = identity.id.clone();

        registry.register(identity).unwrap();

        assert_eq!(registry.len(), 1);
        assert!(registry.contains(&id));
        assert_eq!(
            registry.get(&id).unwrap().sequence,
            1
        );
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut registry = AnalysisRunRegistry::new();

        registry.register(run("run-001", 1)).unwrap();

        assert_eq!(
            registry.register(run("run-001", 2)),
            Err(RunRegistryError::DuplicateRun(
                "run-001".to_string()
            ))
        );
    }

    #[test]
    fn rejects_duplicate_sequences() {
        let mut registry = AnalysisRunRegistry::new();

        registry.register(run("run-001", 1)).unwrap();

        assert_eq!(
            registry.register(run("run-002", 1)),
            Err(RunRegistryError::DuplicateSequence(1))
        );
    }

    #[test]
    fn registers_parent_and_child() {
        let mut registry = AnalysisRunRegistry::new();
        let parent = run("parent", 1);
        let parent_id = parent.id.clone();

        registry.register(parent).unwrap();

        let mut child = run("child", 2);
        child.set_parent(parent_id.clone()).unwrap();

        registry.register(child).unwrap();

        assert_eq!(registry.children_of(&parent_id).len(), 1);
        assert!(registry.validate().is_ok());
    }

    #[test]
    fn rejects_missing_parent() {
        let mut registry = AnalysisRunRegistry::new();
        let mut child = run("child", 2);

        child.set_parent(
            AnalysisRunId::new("missing").unwrap()
        ).unwrap();

        assert_eq!(
            registry.register(child),
            Err(RunRegistryError::ParentNotFound(
                "missing".to_string()
            ))
        );
    }

    #[test]
    fn prevents_removing_parent_with_children() {
        let mut registry = AnalysisRunRegistry::new();
        let parent = run("parent", 1);
        let parent_id = parent.id.clone();

        registry.register(parent).unwrap();

        let mut child = run("child", 2);
        child.set_parent(parent_id.clone()).unwrap();
        registry.register(child).unwrap();

        assert_eq!(
            registry.remove(&parent_id),
            Err(RunRegistryError::InvalidParentRelationship)
        );
    }

    #[test]
    fn orders_runs_by_sequence() {
        let mut registry = AnalysisRunRegistry::new();

        registry.register(run("run-003", 3)).unwrap();
        registry.register(run("run-001", 1)).unwrap();
        registry.register(run("run-002", 2)).unwrap();

        let ordered = registry.ordered_runs();

        assert_eq!(ordered[0].sequence, 1);
        assert_eq!(ordered[1].sequence, 2);
        assert_eq!(ordered[2].sequence, 3);
    }

    #[test]
    fn validates_empty_registry() {
        assert!(AnalysisRunRegistry::new().validate().is_ok());
    }
}
