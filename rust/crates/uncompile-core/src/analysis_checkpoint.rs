use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointStatus {
    Created,
    InProgress,
    Completed,
    Failed,
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointStage {
    pub stage_id: String,
    pub status: CheckpointStatus,
    pub started_at_unix_ms: Option<u64>,
    pub finished_at_unix_ms: Option<u64>,
    pub message: Option<String>,
}

impl CheckpointStage {
    pub fn new(stage_id: impl Into<String>) -> Self {
        Self {
            stage_id: stage_id.into(),
            status: CheckpointStatus::Created,
            started_at_unix_ms: None,
            finished_at_unix_ms: None,
            message: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCheckpoint {
    pub checkpoint_id: String,
    pub analysis_id: String,
    pub binary_fingerprint: String,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub status: CheckpointStatus,
    pub stages: Vec<CheckpointStage>,
    pub schema_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CheckpointError {
    #[error("checkpoint identifier cannot be empty")]
    EmptyCheckpointId,

    #[error("analysis identifier cannot be empty")]
    EmptyAnalysisId,

    #[error("binary fingerprint cannot be empty")]
    EmptyFingerprint,

    #[error("stage identifier cannot be empty")]
    EmptyStageId,

    #[error("stage already exists: {0}")]
    DuplicateStage(String),

    #[error("stage not found: {0}")]
    StageNotFound(String),

    #[error("invalid stage transition: {0}")]
    InvalidStageTransition(String),

    #[error("checkpoint timestamps are inconsistent")]
    InvalidTimestamps,

    #[error("checkpoint schema version is unsupported: {0}")]
    UnsupportedSchemaVersion(u32),
}

impl AnalysisCheckpoint {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    pub fn new(
        checkpoint_id: impl Into<String>,
        analysis_id: impl Into<String>,
        binary_fingerprint: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<Self, CheckpointError> {
        let checkpoint_id = checkpoint_id.into();
        let analysis_id = analysis_id.into();
        let binary_fingerprint = binary_fingerprint.into();

        if checkpoint_id.trim().is_empty() {
            return Err(CheckpointError::EmptyCheckpointId);
        }

        if analysis_id.trim().is_empty() {
            return Err(CheckpointError::EmptyAnalysisId);
        }

        if binary_fingerprint.trim().is_empty() {
            return Err(CheckpointError::EmptyFingerprint);
        }

        Ok(Self {
            checkpoint_id,
            analysis_id,
            binary_fingerprint,
            created_at_unix_ms: now_unix_ms,
            updated_at_unix_ms: now_unix_ms,
            status: CheckpointStatus::Created,
            stages: Vec::new(),
            schema_version: Self::CURRENT_SCHEMA_VERSION,
        })
    }

    pub fn add_stage(
        &mut self,
        stage_id: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<(), CheckpointError> {
        let stage_id = stage_id.into();

        if stage_id.trim().is_empty() {
            return Err(CheckpointError::EmptyStageId);
        }

        if self.stages.iter().any(|stage| stage.stage_id == stage_id) {
            return Err(CheckpointError::DuplicateStage(stage_id));
        }

        self.stages.push(CheckpointStage::new(stage_id));
        self.updated_at_unix_ms = now_unix_ms;
        Ok(())
    }

    pub fn start_stage(
        &mut self,
        stage_id: &str,
        now_unix_ms: u64,
    ) -> Result<(), CheckpointError> {
        let stage = self.find_stage_mut(stage_id)?;

        if stage.status != CheckpointStatus::Created {
            return Err(CheckpointError::InvalidStageTransition(
                stage_id.to_string(),
            ));
        }

        stage.status = CheckpointStatus::InProgress;
        stage.started_at_unix_ms = Some(now_unix_ms);
        stage.finished_at_unix_ms = None;
        stage.message = None;

        self.status = CheckpointStatus::InProgress;
        self.updated_at_unix_ms = now_unix_ms;
        Ok(())
    }

    pub fn complete_stage(
        &mut self,
        stage_id: &str,
        now_unix_ms: u64,
        message: Option<String>,
    ) -> Result<(), CheckpointError> {
        self.finish_stage(
            stage_id,
            now_unix_ms,
            CheckpointStatus::Completed,
            message,
        )
    }

    pub fn fail_stage(
        &mut self,
        stage_id: &str,
        now_unix_ms: u64,
        message: Option<String>,
    ) -> Result<(), CheckpointError> {
        self.finish_stage(
            stage_id,
            now_unix_ms,
            CheckpointStatus::Failed,
            message,
        )
    }

    pub fn interrupt_stage(
        &mut self,
        stage_id: &str,
        now_unix_ms: u64,
        message: Option<String>,
    ) -> Result<(), CheckpointError> {
        self.finish_stage(
            stage_id,
            now_unix_ms,
            CheckpointStatus::Interrupted,
            message,
        )
    }

    fn finish_stage(
        &mut self,
        stage_id: &str,
        now_unix_ms: u64,
        status: CheckpointStatus,
        message: Option<String>,
    ) -> Result<(), CheckpointError> {
        let stage = self.find_stage_mut(stage_id)?;

        if stage.status != CheckpointStatus::InProgress {
            return Err(CheckpointError::InvalidStageTransition(
                stage_id.to_string(),
            ));
        }

        let started_at = stage.started_at_unix_ms.unwrap_or(now_unix_ms);
        if now_unix_ms < started_at {
            return Err(CheckpointError::InvalidTimestamps);
        }

        stage.status = status;
        stage.finished_at_unix_ms = Some(now_unix_ms);
        stage.message = message;

        self.updated_at_unix_ms = now_unix_ms;
        self.refresh_status();
        Ok(())
    }

    pub fn mark_interrupted(&mut self, now_unix_ms: u64) {
        self.status = CheckpointStatus::Interrupted;
        self.updated_at_unix_ms = now_unix_ms;

        for stage in &mut self.stages {
            if stage.status == CheckpointStatus::InProgress {
                stage.status = CheckpointStatus::Interrupted;
                stage.finished_at_unix_ms = Some(now_unix_ms);
            }
        }
    }

    pub fn completed_stage_ids(&self) -> Vec<&str> {
        self.stages
            .iter()
            .filter(|stage| stage.status == CheckpointStatus::Completed)
            .map(|stage| stage.stage_id.as_str())
            .collect()
    }

    pub fn pending_stage_ids(&self) -> Vec<&str> {
        self.stages
            .iter()
            .filter(|stage| stage.status == CheckpointStatus::Created)
            .map(|stage| stage.stage_id.as_str())
            .collect()
    }

    pub fn validate(&self) -> Result<(), CheckpointError> {
        if self.checkpoint_id.trim().is_empty() {
            return Err(CheckpointError::EmptyCheckpointId);
        }

        if self.analysis_id.trim().is_empty() {
            return Err(CheckpointError::EmptyAnalysisId);
        }

        if self.binary_fingerprint.trim().is_empty() {
            return Err(CheckpointError::EmptyFingerprint);
        }

        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(CheckpointError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.updated_at_unix_ms < self.created_at_unix_ms {
            return Err(CheckpointError::InvalidTimestamps);
        }

        let mut ids = HashSet::new();

        for stage in &self.stages {
            if stage.stage_id.trim().is_empty() {
                return Err(CheckpointError::EmptyStageId);
            }

            if !ids.insert(stage.stage_id.as_str()) {
                return Err(CheckpointError::DuplicateStage(
                    stage.stage_id.clone(),
                ));
            }

            match stage.status {
                CheckpointStatus::Created => {
                    if stage.started_at_unix_ms.is_some()
                        || stage.finished_at_unix_ms.is_some()
                    {
                        return Err(CheckpointError::InvalidTimestamps);
                    }
                }
                CheckpointStatus::InProgress => {
                    if stage.started_at_unix_ms.is_none()
                        || stage.finished_at_unix_ms.is_some()
                    {
                        return Err(CheckpointError::InvalidTimestamps);
                    }
                }
                CheckpointStatus::Completed
                | CheckpointStatus::Failed
                | CheckpointStatus::Interrupted => {
                    let started = stage.started_at_unix_ms
                        .ok_or(CheckpointError::InvalidTimestamps)?;
                    let finished = stage.finished_at_unix_ms
                        .ok_or(CheckpointError::InvalidTimestamps)?;

                    if finished < started {
                        return Err(CheckpointError::InvalidTimestamps);
                    }
                }
            }
        }

        Ok(())
    }

    fn find_stage_mut(
        &mut self,
        stage_id: &str,
    ) -> Result<&mut CheckpointStage, CheckpointError> {
        self.stages
            .iter_mut()
            .find(|stage| stage.stage_id == stage_id)
            .ok_or_else(|| CheckpointError::StageNotFound(stage_id.to_string()))
    }

    fn refresh_status(&mut self) {
        if self.stages.is_empty() {
            return;
        }

        if self.stages.iter().any(|stage| {
            matches!(
                stage.status,
                CheckpointStatus::Failed
            )
        }) {
            self.status = CheckpointStatus::Failed;
        } else if self.stages.iter().all(|stage| {
            stage.status == CheckpointStatus::Completed
        }) {
            self.status = CheckpointStatus::Completed;
        } else if self.stages.iter().any(|stage| {
            stage.status == CheckpointStatus::Interrupted
        }) {
            self.status = CheckpointStatus::Interrupted;
        } else {
            self.status = CheckpointStatus::InProgress;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint() -> AnalysisCheckpoint {
        AnalysisCheckpoint::new(
            "checkpoint-1",
            "analysis-1",
            "sha256:abc123",
            100,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_checkpoint() {
        let checkpoint = checkpoint();

        assert_eq!(checkpoint.status, CheckpointStatus::Created);
        assert!(checkpoint.validate().is_ok());
    }

    #[test]
    fn adds_unique_stages() {
        let mut checkpoint = checkpoint();

        checkpoint.add_stage("headers", 110).unwrap();

        assert_eq!(
            checkpoint.add_stage("headers", 120),
            Err(CheckpointError::DuplicateStage("headers".to_string()))
        );
    }

    #[test]
    fn completes_stage() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();
        checkpoint.start_stage("headers", 120).unwrap();
        checkpoint
            .complete_stage("headers", 150, Some("parsed".to_string()))
            .unwrap();

        assert_eq!(checkpoint.status, CheckpointStatus::Completed);
        assert_eq!(checkpoint.completed_stage_ids(), vec!["headers"]);
        assert!(checkpoint.validate().is_ok());
    }

    #[test]
    fn rejects_completion_before_start() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();

        assert_eq!(
            checkpoint.complete_stage("headers", 150, None),
            Err(CheckpointError::InvalidStageTransition(
                "headers".to_string()
            ))
        );
    }

    #[test]
    fn rejects_backwards_stage_time() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();
        checkpoint.start_stage("headers", 150).unwrap();

        assert_eq!(
            checkpoint.complete_stage("headers", 140, None),
            Err(CheckpointError::InvalidTimestamps)
        );
    }

    #[test]
    fn records_failed_stage() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();
        checkpoint.start_stage("headers", 120).unwrap();
        checkpoint.fail_stage("headers", 150, Some("invalid header".into())).unwrap();

        assert_eq!(checkpoint.status, CheckpointStatus::Failed);
        assert!(checkpoint.validate().is_ok());
    }

    #[test]
    fn marks_running_stages_interrupted() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();
        checkpoint.start_stage("headers", 120).unwrap();

        checkpoint.mark_interrupted(150);

        assert_eq!(checkpoint.status, CheckpointStatus::Interrupted);
        assert_eq!(
            checkpoint.stages[0].status,
            CheckpointStatus::Interrupted
        );
        assert!(checkpoint.validate().is_ok());
    }

    #[test]
    fn rejects_unsupported_schema() {
        let mut checkpoint = checkpoint();
        checkpoint.schema_version = 99;

        assert_eq!(
            checkpoint.validate(),
            Err(CheckpointError::UnsupportedSchemaVersion(99))
        );
    }

    #[test]
    fn reports_pending_stages() {
        let mut checkpoint = checkpoint();
        checkpoint.add_stage("headers", 110).unwrap();
        checkpoint.add_stage("strings", 120).unwrap();

        assert_eq!(
            checkpoint.pending_stage_ids(),
            vec!["headers", "strings"]
        );
    }
}
