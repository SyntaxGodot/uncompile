use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgressStageStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressStage {
    pub id: String,
    pub weight: u32,
    pub completed_units: u64,
    pub total_units: u64,
    pub status: ProgressStageStatus,
}

impl ProgressStage {
    pub fn new(
        id: impl Into<String>,
        weight: u32,
        total_units: u64,
    ) -> Self {
        Self {
            id: id.into(),
            weight,
            completed_units: 0,
            total_units,
            status: ProgressStageStatus::Pending,
        }
    }

    pub fn percentage(&self) -> f64 {
        if self.total_units == 0 {
            return if self.status == ProgressStageStatus::Completed {
                100.0
            } else {
                0.0
            };
        }

        (self.completed_units as f64 / self.total_units as f64 * 100.0)
            .clamp(0.0, 100.0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressSnapshot {
    pub completed_weight: u64,
    pub total_weight: u64,
    pub percentage: f64,
    pub completed_stages: usize,
    pub running_stages: usize,
    pub pending_stages: usize,
    pub failed_stages: usize,
    pub skipped_stages: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisProgress {
    pub analysis_id: String,
    pub stages: Vec<ProgressStage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProgressError {
    #[error("analysis identifier cannot be empty")]
    EmptyAnalysisId,

    #[error("stage identifier cannot be empty")]
    EmptyStageId,

    #[error("stage already exists: {0}")]
    DuplicateStage(String),

    #[error("stage does not exist: {0}")]
    StageNotFound(String),

    #[error("stage weight must be greater than zero")]
    ZeroWeight,

    #[error("stage total units must be greater than zero")]
    ZeroTotalUnits,

    #[error("completed units exceed total units for stage: {0}")]
    UnitsExceeded(String),

    #[error("invalid stage transition: {0}")]
    InvalidTransition(String),

    #[error("progress counter overflow")]
    CounterOverflow,
}

impl AnalysisProgress {
    pub fn new(analysis_id: impl Into<String>) -> Result<Self, ProgressError> {
        let analysis_id = analysis_id.into();

        if analysis_id.trim().is_empty() {
            return Err(ProgressError::EmptyAnalysisId);
        }

        Ok(Self {
            analysis_id,
            stages: Vec::new(),
        })
    }

    pub fn add_stage(
        &mut self,
        id: impl Into<String>,
        weight: u32,
        total_units: u64,
    ) -> Result<(), ProgressError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(ProgressError::EmptyStageId);
        }

        if weight == 0 {
            return Err(ProgressError::ZeroWeight);
        }

        if total_units == 0 {
            return Err(ProgressError::ZeroTotalUnits);
        }

        if self.stages.iter().any(|stage| stage.id == id) {
            return Err(ProgressError::DuplicateStage(id));
        }

        self.stages.push(ProgressStage::new(id, weight, total_units));
        Ok(())
    }

    pub fn start_stage(&mut self, id: &str) -> Result<(), ProgressError> {
        let stage = self.find_stage_mut(id)?;

        if stage.status != ProgressStageStatus::Pending {
            return Err(ProgressError::InvalidTransition(id.to_string()));
        }

        stage.status = ProgressStageStatus::Running;
        Ok(())
    }

    pub fn update_stage(
        &mut self,
        id: &str,
        completed_units: u64,
    ) -> Result<(), ProgressError> {
        let stage = self.find_stage_mut(id)?;

        if stage.status != ProgressStageStatus::Running {
            return Err(ProgressError::InvalidTransition(id.to_string()));
        }

        if completed_units > stage.total_units {
            return Err(ProgressError::UnitsExceeded(id.to_string()));
        }

        stage.completed_units = completed_units;
        Ok(())
    }

    pub fn complete_stage(&mut self, id: &str) -> Result<(), ProgressError> {
        let stage = self.find_stage_mut(id)?;

        if stage.status != ProgressStageStatus::Running {
            return Err(ProgressError::InvalidTransition(id.to_string()));
        }

        stage.completed_units = stage.total_units;
        stage.status = ProgressStageStatus::Completed;
        Ok(())
    }

    pub fn fail_stage(&mut self, id: &str) -> Result<(), ProgressError> {
        let stage = self.find_stage_mut(id)?;

        if stage.status != ProgressStageStatus::Running {
            return Err(ProgressError::InvalidTransition(id.to_string()));
        }

        stage.status = ProgressStageStatus::Failed;
        Ok(())
    }

    pub fn skip_stage(&mut self, id: &str) -> Result<(), ProgressError> {
        let stage = self.find_stage_mut(id)?;

        if stage.status != ProgressStageStatus::Pending {
            return Err(ProgressError::InvalidTransition(id.to_string()));
        }

        stage.status = ProgressStageStatus::Skipped;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<ProgressSnapshot, ProgressError> {
        let mut total_weight = 0_u64;
        let mut completed_weight = 0_u64;

        let mut completed_stages = 0;
        let mut running_stages = 0;
        let mut pending_stages = 0;
        let mut failed_stages = 0;
        let mut skipped_stages = 0;

        for stage in &self.stages {
            let weight = u64::from(stage.weight);

            total_weight = total_weight
                .checked_add(weight)
                .ok_or(ProgressError::CounterOverflow)?;

            let contribution = match stage.status {
                ProgressStageStatus::Completed => {
                    completed_stages += 1;
                    weight
                }
                ProgressStageStatus::Running => {
                    running_stages += 1;
                    ((stage.completed_units as u128 * weight as u128)
                        / stage.total_units as u128) as u64
                }
                ProgressStageStatus::Pending => {
                    pending_stages += 1;
                    0
                }
                ProgressStageStatus::Failed => {
                    failed_stages += 1;
                    0
                }
                ProgressStageStatus::Skipped => {
                    skipped_stages += 1;
                    0
                }
            };

            completed_weight = completed_weight
                .checked_add(contribution)
                .ok_or(ProgressError::CounterOverflow)?;
        }

        let percentage = if total_weight == 0 {
            0.0
        } else {
            completed_weight as f64 / total_weight as f64 * 100.0
        };

        Ok(ProgressSnapshot {
            completed_weight,
            total_weight,
            percentage,
            completed_stages,
            running_stages,
            pending_stages,
            failed_stages,
            skipped_stages,
        })
    }

    pub fn stage(&self, id: &str) -> Option<&ProgressStage> {
        self.stages.iter().find(|stage| stage.id == id)
    }

    pub fn stages(&self) -> &[ProgressStage] {
        &self.stages
    }

    pub fn is_complete(&self) -> bool {
        !self.stages.is_empty()
            && self.stages.iter().all(|stage| {
                matches!(
                    stage.status,
                    ProgressStageStatus::Completed
                        | ProgressStageStatus::Skipped
                )
            })
    }

    pub fn has_failures(&self) -> bool {
        self.stages
            .iter()
            .any(|stage| stage.status == ProgressStageStatus::Failed)
    }

    pub fn validate(&self) -> Result<(), ProgressError> {
        if self.analysis_id.trim().is_empty() {
            return Err(ProgressError::EmptyAnalysisId);
        }

        let mut ids = HashSet::new();

        for stage in &self.stages {
            if stage.id.trim().is_empty() {
                return Err(ProgressError::EmptyStageId);
            }

            if !ids.insert(stage.id.as_str()) {
                return Err(ProgressError::DuplicateStage(stage.id.clone()));
            }

            if stage.weight == 0 {
                return Err(ProgressError::ZeroWeight);
            }

            if stage.total_units == 0 {
                return Err(ProgressError::ZeroTotalUnits);
            }

            if stage.completed_units > stage.total_units {
                return Err(ProgressError::UnitsExceeded(stage.id.clone()));
            }

            if stage.status == ProgressStageStatus::Completed
                && stage.completed_units != stage.total_units
            {
                return Err(ProgressError::UnitsExceeded(stage.id.clone()));
            }
        }

        Ok(())
    }

    fn find_stage_mut(
        &mut self,
        id: &str,
    ) -> Result<&mut ProgressStage, ProgressError> {
        self.stages
            .iter_mut()
            .find(|stage| stage.id == id)
            .ok_or_else(|| ProgressError::StageNotFound(id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress() -> AnalysisProgress {
        AnalysisProgress::new("analysis-1").unwrap()
    }

    #[test]
    fn creates_progress_tracker() {
        let progress = progress();

        assert_eq!(progress.analysis_id, "analysis-1");
        assert_eq!(progress.snapshot().unwrap().percentage, 0.0);
    }

    #[test]
    fn calculates_weighted_progress() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 100).unwrap();
        progress.add_stage("strings", 3, 100).unwrap();

        progress.start_stage("headers").unwrap();
        progress.update_stage("headers", 100).unwrap();

        let snapshot = progress.snapshot().unwrap();

        assert_eq!(snapshot.percentage, 25.0);
        assert_eq!(snapshot.completed_weight, 1);
        assert_eq!(snapshot.total_weight, 4);
    }

    #[test]
    fn completed_stage_contributes_full_weight() {
        let mut progress = progress();

        progress.add_stage("headers", 2, 10).unwrap();
        progress.add_stage("strings", 2, 10).unwrap();

        progress.start_stage("headers").unwrap();
        progress.complete_stage("headers").unwrap();

        assert_eq!(progress.snapshot().unwrap().percentage, 50.0);
    }

    #[test]
    fn rejects_update_above_total() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();
        progress.start_stage("headers").unwrap();

        assert_eq!(
            progress.update_stage("headers", 11),
            Err(ProgressError::UnitsExceeded("headers".into()))
        );
    }

    #[test]
    fn rejects_duplicate_stage() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();

        assert_eq!(
            progress.add_stage("headers", 2, 20),
            Err(ProgressError::DuplicateStage("headers".into()))
        );
    }

    #[test]
    fn completes_stage() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();
        progress.start_stage("headers").unwrap();
        progress.complete_stage("headers").unwrap();

        assert_eq!(
            progress.stage("headers").unwrap().status,
            ProgressStageStatus::Completed
        );
        assert_eq!(progress.stage("headers").unwrap().percentage(), 100.0);
    }

    #[test]
    fn tracks_failed_stages() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();
        progress.start_stage("headers").unwrap();
        progress.fail_stage("headers").unwrap();

        assert!(progress.has_failures());
        assert_eq!(progress.snapshot().unwrap().failed_stages, 1);
    }

    #[test]
    fn skipped_stage_does_not_count_as_completed_work() {
        let mut progress = progress();

        progress.add_stage("optional", 1, 10).unwrap();
        progress.skip_stage("optional").unwrap();

        let snapshot = progress.snapshot().unwrap();

        assert_eq!(snapshot.percentage, 0.0);
        assert_eq!(snapshot.skipped_stages, 1);
        assert!(progress.is_complete());
    }

    #[test]
    fn rejects_invalid_transition() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();

        assert_eq!(
            progress.complete_stage("headers"),
            Err(ProgressError::InvalidTransition("headers".into()))
        );
    }

    #[test]
    fn validates_progress_state() {
        let mut progress = progress();

        progress.add_stage("headers", 1, 10).unwrap();
        progress.start_stage("headers").unwrap();
        progress.update_stage("headers", 5).unwrap();

        assert!(progress.validate().is_ok());
    }
}
