use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipelineStageKind {
    Identification,
    HeaderParsing,
    SectionAnalysis,
    SymbolAnalysis,
    ImportAnalysis,
    ExportAnalysis,
    RelocationAnalysis,
    StringExtraction,
    ResourceExtraction,
    SecurityAnalysis,
    ReportGeneration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipelineStageStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStage {
    pub id: String,
    pub kind: PipelineStageKind,
    pub name: String,
    pub status: PipelineStageStatus,
    pub required: bool,
    pub error: Option<String>,
}

impl PipelineStage {
    pub fn new(
        id: impl Into<String>,
        kind: PipelineStageKind,
        name: impl Into<String>,
        required: bool,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            name: name.into(),
            status: PipelineStageStatus::Pending,
            required,
            error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    InvalidStage,
    DuplicateStageId,
    StageNotFound,
    InvalidTransition,
    RequiredStageFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineProgress {
    pub total: usize,
    pub completed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub running: usize,
    pub pending: usize,
}

impl PipelineProgress {
    pub fn percentage(&self) -> f64 {
        if self.total == 0 {
            return 100.0;
        }

        (self.completed as f64 / self.total as f64) * 100.0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisPipeline {
    stages: Vec<PipelineStage>,
}

impl AnalysisPipeline {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_stage(
        &mut self,
        stage: PipelineStage,
    ) -> Result<(), PipelineError> {
        if stage.id.trim().is_empty() || stage.name.trim().is_empty() {
            return Err(PipelineError::InvalidStage);
        }

        if self.stages.iter().any(|item| item.id == stage.id) {
            return Err(PipelineError::DuplicateStageId);
        }

        if stage.status != PipelineStageStatus::Pending {
            return Err(PipelineError::InvalidStage);
        }

        self.stages.push(stage);
        Ok(())
    }

    pub fn stages(&self) -> &[PipelineStage] {
        &self.stages
    }

    pub fn start_stage(&mut self, id: &str) -> Result<(), PipelineError> {
        let stage = self
            .stages
            .iter_mut()
            .find(|stage| stage.id == id)
            .ok_or(PipelineError::StageNotFound)?;

        if stage.status != PipelineStageStatus::Pending {
            return Err(PipelineError::InvalidTransition);
        }

        stage.status = PipelineStageStatus::Running;
        Ok(())
    }

    pub fn complete_stage(&mut self, id: &str) -> Result<(), PipelineError> {
        let stage = self
            .stages
            .iter_mut()
            .find(|stage| stage.id == id)
            .ok_or(PipelineError::StageNotFound)?;

        if stage.status != PipelineStageStatus::Running {
            return Err(PipelineError::InvalidTransition);
        }

        stage.status = PipelineStageStatus::Completed;
        Ok(())
    }

    pub fn fail_stage(
        &mut self,
        id: &str,
        error: impl Into<String>,
    ) -> Result<(), PipelineError> {
        let stage = self
            .stages
            .iter_mut()
            .find(|stage| stage.id == id)
            .ok_or(PipelineError::StageNotFound)?;

        if stage.status != PipelineStageStatus::Running {
            return Err(PipelineError::InvalidTransition);
        }

        stage.status = PipelineStageStatus::Failed;
        stage.error = Some(error.into());
        Ok(())
    }

    pub fn skip_stage(&mut self, id: &str) -> Result<(), PipelineError> {
        let stage = self
            .stages
            .iter_mut()
            .find(|stage| stage.id == id)
            .ok_or(PipelineError::StageNotFound)?;

        if stage.status != PipelineStageStatus::Pending {
            return Err(PipelineError::InvalidTransition);
        }

        stage.status = PipelineStageStatus::Skipped;
        Ok(())
    }

    pub fn progress(&self) -> PipelineProgress {
        let mut progress = PipelineProgress {
            total: self.stages.len(),
            completed: 0,
            failed: 0,
            skipped: 0,
            running: 0,
            pending: 0,
        };

        for stage in &self.stages {
            match stage.status {
                PipelineStageStatus::Pending => progress.pending += 1,
                PipelineStageStatus::Running => progress.running += 1,
                PipelineStageStatus::Completed => progress.completed += 1,
                PipelineStageStatus::Failed => progress.failed += 1,
                PipelineStageStatus::Skipped => progress.skipped += 1,
            }
        }

        progress
    }

    pub fn has_required_failure(&self) -> bool {
        self.stages
            .iter()
            .any(|stage| stage.required && stage.status == PipelineStageStatus::Failed)
    }

    pub fn is_finished(&self) -> bool {
        self.stages.iter().all(|stage| {
            matches!(
                stage.status,
                PipelineStageStatus::Completed
                    | PipelineStageStatus::Failed
                    | PipelineStageStatus::Skipped
            )
        })
    }

    pub fn validate_completion(&self) -> Result<(), PipelineError> {
        if self.has_required_failure() {
            return Err(PipelineError::RequiredStageFailed);
        }

        if !self.is_finished() {
            return Err(PipelineError::InvalidTransition);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(id: &str, required: bool) -> PipelineStage {
        PipelineStage::new(
            id,
            PipelineStageKind::Identification,
            format!("Stage {id}"),
            required,
        )
    }

    #[test]
    fn adds_stages_in_order() {
        let mut pipeline = AnalysisPipeline::new();

        pipeline.add_stage(stage("identify", true)).unwrap();
        pipeline.add_stage(stage("headers", true)).unwrap();

        assert_eq!(pipeline.stages()[0].id, "identify");
        assert_eq!(pipeline.stages()[1].id, "headers");
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut pipeline = AnalysisPipeline::new();

        pipeline.add_stage(stage("identify", true)).unwrap();

        assert_eq!(
            pipeline.add_stage(stage("identify", false)),
            Err(PipelineError::DuplicateStageId)
        );
    }

    #[test]
    fn completes_stage_lifecycle() {
        let mut pipeline = AnalysisPipeline::new();
        pipeline.add_stage(stage("identify", true)).unwrap();

        pipeline.start_stage("identify").unwrap();
        pipeline.complete_stage("identify").unwrap();

        assert_eq!(
            pipeline.stages()[0].status,
            PipelineStageStatus::Completed
        );
        assert!(pipeline.is_finished());
    }

    #[test]
    fn records_stage_failure() {
        let mut pipeline = AnalysisPipeline::new();
        pipeline.add_stage(stage("identify", true)).unwrap();

        pipeline.start_stage("identify").unwrap();
        pipeline.fail_stage("identify", "Invalid header").unwrap();

        assert!(pipeline.has_required_failure());
        assert_eq!(
            pipeline.validate_completion(),
            Err(PipelineError::RequiredStageFailed)
        );
    }

    #[test]
    fn skips_optional_stage() {
        let mut pipeline = AnalysisPipeline::new();
        pipeline.add_stage(stage("symbols", false)).unwrap();

        pipeline.skip_stage("symbols").unwrap();

        assert!(pipeline.is_finished());
        assert!(!pipeline.has_required_failure());
    }

    #[test]
    fn calculates_progress() {
        let mut pipeline = AnalysisPipeline::new();

        pipeline.add_stage(stage("a", true)).unwrap();
        pipeline.add_stage(stage("b", true)).unwrap();

        pipeline.start_stage("a").unwrap();
        pipeline.complete_stage("a").unwrap();

        let progress = pipeline.progress();

        assert_eq!(progress.total, 2);
        assert_eq!(progress.completed, 1);
        assert_eq!(progress.pending, 1);
        assert_eq!(progress.percentage(), 50.0);
    }

    #[test]
    fn rejects_completion_with_pending_stages() {
        let mut pipeline = AnalysisPipeline::new();
        pipeline.add_stage(stage("identify", true)).unwrap();

        assert_eq!(
            pipeline.validate_completion(),
            Err(PipelineError::InvalidTransition)
        );
    }

    #[test]
    fn empty_pipeline_is_finished() {
        let pipeline = AnalysisPipeline::new();

        assert!(pipeline.is_finished());
        assert_eq!(pipeline.progress().percentage(), 100.0);
    }
}
