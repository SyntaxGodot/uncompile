use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SummaryStatus {
    Pending,
    Running,
    Completed,
    CompletedWithWarnings,
    Failed,
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SummarySeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryFinding {
    pub category: String,
    pub severity: SummarySeverity,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryStage {
    pub stage_id: String,
    pub status: SummaryStatus,
    pub duration_ms: Option<u64>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisSummary {
    pub analysis_id: String,
    pub binary_name: Option<String>,
    pub binary_format: Option<String>,
    pub architecture: Option<String>,
    pub status: SummaryStatus,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
    pub bytes_analyzed: u64,
    pub findings: Vec<SummaryFinding>,
    pub stages: Vec<SummaryStage>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SummaryError {
    #[error("analysis identifier cannot be empty")]
    EmptyAnalysisId,

    #[error("stage identifier cannot be empty")]
    EmptyStageId,

    #[error("finding category cannot be empty")]
    EmptyFindingCategory,

    #[error("stage already exists: {0}")]
    DuplicateStage(String),

    #[error("finding category already exists: {0}")]
    DuplicateFindingCategory(String),

    #[error("finish timestamp precedes start timestamp")]
    InvalidTimestamp,

    #[error("analysis summary has already finished")]
    AlreadyFinished,

    #[error("stage does not exist: {0}")]
    StageNotFound(String),

    #[error("invalid stage state transition: {0}")]
    InvalidStageTransition(String),

    #[error("counter overflow")]
    CounterOverflow,
}

impl AnalysisSummary {
    pub fn new(
        analysis_id: impl Into<String>,
        started_at_unix_ms: u64,
    ) -> Result<Self, SummaryError> {
        let analysis_id = analysis_id.into();

        if analysis_id.trim().is_empty() {
            return Err(SummaryError::EmptyAnalysisId);
        }

        Ok(Self {
            analysis_id,
            binary_name: None,
            binary_format: None,
            architecture: None,
            status: SummaryStatus::Pending,
            started_at_unix_ms,
            finished_at_unix_ms: None,
            bytes_analyzed: 0,
            findings: Vec::new(),
            stages: Vec::new(),
            metadata: BTreeMap::new(),
        })
    }

    fn ensure_active(&self) -> Result<(), SummaryError> {
        if self.finished_at_unix_ms.is_some() {
            Err(SummaryError::AlreadyFinished)
        } else {
            Ok(())
        }
    }

    pub fn set_binary_identity(
        &mut self,
        name: Option<String>,
        format: Option<String>,
        architecture: Option<String>,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;
        self.binary_name = name;
        self.binary_format = format;
        self.architecture = architecture;
        Ok(())
    }

    pub fn add_metadata(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;
        self.metadata.insert(key.into(), value.into());
        Ok(())
    }

    pub fn record_bytes(&mut self, bytes: u64) -> Result<(), SummaryError> {
        self.ensure_active()?;

        self.bytes_analyzed = self.bytes_analyzed
            .checked_add(bytes)
            .ok_or(SummaryError::CounterOverflow)?;

        Ok(())
    }

    pub fn add_finding(
        &mut self,
        category: impl Into<String>,
        severity: SummarySeverity,
        count: u64,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;

        let category = category.into();

        if category.trim().is_empty() {
            return Err(SummaryError::EmptyFindingCategory);
        }

        if let Some(finding) = self.findings.iter_mut()
            .find(|finding| finding.category == category)
        {
            if finding.severity != severity {
                return Err(SummaryError::DuplicateFindingCategory(category));
            }

            finding.count = finding.count
                .checked_add(count)
                .ok_or(SummaryError::CounterOverflow)?;
        } else {
            self.findings.push(SummaryFinding {
                category,
                severity,
                count,
            });
        }

        Ok(())
    }

    pub fn add_stage(
        &mut self,
        stage_id: impl Into<String>,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;

        let stage_id = stage_id.into();

        if stage_id.trim().is_empty() {
            return Err(SummaryError::EmptyStageId);
        }

        if self.stages.iter().any(|stage| stage.stage_id == stage_id) {
            return Err(SummaryError::DuplicateStage(stage_id));
        }

        self.stages.push(SummaryStage {
            stage_id,
            status: SummaryStatus::Pending,
            duration_ms: None,
            message: None,
        });

        Ok(())
    }

    pub fn start_stage(&mut self, stage_id: &str) -> Result<(), SummaryError> {
        self.ensure_active()?;

        let stage = self.find_stage_mut(stage_id)?;

        if stage.status != SummaryStatus::Pending {
            return Err(SummaryError::InvalidStageTransition(
                stage_id.to_string(),
            ));
        }

        stage.status = SummaryStatus::Running;
        self.status = SummaryStatus::Running;
        Ok(())
    }

    pub fn complete_stage(
        &mut self,
        stage_id: &str,
        duration_ms: u64,
        message: Option<String>,
    ) -> Result<(), SummaryError> {
        self.finish_stage(
            stage_id,
            SummaryStatus::Completed,
            duration_ms,
            message,
        )
    }

    pub fn fail_stage(
        &mut self,
        stage_id: &str,
        duration_ms: u64,
        message: Option<String>,
    ) -> Result<(), SummaryError> {
        self.finish_stage(
            stage_id,
            SummaryStatus::Failed,
            duration_ms,
            message,
        )
    }

    pub fn interrupt_stage(
        &mut self,
        stage_id: &str,
        duration_ms: u64,
        message: Option<String>,
    ) -> Result<(), SummaryError> {
        self.finish_stage(
            stage_id,
            SummaryStatus::Interrupted,
            duration_ms,
            message,
        )
    }

    fn finish_stage(
        &mut self,
        stage_id: &str,
        status: SummaryStatus,
        duration_ms: u64,
        message: Option<String>,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;

        let stage = self.find_stage_mut(stage_id)?;

        if stage.status != SummaryStatus::Running {
            return Err(SummaryError::InvalidStageTransition(
                stage_id.to_string(),
            ));
        }

        stage.status = status;
        stage.duration_ms = Some(duration_ms);
        stage.message = message;

        Ok(())
    }

    pub fn finish(
        &mut self,
        timestamp_unix_ms: u64,
    ) -> Result<(), SummaryError> {
        self.ensure_active()?;

        if timestamp_unix_ms < self.started_at_unix_ms {
            return Err(SummaryError::InvalidTimestamp);
        }

        let has_failed = self.stages.iter()
            .any(|stage| stage.status == SummaryStatus::Failed);

        let has_interrupted = self.stages.iter()
            .any(|stage| stage.status == SummaryStatus::Interrupted);

        let has_running = self.stages.iter()
            .any(|stage| stage.status == SummaryStatus::Running);

        let has_pending = self.stages.iter()
            .any(|stage| stage.status == SummaryStatus::Pending);

        self.status = if has_failed {
            SummaryStatus::Failed
        } else if has_interrupted || has_running || has_pending {
            SummaryStatus::Interrupted
        } else if self.findings.iter().any(|finding| {
            matches!(
                finding.severity,
                SummarySeverity::Warning
                    | SummarySeverity::Error
                    | SummarySeverity::Critical
            )
        }) {
            SummaryStatus::CompletedWithWarnings
        } else {
            SummaryStatus::Completed
        };

        self.finished_at_unix_ms = Some(timestamp_unix_ms);
        Ok(())
    }

    pub fn duration_ms(&self) -> Option<u64> {
        self.finished_at_unix_ms
            .map(|finished| finished - self.started_at_unix_ms)
    }

    pub fn total_findings(&self) -> u64 {
        self.findings.iter().map(|finding| finding.count).sum()
    }

    pub fn total_findings_by_severity(&self, severity: SummarySeverity) -> u64 {
        self.findings.iter()
            .filter(|finding| finding.severity == severity)
            .map(|finding| finding.count)
            .sum()
    }

    pub fn stage(&self, stage_id: &str) -> Option<&SummaryStage> {
        self.stages.iter().find(|stage| stage.stage_id == stage_id)
    }

    fn find_stage_mut(
        &mut self,
        stage_id: &str,
    ) -> Result<&mut SummaryStage, SummaryError> {
        self.stages.iter_mut()
            .find(|stage| stage.stage_id == stage_id)
            .ok_or_else(|| SummaryError::StageNotFound(stage_id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> AnalysisSummary {
        AnalysisSummary::new("analysis-1", 1_000).unwrap()
    }

    #[test]
    fn creates_summary() {
        let summary = summary();

        assert_eq!(summary.status, SummaryStatus::Pending);
        assert_eq!(summary.duration_ms(), None);
    }

    #[test]
    fn records_binary_identity() {
        let mut summary = summary();

        summary.set_binary_identity(
            Some("sample.exe".into()),
            Some("PE".into()),
            Some("x86_64".into()),
        ).unwrap();

        assert_eq!(summary.binary_format.as_deref(), Some("PE"));
        assert_eq!(summary.architecture.as_deref(), Some("x86_64"));
    }

    #[test]
    fn aggregates_findings() {
        let mut summary = summary();

        summary.add_finding("imports", SummarySeverity::Info, 2).unwrap();
        summary.add_finding("imports", SummarySeverity::Info, 3).unwrap();
        summary.add_finding("warnings", SummarySeverity::Warning, 1).unwrap();

        assert_eq!(summary.total_findings(), 6);
        assert_eq!(
            summary.total_findings_by_severity(SummarySeverity::Info),
            5
        );
    }

    #[test]
    fn rejects_empty_finding_category() {
        let mut summary = summary();

        assert_eq!(
            summary.add_finding("", SummarySeverity::Info, 1),
            Err(SummaryError::EmptyFindingCategory)
        );
    }

    #[test]
    fn tracks_stage_lifecycle() {
        let mut summary = summary();

        summary.add_stage("parsing").unwrap();
        summary.start_stage("parsing").unwrap();
        summary.complete_stage("parsing", 120, Some("success".into())).unwrap();

        assert_eq!(
            summary.stage("parsing").unwrap().status,
            SummaryStatus::Completed
        );
    }

    #[test]
    fn rejects_duplicate_stage() {
        let mut summary = summary();

        summary.add_stage("parsing").unwrap();

        assert_eq!(
            summary.add_stage("parsing"),
            Err(SummaryError::DuplicateStage("parsing".into()))
        );
    }

    #[test]
    fn rejects_invalid_stage_transition() {
        let mut summary = summary();
        summary.add_stage("parsing").unwrap();

        assert_eq!(
            summary.complete_stage("parsing", 20, None),
            Err(SummaryError::InvalidStageTransition("parsing".into()))
        );
    }

    #[test]
    fn finishes_successfully() {
        let mut summary = summary();

        summary.add_stage("parsing").unwrap();
        summary.start_stage("parsing").unwrap();
        summary.complete_stage("parsing", 20, None).unwrap();
        summary.finish(1_500).unwrap();

        assert_eq!(summary.status, SummaryStatus::Completed);
        assert_eq!(summary.duration_ms(), Some(500));
    }

    #[test]
    fn reports_completed_with_warnings() {
        let mut summary = summary();

        summary.add_finding("warnings", SummarySeverity::Warning, 1).unwrap();
        summary.finish(1_200).unwrap();

        assert_eq!(summary.status, SummaryStatus::CompletedWithWarnings);
    }

    #[test]
    fn reports_failed_analysis() {
        let mut summary = summary();

        summary.add_stage("parsing").unwrap();
        summary.start_stage("parsing").unwrap();
        summary.fail_stage("parsing", 30, Some("invalid header".into())).unwrap();
        summary.finish(1_200).unwrap();

        assert_eq!(summary.status, SummaryStatus::Failed);
    }

    #[test]
    fn rejects_updates_after_finish() {
        let mut summary = summary();
        summary.finish(1_200).unwrap();

        assert_eq!(
            summary.record_bytes(10),
            Err(SummaryError::AlreadyFinished)
        );
    }
}
