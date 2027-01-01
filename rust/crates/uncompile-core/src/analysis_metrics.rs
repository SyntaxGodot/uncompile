use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageMetrics {
    pub stage_id: String,
    pub execution_count: u64,
    pub total_duration_ms: u64,
    pub min_duration_ms: Option<u64>,
    pub max_duration_ms: Option<u64>,
    pub failed_count: u64,
    pub skipped_count: u64,
}

impl StageMetrics {
    pub fn new(stage_id: impl Into<String>) -> Self {
        Self {
            stage_id: stage_id.into(),
            execution_count: 0,
            total_duration_ms: 0,
            min_duration_ms: None,
            max_duration_ms: None,
            failed_count: 0,
            skipped_count: 0,
        }
    }

    pub fn average_duration_ms(&self) -> Option<f64> {
        if self.execution_count == 0 {
            None
        } else {
            Some(self.total_duration_ms as f64 / self.execution_count as f64)
        }
    }

    fn record_success(&mut self, duration_ms: u64) -> Result<(), MetricsError> {
        self.execution_count = self.execution_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;

        self.total_duration_ms = self.total_duration_ms
            .checked_add(duration_ms)
            .ok_or(MetricsError::CounterOverflow)?;

        self.min_duration_ms = Some(
            self.min_duration_ms
                .map_or(duration_ms, |current| current.min(duration_ms)),
        );

        self.max_duration_ms = Some(
            self.max_duration_ms
                .map_or(duration_ms, |current| current.max(duration_ms)),
        );

        Ok(())
    }

    fn record_failure(&mut self) -> Result<(), MetricsError> {
        self.failed_count = self.failed_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    fn record_skip(&mut self) -> Result<(), MetricsError> {
        self.skipped_count = self.skipped_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisMetrics {
    pub analysis_id: String,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
    pub bytes_processed: u64,
    pub files_processed: u64,
    pub findings_count: u64,
    pub warnings_count: u64,
    pub errors_count: u64,
    pub stages: HashMap<String, StageMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetricsError {
    #[error("analysis identifier cannot be empty")]
    EmptyAnalysisId,

    #[error("stage identifier cannot be empty")]
    EmptyStageId,

    #[error("analysis has already been finished")]
    AlreadyFinished,

    #[error("finish timestamp precedes start timestamp")]
    InvalidDuration,

    #[error("metric counter overflow")]
    CounterOverflow,

    #[error("stage metrics do not exist: {0}")]
    StageNotFound(String),
}

impl AnalysisMetrics {
    pub fn new(
        analysis_id: impl Into<String>,
        started_at_unix_ms: u64,
    ) -> Result<Self, MetricsError> {
        let analysis_id = analysis_id.into();

        if analysis_id.trim().is_empty() {
            return Err(MetricsError::EmptyAnalysisId);
        }

        Ok(Self {
            analysis_id,
            started_at_unix_ms,
            finished_at_unix_ms: None,
            bytes_processed: 0,
            files_processed: 0,
            findings_count: 0,
            warnings_count: 0,
            errors_count: 0,
            stages: HashMap::new(),
        })
    }

    fn ensure_active(&self) -> Result<(), MetricsError> {
        if self.finished_at_unix_ms.is_some() {
            Err(MetricsError::AlreadyFinished)
        } else {
            Ok(())
        }
    }

    pub fn record_bytes(&mut self, amount: u64) -> Result<(), MetricsError> {
        self.ensure_active()?;
        self.bytes_processed = self.bytes_processed
            .checked_add(amount)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    pub fn record_file(&mut self) -> Result<(), MetricsError> {
        self.ensure_active()?;
        self.files_processed = self.files_processed
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    pub fn record_finding(&mut self) -> Result<(), MetricsError> {
        self.ensure_active()?;
        self.findings_count = self.findings_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    pub fn record_warning(&mut self) -> Result<(), MetricsError> {
        self.ensure_active()?;
        self.warnings_count = self.warnings_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    pub fn record_error(&mut self) -> Result<(), MetricsError> {
        self.ensure_active()?;
        self.errors_count = self.errors_count
            .checked_add(1)
            .ok_or(MetricsError::CounterOverflow)?;
        Ok(())
    }

    pub fn record_stage_success(
        &mut self,
        stage_id: &str,
        duration_ms: u64,
    ) -> Result<(), MetricsError> {
        self.ensure_active()?;
        let stage = self.get_or_create_stage(stage_id)?;
        stage.record_success(duration_ms)
    }

    pub fn record_stage_failure(
        &mut self,
        stage_id: &str,
    ) -> Result<(), MetricsError> {
        self.ensure_active()?;
        let stage = self.get_or_create_stage(stage_id)?;
        stage.record_failure()
    }

    pub fn record_stage_skip(
        &mut self,
        stage_id: &str,
    ) -> Result<(), MetricsError> {
        self.ensure_active()?;
        let stage = self.get_or_create_stage(stage_id)?;
        stage.record_skip()
    }

    fn get_or_create_stage(
        &mut self,
        stage_id: &str,
    ) -> Result<&mut StageMetrics, MetricsError> {
        if stage_id.trim().is_empty() {
            return Err(MetricsError::EmptyStageId);
        }

        Ok(self
            .stages
            .entry(stage_id.to_string())
            .or_insert_with(|| StageMetrics::new(stage_id)))
    }

    pub fn finish(&mut self, finished_at_unix_ms: u64) -> Result<(), MetricsError> {
        self.ensure_active()?;

        if finished_at_unix_ms < self.started_at_unix_ms {
            return Err(MetricsError::InvalidDuration);
        }

        self.finished_at_unix_ms = Some(finished_at_unix_ms);
        Ok(())
    }

    pub fn duration_ms(&self) -> Option<u64> {
        self.finished_at_unix_ms
            .map(|finished| finished - self.started_at_unix_ms)
    }

    pub fn stage(&self, stage_id: &str) -> Option<&StageMetrics> {
        self.stages.get(stage_id)
    }

    pub fn total_stage_failures(&self) -> u64 {
        self.stages
            .values()
            .map(|stage| stage.failed_count)
            .sum()
    }

    pub fn total_stage_skips(&self) -> u64 {
        self.stages
            .values()
            .map(|stage| stage.skipped_count)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics() -> AnalysisMetrics {
        AnalysisMetrics::new("analysis-1", 1_000).unwrap()
    }

    #[test]
    fn creates_metrics() {
        let metrics = metrics();

        assert_eq!(metrics.analysis_id, "analysis-1");
        assert_eq!(metrics.duration_ms(), None);
    }

    #[test]
    fn records_general_counters() {
        let mut metrics = metrics();

        metrics.record_bytes(4096).unwrap();
        metrics.record_file().unwrap();
        metrics.record_finding().unwrap();
        metrics.record_warning().unwrap();
        metrics.record_error().unwrap();

        assert_eq!(metrics.bytes_processed, 4096);
        assert_eq!(metrics.files_processed, 1);
        assert_eq!(metrics.findings_count, 1);
        assert_eq!(metrics.warnings_count, 1);
        assert_eq!(metrics.errors_count, 1);
    }

    #[test]
    fn records_stage_duration_statistics() {
        let mut metrics = metrics();

        metrics.record_stage_success("parsing", 20).unwrap();
        metrics.record_stage_success("parsing", 40).unwrap();
        metrics.record_stage_success("parsing", 30).unwrap();

        let stage = metrics.stage("parsing").unwrap();

        assert_eq!(stage.execution_count, 3);
        assert_eq!(stage.total_duration_ms, 90);
        assert_eq!(stage.min_duration_ms, Some(20));
        assert_eq!(stage.max_duration_ms, Some(40));
        assert_eq!(stage.average_duration_ms(), Some(30.0));
    }

    #[test]
    fn records_stage_failures_and_skips() {
        let mut metrics = metrics();

        metrics.record_stage_failure("imports").unwrap();
        metrics.record_stage_failure("imports").unwrap();
        metrics.record_stage_skip("exports").unwrap();

        assert_eq!(metrics.total_stage_failures(), 2);
        assert_eq!(metrics.total_stage_skips(), 1);
    }

    #[test]
    fn finishes_analysis_and_calculates_duration() {
        let mut metrics = metrics();

        metrics.finish(1_500).unwrap();

        assert_eq!(metrics.duration_ms(), Some(500));
    }

    #[test]
    fn rejects_finish_before_start() {
        let mut metrics = metrics();

        assert_eq!(
            metrics.finish(999),
            Err(MetricsError::InvalidDuration)
        );
    }

    #[test]
    fn rejects_updates_after_finish() {
        let mut metrics = metrics();
        metrics.finish(1_500).unwrap();

        assert_eq!(
            metrics.record_bytes(100),
            Err(MetricsError::AlreadyFinished)
        );
    }

    #[test]
    fn rejects_empty_stage_identifier() {
        let mut metrics = metrics();

        assert_eq!(
            metrics.record_stage_success("", 10),
            Err(MetricsError::EmptyStageId)
        );
    }

    #[test]
    fn rejects_empty_analysis_identifier() {
        assert!(matches!(
            AnalysisMetrics::new(" ", 100),
            Err(MetricsError::EmptyAnalysisId)
        ));
    }

    #[test]
    fn rejects_second_finish() {
        let mut metrics = metrics();
        metrics.finish(1_500).unwrap();

        assert_eq!(
            metrics.finish(1_600),
            Err(MetricsError::AlreadyFinished)
        );
    }
}
