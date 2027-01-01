use crate::analysis_run_identity::{
    AnalysisRunId,
    AnalysisRunIdentity,
};
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunRecord {
    pub identity: AnalysisRunIdentity,
    pub outcome: AnalysisRunOutcome,
    pub duration_ms: u64,
    pub completed_at_unix_ms: u64,
    pub summary: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunHistory {
    records: Vec<AnalysisRunRecord>,
    maximum_records: Option<usize>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunHistoryError {
    #[error("maximum history capacity cannot be zero")]
    ZeroCapacity,

    #[error("analysis run already exists in history")]
    DuplicateRun,

    #[error("run completion timestamp precedes creation timestamp")]
    InvalidTimestamp,

    #[error("run summary cannot be empty")]
    EmptySummary,

    #[error("history contains an invalid record")]
    InvalidRecord,
}

impl Default for AnalysisRunHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalysisRunHistory {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            maximum_records: None,
        }
    }

    pub fn with_capacity(
        maximum_records: usize,
    ) -> Result<Self, RunHistoryError> {
        if maximum_records == 0 {
            return Err(RunHistoryError::ZeroCapacity);
        }

        Ok(Self {
            records: Vec::new(),
            maximum_records: Some(maximum_records),
        })
    }

    pub fn record(
        &mut self,
        record: AnalysisRunRecord,
    ) -> Result<(), RunHistoryError> {
        record.identity
            .validate()
            .map_err(|_| RunHistoryError::InvalidRecord)?;

        if record.completed_at_unix_ms
            < record.identity.created_at_unix_ms
        {
            return Err(RunHistoryError::InvalidTimestamp);
        }

        if record.summary.as_ref()
            .is_some_and(|summary| summary.trim().is_empty())
        {
            return Err(RunHistoryError::EmptySummary);
        }

        if self.records.iter().any(|existing| {
            existing.identity.id == record.identity.id
        }) {
            return Err(RunHistoryError::DuplicateRun);
        }

        self.records.push(record);

        if let Some(maximum) = self.maximum_records {
            if self.records.len() > maximum {
                self.records.remove(0);
            }
        }

        Ok(())
    }

    pub fn get(
        &self,
        id: &AnalysisRunId,
    ) -> Option<&AnalysisRunRecord> {
        self.records
            .iter()
            .find(|record| &record.identity.id == id)
    }

    pub fn records(&self) -> &[AnalysisRunRecord] {
        &self.records
    }

    pub fn successful_runs(&self) -> Vec<&AnalysisRunRecord> {
        self.records
            .iter()
            .filter(|record| {
                record.outcome == AnalysisRunOutcome::Successful
            })
            .collect()
    }

    pub fn failed_runs(&self) -> Vec<&AnalysisRunRecord> {
        self.records
            .iter()
            .filter(|record| {
                record.outcome == AnalysisRunOutcome::Failed
            })
            .collect()
    }

    pub fn total_duration_ms(&self) -> Option<u64> {
        self.records.iter().try_fold(0_u64, |total, record| {
            total.checked_add(record.duration_ms)
        })
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }

    pub fn validate(&self) -> Result<(), RunHistoryError> {
        if self.maximum_records == Some(0) {
            return Err(RunHistoryError::ZeroCapacity);
        }

        if self.maximum_records
            .is_some_and(|maximum| self.records.len() > maximum)
        {
            return Err(RunHistoryError::InvalidRecord);
        }

        let mut ids = HashSet::new();

        for record in &self.records {
            record.identity
                .validate()
                .map_err(|_| RunHistoryError::InvalidRecord)?;

            if record.completed_at_unix_ms
                < record.identity.created_at_unix_ms
            {
                return Err(RunHistoryError::InvalidTimestamp);
            }

            if record.summary.as_ref()
                .is_some_and(|summary| summary.trim().is_empty())
            {
                return Err(RunHistoryError::EmptySummary);
            }

            if !ids.insert(record.identity.id.clone()) {
                return Err(RunHistoryError::DuplicateRun);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        id: &str,
        sequence: u64,
        outcome: AnalysisRunOutcome,
    ) -> AnalysisRunRecord {
        AnalysisRunRecord {
            identity: AnalysisRunIdentity::new(
                AnalysisRunId::new(id).unwrap(),
                sequence,
                1_000,
            ).unwrap(),
            outcome,
            duration_ms: 500,
            completed_at_unix_ms: 1_500,
            summary: Some("Analysis completed.".to_string()),
        }
    }

    #[test]
    fn records_and_retrieves_runs() {
        let mut history = AnalysisRunHistory::new();
        let value = record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        );
        let id = value.identity.id.clone();

        history.record(value).unwrap();

        assert_eq!(history.len(), 1);
        assert!(history.get(&id).is_some());
        assert!(history.validate().is_ok());
    }

    #[test]
    fn rejects_duplicate_runs() {
        let mut history = AnalysisRunHistory::new();

        history.record(record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        assert_eq!(
            history.record(record(
                "run-001",
                2,
                AnalysisRunOutcome::Failed,
            )),
            Err(RunHistoryError::DuplicateRun)
        );
    }

    #[test]
    fn enforces_history_capacity() {
        let mut history = AnalysisRunHistory::with_capacity(2).unwrap();

        history.record(record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history.record(record(
            "run-002",
            2,
            AnalysisRunOutcome::Failed,
        )).unwrap();

        history.record(record(
            "run-003",
            3,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        assert_eq!(history.len(), 2);
        assert!(history.get(
            &AnalysisRunId::new("run-001").unwrap()
        ).is_none());
    }

    #[test]
    fn filters_successful_and_failed_runs() {
        let mut history = AnalysisRunHistory::new();

        history.record(record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history.record(record(
            "run-002",
            2,
            AnalysisRunOutcome::Failed,
        )).unwrap();

        assert_eq!(history.successful_runs().len(), 1);
        assert_eq!(history.failed_runs().len(), 1);
    }

    #[test]
    fn calculates_total_duration() {
        let mut history = AnalysisRunHistory::new();

        history.record(record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history.record(record(
            "run-002",
            2,
            AnalysisRunOutcome::Failed,
        )).unwrap();

        assert_eq!(history.total_duration_ms(), Some(1_000));
    }

    #[test]
    fn rejects_invalid_completion_timestamp() {
        let mut history = AnalysisRunHistory::new();
        let mut value = record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        );

        value.completed_at_unix_ms = 500;

        assert_eq!(
            history.record(value),
            Err(RunHistoryError::InvalidTimestamp)
        );
    }

    #[test]
    fn rejects_zero_capacity() {
        assert_eq!(
            AnalysisRunHistory::with_capacity(0),
            Err(RunHistoryError::ZeroCapacity)
        );
    }

    #[test]
    fn clears_history() {
        let mut history = AnalysisRunHistory::new();

        history.record(record(
            "run-001",
            1,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history.clear();

        assert!(history.is_empty());
        assert!(history.validate().is_ok());
    }
}
