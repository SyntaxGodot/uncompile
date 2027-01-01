use crate::analysis_run_history::AnalysisRunHistory;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRetentionPolicy {
    pub maximum_records: Option<usize>,
    pub maximum_age_ms: Option<u64>,
}

impl Default for RunRetentionPolicy {
    fn default() -> Self {
        Self {
            maximum_records: Some(1_000),
            maximum_age_ms: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRetentionSummary {
    pub records_before: usize,
    pub records_after: usize,
    pub removed_by_age: usize,
    pub removed_by_count: usize,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunRetentionError {
    #[error("retention policy must define at least one limit")]
    EmptyPolicy,
}

impl RunRetentionPolicy {
    pub fn validate(&self) -> Result<(), RunRetentionError> {
        if self.maximum_records.is_none() && self.maximum_age_ms.is_none() {
            return Err(RunRetentionError::EmptyPolicy);
        }

        Ok(())
    }
}

impl RunRetentionSummary {
    pub fn total_removed(&self) -> usize {
        self.records_before.saturating_sub(self.records_after)
    }
}

pub fn evaluate_retention(
    history: &AnalysisRunHistory,
    policy: &RunRetentionPolicy,
    now_unix_ms: u64,
) -> Result<RunRetentionSummary, RunRetentionError> {
    policy.validate()?;

    let records = history.records();
    let records_before = records.len();

    let age_retained = records.iter()
        .filter(|record| {
            match policy.maximum_age_ms {
                Some(maximum_age) => {
                    now_unix_ms.saturating_sub(
                        record.completed_at_unix_ms
                    ) <= maximum_age
                }
                None => true,
            }
        })
        .count();

    let records_after = policy.maximum_records
        .map_or(age_retained, |maximum| age_retained.min(maximum));

    let removed_by_age = records_before - age_retained;
    let removed_by_count = age_retained - records_after;

    Ok(RunRetentionSummary {
        records_before,
        records_after,
        removed_by_age,
        removed_by_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_policy() {
        let policy = RunRetentionPolicy {
            maximum_records: None,
            maximum_age_ms: None,
        };

        assert_eq!(
            policy.validate(),
            Err(RunRetentionError::EmptyPolicy)
        );
    }

    #[test]
    fn accepts_count_only_policy() {
        let policy = RunRetentionPolicy {
            maximum_records: Some(100),
            maximum_age_ms: None,
        };

        assert!(policy.validate().is_ok());
    }

    #[test]
    fn empty_history_has_no_removals() {
        let history = AnalysisRunHistory::new();

        let summary = evaluate_retention(
            &history,
            &RunRetentionPolicy::default(),
            10_000,
        ).unwrap();

        assert_eq!(summary.records_before, 0);
        assert_eq!(summary.records_after, 0);
        assert_eq!(summary.total_removed(), 0);
    }

    #[test]
    fn age_retention_handles_future_timestamps() {
        let history = AnalysisRunHistory::new();

        let policy = RunRetentionPolicy {
            maximum_records: None,
            maximum_age_ms: Some(100),
        };

        let summary = evaluate_retention(
            &history,
            &policy,
            1_000,
        ).unwrap();

        assert_eq!(summary.removed_by_age, 0);
    }
}
