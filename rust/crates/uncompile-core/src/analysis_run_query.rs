use crate::analysis_run_history::{
    AnalysisRunHistory,
    AnalysisRunRecord,
};
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunQueryOrder {
    OldestFirst,
    NewestFirst,
    ShortestFirst,
    LongestFirst,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunQuery {
    pub outcome: Option<AnalysisRunOutcome>,
    pub minimum_duration_ms: Option<u64>,
    pub maximum_duration_ms: Option<u64>,
    pub minimum_sequence: Option<u64>,
    pub maximum_sequence: Option<u64>,
    pub order: RunQueryOrder,
    pub limit: Option<usize>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunQueryError {
    #[error("minimum duration exceeds maximum duration")]
    InvalidDurationRange,

    #[error("minimum sequence exceeds maximum sequence")]
    InvalidSequenceRange,

    #[error("query limit cannot be zero")]
    ZeroLimit,
}

impl Default for AnalysisRunQuery {
    fn default() -> Self {
        Self {
            outcome: None,
            minimum_duration_ms: None,
            maximum_duration_ms: None,
            minimum_sequence: None,
            maximum_sequence: None,
            order: RunQueryOrder::OldestFirst,
            limit: None,
        }
    }
}

impl AnalysisRunQuery {
    pub fn validate(&self) -> Result<(), RunQueryError> {
        if let (Some(minimum), Some(maximum)) =
            (self.minimum_duration_ms, self.maximum_duration_ms)
        {
            if minimum > maximum {
                return Err(RunQueryError::InvalidDurationRange);
            }
        }

        if let (Some(minimum), Some(maximum)) =
            (self.minimum_sequence, self.maximum_sequence)
        {
            if minimum > maximum {
                return Err(RunQueryError::InvalidSequenceRange);
            }
        }

        if self.limit == Some(0) {
            return Err(RunQueryError::ZeroLimit);
        }

        Ok(())
    }

    pub fn execute<'a>(
        &self,
        history: &'a AnalysisRunHistory,
    ) -> Result<Vec<&'a AnalysisRunRecord>, RunQueryError> {
        self.validate()?;

        let mut results: Vec<&AnalysisRunRecord> = history
            .records()
            .iter()
            .filter(|record| {
                self.outcome.is_none_or(|outcome| {
                    record.outcome == outcome
                })
            })
            .filter(|record| {
                self.minimum_duration_ms.is_none_or(|minimum| {
                    record.duration_ms >= minimum
                })
            })
            .filter(|record| {
                self.maximum_duration_ms.is_none_or(|maximum| {
                    record.duration_ms <= maximum
                })
            })
            .filter(|record| {
                self.minimum_sequence.is_none_or(|minimum| {
                    record.identity.sequence >= minimum
                })
            })
            .filter(|record| {
                self.maximum_sequence.is_none_or(|maximum| {
                    record.identity.sequence <= maximum
                })
            })
            .collect();

        match self.order {
            RunQueryOrder::OldestFirst => {
                results.sort_by_key(|record| {
                    (record.identity.created_at_unix_ms, record.identity.sequence)
                });
            }
            RunQueryOrder::NewestFirst => {
                results.sort_by_key(|record| {
                    std::cmp::Reverse((
                        record.identity.created_at_unix_ms,
                        record.identity.sequence,
                    ))
                });
            }
            RunQueryOrder::ShortestFirst => {
                results.sort_by_key(|record| {
                    (record.duration_ms, record.identity.sequence)
                });
            }
            RunQueryOrder::LongestFirst => {
                results.sort_by_key(|record| {
                    std::cmp::Reverse((
                        record.duration_ms,
                        record.identity.sequence,
                    ))
                });
            }
        }

        if let Some(limit) = self.limit {
            results.truncate(limit);
        }

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunRecord;
    use crate::analysis_run_identity::{
        AnalysisRunId,
        AnalysisRunIdentity,
    };

    fn record(
        id: &str,
        sequence: u64,
        duration_ms: u64,
        outcome: AnalysisRunOutcome,
    ) -> AnalysisRunRecord {
        AnalysisRunRecord {
            identity: AnalysisRunIdentity::new(
                AnalysisRunId::new(id).unwrap(),
                sequence,
                sequence * 1_000,
            ).unwrap(),
            outcome,
            duration_ms,
            completed_at_unix_ms: sequence * 1_000 + duration_ms,
            summary: None,
        }
    }

    fn history() -> AnalysisRunHistory {
        let mut history = AnalysisRunHistory::new();

        history.record(record(
            "run-001",
            1,
            100,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history.record(record(
            "run-002",
            2,
            300,
            AnalysisRunOutcome::Failed,
        )).unwrap();

        history.record(record(
            "run-003",
            3,
            200,
            AnalysisRunOutcome::Successful,
        )).unwrap();

        history
    }

    #[test]
    fn filters_by_outcome() {
        let query = AnalysisRunQuery {
            outcome: Some(AnalysisRunOutcome::Successful),
            ..Default::default()
        };

        let results = query.execute(&history()).unwrap();

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|record| {
            record.outcome == AnalysisRunOutcome::Successful
        }));
    }

    #[test]
    fn filters_by_duration_range() {
        let query = AnalysisRunQuery {
            minimum_duration_ms: Some(150),
            maximum_duration_ms: Some(250),
            ..Default::default()
        };

        let results = query.execute(&history()).unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].duration_ms, 200);
    }

    #[test]
    fn filters_by_sequence_range() {
        let query = AnalysisRunQuery {
            minimum_sequence: Some(2),
            maximum_sequence: Some(3),
            ..Default::default()
        };

        let results = query.execute(&history()).unwrap();

        assert_eq!(results.len(), 2);
    }

    #[test]
    fn orders_by_duration() {
        let query = AnalysisRunQuery {
            order: RunQueryOrder::LongestFirst,
            ..Default::default()
        };

        let results = query.execute(&history()).unwrap();

        assert_eq!(results[0].duration_ms, 300);
        assert_eq!(results[1].duration_ms, 200);
        assert_eq!(results[2].duration_ms, 100);
    }

    #[test]
    fn applies_result_limit() {
        let query = AnalysisRunQuery {
            limit: Some(2),
            ..Default::default()
        };

        assert_eq!(query.execute(&history()).unwrap().len(), 2);
    }

    #[test]
    fn rejects_invalid_duration_range() {
        let query = AnalysisRunQuery {
            minimum_duration_ms: Some(500),
            maximum_duration_ms: Some(100),
            ..Default::default()
        };

        assert_eq!(
            query.execute(&history()),
            Err(RunQueryError::InvalidDurationRange)
        );
    }

    #[test]
    fn rejects_zero_limit() {
        let query = AnalysisRunQuery {
            limit: Some(0),
            ..Default::default()
        };

        assert_eq!(
            query.execute(&history()),
            Err(RunQueryError::ZeroLimit)
        );
    }
}
