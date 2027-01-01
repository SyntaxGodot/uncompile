use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisRunOutcome {
    Successful,
    Failed,
    Interrupted,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunStatistics {
    pub total_runs: u64,
    pub successful_runs: u64,
    pub failed_runs: u64,
    pub interrupted_runs: u64,
    pub cancelled_runs: u64,
    pub total_duration_ms: u64,
    pub minimum_duration_ms: Option<u64>,
    pub maximum_duration_ms: Option<u64>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunStatisticsError {
    #[error("statistics counter overflow")]
    CounterOverflow,

    #[error("statistics duration overflow")]
    DurationOverflow,

    #[error("statistics invariants are invalid")]
    InvalidStatistics,
}

impl Default for AnalysisRunStatistics {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalysisRunStatistics {
    pub fn new() -> Self {
        Self {
            total_runs: 0,
            successful_runs: 0,
            failed_runs: 0,
            interrupted_runs: 0,
            cancelled_runs: 0,
            total_duration_ms: 0,
            minimum_duration_ms: None,
            maximum_duration_ms: None,
        }
    }

    pub fn record(
        &mut self,
        outcome: AnalysisRunOutcome,
        duration_ms: u64,
    ) -> Result<(), RunStatisticsError> {
        let next_total = self.total_runs
            .checked_add(1)
            .ok_or(RunStatisticsError::CounterOverflow)?;

        let next_duration = self.total_duration_ms
            .checked_add(duration_ms)
            .ok_or(RunStatisticsError::DurationOverflow)?;

        let next_outcome = match outcome {
            AnalysisRunOutcome::Successful => self.successful_runs
                .checked_add(1)
                .ok_or(RunStatisticsError::CounterOverflow)?,
            AnalysisRunOutcome::Failed => self.failed_runs
                .checked_add(1)
                .ok_or(RunStatisticsError::CounterOverflow)?,
            AnalysisRunOutcome::Interrupted => self.interrupted_runs
                .checked_add(1)
                .ok_or(RunStatisticsError::CounterOverflow)?,
            AnalysisRunOutcome::Cancelled => self.cancelled_runs
                .checked_add(1)
                .ok_or(RunStatisticsError::CounterOverflow)?,
        };

        self.total_runs = next_total;
        self.total_duration_ms = next_duration;

        match outcome {
            AnalysisRunOutcome::Successful => self.successful_runs = next_outcome,
            AnalysisRunOutcome::Failed => self.failed_runs = next_outcome,
            AnalysisRunOutcome::Interrupted => self.interrupted_runs = next_outcome,
            AnalysisRunOutcome::Cancelled => self.cancelled_runs = next_outcome,
        }

        self.minimum_duration_ms = Some(
            self.minimum_duration_ms
                .map_or(duration_ms, |current| current.min(duration_ms)),
        );

        self.maximum_duration_ms = Some(
            self.maximum_duration_ms
                .map_or(duration_ms, |current| current.max(duration_ms)),
        );

        Ok(())
    }

    pub fn success_rate_percent(&self) -> f64 {
        if self.total_runs == 0 {
            return 0.0;
        }

        self.successful_runs as f64 * 100.0 / self.total_runs as f64
    }

    pub fn average_duration_ms(&self) -> Option<f64> {
        if self.total_runs == 0 {
            None
        } else {
            Some(self.total_duration_ms as f64 / self.total_runs as f64)
        }
    }

    pub fn completed_runs(&self) -> u64 {
        self.successful_runs
            .saturating_add(self.failed_runs)
    }

    pub fn unsuccessful_runs(&self) -> u64 {
        self.failed_runs
            .saturating_add(self.interrupted_runs)
            .saturating_add(self.cancelled_runs)
    }

    pub fn validate(&self) -> Result<(), RunStatisticsError> {
        let recorded = self.successful_runs
            .checked_add(self.failed_runs)
            .and_then(|value| value.checked_add(self.interrupted_runs))
            .and_then(|value| value.checked_add(self.cancelled_runs))
            .ok_or(RunStatisticsError::CounterOverflow)?;

        if recorded != self.total_runs {
            return Err(RunStatisticsError::InvalidStatistics);
        }

        if self.total_runs == 0 {
            if self.total_duration_ms != 0
                || self.minimum_duration_ms.is_some()
                || self.maximum_duration_ms.is_some()
            {
                return Err(RunStatisticsError::InvalidStatistics);
            }
        } else {
            let minimum = self.minimum_duration_ms
                .ok_or(RunStatisticsError::InvalidStatistics)?;

            let maximum = self.maximum_duration_ms
                .ok_or(RunStatisticsError::InvalidStatistics)?;

            if minimum > maximum || maximum > self.total_duration_ms {
                return Err(RunStatisticsError::InvalidStatistics);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_successful_runs() {
        let mut stats = AnalysisRunStatistics::new();

        stats.record(AnalysisRunOutcome::Successful, 100).unwrap();
        stats.record(AnalysisRunOutcome::Successful, 200).unwrap();

        assert_eq!(stats.total_runs, 2);
        assert_eq!(stats.successful_runs, 2);
        assert_eq!(stats.total_duration_ms, 300);
        assert_eq!(stats.success_rate_percent(), 100.0);
        assert!(stats.validate().is_ok());
    }

    #[test]
    fn records_mixed_outcomes() {
        let mut stats = AnalysisRunStatistics::new();

        stats.record(AnalysisRunOutcome::Successful, 100).unwrap();
        stats.record(AnalysisRunOutcome::Failed, 200).unwrap();
        stats.record(AnalysisRunOutcome::Interrupted, 300).unwrap();
        stats.record(AnalysisRunOutcome::Cancelled, 400).unwrap();

        assert_eq!(stats.total_runs, 4);
        assert_eq!(stats.successful_runs, 1);
        assert_eq!(stats.failed_runs, 1);
        assert_eq!(stats.interrupted_runs, 1);
        assert_eq!(stats.cancelled_runs, 1);
        assert_eq!(stats.success_rate_percent(), 25.0);
        assert!(stats.validate().is_ok());
    }

    #[test]
    fn calculates_duration_statistics() {
        let mut stats = AnalysisRunStatistics::new();

        stats.record(AnalysisRunOutcome::Successful, 120).unwrap();
        stats.record(AnalysisRunOutcome::Failed, 300).unwrap();
        stats.record(AnalysisRunOutcome::Successful, 180).unwrap();

        assert_eq!(stats.minimum_duration_ms, Some(120));
        assert_eq!(stats.maximum_duration_ms, Some(300));
        assert_eq!(stats.average_duration_ms(), Some(200.0));
    }

    #[test]
    fn handles_empty_statistics() {
        let stats = AnalysisRunStatistics::new();

        assert_eq!(stats.success_rate_percent(), 0.0);
        assert_eq!(stats.average_duration_ms(), None);
        assert_eq!(stats.completed_runs(), 0);
        assert!(stats.validate().is_ok());
    }

    #[test]
    fn rejects_counter_overflow_without_mutation() {
        let mut stats = AnalysisRunStatistics::new();
        stats.total_runs = u64::MAX;

        let before = stats.clone();

        assert_eq!(
            stats.record(AnalysisRunOutcome::Successful, 10),
            Err(RunStatisticsError::CounterOverflow)
        );

        assert_eq!(stats, before);
    }

    #[test]
    fn rejects_duration_overflow_without_mutation() {
        let mut stats = AnalysisRunStatistics::new();
        stats.total_duration_ms = u64::MAX;

        let before = stats.clone();

        assert_eq!(
            stats.record(AnalysisRunOutcome::Successful, 1),
            Err(RunStatisticsError::DurationOverflow)
        );

        assert_eq!(stats, before);
    }

    #[test]
    fn detects_invalid_statistics() {
        let mut stats = AnalysisRunStatistics::new();
        stats.total_runs = 5;

        assert_eq!(
            stats.validate(),
            Err(RunStatisticsError::InvalidStatistics)
        );
    }
}
