use crate::analysis_run_history::AnalysisRunHistory;
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunOutcomeSummary {
    pub successful: usize,
    pub failed: usize,
    pub interrupted: usize,
    pub cancelled: usize,
}

impl RunOutcomeSummary {
    pub fn total(&self) -> usize {
        self.successful
            .saturating_add(self.failed)
            .saturating_add(self.interrupted)
            .saturating_add(self.cancelled)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LatestRunSummary {
    pub run_id: String,
    pub outcome: AnalysisRunOutcome,
    pub duration_ms: u64,
    pub completed_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnalysisRunDashboard {
    pub total_runs: usize,
    pub outcomes: RunOutcomeSummary,
    pub average_duration_ms: Option<f64>,
    pub minimum_duration_ms: Option<u64>,
    pub maximum_duration_ms: Option<u64>,
    pub success_rate_percent: f64,
    pub failure_rate_percent: f64,
    pub latest_run: Option<LatestRunSummary>,
}

impl AnalysisRunDashboard {
    pub fn from_history(history: &AnalysisRunHistory) -> Self {
        let records = history.records();

        let mut outcomes = RunOutcomeSummary {
            successful: 0,
            failed: 0,
            interrupted: 0,
            cancelled: 0,
        };

        let mut total_duration: u128 = 0;
        let mut minimum_duration: Option<u64> = None;
        let mut maximum_duration: Option<u64> = None;

        for record in records {
            match record.outcome {
                AnalysisRunOutcome::Successful => outcomes.successful += 1,
                AnalysisRunOutcome::Failed => outcomes.failed += 1,
                AnalysisRunOutcome::Interrupted => outcomes.interrupted += 1,
                AnalysisRunOutcome::Cancelled => outcomes.cancelled += 1,
            }

            total_duration += record.duration_ms as u128;

            minimum_duration = Some(
                minimum_duration
                    .map_or(record.duration_ms, |value| {
                        value.min(record.duration_ms)
                    })
            );

            maximum_duration = Some(
                maximum_duration
                    .map_or(record.duration_ms, |value| {
                        value.max(record.duration_ms)
                    })
            );
        }

        let total_runs = records.len();

        let average_duration_ms = if total_runs == 0 {
            None
        } else {
            Some(total_duration as f64 / total_runs as f64)
        };

        let success_rate_percent = if total_runs == 0 {
            0.0
        } else {
            outcomes.successful as f64 * 100.0 / total_runs as f64
        };

        let failure_rate_percent = if total_runs == 0 {
            0.0
        } else {
            outcomes.failed as f64 * 100.0 / total_runs as f64
        };

        let latest_run = records.last().map(|record| {
            LatestRunSummary {
                run_id: record.identity.id.to_string(),
                outcome: record.outcome,
                duration_ms: record.duration_ms,
                completed_at_unix_ms: record.completed_at_unix_ms,
            }
        });

        Self {
            total_runs,
            outcomes,
            average_duration_ms,
            minimum_duration_ms: minimum_duration,
            maximum_duration_ms: maximum_duration,
            success_rate_percent,
            failure_rate_percent,
            latest_run,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_runs == 0
    }

    pub fn validate(&self) -> bool {
        self.outcomes.total() == self.total_runs
            && self.success_rate_percent.is_finite()
            && self.failure_rate_percent.is_finite()
            && (0.0..=100.0).contains(&self.success_rate_percent)
            && (0.0..=100.0).contains(&self.failure_rate_percent)
            && self.average_duration_ms
                .is_none_or(|value| value.is_finite() && value >= 0.0)
            && (self.total_runs == 0) == self.latest_run.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunHistory;

    #[test]
    fn empty_history_has_empty_dashboard() {
        let history = AnalysisRunHistory::new();
        let dashboard = AnalysisRunDashboard::from_history(&history);

        assert_eq!(dashboard.total_runs, 0);
        assert!(dashboard.is_empty());
        assert_eq!(dashboard.average_duration_ms, None);
        assert!(dashboard.latest_run.is_none());
        assert!(dashboard.validate());
    }

    #[test]
    fn dashboard_rates_are_bounded() {
        let history = AnalysisRunHistory::new();
        let dashboard = AnalysisRunDashboard::from_history(&history);

        assert!((0.0..=100.0).contains(&dashboard.success_rate_percent));
        assert!((0.0..=100.0).contains(&dashboard.failure_rate_percent));
    }
}
