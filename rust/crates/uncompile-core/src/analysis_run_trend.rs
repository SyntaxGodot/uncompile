use crate::analysis_run_history::AnalysisRunHistory;
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrendDirection {
    Increasing,
    Decreasing,
    Stable,
    InsufficientData,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnalysisRunTrend {
    pub sample_count: usize,
    pub average_duration_ms: Option<f64>,
    pub duration_direction: TrendDirection,
    pub success_rate_percent: f64,
    pub failure_rate_percent: f64,
    pub duration_moving_average_ms: Vec<f64>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunTrendError {
    #[error("moving-average window must be greater than zero")]
    InvalidWindow,

    #[error("trend threshold must be finite and non-negative")]
    InvalidThreshold,
}

impl AnalysisRunTrend {
    pub fn calculate(
        history: &AnalysisRunHistory,
        window: usize,
        threshold_ms: f64,
    ) -> Result<Self, RunTrendError> {
        if window == 0 {
            return Err(RunTrendError::InvalidWindow);
        }

        if !threshold_ms.is_finite() || threshold_ms < 0.0 {
            return Err(RunTrendError::InvalidThreshold);
        }

        let records = history.records();
        let count = records.len();

        let successful = records.iter()
            .filter(|record| {
                record.outcome == AnalysisRunOutcome::Successful
            })
            .count();

        let failed = records.iter()
            .filter(|record| {
                record.outcome == AnalysisRunOutcome::Failed
            })
            .count();

        let total_duration: u128 = records.iter()
            .map(|record| record.duration_ms as u128)
            .sum();

        let average_duration_ms = if count == 0 {
            None
        } else {
            Some(total_duration as f64 / count as f64)
        };

        let success_rate_percent = if count == 0 {
            0.0
        } else {
            successful as f64 * 100.0 / count as f64
        };

        let failure_rate_percent = if count == 0 {
            0.0
        } else {
            failed as f64 * 100.0 / count as f64
        };

        let durations: Vec<f64> = records.iter()
            .map(|record| record.duration_ms as f64)
            .collect();

        let duration_moving_average_ms =
            moving_average(&durations, window);

        let duration_direction =
            classify_direction(&duration_moving_average_ms, threshold_ms);

        Ok(Self {
            sample_count: count,
            average_duration_ms,
            duration_direction,
            success_rate_percent,
            failure_rate_percent,
            duration_moving_average_ms,
        })
    }
}

fn moving_average(values: &[f64], window: usize) -> Vec<f64> {
    if values.len() < window {
        return Vec::new();
    }

    values.windows(window)
        .map(|slice| {
            slice.iter().sum::<f64>() / window as f64
        })
        .collect()
}

fn classify_direction(
    values: &[f64],
    threshold: f64,
) -> TrendDirection {
    if values.len() < 2 {
        return TrendDirection::InsufficientData;
    }

    let first = values[0];
    let last = values[values.len() - 1];
    let difference = last - first;

    if difference > threshold {
        TrendDirection::Increasing
    } else if difference < -threshold {
        TrendDirection::Decreasing
    } else {
        TrendDirection::Stable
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

    fn make_history(
        durations: &[u64],
    ) -> AnalysisRunHistory {
        let mut history = AnalysisRunHistory::new();

        for (index, duration) in durations.iter().enumerate() {
            let sequence = index as u64 + 1;

            history.record(AnalysisRunRecord {
                identity: AnalysisRunIdentity::new(
                    AnalysisRunId::new(
                        format!("run-{sequence:03}")
                    ).unwrap(),
                    sequence,
                    sequence * 1_000,
                ).unwrap(),
                outcome: if index % 2 == 0 {
                    AnalysisRunOutcome::Successful
                } else {
                    AnalysisRunOutcome::Failed
                },
                duration_ms: *duration,
                completed_at_unix_ms: sequence * 1_000 + duration,
                summary: None,
            }).unwrap();
        }

        history
    }

    #[test]
    fn calculates_average_duration() {
        let history = make_history(&[100, 200, 300]);

        let trend = AnalysisRunTrend::calculate(
            &history,
            2,
            10.0,
        ).unwrap();

        assert_eq!(trend.average_duration_ms, Some(200.0));
        assert_eq!(trend.sample_count, 3);
    }

    #[test]
    fn calculates_success_and_failure_rates() {
        let history = make_history(&[100, 200, 300, 400]);

        let trend = AnalysisRunTrend::calculate(
            &history,
            2,
            10.0,
        ).unwrap();

        assert_eq!(trend.success_rate_percent, 50.0);
        assert_eq!(trend.failure_rate_percent, 50.0);
    }

    #[test]
    fn calculates_moving_average() {
        let history = make_history(&[100, 200, 300, 400]);

        let trend = AnalysisRunTrend::calculate(
            &history,
            2,
            10.0,
        ).unwrap();

        assert_eq!(
            trend.duration_moving_average_ms,
            vec![150.0, 250.0, 350.0]
        );
    }

    #[test]
    fn detects_increasing_duration() {
        let history = make_history(&[100, 200, 300, 400]);

        let trend = AnalysisRunTrend::calculate(
            &history,
            1,
            10.0,
        ).unwrap();

        assert_eq!(
            trend.duration_direction,
            TrendDirection::Increasing
        );
    }

    #[test]
    fn detects_decreasing_duration() {
        let history = make_history(&[400, 300, 200, 100]);

        let trend = AnalysisRunTrend::calculate(
            &history,
            1,
            10.0,
        ).unwrap();

        assert_eq!(
            trend.duration_direction,
            TrendDirection::Decreasing
        );
    }

    #[test]
    fn handles_empty_history() {
        let history = AnalysisRunHistory::new();

        let trend = AnalysisRunTrend::calculate(
            &history,
            1,
            10.0,
        ).unwrap();

        assert_eq!(trend.sample_count, 0);
        assert_eq!(trend.average_duration_ms, None);
        assert_eq!(
            trend.duration_direction,
            TrendDirection::InsufficientData
        );
    }

    #[test]
    fn rejects_invalid_window() {
        let history = make_history(&[100]);

        assert_eq!(
            AnalysisRunTrend::calculate(&history, 0, 1.0),
            Err(RunTrendError::InvalidWindow)
        );
    }

    #[test]
    fn rejects_invalid_threshold() {
        let history = make_history(&[100]);

        assert_eq!(
            AnalysisRunTrend::calculate(&history, 1, f64::NAN),
            Err(RunTrendError::InvalidThreshold)
        );
    }
}
