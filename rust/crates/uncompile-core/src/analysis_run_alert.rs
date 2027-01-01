use crate::analysis_run_history::AnalysisRunHistory;
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunAlertConfig {
    pub maximum_duration_ms: Option<u64>,
    pub minimum_success_rate_percent: Option<f64>,
    pub maximum_consecutive_failures: Option<usize>,
    pub minimum_samples: usize,
}

impl Default for RunAlertConfig {
    fn default() -> Self {
        Self {
            maximum_duration_ms: None,
            minimum_success_rate_percent: None,
            maximum_consecutive_failures: None,
            minimum_samples: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunAlertSeverity {
    Warning,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RunAlertKind {
    ExecutionTooSlow {
        duration_ms: u64,
        maximum_duration_ms: u64,
    },
    SuccessRateTooLow {
        actual_percent: f64,
        minimum_percent: f64,
    },
    ConsecutiveFailures {
        actual: usize,
        maximum: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunAlert {
    pub severity: RunAlertSeverity,
    pub kind: RunAlertKind,
    pub message: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RunAlertError {
    #[error("minimum sample count must be greater than zero")]
    InvalidMinimumSamples,

    #[error("success-rate threshold must be between 0 and 100")]
    InvalidSuccessRate,

    #[error("failure threshold must be greater than zero")]
    InvalidFailureThreshold,
}

impl RunAlertConfig {
    pub fn validate(&self) -> Result<(), RunAlertError> {
        if self.minimum_samples == 0 {
            return Err(RunAlertError::InvalidMinimumSamples);
        }

        if let Some(rate) = self.minimum_success_rate_percent {
            if !rate.is_finite() || !(0.0..=100.0).contains(&rate) {
                return Err(RunAlertError::InvalidSuccessRate);
            }
        }

        if self.maximum_consecutive_failures == Some(0) {
            return Err(RunAlertError::InvalidFailureThreshold);
        }

        Ok(())
    }
}

pub fn evaluate_run_alerts(
    history: &AnalysisRunHistory,
    config: &RunAlertConfig,
) -> Result<Vec<RunAlert>, RunAlertError> {
    config.validate()?;

    let records = history.records();

    if records.len() < config.minimum_samples {
        return Ok(Vec::new());
    }

    let mut alerts = Vec::new();

    if let Some(maximum) = config.maximum_duration_ms {
        if let Some(last) = records.last() {
            if last.duration_ms > maximum {
                alerts.push(RunAlert {
                    severity: RunAlertSeverity::Warning,
                    kind: RunAlertKind::ExecutionTooSlow {
                        duration_ms: last.duration_ms,
                        maximum_duration_ms: maximum,
                    },
                    message: format!(
                        "Latest run took {} ms; configured maximum is {} ms.",
                        last.duration_ms,
                        maximum
                    ),
                });
            }
        }
    }

    if let Some(minimum) = config.minimum_success_rate_percent {
        let successful = records.iter()
            .filter(|record| {
                record.outcome == AnalysisRunOutcome::Successful
            })
            .count();

        let actual = successful as f64 * 100.0 / records.len() as f64;

        if actual < minimum {
            alerts.push(RunAlert {
                severity: RunAlertSeverity::Critical,
                kind: RunAlertKind::SuccessRateTooLow {
                    actual_percent: actual,
                    minimum_percent: minimum,
                },
                message: format!(
                    "Success rate {:.2}% is below the configured minimum {:.2}%.",
                    actual,
                    minimum
                ),
            });
        }
    }

    if let Some(maximum) = config.maximum_consecutive_failures {
        let consecutive = records.iter()
            .rev()
            .take_while(|record| {
                record.outcome == AnalysisRunOutcome::Failed
            })
            .count();

        if consecutive >= maximum {
            alerts.push(RunAlert {
                severity: RunAlertSeverity::Critical,
                kind: RunAlertKind::ConsecutiveFailures {
                    actual: consecutive,
                    maximum,
                },
                message: format!(
                    "{} consecutive failed runs detected (threshold: {}).",
                    consecutive,
                    maximum
                ),
            });
        }
    }

    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_minimum_samples() {
        let config = RunAlertConfig {
            minimum_samples: 0,
            ..Default::default()
        };

        assert_eq!(
            config.validate(),
            Err(RunAlertError::InvalidMinimumSamples)
        );
    }

    #[test]
    fn rejects_invalid_success_rate() {
        let config = RunAlertConfig {
            minimum_success_rate_percent: Some(101.0),
            ..Default::default()
        };

        assert_eq!(
            config.validate(),
            Err(RunAlertError::InvalidSuccessRate)
        );
    }

    #[test]
    fn rejects_zero_failure_threshold() {
        let config = RunAlertConfig {
            maximum_consecutive_failures: Some(0),
            ..Default::default()
        };

        assert_eq!(
            config.validate(),
            Err(RunAlertError::InvalidFailureThreshold)
        );
    }

    #[test]
    fn empty_history_produces_no_alerts() {
        let history = AnalysisRunHistory::new();

        let alerts = evaluate_run_alerts(
            &history,
            &RunAlertConfig::default(),
        ).unwrap();

        assert!(alerts.is_empty());
    }
}
