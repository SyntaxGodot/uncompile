use crate::analysis_cancellation::{
    CancellationError,
    CancellationReason,
    CancellationToken,
};
use crate::analysis_deadline::{
    AnalysisDeadline,
    DeadlineError,
};
use crate::analysis_resource_guard::{
    AnalysisResourceGuard,
    ResourceBudget,
    ResourceGuardError,
    ResourceKind,
    ResourceUsage,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

/// Configuration for one analysis budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisBudgetConfig {
    pub resources: ResourceBudget,
    pub timeout_ms: Option<u64>,
}

impl Default for AnalysisBudgetConfig {
    fn default() -> Self {
        Self {
            resources: ResourceBudget::default(),
            timeout_ms: Some(300_000),
        }
    }
}

/// Errors returned by unified budget enforcement.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AnalysisBudgetError {
    #[error("resource budget error: {0}")]
    Resource(#[from] ResourceGuardError),

    #[error("deadline configuration error: {0}")]
    Deadline(#[from] DeadlineError),

    #[error("analysis cancelled: {0}")]
    Cancelled(#[from] CancellationError),
}

/// Runtime budget for an analysis operation.
#[derive(Debug)]
pub struct AnalysisBudget {
    config: AnalysisBudgetConfig,
    resources: AnalysisResourceGuard,
    deadline: Option<AnalysisDeadline>,
    cancellation: CancellationToken,
}

impl AnalysisBudget {
    /// Creates a budget with a fresh cancellation token.
    pub fn new(
        config: AnalysisBudgetConfig,
    ) -> Result<Self, AnalysisBudgetError> {
        let resources =
            AnalysisResourceGuard::new(config.resources.clone())?;

        let deadline = config
            .timeout_ms
            .map(|timeout| {
                AnalysisDeadline::after(Duration::from_millis(timeout))
            })
            .transpose()?;

        Ok(Self {
            config,
            resources,
            deadline,
            cancellation: CancellationToken::new(),
        })
    }

    /// Creates a budget using an externally shared cancellation token.
    pub fn with_token(
        config: AnalysisBudgetConfig,
        cancellation: CancellationToken,
    ) -> Result<Self, AnalysisBudgetError> {
        let resources =
            AnalysisResourceGuard::new(config.resources.clone())?;

        let deadline = config
            .timeout_ms
            .map(|timeout| {
                AnalysisDeadline::after(Duration::from_millis(timeout))
            })
            .transpose()?;

        Ok(Self {
            config,
            resources,
            deadline,
            cancellation,
        })
    }

    pub fn config(&self) -> &AnalysisBudgetConfig {
        &self.config
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    pub fn usage(&self) -> &ResourceUsage {
        self.resources.usage()
    }

    pub fn remaining(&self, kind: ResourceKind) -> u64 {
        self.resources.remaining(kind)
    }

    /// Records resource consumption after checking cancellation and time.
    pub fn consume(
        &mut self,
        kind: ResourceKind,
        amount: u64,
    ) -> Result<(), AnalysisBudgetError> {
        self.checkpoint()?;
        self.resources.consume(kind, amount)?;
        Ok(())
    }

    /// Checks cancellation and all time constraints.
    pub fn checkpoint(&self) -> Result<(), AnalysisBudgetError> {
        self.cancellation.check_cancelled()?;

        if let Some(deadline) = &self.deadline {
            deadline.enforce(&self.cancellation)?;
        }

        self.resources.enforce(&self.cancellation)?;

        Ok(())
    }

    /// Requests cancellation explicitly.
    pub fn cancel(&self, reason: CancellationReason) -> bool {
        self.cancellation.cancel(reason)
    }

    /// Returns elapsed time for the resource guard.
    pub fn elapsed(&self) -> Duration {
        self.resources.elapsed()
    }

    /// Returns remaining deadline time, if a deadline exists.
    pub fn remaining_time(&self) -> Option<Duration> {
        self.deadline
            .as_ref()
            .map(AnalysisDeadline::remaining)
    }

    /// Returns whether the configured deadline has expired.
    pub fn deadline_expired(&self) -> bool {
        self.deadline
            .as_ref()
            .is_some_and(AnalysisDeadline::is_expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> AnalysisBudgetConfig {
        AnalysisBudgetConfig {
            resources: ResourceBudget {
                max_bytes_read: 100,
                max_bytes_allocated: 200,
                max_operations: 20,
                max_elapsed_ms: None,
            },
            timeout_ms: None,
        }
    }

    #[test]
    fn creates_budget() {
        let budget = AnalysisBudget::new(config()).unwrap();

        assert_eq!(budget.usage(), &ResourceUsage::default());
        assert!(budget.remaining_time().is_none());
    }

    #[test]
    fn consumes_resources() {
        let mut budget = AnalysisBudget::new(config()).unwrap();

        budget
            .consume(ResourceKind::BytesRead, 40)
            .unwrap();

        assert_eq!(budget.usage().bytes_read, 40);
    }

    #[test]
    fn rejects_excessive_resource_usage() {
        let mut budget = AnalysisBudget::new(config()).unwrap();

        let result =
            budget.consume(ResourceKind::BytesRead, 101);

        assert!(matches!(
            result,
            Err(AnalysisBudgetError::Resource(
                ResourceGuardError::LimitExceeded { .. }
            ))
        ));

        assert_eq!(budget.usage().bytes_read, 0);
    }

    #[test]
    fn explicit_cancellation_is_observed() {
        let budget = AnalysisBudget::new(config()).unwrap();

        assert!(budget.cancel(CancellationReason::UserRequested));

        assert!(matches!(
            budget.checkpoint(),
            Err(AnalysisBudgetError::Cancelled(_))
        ));
    }

    #[test]
    fn shared_token_can_cancel_budget() {
        let token = CancellationToken::new();

        let budget =
            AnalysisBudget::with_token(config(), token.clone()).unwrap();

        token.cancel(CancellationReason::Shutdown);

        assert!(budget.checkpoint().is_err());
    }

    #[test]
    fn configured_timeout_has_remaining_time() {
        let mut cfg = config();
        cfg.timeout_ms = Some(10_000);

        let budget = AnalysisBudget::new(cfg).unwrap();

        assert!(!budget.deadline_expired());
        assert!(budget.remaining_time().unwrap() > Duration::ZERO);
    }

    #[test]
    fn zero_timeout_expires_immediately() {
        let mut cfg = config();
        cfg.timeout_ms = Some(0);

        let budget = AnalysisBudget::new(cfg).unwrap();

        assert!(budget.deadline_expired());
        assert!(budget.checkpoint().is_err());
    }

    #[test]
    fn cancellation_reason_is_preserved() {
        let budget = AnalysisBudget::new(config()).unwrap();

        budget.cancel(CancellationReason::Shutdown);
        budget.cancel(CancellationReason::UserRequested);

        assert_eq!(
            budget.cancellation_token().reason(),
            Some(CancellationReason::Shutdown)
        );
    }
}
