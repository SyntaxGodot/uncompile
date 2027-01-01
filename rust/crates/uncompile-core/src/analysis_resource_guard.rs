use crate::analysis_cancellation::{
    CancellationReason,
    CancellationToken,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Resource categories tracked during binary analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    BytesRead,
    BytesAllocated,
    Operations,
}

/// Configured resource budgets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudget {
    pub max_bytes_read: u64,
    pub max_bytes_allocated: u64,
    pub max_operations: u64,
    pub max_elapsed_ms: Option<u64>,
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            max_bytes_read: 512 * 1024 * 1024,
            max_bytes_allocated: 256 * 1024 * 1024,
            max_operations: 10_000_000,
            max_elapsed_ms: Some(300_000),
        }
    }
}

impl ResourceBudget {
    pub fn validate(&self) -> Result<(), ResourceGuardError> {
        if self.max_bytes_read == 0
            || self.max_bytes_allocated == 0
            || self.max_operations == 0
            || self.max_elapsed_ms == Some(0)
        {
            return Err(ResourceGuardError::InvalidBudget);
        }

        Ok(())
    }
}

/// Current resource consumption.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub bytes_read: u64,
    pub bytes_allocated: u64,
    pub operations: u64,
}

impl ResourceUsage {
    pub fn get(&self, kind: ResourceKind) -> u64 {
        match kind {
            ResourceKind::BytesRead => self.bytes_read,
            ResourceKind::BytesAllocated => self.bytes_allocated,
            ResourceKind::Operations => self.operations,
        }
    }
}

/// Resource enforcement errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ResourceGuardError {
    #[error("resource budget contains a zero limit")]
    InvalidBudget,

    #[error("resource limit exceeded: {kind:?}, requested {requested}, remaining {remaining}")]
    LimitExceeded {
        kind: ResourceKind,
        requested: u64,
        remaining: u64,
    },

    #[error("resource usage counter overflow")]
    CounterOverflow,

    #[error("analysis time budget exceeded")]
    TimeLimitExceeded,
}

/// Tracks and enforces resource consumption.
#[derive(Debug)]
pub struct AnalysisResourceGuard {
    budget: ResourceBudget,
    usage: ResourceUsage,
    started_at: Instant,
}

impl AnalysisResourceGuard {
    pub fn new(budget: ResourceBudget) -> Result<Self, ResourceGuardError> {
        budget.validate()?;

        Ok(Self {
            budget,
            usage: ResourceUsage::default(),
            started_at: Instant::now(),
        })
    }

    pub fn budget(&self) -> &ResourceBudget {
        &self.budget
    }

    pub fn usage(&self) -> &ResourceUsage {
        &self.usage
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn remaining(&self, kind: ResourceKind) -> u64 {
        self.limit(kind).saturating_sub(self.usage.get(kind))
    }

    fn limit(&self, kind: ResourceKind) -> u64 {
        match kind {
            ResourceKind::BytesRead => self.budget.max_bytes_read,
            ResourceKind::BytesAllocated => self.budget.max_bytes_allocated,
            ResourceKind::Operations => self.budget.max_operations,
        }
    }

    /// Checks and records a resource request atomically.
    ///
    /// Failed requests do not modify the usage counters.
    pub fn consume(
        &mut self,
        kind: ResourceKind,
        amount: u64,
    ) -> Result<(), ResourceGuardError> {
        let current = self.usage.get(kind);
        let limit = self.limit(kind);
        let remaining = limit.saturating_sub(current);

        if amount > remaining {
            return Err(ResourceGuardError::LimitExceeded {
                kind,
                requested: amount,
                remaining,
            });
        }

        let updated = current
            .checked_add(amount)
            .ok_or(ResourceGuardError::CounterOverflow)?;

        match kind {
            ResourceKind::BytesRead => self.usage.bytes_read = updated,
            ResourceKind::BytesAllocated => {
                self.usage.bytes_allocated = updated;
            }
            ResourceKind::Operations => self.usage.operations = updated,
        }

        Ok(())
    }

    /// Checks the elapsed-time budget.
    pub fn check_time(&self) -> Result<(), ResourceGuardError> {
        if let Some(max_elapsed_ms) = self.budget.max_elapsed_ms {
            if self.elapsed().as_millis() >= u128::from(max_elapsed_ms) {
                return Err(ResourceGuardError::TimeLimitExceeded);
            }
        }

        Ok(())
    }

    /// Checks resource limits and requests cancellation if exceeded.
    pub fn enforce(
        &self,
        token: &CancellationToken,
    ) -> Result<(), ResourceGuardError> {
        if self.check_time().is_err() {
            token.cancel(CancellationReason::ResourceLimit);
            return Err(ResourceGuardError::TimeLimitExceeded);
        }

        Ok(())
    }

    /// Returns a snapshot of current usage.
    pub fn snapshot(&self) -> ResourceUsage {
        self.usage.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_budget() -> ResourceBudget {
        ResourceBudget {
            max_bytes_read: 100,
            max_bytes_allocated: 200,
            max_operations: 10,
            max_elapsed_ms: None,
        }
    }

    #[test]
    fn creates_guard_with_valid_budget() {
        let guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        assert_eq!(guard.usage(), &ResourceUsage::default());
    }

    #[test]
    fn rejects_zero_budget() {
        let mut budget = test_budget();
        budget.max_operations = 0;

        assert_eq!(
            AnalysisResourceGuard::new(budget).unwrap_err(),
            ResourceGuardError::InvalidBudget
        );
    }

    #[test]
    fn consumes_bytes_read() {
        let mut guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        assert!(guard.consume(ResourceKind::BytesRead, 60).is_ok());
        assert_eq!(guard.usage().bytes_read, 60);
        assert_eq!(guard.remaining(ResourceKind::BytesRead), 40);
    }

    #[test]
    fn rejects_excessive_consumption_without_mutation() {
        let mut guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        guard.consume(ResourceKind::BytesRead, 80).unwrap();

        let result = guard.consume(ResourceKind::BytesRead, 30);

        assert_eq!(
            result,
            Err(ResourceGuardError::LimitExceeded {
                kind: ResourceKind::BytesRead,
                requested: 30,
                remaining: 20,
            })
        );

        assert_eq!(guard.usage().bytes_read, 80);
    }

    #[test]
    fn tracks_independent_resource_categories() {
        let mut guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        guard.consume(ResourceKind::BytesRead, 50).unwrap();
        guard.consume(ResourceKind::BytesAllocated, 100).unwrap();
        guard.consume(ResourceKind::Operations, 5).unwrap();

        assert_eq!(guard.usage().bytes_read, 50);
        assert_eq!(guard.usage().bytes_allocated, 100);
        assert_eq!(guard.usage().operations, 5);
    }

    #[test]
    fn permits_exact_budget_consumption() {
        let mut guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        assert!(guard.consume(ResourceKind::BytesRead, 100).is_ok());
        assert_eq!(guard.remaining(ResourceKind::BytesRead), 0);
    }

    #[test]
    fn unlimited_time_budget_does_not_expire() {
        let guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        assert!(guard.check_time().is_ok());
    }

    #[test]
    fn snapshot_is_independent() {
        let mut guard = AnalysisResourceGuard::new(test_budget()).unwrap();

        guard.consume(ResourceKind::Operations, 3).unwrap();

        let snapshot = guard.snapshot();

        guard.consume(ResourceKind::Operations, 2).unwrap();

        assert_eq!(snapshot.operations, 3);
        assert_eq!(guard.usage().operations, 5);
    }

    #[test]
    fn time_budget_expiration_requests_cancellation() {
        let mut budget = test_budget();
        budget.max_elapsed_ms = Some(1);

        let guard = AnalysisResourceGuard::new(budget).unwrap();
        std::thread::sleep(Duration::from_millis(5));

        let token = CancellationToken::new();
        assert_eq!(
            guard.enforce(&token),
            Err(ResourceGuardError::TimeLimitExceeded)
        );

        assert_eq!(
            token.reason(),
            Some(CancellationReason::ResourceLimit)
        );
    }
}
