use crate::analysis_resource_guard::{
    ResourceBudget,
    ResourceKind,
    ResourceUsage,
};
use serde::{Deserialize, Serialize};

/// Status of an individual resource budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetStatus {
    Normal,
    Warning,
    Critical,
    Exhausted,
}

/// Utilization details for one resource category.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResourceUtilization {
    pub kind: ResourceKind,
    pub consumed: u64,
    pub limit: u64,
    pub remaining: u64,
    pub percentage: f64,
    pub status: BudgetStatus,
}

impl ResourceUtilization {
    pub fn calculate(
        kind: ResourceKind,
        consumed: u64,
        limit: u64,
    ) -> Self {
        let percentage = if limit == 0 {
            if consumed == 0 { 0.0 } else { 100.0 }
        } else {
            (consumed as f64 / limit as f64 * 100.0).min(100.0)
        };

        let status = if consumed >= limit {
            BudgetStatus::Exhausted
        } else if percentage >= 90.0 {
            BudgetStatus::Critical
        } else if percentage >= 75.0 {
            BudgetStatus::Warning
        } else {
            BudgetStatus::Normal
        };

        Self {
            kind,
            consumed,
            limit,
            remaining: limit.saturating_sub(consumed),
            percentage,
            status,
        }
    }
}

/// Snapshot report for all resource categories.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnalysisBudgetReport {
    pub bytes_read: ResourceUtilization,
    pub bytes_allocated: ResourceUtilization,
    pub operations: ResourceUtilization,
    pub elapsed_ms: u64,
    pub time_limit_ms: Option<u64>,
    pub time_status: BudgetStatus,
}

impl AnalysisBudgetReport {
    /// Builds a report from configured limits and measured usage.
    pub fn from_usage(
        budget: &ResourceBudget,
        usage: &ResourceUsage,
        elapsed_ms: u64,
    ) -> Self {
        let time_status = match budget.max_elapsed_ms {
            None => BudgetStatus::Normal,
            Some(limit) if elapsed_ms >= limit => BudgetStatus::Exhausted,
            Some(limit) if elapsed_ms as f64 >= limit as f64 * 0.9 => {
                BudgetStatus::Critical
            }
            Some(limit) if elapsed_ms as f64 >= limit as f64 * 0.75 => {
                BudgetStatus::Warning
            }
            Some(_) => BudgetStatus::Normal,
        };

        Self {
            bytes_read: ResourceUtilization::calculate(
                ResourceKind::BytesRead,
                usage.bytes_read,
                budget.max_bytes_read,
            ),
            bytes_allocated: ResourceUtilization::calculate(
                ResourceKind::BytesAllocated,
                usage.bytes_allocated,
                budget.max_bytes_allocated,
            ),
            operations: ResourceUtilization::calculate(
                ResourceKind::Operations,
                usage.operations,
                budget.max_operations,
            ),
            elapsed_ms,
            time_limit_ms: budget.max_elapsed_ms,
            time_status,
        }
    }

    /// Returns true if any budget is exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.bytes_read.status == BudgetStatus::Exhausted
            || self.bytes_allocated.status == BudgetStatus::Exhausted
            || self.operations.status == BudgetStatus::Exhausted
            || self.time_status == BudgetStatus::Exhausted
    }

    /// Returns true if any budget is critical or exhausted.
    pub fn requires_attention(&self) -> bool {
        [
            self.bytes_read.status,
            self.bytes_allocated.status,
            self.operations.status,
            self.time_status,
        ]
        .iter()
        .any(|status| {
            matches!(
                status,
                BudgetStatus::Critical | BudgetStatus::Exhausted
            )
        })
    }

    /// Returns the highest utilization percentage.
    pub fn maximum_utilization(&self) -> f64 {
        let mut maximum = self
            .bytes_read
            .percentage
            .max(self.bytes_allocated.percentage)
            .max(self.operations.percentage);

        if let Some(limit) = self.time_limit_ms {
            if limit > 0 {
                maximum = maximum.max(
                    (self.elapsed_ms as f64 / limit as f64 * 100.0)
                        .min(100.0),
                );
            }
        }

        maximum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> ResourceBudget {
        ResourceBudget {
            max_bytes_read: 1_000,
            max_bytes_allocated: 2_000,
            max_operations: 100,
            max_elapsed_ms: Some(10_000),
        }
    }

    #[test]
    fn calculates_normal_utilization() {
        let result =
            ResourceUtilization::calculate(ResourceKind::BytesRead, 200, 1_000);

        assert_eq!(result.percentage, 20.0);
        assert_eq!(result.remaining, 800);
        assert_eq!(result.status, BudgetStatus::Normal);
    }

    #[test]
    fn identifies_warning_threshold() {
        let result =
            ResourceUtilization::calculate(ResourceKind::Operations, 80, 100);

        assert_eq!(result.status, BudgetStatus::Warning);
    }

    #[test]
    fn identifies_critical_threshold() {
        let result =
            ResourceUtilization::calculate(ResourceKind::Operations, 95, 100);

        assert_eq!(result.status, BudgetStatus::Critical);
    }

    #[test]
    fn identifies_exhausted_budget() {
        let result =
            ResourceUtilization::calculate(ResourceKind::Operations, 100, 100);

        assert_eq!(result.status, BudgetStatus::Exhausted);
    }

    #[test]
    fn handles_zero_limit() {
        let result =
            ResourceUtilization::calculate(ResourceKind::Operations, 1, 0);

        assert_eq!(result.percentage, 100.0);
        assert_eq!(result.status, BudgetStatus::Exhausted);
    }

    #[test]
    fn creates_complete_budget_report() {
        let usage = ResourceUsage {
            bytes_read: 500,
            bytes_allocated: 1_000,
            operations: 50,
        };

        let report =
            AnalysisBudgetReport::from_usage(&budget(), &usage, 5_000);

        assert_eq!(report.bytes_read.percentage, 50.0);
        assert_eq!(report.bytes_allocated.percentage, 50.0);
        assert_eq!(report.operations.percentage, 50.0);
        assert_eq!(report.time_status, BudgetStatus::Normal);
        assert!(!report.is_exhausted());
    }

    #[test]
    fn detects_exhausted_time_budget() {
        let report = AnalysisBudgetReport::from_usage(
            &budget(),
            &ResourceUsage::default(),
            10_000,
        );

        assert!(report.is_exhausted());
    }

    #[test]
    fn calculates_maximum_utilization() {
        let usage = ResourceUsage {
            bytes_read: 950,
            bytes_allocated: 500,
            operations: 20,
        };

        let report =
            AnalysisBudgetReport::from_usage(&budget(), &usage, 2_000);

        assert_eq!(report.maximum_utilization(), 95.0);
    }

    #[test]
    fn detects_attention_requirement() {
        let usage = ResourceUsage {
            bytes_read: 950,
            bytes_allocated: 0,
            operations: 0,
        };

        let report =
            AnalysisBudgetReport::from_usage(&budget(), &usage, 0);

        assert!(report.requires_attention());
    }
}
