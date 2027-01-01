use crate::analysis_run_history::AnalysisRunRecord;
use crate::analysis_run_statistics::AnalysisRunOutcome;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunPerformanceChange {
    Faster,
    Slower,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunComparison {
    pub baseline_run_id: String,
    pub candidate_run_id: String,
    pub baseline_outcome: AnalysisRunOutcome,
    pub candidate_outcome: AnalysisRunOutcome,
    pub baseline_duration_ms: u64,
    pub candidate_duration_ms: u64,
    pub duration_difference_ms: i128,
    pub performance_change: RunPerformanceChange,
    pub sequence_difference: i128,
    pub completion_time_difference_ms: i128,
    pub outcome_changed: bool,
}

impl AnalysisRunComparison {
    pub fn compare(
        baseline: &AnalysisRunRecord,
        candidate: &AnalysisRunRecord,
    ) -> Self {
        let duration_difference_ms =
            candidate.duration_ms as i128 - baseline.duration_ms as i128;

        let performance_change = match duration_difference_ms.cmp(&0) {
            std::cmp::Ordering::Less => RunPerformanceChange::Faster,
            std::cmp::Ordering::Greater => RunPerformanceChange::Slower,
            std::cmp::Ordering::Equal => RunPerformanceChange::Unchanged,
        };

        let sequence_difference =
            candidate.identity.sequence as i128
                - baseline.identity.sequence as i128;

        let completion_time_difference_ms =
            candidate.completed_at_unix_ms as i128
                - baseline.completed_at_unix_ms as i128;

        Self {
            baseline_run_id: baseline.identity.id.to_string(),
            candidate_run_id: candidate.identity.id.to_string(),
            baseline_outcome: baseline.outcome,
            candidate_outcome: candidate.outcome,
            baseline_duration_ms: baseline.duration_ms,
            candidate_duration_ms: candidate.duration_ms,
            duration_difference_ms,
            performance_change,
            sequence_difference,
            completion_time_difference_ms,
            outcome_changed: baseline.outcome != candidate.outcome,
        }
    }

    pub fn duration_change_percent(&self) -> Option<f64> {
        if self.baseline_duration_ms == 0 {
            return None;
        }

        Some(
            self.duration_difference_ms as f64
                * 100.0
                / self.baseline_duration_ms as f64,
        )
    }

    pub fn is_performance_regression(&self) -> bool {
        self.performance_change == RunPerformanceChange::Slower
    }

    pub fn is_performance_improvement(&self) -> bool {
        self.performance_change == RunPerformanceChange::Faster
    }

    pub fn outcome_improved(&self) -> bool {
        self.candidate_outcome == AnalysisRunOutcome::Successful
            && self.baseline_outcome != AnalysisRunOutcome::Successful
    }

    pub fn outcome_regressed(&self) -> bool {
        self.baseline_outcome == AnalysisRunOutcome::Successful
            && self.candidate_outcome != AnalysisRunOutcome::Successful
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_identity::{
        AnalysisRunId,
        AnalysisRunIdentity,
    };

    fn record(
        id: &str,
        sequence: u64,
        duration: u64,
        completed: u64,
        outcome: AnalysisRunOutcome,
    ) -> AnalysisRunRecord {
        AnalysisRunRecord {
            identity: AnalysisRunIdentity::new(
                AnalysisRunId::new(id).unwrap(),
                sequence,
                1_000,
            ).unwrap(),
            outcome,
            duration_ms: duration,
            completed_at_unix_ms: completed,
            summary: None,
        }
    }

    #[test]
    fn detects_performance_improvement() {
        let baseline = record(
            "baseline",
            1,
            500,
            1_500,
            AnalysisRunOutcome::Successful,
        );

        let candidate = record(
            "candidate",
            2,
            300,
            1_300,
            AnalysisRunOutcome::Successful,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert_eq!(
            comparison.performance_change,
            RunPerformanceChange::Faster
        );
        assert!(comparison.is_performance_improvement());
        assert_eq!(comparison.duration_change_percent(), Some(-40.0));
    }

    #[test]
    fn detects_performance_regression() {
        let baseline = record(
            "baseline",
            1,
            200,
            1_200,
            AnalysisRunOutcome::Successful,
        );

        let candidate = record(
            "candidate",
            2,
            400,
            1_400,
            AnalysisRunOutcome::Successful,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert!(comparison.is_performance_regression());
        assert_eq!(comparison.duration_difference_ms, 200);
    }

    #[test]
    fn detects_unchanged_performance() {
        let baseline = record(
            "baseline",
            1,
            250,
            1_250,
            AnalysisRunOutcome::Successful,
        );

        let candidate = record(
            "candidate",
            2,
            250,
            1_250,
            AnalysisRunOutcome::Successful,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert_eq!(
            comparison.performance_change,
            RunPerformanceChange::Unchanged
        );
    }

    #[test]
    fn detects_outcome_regression() {
        let baseline = record(
            "baseline",
            1,
            200,
            1_200,
            AnalysisRunOutcome::Successful,
        );

        let candidate = record(
            "candidate",
            2,
            300,
            1_300,
            AnalysisRunOutcome::Failed,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert!(comparison.outcome_changed);
        assert!(comparison.outcome_regressed());
        assert!(!comparison.outcome_improved());
    }

    #[test]
    fn detects_outcome_improvement() {
        let baseline = record(
            "baseline",
            1,
            200,
            1_200,
            AnalysisRunOutcome::Failed,
        );

        let candidate = record(
            "candidate",
            2,
            300,
            1_300,
            AnalysisRunOutcome::Successful,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert!(comparison.outcome_improved());
    }

    #[test]
    fn handles_zero_baseline_duration() {
        let baseline = record(
            "baseline",
            1,
            0,
            1_000,
            AnalysisRunOutcome::Successful,
        );

        let candidate = record(
            "candidate",
            2,
            100,
            1_100,
            AnalysisRunOutcome::Successful,
        );

        let comparison = AnalysisRunComparison::compare(
            &baseline,
            &candidate,
        );

        assert_eq!(comparison.duration_change_percent(), None);
    }
}
