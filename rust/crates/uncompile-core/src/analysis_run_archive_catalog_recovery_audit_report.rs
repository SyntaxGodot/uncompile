use std::collections::BTreeMap;

use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_audit_statistics::{
    RecoveryAuditStatistics,
};

#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryAuditReport {
    pub total_entries: usize,
    pub approved_entries: usize,
    pub rejected_entries: usize,
    pub approval_rate: Option<f64>,
    pub rejection_rate: Option<f64>,
    pub actor_counts: BTreeMap<String, usize>,
    pub decision_counts: BTreeMap<String, usize>,
    pub earliest_timestamp: Option<u64>,
    pub latest_timestamp: Option<u64>,
    pub internally_consistent: bool,
}

impl RecoveryAuditReport {
    pub fn generate(log: &RecoveryAuditLog) -> Self {
        let statistics = RecoveryAuditStatistics::from_log(log);
        Self::from_statistics(statistics)
    }

    pub fn from_statistics(
        statistics: RecoveryAuditStatistics,
    ) -> Self {
        let rates = statistics.rates();
        let internally_consistent = statistics.validate();

        Self {
            total_entries: statistics.total_entries,
            approved_entries: statistics.approved_entries,
            rejected_entries: statistics.rejected_entries,
            approval_rate: rates.approval_rate,
            rejection_rate: rates.rejection_rate,
            actor_counts: statistics.actor_counts,
            decision_counts: statistics.decision_counts,
            earliest_timestamp: statistics.earliest_timestamp,
            latest_timestamp: statistics.latest_timestamp,
            internally_consistent,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    pub fn duration(&self) -> Option<u64> {
        Some(
            self.latest_timestamp?
                .checked_sub(self.earliest_timestamp?)?,
        )
    }

    pub fn validate(&self) -> bool {
        let decision_total = self
            .approved_entries
            .checked_add(self.rejected_entries);

        let actor_total = self
            .actor_counts
            .values()
            .try_fold(0usize, |sum, count| sum.checked_add(*count));

        let distribution_total = self
            .decision_counts
            .values()
            .try_fold(0usize, |sum, count| sum.checked_add(*count));

        decision_total == Some(self.total_entries)
            && actor_total == Some(self.total_entries)
            && distribution_total == Some(self.total_entries)
            && self.internally_consistent
            && match (self.earliest_timestamp, self.latest_timestamp) {
                (Some(first), Some(last)) => first <= last,
                (None, None) => self.total_entries == 0,
                _ => false,
            }
    }

    pub fn to_text(&self) -> String {
        let mut output = String::new();

        output.push_str("Recovery Audit Report\n");
        output.push_str("=====================\n");
        output.push_str(&format!("Total entries: {}\n", self.total_entries));
        output.push_str(&format!("Approved: {}\n", self.approved_entries));
        output.push_str(&format!("Rejected: {}\n", self.rejected_entries));

        output.push_str(&format!(
            "Approval rate: {}\n",
            format_rate(self.approval_rate)
        ));

        output.push_str(&format!(
            "Rejection rate: {}\n",
            format_rate(self.rejection_rate)
        ));

        output.push_str(&format!(
            "Earliest timestamp: {}\n",
            format_timestamp(self.earliest_timestamp)
        ));

        output.push_str(&format!(
            "Latest timestamp: {}\n",
            format_timestamp(self.latest_timestamp)
        ));

        output.push_str(&format!(
            "Duration: {}\n",
            self.duration()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unavailable".to_owned())
        ));

        output.push_str(&format!(
            "Internally consistent: {}\n",
            self.validate()
        ));

        output.push_str("\nActor activity:\n");

        for (actor, count) in &self.actor_counts {
            output.push_str(&format!("- {actor}: {count}\n"));
        }

        output.push_str("\nDecision distribution:\n");

        for (decision, count) in &self.decision_counts {
            output.push_str(&format!("- {decision}: {count}\n"));
        }

        output
    }
}

fn format_rate(rate: Option<f64>) -> String {
    rate.map(|value| format!("{:.2}%", value * 100.0))
        .unwrap_or_else(|| "unavailable".to_owned())
}

fn format_timestamp(timestamp: Option<u64>) -> String {
    timestamp
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unavailable".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
    use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

    fn sample_log() -> RecoveryAuditLog {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 5,
            },
        )
        .unwrap();

        log.record(
            200,
            "reviewer",
            None,
            RecoveryPolicyDecision::RejectedHistoryIntegrity,
        )
        .unwrap();

        log.record(
            300,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 8,
            },
        )
        .unwrap();

        log
    }

    #[test]
    fn generates_report_from_log() {
        let report = RecoveryAuditReport::generate(&sample_log());

        assert_eq!(report.total_entries, 3);
        assert_eq!(report.approved_entries, 2);
        assert_eq!(report.rejected_entries, 1);
        assert!(report.validate());
    }

    #[test]
    fn calculates_timestamp_duration() {
        let report = RecoveryAuditReport::generate(&sample_log());

        assert_eq!(report.duration(), Some(200));
    }

    #[test]
    fn handles_empty_log() {
        let report =
            RecoveryAuditReport::generate(&RecoveryAuditLog::new());

        assert!(report.is_empty());
        assert_eq!(report.duration(), None);
        assert!(report.validate());
    }

    #[test]
    fn renders_text_report() {
        let report = RecoveryAuditReport::generate(&sample_log());
        let text = report.to_text();

        assert!(text.contains("Recovery Audit Report"));
        assert!(text.contains("Total entries: 3"));
        assert!(text.contains("Approved: 2"));
        assert!(text.contains("Rejected: 1"));
    }

    #[test]
    fn reports_actor_activity() {
        let report = RecoveryAuditReport::generate(&sample_log());

        assert_eq!(report.actor_counts["operator"], 2);
        assert_eq!(report.actor_counts["reviewer"], 1);
    }
}
