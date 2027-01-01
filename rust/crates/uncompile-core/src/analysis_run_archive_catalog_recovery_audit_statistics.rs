use std::collections::BTreeMap;

use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditStatistics {
    pub total_entries: usize,
    pub approved_entries: usize,
    pub rejected_entries: usize,
    pub actor_counts: BTreeMap<String, usize>,
    pub decision_counts: BTreeMap<String, usize>,
    pub earliest_timestamp: Option<u64>,
    pub latest_timestamp: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryAuditRates {
    pub approval_rate: Option<f64>,
    pub rejection_rate: Option<f64>,
}

impl RecoveryAuditStatistics {
    pub fn from_log(log: &RecoveryAuditLog) -> Self {
        let mut statistics = Self::default();

        for entry in log.entries() {
            statistics.total_entries += 1;

            *statistics
                .actor_counts
                .entry(entry.actor.clone())
                .or_insert(0) += 1;

            let decision_name = match &entry.decision {
                RecoveryPolicyDecision::Approved { .. } => {
                    statistics.approved_entries += 1;
                    "approved"
                }
                RecoveryPolicyDecision::RejectedNoEligibleCandidates => {
                    statistics.rejected_entries += 1;
                    "no_eligible_candidates"
                }
                RecoveryPolicyDecision::RejectedInsufficientCandidates { .. } => {
                    statistics.rejected_entries += 1;
                    "insufficient_candidates"
                }
                RecoveryPolicyDecision::RejectedHistoryIntegrity => {
                    statistics.rejected_entries += 1;
                    "history_integrity"
                }
                RecoveryPolicyDecision::RejectedOlderCandidate => {
                    statistics.rejected_entries += 1;
                    "older_candidate"
                }
            };

            *statistics
                .decision_counts
                .entry(decision_name.to_owned())
                .or_insert(0) += 1;

            statistics.earliest_timestamp = Some(
                statistics
                    .earliest_timestamp
                    .map_or(entry.timestamp, |value| value.min(entry.timestamp)),
            );

            statistics.latest_timestamp = Some(
                statistics
                    .latest_timestamp
                    .map_or(entry.timestamp, |value| value.max(entry.timestamp)),
            );
        }

        statistics
    }

    pub fn rates(&self) -> RecoveryAuditRates {
        if self.total_entries == 0 {
            return RecoveryAuditRates {
                approval_rate: None,
                rejection_rate: None,
            };
        }

        let total = self.total_entries as f64;

        RecoveryAuditRates {
            approval_rate: Some(self.approved_entries as f64 / total),
            rejection_rate: Some(self.rejected_entries as f64 / total),
        }
    }

    pub fn validate(&self) -> bool {
        self.approved_entries + self.rejected_entries == self.total_entries
            && self.actor_counts.values().sum::<usize>() == self.total_entries
            && self.decision_counts.values().sum::<usize>() == self.total_entries
            && (self.total_entries == 0)
                == (self.earliest_timestamp.is_none()
                    && self.latest_timestamp.is_none())
            && match (self.earliest_timestamp, self.latest_timestamp) {
                (Some(earliest), Some(latest)) => earliest <= latest,
                (None, None) => true,
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;

    fn sample_log() -> RecoveryAuditLog {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 3,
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
            RecoveryPolicyDecision::RejectedNoEligibleCandidates,
        )
        .unwrap();

        log
    }

    #[test]
    fn calculates_entry_counts() {
        let statistics = RecoveryAuditStatistics::from_log(&sample_log());

        assert_eq!(statistics.total_entries, 3);
        assert_eq!(statistics.approved_entries, 1);
        assert_eq!(statistics.rejected_entries, 2);
        assert!(statistics.validate());
    }

    #[test]
    fn calculates_actor_counts() {
        let statistics = RecoveryAuditStatistics::from_log(&sample_log());

        assert_eq!(statistics.actor_counts["operator"], 2);
        assert_eq!(statistics.actor_counts["reviewer"], 1);
    }

    #[test]
    fn calculates_decision_distribution() {
        let statistics = RecoveryAuditStatistics::from_log(&sample_log());

        assert_eq!(statistics.decision_counts["approved"], 1);
        assert_eq!(statistics.decision_counts["history_integrity"], 1);
        assert_eq!(statistics.decision_counts["no_eligible_candidates"], 1);
    }

    #[test]
    fn calculates_approval_and_rejection_rates() {
        let statistics = RecoveryAuditStatistics::from_log(&sample_log());
        let rates = statistics.rates();

        assert_eq!(rates.approval_rate, Some(1.0 / 3.0));
        assert_eq!(rates.rejection_rate, Some(2.0 / 3.0));
    }

    #[test]
    fn tracks_timestamp_range() {
        let statistics = RecoveryAuditStatistics::from_log(&sample_log());

        assert_eq!(statistics.earliest_timestamp, Some(100));
        assert_eq!(statistics.latest_timestamp, Some(300));
    }

    #[test]
    fn handles_empty_log() {
        let statistics =
            RecoveryAuditStatistics::from_log(&RecoveryAuditLog::new());

        assert_eq!(statistics.total_entries, 0);
        assert_eq!(statistics.rates().approval_rate, None);
        assert!(statistics.validate());
    }
}
