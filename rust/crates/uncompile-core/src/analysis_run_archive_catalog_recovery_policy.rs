use crate::analysis_run_archive_catalog_recovery::{
    RecoveryCandidateStatus,
    SnapshotRecoveryPlan,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRecoveryPolicy {
    pub require_clean_history: bool,
    pub minimum_eligible_candidates: usize,
    pub allow_older_candidate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPolicyError {
    ZeroMinimumCandidates,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryPolicyDecision {
    Approved {
        selected_sequence: u64,
    },
    RejectedNoEligibleCandidates,
    RejectedInsufficientCandidates {
        required: usize,
        available: usize,
    },
    RejectedHistoryIntegrity,
    RejectedOlderCandidate,
}

impl SnapshotRecoveryPolicy {
    pub fn new(
        require_clean_history: bool,
        minimum_eligible_candidates: usize,
        allow_older_candidate: bool,
    ) -> Result<Self, RecoveryPolicyError> {
        if minimum_eligible_candidates == 0 {
            return Err(RecoveryPolicyError::ZeroMinimumCandidates);
        }

        Ok(Self {
            require_clean_history,
            minimum_eligible_candidates,
            allow_older_candidate,
        })
    }

    pub fn conservative() -> Self {
        Self {
            require_clean_history: true,
            minimum_eligible_candidates: 1,
            allow_older_candidate: false,
        }
    }

    pub fn permissive() -> Self {
        Self {
            require_clean_history: false,
            minimum_eligible_candidates: 1,
            allow_older_candidate: true,
        }
    }

    pub fn evaluate(
        &self,
        plan: &SnapshotRecoveryPlan,
    ) -> RecoveryPolicyDecision {
        let available = plan.eligible_count();

        if available == 0 {
            return RecoveryPolicyDecision::RejectedNoEligibleCandidates;
        }

        if available < self.minimum_eligible_candidates {
            return RecoveryPolicyDecision::RejectedInsufficientCandidates {
                required: self.minimum_eligible_candidates,
                available,
            };
        }

        if self.require_clean_history
            && plan
                .candidates
                .iter()
                .any(|candidate| candidate.status == RecoveryCandidateStatus::Rejected)
        {
            return RecoveryPolicyDecision::RejectedHistoryIntegrity;
        }

        let selected = match plan.selected_sequence {
            Some(sequence) => sequence,
            None => return RecoveryPolicyDecision::RejectedHistoryIntegrity,
        };

        let newest_eligible = plan
            .candidates
            .iter()
            .rev()
            .find(|candidate| candidate.status == RecoveryCandidateStatus::Eligible);

        let newest_sequence = match newest_eligible {
            Some(candidate) => candidate.sequence,
            None => return RecoveryPolicyDecision::RejectedNoEligibleCandidates,
        };

        if !self.allow_older_candidate && selected != newest_sequence {
            return RecoveryPolicyDecision::RejectedOlderCandidate;
        }

        RecoveryPolicyDecision::Approved {
            selected_sequence: selected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_history::ArchiveCatalogSnapshotHistory;
    use crate::analysis_run_archive_catalog_recovery::plan_snapshot_recovery;
    use crate::analysis_run_archive_catalog_snapshot::ArchiveCatalogSnapshot;

    fn snapshot(timestamp: u64, fingerprint: &str) -> ArchiveCatalogSnapshot {
        ArchiveCatalogSnapshot {
            created_at: timestamp,
            fingerprint: fingerprint.to_owned(),
            archive_count: 0,
        }
    }

    fn valid_fingerprint() -> String {
        "a".repeat(64)
    }

    fn valid_plan() -> SnapshotRecoveryPlan {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        history
            .append(snapshot(10, &valid_fingerprint()))
            .unwrap();
        plan_snapshot_recovery(&history)
    }

    #[test]
    fn rejects_zero_minimum_candidates() {
        assert_eq!(
            SnapshotRecoveryPolicy::new(true, 0, false),
            Err(RecoveryPolicyError::ZeroMinimumCandidates)
        );
    }

    #[test]
    fn conservative_policy_approves_clean_history() {
        let plan = valid_plan();
        let policy = SnapshotRecoveryPolicy::conservative();

        assert_eq!(
            policy.evaluate(&plan),
            RecoveryPolicyDecision::Approved {
                selected_sequence: 0
            }
        );
    }

    #[test]
    fn permissive_policy_approves_valid_candidate() {
        let plan = valid_plan();
        let policy = SnapshotRecoveryPolicy::permissive();

        assert_eq!(
            policy.evaluate(&plan),
            RecoveryPolicyDecision::Approved {
                selected_sequence: 0
            }
        );
    }

    #[test]
    fn rejects_empty_plan() {
        let history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        let plan = plan_snapshot_recovery(&history);
        let policy = SnapshotRecoveryPolicy::conservative();

        assert_eq!(
            policy.evaluate(&plan),
            RecoveryPolicyDecision::RejectedNoEligibleCandidates
        );
    }

    #[test]
    fn rejects_insufficient_candidate_count() {
        let plan = valid_plan();
        let policy = SnapshotRecoveryPolicy::new(false, 2, true).unwrap();

        assert_eq!(
            policy.evaluate(&plan),
            RecoveryPolicyDecision::RejectedInsufficientCandidates {
                required: 2,
                available: 1,
            }
        );
    }

    #[test]
    fn rejects_history_containing_invalid_candidate_when_strict() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history
            .append(snapshot(10, &valid_fingerprint()))
            .unwrap();
        history.append(snapshot(20, "invalid")).unwrap();

        let plan = plan_snapshot_recovery(&history);
        let policy = SnapshotRecoveryPolicy::conservative();

        assert_eq!(
            policy.evaluate(&plan),
            RecoveryPolicyDecision::RejectedHistoryIntegrity
        );
    }
}
