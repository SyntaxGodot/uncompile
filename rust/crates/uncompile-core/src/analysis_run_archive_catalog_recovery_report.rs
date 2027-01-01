use crate::analysis_run_archive_catalog_recovery::{
    RecoveryCandidateStatus,
    SnapshotRecoveryPlan,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAssessment {
    NoSnapshots,
    NoEligibleCandidates,
    RecoveryAvailable,
    RecoveryUnavailableDueToIntegrityErrors,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedRecoveryCandidate {
    pub sequence: u64,
    pub created_at: u64,
    pub issue_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveCatalogRecoveryReport {
    pub examined: usize,
    pub eligible: usize,
    pub rejected: usize,
    pub selected_sequence: Option<u64>,
    pub rejected_candidates: Vec<RejectedRecoveryCandidate>,
    pub assessment: RecoveryAssessment,
}

impl ArchiveCatalogRecoveryReport {
    pub fn from_plan(plan: &SnapshotRecoveryPlan) -> Self {
        let rejected_candidates: Vec<RejectedRecoveryCandidate> = plan
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.status == RecoveryCandidateStatus::Rejected
            })
            .map(|candidate| RejectedRecoveryCandidate {
                sequence: candidate.sequence,
                created_at: candidate.created_at,
                issue_count: candidate.issues.len(),
            })
            .collect();

        let eligible = plan.eligible_count();
        let rejected = plan.rejected_count();

        let assessment = if plan.examined == 0 {
            RecoveryAssessment::NoSnapshots
        } else if plan.selected_sequence.is_some() {
            RecoveryAssessment::RecoveryAvailable
        } else if eligible > 0 {
            RecoveryAssessment::RecoveryUnavailableDueToIntegrityErrors
        } else {
            RecoveryAssessment::NoEligibleCandidates
        };

        Self {
            examined: plan.examined,
            eligible,
            rejected,
            selected_sequence: plan.selected_sequence,
            rejected_candidates,
            assessment,
        }
    }

    pub fn has_recovery_candidate(&self) -> bool {
        self.selected_sequence.is_some()
    }

    pub fn rejection_ratio(&self) -> Option<f64> {
        if self.examined == 0 {
            return None;
        }

        Some(self.rejected as f64 / self.examined as f64)
    }

    pub fn validate(&self) -> bool {
        self.eligible + self.rejected == self.examined
            && self.rejected_candidates.len() == self.rejected
            && match self.assessment {
                RecoveryAssessment::NoSnapshots => {
                    self.examined == 0
                        && self.selected_sequence.is_none()
                }
                RecoveryAssessment::NoEligibleCandidates => {
                    self.examined > 0
                        && self.eligible == 0
                        && self.selected_sequence.is_none()
                }
                RecoveryAssessment::RecoveryAvailable => {
                    self.selected_sequence.is_some()
                        && self.eligible > 0
                }
                RecoveryAssessment::RecoveryUnavailableDueToIntegrityErrors => {
                    self.selected_sequence.is_none()
                        && self.eligible > 0
                }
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

    #[test]
    fn reports_available_recovery() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history
            .append(snapshot(10, &valid_fingerprint()))
            .unwrap();

        let plan = plan_snapshot_recovery(&history);
        let report = ArchiveCatalogRecoveryReport::from_plan(&plan);

        assert_eq!(report.assessment, RecoveryAssessment::RecoveryAvailable);
        assert_eq!(report.selected_sequence, Some(0));
        assert!(report.validate());
    }

    #[test]
    fn reports_empty_history() {
        let history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        let plan = plan_snapshot_recovery(&history);

        let report = ArchiveCatalogRecoveryReport::from_plan(&plan);

        assert_eq!(report.assessment, RecoveryAssessment::NoSnapshots);
        assert_eq!(report.rejection_ratio(), None);
        assert!(report.validate());
    }

    #[test]
    fn reports_rejected_candidate() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(10, "invalid")).unwrap();

        let plan = plan_snapshot_recovery(&history);
        let report = ArchiveCatalogRecoveryReport::from_plan(&plan);

        assert_eq!(report.rejected, 1);
        assert_eq!(report.eligible, 0);
        assert_eq!(report.assessment, RecoveryAssessment::NoEligibleCandidates);
        assert_eq!(report.rejected_candidates.len(), 1);
        assert!(report.validate());
    }

    #[test]
    fn calculates_rejection_ratio() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history
            .append(snapshot(10, &valid_fingerprint()))
            .unwrap();
        history.append(snapshot(20, "invalid")).unwrap();

        let plan = plan_snapshot_recovery(&history);
        let report = ArchiveCatalogRecoveryReport::from_plan(&plan);

        assert_eq!(report.rejection_ratio(), Some(0.5));
        assert!(report.has_recovery_candidate());
        assert!(report.validate());
    }
}
