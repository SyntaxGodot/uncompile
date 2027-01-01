use crate::analysis_run_archive_catalog_history::{
    ArchiveCatalogSnapshotHistory,
    SnapshotHistoryEntry,
};
use crate::analysis_run_archive_catalog_integrity::{
    validate_snapshot_history,
    IntegrityIssue,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryCandidateStatus {
    Eligible,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCandidate {
    pub sequence: u64,
    pub created_at: u64,
    pub fingerprint: String,
    pub status: RecoveryCandidateStatus,
    pub issues: Vec<IntegrityIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecoveryPlan {
    pub examined: usize,
    pub candidates: Vec<RecoveryCandidate>,
    pub selected_sequence: Option<u64>,
}

impl SnapshotRecoveryPlan {
    pub fn selected(&self) -> Option<&RecoveryCandidate> {
        let sequence = self.selected_sequence?;
        self.candidates
            .iter()
            .find(|candidate| candidate.sequence == sequence)
    }

    pub fn rejected_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|candidate| {
                candidate.status == RecoveryCandidateStatus::Rejected
            })
            .count()
    }

    pub fn eligible_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|candidate| {
                candidate.status == RecoveryCandidateStatus::Eligible
            })
            .count()
    }
}

fn inspect_entry(entry: &SnapshotHistoryEntry) -> RecoveryCandidate {
    let fingerprint = entry.snapshot.fingerprint.as_str();

    let mut issues = Vec::new();

    if fingerprint.is_empty() {
        issues.push(IntegrityIssue {
            severity: crate::analysis_run_archive_catalog_integrity::IntegritySeverity::Error,
            code: crate::analysis_run_archive_catalog_integrity::IntegrityIssueCode::EmptyFingerprint,
            sequence: Some(entry.sequence),
            message: "Snapshot fingerprint is empty".to_owned(),
        });
    } else if fingerprint.len() != 64 {
        issues.push(IntegrityIssue {
            severity: crate::analysis_run_archive_catalog_integrity::IntegritySeverity::Error,
            code: crate::analysis_run_archive_catalog_integrity::IntegrityIssueCode::InvalidFingerprintLength,
            sequence: Some(entry.sequence),
            message: "Snapshot fingerprint must contain 64 hexadecimal characters".to_owned(),
        });
    } else if !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        issues.push(IntegrityIssue {
            severity: crate::analysis_run_archive_catalog_integrity::IntegritySeverity::Error,
            code: crate::analysis_run_archive_catalog_integrity::IntegrityIssueCode::InvalidFingerprintCharacter,
            sequence: Some(entry.sequence),
            message: "Snapshot fingerprint contains invalid characters".to_owned(),
        });
    }

    let status = if issues.is_empty() {
        RecoveryCandidateStatus::Eligible
    } else {
        RecoveryCandidateStatus::Rejected
    };

    RecoveryCandidate {
        sequence: entry.sequence,
        created_at: entry.snapshot.created_at,
        fingerprint: entry.snapshot.fingerprint.clone(),
        status,
        issues,
    }
}

pub fn plan_snapshot_recovery(
    history: &ArchiveCatalogSnapshotHistory,
) -> SnapshotRecoveryPlan {
    let history_report = validate_snapshot_history(history);

    let mut candidates: Vec<RecoveryCandidate> = history
        .entries()
        .map(inspect_entry)
        .collect();

    // If global ordering or sequence integrity is invalid, do not select
    // a candidate automatically.
    let globally_valid = history_report.is_valid();

    let selected_sequence = if globally_valid {
        candidates
            .iter()
            .rev()
            .find(|candidate| {
                candidate.status == RecoveryCandidateStatus::Eligible
            })
            .map(|candidate| candidate.sequence)
    } else {
        None
    };

    SnapshotRecoveryPlan {
        examined: candidates.len(),
        candidates: std::mem::take(&mut candidates),
        selected_sequence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_history::ArchiveCatalogSnapshotHistory;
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
    fn selects_newest_valid_snapshot() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(10, &valid_fingerprint())).unwrap();
        history.append(snapshot(20, &valid_fingerprint())).unwrap();

        let plan = plan_snapshot_recovery(&history);

        assert_eq!(plan.examined, 2);
        assert_eq!(plan.selected_sequence, Some(1));
        assert_eq!(plan.eligible_count(), 2);
    }

    #[test]
    fn rejects_invalid_fingerprint() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(10, "invalid")).unwrap();

        let plan = plan_snapshot_recovery(&history);

        assert_eq!(plan.selected_sequence, None);
        assert_eq!(plan.rejected_count(), 1);
    }

    #[test]
    fn returns_no_candidate_for_empty_history() {
        let history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        let plan = plan_snapshot_recovery(&history);

        assert_eq!(plan.examined, 0);
        assert_eq!(plan.selected_sequence, None);
        assert!(plan.selected().is_none());
    }

    #[test]
    fn selected_candidate_is_retrievable() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(10, &valid_fingerprint())).unwrap();

        let plan = plan_snapshot_recovery(&history);
        let selected = plan.selected().unwrap();

        assert_eq!(selected.sequence, 0);
        assert_eq!(selected.created_at, 10);
    }
}
