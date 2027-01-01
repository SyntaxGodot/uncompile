use std::collections::HashSet;

use crate::analysis_run_archive_catalog_history::ArchiveCatalogSnapshotHistory;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegritySeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityIssueCode {
    EmptyFingerprint,
    InvalidFingerprintLength,
    InvalidFingerprintCharacter,
    DuplicateSequence,
    NonIncreasingTimestamp,
    NonIncreasingSequence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityIssue {
    pub severity: IntegritySeverity,
    pub code: IntegrityIssueCode,
    pub sequence: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotIntegrityReport {
    pub examined: usize,
    pub issues: Vec<IntegrityIssue>,
}

impl SnapshotIntegrityReport {
    pub fn is_valid(&self) -> bool {
        !self
            .issues
            .iter()
            .any(|issue| issue.severity == IntegritySeverity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == IntegritySeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == IntegritySeverity::Warning)
            .count()
    }
}

pub fn validate_snapshot_history(
    history: &ArchiveCatalogSnapshotHistory,
) -> SnapshotIntegrityReport {
    let mut report = SnapshotIntegrityReport {
        examined: history.len(),
        issues: Vec::new(),
    };

    let mut seen_sequences = HashSet::new();
    let mut previous_timestamp = None;
    let mut previous_sequence = None;

    for entry in history.entries() {
        let sequence = entry.sequence;
        let fingerprint = entry.snapshot.fingerprint.as_str();

        if !seen_sequences.insert(sequence) {
            report.issues.push(IntegrityIssue {
                severity: IntegritySeverity::Error,
                code: IntegrityIssueCode::DuplicateSequence,
                sequence: Some(sequence),
                message: "Snapshot sequence appears more than once".to_owned(),
            });
        }

        if let Some(previous) = previous_sequence {
            if sequence <= previous {
                report.issues.push(IntegrityIssue {
                    severity: IntegritySeverity::Error,
                    code: IntegrityIssueCode::NonIncreasingSequence,
                    sequence: Some(sequence),
                    message: "Snapshot sequences are not strictly increasing".to_owned(),
                });
            }
        }

        if let Some(previous) = previous_timestamp {
            if entry.snapshot.created_at <= previous {
                report.issues.push(IntegrityIssue {
                    severity: IntegritySeverity::Error,
                    code: IntegrityIssueCode::NonIncreasingTimestamp,
                    sequence: Some(sequence),
                    message: "Snapshot timestamps are not strictly increasing".to_owned(),
                });
            }
        }

        if fingerprint.is_empty() {
            report.issues.push(IntegrityIssue {
                severity: IntegritySeverity::Error,
                code: IntegrityIssueCode::EmptyFingerprint,
                sequence: Some(sequence),
                message: "Snapshot fingerprint is empty".to_owned(),
            });
        } else if fingerprint.len() != 64 {
            report.issues.push(IntegrityIssue {
                severity: IntegritySeverity::Error,
                code: IntegrityIssueCode::InvalidFingerprintLength,
                sequence: Some(sequence),
                message: "Expected a 64-character SHA-256 hexadecimal fingerprint".to_owned(),
            });
        } else if !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            report.issues.push(IntegrityIssue {
                severity: IntegritySeverity::Error,
                code: IntegrityIssueCode::InvalidFingerprintCharacter,
                sequence: Some(sequence),
                message: "Fingerprint contains non-hexadecimal characters".to_owned(),
            });
        }

        previous_sequence = Some(sequence);
        previous_timestamp = Some(entry.snapshot.created_at);
    }

    report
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
    fn accepts_valid_history() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(10, &valid_fingerprint())).unwrap();
        history.append(snapshot(20, &valid_fingerprint())).unwrap();

        let report = validate_snapshot_history(&history);

        assert!(report.is_valid());
        assert_eq!(report.examined, 2);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn accepts_empty_history() {
        let history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        let report = validate_snapshot_history(&history);

        assert!(report.is_valid());
        assert_eq!(report.examined, 0);
    }

    #[test]
    fn rejects_empty_fingerprint() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        history.append(snapshot(10, "")).unwrap();

        let report = validate_snapshot_history(&history);

        assert!(!report.is_valid());
        assert!(report.issues.iter().any(|issue| {
            issue.code == IntegrityIssueCode::EmptyFingerprint
        }));
    }

    #[test]
    fn rejects_wrong_fingerprint_length() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        history.append(snapshot(10, "abcd")).unwrap();

        let report = validate_snapshot_history(&history);

        assert!(report.issues.iter().any(|issue| {
            issue.code == IntegrityIssueCode::InvalidFingerprintLength
        }));
    }

    #[test]
    fn rejects_non_hexadecimal_fingerprint() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();
        history.append(snapshot(10, &"z".repeat(64))).unwrap();

        let report = validate_snapshot_history(&history);

        assert!(report.issues.iter().any(|issue| {
            issue.code == IntegrityIssueCode::InvalidFingerprintCharacter
        }));
    }
}
