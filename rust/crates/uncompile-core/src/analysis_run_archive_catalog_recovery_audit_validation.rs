use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditIssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditIssueCode {
    SequenceDiscontinuity,
    NonIncreasingTimestamp,
    EmptyActor,
    EmptyReason,
    DecisionSelectionMismatch,
    InvalidCandidateCounts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditValidationIssue {
    pub severity: AuditIssueSeverity,
    pub code: AuditIssueCode,
    pub sequence: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditValidationReport {
    pub examined: usize,
    pub issues: Vec<AuditValidationIssue>,
}

impl AuditValidationReport {
    pub fn is_valid(&self) -> bool {
        !self.issues.iter().any(|issue| {
            issue.severity == AuditIssueSeverity::Error
        })
    }

    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == AuditIssueSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == AuditIssueSeverity::Warning)
            .count()
    }
}

pub fn validate_recovery_audit(
    log: &RecoveryAuditLog,
) -> AuditValidationReport {
    let entries = log.entries();

    let mut report = AuditValidationReport {
        examined: entries.len(),
        issues: Vec::new(),
    };

    let mut previous_sequence = None;
    let mut previous_timestamp = None;

    for entry in entries {
        let mut add_error = |code, message: &str| {
            report.issues.push(AuditValidationIssue {
                severity: AuditIssueSeverity::Error,
                code,
                sequence: entry.sequence,
                message: message.to_owned(),
            });
        };

        if let Some(previous) = previous_sequence {
            if entry.sequence != previous.saturating_add(1) {
                add_error(
                    AuditIssueCode::SequenceDiscontinuity,
                    "Audit sequence is not contiguous",
                );
            }
        }

        if let Some(previous) = previous_timestamp {
            if entry.timestamp <= previous {
                add_error(
                    AuditIssueCode::NonIncreasingTimestamp,
                    "Audit timestamps must increase strictly",
                );
            }
        }

        if entry.actor.trim().is_empty() {
            add_error(
                AuditIssueCode::EmptyActor,
                "Audit actor must not be empty",
            );
        }

        if entry.reason.as_ref().is_some_and(|reason| reason.trim().is_empty()) {
            add_error(
                AuditIssueCode::EmptyReason,
                "An explicitly provided reason must not be empty",
            );
        }

        match &entry.decision {
            RecoveryPolicyDecision::Approved {
                selected_sequence,
            } => {
                if entry.selected_snapshot_sequence != Some(*selected_sequence) {
                    add_error(
                        AuditIssueCode::DecisionSelectionMismatch,
                        "Approved decision and selected snapshot field disagree",
                    );
                }
            }
            _ => {
                if entry.selected_snapshot_sequence.is_some() {
                    add_error(
                        AuditIssueCode::DecisionSelectionMismatch,
                        "Rejected decision must not reference a selected snapshot",
                    );
                }
            }
        }

        if let RecoveryPolicyDecision::RejectedInsufficientCandidates {
            required,
            available,
        } = &entry.decision
        {
            if *required == 0 || available >= required {
                add_error(
                    AuditIssueCode::InvalidCandidateCounts,
                    "Insufficient-candidate rejection has inconsistent counts",
                );
            }
        }

        previous_sequence = Some(entry.sequence);
        previous_timestamp = Some(entry.timestamp);
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;

    #[test]
    fn accepts_valid_audit_log() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            Some("scheduled recovery".to_owned()),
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

        let report = validate_recovery_audit(&log);

        assert!(report.is_valid());
        assert_eq!(report.examined, 2);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn accepts_empty_log() {
        let log = RecoveryAuditLog::new();

        let report = validate_recovery_audit(&log);

        assert!(report.is_valid());
        assert_eq!(report.examined, 0);
    }

    #[test]
    fn checks_selected_snapshot_consistency() {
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

        let report = validate_recovery_audit(&log);

        assert!(report.is_valid());
    }

    #[test]
    fn accepts_consistent_insufficient_candidate_decision() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::RejectedInsufficientCandidates {
                required: 3,
                available: 1,
            },
        )
        .unwrap();

        assert!(validate_recovery_audit(&log).is_valid());
    }
}
