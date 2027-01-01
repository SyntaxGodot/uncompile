use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAuditExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAuditExportError {
    JsonSerialization(String),
}

pub fn export_recovery_audit(
    log: &RecoveryAuditLog,
    format: RecoveryAuditExportFormat,
) -> Result<String, RecoveryAuditExportError> {
    match format {
        RecoveryAuditExportFormat::Json => export_json(log),
        RecoveryAuditExportFormat::Csv => Ok(export_csv(log)),
    }
}

fn decision_name(decision: &RecoveryPolicyDecision) -> &'static str {
    match decision {
        RecoveryPolicyDecision::Approved { .. } => "approved",
        RecoveryPolicyDecision::RejectedNoEligibleCandidates => {
            "rejected_no_eligible_candidates"
        }
        RecoveryPolicyDecision::RejectedInsufficientCandidates { .. } => {
            "rejected_insufficient_candidates"
        }
        RecoveryPolicyDecision::RejectedHistoryIntegrity => {
            "rejected_history_integrity"
        }
        RecoveryPolicyDecision::RejectedOlderCandidate => {
            "rejected_older_candidate"
        }
    }
}

fn export_json(
    log: &RecoveryAuditLog,
) -> Result<String, RecoveryAuditExportError> {
    let entries: Vec<serde_json::Value> = log
        .entries()
        .iter()
        .map(|entry| {
            let (required, available) = match entry.decision {
                RecoveryPolicyDecision::RejectedInsufficientCandidates {
                    required,
                    available,
                } => (Some(required), Some(available)),
                _ => (None, None),
            };

            serde_json::json!({
                "sequence": entry.sequence,
                "timestamp": entry.timestamp,
                "actor": entry.actor,
                "reason": entry.reason,
                "decision": decision_name(&entry.decision),
                "selected_snapshot_sequence": entry.selected_snapshot_sequence,
                "required_candidates": required,
                "available_candidates": available
            })
        })
        .collect();

    serde_json::to_string_pretty(&entries)
        .map_err(|error| RecoveryAuditExportError::JsonSerialization(
            error.to_string(),
        ))
}

fn csv_escape(value: &str) -> String {
    if value.contains(',')
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r')
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn export_csv(log: &RecoveryAuditLog) -> String {
    let mut output = String::from(
        "sequence,timestamp,actor,reason,decision,selected_snapshot_sequence,required_candidates,available_candidates\n",
    );

    for entry in log.entries() {
        let (required, available) = match entry.decision {
            RecoveryPolicyDecision::RejectedInsufficientCandidates {
                required,
                available,
            } => (
                required.to_string(),
                available.to_string(),
            ),
            _ => (String::new(), String::new()),
        };

        let fields = [
            entry.sequence.to_string(),
            entry.timestamp.to_string(),
            csv_escape(&entry.actor),
            csv_escape(entry.reason.as_deref().unwrap_or("")),
            decision_name(&entry.decision).to_owned(),
            entry
                .selected_snapshot_sequence
                .map(|value| value.to_string())
                .unwrap_or_default(),
            required,
            available,
        ];

        output.push_str(&fields.join(","));
        output.push('\n');
    }

    output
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
            Some("scheduled recovery".to_owned()),
            RecoveryPolicyDecision::Approved {
                selected_sequence: 4,
            },
        )
        .unwrap();

        log.record(
            200,
            "security team",
            Some("integrity review".to_owned()),
            RecoveryPolicyDecision::RejectedHistoryIntegrity,
        )
        .unwrap();

        log
    }

    #[test]
    fn exports_csv_header_and_entries() {
        let output = export_recovery_audit(
            &sample_log(),
            RecoveryAuditExportFormat::Csv,
        )
        .unwrap();

        assert!(output.starts_with("sequence,timestamp,actor"));
        assert!(output.contains("approved"));
        assert!(output.contains("rejected_history_integrity"));
    }

    #[test]
    fn exports_json_array() {
        let output = export_recovery_audit(
            &sample_log(),
            RecoveryAuditExportFormat::Json,
        )
        .unwrap();

        let parsed: serde_json::Value =
            serde_json::from_str(&output).unwrap();

        assert_eq!(parsed.as_array().unwrap().len(), 2);
        assert_eq!(parsed[0]["selected_snapshot_sequence"], 4);
    }

    #[test]
    fn escapes_csv_fields() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator,admin",
            Some("reason with \"quotes\"".to_owned()),
            RecoveryPolicyDecision::RejectedHistoryIntegrity,
        )
        .unwrap();

        let output = export_recovery_audit(
            &log,
            RecoveryAuditExportFormat::Csv,
        )
        .unwrap();

        assert!(output.contains("\"operator,admin\""));
        assert!(output.contains("\"reason with \"\"quotes\"\"\""));
    }

    #[test]
    fn exports_empty_log() {
        let log = RecoveryAuditLog::new();

        let output = export_recovery_audit(
            &log,
            RecoveryAuditExportFormat::Csv,
        )
        .unwrap();

        assert_eq!(
            output.lines().count(),
            1
        );
    }
}
