use crate::analysis_run_archive_catalog_recovery_audit::{
    RecoveryAuditEntry,
    RecoveryAuditLog,
};
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditQuery {
    pub actor: Option<String>,
    pub from_timestamp: Option<u64>,
    pub to_timestamp: Option<u64>,
    pub approved_only: Option<bool>,
    pub selected_snapshot_sequence: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAuditPage {
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAuditQueryError {
    InvalidTimestampRange,
    ZeroPageLimit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuditQueryResult {
    pub total_matches: usize,
    pub offset: usize,
    pub limit: usize,
    pub entries: Vec<RecoveryAuditEntry>,
}

impl RecoveryAuditQuery {
    pub fn validate(&self) -> Result<(), RecoveryAuditQueryError> {
        if let (Some(from), Some(to)) =
            (self.from_timestamp, self.to_timestamp)
        {
            if from > to {
                return Err(RecoveryAuditQueryError::InvalidTimestampRange);
            }
        }

        Ok(())
    }

    pub fn matches(&self, entry: &RecoveryAuditEntry) -> bool {
        if let Some(actor) = &self.actor {
            if !entry.actor.eq_ignore_ascii_case(actor) {
                return false;
            }
        }

        if let Some(from) = self.from_timestamp {
            if entry.timestamp < from {
                return false;
            }
        }

        if let Some(to) = self.to_timestamp {
            if entry.timestamp > to {
                return false;
            }
        }

        if let Some(approved_only) = self.approved_only {
            let approved = matches!(
                entry.decision,
                RecoveryPolicyDecision::Approved { .. }
            );

            if approved != approved_only {
                return false;
            }
        }

        if let Some(sequence) = self.selected_snapshot_sequence {
            if entry.selected_snapshot_sequence != Some(sequence) {
                return false;
            }
        }

        true
    }
}

pub fn query_recovery_audit(
    log: &RecoveryAuditLog,
    query: &RecoveryAuditQuery,
    page: RecoveryAuditPage,
) -> Result<RecoveryAuditQueryResult, RecoveryAuditQueryError> {
    query.validate()?;

    if page.limit == 0 {
        return Err(RecoveryAuditQueryError::ZeroPageLimit);
    }

    let matching: Vec<&RecoveryAuditEntry> = log
        .entries()
        .iter()
        .filter(|entry| query.matches(entry))
        .collect();

    let total_matches = matching.len();

    let entries = matching
        .into_iter()
        .skip(page.offset)
        .take(page.limit)
        .cloned()
        .collect();

    Ok(RecoveryAuditQueryResult {
        total_matches,
        offset: page.offset,
        limit: page.limit,
        entries,
    })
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
                selected_sequence: 7,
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
                selected_sequence: 9,
            },
        )
        .unwrap();

        log
    }

    #[test]
    fn filters_by_actor() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery {
                actor: Some("OPERATOR".to_owned()),
                ..Default::default()
            },
            RecoveryAuditPage {
                offset: 0,
                limit: 10,
            },
        )
        .unwrap();

        assert_eq!(result.total_matches, 2);
        assert!(result.entries.iter().all(|entry| entry.actor == "operator"));
    }

    #[test]
    fn filters_by_timestamp_range() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery {
                from_timestamp: Some(150),
                to_timestamp: Some(300),
                ..Default::default()
            },
            RecoveryAuditPage {
                offset: 0,
                limit: 10,
            },
        )
        .unwrap();

        assert_eq!(result.total_matches, 2);
        assert_eq!(result.entries[0].timestamp, 200);
    }

    #[test]
    fn filters_approved_decisions() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery {
                approved_only: Some(true),
                ..Default::default()
            },
            RecoveryAuditPage {
                offset: 0,
                limit: 10,
            },
        )
        .unwrap();

        assert_eq!(result.total_matches, 2);
    }

    #[test]
    fn filters_by_selected_snapshot() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery {
                selected_snapshot_sequence: Some(9),
                ..Default::default()
            },
            RecoveryAuditPage {
                offset: 0,
                limit: 10,
            },
        )
        .unwrap();

        assert_eq!(result.total_matches, 1);
        assert_eq!(result.entries[0].timestamp, 300);
    }

    #[test]
    fn paginates_results() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery::default(),
            RecoveryAuditPage {
                offset: 1,
                limit: 1,
            },
        )
        .unwrap();

        assert_eq!(result.total_matches, 3);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].timestamp, 200);
    }

    #[test]
    fn rejects_invalid_timestamp_range() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery {
                from_timestamp: Some(300),
                to_timestamp: Some(100),
                ..Default::default()
            },
            RecoveryAuditPage {
                offset: 0,
                limit: 10,
            },
        );

        assert_eq!(
            result,
            Err(RecoveryAuditQueryError::InvalidTimestampRange)
        );
    }

    #[test]
    fn rejects_zero_page_limit() {
        let log = sample_log();

        let result = query_recovery_audit(
            &log,
            &RecoveryAuditQuery::default(),
            RecoveryAuditPage {
                offset: 0,
                limit: 0,
            },
        );

        assert_eq!(
            result,
            Err(RecoveryAuditQueryError::ZeroPageLimit)
        );
    }
}
