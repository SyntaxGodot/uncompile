use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditFilter {
    pub actor: Option<String>,
    pub minimum_timestamp: Option<u64>,
    pub maximum_timestamp: Option<u64>,
    pub selected_sequence: Option<u64>,
    pub approved_only: bool,
    pub rejected_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAuditFilterError {
    InvalidTimestampRange,
    ConflictingDecisionFilters,
    EmptyActor,
}

impl RecoveryAuditFilter {
    pub fn validate(&self) -> Result<(), RecoveryAuditFilterError> {
        if self.approved_only && self.rejected_only {
            return Err(RecoveryAuditFilterError::ConflictingDecisionFilters);
        }

        if matches!(
            (self.minimum_timestamp, self.maximum_timestamp),
            (Some(minimum), Some(maximum)) if minimum > maximum
        ) {
            return Err(RecoveryAuditFilterError::InvalidTimestampRange);
        }

        if self.actor.as_ref().is_some_and(|actor| actor.trim().is_empty()) {
            return Err(RecoveryAuditFilterError::EmptyActor);
        }

        Ok(())
    }

    pub fn matches_entry(&self, entry: &crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditEntry) -> bool {
        if self.actor.as_ref().is_some_and(|actor| actor != &entry.actor) {
            return false;
        }

        if self.minimum_timestamp.is_some_and(|minimum| entry.timestamp < minimum) {
            return false;
        }

        if self.maximum_timestamp.is_some_and(|maximum| entry.timestamp > maximum) {
            return false;
        }

        let approved = matches!(
            &entry.decision,
            RecoveryPolicyDecision::Approved { .. }
        );

        if self.approved_only && !approved {
            return false;
        }

        if self.rejected_only && approved {
            return false;
        }

        if let Some(sequence) = self.selected_sequence {
            let selected = match &entry.decision {
                RecoveryPolicyDecision::Approved {
                    selected_sequence,
                } => Some(*selected_sequence),
                _ => None,
            };

            if selected != Some(sequence) {
                return false;
            }
        }

        true
    }

    pub fn apply<'a>(
        &self,
        log: &'a RecoveryAuditLog,
    ) -> Result<Vec<&'a crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditEntry>, RecoveryAuditFilterError> {
        self.validate()?;

        Ok(log
            .entries()
            .iter()
            .filter(|entry| self.matches_entry(entry))
            .collect())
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
    fn filters_by_actor() {
        let filter = RecoveryAuditFilter {
            actor: Some("operator".to_owned()),
            ..Default::default()
        };

        let results = filter.apply(&sample_log()).unwrap();

        assert_eq!(results.len(), 2);
    }

    #[test]
    fn filters_by_timestamp_range() {
        let filter = RecoveryAuditFilter {
            minimum_timestamp: Some(150),
            maximum_timestamp: Some(250),
            ..Default::default()
        };

        let results = filter.apply(&sample_log()).unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].timestamp, 200);
    }

    #[test]
    fn filters_approved_entries() {
        let filter = RecoveryAuditFilter {
            approved_only: true,
            ..Default::default()
        };

        assert_eq!(filter.apply(&sample_log()).unwrap().len(), 2);
    }

    #[test]
    fn filters_by_selected_snapshot() {
        let filter = RecoveryAuditFilter {
            selected_sequence: Some(8),
            ..Default::default()
        };

        let results = filter.apply(&sample_log()).unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].timestamp, 300);
    }

    #[test]
    fn rejects_conflicting_filters() {
        let filter = RecoveryAuditFilter {
            approved_only: true,
            rejected_only: true,
            ..Default::default()
        };

        assert_eq!(
            filter.validate(),
            Err(RecoveryAuditFilterError::ConflictingDecisionFilters)
        );
    }

    #[test]
    fn rejects_invalid_timestamp_range() {
        let filter = RecoveryAuditFilter {
            minimum_timestamp: Some(500),
            maximum_timestamp: Some(100),
            ..Default::default()
        };

        assert_eq!(
            filter.validate(),
            Err(RecoveryAuditFilterError::InvalidTimestampRange)
        );
    }
}
