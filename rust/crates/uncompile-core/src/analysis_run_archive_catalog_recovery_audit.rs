use crate::analysis_run_archive_catalog_recovery_policy::{
    RecoveryPolicyDecision,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuditEntry {
    pub sequence: u64,
    pub timestamp: u64,
    pub selected_snapshot_sequence: Option<u64>,
    pub decision: RecoveryPolicyDecision,
    pub actor: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAuditError {
    EmptyActor,
    EmptyReason,
    NonIncreasingTimestamp {
        timestamp: u64,
        latest: u64,
    },
    SequenceExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditLog {
    entries: Vec<RecoveryAuditEntry>,
    next_sequence: u64,
}

impl RecoveryAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        timestamp: u64,
        actor: impl Into<String>,
        reason: Option<String>,
        decision: RecoveryPolicyDecision,
    ) -> Result<u64, RecoveryAuditError> {
        let actor = actor.into();

        if actor.trim().is_empty() {
            return Err(RecoveryAuditError::EmptyActor);
        }

        if reason.as_ref().is_some_and(|value| value.trim().is_empty()) {
            return Err(RecoveryAuditError::EmptyReason);
        }

        if let Some(latest) = self.entries.last() {
            if timestamp <= latest.timestamp {
                return Err(RecoveryAuditError::NonIncreasingTimestamp {
                    timestamp,
                    latest: latest.timestamp,
                });
            }
        }

        let next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(RecoveryAuditError::SequenceExhausted)?;

        let sequence = self.next_sequence;

        let selected_snapshot_sequence = match &decision {
            RecoveryPolicyDecision::Approved {
                selected_sequence,
            } => Some(*selected_sequence),
            _ => None,
        };

        self.entries.push(RecoveryAuditEntry {
            sequence,
            timestamp,
            selected_snapshot_sequence,
            decision,
            actor,
            reason,
        });

        self.next_sequence = next_sequence;

        Ok(sequence)
    }

    pub fn entries(&self) -> &[RecoveryAuditEntry] {
        &self.entries
    }

    pub fn latest(&self) -> Option<&RecoveryAuditEntry> {
        self.entries.last()
    }

    pub fn get(&self, sequence: u64) -> Option<&RecoveryAuditEntry> {
        self.entries
            .iter()
            .find(|entry| entry.sequence == sequence)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn approved_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                matches!(entry.decision, RecoveryPolicyDecision::Approved { .. })
            })
            .count()
    }

    pub fn rejected_count(&self) -> usize {
        self.entries.len() - self.approved_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_approved_decision() {
        let mut log = RecoveryAuditLog::new();

        let sequence = log
            .record(
                100,
                "operator",
                Some("scheduled recovery".to_owned()),
                RecoveryPolicyDecision::Approved {
                    selected_sequence: 7,
                },
            )
            .unwrap();

        assert_eq!(sequence, 0);
        assert_eq!(log.approved_count(), 1);
        assert_eq!(log.rejected_count(), 0);
        assert_eq!(
            log.latest().unwrap().selected_snapshot_sequence,
            Some(7)
        );
    }

    #[test]
    fn records_rejected_decision() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::RejectedNoEligibleCandidates,
        )
        .unwrap();

        assert_eq!(log.approved_count(), 0);
        assert_eq!(log.rejected_count(), 1);
    }

    #[test]
    fn rejects_empty_actor() {
        let mut log = RecoveryAuditLog::new();

        assert_eq!(
            log.record(
                100,
                " ",
                None,
                RecoveryPolicyDecision::RejectedNoEligibleCandidates,
            ),
            Err(RecoveryAuditError::EmptyActor)
        );
    }

    #[test]
    fn rejects_empty_reason() {
        let mut log = RecoveryAuditLog::new();

        assert_eq!(
            log.record(
                100,
                "operator",
                Some("  ".to_owned()),
                RecoveryPolicyDecision::RejectedNoEligibleCandidates,
            ),
            Err(RecoveryAuditError::EmptyReason)
        );
    }

    #[test]
    fn enforces_increasing_timestamps() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::RejectedNoEligibleCandidates,
        )
        .unwrap();

        assert!(matches!(
            log.record(
                100,
                "operator",
                None,
                RecoveryPolicyDecision::RejectedNoEligibleCandidates,
            ),
            Err(RecoveryAuditError::NonIncreasingTimestamp { .. })
        ));
    }

    #[test]
    fn preserves_sequence_after_rejected_input() {
        let mut log = RecoveryAuditLog::new();

        assert!(log
            .record(
                100,
                "",
                None,
                RecoveryPolicyDecision::RejectedNoEligibleCandidates,
            )
            .is_err());

        let sequence = log
            .record(
                101,
                "operator",
                None,
                RecoveryPolicyDecision::RejectedNoEligibleCandidates,
            )
            .unwrap();

        assert_eq!(sequence, 0);
    }

    #[test]
    fn supports_sequence_lookup() {
        let mut log = RecoveryAuditLog::new();

        log.record(
            100,
            "operator",
            None,
            RecoveryPolicyDecision::RejectedNoEligibleCandidates,
        )
        .unwrap();

        assert_eq!(log.get(0).unwrap().timestamp, 100);
        assert!(log.get(1).is_none());
    }
}
