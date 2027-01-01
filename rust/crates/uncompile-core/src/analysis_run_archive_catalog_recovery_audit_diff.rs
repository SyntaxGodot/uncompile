use std::collections::BTreeMap;

use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuditEntrySnapshot {
    pub sequence: u64,
    pub timestamp: u64,
    pub actor: String,
    pub selected_sequence: Option<u64>,
    pub decision: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAuditChange {
    Added(RecoveryAuditEntrySnapshot),
    Removed(RecoveryAuditEntrySnapshot),
    Modified {
        before: RecoveryAuditEntrySnapshot,
        after: RecoveryAuditEntrySnapshot,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditDiff {
    pub added: Vec<RecoveryAuditEntrySnapshot>,
    pub removed: Vec<RecoveryAuditEntrySnapshot>,
    pub modified: Vec<(RecoveryAuditEntrySnapshot, RecoveryAuditEntrySnapshot)>,
}

impl RecoveryAuditDiff {
    pub fn between(
        before: &RecoveryAuditLog,
        after: &RecoveryAuditLog,
    ) -> Self {
        let before_entries = snapshots(before);
        let after_entries = snapshots(after);

        let mut diff = Self::default();

        for (sequence, old_entry) in &before_entries {
            match after_entries.get(sequence) {
                None => diff.removed.push(old_entry.clone()),
                Some(new_entry) if old_entry != new_entry => {
                    diff.modified
                        .push((old_entry.clone(), new_entry.clone()));
                }
                Some(_) => {}
            }
        }

        for (sequence, new_entry) in &after_entries {
            if !before_entries.contains_key(sequence) {
                diff.added.push(new_entry.clone());
            }
        }

        diff
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.modified.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        self.added.len() + self.removed.len() + self.modified.len()
    }

    pub fn changes(&self) -> Vec<RecoveryAuditChange> {
        let mut changes = Vec::with_capacity(self.total_changes());

        changes.extend(
            self.added
                .iter()
                .cloned()
                .map(RecoveryAuditChange::Added),
        );

        changes.extend(
            self.removed
                .iter()
                .cloned()
                .map(RecoveryAuditChange::Removed),
        );

        changes.extend(
            self.modified
                .iter()
                .cloned()
                .map(|(before, after)| RecoveryAuditChange::Modified {
                    before,
                    after,
                }),
        );

        changes
    }
}

fn snapshots(
    log: &RecoveryAuditLog,
) -> BTreeMap<u64, RecoveryAuditEntrySnapshot> {
    log.entries()
        .iter()
        .map(|entry| {
            let decision = format!("{:?}", &entry.decision);

            let selected_sequence = match &entry.decision {
                crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision::Approved {
                    selected_sequence,
                } => Some(*selected_sequence),
                _ => None,
            };

            (
                entry.sequence,
                RecoveryAuditEntrySnapshot {
                    sequence: entry.sequence,
                    timestamp: entry.timestamp,
                    actor: entry.actor.clone(),
                    selected_sequence,
                    decision,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
    use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

    fn approved_log(timestamp: u64) -> RecoveryAuditLog {
        let mut log = RecoveryAuditLog::new();

        log.record(
            timestamp,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 4,
            },
        )
        .unwrap();

        log
    }

    #[test]
    fn identical_logs_have_empty_diff() {
        let first = approved_log(100);
        let second = approved_log(100);

        let diff = RecoveryAuditDiff::between(&first, &second);

        assert!(diff.is_empty());
        assert_eq!(diff.total_changes(), 0);
    }

    #[test]
    fn detects_added_entries() {
        let first = approved_log(100);
        let mut second = approved_log(100);

        second
            .record(
                200,
                "reviewer",
                None,
                RecoveryPolicyDecision::RejectedHistoryIntegrity,
            )
            .unwrap();

        let diff = RecoveryAuditDiff::between(&first, &second);

        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.total_changes(), 1);
    }

    #[test]
    fn detects_modified_entries() {
        let first = approved_log(100);
        let second = approved_log(101);

        let diff = RecoveryAuditDiff::between(&first, &second);

        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].0.timestamp, 100);
        assert_eq!(diff.modified[0].1.timestamp, 101);
    }

    #[test]
    fn detects_removed_entries() {
        let mut first = RecoveryAuditLog::new();

        first
            .record(
                100,
                "operator",
                None,
                RecoveryPolicyDecision::Approved {
                    selected_sequence: 4,
                },
            )
            .unwrap();

        first
            .record(
                200,
                "reviewer",
                None,
                RecoveryPolicyDecision::RejectedHistoryIntegrity,
            )
            .unwrap();

        let second = approved_log(100);

        let diff = RecoveryAuditDiff::between(&first, &second);

        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].sequence, 1);
    }

    #[test]
    fn exposes_typed_change_list() {
        let first = approved_log(100);
        let second = approved_log(101);

        let diff = RecoveryAuditDiff::between(&first, &second);

        assert!(matches!(
            diff.changes().first(),
            Some(RecoveryAuditChange::Modified { .. })
        ));
    }
}
