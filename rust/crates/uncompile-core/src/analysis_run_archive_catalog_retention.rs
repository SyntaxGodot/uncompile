use crate::analysis_run_archive_catalog_history::{
    ArchiveCatalogSnapshotHistory,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRetentionPolicy {
    pub max_entries: usize,
    pub max_age_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapshotRetentionReport {
    pub examined: usize,
    pub removed_by_age: usize,
    pub removed_by_count: usize,
    pub remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRetentionError {
    ZeroMaximumEntries,
}

impl SnapshotRetentionPolicy {
    pub fn new(
        max_entries: usize,
        max_age_seconds: Option<u64>,
    ) -> Result<Self, SnapshotRetentionError> {
        if max_entries == 0 {
            return Err(SnapshotRetentionError::ZeroMaximumEntries);
        }

        Ok(Self {
            max_entries,
            max_age_seconds,
        })
    }

    pub fn prune(
        &self,
        history: &mut ArchiveCatalogSnapshotHistory,
        now: u64,
    ) -> SnapshotRetentionReport {
        let examined = history.len();
        let mut report = SnapshotRetentionReport {
            examined,
            ..SnapshotRetentionReport::default()
        };

        if let Some(max_age) = self.max_age_seconds {
            let cutoff = now.saturating_sub(max_age);

            let expired_sequences: Vec<u64> = history
                .entries()
                .filter(|entry| entry.snapshot.created_at < cutoff)
                .map(|entry| entry.sequence)
                .collect();

            for sequence in expired_sequences {
                if history.remove(sequence) {
                    report.removed_by_age += 1;
                }
            }
        }

        while history.len() > self.max_entries {
            if history.remove_oldest() {
                report.removed_by_count += 1;
            } else {
                break;
            }
        }

        report.remaining = history.len();
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_history::ArchiveCatalogSnapshotHistory;
    use crate::analysis_run_archive_catalog_snapshot::ArchiveCatalogSnapshot;

    fn snapshot(timestamp: u64) -> ArchiveCatalogSnapshot {
        ArchiveCatalogSnapshot {
            created_at: timestamp,
            fingerprint: format!("fingerprint-{timestamp}"),
            archive_count: 0,
        }
    }

    #[test]
    fn rejects_zero_entry_limit() {
        assert_eq!(
            SnapshotRetentionPolicy::new(0, None),
            Err(SnapshotRetentionError::ZeroMaximumEntries)
        );
    }

    #[test]
    fn removes_expired_snapshots() {
        let mut history = ArchiveCatalogSnapshotHistory::new(10).unwrap();

        history.append(snapshot(10)).unwrap();
        history.append(snapshot(20)).unwrap();
        history.append(snapshot(30)).unwrap();

        let policy = SnapshotRetentionPolicy::new(10, Some(15)).unwrap();
        let report = policy.prune(&mut history, 30);

        assert_eq!(report.examined, 3);
        assert_eq!(report.removed_by_age, 1);
        assert_eq!(report.remaining, 2);
        assert_eq!(history.oldest().unwrap().snapshot.created_at, 20);
    }

    #[test]
    fn enforces_entry_limit_after_age_pruning() {
        let mut history = ArchiveCatalogSnapshotHistory::new(10).unwrap();

        for timestamp in [10, 20, 30, 40, 50] {
            history.append(snapshot(timestamp)).unwrap();
        }

        let policy = SnapshotRetentionPolicy::new(2, None).unwrap();
        let report = policy.prune(&mut history, 50);

        assert_eq!(report.removed_by_age, 0);
        assert_eq!(report.removed_by_count, 3);
        assert_eq!(report.remaining, 2);
        assert_eq!(history.oldest().unwrap().snapshot.created_at, 40);
    }

    #[test]
    fn handles_empty_history() {
        let mut history = ArchiveCatalogSnapshotHistory::new(3).unwrap();
        let policy = SnapshotRetentionPolicy::new(2, Some(60)).unwrap();

        let report = policy.prune(&mut history, 100);

        assert_eq!(report.examined, 0);
        assert_eq!(report.remaining, 0);
    }

    #[test]
    fn retains_snapshot_at_exact_cutoff() {
        let mut history = ArchiveCatalogSnapshotHistory::new(5).unwrap();

        history.append(snapshot(80)).unwrap();
        history.append(snapshot(81)).unwrap();

        let policy = SnapshotRetentionPolicy::new(5, Some(20)).unwrap();
        let report = policy.prune(&mut history, 100);

        assert_eq!(report.removed_by_age, 0);
        assert_eq!(report.remaining, 2);
    }
}
