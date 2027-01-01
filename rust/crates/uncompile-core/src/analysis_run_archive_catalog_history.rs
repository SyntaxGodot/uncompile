use std::collections::VecDeque;

use thiserror::Error;

use crate::analysis_run_archive_catalog_snapshot::ArchiveCatalogSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHistoryEntry {
    pub sequence: u64,
    pub snapshot: ArchiveCatalogSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHistoryComparison {
    pub previous_sequence: u64,
    pub current_sequence: u64,
    pub previous_fingerprint: String,
    pub current_fingerprint: String,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotHistoryError {
    #[error("snapshot history capacity must be greater than zero")]
    ZeroCapacity,

    #[error("snapshot timestamp {timestamp} is not newer than the latest timestamp {latest}")]
    NonIncreasingTimestamp {
        timestamp: u64,
        latest: u64,
    },

    #[error("snapshot history sequence counter is exhausted")]
    SequenceExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveCatalogSnapshotHistory {
    entries: VecDeque<SnapshotHistoryEntry>,
    capacity: usize,
    next_sequence: u64,
}

impl ArchiveCatalogSnapshotHistory {
    pub fn new(capacity: usize) -> Result<Self, SnapshotHistoryError> {
        if capacity == 0 {
            return Err(SnapshotHistoryError::ZeroCapacity);
        }

        Ok(Self {
            entries: VecDeque::with_capacity(capacity),
            capacity,
            next_sequence: 0,
        })
    }

    pub fn append(
        &mut self,
        snapshot: ArchiveCatalogSnapshot,
    ) -> Result<u64, SnapshotHistoryError> {
        if let Some(latest) = self.entries.back() {
            let latest_timestamp = latest.snapshot.created_at;

            if snapshot.created_at <= latest_timestamp {
                return Err(SnapshotHistoryError::NonIncreasingTimestamp {
                    timestamp: snapshot.created_at,
                    latest: latest_timestamp,
                });
            }
        }

        let next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(SnapshotHistoryError::SequenceExhausted)?;

        let sequence = self.next_sequence;

        self.entries.push_back(SnapshotHistoryEntry {
            sequence,
            snapshot,
        });

        self.next_sequence = next_sequence;

        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }

        Ok(sequence)
    }

    pub fn latest(&self) -> Option<&SnapshotHistoryEntry> {
        self.entries.back()
    }

    pub fn oldest(&self) -> Option<&SnapshotHistoryEntry> {
        self.entries.front()
    }

    pub fn get(&self, sequence: u64) -> Option<&SnapshotHistoryEntry> {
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

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn entries(&self) -> impl Iterator<Item = &SnapshotHistoryEntry> {
        self.entries.iter()
    }

    pub fn compare_latest(&self) -> Option<SnapshotHistoryComparison> {
        if self.entries.len() < 2 {
            return None;
        }

        let previous = &self.entries[self.entries.len() - 2];
        let current = self.entries.back()?;

        let previous_fingerprint = previous.snapshot.fingerprint.clone();
        let current_fingerprint = current.snapshot.fingerprint.clone();

        Some(SnapshotHistoryComparison {
            previous_sequence: previous.sequence,
            current_sequence: current.sequence,
            changed: previous_fingerprint != current_fingerprint,
            previous_fingerprint,
            current_fingerprint,
        })
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(created_at: u64, fingerprint: &str) -> ArchiveCatalogSnapshot {
        ArchiveCatalogSnapshot {
            created_at,
            fingerprint: fingerprint.to_owned(),
            archive_count: 0,
        }
    }

    #[test]
    fn rejects_zero_capacity() {
        assert_eq!(
            ArchiveCatalogSnapshotHistory::new(0).unwrap_err(),
            SnapshotHistoryError::ZeroCapacity
        );
    }

    #[test]
    fn appends_snapshots_in_timestamp_order() {
        let mut history = ArchiveCatalogSnapshotHistory::new(3).unwrap();

        assert_eq!(history.append(snapshot(10, "a")).unwrap(), 0);
        assert_eq!(history.append(snapshot(20, "b")).unwrap(), 1);
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn rejects_duplicate_or_older_timestamps() {
        let mut history = ArchiveCatalogSnapshotHistory::new(3).unwrap();
        history.append(snapshot(10, "a")).unwrap();

        assert!(matches!(
            history.append(snapshot(10, "b")),
            Err(SnapshotHistoryError::NonIncreasingTimestamp { .. })
        ));

        assert!(matches!(
            history.append(snapshot(9, "c")),
            Err(SnapshotHistoryError::NonIncreasingTimestamp { .. })
        ));

        assert_eq!(history.len(), 1);
    }

    #[test]
    fn evicts_oldest_entry_when_capacity_is_reached() {
        let mut history = ArchiveCatalogSnapshotHistory::new(2).unwrap();

        history.append(snapshot(10, "a")).unwrap();
        history.append(snapshot(20, "b")).unwrap();
        history.append(snapshot(30, "c")).unwrap();

        assert_eq!(history.len(), 2);
        assert!(history.get(0).is_none());
        assert!(history.get(1).is_some());
        assert!(history.get(2).is_some());
        assert_eq!(history.oldest().unwrap().snapshot.created_at, 20);
    }

    #[test]
    fn compares_latest_fingerprints() {
        let mut history = ArchiveCatalogSnapshotHistory::new(3).unwrap();

        history.append(snapshot(10, "same")).unwrap();
        history.append(snapshot(20, "same")).unwrap();

        let comparison = history.compare_latest().unwrap();

        assert!(!comparison.changed);
        assert_eq!(comparison.previous_sequence, 0);
        assert_eq!(comparison.current_sequence, 1);

        history.append(snapshot(30, "different")).unwrap();

        assert!(history.compare_latest().unwrap().changed);
    }

    #[test]
    fn clear_preserves_sequence_progression() {
        let mut history = ArchiveCatalogSnapshotHistory::new(2).unwrap();

        history.append(snapshot(10, "a")).unwrap();
        history.clear();

        assert!(history.is_empty());
        assert_eq!(history.append(snapshot(20, "b")).unwrap(), 1);
    }

    #[test]
    fn exposes_capacity_and_entries() {
        let mut history = ArchiveCatalogSnapshotHistory::new(4).unwrap();
        history.append(snapshot(10, "a")).unwrap();

        assert_eq!(history.capacity(), 4);
        assert_eq!(history.entries().count(), 1);
        assert_eq!(history.latest().unwrap().sequence, 0);
    }
}
