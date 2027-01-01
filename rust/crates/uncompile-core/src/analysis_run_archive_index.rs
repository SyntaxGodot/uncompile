use crate::analysis_run_archive::AnalysisRunArchive;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveIndexEntry {
    pub archive_id: String,
    pub created_at_unix_ms: u64,
    pub record_count: usize,
    pub content_sha256: String,
}

impl From<&AnalysisRunArchive> for ArchiveIndexEntry {
    fn from(archive: &AnalysisRunArchive) -> Self {
        Self {
            archive_id: archive.archive_id.clone(),
            created_at_unix_ms: archive.created_at_unix_ms,
            record_count: archive.record_count,
            content_sha256: archive.content_sha256.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunArchiveIndex {
    entries: BTreeMap<String, ArchiveIndexEntry>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ArchiveIndexError {
    #[error("archive identifier cannot be empty")]
    EmptyIdentifier,

    #[error("archive identifier already exists")]
    DuplicateIdentifier,

    #[error("archive index entry is invalid")]
    InvalidEntry,

    #[error("archive identifier was not found")]
    NotFound,
}

impl AnalysisRunArchiveIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        archive: &AnalysisRunArchive,
    ) -> Result<(), ArchiveIndexError> {
        archive.verify().map_err(|_| ArchiveIndexError::InvalidEntry)?;

        if archive.archive_id.trim().is_empty() {
            return Err(ArchiveIndexError::EmptyIdentifier);
        }

        if self.entries.contains_key(&archive.archive_id) {
            return Err(ArchiveIndexError::DuplicateIdentifier);
        }

        let entry = ArchiveIndexEntry::from(archive);
        self.entries.insert(entry.archive_id.clone(), entry);

        Ok(())
    }

    pub fn get(&self, archive_id: &str) -> Option<&ArchiveIndexEntry> {
        self.entries.get(archive_id)
    }

    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Result<ArchiveIndexEntry, ArchiveIndexError> {
        self.entries
            .remove(archive_id)
            .ok_or(ArchiveIndexError::NotFound)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn validate(&self) -> Result<(), ArchiveIndexError> {
        for (key, entry) in &self.entries {
            if key.trim().is_empty() {
                return Err(ArchiveIndexError::EmptyIdentifier);
            }

            if key != &entry.archive_id
                || entry.created_at_unix_ms == 0
                || entry.content_sha256.len() != 64
                || !entry.content_sha256.bytes().all(|byte| {
                    byte.is_ascii_hexdigit()
                })
            {
                return Err(ArchiveIndexError::InvalidEntry);
            }
        }

        Ok(())
    }

    pub fn chronological(&self) -> Vec<&ArchiveIndexEntry> {
        let mut entries: Vec<_> = self.entries.values().collect();

        entries.sort_by(|left, right| {
            left.created_at_unix_ms
                .cmp(&right.created_at_unix_ms)
                .then_with(|| left.archive_id.cmp(&right.archive_id))
        });

        entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn archive(id: &str, timestamp: u64) -> AnalysisRunArchive {
        AnalysisRunArchive::create(
            id,
            timestamp,
            AnalysisRunHistory::new(),
        ).unwrap()
    }

    #[test]
    fn registers_and_retrieves_archive() {
        let mut index = AnalysisRunArchiveIndex::new();
        let item = archive("archive-001", 1_000);

        index.register(&item).unwrap();

        assert_eq!(index.len(), 1);
        assert_eq!(
            index.get("archive-001").unwrap().record_count,
            0
        );
    }

    #[test]
    fn rejects_duplicate_identifier() {
        let mut index = AnalysisRunArchiveIndex::new();
        let item = archive("archive-001", 1_000);

        index.register(&item).unwrap();

        assert_eq!(
            index.register(&item),
            Err(ArchiveIndexError::DuplicateIdentifier)
        );
    }

    #[test]
    fn removes_archive() {
        let mut index = AnalysisRunArchiveIndex::new();
        index.register(&archive("archive-001", 1_000)).unwrap();

        let removed = index.remove("archive-001").unwrap();

        assert_eq!(removed.archive_id, "archive-001");
        assert!(index.is_empty());
    }

    #[test]
    fn sorts_archives_chronologically() {
        let mut index = AnalysisRunArchiveIndex::new();

        index.register(&archive("later", 3_000)).unwrap();
        index.register(&archive("earlier", 1_000)).unwrap();

        let ordered = index.chronological();

        assert_eq!(ordered[0].archive_id, "earlier");
        assert_eq!(ordered[1].archive_id, "later");
    }

    #[test]
    fn validates_index() {
        let mut index = AnalysisRunArchiveIndex::new();
        index.register(&archive("archive-001", 1_000)).unwrap();

        assert!(index.validate().is_ok());
    }
}
