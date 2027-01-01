use crate::analysis_run_archive::AnalysisRunArchive;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArchiveStorageError {
    #[error("archive identifier already exists")]
    AlreadyExists,

    #[error("archive was not found")]
    NotFound,

    #[error("archive integrity verification failed")]
    IntegrityFailure,
}

#[derive(Clone, Debug, Default)]
pub struct InMemoryArchiveStorage {
    archives: BTreeMap<String, AnalysisRunArchive>,
}

impl InMemoryArchiveStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        archive: AnalysisRunArchive,
    ) -> Result<(), ArchiveStorageError> {
        archive.verify()
            .map_err(|_| ArchiveStorageError::IntegrityFailure)?;

        let id = archive.archive_id.clone();

        if self.archives.contains_key(&id) {
            return Err(ArchiveStorageError::AlreadyExists);
        }

        self.archives.insert(id, archive);
        Ok(())
    }

    pub fn get(
        &self,
        archive_id: &str,
    ) -> Result<&AnalysisRunArchive, ArchiveStorageError> {
        self.archives
            .get(archive_id)
            .ok_or(ArchiveStorageError::NotFound)
    }

    pub fn verify(
        &self,
        archive_id: &str,
    ) -> Result<(), ArchiveStorageError> {
        self.get(archive_id)?
            .verify()
            .map_err(|_| ArchiveStorageError::IntegrityFailure)
    }

    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Result<AnalysisRunArchive, ArchiveStorageError> {
        self.archives
            .remove(archive_id)
            .ok_or(ArchiveStorageError::NotFound)
    }

    pub fn contains(&self, archive_id: &str) -> bool {
        self.archives.contains_key(archive_id)
    }

    pub fn len(&self) -> usize {
        self.archives.len()
    }

    pub fn is_empty(&self) -> bool {
        self.archives.is_empty()
    }

    pub fn archive_ids(&self) -> Vec<&str> {
        self.archives.keys()
            .map(String::as_str)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn make_archive(id: &str) -> AnalysisRunArchive {
        AnalysisRunArchive::create(
            id,
            1_000,
            AnalysisRunHistory::new(),
        ).unwrap()
    }

    #[test]
    fn inserts_and_retrieves_archive() {
        let mut storage = InMemoryArchiveStorage::new();

        storage.insert(make_archive("archive-001")).unwrap();

        assert!(storage.contains("archive-001"));
        assert_eq!(storage.len(), 1);
        assert_eq!(
            storage.get("archive-001").unwrap().archive_id,
            "archive-001"
        );
    }

    #[test]
    fn rejects_duplicate_archive() {
        let mut storage = InMemoryArchiveStorage::new();

        storage.insert(make_archive("archive-001")).unwrap();

        assert!(matches!(
            storage.insert(make_archive("archive-001")),
            Err(ArchiveStorageError::AlreadyExists)
        ));
    }

    #[test]
    fn removes_archive() {
        let mut storage = InMemoryArchiveStorage::new();
        storage.insert(make_archive("archive-001")).unwrap();

        let removed = storage.remove("archive-001").unwrap();

        assert_eq!(removed.archive_id, "archive-001");
        assert!(storage.is_empty());
    }

    #[test]
    fn reports_missing_archive() {
        let storage = InMemoryArchiveStorage::new();

        assert!(matches!(
            storage.get("missing"),
            Err(ArchiveStorageError::NotFound)
        ));
    }

    #[test]
    fn verifies_stored_archive() {
        let mut storage = InMemoryArchiveStorage::new();
        storage.insert(make_archive("archive-001")).unwrap();

        assert!(storage.verify("archive-001").is_ok());
    }
}
