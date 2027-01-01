use crate::analysis_run_archive_bundle::{
    AnalysisRunArchiveBundle,
    ArchiveBundleProtection,
};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, Default)]
pub struct ArchiveCatalog {
    bundles: BTreeMap<String, AnalysisRunArchiveBundle>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveCatalogQuery {
    pub protection: Option<ArchiveBundleProtection>,
    pub created_after_unix_ms: Option<u64>,
    pub created_before_unix_ms: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveCatalogError {
    #[error("archive bundle already exists in catalog")]
    Duplicate,

    #[error("archive bundle was not found")]
    NotFound,

    #[error("archive bundle failed validation")]
    InvalidBundle,

    #[error("query start timestamp is later than its end timestamp")]
    InvalidTimeRange,
}

impl ArchiveCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        bundle: AnalysisRunArchiveBundle,
    ) -> Result<(), ArchiveCatalogError> {
        bundle.validate()
            .map_err(|_| ArchiveCatalogError::InvalidBundle)?;

        let id = bundle.archive().archive_id.clone();

        if self.bundles.contains_key(&id) {
            return Err(ArchiveCatalogError::Duplicate);
        }

        self.bundles.insert(id, bundle);
        Ok(())
    }

    pub fn get(
        &self,
        archive_id: &str,
    ) -> Result<&AnalysisRunArchiveBundle, ArchiveCatalogError> {
        self.bundles
            .get(archive_id)
            .ok_or(ArchiveCatalogError::NotFound)
    }

    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Result<AnalysisRunArchiveBundle, ArchiveCatalogError> {
        self.bundles
            .remove(archive_id)
            .ok_or(ArchiveCatalogError::NotFound)
    }

    pub fn query(
        &self,
        query: &ArchiveCatalogQuery,
    ) -> Result<Vec<&AnalysisRunArchiveBundle>, ArchiveCatalogError> {
        if let (Some(start), Some(end)) = (
            query.created_after_unix_ms,
            query.created_before_unix_ms,
        ) {
            if start > end {
                return Err(ArchiveCatalogError::InvalidTimeRange);
            }
        }

        let mut matches: Vec<_> = self.bundles.values()
            .filter(|bundle| {
                if let Some(protection) = query.protection {
                    if bundle.protection() != protection {
                        return false;
                    }
                }

                if let Some(start) = query.created_after_unix_ms {
                    if bundle.created_at_unix_ms() < start {
                        return false;
                    }
                }

                if let Some(end) = query.created_before_unix_ms {
                    if bundle.created_at_unix_ms() > end {
                        return false;
                    }
                }

                true
            })
            .collect();

        matches.sort_by(|a, b| {
            a.created_at_unix_ms()
                .cmp(&b.created_at_unix_ms())
                .then_with(|| {
                    a.archive().archive_id.cmp(&b.archive().archive_id)
                })
        });

        if let Some(limit) = query.limit {
            matches.truncate(limit);
        }

        Ok(matches)
    }

    pub fn len(&self) -> usize {
        self.bundles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }

    pub fn ids(&self) -> Vec<&str> {
        self.bundles.keys().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn bundle(id: &str, timestamp: u64) -> AnalysisRunArchiveBundle {
        let archive = AnalysisRunArchive::create(
            id,
            timestamp,
            AnalysisRunHistory::new(),
        ).unwrap();

        AnalysisRunArchiveBundle::new(archive, timestamp + 1).unwrap()
    }

    #[test]
    fn inserts_and_retrieves_bundle() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(bundle("archive-001", 100)).unwrap();

        assert_eq!(catalog.len(), 1);
        assert_eq!(
            catalog.get("archive-001").unwrap().archive().archive_id,
            "archive-001"
        );
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(bundle("archive-001", 100)).unwrap();

        assert!(matches!(
            catalog.insert(bundle("archive-001", 200)),
            Err(ArchiveCatalogError::Duplicate)
        ));
    }

    #[test]
    fn filters_by_creation_time() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(bundle("archive-001", 100)).unwrap();
        catalog.insert(bundle("archive-002", 200)).unwrap();
        catalog.insert(bundle("archive-003", 300)).unwrap();

        let query = ArchiveCatalogQuery {
            created_after_unix_ms: Some(150),
            created_before_unix_ms: Some(350),
            ..Default::default()
        };

        let results = catalog.query(&query).unwrap();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].archive().archive_id, "archive-002");
    }

    #[test]
    fn applies_result_limit() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(bundle("archive-001", 100)).unwrap();
        catalog.insert(bundle("archive-002", 200)).unwrap();

        let query = ArchiveCatalogQuery {
            limit: Some(1),
            ..Default::default()
        };

        assert_eq!(catalog.query(&query).unwrap().len(), 1);
    }

    #[test]
    fn rejects_invalid_time_range() {
        let catalog = ArchiveCatalog::new();

        let query = ArchiveCatalogQuery {
            created_after_unix_ms: Some(500),
            created_before_unix_ms: Some(100),
            ..Default::default()
        };

        assert!(matches!(
            catalog.query(&query),
            Err(ArchiveCatalogError::InvalidTimeRange)
        ));
    }

    #[test]
    fn removes_bundle() {
        let mut catalog = ArchiveCatalog::new();
        catalog.insert(bundle("archive-001", 100)).unwrap();

        catalog.remove("archive-001").unwrap();

        assert!(catalog.is_empty());
    }
}
