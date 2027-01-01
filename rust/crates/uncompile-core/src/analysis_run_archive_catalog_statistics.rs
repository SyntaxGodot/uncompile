use crate::analysis_run_archive_bundle::{
    AnalysisRunArchiveBundle,
    ArchiveBundleProtection,
};
use crate::analysis_run_archive_catalog::ArchiveCatalog;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveCatalogStatistics {
    pub archive_count: usize,
    pub plain_count: usize,
    pub compressed_count: usize,
    pub encrypted_count: usize,
    pub compressed_and_encrypted_count: usize,
    pub earliest_created_at_unix_ms: Option<u64>,
    pub latest_created_at_unix_ms: Option<u64>,
    pub total_archive_id_bytes: u64,
}

impl ArchiveCatalogStatistics {
    pub fn protection_count(&self, protection: ArchiveBundleProtection) -> usize {
        match protection {
            ArchiveBundleProtection::Plain => self.plain_count,
            ArchiveBundleProtection::Compressed => self.compressed_count,
            ArchiveBundleProtection::Encrypted => self.encrypted_count,
            ArchiveBundleProtection::CompressedAndEncrypted => {
                self.compressed_and_encrypted_count
            }
        }
    }

    pub fn validate(&self) -> bool {
        let protection_total = self.plain_count
            .saturating_add(self.compressed_count)
            .saturating_add(self.encrypted_count)
            .saturating_add(self.compressed_and_encrypted_count);

        protection_total == self.archive_count
            && self.earliest_created_at_unix_ms
                <= self.latest_created_at_unix_ms
            && (self.archive_count == 0)
                == self.earliest_created_at_unix_ms.is_none()
    }
}

pub fn calculate_catalog_statistics(
    catalog: &ArchiveCatalog,
) -> ArchiveCatalogStatistics {
    let mut stats = ArchiveCatalogStatistics::default();

    for id in catalog.ids() {
        let Ok(bundle) = catalog.get(id) else {
            continue;
        };

        accumulate_bundle(&mut stats, bundle);
    }

    stats
}

fn accumulate_bundle(
    stats: &mut ArchiveCatalogStatistics,
    bundle: &AnalysisRunArchiveBundle,
) {
    stats.archive_count = stats.archive_count.saturating_add(1);

    match bundle.protection() {
        ArchiveBundleProtection::Plain => {
            stats.plain_count = stats.plain_count.saturating_add(1);
        }
        ArchiveBundleProtection::Compressed => {
            stats.compressed_count = stats.compressed_count.saturating_add(1);
        }
        ArchiveBundleProtection::Encrypted => {
            stats.encrypted_count = stats.encrypted_count.saturating_add(1);
        }
        ArchiveBundleProtection::CompressedAndEncrypted => {
            stats.compressed_and_encrypted_count =
                stats.compressed_and_encrypted_count.saturating_add(1);
        }
    }

    let timestamp = bundle.created_at_unix_ms();

    stats.earliest_created_at_unix_ms = Some(
        stats.earliest_created_at_unix_ms
            .map_or(timestamp, |current| current.min(timestamp)),
    );

    stats.latest_created_at_unix_ms = Some(
        stats.latest_created_at_unix_ms
            .map_or(timestamp, |current| current.max(timestamp)),
    );

    stats.total_archive_id_bytes = stats.total_archive_id_bytes
        .saturating_add(bundle.archive().archive_id.len() as u64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_history::AnalysisRunHistory;
    use crate::analysis_run_archive_bundle::AnalysisRunArchiveBundle;
    use crate::analysis_run_archive_catalog::ArchiveCatalog;

    fn make_bundle(id: &str, timestamp: u64) -> AnalysisRunArchiveBundle {
        let archive = AnalysisRunArchive::create(
            id,
            timestamp,
            AnalysisRunHistory::new(),
        ).unwrap();

        AnalysisRunArchiveBundle::new(archive, timestamp + 1).unwrap()
    }

    #[test]
    fn calculates_empty_catalog_statistics() {
        let stats = calculate_catalog_statistics(&ArchiveCatalog::new());

        assert_eq!(stats.archive_count, 0);
        assert_eq!(stats.earliest_created_at_unix_ms, None);
        assert_eq!(stats.latest_created_at_unix_ms, None);
        assert!(stats.validate());
    }

    #[test]
    fn calculates_archive_count_and_time_range() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(make_bundle("first", 100)).unwrap();
        catalog.insert(make_bundle("second", 300)).unwrap();
        catalog.insert(make_bundle("third", 200)).unwrap();

        let stats = calculate_catalog_statistics(&catalog);

        assert_eq!(stats.archive_count, 3);
        assert_eq!(stats.plain_count, 3);
        assert_eq!(stats.earliest_created_at_unix_ms, Some(101));
        assert_eq!(stats.latest_created_at_unix_ms, Some(301));
        assert!(stats.validate());
    }

    #[test]
    fn counts_archive_identifier_bytes() {
        let mut catalog = ArchiveCatalog::new();

        catalog.insert(make_bundle("abc", 100)).unwrap();
        catalog.insert(make_bundle("12345", 200)).unwrap();

        let stats = calculate_catalog_statistics(&catalog);

        assert_eq!(stats.total_archive_id_bytes, 8);
    }

    #[test]
    fn rejects_inconsistent_statistics() {
        let stats = ArchiveCatalogStatistics {
            archive_count: 2,
            plain_count: 1,
            ..Default::default()
        };

        assert!(!stats.validate());
    }
}
