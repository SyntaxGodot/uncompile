use crate::analysis_run_archive_catalog::ArchiveCatalog;
use crate::analysis_run_archive_bundle::ArchiveBundleProtection;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogChangeKind {
    Added,
    Removed,
    Modified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogChange {
    pub archive_id: String,
    pub kind: CatalogChangeKind,
    pub before_timestamp: Option<u64>,
    pub after_timestamp: Option<u64>,
    pub before_protection: Option<ArchiveBundleProtection>,
    pub after_protection: Option<ArchiveBundleProtection>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogDiff {
    pub changes: Vec<CatalogChange>,
}

impl CatalogDiff {
    pub fn added_count(&self) -> usize {
        self.count(CatalogChangeKind::Added)
    }

    pub fn removed_count(&self) -> usize {
        self.count(CatalogChangeKind::Removed)
    }

    pub fn modified_count(&self) -> usize {
        self.count(CatalogChangeKind::Modified)
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    fn count(&self, kind: CatalogChangeKind) -> usize {
        self.changes.iter()
            .filter(|change| change.kind == kind)
            .count()
    }
}

pub fn diff_catalogs(
    before: &ArchiveCatalog,
    after: &ArchiveCatalog,
) -> CatalogDiff {
    let mut ids = before.ids();
    ids.extend(after.ids());
    ids.sort_unstable();
    ids.dedup();

    let mut changes = Vec::new();

    for id in ids {
        let old = before.get(id).ok();
        let new = after.get(id).ok();

        let change = match (old, new) {
            (None, Some(current)) => Some(CatalogChange {
                archive_id: id.to_owned(),
                kind: CatalogChangeKind::Added,
                before_timestamp: None,
                after_timestamp: Some(current.created_at_unix_ms()),
                before_protection: None,
                after_protection: Some(current.protection()),
            }),

            (Some(previous), None) => Some(CatalogChange {
                archive_id: id.to_owned(),
                kind: CatalogChangeKind::Removed,
                before_timestamp: Some(previous.created_at_unix_ms()),
                after_timestamp: None,
                before_protection: Some(previous.protection()),
                after_protection: None,
            }),

            (Some(previous), Some(current)) => {
                let old_timestamp = previous.created_at_unix_ms();
                let new_timestamp = current.created_at_unix_ms();
                let old_protection = previous.protection();
                let new_protection = current.protection();

                if old_timestamp != new_timestamp
                    || old_protection != new_protection
                {
                    Some(CatalogChange {
                        archive_id: id.to_owned(),
                        kind: CatalogChangeKind::Modified,
                        before_timestamp: Some(old_timestamp),
                        after_timestamp: Some(new_timestamp),
                        before_protection: Some(old_protection),
                        after_protection: Some(new_protection),
                    })
                } else {
                    None
                }
            }

            (None, None) => None,
        };

        if let Some(change) = change {
            changes.push(change);
        }
    }

    CatalogDiff { changes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_archive_bundle::AnalysisRunArchiveBundle;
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
    fn detects_added_archive() {
        let before = ArchiveCatalog::new();
        let mut after = ArchiveCatalog::new();
        after.insert(bundle("new", 100)).unwrap();

        let diff = diff_catalogs(&before, &after);

        assert_eq!(diff.added_count(), 1);
        assert_eq!(diff.changes[0].archive_id, "new");
    }

    #[test]
    fn detects_removed_archive() {
        let mut before = ArchiveCatalog::new();
        let after = ArchiveCatalog::new();
        before.insert(bundle("old", 100)).unwrap();

        let diff = diff_catalogs(&before, &after);

        assert_eq!(diff.removed_count(), 1);
    }

    #[test]
    fn detects_modified_timestamp() {
        let mut before = ArchiveCatalog::new();
        let mut after = ArchiveCatalog::new();

        before.insert(bundle("same", 100)).unwrap();
        after.insert(bundle("same", 200)).unwrap();

        let diff = diff_catalogs(&before, &after);

        assert_eq!(diff.modified_count(), 1);
        assert_eq!(diff.changes[0].before_timestamp, Some(101));
        assert_eq!(diff.changes[0].after_timestamp, Some(201));
    }

    #[test]
    fn unchanged_catalogs_produce_empty_diff() {
        let mut before = ArchiveCatalog::new();
        let mut after = ArchiveCatalog::new();

        before.insert(bundle("same", 100)).unwrap();
        after.insert(bundle("same", 100)).unwrap();

        let diff = diff_catalogs(&before, &after);

        assert!(diff.is_empty());
    }

    #[test]
    fn reports_change_counts() {
        let mut before = ArchiveCatalog::new();
        let mut after = ArchiveCatalog::new();

        before.insert(bundle("removed", 100)).unwrap();
        before.insert(bundle("modified", 200)).unwrap();

        after.insert(bundle("modified", 300)).unwrap();
        after.insert(bundle("added", 400)).unwrap();

        let diff = diff_catalogs(&before, &after);

        assert_eq!(diff.added_count(), 1);
        assert_eq!(diff.removed_count(), 1);
        assert_eq!(diff.modified_count(), 1);
    }
}
