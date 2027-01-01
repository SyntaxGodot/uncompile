use crate::analysis_run_archive_catalog::ArchiveCatalog;
use sha2::{Digest, Sha256};
use std::fmt::Write;
use thiserror::Error;

const MAX_FINGERPRINT_INPUT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveCatalogSnapshot {
    pub schema_version: u32,
    pub captured_at_unix_ms: u64,
    pub archive_count: usize,
    pub fingerprint: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CatalogSnapshotError {
    #[error("snapshot timestamp must be nonzero")]
    InvalidTimestamp,

    #[error("catalog fingerprint input exceeds configured limit")]
    InputTooLarge,

    #[error("snapshot schema version is unsupported")]
    UnsupportedVersion,

    #[error("snapshot fingerprint is invalid")]
    InvalidFingerprint,
}

impl ArchiveCatalogSnapshot {
    pub fn capture(
        catalog: &ArchiveCatalog,
        captured_at_unix_ms: u64,
    ) -> Result<Self, CatalogSnapshotError> {
        if captured_at_unix_ms == 0 {
            return Err(CatalogSnapshotError::InvalidTimestamp);
        }

        let canonical = canonical_catalog_metadata(catalog)?;

        Ok(Self {
            schema_version: 1,
            captured_at_unix_ms,
            archive_count: catalog.len(),
            fingerprint: sha256_hex(canonical.as_bytes()),
        })
    }

    pub fn verify(
        &self,
        catalog: &ArchiveCatalog,
    ) -> Result<bool, CatalogSnapshotError> {
        self.validate()?;

        if self.archive_count != catalog.len() {
            return Ok(false);
        }

        let canonical = canonical_catalog_metadata(catalog)?;
        let actual = sha256_hex(canonical.as_bytes());

        Ok(self.fingerprint == actual)
    }

    pub fn validate(&self) -> Result<(), CatalogSnapshotError> {
        if self.schema_version != 1 {
            return Err(CatalogSnapshotError::UnsupportedVersion);
        }

        if self.captured_at_unix_ms == 0 {
            return Err(CatalogSnapshotError::InvalidTimestamp);
        }

        if self.fingerprint.len() != 64
            || !self.fingerprint.bytes().all(|byte| {
                byte.is_ascii_digit()
                    || (b'a'..=b'f').contains(&byte)
            })
        {
            return Err(CatalogSnapshotError::InvalidFingerprint);
        }

        Ok(())
    }
}

fn canonical_catalog_metadata(
    catalog: &ArchiveCatalog,
) -> Result<String, CatalogSnapshotError> {
    let mut ids = catalog.ids();
    ids.sort_unstable();

    let mut output = String::new();

    for id in ids {
        let bundle = catalog.get(id).map_err(|_| {
            CatalogSnapshotError::InvalidFingerprint
        })?;

        let timestamp = bundle.created_at_unix_ms();
        let protection = format!("{:?}", bundle.protection());

        let record = format!(
            "{}\0{}\0{}\n",
            id,
            timestamp,
            protection
        );

        if output.len().saturating_add(record.len())
            > MAX_FINGERPRINT_INPUT_BYTES
        {
            return Err(CatalogSnapshotError::InputTooLarge);
        }

        output.push_str(&record);
    }

    Ok(output)
}

fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut output = String::with_capacity(64);

    for byte in digest {
        let _ = write!(output, "{byte:02x}");
    }

    output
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
    fn captures_snapshot() {
        let mut catalog = ArchiveCatalog::new();
        catalog.insert(bundle("archive-001", 100)).unwrap();

        let snapshot = ArchiveCatalogSnapshot::capture(&catalog, 500).unwrap();

        assert_eq!(snapshot.schema_version, 1);
        assert_eq!(snapshot.archive_count, 1);
        assert_eq!(snapshot.fingerprint.len(), 64);
        assert!(snapshot.validate().is_ok());
    }

    #[test]
    fn verifies_unchanged_catalog() {
        let mut catalog = ArchiveCatalog::new();
        catalog.insert(bundle("archive-001", 100)).unwrap();

        let snapshot = ArchiveCatalogSnapshot::capture(&catalog, 500).unwrap();

        assert!(snapshot.verify(&catalog).unwrap());
    }

    #[test]
    fn detects_catalog_change() {
        let mut original = ArchiveCatalog::new();
        original.insert(bundle("archive-001", 100)).unwrap();

        let snapshot =
            ArchiveCatalogSnapshot::capture(&original, 500).unwrap();

        let mut changed = ArchiveCatalog::new();
        changed.insert(bundle("archive-002", 100)).unwrap();

        assert!(!snapshot.verify(&changed).unwrap());
    }

    #[test]
    fn rejects_zero_capture_timestamp() {
        let result =
            ArchiveCatalogSnapshot::capture(&ArchiveCatalog::new(), 0);

        assert!(matches!(
            result,
            Err(CatalogSnapshotError::InvalidTimestamp)
        ));
    }

    #[test]
    fn rejects_invalid_fingerprint() {
        let snapshot = ArchiveCatalogSnapshot {
            schema_version: 1,
            captured_at_unix_ms: 100,
            archive_count: 0,
            fingerprint: "not-a-hash".to_owned(),
        };

        assert!(matches!(
            snapshot.validate(),
            Err(CatalogSnapshotError::InvalidFingerprint)
        ));
    }

    #[test]
    fn snapshot_is_independent_of_insertion_order() {
        let mut first = ArchiveCatalog::new();
        first.insert(bundle("a", 100)).unwrap();
        first.insert(bundle("b", 200)).unwrap();

        let mut second = ArchiveCatalog::new();
        second.insert(bundle("b", 200)).unwrap();
        second.insert(bundle("a", 100)).unwrap();

        let first_snapshot =
            ArchiveCatalogSnapshot::capture(&first, 500).unwrap();
        let second_snapshot =
            ArchiveCatalogSnapshot::capture(&second, 500).unwrap();

        assert_eq!(
            first_snapshot.fingerprint,
            second_snapshot.fingerprint
        );
    }
}
