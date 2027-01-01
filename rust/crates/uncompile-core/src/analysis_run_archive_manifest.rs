use crate::analysis_run_archive::AnalysisRunArchive;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ARCHIVE_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunArchiveManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub created_at_unix_ms: u64,
    pub record_count: usize,
    pub content_sha256: String,
    pub producer: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ArchiveManifestError {
    #[error("archive identifier cannot be empty")]
    EmptyIdentifier,

    #[error("producer cannot be empty")]
    EmptyProducer,

    #[error("unsupported manifest schema version: {0}")]
    UnsupportedVersion(u32),

    #[error("invalid archive fingerprint")]
    InvalidFingerprint,

    #[error("manifest does not match archive")]
    ArchiveMismatch,
}

impl AnalysisRunArchiveManifest {
    pub fn from_archive(
        archive: &AnalysisRunArchive,
        producer: impl Into<String>,
    ) -> Result<Self, ArchiveManifestError> {
        let producer = producer.into();

        if archive.archive_id.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyIdentifier);
        }

        if producer.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyProducer);
        }

        let manifest = Self {
            schema_version: ARCHIVE_MANIFEST_SCHEMA_VERSION,
            archive_id: archive.archive_id.clone(),
            created_at_unix_ms: archive.created_at_unix_ms,
            record_count: archive.record_count,
            content_sha256: archive.content_sha256.clone(),
            producer,
        };

        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), ArchiveManifestError> {
        if self.archive_id.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyIdentifier);
        }

        if self.producer.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyProducer);
        }

        if self.schema_version != ARCHIVE_MANIFEST_SCHEMA_VERSION {
            return Err(
                ArchiveManifestError::UnsupportedVersion(self.schema_version)
            );
        }

        if self.created_at_unix_ms == 0
            || self.content_sha256.len() != 64
            || !self.content_sha256.bytes().all(|byte| {
                byte.is_ascii_hexdigit()
            })
        {
            return Err(ArchiveManifestError::InvalidFingerprint);
        }

        Ok(())
    }

    pub fn matches_archive(
        &self,
        archive: &AnalysisRunArchive,
    ) -> Result<bool, ArchiveManifestError> {
        self.validate()?;

        Ok(
            self.archive_id == archive.archive_id
                && self.created_at_unix_ms == archive.created_at_unix_ms
                && self.record_count == archive.record_count
                && self.content_sha256 == archive.content_sha256
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn archive() -> AnalysisRunArchive {
        AnalysisRunArchive::create(
            "archive-001",
            1_000,
            AnalysisRunHistory::new(),
        ).unwrap()
    }

    #[test]
    fn creates_manifest_from_archive() {
        let manifest = AnalysisRunArchiveManifest::from_archive(
            &archive(),
            "uncompile-rust",
        ).unwrap();

        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.archive_id, "archive-001");
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn rejects_empty_producer() {
        let result = AnalysisRunArchiveManifest::from_archive(
            &archive(),
            " ",
        );

        assert_eq!(
            result,
            Err(ArchiveManifestError::EmptyProducer)
        );
    }

    #[test]
    fn detects_unsupported_version() {
        let mut manifest = AnalysisRunArchiveManifest::from_archive(
            &archive(),
            "uncompile-rust",
        ).unwrap();

        manifest.schema_version = 99;

        assert_eq!(
            manifest.validate(),
            Err(ArchiveManifestError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn matches_original_archive() {
        let archive = archive();

        let manifest = AnalysisRunArchiveManifest::from_archive(
            &archive,
            "uncompile-rust",
        ).unwrap();

        assert!(manifest.matches_archive(&archive).unwrap());
    }

    #[test]
    fn rejects_modified_archive_metadata() {
        let archive = archive();

        let mut manifest = AnalysisRunArchiveManifest::from_archive(
            &archive,
            "uncompile-rust",
        ).unwrap();

        manifest.record_count += 1;

        assert!(!manifest.matches_archive(&archive).unwrap());
    }
}
