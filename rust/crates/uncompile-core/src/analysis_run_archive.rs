use crate::analysis_run_history::AnalysisRunHistory;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunArchive {
    pub archive_id: String,
    pub created_at_unix_ms: u64,
    pub record_count: usize,
    pub content_sha256: String,
    pub history: AnalysisRunHistory,
}

#[derive(Debug, Error)]
pub enum RunArchiveError {
    #[error("archive identifier cannot be empty")]
    EmptyIdentifier,

    #[error("archive creation timestamp cannot be zero")]
    InvalidTimestamp,

    #[error("archive integrity verification failed")]
    IntegrityMismatch,

    #[error("archive history is invalid")]
    InvalidHistory,

    #[error("archive serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl AnalysisRunArchive {
    pub fn create(
        archive_id: impl Into<String>,
        created_at_unix_ms: u64,
        history: AnalysisRunHistory,
    ) -> Result<Self, RunArchiveError> {
        let archive_id = archive_id.into();

        if archive_id.trim().is_empty() {
            return Err(RunArchiveError::EmptyIdentifier);
        }

        if created_at_unix_ms == 0 {
            return Err(RunArchiveError::InvalidTimestamp);
        }

        if !history.validate() {
            return Err(RunArchiveError::InvalidHistory);
        }

        let record_count = history.records().len();
        let content_sha256 = Self::calculate_digest(&history)?;

        Ok(Self {
            archive_id,
            created_at_unix_ms,
            record_count,
            content_sha256,
            history,
        })
    }

    pub fn verify(&self) -> Result<(), RunArchiveError> {
        if self.archive_id.trim().is_empty() {
            return Err(RunArchiveError::EmptyIdentifier);
        }

        if self.created_at_unix_ms == 0 {
            return Err(RunArchiveError::InvalidTimestamp);
        }

        if !self.history.validate()
            || self.record_count != self.history.records().len()
        {
            return Err(RunArchiveError::InvalidHistory);
        }

        let actual = Self::calculate_digest(&self.history)?;

        if actual != self.content_sha256 {
            return Err(RunArchiveError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>, RunArchiveError> {
        self.verify()?;
        Ok(serde_json::to_vec_pretty(self)?)
    }

    pub fn from_json(input: &[u8]) -> Result<Self, RunArchiveError> {
        let archive: Self = serde_json::from_slice(input)?;
        archive.verify()?;
        Ok(archive)
    }

    fn calculate_digest(
        history: &AnalysisRunHistory,
    ) -> Result<String, RunArchiveError> {
        let serialized = serde_json::to_vec(history)?;
        let digest = Sha256::digest(&serialized);

        let mut output = String::with_capacity(64);

        for byte in digest {
            use std::fmt::Write;
            write!(&mut output, "{byte:02x}")
                .expect("writing to String cannot fail");
        }

        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_valid_empty_archive() {
        let archive = AnalysisRunArchive::create(
            "archive-001",
            1_000,
            AnalysisRunHistory::new(),
        ).unwrap();

        assert_eq!(archive.record_count, 0);
        assert!(archive.verify().is_ok());
    }

    #[test]
    fn rejects_empty_identifier() {
        let result = AnalysisRunArchive::create(
            " ",
            1_000,
            AnalysisRunHistory::new(),
        );

        assert!(matches!(
            result,
            Err(RunArchiveError::EmptyIdentifier)
        ));
    }

    #[test]
    fn rejects_zero_timestamp() {
        let result = AnalysisRunArchive::create(
            "archive-001",
            0,
            AnalysisRunHistory::new(),
        );

        assert!(matches!(
            result,
            Err(RunArchiveError::InvalidTimestamp)
        ));
    }

    #[test]
    fn archive_round_trip_preserves_metadata() {
        let archive = AnalysisRunArchive::create(
            "archive-002",
            2_000,
            AnalysisRunHistory::new(),
        ).unwrap();

        let bytes = archive.to_json().unwrap();
        let restored = AnalysisRunArchive::from_json(&bytes).unwrap();

        assert_eq!(archive, restored);
    }

    #[test]
    fn detects_modified_digest() {
        let mut archive = AnalysisRunArchive::create(
            "archive-003",
            3_000,
            AnalysisRunHistory::new(),
        ).unwrap();

        archive.content_sha256 = "00".repeat(32);

        assert!(matches!(
            archive.verify(),
            Err(RunArchiveError::IntegrityMismatch)
        ));
    }
}
