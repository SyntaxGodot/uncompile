use crate::analysis_run_archive::AnalysisRunArchive;
use crate::analysis_run_archive_compression::CompressedArchivePayload;
use crate::analysis_run_archive_encryption::EncryptedArchivePayload;
use thiserror::Error;

#[derive(Clone, Debug)]
pub struct AnalysisRunArchiveBundle {
    archive: AnalysisRunArchive,
    compressed_payload: Option<CompressedArchivePayload>,
    encrypted_payload: Option<EncryptedArchivePayload>,
    created_at_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveBundleProtection {
    Plain,
    Compressed,
    Encrypted,
    CompressedAndEncrypted,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveBundleError {
    #[error("archive integrity verification failed")]
    InvalidArchive,

    #[error("bundle creation timestamp is invalid")]
    InvalidTimestamp,

    #[error("compressed and encrypted payloads cannot both be attached without an explicit transformation pipeline")]
    AmbiguousPayload,

    #[error("archive payload metadata is invalid")]
    InvalidPayload,
}

impl AnalysisRunArchiveBundle {
    pub fn new(
        archive: AnalysisRunArchive,
        created_at_unix_ms: u64,
    ) -> Result<Self, ArchiveBundleError> {
        archive.verify()
            .map_err(|_| ArchiveBundleError::InvalidArchive)?;

        if created_at_unix_ms == 0 {
            return Err(ArchiveBundleError::InvalidTimestamp);
        }

        Ok(Self {
            archive,
            compressed_payload: None,
            encrypted_payload: None,
            created_at_unix_ms,
        })
    }

    pub fn with_compressed_payload(
        mut self,
        payload: CompressedArchivePayload,
    ) -> Result<Self, ArchiveBundleError> {
        payload.validate()
            .map_err(|_| ArchiveBundleError::InvalidPayload)?;

        if self.encrypted_payload.is_some() {
            return Err(ArchiveBundleError::AmbiguousPayload);
        }

        self.compressed_payload = Some(payload);
        Ok(self)
    }

    pub fn with_encrypted_payload(
        mut self,
        payload: EncryptedArchivePayload,
    ) -> Result<Self, ArchiveBundleError> {
        if self.compressed_payload.is_some() {
            return Err(ArchiveBundleError::AmbiguousPayload);
        }

        payload.validate_size(usize::MAX)
            .map_err(|_| ArchiveBundleError::InvalidPayload)?;

        self.encrypted_payload = Some(payload);
        Ok(self)
    }

    pub fn archive(&self) -> &AnalysisRunArchive {
        &self.archive
    }

    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }

    pub fn protection(&self) -> ArchiveBundleProtection {
        match (
            self.compressed_payload.is_some(),
            self.encrypted_payload.is_some(),
        ) {
            (false, false) => ArchiveBundleProtection::Plain,
            (true, false) => ArchiveBundleProtection::Compressed,
            (false, true) => ArchiveBundleProtection::Encrypted,
            (true, true) => ArchiveBundleProtection::CompressedAndEncrypted,
        }
    }

    pub fn compressed_payload(&self) -> Option<&CompressedArchivePayload> {
        self.compressed_payload.as_ref()
    }

    pub fn encrypted_payload(&self) -> Option<&EncryptedArchivePayload> {
        self.encrypted_payload.as_ref()
    }

    pub fn validate(&self) -> Result<(), ArchiveBundleError> {
        if self.created_at_unix_ms == 0 {
            return Err(ArchiveBundleError::InvalidTimestamp);
        }

        self.archive.verify()
            .map_err(|_| ArchiveBundleError::InvalidArchive)?;

        if let Some(payload) = &self.compressed_payload {
            payload.validate()
                .map_err(|_| ArchiveBundleError::InvalidPayload)?;
        }

        if self.compressed_payload.is_some()
            && self.encrypted_payload.is_some()
        {
            return Err(ArchiveBundleError::AmbiguousPayload);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_compression::CompressedArchivePayload;
    use crate::analysis_run_archive_encryption::{
        EncryptedArchivePayload,
        EncryptionKeyId,
    };
    use crate::analysis_run_history::AnalysisRunHistory;

    fn archive() -> AnalysisRunArchive {
        AnalysisRunArchive::create(
            "archive-001",
            1_000,
            AnalysisRunHistory::new(),
        ).unwrap()
    }

    #[test]
    fn creates_plain_bundle() {
        let bundle = AnalysisRunArchiveBundle::new(archive(), 2_000).unwrap();

        assert_eq!(bundle.protection(), ArchiveBundleProtection::Plain);
        assert!(bundle.validate().is_ok());
    }

    #[test]
    fn attaches_compressed_payload() {
        let payload =
            CompressedArchivePayload::store(b"archive", 1024).unwrap();

        let bundle = AnalysisRunArchiveBundle::new(archive(), 2_000)
            .unwrap()
            .with_compressed_payload(payload)
            .unwrap();

        assert_eq!(
            bundle.protection(),
            ArchiveBundleProtection::Compressed
        );
    }

    #[test]
    fn attaches_encrypted_payload_metadata() {
        let payload = EncryptedArchivePayload::from_authenticated_ciphertext(
            EncryptionKeyId::new("key-001").unwrap(),
            "AES-256-GCM",
            vec![1; 12],
            vec![2; 32],
            vec![3; 16],
        ).unwrap();

        let bundle = AnalysisRunArchiveBundle::new(archive(), 2_000)
            .unwrap()
            .with_encrypted_payload(payload)
            .unwrap();

        assert_eq!(
            bundle.protection(),
            ArchiveBundleProtection::Encrypted
        );
    }

    #[test]
    fn rejects_zero_creation_timestamp() {
        assert!(matches!(
            AnalysisRunArchiveBundle::new(archive(), 0),
            Err(ArchiveBundleError::InvalidTimestamp)
        ));
    }

    #[test]
    fn exposes_archive_metadata() {
        let bundle = AnalysisRunArchiveBundle::new(archive(), 2_000).unwrap();

        assert_eq!(bundle.archive().archive_id, "archive-001");
        assert_eq!(bundle.created_at_unix_ms(), 2_000);
    }
}
