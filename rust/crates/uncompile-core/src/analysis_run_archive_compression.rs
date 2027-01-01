use thiserror::Error;

const DEFAULT_MAX_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCompression {
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedArchivePayload {
    algorithm: ArchiveCompression,
    original_size: usize,
    stored_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressionStatistics {
    pub original_size: usize,
    pub stored_size: usize,
    pub saved_bytes: usize,
    pub ratio_percent: u8,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveCompressionError {
    #[error("decompressed payload exceeds configured size limit")]
    SizeLimitExceeded,

    #[error("stored payload size does not match declared original size")]
    SizeMismatch,

    #[error("payload size cannot be represented safely")]
    InvalidSize,
}

impl CompressedArchivePayload {
    pub fn store(
        bytes: &[u8],
        max_size: usize,
    ) -> Result<Self, ArchiveCompressionError> {
        if bytes.len() > max_size {
            return Err(ArchiveCompressionError::SizeLimitExceeded);
        }

        Ok(Self {
            algorithm: ArchiveCompression::None,
            original_size: bytes.len(),
            stored_bytes: bytes.to_vec(),
        })
    }

    pub fn restore(
        &self,
        max_decompressed_size: usize,
    ) -> Result<Vec<u8>, ArchiveCompressionError> {
        if self.original_size > max_decompressed_size {
            return Err(ArchiveCompressionError::SizeLimitExceeded);
        }

        if self.stored_bytes.len() != self.original_size {
            return Err(ArchiveCompressionError::SizeMismatch);
        }

        Ok(self.stored_bytes.clone())
    }

    pub fn algorithm(&self) -> ArchiveCompression {
        self.algorithm
    }

    pub fn original_size(&self) -> usize {
        self.original_size
    }

    pub fn stored_size(&self) -> usize {
        self.stored_bytes.len()
    }

    pub fn stored_bytes(&self) -> &[u8] {
        &self.stored_bytes
    }

    pub fn statistics(&self) -> CompressionStatistics {
        let saved_bytes = self.original_size
            .saturating_sub(self.stored_bytes.len());

        let ratio_percent = if self.original_size == 0 {
            100
        } else {
            ((self.stored_bytes.len() as u128 * 100)
                / self.original_size as u128)
                .min(100) as u8
        };

        CompressionStatistics {
            original_size: self.original_size,
            stored_size: self.stored_bytes.len(),
            saved_bytes,
            ratio_percent,
        }
    }

    pub fn validate(&self) -> Result<(), ArchiveCompressionError> {
        if self.stored_bytes.len() != self.original_size {
            return Err(ArchiveCompressionError::SizeMismatch);
        }

        Ok(())
    }
}

impl Default for ArchiveCompression {
    fn default() -> Self {
        Self::None
    }
}

pub fn default_decompression_limit() -> usize {
    DEFAULT_MAX_DECOMPRESSED_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_restores_payload() {
        let input = b"uncompile archive payload";

        let payload = CompressedArchivePayload::store(input, 1024).unwrap();
        let restored = payload.restore(1024).unwrap();

        assert_eq!(restored, input);
        assert_eq!(payload.algorithm(), ArchiveCompression::None);
    }

    #[test]
    fn rejects_payload_above_storage_limit() {
        let input = vec![1u8; 32];

        assert!(matches!(
            CompressedArchivePayload::store(&input, 16),
            Err(ArchiveCompressionError::SizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_restore_above_decompression_limit() {
        let payload =
            CompressedArchivePayload::store(b"payload", 1024).unwrap();

        assert!(matches!(
            payload.restore(2),
            Err(ArchiveCompressionError::SizeLimitExceeded)
        ));
    }

    #[test]
    fn reports_payload_statistics() {
        let payload =
            CompressedArchivePayload::store(b"abcdef", 1024).unwrap();

        let stats = payload.statistics();

        assert_eq!(stats.original_size, 6);
        assert_eq!(stats.stored_size, 6);
        assert_eq!(stats.saved_bytes, 0);
        assert_eq!(stats.ratio_percent, 100);
    }

    #[test]
    fn validates_payload_integrity() {
        let payload =
            CompressedArchivePayload::store(b"valid", 1024).unwrap();

        assert!(payload.validate().is_ok());
    }

    #[test]
    fn handles_empty_payload() {
        let payload =
            CompressedArchivePayload::store(b"", 1024).unwrap();

        assert_eq!(payload.restore(0).unwrap(), b"");
        assert_eq!(payload.statistics().ratio_percent, 100);
    }

    #[test]
    fn exposes_default_decompression_limit() {
        assert_eq!(
            default_decompression_limit(),
            256 * 1024 * 1024
        );
    }
}
