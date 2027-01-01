use thiserror::Error;

const MIN_NONCE_SIZE: usize = 12;
const MAX_NONCE_SIZE: usize = 32;
const MIN_AUTH_TAG_SIZE: usize = 12;
const MAX_AUTH_TAG_SIZE: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionKeyId(String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedArchivePayload {
    key_id: EncryptionKeyId,
    algorithm: String,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    authentication_tag: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveEncryptionError {
    #[error("key identifier must not be empty")]
    EmptyKeyId,

    #[error("encryption algorithm identifier must not be empty")]
    EmptyAlgorithm,

    #[error("nonce length is outside the permitted range")]
    InvalidNonceLength,

    #[error("authentication tag length is outside the permitted range")]
    InvalidTagLength,

    #[error("ciphertext exceeds configured size limit")]
    CiphertextTooLarge,
}

impl EncryptionKeyId {
    pub fn new(value: impl Into<String>) -> Result<Self, ArchiveEncryptionError> {
        let value = value.into();

        if value.trim().is_empty() {
            return Err(ArchiveEncryptionError::EmptyKeyId);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl EncryptedArchivePayload {
    pub fn from_authenticated_ciphertext(
        key_id: EncryptionKeyId,
        algorithm: impl Into<String>,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        authentication_tag: Vec<u8>,
    ) -> Result<Self, ArchiveEncryptionError> {
        let algorithm = algorithm.into();

        if algorithm.trim().is_empty() {
            return Err(ArchiveEncryptionError::EmptyAlgorithm);
        }

        if !(MIN_NONCE_SIZE..=MAX_NONCE_SIZE).contains(&nonce.len()) {
            return Err(ArchiveEncryptionError::InvalidNonceLength);
        }

        if !(MIN_AUTH_TAG_SIZE..=MAX_AUTH_TAG_SIZE)
            .contains(&authentication_tag.len())
        {
            return Err(ArchiveEncryptionError::InvalidTagLength);
        }

        Ok(Self {
            key_id,
            algorithm,
            nonce,
            ciphertext,
            authentication_tag,
        })
    }

    pub fn validate_size(
        &self,
        maximum_ciphertext_size: usize,
    ) -> Result<(), ArchiveEncryptionError> {
        if self.ciphertext.len() > maximum_ciphertext_size {
            return Err(ArchiveEncryptionError::CiphertextTooLarge);
        }

        Ok(())
    }

    pub fn key_id(&self) -> &EncryptionKeyId {
        &self.key_id
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn authentication_tag(&self) -> &[u8] {
        &self.authentication_tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_payload() -> EncryptedArchivePayload {
        EncryptedArchivePayload::from_authenticated_ciphertext(
            EncryptionKeyId::new("key-001").unwrap(),
            "AES-256-GCM",
            vec![1; 12],
            vec![2; 64],
            vec![3; 16],
        )
        .unwrap()
    }

    #[test]
    fn creates_key_identifier() {
        let key = EncryptionKeyId::new("archive-key").unwrap();
        assert_eq!(key.as_str(), "archive-key");
    }

    #[test]
    fn rejects_empty_key_identifier() {
        assert!(matches!(
            EncryptionKeyId::new("  "),
            Err(ArchiveEncryptionError::EmptyKeyId)
        ));
    }

    #[test]
    fn constructs_authenticated_payload_metadata() {
        let payload = valid_payload();

        assert_eq!(payload.algorithm(), "AES-256-GCM");
        assert_eq!(payload.nonce().len(), 12);
        assert_eq!(payload.authentication_tag().len(), 16);
    }

    #[test]
    fn rejects_empty_algorithm() {
        let result = EncryptedArchivePayload::from_authenticated_ciphertext(
            EncryptionKeyId::new("key-001").unwrap(),
            " ",
            vec![1; 12],
            vec![2; 16],
            vec![3; 16],
        );

        assert!(matches!(
            result,
            Err(ArchiveEncryptionError::EmptyAlgorithm)
        ));
    }

    #[test]
    fn rejects_invalid_nonce_length() {
        let result = EncryptedArchivePayload::from_authenticated_ciphertext(
            EncryptionKeyId::new("key-001").unwrap(),
            "AES-256-GCM",
            vec![1; 8],
            vec![2; 16],
            vec![3; 16],
        );

        assert!(matches!(
            result,
            Err(ArchiveEncryptionError::InvalidNonceLength)
        ));
    }

    #[test]
    fn rejects_invalid_authentication_tag_length() {
        let result = EncryptedArchivePayload::from_authenticated_ciphertext(
            EncryptionKeyId::new("key-001").unwrap(),
            "AES-256-GCM",
            vec![1; 12],
            vec![2; 16],
            vec![3; 4],
        );

        assert!(matches!(
            result,
            Err(ArchiveEncryptionError::InvalidTagLength)
        ));
    }

    #[test]
    fn enforces_ciphertext_size_limit() {
        let payload = valid_payload();

        assert!(matches!(
            payload.validate_size(16),
            Err(ArchiveEncryptionError::CiphertextTooLarge)
        ));

        assert!(payload.validate_size(64).is_ok());
    }
}
