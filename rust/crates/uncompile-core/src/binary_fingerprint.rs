use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FingerprintAlgorithm {
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryFingerprint {
    pub algorithm: FingerprintAlgorithm,
    pub size: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkFingerprint {
    pub offset: u64,
    pub length: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FingerprintError {
    #[error("chunk size must be greater than zero")]
    ZeroChunkSize,
    #[error("binary size cannot be represented as u64")]
    SizeOverflow,
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut output = String::with_capacity(64);

    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut output, "{byte:02x}");
    }

    output
}

pub fn fingerprint_bytes(
    data: &[u8],
) -> Result<BinaryFingerprint, FingerprintError> {
    let size = u64::try_from(data.len())
        .map_err(|_| FingerprintError::SizeOverflow)?;

    Ok(BinaryFingerprint {
        algorithm: FingerprintAlgorithm::Sha256,
        size,
        digest: sha256_hex(data),
    })
}

pub fn fingerprint_chunks(
    data: &[u8],
    chunk_size: usize,
) -> Result<Vec<ChunkFingerprint>, FingerprintError> {
    if chunk_size == 0 {
        return Err(FingerprintError::ZeroChunkSize);
    }

    let mut chunks = Vec::new();

    for (index, chunk) in data.chunks(chunk_size).enumerate() {
        let offset = index
            .checked_mul(chunk_size)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(FingerprintError::SizeOverflow)?;

        let length = u64::try_from(chunk.len())
            .map_err(|_| FingerprintError::SizeOverflow)?;

        chunks.push(ChunkFingerprint {
            offset,
            length,
            digest: sha256_hex(chunk),
        });
    }

    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_empty_input() {
        let result = fingerprint_bytes(b"").unwrap();

        assert_eq!(result.size, 0);
        assert_eq!(
            result.digest,
            "e3b0c44298fc1c149afbf4c8996fb924\
             27ae41e4649b934ca495991b7852b855"
                .replace(' ', "")
                .replace('\n', "")
        );
    }

    #[test]
    fn fingerprints_known_input() {
        let result = fingerprint_bytes(b"abc").unwrap();

        assert_eq!(result.size, 3);
        assert_eq!(
            result.digest,
            "ba7816bf8f01cfea414140de5dae2223\
             b00361a396177a9cb410ff61f20015ad"
                .replace(' ', "")
                .replace('\n', "")
        );
    }

    #[test]
    fn fingerprints_are_deterministic() {
        assert_eq!(
            fingerprint_bytes(b"binary").unwrap(),
            fingerprint_bytes(b"binary").unwrap()
        );
    }

    #[test]
    fn changed_content_changes_fingerprint() {
        let first = fingerprint_bytes(b"binary-a").unwrap();
        let second = fingerprint_bytes(b"binary-b").unwrap();

        assert_ne!(first.digest, second.digest);
    }

    #[test]
    fn fingerprints_chunks_with_offsets() {
        let chunks = fingerprint_chunks(b"abcdefg", 3).unwrap();

        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[0].length, 3);
        assert_eq!(chunks[1].offset, 3);
        assert_eq!(chunks[1].length, 3);
        assert_eq!(chunks[2].offset, 6);
        assert_eq!(chunks[2].length, 1);
    }

    #[test]
    fn empty_input_has_no_chunks() {
        assert!(fingerprint_chunks(b"", 4).unwrap().is_empty());
    }

    #[test]
    fn rejects_zero_chunk_size() {
        assert_eq!(
            fingerprint_chunks(b"abc", 0),
            Err(FingerprintError::ZeroChunkSize)
        );
    }
}
