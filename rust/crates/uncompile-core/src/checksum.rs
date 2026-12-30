//! Binary checksum and content fingerprint utilities.

use sha2::{Digest, Sha256};

/// CRC32 checksum of binary data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Crc32(pub u32);

/// SHA-256 content fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Fingerprint(pub [u8; 32]);

impl Crc32 {
    /// Calculates the standard CRC-32/ISO-HDLC checksum.
    ///
    /// Uses polynomial 0xEDB88320 with reflected input and output.
    pub fn calculate(data: &[u8]) -> Self {
        let mut crc = 0xFFFF_FFFF_u32;

        for &byte in data {
            crc ^= u32::from(byte);

            for _ in 0..8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }

        Self(!crc)
    }

    /// Returns the checksum as a hexadecimal string.
    pub fn to_hex(self) -> String {
        format!("{:08x}", self.0)
    }
}

impl Sha256Fingerprint {
    /// Calculates the SHA-256 digest of binary data.
    pub fn calculate(data: &[u8]) -> Self {
        let digest = Sha256::digest(data);
        let mut result = [0_u8; 32];
        result.copy_from_slice(&digest);
        Self(result)
    }

    /// Returns the digest as a lowercase hexadecimal string.
    pub fn to_hex(self) -> String {
        let mut output = String::with_capacity(64);

        for byte in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut output, "{byte:02x}");
        }

        output
    }

    /// Returns the raw digest bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Compares two byte slices without early exit.
///
/// This is intended for checksum and fingerprint comparisons.
/// Length differences are included in the accumulated difference.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let maximum = left.len().max(right.len());

    for index in 0..maximum {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }

    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        let checksum = Crc32::calculate(b"123456789");
        assert_eq!(checksum.0, 0xCBF4_3926);
        assert_eq!(checksum.to_hex(), "cbf43926");
    }

    #[test]
    fn crc32_empty_input() {
        assert_eq!(Crc32::calculate(b"").0, 0);
    }

    #[test]
    fn sha256_known_vector() {
        let fingerprint = Sha256Fingerprint::calculate(b"abc");

        assert_eq!(
            fingerprint.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_empty_input() {
        let fingerprint = Sha256Fingerprint::calculate(b"");

        assert_eq!(
            fingerprint.to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn constant_time_comparison_matches_equal_data() {
        assert!(constant_time_eq(b"binary-data", b"binary-data"));
    }

    #[test]
    fn constant_time_comparison_rejects_different_data() {
        assert!(!constant_time_eq(b"binary-data", b"binary-dAta"));
    }

    #[test]
    fn constant_time_comparison_rejects_different_lengths() {
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn checksum_types_are_deterministic() {
        assert_eq!(
            Crc32::calculate(b"sample"),
            Crc32::calculate(b"sample")
        );

        assert_eq!(
            Sha256Fingerprint::calculate(b"sample"),
            Sha256Fingerprint::calculate(b"sample")
        );
    }
}
