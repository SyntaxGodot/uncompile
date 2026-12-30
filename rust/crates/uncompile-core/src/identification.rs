//! Preliminary binary format identification using magic signatures.

use crate::metadata::BinaryFormat;

/// Confidence of a format identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentificationConfidence {
    /// Exact signature match.
    Exact,

    /// Container signature matched, but subtype needs validation.
    Probable,

    /// No supported signature matched.
    Unknown,
}

/// Result of preliminary binary identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentificationResult {
    /// Identified binary format.
    pub format: BinaryFormat,

    /// Confidence based on the available signature.
    pub confidence: IdentificationConfidence,

    /// Number of signature bytes used.
    pub signature_length: usize,
}

/// Identifies a binary format from its initial bytes.
///
/// This function performs preliminary identification only.
/// A matching signature does not establish that the file is valid.
pub fn identify_format(data: &[u8]) -> IdentificationResult {
    if data.starts_with(b"\x7FELF") {
        return result(BinaryFormat::Elf, IdentificationConfidence::Exact, 4);
    }

    if data.starts_with(b"MZ") {
        return result(BinaryFormat::Pe, IdentificationConfidence::Probable, 2);
    }

    if is_macho(data) {
        return result(BinaryFormat::MachO, IdentificationConfidence::Exact, 4);
    }

    if data.starts_with(b"\0asm") {
        return result(BinaryFormat::Wasm, IdentificationConfidence::Exact, 4);
    }

    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        return result(BinaryFormat::Apk, IdentificationConfidence::Probable, 4);
    }

    result(BinaryFormat::Unknown, IdentificationConfidence::Unknown, 0)
}

fn result(
    format: BinaryFormat,
    confidence: IdentificationConfidence,
    signature_length: usize,
) -> IdentificationResult {
    IdentificationResult {
        format,
        confidence,
        signature_length,
    }
}

fn is_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    matches!(
        &data[..4],
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_elf() {
        let result = identify_format(b"\x7FELF\x02\x01");
        assert_eq!(result.format, BinaryFormat::Elf);
        assert_eq!(result.confidence, IdentificationConfidence::Exact);
    }

    #[test]
    fn identifies_pe_candidate() {
        let result = identify_format(b"MZ\x90\x00");
        assert_eq!(result.format, BinaryFormat::Pe);
        assert_eq!(result.confidence, IdentificationConfidence::Probable);
    }

    #[test]
    fn identifies_wasm() {
        let result = identify_format(b"\0asm\x01\0\0\0");
        assert_eq!(result.format, BinaryFormat::Wasm);
    }

    #[test]
    fn identifies_macho() {
        let result = identify_format(&[0xCF, 0xFA, 0xED, 0xFE]);
        assert_eq!(result.format, BinaryFormat::MachO);
    }

    #[test]
    fn identifies_fat_macho() {
        let result = identify_format(&[0xCA, 0xFE, 0xBA, 0xBE]);
        assert_eq!(result.format, BinaryFormat::MachO);
    }

    #[test]
    fn identifies_zip_container_as_probable_apk() {
        let result = identify_format(b"PK\x03\x04");
        assert_eq!(result.format, BinaryFormat::Apk);
        assert_eq!(result.confidence, IdentificationConfidence::Probable);
    }

    #[test]
    fn rejects_unknown_data() {
        let result = identify_format(b"NOT A BINARY");

        assert_eq!(result.format, BinaryFormat::Unknown);
        assert_eq!(result.confidence, IdentificationConfidence::Unknown);
    }

    #[test]
    fn handles_short_input() {
        let result = identify_format(b"M");

        assert_eq!(result.format, BinaryFormat::Unknown);
    }

    #[test]
    fn does_not_treat_empty_input_as_a_format() {
        assert_eq!(
            identify_format(b"").format,
            BinaryFormat::Unknown
        );
    }
}
