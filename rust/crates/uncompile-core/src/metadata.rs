//! Standardized metadata for binary analysis.

use serde::{Deserialize, Serialize};

/// Supported binary container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Unknown,
    Pe,
    Elf,
    MachO,
    Apk,
    Wasm,
    Raw,
}

/// Target processor architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    Unknown,
    X86,
    X86_64,
    Arm,
    Aarch64,
    RiscV32,
    RiscV64,
    Mips,
    PowerPc,
}

/// Binary execution environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryPlatform {
    Unknown,
    Windows,
    Linux,
    Android,
    MacOS,
    Ios,
    WebAssembly,
    BareMetal,
}

/// Binary file classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryKind {
    Unknown,
    Executable,
    SharedLibrary,
    StaticLibrary,
    ObjectFile,
    Firmware,
    Archive,
    GameRom,
}

/// Binary byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataByteOrder {
    Unknown,
    LittleEndian,
    BigEndian,
}

/// Provenance of an analysis operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisProvenance {
    /// Name of the analysis tool.
    pub tool_name: String,

    /// Tool version.
    pub tool_version: String,

    /// Analysis schema version.
    pub schema_version: String,

    /// Optional analysis profile.
    pub profile: Option<String>,
}

/// Standardized metadata describing a binary input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryMetadata {
    /// Original input filename, if known.
    pub filename: Option<String>,

    /// Binary container format.
    pub format: BinaryFormat,

    /// Processor architecture.
    pub architecture: Architecture,

    /// Target operating platform.
    pub platform: BinaryPlatform,

    /// Binary classification.
    pub kind: BinaryKind,

    /// Byte order.
    pub byte_order: MetadataByteOrder,

    /// Binary size in bytes.
    pub file_size: u64,

    /// Whether the image is 64-bit.
    pub is_64_bit: bool,

    /// Whether the image is stripped of common symbol information.
    pub is_stripped: Option<bool>,

    /// SHA-256 hexadecimal fingerprint.
    pub sha256: Option<String>,

    /// Analysis provenance.
    pub provenance: AnalysisProvenance,
}

impl BinaryMetadata {
    /// Creates metadata with unknown format and architecture.
    pub fn new(file_size: u64, provenance: AnalysisProvenance) -> Self {
        Self {
            filename: None,
            format: BinaryFormat::Unknown,
            architecture: Architecture::Unknown,
            platform: BinaryPlatform::Unknown,
            kind: BinaryKind::Unknown,
            byte_order: MetadataByteOrder::Unknown,
            file_size,
            is_64_bit: false,
            is_stripped: None,
            sha256: None,
            provenance,
        }
    }

    /// Sets the original filename.
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Sets the SHA-256 fingerprint.
    pub fn with_sha256(mut self, fingerprint: impl Into<String>) -> Self {
        self.sha256 = Some(fingerprint.into());
        self
    }

    /// Returns true when the format has been identified.
    pub fn format_is_known(&self) -> bool {
        self.format != BinaryFormat::Unknown
    }

    /// Returns true when the architecture has been identified.
    pub fn architecture_is_known(&self) -> bool {
        self.architecture != Architecture::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provenance() -> AnalysisProvenance {
        AnalysisProvenance {
            tool_name: "uncompile".to_owned(),
            tool_version: "0.1.0".to_owned(),
            schema_version: "1".to_owned(),
            profile: None,
        }
    }

    #[test]
    fn initializes_unknown_metadata() {
        let metadata = BinaryMetadata::new(4096, provenance());

        assert_eq!(metadata.file_size, 4096);
        assert_eq!(metadata.format, BinaryFormat::Unknown);
        assert!(!metadata.format_is_known());
    }

    #[test]
    fn builder_sets_filename_and_fingerprint() {
        let metadata = BinaryMetadata::new(100, provenance())
            .with_filename("sample.exe")
            .with_sha256("abc123");

        assert_eq!(metadata.filename.as_deref(), Some("sample.exe"));
        assert_eq!(metadata.sha256.as_deref(), Some("abc123"));
    }

    #[test]
    fn recognizes_known_architecture() {
        let mut metadata = BinaryMetadata::new(100, provenance());
        metadata.architecture = Architecture::X86_64;

        assert!(metadata.architecture_is_known());
    }

    #[test]
    fn serializes_metadata_to_json() {
        let metadata = BinaryMetadata::new(100, provenance());
        let json = serde_json::to_string(&metadata);

        assert!(json.is_ok());
        assert!(json.unwrap().contains("file_size"));
    }

    #[test]
    fn metadata_round_trip() {
        let metadata = BinaryMetadata::new(512, provenance())
            .with_filename("game.elf");

        let json = serde_json::to_string(&metadata).unwrap();
        let restored: BinaryMetadata = serde_json::from_str(&json).unwrap();

        assert_eq!(metadata, restored);
    }
}
