use serde::{Deserialize, Serialize};

use crate::binary_fingerprint::BinaryFingerprint;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestFormat {
    Pe,
    Elf,
    MachO,
    Wasm,
    Apk,
    Rom,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestArchitecture {
    X86,
    X86_64,
    Arm,
    Aarch64,
    RiscV32,
    RiscV64,
    Mips,
    PowerPc,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTool {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryManifest {
    pub schema_version: u32,
    pub file_name: String,
    pub file_size: u64,
    pub format: ManifestFormat,
    pub architecture: ManifestArchitecture,
    pub operating_system: Option<String>,
    pub fingerprint: BinaryFingerprint,
    pub analysis_timestamp: Option<String>,
    pub analyzer: ManifestTool,
    pub warnings: Vec<String>,
    pub tags: Vec<String>,
}

impl BinaryManifest {
    pub fn new(
        file_name: impl Into<String>,
        format: ManifestFormat,
        architecture: ManifestArchitecture,
        fingerprint: BinaryFingerprint,
        analyzer: ManifestTool,
    ) -> Self {
        Self {
            schema_version: 1,
            file_name: file_name.into(),
            file_size: fingerprint.size,
            format,
            architecture,
            operating_system: None,
            fingerprint,
            analysis_timestamp: None,
            analyzer,
            warnings: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub fn add_warning(&mut self, warning: impl Into<String>) {
        self.warnings.push(warning.into());
    }

    pub fn add_tag(&mut self, tag: impl Into<String>) {
        let tag = tag.into();

        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
    }

    pub fn set_operating_system(&mut self, os: impl Into<String>) {
        self.operating_system = Some(os.into());
    }

    pub fn is_consistent(&self) -> bool {
        self.schema_version > 0
            && self.file_size == self.fingerprint.size
            && !self.file_name.trim().is_empty()
            && !self.analyzer.name.trim().is_empty()
            && !self.analyzer.version.trim().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary_fingerprint::fingerprint_bytes;

    fn sample_manifest() -> BinaryManifest {
        BinaryManifest::new(
            "sample.exe",
            ManifestFormat::Pe,
            ManifestArchitecture::X86_64,
            fingerprint_bytes(b"sample binary").unwrap(),
            ManifestTool {
                name: "uncompile".to_string(),
                version: "0.1.0".to_string(),
            },
        )
    }

    #[test]
    fn creates_consistent_manifest() {
        let manifest = sample_manifest();

        assert!(manifest.is_consistent());
        assert_eq!(manifest.file_name, "sample.exe");
        assert_eq!(manifest.format, ManifestFormat::Pe);
    }

    #[test]
    fn records_warnings() {
        let mut manifest = sample_manifest();

        manifest.add_warning("Missing debug symbols");

        assert_eq!(manifest.warnings.len(), 1);
    }

    #[test]
    fn avoids_duplicate_tags() {
        let mut manifest = sample_manifest();

        manifest.add_tag("packed");
        manifest.add_tag("packed");

        assert_eq!(manifest.tags, vec!["packed"]);
    }

    #[test]
    fn records_operating_system() {
        let mut manifest = sample_manifest();

        manifest.set_operating_system("Windows");

        assert_eq!(
            manifest.operating_system.as_deref(),
            Some("Windows")
        );
    }

    #[test]
    fn detects_inconsistent_size() {
        let mut manifest = sample_manifest();

        manifest.file_size += 1;

        assert!(!manifest.is_consistent());
    }

    #[test]
    fn supports_json_serialization() {
        let manifest = sample_manifest();

        let json = serde_json::to_string(&manifest).unwrap();
        let restored: BinaryManifest =
            serde_json::from_str(&json).unwrap();

        assert_eq!(manifest, restored);
    }
}
