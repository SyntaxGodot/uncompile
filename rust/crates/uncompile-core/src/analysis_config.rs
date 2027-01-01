use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisConfig {
    pub identify_format: bool,
    pub parse_headers: bool,
    pub analyze_sections: bool,
    pub analyze_symbols: bool,
    pub analyze_imports: bool,
    pub analyze_exports: bool,
    pub analyze_relocations: bool,
    pub extract_strings: bool,
    pub scan_signatures: bool,
    pub analyze_entropy: bool,
    pub generate_report: bool,
    pub maximum_file_size: u64,
    pub maximum_string_count: usize,
    pub minimum_string_length: usize,
    pub maximum_signature_matches: usize,
    pub chunk_size: usize,
    pub continue_on_optional_failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisConfigError {
    ZeroMaximumFileSize,
    ZeroStringCount,
    InvalidMinimumStringLength,
    ZeroChunkSize,
    NoAnalysisStagesEnabled,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            identify_format: true,
            parse_headers: true,
            analyze_sections: true,
            analyze_symbols: true,
            analyze_imports: true,
            analyze_exports: true,
            analyze_relocations: true,
            extract_strings: true,
            scan_signatures: true,
            analyze_entropy: true,
            generate_report: true,
            maximum_file_size: 512 * 1024 * 1024,
            maximum_string_count: 100_000,
            minimum_string_length: 4,
            maximum_signature_matches: 10_000,
            chunk_size: 1024 * 1024,
            continue_on_optional_failure: true,
        }
    }
}

impl AnalysisConfig {
    pub fn validate(&self) -> Result<(), AnalysisConfigError> {
        if self.maximum_file_size == 0 {
            return Err(AnalysisConfigError::ZeroMaximumFileSize);
        }

        if self.maximum_string_count == 0 {
            return Err(AnalysisConfigError::ZeroStringCount);
        }

        if self.minimum_string_length == 0 {
            return Err(AnalysisConfigError::InvalidMinimumStringLength);
        }

        if self.chunk_size == 0 {
            return Err(AnalysisConfigError::ZeroChunkSize);
        }

        let enabled = self.identify_format
            || self.parse_headers
            || self.analyze_sections
            || self.analyze_symbols
            || self.analyze_imports
            || self.analyze_exports
            || self.analyze_relocations
            || self.extract_strings
            || self.scan_signatures
            || self.analyze_entropy;

        if !enabled {
            return Err(AnalysisConfigError::NoAnalysisStagesEnabled);
        }

        Ok(())
    }

    pub fn with_headers_only() -> Self {
        Self {
            identify_format: true,
            parse_headers: true,
            analyze_sections: false,
            analyze_symbols: false,
            analyze_imports: false,
            analyze_exports: false,
            analyze_relocations: false,
            extract_strings: false,
            scan_signatures: false,
            analyze_entropy: false,
            generate_report: true,
            ..Self::default()
        }
    }

    pub fn lightweight() -> Self {
        Self {
            maximum_file_size: 64 * 1024 * 1024,
            maximum_string_count: 10_000,
            maximum_signature_matches: 1_000,
            chunk_size: 256 * 1024,
            analyze_symbols: false,
            analyze_imports: false,
            analyze_exports: false,
            analyze_relocations: false,
            ..Self::default()
        }
    }

    pub fn enables_deep_analysis(&self) -> bool {
        self.analyze_symbols
            || self.analyze_imports
            || self.analyze_exports
            || self.analyze_relocations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(AnalysisConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_zero_file_size_limit() {
        let config = AnalysisConfig {
            maximum_file_size: 0,
            ..AnalysisConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(AnalysisConfigError::ZeroMaximumFileSize)
        );
    }

    #[test]
    fn rejects_zero_string_count() {
        let config = AnalysisConfig {
            maximum_string_count: 0,
            ..AnalysisConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(AnalysisConfigError::ZeroStringCount)
        );
    }

    #[test]
    fn rejects_zero_minimum_string_length() {
        let config = AnalysisConfig {
            minimum_string_length: 0,
            ..AnalysisConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(AnalysisConfigError::InvalidMinimumStringLength)
        );
    }

    #[test]
    fn rejects_zero_chunk_size() {
        let config = AnalysisConfig {
            chunk_size: 0,
            ..AnalysisConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(AnalysisConfigError::ZeroChunkSize)
        );
    }

    #[test]
    fn rejects_disabled_analysis() {
        let config = AnalysisConfig {
            identify_format: false,
            parse_headers: false,
            analyze_sections: false,
            analyze_symbols: false,
            analyze_imports: false,
            analyze_exports: false,
            analyze_relocations: false,
            extract_strings: false,
            scan_signatures: false,
            analyze_entropy: false,
            generate_report: false,
            ..AnalysisConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(AnalysisConfigError::NoAnalysisStagesEnabled)
        );
    }

    #[test]
    fn headers_only_disables_deep_analysis() {
        let config = AnalysisConfig::with_headers_only();

        assert!(config.validate().is_ok());
        assert!(!config.enables_deep_analysis());
        assert!(config.parse_headers);
    }

    #[test]
    fn lightweight_reduces_resource_limits() {
        let config = AnalysisConfig::lightweight();

        assert!(config.validate().is_ok());
        assert!(config.maximum_file_size < AnalysisConfig::default().maximum_file_size);
        assert!(!config.analyze_symbols);
    }

    #[test]
    fn supports_json_round_trip() {
        let config = AnalysisConfig::default();

        let json = serde_json::to_string(&config).unwrap();
        let restored: AnalysisConfig = serde_json::from_str(&json).unwrap();

        assert_eq!(config, restored);
    }
}
