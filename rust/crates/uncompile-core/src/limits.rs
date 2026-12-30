//! Resource limits for safe binary analysis.

use serde::{Deserialize, Serialize};

/// Configurable limits applied during binary analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisLimits {
    /// Maximum accepted input size in bytes.
    pub max_input_size: u64,

    /// Maximum memory budget for analysis allocations.
    pub max_memory_bytes: u64,

    /// Maximum number of sections.
    pub max_sections: usize,

    /// Maximum number of symbols.
    pub max_symbols: usize,

    /// Maximum number of extracted strings.
    pub max_strings: usize,

    /// Maximum length of one extracted string.
    pub max_string_length: usize,

    /// Maximum archive entries.
    pub max_archive_entries: usize,

    /// Maximum nested archive depth.
    pub max_nesting_depth: usize,

    /// Maximum number of analysis operations.
    pub max_operations: u64,
}

/// Resource category used in limit violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    InputSize,
    Memory,
    Sections,
    Symbols,
    Strings,
    StringLength,
    ArchiveEntries,
    NestingDepth,
    Operations,
}

/// Describes a resource limit violation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind:?} limit exceeded: requested {requested}, maximum {maximum}")]
pub struct LimitExceeded {
    /// Resource category.
    pub kind: LimitKind,

    /// Requested amount.
    pub requested: u64,

    /// Configured maximum.
    pub maximum: u64,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_input_size: 512 * 1024 * 1024,
            max_memory_bytes: 1024 * 1024 * 1024,
            max_sections: 65_536,
            max_symbols: 2_000_000,
            max_strings: 2_000_000,
            max_string_length: 1024 * 1024,
            max_archive_entries: 100_000,
            max_nesting_depth: 16,
            max_operations: 100_000_000,
        }
    }
}

impl AnalysisLimits {
    /// Creates conservative limits for untrusted inputs.
    pub fn restrictive() -> Self {
        Self {
            max_input_size: 64 * 1024 * 1024,
            max_memory_bytes: 128 * 1024 * 1024,
            max_sections: 4096,
            max_symbols: 100_000,
            max_strings: 100_000,
            max_string_length: 64 * 1024,
            max_archive_entries: 10_000,
            max_nesting_depth: 4,
            max_operations: 10_000_000,
        }
    }

    /// Checks an input file size.
    pub fn check_input_size(&self, requested: u64) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::InputSize, requested, self.max_input_size)
    }

    /// Checks a memory allocation request.
    pub fn check_memory(&self, requested: u64) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::Memory, requested, self.max_memory_bytes)
    }

    /// Checks the number of sections.
    pub fn check_sections(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::Sections, requested as u64, self.max_sections as u64)
    }

    /// Checks the number of symbols.
    pub fn check_symbols(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::Symbols, requested as u64, self.max_symbols as u64)
    }

    /// Checks the number of extracted strings.
    pub fn check_strings(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::Strings, requested as u64, self.max_strings as u64)
    }

    /// Checks an extracted string's length.
    pub fn check_string_length(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(
            LimitKind::StringLength,
            requested as u64,
            self.max_string_length as u64,
        )
    }

    /// Checks archive entry count.
    pub fn check_archive_entries(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(
            LimitKind::ArchiveEntries,
            requested as u64,
            self.max_archive_entries as u64,
        )
    }

    /// Checks nested archive depth.
    pub fn check_nesting_depth(&self, requested: usize) -> Result<(), LimitExceeded> {
        check_limit(
            LimitKind::NestingDepth,
            requested as u64,
            self.max_nesting_depth as u64,
        )
    }

    /// Checks operation count.
    pub fn check_operations(&self, requested: u64) -> Result<(), LimitExceeded> {
        check_limit(LimitKind::Operations, requested, self.max_operations)
    }
}

fn check_limit(
    kind: LimitKind,
    requested: u64,
    maximum: u64,
) -> Result<(), LimitExceeded> {
    if requested > maximum {
        return Err(LimitExceeded {
            kind,
            requested,
            maximum,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_available() {
        let limits = AnalysisLimits::default();

        assert!(limits.max_input_size > 0);
        assert!(limits.max_memory_bytes > 0);
        assert!(limits.max_sections > 0);
    }

    #[test]
    fn accepts_values_within_limits() {
        let limits = AnalysisLimits::default();

        assert!(limits.check_input_size(1024).is_ok());
        assert!(limits.check_sections(10).is_ok());
        assert!(limits.check_symbols(100).is_ok());
    }

    #[test]
    fn rejects_excessive_input_size() {
        let limits = AnalysisLimits::restrictive();

        let result = limits.check_input_size(limits.max_input_size + 1);

        assert!(matches!(
            result,
            Err(LimitExceeded {
                kind: LimitKind::InputSize,
                ..
            })
        ));
    }

    #[test]
    fn rejects_excessive_memory_allocation() {
        let limits = AnalysisLimits::restrictive();

        assert!(limits
            .check_memory(limits.max_memory_bytes + 1)
            .is_err());
    }

    #[test]
    fn rejects_excessive_sections() {
        let limits = AnalysisLimits::restrictive();

        assert!(limits
            .check_sections(limits.max_sections + 1)
            .is_err());
    }

    #[test]
    fn rejects_excessive_symbols() {
        let limits = AnalysisLimits::restrictive();

        assert!(limits
            .check_symbols(limits.max_symbols + 1)
            .is_err());
    }

    #[test]
    fn rejects_excessive_string_length() {
        let limits = AnalysisLimits::restrictive();

        assert!(limits
            .check_string_length(limits.max_string_length + 1)
            .is_err());
    }

    #[test]
    fn rejects_excessive_archive_nesting() {
        let limits = AnalysisLimits::restrictive();

        assert!(limits
            .check_nesting_depth(limits.max_nesting_depth + 1)
            .is_err());
    }

    #[test]
    fn accepts_exact_limit_boundary() {
        let limits = AnalysisLimits::default();

        assert!(limits.check_input_size(limits.max_input_size).is_ok());
    }
}
