//! Structured diagnostics for binary analysis.

use serde::{Deserialize, Serialize};

/// Diagnostic severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
    Fatal,
}

/// Stable diagnostic category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    InvalidMagic,
    UnsupportedFormat,
    InvalidHeader,
    InvalidOffset,
    InvalidAddress,
    TruncatedInput,
    IntegerOverflow,
    ResourceLimitExceeded,
    InvalidSection,
    InvalidSymbol,
    InvalidString,
    InvalidInstruction,
    InvalidArchive,
    InvalidMetadata,
    InternalError,
}

/// Location associated with a diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticLocation {
    /// Absolute file offset.
    pub file_offset: Option<u64>,

    /// Virtual address, if available.
    pub virtual_address: Option<u64>,

    /// Optional section or region name.
    pub section: Option<String>,
}

impl DiagnosticLocation {
    /// Creates a location from a file offset.
    pub fn at_offset(offset: u64) -> Self {
        Self {
            file_offset: Some(offset),
            virtual_address: None,
            section: None,
        }
    }

    /// Creates an empty location.
    pub fn unknown() -> Self {
        Self {
            file_offset: None,
            virtual_address: None,
            section: None,
        }
    }
}

/// A single analysis diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable machine-readable code.
    pub code: DiagnosticCode,

    /// Severity.
    pub severity: DiagnosticSeverity,

    /// Human-readable diagnostic message.
    pub message: String,

    /// Optional diagnostic location.
    pub location: Option<DiagnosticLocation>,

    /// Optional remediation suggestion.
    pub suggestion: Option<String>,
}

impl Diagnostic {
    /// Creates a diagnostic.
    pub fn new(
        code: DiagnosticCode,
        severity: DiagnosticSeverity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity,
            message: message.into(),
            location: None,
            suggestion: None,
        }
    }

    /// Attaches a source location.
    pub fn with_location(mut self, location: DiagnosticLocation) -> Self {
        self.location = Some(location);
        self
    }

    /// Attaches a remediation suggestion.
    pub fn with_suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = Some(suggestion.into());
        self
    }

    /// Returns true when this diagnostic represents an error.
    pub fn is_error(&self) -> bool {
        self.severity >= DiagnosticSeverity::Error
    }
}

/// Collection of diagnostics generated during analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    /// Collected diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

impl DiagnosticReport {
    /// Creates an empty diagnostic report.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a diagnostic.
    pub fn push(&mut self, diagnostic: Diagnostic) {
        self.diagnostics.push(diagnostic);
    }

    /// Adds an informational diagnostic.
    pub fn info(&mut self, code: DiagnosticCode, message: impl Into<String>) {
        self.push(Diagnostic::new(code, DiagnosticSeverity::Info, message));
    }

    /// Adds a warning.
    pub fn warning(&mut self, code: DiagnosticCode, message: impl Into<String>) {
        self.push(Diagnostic::new(code, DiagnosticSeverity::Warning, message));
    }

    /// Adds an error.
    pub fn error(&mut self, code: DiagnosticCode, message: impl Into<String>) {
        self.push(Diagnostic::new(code, DiagnosticSeverity::Error, message));
    }

    /// Returns the number of diagnostics.
    pub fn len(&self) -> usize {
        self.diagnostics.len()
    }

    /// Returns true when there are no diagnostics.
    pub fn is_empty(&self) -> bool {
        self.diagnostics.is_empty()
    }

    /// Returns true when at least one error or fatal diagnostic exists.
    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(Diagnostic::is_error)
    }

    /// Counts diagnostics with the requested severity.
    pub fn count_severity(&self, severity: DiagnosticSeverity) -> usize {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == severity)
            .count()
    }

    /// Returns diagnostics at or above the requested severity.
    pub fn filter_minimum(
        &self,
        minimum: DiagnosticSeverity,
    ) -> Vec<&Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity >= minimum)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_diagnostic_with_location() {
        let diagnostic = Diagnostic::new(
            DiagnosticCode::InvalidHeader,
            DiagnosticSeverity::Error,
            "Invalid binary header",
        )
        .with_location(DiagnosticLocation::at_offset(64));

        assert_eq!(
            diagnostic.location.unwrap().file_offset,
            Some(64)
        );
    }

    #[test]
    fn supports_suggestions() {
        let diagnostic = Diagnostic::new(
            DiagnosticCode::UnsupportedFormat,
            DiagnosticSeverity::Warning,
            "Unsupported format",
        )
        .with_suggestion("Use a supported binary format.");

        assert!(diagnostic.suggestion.is_some());
    }

    #[test]
    fn collects_diagnostics() {
        let mut report = DiagnosticReport::new();

        report.info(DiagnosticCode::InvalidMetadata, "Metadata unavailable");
        report.warning(DiagnosticCode::InvalidSection, "Section has unusual size");
        report.error(DiagnosticCode::InvalidHeader, "Header is invalid");

        assert_eq!(report.len(), 3);
        assert!(report.has_errors());
        assert_eq!(
            report.count_severity(DiagnosticSeverity::Warning),
            1
        );
    }

    #[test]
    fn filters_by_minimum_severity() {
        let mut report = DiagnosticReport::new();

        report.info(DiagnosticCode::InvalidMetadata, "Info");
        report.warning(DiagnosticCode::InvalidSection, "Warning");
        report.error(DiagnosticCode::InvalidHeader, "Error");

        assert_eq!(
            report.filter_minimum(DiagnosticSeverity::Warning).len(),
            2
        );
    }

    #[test]
    fn empty_report_has_no_errors() {
        let report = DiagnosticReport::new();

        assert!(report.is_empty());
        assert!(!report.has_errors());
    }

    #[test]
    fn serializes_diagnostic_report() {
        let mut report = DiagnosticReport::new();
        report.error(DiagnosticCode::TruncatedInput, "Input is truncated");

        let json = serde_json::to_string(&report).unwrap();
        let restored: DiagnosticReport = serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
    }
}
