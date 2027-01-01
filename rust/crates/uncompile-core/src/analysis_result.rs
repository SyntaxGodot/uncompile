use serde::{Deserialize, Serialize};

use crate::diagnostics::Diagnostic;
use crate::metadata::BinaryMetadata;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisOutcome {
    Completed,
    CompletedWithWarnings,
    Partial,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisFinding {
    pub category: String,
    pub title: String,
    pub description: String,
    pub confidence_percent: u8,
    pub evidence: Vec<String>,
}

impl AnalysisFinding {
    pub fn new(
        category: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        confidence_percent: u8,
    ) -> Self {
        Self {
            category: category.into(),
            title: title.into(),
            description: description.into(),
            confidence_percent: confidence_percent.min(100),
            evidence: Vec::new(),
        }
    }

    pub fn add_evidence(&mut self, evidence: impl Into<String>) {
        self.evidence.push(evidence.into());
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisStatistics {
    pub bytes_processed: u64,
    pub sections_analyzed: u64,
    pub symbols_analyzed: u64,
    pub imports_analyzed: u64,
    pub exports_analyzed: u64,
    pub strings_extracted: u64,
    pub signatures_matched: u64,
    pub elapsed_milliseconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub schema_version: u32,
    pub binary_id: String,
    pub outcome: AnalysisOutcome,
    pub metadata: Option<BinaryMetadata>,
    pub findings: Vec<AnalysisFinding>,
    pub diagnostics: Vec<Diagnostic>,
    pub statistics: AnalysisStatistics,
    pub summary: String,
}

impl AnalysisResult {
    pub fn new(binary_id: impl Into<String>) -> Self {
        Self {
            schema_version: 1,
            binary_id: binary_id.into(),
            outcome: AnalysisOutcome::Partial,
            metadata: None,
            findings: Vec::new(),
            diagnostics: Vec::new(),
            statistics: AnalysisStatistics::default(),
            summary: String::new(),
        }
    }

    pub fn set_metadata(&mut self, metadata: BinaryMetadata) {
        self.metadata = Some(metadata);
    }

    pub fn add_finding(&mut self, finding: AnalysisFinding) {
        self.findings.push(finding);
    }

    pub fn add_diagnostic(&mut self, diagnostic: Diagnostic) {
        self.diagnostics.push(diagnostic);
    }

    pub fn set_summary(&mut self, summary: impl Into<String>) {
        self.summary = summary.into();
    }

    pub fn finalize(&mut self, outcome: AnalysisOutcome) {
        self.outcome = outcome;
    }

    pub fn has_warnings(&self) -> bool {
        !self.diagnostics.is_empty()
    }

    pub fn is_successful(&self) -> bool {
        matches!(
            self.outcome,
            AnalysisOutcome::Completed | AnalysisOutcome::CompletedWithWarnings
        )
    }

    pub fn validate(&self) -> bool {
        self.schema_version > 0
            && !self.binary_id.trim().is_empty()
            && self.findings.iter().all(|finding| {
                !finding.category.trim().is_empty()
                    && !finding.title.trim().is_empty()
                    && finding.confidence_percent <= 100
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_partial_result() {
        let result = AnalysisResult::new("binary-001");

        assert_eq!(result.outcome, AnalysisOutcome::Partial);
        assert!(result.validate());
        assert!(!result.is_successful());
    }

    #[test]
    fn adds_findings() {
        let mut result = AnalysisResult::new("binary-001");

        result.add_finding(AnalysisFinding::new(
            "packer",
            "Possible packing detected",
            "High entropy region found",
            75,
        ));

        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].confidence_percent, 75);
    }

    #[test]
    fn clamps_finding_confidence() {
        let finding = AnalysisFinding::new(
            "format",
            "Detected",
            "Evidence",
            150,
        );

        assert_eq!(finding.confidence_percent, 100);
    }

    #[test]
    fn finalizes_successfully() {
        let mut result = AnalysisResult::new("binary-001");

        result.finalize(AnalysisOutcome::Completed);

        assert!(result.is_successful());
    }

    #[test]
    fn detects_diagnostics() {
        let result = AnalysisResult::new("binary-001");

        assert!(!result.has_warnings());
    }

    #[test]
    fn rejects_empty_binary_id() {
        let result = AnalysisResult::new(" ");

        assert!(!result.validate());
    }

    #[test]
    fn serializes_result() {
        let mut result = AnalysisResult::new("binary-001");
        result.set_summary("Initial binary analysis");

        let json = serde_json::to_string(&result).unwrap();
        let restored: AnalysisResult =
            serde_json::from_str(&json).unwrap();

        assert_eq!(result, restored);
    }
}
