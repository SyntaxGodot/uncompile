use serde::{Deserialize, Serialize};

use crate::analysis_result::{AnalysisOutcome, AnalysisResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportFormat {
    PlainText,
    Markdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub title: String,
    pub binary_id: String,
    pub outcome: AnalysisOutcome,
    pub format: ReportFormat,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    EmptyTitle,
    EmptyBinaryId,
}

pub struct AnalysisReportBuilder {
    title: String,
    format: ReportFormat,
}

impl AnalysisReportBuilder {
    pub fn new(
        title: impl Into<String>,
        format: ReportFormat,
    ) -> Self {
        Self {
            title: title.into(),
            format,
        }
    }

    pub fn build(
        &self,
        result: &AnalysisResult,
    ) -> Result<AnalysisReport, ReportError> {
        if self.title.trim().is_empty() {
            return Err(ReportError::EmptyTitle);
        }

        if result.binary_id.trim().is_empty() {
            return Err(ReportError::EmptyBinaryId);
        }

        let content = match self.format {
            ReportFormat::PlainText => render_plain_text(result, &self.title),
            ReportFormat::Markdown => render_markdown(result, &self.title),
        };

        Ok(AnalysisReport {
            title: self.title.clone(),
            binary_id: result.binary_id.clone(),
            outcome: result.outcome,
            format: self.format,
            content,
        })
    }
}

fn render_plain_text(result: &AnalysisResult, title: &str) -> String {
    let mut output = String::new();

    output.push_str(title);
    output.push('\n');
    output.push_str(&"=".repeat(title.len()));
    output.push_str("\n\n");

    output.push_str(&format!("Binary ID: {}\n", result.binary_id));
    output.push_str(&format!("Outcome: {:?}\n", result.outcome));

    if let Some(metadata) = &result.metadata {
        output.push_str(&format!("Format: {:?}\n", metadata.format));
        output.push_str(&format!("Architecture: {:?}\n", metadata.architecture));
    }

    output.push_str("\nFindings\n--------\n");

    if result.findings.is_empty() {
        output.push_str("No findings recorded.\n");
    }

    for finding in &result.findings {
        output.push_str(&format!(
            "- [{}] {} ({}% confidence)\n  {}\n",
            finding.category,
            finding.title,
            finding.confidence_percent,
            finding.description
        ));

        for evidence in &finding.evidence {
            output.push_str(&format!("  Evidence: {evidence}\n"));
        }
    }

    output.push_str("\nStatistics\n----------\n");
    output.push_str(&format!(
        "Bytes processed: {}\n",
        result.statistics.bytes_processed
    ));
    output.push_str(&format!(
        "Sections analyzed: {}\n",
        result.statistics.sections_analyzed
    ));
    output.push_str(&format!(
        "Symbols analyzed: {}\n",
        result.statistics.symbols_analyzed
    ));
    output.push_str(&format!(
        "Strings extracted: {}\n",
        result.statistics.strings_extracted
    ));
    output.push_str(&format!(
        "Elapsed milliseconds: {}\n",
        result.statistics.elapsed_milliseconds
    ));

    output.push_str("\nDiagnostics\n-----------\n");

    if result.diagnostics.is_empty() {
        output.push_str("No diagnostics recorded.\n");
    } else {
        for diagnostic in &result.diagnostics {
            output.push_str(&format!("{diagnostic:?}\n"));
        }
    }

    output
}

fn render_markdown(result: &AnalysisResult, title: &str) -> String {
    let mut output = String::new();

    output.push_str(&format!("# {title}\n\n"));
    output.push_str(&format!("- **Binary ID:** `{}`\n", result.binary_id));
    output.push_str(&format!("- **Outcome:** `{:?}`\n\n", result.outcome));

    if let Some(metadata) = &result.metadata {
        output.push_str("## Binary metadata\n\n");
        output.push_str(&format!("- **Format:** `{:?}`\n", metadata.format));
        output.push_str(&format!(
            "- **Architecture:** `{:?}`\n\n",
            metadata.architecture
        ));
    }

    output.push_str("## Findings\n\n");

    if result.findings.is_empty() {
        output.push_str("No findings recorded.\n\n");
    }

    for finding in &result.findings {
        output.push_str(&format!(
            "### {} — {}\n\n{}\n\nConfidence: {}%\n\n",
            finding.category,
            finding.title,
            finding.description,
            finding.confidence_percent
        ));

        if !finding.evidence.is_empty() {
            output.push_str("Evidence:\n");

            for evidence in &finding.evidence {
                output.push_str(&format!("- {evidence}\n"));
            }

            output.push('\n');
        }
    }

    output.push_str("## Statistics\n\n");
    output.push_str("| Metric | Value |\n|---|---:|\n");
    output.push_str(&format!(
        "| Bytes processed | {} |\n",
        result.statistics.bytes_processed
    ));
    output.push_str(&format!(
        "| Sections analyzed | {} |\n",
        result.statistics.sections_analyzed
    ));
    output.push_str(&format!(
        "| Symbols analyzed | {} |\n",
        result.statistics.symbols_analyzed
    ));
    output.push_str(&format!(
        "| Imports analyzed | {} |\n",
        result.statistics.imports_analyzed
    ));
    output.push_str(&format!(
        "| Exports analyzed | {} |\n",
        result.statistics.exports_analyzed
    ));
    output.push_str(&format!(
        "| Strings extracted | {} |\n",
        result.statistics.strings_extracted
    ));
    output.push_str(&format!(
        "| Signatures matched | {} |\n",
        result.statistics.signatures_matched
    ));
    output.push_str(&format!(
        "| Elapsed milliseconds | {} |\n\n",
        result.statistics.elapsed_milliseconds
    ));

    output.push_str("## Diagnostics\n\n");

    if result.diagnostics.is_empty() {
        output.push_str("No diagnostics recorded.\n");
    } else {
        for diagnostic in &result.diagnostics {
            output.push_str(&format!("- `{diagnostic:?}`\n"));
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_result::AnalysisFinding;

    fn result() -> AnalysisResult {
        let mut result = AnalysisResult::new("sample-binary");

        result.add_finding(AnalysisFinding::new(
            "format",
            "PE executable",
            "A PE-compatible executable was identified.",
            95,
        ));

        result
    }

    #[test]
    fn builds_plain_text_report() {
        let builder = AnalysisReportBuilder::new(
            "Binary Analysis",
            ReportFormat::PlainText,
        );

        let report = builder.build(&result()).unwrap();

        assert!(report.content.contains("Binary ID: sample-binary"));
        assert!(report.content.contains("PE executable"));
    }

    #[test]
    fn builds_markdown_report() {
        let builder = AnalysisReportBuilder::new(
            "Binary Analysis",
            ReportFormat::Markdown,
        );

        let report = builder.build(&result()).unwrap();

        assert!(report.content.contains("# Binary Analysis"));
        assert!(report.content.contains("## Findings"));
    }

    #[test]
    fn rejects_empty_title() {
        let builder = AnalysisReportBuilder::new(
            " ",
            ReportFormat::PlainText,
        );

        assert_eq!(
            builder.build(&result()),
            Err(ReportError::EmptyTitle)
        );
    }

    #[test]
    fn rejects_empty_binary_id() {
        let builder = AnalysisReportBuilder::new(
            "Report",
            ReportFormat::PlainText,
        );

        let result = AnalysisResult::new(" ");

        assert_eq!(
            builder.build(&result),
            Err(ReportError::EmptyBinaryId)
        );
    }

    #[test]
    fn includes_statistics() {
        let mut result = result();
        result.statistics.bytes_processed = 4096;

        let builder = AnalysisReportBuilder::new(
            "Report",
            ReportFormat::Markdown,
        );

        let report = builder.build(&result).unwrap();

        assert!(report.content.contains("4096"));
    }

    #[test]
    fn handles_empty_findings() {
        let result = AnalysisResult::new("empty-binary");

        let builder = AnalysisReportBuilder::new(
            "Report",
            ReportFormat::PlainText,
        );

        let report = builder.build(&result).unwrap();

        assert!(report.content.contains("No findings recorded."));
    }
}
