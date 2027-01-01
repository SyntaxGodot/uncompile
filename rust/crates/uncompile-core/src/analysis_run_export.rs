use crate::analysis_run_history::AnalysisRunHistory;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Error)]
pub enum RunExportError {
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunExportSummary {
    pub format: RunExportFormat,
    pub record_count: usize,
    pub byte_count: usize,
}

pub struct AnalysisRunExporter;

impl AnalysisRunExporter {
    pub fn export(
        history: &AnalysisRunHistory,
        format: RunExportFormat,
    ) -> Result<(Vec<u8>, RunExportSummary), RunExportError> {
        let output = match format {
            RunExportFormat::Json => {
                serde_json::to_vec_pretty(history)?
            }
            RunExportFormat::Csv => {
                Self::export_csv(history).into_bytes()
            }
        };

        let summary = RunExportSummary {
            format,
            record_count: history.records().len(),
            byte_count: output.len(),
        };

        Ok((output, summary))
    }

    fn export_csv(history: &AnalysisRunHistory) -> String {
        let mut output = String::from(
            "run_id,sequence,outcome,duration_ms,completed_at_unix_ms,summary\n"
        );

        for record in history.records() {
            let summary = record.summary
                .as_deref()
                .unwrap_or("");

            let fields = [
                csv_escape(&record.identity.id.to_string()),
                record.identity.sequence.to_string(),
                format!("{:?}", record.outcome),
                record.duration_ms.to_string(),
                record.completed_at_unix_ms.to_string(),
                csv_escape(summary),
            ];

            output.push_str(&fields.join(","));
            output.push('\n');
        }

        output
    }
}

fn csv_escape(value: &str) -> String {
    if value.contains(',')
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r')
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_csv_fields() {
        assert_eq!(csv_escape("simple"), "simple");
        assert_eq!(csv_escape("hello,world"), "\"hello,world\"");
        assert_eq!(csv_escape("say \"hello\""), "\"say \"\"hello\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn csv_export_contains_header() {
        let history = AnalysisRunHistory::new();

        let (bytes, summary) = AnalysisRunExporter::export(
            &history,
            RunExportFormat::Csv,
        ).unwrap();

        let csv = String::from_utf8(bytes).unwrap();

        assert!(csv.starts_with(
            "run_id,sequence,outcome,duration_ms,completed_at_unix_ms,summary\n"
        ));
        assert_eq!(summary.record_count, 0);
        assert_eq!(summary.byte_count, csv.len());
    }

    #[test]
    fn json_export_is_valid_json() {
        let history = AnalysisRunHistory::new();

        let (bytes, summary) = AnalysisRunExporter::export(
            &history,
            RunExportFormat::Json,
        ).unwrap();

        let value: serde_json::Value =
            serde_json::from_slice(&bytes).unwrap();

        assert!(value.is_object());
        assert_eq!(summary.format, RunExportFormat::Json);
        assert_eq!(summary.byte_count, bytes.len());
    }
}
