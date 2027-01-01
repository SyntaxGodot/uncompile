use crate::analysis_run_history::AnalysisRunHistory;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunImportConfig {
    pub maximum_input_bytes: usize,
    pub validate_history: bool,
}

impl Default for RunImportConfig {
    fn default() -> Self {
        Self {
            maximum_input_bytes: 16 * 1024 * 1024,
            validate_history: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunImportSummary {
    pub input_bytes: usize,
    pub imported_records: usize,
}

#[derive(Debug, Error)]
pub enum RunImportError {
    #[error("input exceeds maximum permitted size")]
    InputTooLarge,

    #[error("JSON deserialization failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error("imported run history failed validation")]
    InvalidHistory,
}

pub struct AnalysisRunImporter;

impl AnalysisRunImporter {
    pub fn import_json(
        input: &[u8],
        config: &RunImportConfig,
    ) -> Result<(AnalysisRunHistory, RunImportSummary), RunImportError> {
        if input.len() > config.maximum_input_bytes {
            return Err(RunImportError::InputTooLarge);
        }

        let history: AnalysisRunHistory =
            serde_json::from_slice(input)?;

        if config.validate_history && !history.validate() {
            return Err(RunImportError::InvalidHistory);
        }

        let summary = RunImportSummary {
            input_bytes: input.len(),
            imported_records: history.records().len(),
        };

        Ok((history, summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_input() {
        let config = RunImportConfig {
            maximum_input_bytes: 4,
            validate_history: true,
        };

        let result = AnalysisRunImporter::import_json(
            b"{\"runs\":[]}",
            &config,
        );

        assert!(matches!(result, Err(RunImportError::InputTooLarge)));
    }

    #[test]
    fn rejects_invalid_json() {
        let result = AnalysisRunImporter::import_json(
            b"not-json",
            &RunImportConfig::default(),
        );

        assert!(matches!(result, Err(RunImportError::Json(_))));
    }

    #[test]
    fn imports_empty_history() {
        let history = AnalysisRunHistory::new();
        let input = serde_json::to_vec(&history).unwrap();

        let (imported, summary) =
            AnalysisRunImporter::import_json(
                &input,
                &RunImportConfig::default(),
            ).unwrap();

        assert_eq!(imported.records().len(), 0);
        assert_eq!(summary.imported_records, 0);
    }
}
