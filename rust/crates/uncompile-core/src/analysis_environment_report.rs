use crate::analysis_environment::{
    AnalysisEnvironment, ExecutionMode, HostArchitecture, OperatingSystem,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvironmentReportStatus {
    Valid,
    Incomplete,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisEnvironmentReport {
    pub status: EnvironmentReportStatus,
    pub operating_system: String,
    pub host_architecture: String,
    pub execution_mode: String,
    pub runtime_name: String,
    pub runtime_version: String,
    pub available_parallelism: Option<usize>,
    pub deterministic: bool,
    pub environment_tags: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnvironmentReportError {
    #[error("environment report contains an empty required field")]
    EmptyRequiredField,

    #[error("environment report has invalid parallelism")]
    InvalidParallelism,
}

impl AnalysisEnvironmentReport {
    pub fn from_environment(
        environment: &AnalysisEnvironment,
    ) -> Self {
        let mut warnings = Vec::new();

        if environment.available_parallelism.is_none() {
            warnings.push(
                "Available parallelism could not be detected.".to_string(),
            );
        }

        if environment.execution_mode == ExecutionMode::Unknown {
            warnings.push(
                "Execution mode is unknown.".to_string(),
            );
        }

        if !environment.deterministic {
            warnings.push(
                "Deterministic execution has not been guaranteed.".to_string(),
            );
        }

        let status = if environment.runtime_name.trim().is_empty()
            || environment.runtime_version.trim().is_empty()
        {
            EnvironmentReportStatus::Invalid
        } else if !warnings.is_empty() {
            EnvironmentReportStatus::Incomplete
        } else {
            EnvironmentReportStatus::Valid
        };

        Self {
            status,
            operating_system: format!("{:?}", environment.operating_system),
            host_architecture: format!("{:?}", environment.host_architecture),
            execution_mode: format!("{:?}", environment.execution_mode),
            runtime_name: environment.runtime_name.clone(),
            runtime_version: environment.runtime_version.clone(),
            available_parallelism: environment.available_parallelism,
            deterministic: environment.deterministic,
            environment_tags: environment
                .environment_tags
                .iter()
                .cloned()
                .collect(),
            warnings,
        }
    }

    pub fn validate(&self) -> Result<(), EnvironmentReportError> {
        if self.operating_system.trim().is_empty()
            || self.host_architecture.trim().is_empty()
            || self.execution_mode.trim().is_empty()
            || self.runtime_name.trim().is_empty()
            || self.runtime_version.trim().is_empty()
        {
            return Err(EnvironmentReportError::EmptyRequiredField);
        }

        if self.available_parallelism == Some(0) {
            return Err(EnvironmentReportError::InvalidParallelism);
        }

        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.status == EnvironmentReportStatus::Valid
    }

    pub fn warning_count(&self) -> usize {
        self.warnings.len()
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.environment_tags.iter().any(|value| value == tag)
    }
}

impl From<&OperatingSystem> for String {
    fn from(value: &OperatingSystem) -> Self {
        format!("{value:?}")
    }
}

impl From<&HostArchitecture> for String {
    fn from(value: &HostArchitecture) -> Self {
        format!("{value:?}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete_environment() -> AnalysisEnvironment {
        AnalysisEnvironment {
            operating_system: OperatingSystem::Linux,
            host_architecture: HostArchitecture::X86_64,
            execution_mode: ExecutionMode::Native,
            available_parallelism: Some(4),
            runtime_name: "uncompile-core".to_string(),
            runtime_version: "0.1.0".to_string(),
            deterministic: true,
            environment_tags: ["ci".to_string(), "test".to_string()]
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn creates_complete_report() {
        let environment = complete_environment();
        let report = AnalysisEnvironmentReport::from_environment(&environment);

        assert_eq!(report.status, EnvironmentReportStatus::Valid);
        assert!(report.is_complete());
        assert_eq!(report.warning_count(), 0);
        assert!(report.validate().is_ok());
    }

    #[test]
    fn reports_unknown_execution_mode() {
        let mut environment = complete_environment();
        environment.execution_mode = ExecutionMode::Unknown;

        let report = AnalysisEnvironmentReport::from_environment(&environment);

        assert_eq!(report.status, EnvironmentReportStatus::Incomplete);
        assert!(report.warning_count() > 0);
    }

    #[test]
    fn reports_missing_parallelism() {
        let mut environment = complete_environment();
        environment.available_parallelism = None;

        let report = AnalysisEnvironmentReport::from_environment(&environment);

        assert_eq!(report.status, EnvironmentReportStatus::Incomplete);
        assert!(report.warnings.iter().any(|warning| {
            warning.contains("parallelism")
        }));
    }

    #[test]
    fn detects_environment_tags() {
        let report = AnalysisEnvironmentReport::from_environment(
            &complete_environment(),
        );

        assert!(report.has_tag("ci"));
        assert!(report.has_tag("test"));
        assert!(!report.has_tag("production"));
    }

    #[test]
    fn rejects_zero_parallelism() {
        let mut report = AnalysisEnvironmentReport::from_environment(
            &complete_environment(),
        );
        report.available_parallelism = Some(0);

        assert_eq!(
            report.validate(),
            Err(EnvironmentReportError::InvalidParallelism)
        );
    }
}
