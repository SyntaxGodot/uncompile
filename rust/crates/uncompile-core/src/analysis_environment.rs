use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperatingSystem {
    Windows,
    Linux,
    MacOS,
    FreeBsd,
    Android,
    Ios,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostArchitecture {
    X86,
    X86_64,
    Arm,
    Aarch64,
    RiscV64,
    Wasm32,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionMode {
    Native,
    Sandboxed,
    Containerized,
    Remote,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisEnvironment {
    pub operating_system: OperatingSystem,
    pub host_architecture: HostArchitecture,
    pub execution_mode: ExecutionMode,
    pub available_parallelism: Option<usize>,
    pub runtime_name: String,
    pub runtime_version: String,
    pub deterministic: bool,
    pub environment_tags: BTreeSet<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnvironmentError {
    #[error("runtime name cannot be empty")]
    EmptyRuntimeName,

    #[error("runtime version cannot be empty")]
    EmptyRuntimeVersion,

    #[error("available parallelism must be greater than zero")]
    ZeroParallelism,

    #[error("environment tag cannot be empty")]
    EmptyTag,
}

impl AnalysisEnvironment {
    pub fn detect() -> Self {
        Self {
            operating_system: detect_operating_system(),
            host_architecture: detect_host_architecture(),
            execution_mode: ExecutionMode::Unknown,
            available_parallelism: std::thread::available_parallelism()
                .ok()
                .map(|value| value.get()),
            runtime_name: "uncompile-core".to_string(),
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            deterministic: false,
            environment_tags: BTreeSet::new(),
        }
    }

    pub fn validate(&self) -> Result<(), EnvironmentError> {
        if self.runtime_name.trim().is_empty() {
            return Err(EnvironmentError::EmptyRuntimeName);
        }

        if self.runtime_version.trim().is_empty() {
            return Err(EnvironmentError::EmptyRuntimeVersion);
        }

        if self.available_parallelism == Some(0) {
            return Err(EnvironmentError::ZeroParallelism);
        }

        if self.environment_tags.iter().any(|tag| tag.trim().is_empty()) {
            return Err(EnvironmentError::EmptyTag);
        }

        Ok(())
    }

    pub fn add_tag(
        &mut self,
        tag: impl Into<String>,
    ) -> Result<bool, EnvironmentError> {
        let tag = tag.into();

        if tag.trim().is_empty() {
            return Err(EnvironmentError::EmptyTag);
        }

        Ok(self.environment_tags.insert(tag))
    }

    pub fn remove_tag(&mut self, tag: &str) -> bool {
        self.environment_tags.remove(tag)
    }

    pub fn supports_parallelism(&self) -> bool {
        self.available_parallelism.unwrap_or(1) > 1
    }
}

fn detect_operating_system() -> OperatingSystem {
    if cfg!(target_os = "windows") {
        OperatingSystem::Windows
    } else if cfg!(target_os = "linux") {
        OperatingSystem::Linux
    } else if cfg!(target_os = "macos") {
        OperatingSystem::MacOS
    } else if cfg!(target_os = "freebsd") {
        OperatingSystem::FreeBsd
    } else if cfg!(target_os = "android") {
        OperatingSystem::Android
    } else if cfg!(target_os = "ios") {
        OperatingSystem::Ios
    } else {
        OperatingSystem::Other(std::env::consts::OS.to_string())
    }
}

fn detect_host_architecture() -> HostArchitecture {
    if cfg!(target_arch = "x86") {
        HostArchitecture::X86
    } else if cfg!(target_arch = "x86_64") {
        HostArchitecture::X86_64
    } else if cfg!(target_arch = "arm") {
        HostArchitecture::Arm
    } else if cfg!(target_arch = "aarch64") {
        HostArchitecture::Aarch64
    } else if cfg!(target_arch = "riscv64") {
        HostArchitecture::RiscV64
    } else if cfg!(target_arch = "wasm32") {
        HostArchitecture::Wasm32
    } else {
        HostArchitecture::Other(std::env::consts::ARCH.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_valid_environment() {
        let environment = AnalysisEnvironment::detect();

        assert!(environment.validate().is_ok());
        assert!(!environment.runtime_name.is_empty());
        assert!(!environment.runtime_version.is_empty());
    }

    #[test]
    fn manages_environment_tags() {
        let mut environment = AnalysisEnvironment::detect();

        assert!(environment.add_tag("ci").unwrap());
        assert!(!environment.add_tag("ci").unwrap());
        assert!(environment.environment_tags.contains("ci"));
        assert!(environment.remove_tag("ci"));
        assert!(!environment.remove_tag("ci"));
    }

    #[test]
    fn rejects_empty_tags() {
        let mut environment = AnalysisEnvironment::detect();

        assert_eq!(
            environment.add_tag("  "),
            Err(EnvironmentError::EmptyTag)
        );
    }

    #[test]
    fn rejects_zero_parallelism() {
        let mut environment = AnalysisEnvironment::detect();
        environment.available_parallelism = Some(0);

        assert_eq!(
            environment.validate(),
            Err(EnvironmentError::ZeroParallelism)
        );
    }

    #[test]
    fn detects_runtime_metadata() {
        let environment = AnalysisEnvironment::detect();

        assert_eq!(environment.runtime_name, "uncompile-core");
        assert_eq!(environment.runtime_version, env!("CARGO_PKG_VERSION"));
    }
}
