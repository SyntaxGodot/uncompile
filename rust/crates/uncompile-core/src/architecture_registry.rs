//! CPU architecture registry and machine identifier lookup.

use crate::architecture::{
    Architecture,
    ArchitectureInfo,
    default_architecture_info,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Binary format associated with a machine identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineFormat {
    Pe,
    Elf,
    MachO,
    Wasm,
    Unknown,
}

/// Machine identifier mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineMapping {
    pub format: MachineFormat,
    pub machine_id: u32,
    pub architecture: Architecture,
    pub description: String,
}

/// Architecture registry.
#[derive(Debug, Clone)]
pub struct ArchitectureRegistry {
    architectures: HashMap<Architecture, ArchitectureInfo>,
    machines: HashMap<(MachineFormat, u32), MachineMapping>,
}

impl Default for ArchitectureRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchitectureRegistry {
    /// Creates a registry containing standard architecture definitions.
    pub fn new() -> Self {
        let mut registry = Self {
            architectures: HashMap::new(),
            machines: HashMap::new(),
        };

        registry.register_standard_architectures();
        registry.register_standard_machines();

        registry
    }

    /// Registers built-in architecture metadata.
    fn register_standard_architectures(&mut self) {
        let architectures = [
            Architecture::X86,
            Architecture::X86_64,
            Architecture::Arm,
            Architecture::Thumb,
            Architecture::Aarch64,
            Architecture::Mips,
            Architecture::Mips64,
            Architecture::PowerPc,
            Architecture::PowerPc64,
            Architecture::RiscV32,
            Architecture::RiscV64,
            Architecture::Wasm32,
            Architecture::Wasm64,
            Architecture::Sparc,
            Architecture::Sparc64,
            Architecture::S390x,
        ];

        for architecture in architectures {
            self.register_architecture(
                default_architecture_info(architecture)
            );
        }
    }

    /// Registers common PE, ELF and Mach-O machine identifiers.
    fn register_standard_machines(&mut self) {
        let mappings = [
            (MachineFormat::Pe, 0x014c, Architecture::X86, "PE x86"),
            (MachineFormat::Pe, 0x8664, Architecture::X86_64, "PE x86-64"),
            (MachineFormat::Pe, 0x01c0, Architecture::Arm, "PE ARM"),
            (MachineFormat::Pe, 0xaa64, Architecture::Aarch64, "PE ARM64"),
            (MachineFormat::Pe, 0x01c4, Architecture::Arm, "PE ARMv7"),

            (MachineFormat::Elf, 3, Architecture::X86, "ELF x86"),
            (MachineFormat::Elf, 62, Architecture::X86_64, "ELF x86-64"),
            (MachineFormat::Elf, 40, Architecture::Arm, "ELF ARM"),
            (MachineFormat::Elf, 183, Architecture::Aarch64, "ELF AArch64"),
            (MachineFormat::Elf, 8, Architecture::Mips, "ELF MIPS"),
            (MachineFormat::Elf, 20, Architecture::PowerPc, "ELF PowerPC"),
            (MachineFormat::Elf, 21, Architecture::PowerPc64, "ELF PowerPC64"),
            (MachineFormat::Elf, 243, Architecture::RiscV64, "ELF RISC-V"),
            (MachineFormat::Elf, 2, Architecture::Sparc, "ELF SPARC"),
            (MachineFormat::Elf, 43, Architecture::Sparc64, "ELF SPARC64"),
            (MachineFormat::Elf, 22, Architecture::S390x, "ELF S390"),

            (MachineFormat::MachO, 7, Architecture::X86, "Mach-O x86"),
            (MachineFormat::MachO, 0x01000007, Architecture::X86_64, "Mach-O x86-64"),
            (MachineFormat::MachO, 12, Architecture::Arm, "Mach-O ARM"),
            (MachineFormat::MachO, 0x0100000c, Architecture::Aarch64, "Mach-O ARM64"),
        ];

        for (format, machine_id, architecture, description) in mappings {
            self.register_machine(
                format,
                machine_id,
                architecture,
                description,
            );
        }
    }

    /// Registers or replaces architecture metadata.
    pub fn register_architecture(&mut self, info: ArchitectureInfo) {
        self.architectures.insert(info.architecture, info);
    }

    /// Registers a machine identifier.
    pub fn register_machine(
        &mut self,
        format: MachineFormat,
        machine_id: u32,
        architecture: Architecture,
        description: impl Into<String>,
    ) {
        let mapping = MachineMapping {
            format,
            machine_id,
            architecture,
            description: description.into(),
        };

        self.machines.insert((format, machine_id), mapping);
    }

    /// Retrieves architecture metadata.
    pub fn get(&self, architecture: Architecture) -> Option<&ArchitectureInfo> {
        self.architectures.get(&architecture)
    }

    /// Resolves a machine identifier.
    pub fn resolve_machine(
        &self,
        format: MachineFormat,
        machine_id: u32,
    ) -> Option<&MachineMapping> {
        self.machines.get(&(format, machine_id))
    }

    /// Resolves architecture directly from a machine identifier.
    pub fn resolve_architecture(
        &self,
        format: MachineFormat,
        machine_id: u32,
    ) -> Option<Architecture> {
        self.resolve_machine(format, machine_id)
            .map(|mapping| mapping.architecture)
    }

    /// Returns the number of registered architectures.
    pub fn architecture_count(&self) -> usize {
        self.architectures.len()
    }

    /// Returns the number of registered machine identifiers.
    pub fn machine_count(&self) -> usize {
        self.machines.len()
    }

    /// Returns all architecture metadata.
    pub fn architectures(&self) -> impl Iterator<Item = &ArchitectureInfo> {
        self.architectures.values()
    }

    /// Checks whether an architecture is registered.
    pub fn contains(&self, architecture: Architecture) -> bool {
        self.architectures.contains_key(&architecture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_standard_registry() {
        let registry = ArchitectureRegistry::new();

        assert!(registry.architecture_count() >= 16);
        assert!(registry.machine_count() >= 15);
    }

    #[test]
    fn resolves_pe_x86_64() {
        let registry = ArchitectureRegistry::new();

        assert_eq!(
            registry.resolve_architecture(MachineFormat::Pe, 0x8664),
            Some(Architecture::X86_64)
        );
    }

    #[test]
    fn resolves_elf_aarch64() {
        let registry = ArchitectureRegistry::new();

        assert_eq!(
            registry.resolve_architecture(MachineFormat::Elf, 183),
            Some(Architecture::Aarch64)
        );
    }

    #[test]
    fn resolves_macho_arm64() {
        let registry = ArchitectureRegistry::new();

        assert_eq!(
            registry.resolve_architecture(
                MachineFormat::MachO,
                0x0100000c
            ),
            Some(Architecture::Aarch64)
        );
    }

    #[test]
    fn format_is_part_of_machine_identity() {
        let registry = ArchitectureRegistry::new();

        assert_eq!(
            registry.resolve_architecture(MachineFormat::Pe, 3),
            None
        );

        assert_eq!(
            registry.resolve_architecture(MachineFormat::Elf, 3),
            Some(Architecture::X86)
        );
    }

    #[test]
    fn retrieves_architecture_metadata() {
        let registry = ArchitectureRegistry::new();

        let info = registry.get(Architecture::X86_64).unwrap();

        assert!(info.is_64_bit());
    }

    #[test]
    fn supports_custom_registration() {
        let mut registry = ArchitectureRegistry::new();

        registry.register_machine(
            MachineFormat::Unknown,
            999,
            Architecture::RiscV64,
            "Custom RISC-V target",
        );

        assert_eq!(
            registry.resolve_architecture(
                MachineFormat::Unknown,
                999
            ),
            Some(Architecture::RiscV64)
        );
    }

    #[test]
    fn supports_replacing_architecture_metadata() {
        let mut registry = ArchitectureRegistry::new();

        let mut info = default_architecture_info(Architecture::X86_64);
        info.description = Some("Custom x86-64 profile".to_owned());

        registry.register_architecture(info);

        assert_eq!(
            registry.get(Architecture::X86_64)
                .unwrap()
                .description
                .as_deref(),
            Some("Custom x86-64 profile")
        );
    }

    #[test]
    fn unknown_machine_returns_none() {
        let registry = ArchitectureRegistry::new();

        assert_eq!(
            registry.resolve_machine(MachineFormat::Elf, 99999),
            None
        );
    }
}
