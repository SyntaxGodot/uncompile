//! CPU architecture and instruction-set metadata.

use serde::{Deserialize, Serialize};

/// CPU architecture family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureFamily {
    X86,
    Arm,
    Mips,
    PowerPc,
    RiscV,
    Wasm,
    Sparc,
    S390,
    Unknown,
}

/// Concrete CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Thumb,
    Aarch64,
    Mips,
    Mips64,
    PowerPc,
    PowerPc64,
    RiscV32,
    RiscV64,
    Wasm32,
    Wasm64,
    Sparc,
    Sparc64,
    S390x,
    Unknown,
}

/// CPU instruction-set mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionSet {
    X86,
    X86_64,
    Arm,
    Thumb,
    Aarch64,
    Mips,
    Mips64,
    PowerPc,
    PowerPc64,
    RiscV,
    Wasm,
    Sparc,
    S390,
    Unknown,
}

/// CPU endianness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureEndianness {
    Little,
    Big,
    BiEndian,
    Unknown,
}

/// Pointer width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerWidth {
    Bits16,
    Bits32,
    Bits64,
    Unknown,
}

impl PointerWidth {
    /// Returns the width in bits.
    pub fn bits(self) -> Option<u8> {
        match self {
            Self::Bits16 => Some(16),
            Self::Bits32 => Some(32),
            Self::Bits64 => Some(64),
            Self::Unknown => None,
        }
    }

    /// Returns the width in bytes.
    pub fn bytes(self) -> Option<u8> {
        self.bits().map(|bits| bits / 8)
    }

    /// Returns the maximum unsigned pointer value.
    pub fn max_value(self) -> Option<u64> {
        match self {
            Self::Bits16 => Some(u16::MAX as u64),
            Self::Bits32 => Some(u32::MAX as u64),
            Self::Bits64 => Some(u64::MAX),
            Self::Unknown => None,
        }
    }

    /// Tests whether a value fits in the pointer width.
    pub fn contains(self, value: u64) -> bool {
        self.max_value()
            .is_some_and(|maximum| value <= maximum)
    }
}

/// Describes an architecture independently of the binary format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureInfo {
    /// Concrete architecture.
    pub architecture: Architecture,

    /// Architecture family.
    pub family: ArchitectureFamily,

    /// Instruction set.
    pub instruction_set: InstructionSet,

    /// Pointer width.
    pub pointer_width: PointerWidth,

    /// Native byte order.
    pub endianness: ArchitectureEndianness,

    /// Optional architecture-specific machine identifier.
    pub machine_id: Option<u32>,

    /// Whether the architecture supports compressed instructions.
    pub compressed_instructions: bool,

    /// Optional architecture description.
    pub description: Option<String>,
}

impl ArchitectureInfo {
    /// Creates architecture metadata.
    pub fn new(
        architecture: Architecture,
        family: ArchitectureFamily,
        instruction_set: InstructionSet,
        pointer_width: PointerWidth,
        endianness: ArchitectureEndianness,
    ) -> Self {
        Self {
            architecture,
            family,
            instruction_set,
            pointer_width,
            endianness,
            machine_id: None,
            compressed_instructions: false,
            description: None,
        }
    }

    /// Returns true when the architecture has a known pointer width.
    pub fn has_known_pointer_width(&self) -> bool {
        self.pointer_width != PointerWidth::Unknown
    }

    /// Returns true when the byte order is known.
    pub fn has_known_endianness(&self) -> bool {
        matches!(
            self.endianness,
            ArchitectureEndianness::Little
                | ArchitectureEndianness::Big
        )
    }

    /// Returns true when the architecture is 64-bit.
    pub fn is_64_bit(&self) -> bool {
        self.pointer_width == PointerWidth::Bits64
    }

    /// Returns true when the architecture is 32-bit.
    pub fn is_32_bit(&self) -> bool {
        self.pointer_width == PointerWidth::Bits32
    }

    /// Returns true when the architecture uses the ARM family.
    pub fn is_arm_family(&self) -> bool {
        self.family == ArchitectureFamily::Arm
    }

    /// Returns true when compressed instruction support is enabled.
    pub fn supports_compressed_instructions(&self) -> bool {
        self.compressed_instructions
    }
}

impl Architecture {
    /// Returns the architecture family.
    pub fn family(self) -> ArchitectureFamily {
        match self {
            Self::X86 | Self::X86_64 => ArchitectureFamily::X86,
            Self::Arm | Self::Thumb | Self::Aarch64 => ArchitectureFamily::Arm,
            Self::Mips | Self::Mips64 => ArchitectureFamily::Mips,
            Self::PowerPc | Self::PowerPc64 => ArchitectureFamily::PowerPc,
            Self::RiscV32 | Self::RiscV64 => ArchitectureFamily::RiscV,
            Self::Wasm32 | Self::Wasm64 => ArchitectureFamily::Wasm,
            Self::Sparc | Self::Sparc64 => ArchitectureFamily::Sparc,
            Self::S390x => ArchitectureFamily::S390,
            Self::Unknown => ArchitectureFamily::Unknown,
        }
    }

    /// Returns the default pointer width.
    pub fn pointer_width(self) -> PointerWidth {
        match self {
            Self::X86 | Self::Arm | Self::Thumb
            | Self::Mips | Self::PowerPc
            | Self::RiscV32 | Self::Wasm32
            | Self::Sparc => PointerWidth::Bits32,

            Self::X86_64 | Self::Aarch64
            | Self::Mips64 | Self::PowerPc64
            | Self::RiscV64 | Self::Wasm64
            | Self::Sparc64 | Self::S390x => PointerWidth::Bits64,

            Self::Unknown => PointerWidth::Unknown,
        }
    }

    /// Returns the canonical instruction set.
    pub fn instruction_set(self) -> InstructionSet {
        match self {
            Self::X86 => InstructionSet::X86,
            Self::X86_64 => InstructionSet::X86_64,
            Self::Arm => InstructionSet::Arm,
            Self::Thumb => InstructionSet::Thumb,
            Self::Aarch64 => InstructionSet::Aarch64,
            Self::Mips => InstructionSet::Mips,
            Self::Mips64 => InstructionSet::Mips64,
            Self::PowerPc => InstructionSet::PowerPc,
            Self::PowerPc64 => InstructionSet::PowerPc64,
            Self::RiscV32 | Self::RiscV64 => InstructionSet::RiscV,
            Self::Wasm32 | Self::Wasm64 => InstructionSet::Wasm,
            Self::Sparc | Self::Sparc64 => InstructionSet::Sparc,
            Self::S390x => InstructionSet::S390,
            Self::Unknown => InstructionSet::Unknown,
        }
    }
}

/// Returns default metadata for a concrete architecture.
pub fn default_architecture_info(
    architecture: Architecture,
) -> ArchitectureInfo {
    let endianness = match architecture {
        Architecture::Mips
        | Architecture::Mips64
        | Architecture::PowerPc
        | Architecture::PowerPc64
        | Architecture::Sparc
        | Architecture::Sparc64 => ArchitectureEndianness::BiEndian,

        Architecture::Unknown => ArchitectureEndianness::Unknown,

        _ => ArchitectureEndianness::Little,
    };

    let mut info = ArchitectureInfo::new(
        architecture,
        architecture.family(),
        architecture.instruction_set(),
        architecture.pointer_width(),
        endianness,
    );

    info.compressed_instructions = matches!(
        architecture,
        Architecture::Thumb | Architecture::RiscV32 | Architecture::RiscV64
    );

    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_architecture_family() {
        assert_eq!(
            Architecture::X86_64.family(),
            ArchitectureFamily::X86
        );

        assert_eq!(
            Architecture::Aarch64.family(),
            ArchitectureFamily::Arm
        );
    }

    #[test]
    fn detects_pointer_width() {
        assert_eq!(
            Architecture::X86.pointer_width(),
            PointerWidth::Bits32
        );

        assert_eq!(
            Architecture::X86_64.pointer_width(),
            PointerWidth::Bits64
        );
    }

    #[test]
    fn calculates_pointer_width_bytes() {
        assert_eq!(PointerWidth::Bits32.bytes(), Some(4));
        assert_eq!(PointerWidth::Bits64.bytes(), Some(8));
    }

    #[test]
    fn validates_pointer_values() {
        assert!(PointerWidth::Bits32.contains(u32::MAX as u64));
        assert!(!PointerWidth::Bits32.contains(u32::MAX as u64 + 1));
        assert!(PointerWidth::Bits64.contains(u64::MAX));
    }

    #[test]
    fn identifies_instruction_set() {
        assert_eq!(
            Architecture::Aarch64.instruction_set(),
            InstructionSet::Aarch64
        );

        assert_eq!(
            Architecture::RiscV64.instruction_set(),
            InstructionSet::RiscV
        );
    }

    #[test]
    fn creates_default_architecture_metadata() {
        let info = default_architecture_info(Architecture::X86_64);

        assert!(info.is_64_bit());
        assert!(info.has_known_pointer_width());
        assert_eq!(info.endianness, ArchitectureEndianness::Little);
    }

    #[test]
    fn identifies_arm_architectures() {
        let info = default_architecture_info(Architecture::Aarch64);

        assert!(info.is_arm_family());
    }

    #[test]
    fn identifies_compressed_instruction_support() {
        let thumb = default_architecture_info(Architecture::Thumb);
        let x86 = default_architecture_info(Architecture::X86);

        assert!(thumb.supports_compressed_instructions());
        assert!(!x86.supports_compressed_instructions());
    }

    #[test]
    fn handles_unknown_architecture() {
        let info = default_architecture_info(Architecture::Unknown);

        assert!(!info.has_known_pointer_width());
        assert!(!info.has_known_endianness());
    }
}
