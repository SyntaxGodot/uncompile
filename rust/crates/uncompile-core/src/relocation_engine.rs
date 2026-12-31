//! Relocation application and address adjustment engine.

use crate::address::{VirtualAddress};
use crate::relocations::{
    Relocation,
    RelocationKind,
    RelocationTable,
    RelocationWidth,
};
use serde::{Deserialize, Serialize};

/// Relocation calculation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationMode {
    /// Apply the difference between actual and preferred image bases.
    Rebase,

    /// Calculate a relocation without modifying the original value.
    ResolveOnly,
}

/// Result of applying one relocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationResult {
    pub address: VirtualAddress,
    pub original_value: u64,
    pub relocated_value: u64,
    pub adjustment: i128,
    pub width: RelocationWidth,
}

/// Relocation processing errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelocationEngineError {
    #[error("unsupported relocation type: {0:?}")]
    UnsupportedRelocation(RelocationKind),

    #[error("relocation value exceeds its supported width")]
    ValueOutOfRange,

    #[error("relocation arithmetic overflow")]
    ArithmeticOverflow,

    #[error("relocation target is missing")]
    MissingTarget,

    #[error("relocation target is outside the supplied image")]
    TargetOutOfBounds,

    #[error("invalid relocation width")]
    InvalidWidth,
}

/// Configuration for relocation processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationConfig {
    pub preferred_base: u64,
    pub actual_base: u64,
    pub mode: RelocationMode,
}

impl RelocationConfig {
    pub fn rebase(preferred_base: u64, actual_base: u64) -> Self {
        Self {
            preferred_base,
            actual_base,
            mode: RelocationMode::Rebase,
        }
    }

    pub fn resolve_only(base: u64) -> Self {
        Self {
            preferred_base: base,
            actual_base: base,
            mode: RelocationMode::ResolveOnly,
        }
    }

    pub fn adjustment(&self) -> i128 {
        self.actual_base as i128 - self.preferred_base as i128
    }
}

/// Relocation engine.
#[derive(Debug, Clone)]
pub struct RelocationEngine {
    config: RelocationConfig,
}

impl RelocationEngine {
    pub fn new(config: RelocationConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> RelocationConfig {
        self.config
    }

    /// Calculates a relocated value without modifying input data.
    pub fn apply_value(
        &self,
        relocation: &Relocation,
        original_value: u64,
    ) -> Result<RelocationResult, RelocationEngineError> {
        let width_bits = match relocation.width {
            RelocationWidth::Bits8 => 8,
            RelocationWidth::Bits16 => 16,
            RelocationWidth::Bits32 => 32,
            RelocationWidth::Bits64 => 64,
        };

        let maximum = if width_bits == 64 {
            u64::MAX
        } else {
            (1u64 << width_bits) - 1
        };

        if original_value > maximum {
            return Err(RelocationEngineError::ValueOutOfRange);
        }

        let adjustment = match self.config.mode {
            RelocationMode::ResolveOnly => 0,
            RelocationMode::Rebase => self.config.adjustment(),
        };

        let relocated_value = match relocation.kind {
            RelocationKind::Absolute => original_value,

            RelocationKind::Relative => {
                let result = original_value as i128 + adjustment;

                if result < 0 || result > maximum as i128 {
                    return Err(RelocationEngineError::ValueOutOfRange);
                }

                result as u64
            }

            RelocationKind::High => {
                let adjusted = original_value as i128 + adjustment;

                if adjusted < 0 {
                    return Err(RelocationEngineError::ValueOutOfRange);
                }

                ((adjusted as u64) >> 16) & 0xffff
            }

            RelocationKind::Low => {
                let adjusted = original_value as i128 + adjustment;

                if adjusted < 0 {
                    return Err(RelocationEngineError::ValueOutOfRange);
                }

                (adjusted as u64) & 0xffff
            }

            RelocationKind::HighLow => {
                let result = original_value as i128 + adjustment;

                if result < 0 || result > u32::MAX as i128 {
                    return Err(RelocationEngineError::ValueOutOfRange);
                }

                result as u64
            }

            RelocationKind::HighAdj => {
                let result = original_value as i128 + adjustment + 0x8000;

                if result < 0 {
                    return Err(RelocationEngineError::ValueOutOfRange);
                }

                ((result as u64) >> 16) & 0xffff
            }

            RelocationKind::Unknown => {
                return Err(
                    RelocationEngineError::UnsupportedRelocation(
                        relocation.kind
                    )
                );
            }
        };

        if relocated_value > maximum {
            return Err(RelocationEngineError::ValueOutOfRange);
        }

        Ok(RelocationResult {
            address: relocation.address,
            original_value,
            relocated_value,
            adjustment,
            width: relocation.width,
        })
    }

    /// Processes all relocations using caller-supplied original values.
    pub fn apply_table<F>(
        &self,
        table: &RelocationTable,
        mut read_value: F,
    ) -> Vec<Result<RelocationResult, RelocationEngineError>>
    where
        F: FnMut(VirtualAddress, RelocationWidth) -> Option<u64>,
    {
        table
            .relocations()
            .iter()
            .map(|relocation| {
                let original = read_value(
                    relocation.address,
                    relocation.width,
                )
                .ok_or(RelocationEngineError::MissingTarget)?;

                self.apply_value(relocation, original)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relocation(
        address: u64,
        kind: RelocationKind,
        width: RelocationWidth,
    ) -> Relocation {
        Relocation {
            address: VirtualAddress(address),
            kind,
            width,
            addend: None,
            symbol: None,
        }
    }

    #[test]
    fn calculates_rebase_adjustment() {
        let config = RelocationConfig::rebase(0x400000, 0x500000);

        assert_eq!(config.adjustment(), 0x100000);
    }

    #[test]
    fn applies_absolute_relocation() {
        let engine = RelocationEngine::new(
            RelocationConfig::rebase(0x400000, 0x500000)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Absolute,
                RelocationWidth::Bits64,
            ),
            0x1234,
        ).unwrap();

        assert_eq!(result.relocated_value, 0x1234);
    }

    #[test]
    fn applies_relative_relocation_adjustment() {
        let engine = RelocationEngine::new(
            RelocationConfig::rebase(0x400000, 0x500000)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Relative,
                RelocationWidth::Bits32,
            ),
            0x2000,
        ).unwrap();

        assert_eq!(result.relocated_value, 0x102000);
    }

    #[test]
    fn resolve_only_preserves_values() {
        let engine = RelocationEngine::new(
            RelocationConfig::resolve_only(0x400000)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Relative,
                RelocationWidth::Bits32,
            ),
            0x2000,
        ).unwrap();

        assert_eq!(result.relocated_value, 0x2000);
    }

    #[test]
    fn rejects_value_outside_width() {
        let engine = RelocationEngine::new(
            RelocationConfig::resolve_only(0)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Absolute,
                RelocationWidth::Bits8,
            ),
            0x1000,
        );

        assert_eq!(result, Err(RelocationEngineError::ValueOutOfRange));
    }

    #[test]
    fn applies_high_relocation() {
        let engine = RelocationEngine::new(
            RelocationConfig::rebase(0x400000, 0x410000)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::High,
                RelocationWidth::Bits16,
            ),
            0x1234,
        ).unwrap();

        assert_eq!(result.relocated_value, 0x13);
    }

    #[test]
    fn applies_low_relocation() {
        let engine = RelocationEngine::new(
            RelocationConfig::rebase(0x400000, 0x400001)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Low,
                RelocationWidth::Bits16,
            ),
            0xffff,
        ).unwrap();

        assert_eq!(result.relocated_value, 0);
    }

    #[test]
    fn rejects_unknown_relocation() {
        let engine = RelocationEngine::new(
            RelocationConfig::resolve_only(0)
        );

        let result = engine.apply_value(
            &relocation(
                0x1000,
                RelocationKind::Unknown,
                RelocationWidth::Bits32,
            ),
            0,
        );

        assert!(matches!(
            result,
            Err(RelocationEngineError::UnsupportedRelocation(_))
        ));
    }

    #[test]
    fn processes_relocation_table() {
        let engine = RelocationEngine::new(
            RelocationConfig::rebase(0x1000, 0x2000)
        );

        let mut table = RelocationTable::new();

        table.add(relocation(
            0x1100,
            RelocationKind::Relative,
            RelocationWidth::Bits32,
        ));

        let results = engine.apply_table(&table, |address, _| {
            if address.0 == 0x1100 {
                Some(0x3000)
            } else {
                None
            }
        });

        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].as_ref().unwrap().relocated_value,
            0x4000
        );
    }

    #[test]
    fn reports_missing_relocation_target() {
        let engine = RelocationEngine::new(
            RelocationConfig::resolve_only(0)
        );

        let mut table = RelocationTable::new();

        table.add(relocation(
            0x1100,
            RelocationKind::Relative,
            RelocationWidth::Bits32,
        ));

        let results = engine.apply_table(&table, |_, _| None);

        assert_eq!(
            results[0],
            Err(RelocationEngineError::MissingTarget)
        );
    }
}
