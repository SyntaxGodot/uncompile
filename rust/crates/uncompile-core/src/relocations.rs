//! Format-independent binary relocation representation.

use serde::{Deserialize, Serialize};

/// Architecture-independent relocation classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationKind {
    Absolute,
    Relative,
    PcRelative,
    PltRelative,
    GotRelative,
    GotEntry,
    Copy,
    JumpSlot,
    Tls,
    ImageRelative,
    Branch,
    Unknown,
}

/// Relocation field width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationWidth {
    Bits8,
    Bits16,
    Bits32,
    Bits64,
    Variable,
    Unknown,
}

impl RelocationWidth {
    /// Returns the width in bits when fixed.
    pub fn bits(self) -> Option<u8> {
        match self {
            Self::Bits8 => Some(8),
            Self::Bits16 => Some(16),
            Self::Bits32 => Some(32),
            Self::Bits64 => Some(64),
            Self::Variable | Self::Unknown => None,
        }
    }

    /// Returns the width in bytes when fixed.
    pub fn bytes(self) -> Option<u8> {
        self.bits().map(|bits| bits / 8)
    }
}

/// Address domain containing a relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelocationAddressKind {
    FileOffset,
    VirtualAddress,
}

/// A reference to a symbol used by a relocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationSymbol {
    /// Original symbol table index.
    pub index: u32,

    /// Optional resolved symbol name.
    pub name: Option<String>,
}

/// Generic relocation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relocation {
    /// Original relocation table index.
    pub index: u32,

    /// Address domain.
    pub address_kind: RelocationAddressKind,

    /// Location being relocated.
    pub address: u64,

    /// Relocation classification.
    pub kind: RelocationKind,

    /// Relocation field width.
    pub width: RelocationWidth,

    /// Optional architecture-specific relocation type.
    pub raw_type: Option<u32>,

    /// Optional symbol reference.
    pub symbol: Option<RelocationSymbol>,

    /// Explicit or implicit relocation addend.
    pub addend: Option<i64>,

    /// Whether the relocation requires runtime processing.
    pub dynamic: bool,
}

impl Relocation {
    /// Returns the end address for a fixed-width relocation.
    ///
    /// Returns None for unknown or variable widths and on overflow.
    pub fn end_address(&self) -> Option<u64> {
        let bytes = u64::from(self.width.bytes()?);
        self.address.checked_add(bytes)
    }

    /// Returns true if this relocation references a symbol.
    pub fn has_symbol(&self) -> bool {
        self.symbol.is_some()
    }

    /// Returns true if this relocation has an explicit addend.
    pub fn has_explicit_addend(&self) -> bool {
        self.addend.is_some()
    }

    /// Returns true if this relocation is PC-relative.
    pub fn is_pc_relative(&self) -> bool {
        matches!(
            self.kind,
            RelocationKind::Relative
                | RelocationKind::PcRelative
                | RelocationKind::PltRelative
                | RelocationKind::GotRelative
                | RelocationKind::Branch
        )
    }
}

/// Collection of relocation entries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelocationTable {
    entries: Vec<Relocation>,
}

impl RelocationTable {
    /// Creates an empty relocation table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a relocation.
    pub fn insert(&mut self, relocation: Relocation) {
        self.entries.push(relocation);
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all entries.
    pub fn entries(&self) -> &[Relocation] {
        &self.entries
    }

    /// Finds relocations at an exact address.
    pub fn at_address(&self, address: u64) -> Vec<&Relocation> {
        self.entries
            .iter()
            .filter(|entry| entry.address == address)
            .collect()
    }

    /// Returns relocations that reference the given symbol index.
    pub fn referencing_symbol(&self, symbol_index: u32) -> Vec<&Relocation> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.symbol.as_ref().is_some_and(
                    |symbol| symbol.index == symbol_index
                )
            })
            .collect()
    }

    /// Returns dynamic relocations.
    pub fn dynamic_entries(&self) -> Vec<&Relocation> {
        self.entries
            .iter()
            .filter(|entry| entry.dynamic)
            .collect()
    }

    /// Returns PC-relative relocations.
    pub fn pc_relative_entries(&self) -> Vec<&Relocation> {
        self.entries
            .iter()
            .filter(|entry| entry.is_pc_relative())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relocation(address: u64, index: u32) -> Relocation {
        Relocation {
            index,
            address_kind: RelocationAddressKind::VirtualAddress,
            address,
            kind: RelocationKind::PcRelative,
            width: RelocationWidth::Bits32,
            raw_type: Some(2),
            symbol: Some(RelocationSymbol {
                index: 7,
                name: Some("target_function".to_owned()),
            }),
            addend: Some(-4),
            dynamic: true,
        }
    }

    #[test]
    fn computes_relocation_end_address() {
        let entry = relocation(0x1000, 0);

        assert_eq!(entry.end_address(), Some(0x1004));
    }

    #[test]
    fn detects_address_overflow() {
        let entry = relocation(u64::MAX - 1, 0);

        assert_eq!(entry.end_address(), None);
    }

    #[test]
    fn unknown_width_has_no_end_address() {
        let mut entry = relocation(0x1000, 0);
        entry.width = RelocationWidth::Unknown;

        assert_eq!(entry.end_address(), None);
    }

    #[test]
    fn detects_symbol_reference() {
        let entry = relocation(0x1000, 0);

        assert!(entry.has_symbol());
        assert!(entry.has_explicit_addend());
    }

    #[test]
    fn detects_pc_relative_relocation() {
        let entry = relocation(0x1000, 0);

        assert!(entry.is_pc_relative());
    }

    #[test]
    fn indexes_relocations_by_address() {
        let mut table = RelocationTable::new();

        table.insert(relocation(0x1000, 0));
        table.insert(relocation(0x2000, 1));
        table.insert(relocation(0x1000, 2));

        assert_eq!(table.at_address(0x1000).len(), 2);
    }

    #[test]
    fn finds_relocations_by_symbol_index() {
        let mut table = RelocationTable::new();
        table.insert(relocation(0x1000, 0));

        assert_eq!(table.referencing_symbol(7).len(), 1);
        assert_eq!(table.referencing_symbol(99).len(), 0);
    }

    #[test]
    fn filters_dynamic_relocations() {
        let mut table = RelocationTable::new();

        table.insert(relocation(0x1000, 0));

        let mut static_entry = relocation(0x2000, 1);
        static_entry.dynamic = false;
        table.insert(static_entry);

        assert_eq!(table.dynamic_entries().len(), 1);
    }

    #[test]
    fn reports_relocation_width() {
        assert_eq!(RelocationWidth::Bits32.bits(), Some(32));
        assert_eq!(RelocationWidth::Bits64.bytes(), Some(8));
        assert_eq!(RelocationWidth::Variable.bytes(), None);
    }

    #[test]
    fn empty_table_is_valid() {
        let table = RelocationTable::new();

        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }
}
