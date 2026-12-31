//! Generic binary export representation and lookup.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Classification of an exported symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    Function,
    Object,
    Data,
    Forwarder,
    Unknown,
}

/// Export address interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportAddressKind {
    FileOffset,
    VirtualAddress,
    Forwarded,
    Unknown,
}

/// A forwarded export target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportForwarder {
    /// Target library or module.
    pub library: String,

    /// Target symbol name, if present.
    pub symbol: Option<String>,

    /// Target ordinal, if present.
    pub ordinal: Option<u32>,
}

impl ExportForwarder {
    /// Creates a forwarder to a named symbol.
    pub fn by_name(
        library: impl Into<String>,
        symbol: impl Into<String>,
    ) -> Self {
        Self {
            library: library.into(),
            symbol: Some(symbol.into()),
            ordinal: None,
        }
    }

    /// Creates a forwarder to an ordinal.
    pub fn by_ordinal(
        library: impl Into<String>,
        ordinal: u32,
    ) -> Self {
        Self {
            library: library.into(),
            symbol: None,
            ordinal: Some(ordinal),
        }
    }
}

/// Exported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSymbol {
    /// Optional export name.
    pub name: Option<String>,

    /// Export ordinal.
    pub ordinal: u32,

    /// Export classification.
    pub kind: ExportKind,

    /// Address interpretation.
    pub address_kind: ExportAddressKind,

    /// Export address or file offset.
    pub address: Option<u64>,

    /// Optional forwarded target.
    pub forwarder: Option<ExportForwarder>,

    /// Original export table index.
    pub index: u32,
}

impl ExportedSymbol {
    /// Creates an ordinary named export.
    pub fn named(
        name: impl Into<String>,
        ordinal: u32,
        address: u64,
        index: u32,
    ) -> Self {
        Self {
            name: Some(name.into()),
            ordinal,
            kind: ExportKind::Unknown,
            address_kind: ExportAddressKind::VirtualAddress,
            address: Some(address),
            forwarder: None,
            index,
        }
    }

    /// Creates an ordinal-only export.
    pub fn ordinal_only(
        ordinal: u32,
        address: u64,
        index: u32,
    ) -> Self {
        Self {
            name: None,
            ordinal,
            kind: ExportKind::Unknown,
            address_kind: ExportAddressKind::VirtualAddress,
            address: Some(address),
            forwarder: None,
            index,
        }
    }

    /// Creates a forwarded export.
    pub fn forwarded(
        name: Option<String>,
        ordinal: u32,
        forwarder: ExportForwarder,
        index: u32,
    ) -> Self {
        Self {
            name,
            ordinal,
            kind: ExportKind::Forwarder,
            address_kind: ExportAddressKind::Forwarded,
            address: None,
            forwarder: Some(forwarder),
            index,
        }
    }

    /// Returns true when the export has a non-empty name.
    pub fn is_named(&self) -> bool {
        self.name.as_ref().is_some_and(|name| !name.is_empty())
    }

    /// Returns true when this export is forwarded.
    pub fn is_forwarded(&self) -> bool {
        self.forwarder.is_some()
            && self.address_kind == ExportAddressKind::Forwarded
    }

    /// Returns true when this export has a concrete address.
    pub fn has_address(&self) -> bool {
        self.address.is_some()
            && self.address_kind != ExportAddressKind::Forwarded
    }
}

/// Collection of exported symbols.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportTable {
    entries: Vec<ExportedSymbol>,
}

impl ExportTable {
    /// Creates an empty export table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an export.
    pub fn insert(&mut self, export: ExportedSymbol) {
        self.entries.push(export);
    }

    /// Returns all exports.
    pub fn entries(&self) -> &[ExportedSymbol] {
        &self.entries
    }

    /// Returns the number of exports.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when no exports exist.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Finds the first export by exact name.
    pub fn find_by_name(&self, name: &str) -> Option<&ExportedSymbol> {
        self.entries
            .iter()
            .find(|entry| entry.name.as_deref() == Some(name))
    }

    /// Finds all exports with an exact name.
    pub fn find_all_by_name(&self, name: &str) -> Vec<&ExportedSymbol> {
        self.entries
            .iter()
            .filter(|entry| entry.name.as_deref() == Some(name))
            .collect()
    }

    /// Finds exports by ordinal.
    pub fn find_by_ordinal(&self, ordinal: u32) -> Vec<&ExportedSymbol> {
        self.entries
            .iter()
            .filter(|entry| entry.ordinal == ordinal)
            .collect()
    }

    /// Finds exports at an exact address.
    pub fn find_by_address(&self, address: u64) -> Vec<&ExportedSymbol> {
        self.entries
            .iter()
            .filter(|entry| entry.address == Some(address))
            .collect()
    }

    /// Returns all forwarded exports.
    pub fn forwarded(&self) -> Vec<&ExportedSymbol> {
        self.entries
            .iter()
            .filter(|entry| entry.is_forwarded())
            .collect()
    }

    /// Returns exports with concrete addresses.
    pub fn addressable(&self) -> Vec<&ExportedSymbol> {
        self.entries
            .iter()
            .filter(|entry| entry.has_address())
            .collect()
    }

    /// Builds a name-to-entry-position index.
    pub fn name_index(&self) -> HashMap<String, Vec<usize>> {
        let mut index: HashMap<String, Vec<usize>> = HashMap::new();

        for (position, entry) in self.entries.iter().enumerate() {
            if let Some(name) = &entry.name {
                if !name.is_empty() {
                    index
                        .entry(name.clone())
                        .or_default()
                        .push(position);
                }
            }
        }

        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_named_export() {
        let export = ExportedSymbol::named("initialize", 1, 0x401000, 0);

        assert!(export.is_named());
        assert!(export.has_address());
        assert!(!export.is_forwarded());
    }

    #[test]
    fn creates_ordinal_only_export() {
        let export = ExportedSymbol::ordinal_only(42, 0x402000, 1);

        assert!(!export.is_named());
        assert_eq!(export.ordinal, 42);
    }

    #[test]
    fn creates_forwarded_export() {
        let forwarder =
            ExportForwarder::by_name("KERNELBASE.dll", "CreateFileW");

        let export = ExportedSymbol::forwarded(
            Some("CreateFileW".to_owned()),
            3,
            forwarder,
            2,
        );

        assert!(export.is_forwarded());
        assert!(!export.has_address());
    }

    #[test]
    fn finds_export_by_name() {
        let mut table = ExportTable::new();
        table.insert(ExportedSymbol::named(
            "initialize", 1, 0x401000, 0,
        ));

        assert!(table.find_by_name("initialize").is_some());
        assert!(table.find_by_name("missing").is_none());
    }

    #[test]
    fn finds_export_by_ordinal() {
        let mut table = ExportTable::new();

        table.insert(ExportedSymbol::ordinal_only(
            42, 0x402000, 0,
        ));

        assert_eq!(table.find_by_ordinal(42).len(), 1);
    }

    #[test]
    fn finds_export_by_address() {
        let mut table = ExportTable::new();

        table.insert(ExportedSymbol::named(
            "entry", 1, 0x401000, 0,
        ));

        assert_eq!(table.find_by_address(0x401000).len(), 1);
    }

    #[test]
    fn filters_forwarded_exports() {
        let mut table = ExportTable::new();

        table.insert(ExportedSymbol::named(
            "normal", 1, 0x401000, 0,
        ));

        table.insert(ExportedSymbol::forwarded(
            Some("forwarded".to_owned()),
            2,
            ExportForwarder::by_ordinal("other.dll", 10),
            1,
        ));

        assert_eq!(table.forwarded().len(), 1);
    }

    #[test]
    fn builds_name_index() {
        let mut table = ExportTable::new();

        table.insert(ExportedSymbol::named(
            "alpha", 1, 0x1000, 0,
        ));
        table.insert(ExportedSymbol::named(
            "beta", 2, 0x2000, 1,
        ));

        let index = table.name_index();

        assert_eq!(index["alpha"], vec![0]);
        assert_eq!(index["beta"], vec![1]);
    }

    #[test]
    fn supports_duplicate_names() {
        let mut table = ExportTable::new();

        table.insert(ExportedSymbol::named(
            "handler", 1, 0x1000, 0,
        ));
        table.insert(ExportedSymbol::named(
            "handler", 2, 0x2000, 1,
        ));

        assert_eq!(table.find_all_by_name("handler").len(), 2);
    }

    #[test]
    fn supports_empty_export_table() {
        let table = ExportTable::new();

        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }
}
