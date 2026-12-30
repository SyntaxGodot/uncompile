//! Generic binary symbol representation and lookup.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Classification of a binary symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Object,
    Section,
    File,
    Tls,
    Absolute,
    Common,
    Unknown,
}

/// Symbol linkage binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolBinding {
    Local,
    Global,
    Weak,
    Unique,
    Unknown,
}

/// Symbol visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolVisibility {
    Default,
    Internal,
    Hidden,
    Protected,
    Unknown,
}

/// Address interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolAddressKind {
    FileOffset,
    VirtualAddress,
    Absolute,
    Undefined,
}

/// Generic representation of a binary symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySymbol {
    /// Symbol name.
    pub name: String,

    /// Symbol classification.
    pub kind: SymbolKind,

    /// Linkage binding.
    pub binding: SymbolBinding,

    /// Visibility.
    pub visibility: SymbolVisibility,

    /// Address interpretation.
    pub address_kind: SymbolAddressKind,

    /// Numeric address or offset.
    pub address: Option<u64>,

    /// Symbol size in bytes.
    pub size: Option<u64>,

    /// Original symbol table index.
    pub index: u32,

    /// Optional section index.
    pub section_index: Option<u32>,
}

impl BinarySymbol {
    /// Creates an undefined symbol.
    pub fn undefined(name: impl Into<String>, index: u32) -> Self {
        Self {
            name: name.into(),
            kind: SymbolKind::Unknown,
            binding: SymbolBinding::Unknown,
            visibility: SymbolVisibility::Unknown,
            address_kind: SymbolAddressKind::Undefined,
            address: None,
            size: None,
            index,
            section_index: None,
        }
    }

    /// Returns true when the symbol is defined.
    pub fn is_defined(&self) -> bool {
        self.address_kind != SymbolAddressKind::Undefined
            && self.address.is_some()
    }

    /// Returns true when the symbol represents a function.
    pub fn is_function(&self) -> bool {
        self.kind == SymbolKind::Function
    }

    /// Returns true when the symbol is externally visible.
    pub fn is_export_candidate(&self) -> bool {
        self.is_defined()
            && matches!(
                self.binding,
                SymbolBinding::Global | SymbolBinding::Weak
            )
            && matches!(
                self.visibility,
                SymbolVisibility::Default | SymbolVisibility::Protected
            )
    }
}

/// Indexed collection of binary symbols.
#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    symbols: Vec<BinarySymbol>,
    name_index: HashMap<String, Vec<usize>>,
    address_index: HashMap<u64, Vec<usize>>,
}

impl SymbolTable {
    /// Creates an empty symbol table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a symbol and updates lookup indexes.
    pub fn insert(&mut self, symbol: BinarySymbol) {
        let position = self.symbols.len();

        if !symbol.name.is_empty() {
            self.name_index
                .entry(symbol.name.clone())
                .or_default()
                .push(position);
        }

        if let Some(address) = symbol.address {
            self.address_index
                .entry(address)
                .or_default()
                .push(position);
        }

        self.symbols.push(symbol);
    }

    /// Returns the number of symbols.
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Returns true when there are no symbols.
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Returns all symbols.
    pub fn symbols(&self) -> &[BinarySymbol] {
        &self.symbols
    }

    /// Finds the first symbol with an exact name.
    pub fn find_by_name(&self, name: &str) -> Option<&BinarySymbol> {
        let position = *self.name_index.get(name)?.first()?;
        self.symbols.get(position)
    }

    /// Finds all symbols with an exact name.
    pub fn find_all_by_name(&self, name: &str) -> Vec<&BinarySymbol> {
        self.name_index
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|&position| self.symbols.get(position))
            .collect()
    }

    /// Finds all symbols at an exact address.
    pub fn find_by_address(&self, address: u64) -> Vec<&BinarySymbol> {
        self.address_index
            .get(&address)
            .into_iter()
            .flatten()
            .filter_map(|&position| self.symbols.get(position))
            .collect()
    }

    /// Returns all defined function symbols.
    pub fn functions(&self) -> Vec<&BinarySymbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.is_function() && symbol.is_defined())
            .collect()
    }

    /// Returns all potential exported symbols.
    pub fn export_candidates(&self) -> Vec<&BinarySymbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.is_export_candidate())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str, address: u64, index: u32) -> BinarySymbol {
        BinarySymbol {
            name: name.to_owned(),
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            visibility: SymbolVisibility::Default,
            address_kind: SymbolAddressKind::VirtualAddress,
            address: Some(address),
            size: Some(32),
            index,
            section_index: Some(1),
        }
    }

    #[test]
    fn creates_undefined_symbol() {
        let symbol = BinarySymbol::undefined("external_function", 3);

        assert!(!symbol.is_defined());
        assert_eq!(symbol.address, None);
    }

    #[test]
    fn recognizes_function_symbols() {
        let symbol = function("main", 0x401000, 1);

        assert!(symbol.is_function());
        assert!(symbol.is_defined());
        assert!(symbol.is_export_candidate());
    }

    #[test]
    fn indexes_symbols_by_name() {
        let mut table = SymbolTable::new();
        table.insert(function("main", 0x401000, 1));

        assert_eq!(
            table.find_by_name("main").unwrap().address,
            Some(0x401000)
        );
    }

    #[test]
    fn supports_duplicate_names() {
        let mut table = SymbolTable::new();

        table.insert(function("handler", 0x1000, 1));
        table.insert(function("handler", 0x2000, 2));

        assert_eq!(table.find_all_by_name("handler").len(), 2);
    }

    #[test]
    fn indexes_symbols_by_address() {
        let mut table = SymbolTable::new();
        table.insert(function("main", 0x401000, 1));

        assert_eq!(
            table.find_by_address(0x401000).len(),
            1
        );
    }

    #[test]
    fn filters_function_symbols() {
        let mut table = SymbolTable::new();

        table.insert(function("main", 0x1000, 1));

        let mut object = function("global_data", 0x2000, 2);
        object.kind = SymbolKind::Object;
        table.insert(object);

        assert_eq!(table.functions().len(), 1);
    }

    #[test]
    fn filters_export_candidates() {
        let mut table = SymbolTable::new();

        table.insert(function("public_function", 0x1000, 1));

        let mut hidden = function("hidden_function", 0x2000, 2);
        hidden.visibility = SymbolVisibility::Hidden;
        table.insert(hidden);

        assert_eq!(table.export_candidates().len(), 1);
    }

    #[test]
    fn empty_symbol_table_is_valid() {
        let table = SymbolTable::new();

        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
    }
}
