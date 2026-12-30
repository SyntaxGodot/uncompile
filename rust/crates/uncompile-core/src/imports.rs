//! Generic binary import representation and lookup.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Import resolution mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportKind {
    ByName,
    ByOrdinal,
    Symbol,
    Unknown,
}

/// Import linkage category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportLinkage {
    Static,
    Dynamic,
    DelayLoaded,
    Lazy,
    Unknown,
}

/// Imported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedSymbol {
    /// Imported function or symbol name.
    pub name: Option<String>,

    /// Optional numeric ordinal.
    pub ordinal: Option<u16>,

    /// Import mechanism.
    pub kind: ImportKind,

    /// Optional address of the import slot.
    pub address: Option<u64>,

    /// Original import-table index.
    pub index: u32,

    /// Whether the import is weak.
    pub weak: bool,
}

impl ImportedSymbol {
    /// Creates a named import.
    pub fn by_name(name: impl Into<String>, index: u32) -> Self {
        Self {
            name: Some(name.into()),
            ordinal: None,
            kind: ImportKind::ByName,
            address: None,
            index,
            weak: false,
        }
    }

    /// Creates an ordinal-based import.
    pub fn by_ordinal(ordinal: u16, index: u32) -> Self {
        Self {
            name: None,
            ordinal: Some(ordinal),
            kind: ImportKind::ByOrdinal,
            address: None,
            index,
            weak: false,
        }
    }

    /// Returns true when the import has a name.
    pub fn is_named(&self) -> bool {
        self.name.as_ref().is_some_and(|name| !name.is_empty())
    }

    /// Returns true when the import has an ordinal.
    pub fn is_ordinal(&self) -> bool {
        self.ordinal.is_some()
    }
}

/// Imported library and its symbols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedLibrary {
    /// Library or shared-object name.
    pub name: String,

    /// Imported symbols belonging to this library.
    pub symbols: Vec<ImportedSymbol>,

    /// Import linkage category.
    pub linkage: ImportLinkage,

    /// Original descriptor index.
    pub index: u32,

    /// Optional library identity or version.
    pub version: Option<String>,
}

impl ImportedLibrary {
    /// Creates an empty imported library.
    pub fn new(name: impl Into<String>, index: u32) -> Self {
        Self {
            name: name.into(),
            symbols: Vec::new(),
            linkage: ImportLinkage::Unknown,
            index,
            version: None,
        }
    }

    /// Adds an imported symbol.
    pub fn add_symbol(&mut self, symbol: ImportedSymbol) {
        self.symbols.push(symbol);
    }

    /// Returns the number of imported symbols.
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    /// Finds the first symbol by exact name.
    pub fn find_symbol(&self, name: &str) -> Option<&ImportedSymbol> {
        self.symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name))
    }

    /// Finds symbols by ordinal.
    pub fn find_ordinal(&self, ordinal: u16) -> Vec<&ImportedSymbol> {
        self.symbols
            .iter()
            .filter(|symbol| symbol.ordinal == Some(ordinal))
            .collect()
    }
}

/// Collection of imported libraries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportTable {
    libraries: Vec<ImportedLibrary>,
}

impl ImportTable {
    /// Creates an empty import table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a library to the table.
    pub fn add_library(&mut self, library: ImportedLibrary) {
        self.libraries.push(library);
    }

    /// Returns all imported libraries.
    pub fn libraries(&self) -> &[ImportedLibrary] {
        &self.libraries
    }

    /// Returns the number of imported libraries.
    pub fn len(&self) -> usize {
        self.libraries.len()
    }

    /// Returns true when no libraries are present.
    pub fn is_empty(&self) -> bool {
        self.libraries.is_empty()
    }

    /// Finds the first library with an exact name.
    pub fn find_library(&self, name: &str) -> Option<&ImportedLibrary> {
        self.libraries
            .iter()
            .find(|library| library.name.eq_ignore_ascii_case(name))
    }

    /// Finds all libraries with an exact name, ignoring case.
    pub fn find_all_libraries(&self, name: &str) -> Vec<&ImportedLibrary> {
        self.libraries
            .iter()
            .filter(|library| library.name.eq_ignore_ascii_case(name))
            .collect()
    }

    /// Finds named imports across all libraries.
    pub fn find_imports_by_name(
        &self,
        name: &str,
    ) -> Vec<(&ImportedLibrary, &ImportedSymbol)> {
        self.libraries
            .iter()
            .flat_map(|library| {
                library
                    .symbols
                    .iter()
                    .filter(move |symbol| {
                        symbol.name.as_deref() == Some(name)
                    })
                    .map(move |symbol| (library, symbol))
            })
            .collect()
    }

    /// Returns the total number of imported symbols.
    pub fn total_symbols(&self) -> usize {
        self.libraries
            .iter()
            .map(ImportedLibrary::symbol_count)
            .sum()
    }

    /// Builds a lookup map from library names to library positions.
    pub fn library_index(&self) -> HashMap<String, Vec<usize>> {
        let mut index: HashMap<String, Vec<usize>> = HashMap::new();

        for (position, library) in self.libraries.iter().enumerate() {
            index
                .entry(library.name.to_ascii_lowercase())
                .or_default()
                .push(position);
        }

        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_named_import() {
        let symbol = ImportedSymbol::by_name("printf", 0);

        assert!(symbol.is_named());
        assert!(!symbol.is_ordinal());
        assert_eq!(symbol.name.as_deref(), Some("printf"));
    }

    #[test]
    fn creates_ordinal_import() {
        let symbol = ImportedSymbol::by_ordinal(42, 1);

        assert!(symbol.is_ordinal());
        assert!(!symbol.is_named());
        assert_eq!(symbol.ordinal, Some(42));
    }

    #[test]
    fn adds_and_finds_library_symbol() {
        let mut library = ImportedLibrary::new("libc.so.6", 0);
        library.add_symbol(ImportedSymbol::by_name("printf", 0));

        assert_eq!(library.symbol_count(), 1);
        assert!(library.find_symbol("printf").is_some());
        assert!(library.find_symbol("malloc").is_none());
    }

    #[test]
    fn finds_library_ignoring_case() {
        let mut table = ImportTable::new();
        table.add_library(ImportedLibrary::new("KERNEL32.dll", 0));

        assert!(table.find_library("kernel32.DLL").is_some());
    }

    #[test]
    fn finds_imports_across_libraries() {
        let mut table = ImportTable::new();

        let mut first = ImportedLibrary::new("libc.so", 0);
        first.add_symbol(ImportedSymbol::by_name("printf", 0));

        let mut second = ImportedLibrary::new("libcompat.so", 1);
        second.add_symbol(ImportedSymbol::by_name("printf", 0));

        table.add_library(first);
        table.add_library(second);

        assert_eq!(table.find_imports_by_name("printf").len(), 2);
    }

    #[test]
    fn calculates_total_symbol_count() {
        let mut table = ImportTable::new();

        let mut library = ImportedLibrary::new("libc.so", 0);
        library.add_symbol(ImportedSymbol::by_name("printf", 0));
        library.add_symbol(ImportedSymbol::by_name("malloc", 1));

        table.add_library(library);

        assert_eq!(table.total_symbols(), 2);
    }

    #[test]
    fn builds_library_index() {
        let mut table = ImportTable::new();

        table.add_library(ImportedLibrary::new("libc.so", 0));
        table.add_library(ImportedLibrary::new("libm.so", 1));

        let index = table.library_index();

        assert_eq!(index["libc.so"], vec![0]);
        assert_eq!(index["libm.so"], vec![1]);
    }

    #[test]
    fn supports_empty_import_table() {
        let table = ImportTable::new();

        assert!(table.is_empty());
        assert_eq!(table.total_symbols(), 0);
    }

    #[test]
    fn supports_duplicate_library_names() {
        let mut table = ImportTable::new();

        table.add_library(ImportedLibrary::new("libc.so", 0));
        table.add_library(ImportedLibrary::new("libc.so", 1));

        assert_eq!(table.find_all_libraries("libc.so").len(), 2);
    }
}
