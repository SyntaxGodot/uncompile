use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::binary_fingerprint::BinaryFingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryStatus {
    Discovered,
    Queued,
    Analyzing,
    Analyzed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub id: String,
    pub path: String,
    pub file_name: String,
    pub fingerprint: BinaryFingerprint,
    pub status: InventoryStatus,
    pub format_hint: Option<String>,
    pub architecture_hint: Option<String>,
    pub notes: Vec<String>,
}

impl InventoryEntry {
    pub fn new(
        id: impl Into<String>,
        path: impl Into<String>,
        file_name: impl Into<String>,
        fingerprint: BinaryFingerprint,
    ) -> Self {
        Self {
            id: id.into(),
            path: path.into(),
            file_name: file_name.into(),
            fingerprint,
            status: InventoryStatus::Discovered,
            format_hint: None,
            architecture_hint: None,
            notes: Vec::new(),
        }
    }

    pub fn add_note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn is_valid(&self) -> bool {
        !self.id.trim().is_empty()
            && !self.path.trim().is_empty()
            && !self.file_name.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryError {
    InvalidEntry,
    DuplicateId,
    EntryNotFound,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BinaryInventory {
    entries: Vec<InventoryEntry>,
    #[serde(skip)]
    id_index: HashMap<String, usize>,
}

impl BinaryInventory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        entry: InventoryEntry,
    ) -> Result<(), InventoryError> {
        if !entry.is_valid() {
            return Err(InventoryError::InvalidEntry);
        }

        if self.entries.iter().any(|item| item.id == entry.id) {
            return Err(InventoryError::DuplicateId);
        }

        let index = self.entries.len();
        self.id_index.insert(entry.id.clone(), index);
        self.entries.push(entry);

        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&InventoryEntry> {
        self.entries
            .get(*self.id_index.get(id)?)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut InventoryEntry> {
        let index = *self.id_index.get(id)?;
        self.entries.get_mut(index)
    }

    pub fn update_status(
        &mut self,
        id: &str,
        status: InventoryStatus,
    ) -> Result<(), InventoryError> {
        let entry = self
            .get_mut(id)
            .ok_or(InventoryError::EntryNotFound)?;

        entry.status = status;
        Ok(())
    }

    pub fn entries(&self) -> &[InventoryEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn count_by_status(&self, status: InventoryStatus) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.status == status)
            .count()
    }

    pub fn find_by_digest(&self, digest: &str) -> Vec<&InventoryEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.fingerprint.digest == digest)
            .collect()
    }

    pub fn rebuild_index(&mut self) {
        self.id_index.clear();

        for (index, entry) in self.entries.iter().enumerate() {
            self.id_index.insert(entry.id.clone(), index);
        }
    }

    pub fn validate(&self) -> bool {
        if self.entries.iter().any(|entry| !entry.is_valid()) {
            return false;
        }

        let mut ids = std::collections::HashSet::new();

        self.entries
            .iter()
            .all(|entry| ids.insert(entry.id.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary_fingerprint::fingerprint_bytes;

    fn entry(id: &str, name: &str) -> InventoryEntry {
        InventoryEntry::new(
            id,
            format!("samples/{name}"),
            name,
            fingerprint_bytes(name.as_bytes()).unwrap(),
        )
    }

    #[test]
    fn adds_and_retrieves_entries() {
        let mut inventory = BinaryInventory::new();

        inventory.add(entry("one", "a.exe")).unwrap();

        assert_eq!(inventory.len(), 1);
        assert_eq!(
            inventory.get("one").unwrap().file_name,
            "a.exe"
        );
    }

    #[test]
    fn rejects_duplicate_ids() {
        let mut inventory = BinaryInventory::new();

        inventory.add(entry("one", "a.exe")).unwrap();

        assert_eq!(
            inventory.add(entry("one", "b.exe")),
            Err(InventoryError::DuplicateId)
        );
    }

    #[test]
    fn updates_analysis_status() {
        let mut inventory = BinaryInventory::new();

        inventory.add(entry("one", "a.exe")).unwrap();
        inventory
            .update_status("one", InventoryStatus::Analyzed)
            .unwrap();

        assert_eq!(
            inventory.get("one").unwrap().status,
            InventoryStatus::Analyzed
        );
    }

    #[test]
    fn counts_statuses() {
        let mut inventory = BinaryInventory::new();

        inventory.add(entry("one", "a.exe")).unwrap();
        inventory.add(entry("two", "b.exe")).unwrap();

        inventory
            .update_status("one", InventoryStatus::Analyzed)
            .unwrap();

        assert_eq!(
            inventory.count_by_status(InventoryStatus::Analyzed),
            1
        );
        assert_eq!(
            inventory.count_by_status(InventoryStatus::Discovered),
            1
        );
    }

    #[test]
    fn finds_duplicate_content() {
        let mut inventory = BinaryInventory::new();

        let shared = fingerprint_bytes(b"same binary").unwrap();

        inventory.add(InventoryEntry::new(
            "one", "a.exe", "a.exe", shared.clone()
        )).unwrap();

        inventory.add(InventoryEntry::new(
            "two", "b.exe", "b.exe", shared
        )).unwrap();

        let matches = inventory.find_by_digest(
            &fingerprint_bytes(b"same binary").unwrap().digest
        );

        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn rebuilds_index_after_deserialization() {
        let mut inventory = BinaryInventory::new();
        inventory.add(entry("one", "a.exe")).unwrap();

        let json = serde_json::to_string(&inventory).unwrap();
        let mut restored: BinaryInventory =
            serde_json::from_str(&json).unwrap();

        assert!(restored.get("one").is_none());

        restored.rebuild_index();

        assert!(restored.get("one").is_some());
    }

    #[test]
    fn validates_inventory() {
        let mut inventory = BinaryInventory::new();

        inventory.add(entry("one", "a.exe")).unwrap();

        assert!(inventory.validate());
    }
}
