use crate::analysis_run_archive::AnalysisRunArchive;
use crate::analysis_run_archive_bundle::AnalysisRunArchiveBundle;
use crate::analysis_run_archive_catalog::ArchiveCatalog;
use crate::analysis_run_history::AnalysisRunHistory;
use serde::Deserialize;
use std::collections::HashSet;
use thiserror::Error;

const DEFAULT_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_ARCHIVE_ID_BYTES: usize = 256;
const MAX_RECORDS: usize = 100_000;

#[derive(Debug, Error)]
pub enum CatalogImportError {
    #[error("catalog input exceeds the configured size limit")]
    InputTooLarge,

    #[error("catalog contains too many records")]
    TooManyRecords,

    #[error("catalog JSON is invalid: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("catalog schema version is unsupported")]
    UnsupportedVersion,

    #[error("archive identifier is invalid")]
    InvalidIdentifier,

    #[error("duplicate archive identifier")]
    DuplicateIdentifier,

    #[error("archive timestamp is invalid")]
    InvalidTimestamp,

    #[error("archive catalog reconstruction failed")]
    ReconstructionFailed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogDocument {
    schema_version: u32,
    records: Vec<CatalogRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogRecord {
    archive_id: String,
    created_at_unix_ms: u64,
    protection: String,
}

pub fn import_catalog_json(
    input: &[u8],
    maximum_input_bytes: usize,
) -> Result<ArchiveCatalog, CatalogImportError> {
    if input.len() > maximum_input_bytes {
        return Err(CatalogImportError::InputTooLarge);
    }

    let document: CatalogDocument = serde_json::from_slice(input)?;

    if document.schema_version != 1 {
        return Err(CatalogImportError::UnsupportedVersion);
    }

    if document.records.len() > MAX_RECORDS {
        return Err(CatalogImportError::TooManyRecords);
    }

    let mut seen = HashSet::with_capacity(document.records.len());
    let mut catalog = ArchiveCatalog::new();

    for record in document.records {
        if record.archive_id.is_empty()
            || record.archive_id.len() > MAX_ARCHIVE_ID_BYTES
            || record.archive_id.trim() != record.archive_id
            || record.archive_id.chars().any(char::is_control)
        {
            return Err(CatalogImportError::InvalidIdentifier);
        }

        if !seen.insert(record.archive_id.clone()) {
            return Err(CatalogImportError::DuplicateIdentifier);
        }

        if record.created_at_unix_ms == 0 {
            return Err(CatalogImportError::InvalidTimestamp);
        }

        // This catalog format imports metadata only. It does not
        // reconstruct the original analysis history or protected payload.
        if record.protection != "Plain" {
            return Err(CatalogImportError::ReconstructionFailed);
        }

        let archive = AnalysisRunArchive::create(
            record.archive_id,
            record.created_at_unix_ms,
            AnalysisRunHistory::new(),
        )
        .map_err(|_| CatalogImportError::ReconstructionFailed)?;

        let bundle = AnalysisRunArchiveBundle::new(
            archive,
            record.created_at_unix_ms,
        )
        .map_err(|_| CatalogImportError::ReconstructionFailed)?;

        catalog
            .insert(bundle)
            .map_err(|_| CatalogImportError::ReconstructionFailed)?;
    }

    Ok(catalog)
}

pub fn import_catalog_json_default(
    input: &[u8],
) -> Result<ArchiveCatalog, CatalogImportError> {
    import_catalog_json(input, DEFAULT_MAX_INPUT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_export::{
        export_catalog,
        CatalogExportFormat,
    };

    #[test]
    fn imports_empty_catalog() {
        let input = br#"{"schema_version":1,"records":[]}"#;
        let catalog = import_catalog_json_default(input).unwrap();

        assert!(catalog.is_empty());
    }

    #[test]
    fn imports_plain_archive_metadata() {
        let input = br#"{
            "schema_version": 1,
            "records": [{
                "archive_id": "archive-001",
                "created_at_unix_ms": 1000,
                "protection": "Plain"
            }]
        }"#;

        let catalog = import_catalog_json_default(input).unwrap();

        assert_eq!(catalog.len(), 1);
        assert!(catalog.get("archive-001").is_ok());
    }

    #[test]
    fn rejects_unsupported_version() {
        let input = br#"{"schema_version":2,"records":[]}"#;

        assert!(matches!(
            import_catalog_json_default(input),
            Err(CatalogImportError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_duplicate_identifiers() {
        let input = br#"{
            "schema_version": 1,
            "records": [
                {"archive_id":"same","created_at_unix_ms":1000,"protection":"Plain"},
                {"archive_id":"same","created_at_unix_ms":2000,"protection":"Plain"}
            ]
        }"#;

        assert!(matches!(
            import_catalog_json_default(input),
            Err(CatalogImportError::DuplicateIdentifier)
        ));
    }

    #[test]
    fn rejects_oversized_input() {
        let input = br#"{"schema_version":1,"records":[]}"#;

        assert!(matches!(
            import_catalog_json(input, 4),
            Err(CatalogImportError::InputTooLarge)
        ));
    }

    #[test]
    fn rejects_non_plain_metadata_without_payload() {
        let input = br#"{
            "schema_version": 1,
            "records": [{
                "archive_id": "archive-001",
                "created_at_unix_ms": 1000,
                "protection": "Encrypted"
            }]
        }"#;

        assert!(matches!(
            import_catalog_json_default(input),
            Err(CatalogImportError::ReconstructionFailed)
        ));
    }

    #[test]
    fn exported_catalog_can_be_imported() {
        let original = ArchiveCatalog::new();

        let exported = export_catalog(
            &original,
            CatalogExportFormat::Json,
        ).unwrap();

        // The importer requires an explicit schema version.
        let input = format!(
            "{{\"schema_version\":1,\"records\":{}}}",
            exported.contents.trim()
        );

        let imported = import_catalog_json_default(input.as_bytes()).unwrap();

        assert!(imported.is_empty());
    }
}
