use crate::analysis_run_archive_catalog::ArchiveCatalog;
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogExportFormat {
    Json,
    Csv,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogExport {
    pub format: CatalogExportFormat,
    pub contents: String,
    pub record_count: usize,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CatalogExportError {
    #[error("archive identifier contains an unsupported control character")]
    InvalidIdentifier,
}

pub fn export_catalog(
    catalog: &ArchiveCatalog,
    format: CatalogExportFormat,
) -> Result<CatalogExport, CatalogExportError> {
    let mut records = Vec::new();

    for id in catalog.ids() {
        let bundle = catalog.get(id).map_err(|_| {
            CatalogExportError::InvalidIdentifier
        })?;

        if id.chars().any(char::is_control) {
            return Err(CatalogExportError::InvalidIdentifier);
        }

        records.push((
            id.to_owned(),
            bundle.created_at_unix_ms(),
            format!("{:?}", bundle.protection()),
        ));
    }

    records.sort_by(|a, b| a.0.cmp(&b.0));

    let contents = match format {
        CatalogExportFormat::Json => export_json(&records),
        CatalogExportFormat::Csv => export_csv(&records),
    };

    Ok(CatalogExport {
        format,
        contents,
        record_count: records.len(),
    })
}

fn export_json(records: &[(String, u64, String)]) -> String {
    let mut output = String::from("[\n");

    for (index, (id, timestamp, protection)) in records.iter().enumerate() {
        if index > 0 {
            output.push_str(",\n");
        }

        output.push_str("  {\"archive_id\":");
        output.push_str(&json_string(id));
        output.push_str(",\"created_at_unix_ms\":");
        output.push_str(&timestamp.to_string());
        output.push_str(",\"protection\":");
        output.push_str(&json_string(protection));
        output.push('}');
    }

    output.push_str("\n]\n");
    output
}

fn json_string(value: &str) -> String {
    let mut output = String::from("\"");

    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                use std::fmt::Write;
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }

    output.push('"');
    output
}

fn export_csv(records: &[(String, u64, String)]) -> String {
    let mut output =
        String::from("archive_id,created_at_unix_ms,protection\n");

    for (id, timestamp, protection) in records {
        output.push_str(&csv_field(id));
        output.push(',');
        output.push_str(&timestamp.to_string());
        output.push(',');
        output.push_str(&csv_field(protection));
        output.push('\n');
    }

    output
}

fn csv_field(value: &str) -> String {
    if value.contains(',')
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r')
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_archive_bundle::AnalysisRunArchiveBundle;
    use crate::analysis_run_history::AnalysisRunHistory;
    use crate::analysis_run_archive_catalog::ArchiveCatalog;

    fn catalog() -> ArchiveCatalog {
        let mut catalog = ArchiveCatalog::new();

        let archive = AnalysisRunArchive::create(
            "archive-001",
            1_000,
            AnalysisRunHistory::new(),
        ).unwrap();

        let bundle =
            AnalysisRunArchiveBundle::new(archive, 2_000).unwrap();

        catalog.insert(bundle).unwrap();
        catalog
    }

    #[test]
    fn exports_json() {
        let result = export_catalog(
            &catalog(),
            CatalogExportFormat::Json,
        ).unwrap();

        assert_eq!(result.record_count, 1);
        assert!(result.contents.contains("\"archive-001\""));
        assert!(result.contents.contains("\"Plain\""));
    }

    #[test]
    fn exports_csv() {
        let result = export_catalog(
            &catalog(),
            CatalogExportFormat::Csv,
        ).unwrap();

        assert!(result.contents.starts_with(
            "archive_id,created_at_unix_ms,protection\n"
        ));
        assert!(result.contents.contains("archive-001"));
    }

    #[test]
    fn exports_empty_catalog() {
        let result = export_catalog(
            &ArchiveCatalog::new(),
            CatalogExportFormat::Json,
        ).unwrap();

        assert_eq!(result.record_count, 0);
        assert_eq!(result.contents, "[\n\n]\n");
    }

    #[test]
    fn escapes_json_strings() {
        assert_eq!(
            json_string("a\"b\\c"),
            "\"a\\\"b\\\\c\""
        );
    }

    #[test]
    fn escapes_csv_fields() {
        assert_eq!(
            csv_field("a,\"b\""),
            "\"a,\"\"b\"\"\""
        );
    }
}
