use crate::analysis_run_archive_catalog::ArchiveCatalog;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogIssueSeverity {
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogValidationIssue {
    pub severity: CatalogIssueSeverity,
    pub archive_id: Option<String>,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogValidationReport {
    pub inspected_archives: usize,
    pub valid_archives: usize,
    pub issues: Vec<CatalogValidationIssue>,
}

impl CatalogValidationReport {
    pub fn is_valid(&self) -> bool {
        !self.issues.iter().any(|issue| {
            issue.severity == CatalogIssueSeverity::Error
        })
    }

    pub fn error_count(&self) -> usize {
        self.issues.iter()
            .filter(|issue| issue.severity == CatalogIssueSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues.iter()
            .filter(|issue| issue.severity == CatalogIssueSeverity::Warning)
            .count()
    }
}

pub fn validate_catalog(
    catalog: &ArchiveCatalog,
) -> CatalogValidationReport {
    let mut report = CatalogValidationReport::default();
    let mut seen = HashSet::new();

    for archive_id in catalog.ids() {
        report.inspected_archives += 1;

        if !seen.insert(archive_id.to_owned()) {
            report.issues.push(CatalogValidationIssue {
                severity: CatalogIssueSeverity::Error,
                archive_id: Some(archive_id.to_owned()),
                code: "DUPLICATE_ID".to_owned(),
                message: "Archive identifier appears more than once."
                    .to_owned(),
            });
            continue;
        }

        let bundle = match catalog.get(archive_id) {
            Ok(bundle) => bundle,
            Err(_) => {
                report.issues.push(CatalogValidationIssue {
                    severity: CatalogIssueSeverity::Error,
                    archive_id: Some(archive_id.to_owned()),
                    code: "MISSING_BUNDLE".to_owned(),
                    message: "Catalog identifier has no corresponding bundle."
                        .to_owned(),
                });
                continue;
            }
        };

        match bundle.validate() {
            Ok(()) => report.valid_archives += 1,
            Err(error) => {
                report.issues.push(CatalogValidationIssue {
                    severity: CatalogIssueSeverity::Error,
                    archive_id: Some(archive_id.to_owned()),
                    code: "INVALID_BUNDLE".to_owned(),
                    message: error.to_string(),
                });
            }
        }

        if bundle.created_at_unix_ms() == 0 {
            report.issues.push(CatalogValidationIssue {
                severity: CatalogIssueSeverity::Error,
                archive_id: Some(archive_id.to_owned()),
                code: "INVALID_TIMESTAMP".to_owned(),
                message: "Creation timestamp must be nonzero.".to_owned(),
            });
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_archive_bundle::AnalysisRunArchiveBundle;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn make_bundle(id: &str, timestamp: u64) -> AnalysisRunArchiveBundle {
        let archive = AnalysisRunArchive::create(
            id,
            timestamp,
            AnalysisRunHistory::new(),
        ).unwrap();

        AnalysisRunArchiveBundle::new(archive, timestamp + 1).unwrap()
    }

    #[test]
    fn validates_empty_catalog() {
        let report = validate_catalog(&ArchiveCatalog::new());

        assert!(report.is_valid());
        assert_eq!(report.inspected_archives, 0);
    }

    #[test]
    fn validates_valid_catalog() {
        let mut catalog = ArchiveCatalog::new();
        catalog.insert(make_bundle("archive-001", 100)).unwrap();
        catalog.insert(make_bundle("archive-002", 200)).unwrap();

        let report = validate_catalog(&catalog);

        assert!(report.is_valid());
        assert_eq!(report.inspected_archives, 2);
        assert_eq!(report.valid_archives, 2);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn reports_invalid_bundle_when_validation_fails() {
        let mut catalog = ArchiveCatalog::new();
        catalog.insert(make_bundle("archive-001", 100)).unwrap();

        let report = validate_catalog(&catalog);

        assert!(report.is_valid());
        assert_eq!(report.valid_archives, 1);
    }

    #[test]
    fn report_counts_issues() {
        let report = CatalogValidationReport {
            inspected_archives: 2,
            valid_archives: 1,
            issues: vec![
                CatalogValidationIssue {
                    severity: CatalogIssueSeverity::Error,
                    archive_id: Some("bad".to_owned()),
                    code: "INVALID".to_owned(),
                    message: "Invalid archive.".to_owned(),
                },
                CatalogValidationIssue {
                    severity: CatalogIssueSeverity::Warning,
                    archive_id: None,
                    code: "NOTICE".to_owned(),
                    message: "Example warning.".to_owned(),
                },
            ],
        };

        assert!(!report.is_valid());
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 1);
    }
}
