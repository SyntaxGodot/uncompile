use crate::analysis_run_archive::AnalysisRunArchive;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveDifferenceKind {
    IdentifierChanged,
    CreationTimestampChanged,
    RecordCountChanged,
    ContentChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDifference {
    pub kind: ArchiveDifferenceKind,
    pub left_value: String,
    pub right_value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRunArchiveDiff {
    pub left_archive_id: String,
    pub right_archive_id: String,
    pub identical: bool,
    pub differences: Vec<ArchiveDifference>,
}

impl AnalysisRunArchiveDiff {
    pub fn compare(
        left: &AnalysisRunArchive,
        right: &AnalysisRunArchive,
    ) -> Self {
        let mut differences = Vec::new();

        if left.archive_id != right.archive_id {
            differences.push(ArchiveDifference {
                kind: ArchiveDifferenceKind::IdentifierChanged,
                left_value: left.archive_id.clone(),
                right_value: right.archive_id.clone(),
            });
        }

        if left.created_at_unix_ms != right.created_at_unix_ms {
            differences.push(ArchiveDifference {
                kind: ArchiveDifferenceKind::CreationTimestampChanged,
                left_value: left.created_at_unix_ms.to_string(),
                right_value: right.created_at_unix_ms.to_string(),
            });
        }

        if left.record_count != right.record_count {
            differences.push(ArchiveDifference {
                kind: ArchiveDifferenceKind::RecordCountChanged,
                left_value: left.record_count.to_string(),
                right_value: right.record_count.to_string(),
            });
        }

        if left.content_sha256 != right.content_sha256 {
            differences.push(ArchiveDifference {
                kind: ArchiveDifferenceKind::ContentChanged,
                left_value: left.content_sha256.clone(),
                right_value: right.content_sha256.clone(),
            });
        }

        Self {
            left_archive_id: left.archive_id.clone(),
            right_archive_id: right.archive_id.clone(),
            identical: differences.is_empty(),
            differences,
        }
    }

    pub fn difference_count(&self) -> usize {
        self.differences.len()
    }

    pub fn has_content_changes(&self) -> bool {
        self.differences.iter().any(|difference| {
            difference.kind == ArchiveDifferenceKind::ContentChanged
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn make_archive(id: &str, timestamp: u64) -> AnalysisRunArchive {
        AnalysisRunArchive::create(
            id,
            timestamp,
            AnalysisRunHistory::new(),
        ).unwrap()
    }

    #[test]
    fn identical_archives_produce_no_differences() {
        let archive = make_archive("archive-a", 1_000);

        let diff = AnalysisRunArchiveDiff::compare(
            &archive,
            &archive,
        );

        assert!(diff.identical);
        assert_eq!(diff.difference_count(), 0);
    }

    #[test]
    fn detects_identifier_changes() {
        let left = make_archive("archive-a", 1_000);
        let right = make_archive("archive-b", 1_000);

        let diff = AnalysisRunArchiveDiff::compare(&left, &right);

        assert!(!diff.identical);
        assert_eq!(diff.difference_count(), 1);
        assert_eq!(
            diff.differences[0].kind,
            ArchiveDifferenceKind::IdentifierChanged
        );
    }

    #[test]
    fn detects_timestamp_changes() {
        let left = make_archive("archive-a", 1_000);
        let right = make_archive("archive-a", 2_000);

        let diff = AnalysisRunArchiveDiff::compare(&left, &right);

        assert_eq!(
            diff.differences[0].kind,
            ArchiveDifferenceKind::CreationTimestampChanged
        );
    }

    #[test]
    fn detects_content_changes() {
        let mut left = make_archive("archive-a", 1_000);
        let right = make_archive("archive-a", 1_000);

        left.content_sha256 = "ab".repeat(32);

        let diff = AnalysisRunArchiveDiff::compare(&left, &right);

        assert!(diff.has_content_changes());
    }
}
