use crate::analysis_run_archive_index::{
    AnalysisRunArchiveIndex,
    ArchiveIndexEntry,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveSortOrder {
    OldestFirst,
    NewestFirst,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveQuery {
    pub minimum_timestamp: Option<u64>,
    pub maximum_timestamp: Option<u64>,
    pub minimum_records: Option<usize>,
    pub maximum_records: Option<usize>,
    pub sort_order: Option<ArchiveSortOrder>,
    pub offset: usize,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveQueryResult {
    pub entries: Vec<ArchiveIndexEntry>,
    pub total_matches: usize,
    pub returned: usize,
    pub offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveQueryError {
    InvalidTimestampRange,
    InvalidRecordRange,
}

pub fn query_archives(
    index: &AnalysisRunArchiveIndex,
    query: &ArchiveQuery,
) -> Result<ArchiveQueryResult, ArchiveQueryError> {
    if let (Some(minimum), Some(maximum)) = (
        query.minimum_timestamp,
        query.maximum_timestamp,
    ) {
        if minimum > maximum {
            return Err(ArchiveQueryError::InvalidTimestampRange);
        }
    }

    if let (Some(minimum), Some(maximum)) = (
        query.minimum_records,
        query.maximum_records,
    ) {
        if minimum > maximum {
            return Err(ArchiveQueryError::InvalidRecordRange);
        }
    }

    let mut entries: Vec<ArchiveIndexEntry> = index
        .chronological()
        .into_iter()
        .filter(|entry| {
            query.minimum_timestamp
                .is_none_or(|value| entry.created_at_unix_ms >= value)
        })
        .filter(|entry| {
            query.maximum_timestamp
                .is_none_or(|value| entry.created_at_unix_ms <= value)
        })
        .filter(|entry| {
            query.minimum_records
                .is_none_or(|value| entry.record_count >= value)
        })
        .filter(|entry| {
            query.maximum_records
                .is_none_or(|value| entry.record_count <= value)
        })
        .cloned()
        .collect();

    if query.sort_order == Some(ArchiveSortOrder::NewestFirst) {
        entries.reverse();
    }

    let total_matches = entries.len();
    let offset = query.offset.min(total_matches);

    let entries = entries
        .into_iter()
        .skip(offset)
        .take(query.limit.unwrap_or(usize::MAX))
        .collect::<Vec<_>>();

    let returned = entries.len();

    Ok(ArchiveQueryResult {
        entries,
        total_matches,
        returned,
        offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive::AnalysisRunArchive;
    use crate::analysis_run_history::AnalysisRunHistory;

    fn build_index() -> AnalysisRunArchiveIndex {
        let mut index = AnalysisRunArchiveIndex::new();

        for (id, timestamp) in [
            ("archive-a", 1_000),
            ("archive-b", 2_000),
            ("archive-c", 3_000),
        ] {
            let archive = AnalysisRunArchive::create(
                id,
                timestamp,
                AnalysisRunHistory::new(),
            ).unwrap();

            index.register(&archive).unwrap();
        }

        index
    }

    #[test]
    fn returns_all_archives() {
        let index = build_index();

        let result = query_archives(
            &index,
            &ArchiveQuery::default(),
        ).unwrap();

        assert_eq!(result.total_matches, 3);
        assert_eq!(result.returned, 3);
    }

    #[test]
    fn filters_timestamp_range() {
        let index = build_index();

        let query = ArchiveQuery {
            minimum_timestamp: Some(1_500),
            maximum_timestamp: Some(2_500),
            ..Default::default()
        };

        let result = query_archives(&index, &query).unwrap();

        assert_eq!(result.returned, 1);
        assert_eq!(result.entries[0].archive_id, "archive-b");
    }

    #[test]
    fn supports_newest_first() {
        let index = build_index();

        let query = ArchiveQuery {
            sort_order: Some(ArchiveSortOrder::NewestFirst),
            ..Default::default()
        };

        let result = query_archives(&index, &query).unwrap();

        assert_eq!(result.entries[0].archive_id, "archive-c");
    }

    #[test]
    fn supports_pagination() {
        let index = build_index();

        let query = ArchiveQuery {
            offset: 1,
            limit: Some(1),
            ..Default::default()
        };

        let result = query_archives(&index, &query).unwrap();

        assert_eq!(result.total_matches, 3);
        assert_eq!(result.returned, 1);
        assert_eq!(result.entries[0].archive_id, "archive-b");
    }

    #[test]
    fn rejects_invalid_timestamp_range() {
        let index = build_index();

        let query = ArchiveQuery {
            minimum_timestamp: Some(3_000),
            maximum_timestamp: Some(1_000),
            ..Default::default()
        };

        assert_eq!(
            query_archives(&index, &query),
            Err(ArchiveQueryError::InvalidTimestampRange)
        );
    }
}
