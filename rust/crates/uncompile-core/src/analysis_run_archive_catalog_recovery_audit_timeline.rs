use std::collections::BTreeMap;

use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;
use crate::analysis_run_archive_catalog_recovery_policy::RecoveryPolicyDecision;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryTimelineOutcome {
    Approved { selected_sequence: u64 },
    Rejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryTimelineEvent {
    pub sequence: u64,
    pub timestamp: u64,
    pub actor: String,
    pub outcome: RecoveryTimelineOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryAuditTimeline {
    events: Vec<RecoveryTimelineEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryTimelineStatistics {
    pub event_count: usize,
    pub actor_counts: BTreeMap<String, usize>,
    pub approved_count: usize,
    pub rejected_count: usize,
    pub first_timestamp: Option<u64>,
    pub last_timestamp: Option<u64>,
}

impl RecoveryAuditTimeline {
    pub fn from_log(log: &RecoveryAuditLog) -> Self {
        let mut events: Vec<_> = log
            .entries()
            .iter()
            .map(|entry| {
                let outcome = match &entry.decision {
                    RecoveryPolicyDecision::Approved {
                        selected_sequence,
                    } => RecoveryTimelineOutcome::Approved {
                        selected_sequence: *selected_sequence,
                    },
                    decision => RecoveryTimelineOutcome::Rejected {
                        reason: format!("{decision:?}"),
                    },
                };

                RecoveryTimelineEvent {
                    sequence: entry.sequence,
                    timestamp: entry.timestamp,
                    actor: entry.actor.clone(),
                    outcome,
                }
            })
            .collect();

        events.sort_by_key(|event| (event.timestamp, event.sequence));

        Self { events }
    }

    pub fn events(&self) -> &[RecoveryTimelineEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn between(
        &self,
        start_timestamp: u64,
        end_timestamp: u64,
    ) -> Vec<&RecoveryTimelineEvent> {
        if start_timestamp > end_timestamp {
            return Vec::new();
        }

        self.events
            .iter()
            .filter(|event| {
                event.timestamp >= start_timestamp
                    && event.timestamp <= end_timestamp
            })
            .collect()
    }

    pub fn by_actor<'a>(
        &'a self,
        actor: &str,
    ) -> Vec<&'a RecoveryTimelineEvent> {
        self.events
            .iter()
            .filter(|event| event.actor == actor)
            .collect()
    }

    pub fn statistics(&self) -> RecoveryTimelineStatistics {
        let mut statistics = RecoveryTimelineStatistics {
            event_count: self.events.len(),
            ..Default::default()
        };

        for event in &self.events {
            *statistics
                .actor_counts
                .entry(event.actor.clone())
                .or_insert(0) += 1;

            match event.outcome {
                RecoveryTimelineOutcome::Approved { .. } => {
                    statistics.approved_count += 1;
                }
                RecoveryTimelineOutcome::Rejected { .. } => {
                    statistics.rejected_count += 1;
                }
            }
        }

        statistics.first_timestamp =
            self.events.first().map(|event| event.timestamp);

        statistics.last_timestamp =
            self.events.last().map(|event| event.timestamp);

        statistics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_run_archive_catalog_recovery_audit::RecoveryAuditLog;

    fn sample_log() -> RecoveryAuditLog {
        let mut log = RecoveryAuditLog::new();

        log.record(
            300,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 4,
            },
        )
        .unwrap();

        log.record(
            100,
            "reviewer",
            None,
            RecoveryPolicyDecision::RejectedHistoryIntegrity,
        )
        .unwrap();

        log.record(
            200,
            "operator",
            None,
            RecoveryPolicyDecision::Approved {
                selected_sequence: 7,
            },
        )
        .unwrap();

        log
    }

    #[test]
    fn sorts_events_chronologically() {
        let timeline = RecoveryAuditTimeline::from_log(&sample_log());

        assert_eq!(timeline.events()[0].timestamp, 100);
        assert_eq!(timeline.events()[1].timestamp, 200);
        assert_eq!(timeline.events()[2].timestamp, 300);
    }

    #[test]
    fn filters_by_timestamp_range() {
        let timeline = RecoveryAuditTimeline::from_log(&sample_log());

        let events = timeline.between(150, 250);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].timestamp, 200);
    }

    #[test]
    fn filters_by_actor() {
        let timeline = RecoveryAuditTimeline::from_log(&sample_log());

        assert_eq!(timeline.by_actor("operator").len(), 2);
        assert_eq!(timeline.by_actor("reviewer").len(), 1);
    }

    #[test]
    fn calculates_statistics() {
        let timeline = RecoveryAuditTimeline::from_log(&sample_log());
        let statistics = timeline.statistics();

        assert_eq!(statistics.event_count, 3);
        assert_eq!(statistics.approved_count, 2);
        assert_eq!(statistics.rejected_count, 1);
        assert_eq!(statistics.first_timestamp, Some(100));
        assert_eq!(statistics.last_timestamp, Some(300));
    }

    #[test]
    fn handles_empty_log() {
        let timeline =
            RecoveryAuditTimeline::from_log(&RecoveryAuditLog::new());

        assert!(timeline.is_empty());
        assert_eq!(timeline.statistics().event_count, 0);
    }
}
