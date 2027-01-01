use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceEventKind {
    AnalysisStarted,
    AnalysisFinished,
    StageStarted,
    StageFinished,
    StageFailed,
    StageSkipped,
    DiagnosticEmitted,
    CheckpointCreated,
    CheckpointRestored,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub sequence: u64,
    pub timestamp_unix_ms: u64,
    pub kind: TraceEventKind,
    pub stage_id: Option<String>,
    pub message: String,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisTrace {
    pub analysis_id: String,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
    pub events: Vec<TraceEvent>,
    next_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TraceError {
    #[error("analysis identifier cannot be empty")]
    EmptyAnalysisId,

    #[error("trace message cannot be empty")]
    EmptyMessage,

    #[error("stage identifier cannot be empty")]
    EmptyStageId,

    #[error("analysis trace has already finished")]
    AlreadyFinished,

    #[error("event timestamp precedes the analysis start")]
    TimestampBeforeStart,

    #[error("event timestamp precedes the previous event")]
    NonMonotonicTimestamp,

    #[error("finish timestamp precedes the analysis start")]
    InvalidFinishTimestamp,

    #[error("trace sequence is invalid")]
    InvalidSequence,

    #[error("trace contains events after its finish timestamp")]
    EventAfterFinish,

    #[error("trace sequence counter overflow")]
    SequenceOverflow,
}

impl AnalysisTrace {
    pub fn new(
        analysis_id: impl Into<String>,
        started_at_unix_ms: u64,
    ) -> Result<Self, TraceError> {
        let analysis_id = analysis_id.into();

        if analysis_id.trim().is_empty() {
            return Err(TraceError::EmptyAnalysisId);
        }

        let mut trace = Self {
            analysis_id,
            started_at_unix_ms,
            finished_at_unix_ms: None,
            events: Vec::new(),
            next_sequence: 0,
        };

        trace.append(
            TraceEventKind::AnalysisStarted,
            started_at_unix_ms,
            None,
            "Analysis started",
            None,
        )?;

        Ok(trace)
    }

    pub fn append(
        &mut self,
        kind: TraceEventKind,
        timestamp_unix_ms: u64,
        stage_id: Option<&str>,
        message: impl Into<String>,
        duration_ms: Option<u64>,
    ) -> Result<u64, TraceError> {
        if self.finished_at_unix_ms.is_some() {
            return Err(TraceError::AlreadyFinished);
        }

        if timestamp_unix_ms < self.started_at_unix_ms {
            return Err(TraceError::TimestampBeforeStart);
        }

        if let Some(last) = self.events.last() {
            if timestamp_unix_ms < last.timestamp_unix_ms {
                return Err(TraceError::NonMonotonicTimestamp);
            }
        }

        let message = message.into();
        if message.trim().is_empty() {
            return Err(TraceError::EmptyMessage);
        }

        let stage_id = match stage_id {
            Some(id) => {
                if id.trim().is_empty() {
                    return Err(TraceError::EmptyStageId);
                }
                Some(id.to_string())
            }
            None => None,
        };

        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(TraceError::SequenceOverflow)?;

        self.events.push(TraceEvent {
            sequence,
            timestamp_unix_ms,
            kind,
            stage_id,
            message,
            duration_ms,
        });

        Ok(sequence)
    }

    pub fn stage_started(
        &mut self,
        stage_id: &str,
        timestamp_unix_ms: u64,
    ) -> Result<u64, TraceError> {
        self.append(
            TraceEventKind::StageStarted,
            timestamp_unix_ms,
            Some(stage_id),
            format!("Stage started: {stage_id}"),
            None,
        )
    }

    pub fn stage_finished(
        &mut self,
        stage_id: &str,
        timestamp_unix_ms: u64,
        duration_ms: u64,
    ) -> Result<u64, TraceError> {
        self.append(
            TraceEventKind::StageFinished,
            timestamp_unix_ms,
            Some(stage_id),
            format!("Stage finished: {stage_id}"),
            Some(duration_ms),
        )
    }

    pub fn stage_failed(
        &mut self,
        stage_id: &str,
        timestamp_unix_ms: u64,
        message: impl Into<String>,
    ) -> Result<u64, TraceError> {
        self.append(
            TraceEventKind::StageFailed,
            timestamp_unix_ms,
            Some(stage_id),
            message,
            None,
        )
    }

    pub fn finish(
        &mut self,
        timestamp_unix_ms: u64,
        message: impl Into<String>,
    ) -> Result<u64, TraceError> {
        if timestamp_unix_ms < self.started_at_unix_ms {
            return Err(TraceError::InvalidFinishTimestamp);
        }

        if let Some(last) = self.events.last() {
            if timestamp_unix_ms < last.timestamp_unix_ms {
                return Err(TraceError::NonMonotonicTimestamp);
            }
        }

        let sequence = self.append(
            TraceEventKind::AnalysisFinished,
            timestamp_unix_ms,
            None,
            message,
            Some(timestamp_unix_ms - self.started_at_unix_ms),
        )?;

        self.finished_at_unix_ms = Some(timestamp_unix_ms);
        Ok(sequence)
    }

    pub fn duration_ms(&self) -> Option<u64> {
        self.finished_at_unix_ms
            .map(|finished| finished - self.started_at_unix_ms)
    }

    pub fn events_for_stage(&self, stage_id: &str) -> Vec<&TraceEvent> {
        self.events
            .iter()
            .filter(|event| event.stage_id.as_deref() == Some(stage_id))
            .collect()
    }

    pub fn validate(&self) -> Result<(), TraceError> {
        if self.analysis_id.trim().is_empty() {
            return Err(TraceError::EmptyAnalysisId);
        }

        for (index, event) in self.events.iter().enumerate() {
            if event.sequence != index as u64 {
                return Err(TraceError::InvalidSequence);
            }

            if event.timestamp_unix_ms < self.started_at_unix_ms {
                return Err(TraceError::TimestampBeforeStart);
            }

            if index > 0
                && event.timestamp_unix_ms
                    < self.events[index - 1].timestamp_unix_ms
            {
                return Err(TraceError::NonMonotonicTimestamp);
            }

            if event.message.trim().is_empty() {
                return Err(TraceError::EmptyMessage);
            }

            if event.stage_id.as_ref().is_some_and(|id| id.trim().is_empty()) {
                return Err(TraceError::EmptyStageId);
            }
        }

        if self.next_sequence != self.events.len() as u64 {
            return Err(TraceError::InvalidSequence);
        }

        if let Some(finished_at) = self.finished_at_unix_ms {
            if finished_at < self.started_at_unix_ms {
                return Err(TraceError::InvalidFinishTimestamp);
            }

            if self.events.last().is_none_or(|event| {
                event.timestamp_unix_ms > finished_at
                    || event.kind != TraceEventKind::AnalysisFinished
            }) {
                return Err(TraceError::EventAfterFinish);
            }
        } else if self.events.iter().any(|event| {
            event.kind == TraceEventKind::AnalysisFinished
        }) {
            return Err(TraceError::EventAfterFinish);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace() -> AnalysisTrace {
        AnalysisTrace::new("analysis-1", 1_000).unwrap()
    }

    #[test]
    fn creates_trace_with_start_event() {
        let trace = trace();

        assert_eq!(trace.events.len(), 1);
        assert_eq!(trace.events[0].kind, TraceEventKind::AnalysisStarted);
        assert!(trace.validate().is_ok());
    }

    #[test]
    fn appends_events_in_sequence() {
        let mut trace = trace();

        let first = trace
            .append(
                TraceEventKind::Custom,
                1_010,
                None,
                "custom event",
                None,
            )
            .unwrap();

        assert_eq!(first, 1);
        assert_eq!(trace.events[1].sequence, 1);
    }

    #[test]
    fn records_stage_lifecycle() {
        let mut trace = trace();

        trace.stage_started("parsing", 1_010).unwrap();
        trace.stage_finished("parsing", 1_050, 40).unwrap();

        let stage_events = trace.events_for_stage("parsing");

        assert_eq!(stage_events.len(), 2);
        assert_eq!(
            stage_events[1].duration_ms,
            Some(40)
        );
    }

    #[test]
    fn rejects_non_monotonic_timestamp() {
        let mut trace = trace();

        trace
            .append(
                TraceEventKind::Custom,
                1_100,
                None,
                "later event",
                None,
            )
            .unwrap();

        assert_eq!(
            trace.append(
                TraceEventKind::Custom,
                1_050,
                None,
                "earlier event",
                None,
            ),
            Err(TraceError::NonMonotonicTimestamp)
        );
    }

    #[test]
    fn finishes_trace() {
        let mut trace = trace();

        trace.finish(1_500, "Analysis completed").unwrap();

        assert_eq!(trace.duration_ms(), Some(500));
        assert!(trace.validate().is_ok());
    }

    #[test]
    fn rejects_events_after_finish() {
        let mut trace = trace();
        trace.finish(1_500, "completed").unwrap();

        assert_eq!(
            trace.append(
                TraceEventKind::Custom,
                1_510,
                None,
                "too late",
                None,
            ),
            Err(TraceError::AlreadyFinished)
        );
    }

    #[test]
    fn rejects_empty_message() {
        let mut trace = trace();

        assert_eq!(
            trace.append(
                TraceEventKind::Custom,
                1_010,
                None,
                " ",
                None,
            ),
            Err(TraceError::EmptyMessage)
        );
    }

    #[test]
    fn rejects_empty_stage_identifier() {
        let mut trace = trace();

        assert_eq!(
            trace.stage_started("", 1_010),
            Err(TraceError::EmptyStageId)
        );
    }

    #[test]
    fn rejects_finish_before_last_event() {
        let mut trace = trace();

        trace
            .append(
                TraceEventKind::Custom,
                1_200,
                None,
                "event",
                None,
            )
            .unwrap();

        assert_eq!(
            trace.finish(1_100, "completed"),
            Err(TraceError::NonMonotonicTimestamp)
        );
    }

    #[test]
    fn detects_corrupted_sequence() {
        let mut trace = trace();
        trace.events[0].sequence = 9;

        assert_eq!(trace.validate(), Err(TraceError::InvalidSequence));
    }
}
