use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisEventKind {
    SessionStarted,
    StageStarted,
    StageCompleted,
    StageFailed,
    FindingDiscovered,
    WarningReported,
    ErrorReported,
    ProgressUpdated,
    SessionCompleted,
    SessionCancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisEvent {
    pub sequence: u64,
    pub session_id: String,
    pub timestamp: String,
    pub kind: AnalysisEventKind,
    pub stage_id: Option<String>,
    pub message: String,
    pub progress_percent: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisEventError {
    EmptySessionId,
    EmptyMessage,
    InvalidProgress,
    SequenceOverflow,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisEventLog {
    session_id: String,
    events: Vec<AnalysisEvent>,
    next_sequence: u64,
}

impl AnalysisEvent {
    pub fn new(
        sequence: u64,
        session_id: impl Into<String>,
        timestamp: impl Into<String>,
        kind: AnalysisEventKind,
        message: impl Into<String>,
    ) -> Result<Self, AnalysisEventError> {
        let session_id = session_id.into();
        let message = message.into();

        if session_id.trim().is_empty() {
            return Err(AnalysisEventError::EmptySessionId);
        }

        if message.trim().is_empty() {
            return Err(AnalysisEventError::EmptyMessage);
        }

        Ok(Self {
            sequence,
            session_id,
            timestamp: timestamp.into(),
            kind,
            stage_id: None,
            message,
            progress_percent: None,
        })
    }

    pub fn with_stage(mut self, stage_id: impl Into<String>) -> Self {
        self.stage_id = Some(stage_id.into());
        self
    }

    pub fn with_progress(
        mut self,
        progress: u8,
    ) -> Result<Self, AnalysisEventError> {
        if progress > 100 {
            return Err(AnalysisEventError::InvalidProgress);
        }

        self.progress_percent = Some(progress);
        Ok(self)
    }
}

impl AnalysisEventLog {
    pub fn new(session_id: impl Into<String>) -> Result<Self, AnalysisEventError> {
        let session_id = session_id.into();

        if session_id.trim().is_empty() {
            return Err(AnalysisEventError::EmptySessionId);
        }

        Ok(Self {
            session_id,
            events: Vec::new(),
            next_sequence: 0,
        })
    }

    pub fn push(
        &mut self,
        timestamp: impl Into<String>,
        kind: AnalysisEventKind,
        message: impl Into<String>,
    ) -> Result<&AnalysisEvent, AnalysisEventError> {
        let sequence = self.next_sequence;

        let next_sequence = sequence
            .checked_add(1)
            .ok_or(AnalysisEventError::SequenceOverflow)?;

        let event = AnalysisEvent::new(
            sequence,
            self.session_id.clone(),
            timestamp,
            kind,
            message,
        )?;

        self.events.push(event);
        self.next_sequence = next_sequence;

        Ok(self.events.last().expect("event was just inserted"))
    }

    pub fn push_stage(
        &mut self,
        timestamp: impl Into<String>,
        kind: AnalysisEventKind,
        stage_id: impl Into<String>,
        message: impl Into<String>,
    ) -> Result<&AnalysisEvent, AnalysisEventError> {
        let sequence = self.next_sequence;

        let next_sequence = sequence
            .checked_add(1)
            .ok_or(AnalysisEventError::SequenceOverflow)?;

        let stage_id = stage_id.into();

        if stage_id.trim().is_empty() {
            return Err(AnalysisEventError::EmptyMessage);
        }

        let event = AnalysisEvent::new(
            sequence,
            self.session_id.clone(),
            timestamp,
            kind,
            message,
        )?
        .with_stage(stage_id);

        self.events.push(event);
        self.next_sequence = next_sequence;

        Ok(self.events.last().expect("event was just inserted"))
    }

    pub fn push_progress(
        &mut self,
        timestamp: impl Into<String>,
        progress: u8,
    ) -> Result<&AnalysisEvent, AnalysisEventError> {
        let sequence = self.next_sequence;

        let next_sequence = sequence
            .checked_add(1)
            .ok_or(AnalysisEventError::SequenceOverflow)?;

        let event = AnalysisEvent::new(
            sequence,
            self.session_id.clone(),
            timestamp,
            AnalysisEventKind::ProgressUpdated,
            "Analysis progress updated",
        )?
        .with_progress(progress)?;

        self.events.push(event);
        self.next_sequence = next_sequence;

        Ok(self.events.last().expect("event was just inserted"))
    }

    pub fn events(&self) -> &[AnalysisEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn events_of_kind(
        &self,
        kind: AnalysisEventKind,
    ) -> Vec<&AnalysisEvent> {
        self.events
            .iter()
            .filter(|event| event.kind == kind)
            .collect()
    }

    pub fn validate(&self) -> bool {
        if self.session_id.trim().is_empty() {
            return false;
        }

        self.events.iter().enumerate().all(|(index, event)| {
            event.session_id == self.session_id
                && event.sequence == index as u64
                && !event.message.trim().is_empty()
                && event
                    .progress_percent
                    .is_none_or(|progress| progress <= 100)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> AnalysisEventLog {
        AnalysisEventLog::new("session-001").unwrap()
    }

    #[test]
    fn records_events_in_sequence() {
        let mut log = log();

        log.push(
            "2027-01-01T10:00:00Z",
            AnalysisEventKind::SessionStarted,
            "Started",
        ).unwrap();

        log.push(
            "2027-01-01T10:00:01Z",
            AnalysisEventKind::StageStarted,
            "Identifying binary",
        ).unwrap();

        assert_eq!(log.events()[0].sequence, 0);
        assert_eq!(log.events()[1].sequence, 1);
    }

    #[test]
    fn records_stage_events() {
        let mut log = log();

        let event = log.push_stage(
            "2027-01-01T10:00:00Z",
            AnalysisEventKind::StageStarted,
            "headers",
            "Parsing headers",
        ).unwrap();

        assert_eq!(event.stage_id.as_deref(), Some("headers"));
    }

    #[test]
    fn records_progress() {
        let mut log = log();

        let event = log.push_progress(
            "2027-01-01T10:00:00Z",
            75,
        ).unwrap();

        assert_eq!(event.progress_percent, Some(75));
    }

    #[test]
    fn rejects_invalid_progress() {
        let event = AnalysisEvent::new(
            0,
            "session-001",
            "now",
            AnalysisEventKind::ProgressUpdated,
            "Progress",
        ).unwrap();

        assert_eq!(
            event.with_progress(101),
            Err(AnalysisEventError::InvalidProgress)
        );
    }

    #[test]
    fn filters_events_by_kind() {
        let mut log = log();

        log.push("now", AnalysisEventKind::StageStarted, "A").unwrap();
        log.push("now", AnalysisEventKind::StageStarted, "B").unwrap();
        log.push("now", AnalysisEventKind::StageCompleted, "C").unwrap();

        assert_eq!(
            log.events_of_kind(AnalysisEventKind::StageStarted).len(),
            2
        );
    }

    #[test]
    fn rejects_empty_session_id() {
        assert_eq!(
            AnalysisEventLog::new(" "),
            Err(AnalysisEventError::EmptySessionId)
        );
    }

    #[test]
    fn validates_event_log() {
        let mut log = log();

        log.push("now", AnalysisEventKind::SessionStarted, "Started").unwrap();

        assert!(log.validate());
    }

    #[test]
    fn supports_serialization() {
        let mut log = log();

        log.push("now", AnalysisEventKind::SessionStarted, "Started").unwrap();

        let json = serde_json::to_string(&log).unwrap();
        let restored: AnalysisEventLog =
            serde_json::from_str(&json).unwrap();

        assert_eq!(log.events(), restored.events());
        assert!(restored.validate());
    }
}
