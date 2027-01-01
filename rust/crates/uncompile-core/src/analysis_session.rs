use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisSessionStatus {
    Created,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    pub timestamp: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisSession {
    pub id: String,
    pub binary_id: String,
    pub status: AnalysisSessionStatus,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub events: Vec<SessionEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    EmptyIdentifier,
    InvalidTransition {
        current: AnalysisSessionStatus,
        requested: AnalysisSessionStatus,
    },
    AlreadyFinished,
}

impl AnalysisSession {
    pub fn new(
        id: impl Into<String>,
        binary_id: impl Into<String>,
        created_at: impl Into<String>,
    ) -> Result<Self, SessionError> {
        let id = id.into();
        let binary_id = binary_id.into();

        if id.trim().is_empty() || binary_id.trim().is_empty() {
            return Err(SessionError::EmptyIdentifier);
        }

        Ok(Self {
            id,
            binary_id,
            status: AnalysisSessionStatus::Created,
            created_at: created_at.into(),
            started_at: None,
            finished_at: None,
            error: None,
            events: Vec::new(),
        })
    }

    pub fn start(
        &mut self,
        timestamp: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.transition(AnalysisSessionStatus::Running)?;

        let timestamp = timestamp.into();
        self.started_at = Some(timestamp.clone());
        self.record_event(timestamp, "Analysis started");

        Ok(())
    }

    pub fn complete(
        &mut self,
        timestamp: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.transition(AnalysisSessionStatus::Completed)?;

        let timestamp = timestamp.into();
        self.finished_at = Some(timestamp.clone());
        self.record_event(timestamp, "Analysis completed");

        Ok(())
    }

    pub fn fail(
        &mut self,
        timestamp: impl Into<String>,
        error: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.transition(AnalysisSessionStatus::Failed)?;

        let timestamp = timestamp.into();
        let error = error.into();

        self.error = Some(error.clone());
        self.finished_at = Some(timestamp.clone());
        self.record_event(timestamp, format!("Analysis failed: {error}"));

        Ok(())
    }

    pub fn cancel(
        &mut self,
        timestamp: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.transition(AnalysisSessionStatus::Cancelled)?;

        let timestamp = timestamp.into();
        self.finished_at = Some(timestamp.clone());
        self.record_event(timestamp, "Analysis cancelled");

        Ok(())
    }

    pub fn record_event(
        &mut self,
        timestamp: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.events.push(SessionEvent {
            timestamp: timestamp.into(),
            message: message.into(),
        });
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status,
            AnalysisSessionStatus::Completed
                | AnalysisSessionStatus::Failed
                | AnalysisSessionStatus::Cancelled
        )
    }

    fn transition(
        &mut self,
        requested: AnalysisSessionStatus,
    ) -> Result<(), SessionError> {
        let allowed = matches!(
            (self.status, requested),
            (
                AnalysisSessionStatus::Created,
                AnalysisSessionStatus::Running
            ) | (
                AnalysisSessionStatus::Created,
                AnalysisSessionStatus::Cancelled
            ) | (
                AnalysisSessionStatus::Running,
                AnalysisSessionStatus::Completed
            ) | (
                AnalysisSessionStatus::Running,
                AnalysisSessionStatus::Failed
            ) | (
                AnalysisSessionStatus::Running,
                AnalysisSessionStatus::Cancelled
            )
        );

        if !allowed {
            return Err(if self.is_terminal() {
                SessionError::AlreadyFinished
            } else {
                SessionError::InvalidTransition {
                    current: self.status,
                    requested,
                }
            });
        }

        self.status = requested;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> AnalysisSession {
        AnalysisSession::new("session-1", "binary-1", "2027-01-01T10:00:00Z")
            .unwrap()
    }

    #[test]
    fn creates_session() {
        let session = session();

        assert_eq!(session.status, AnalysisSessionStatus::Created);
        assert!(!session.is_terminal());
    }

    #[test]
    fn starts_and_completes_session() {
        let mut session = session();

        session.start("2027-01-01T10:01:00Z").unwrap();
        session.complete("2027-01-01T10:02:00Z").unwrap();

        assert_eq!(session.status, AnalysisSessionStatus::Completed);
        assert!(session.is_terminal());
        assert_eq!(session.events.len(), 2);
    }

    #[test]
    fn records_failure() {
        let mut session = session();

        session.start("2027-01-01T10:01:00Z").unwrap();
        session
            .fail("2027-01-01T10:02:00Z", "Invalid binary")
            .unwrap();

        assert_eq!(session.status, AnalysisSessionStatus::Failed);
        assert_eq!(
            session.error.as_deref(),
            Some("Invalid binary")
        );
    }

    #[test]
    fn cancellation_is_terminal() {
        let mut session = session();

        session.cancel("2027-01-01T10:01:00Z").unwrap();

        assert_eq!(session.status, AnalysisSessionStatus::Cancelled);
        assert!(session.is_terminal());
    }

    #[test]
    fn rejects_completion_before_start() {
        let mut session = session();

        assert!(matches!(
            session.complete("2027-01-01T10:01:00Z"),
            Err(SessionError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn rejects_second_terminal_transition() {
        let mut session = session();

        session.start("2027-01-01T10:01:00Z").unwrap();
        session.complete("2027-01-01T10:02:00Z").unwrap();

        assert_eq!(
            session.cancel("2027-01-01T10:03:00Z"),
            Err(SessionError::AlreadyFinished)
        );
    }

    #[test]
    fn rejects_empty_identifiers() {
        assert_eq!(
            AnalysisSession::new("", "binary-1", "now"),
            Err(SessionError::EmptyIdentifier)
        );
    }

    #[test]
    fn supports_serialization() {
        let mut session = session();
        session.start("2027-01-01T10:01:00Z").unwrap();

        let json = serde_json::to_string(&session).unwrap();
        let restored: AnalysisSession =
            serde_json::from_str(&json).unwrap();

        assert_eq!(session, restored);
    }
}
