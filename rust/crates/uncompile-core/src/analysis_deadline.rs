use crate::analysis_cancellation::{
    CancellationReason,
    CancellationToken,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors produced by deadline operations.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DeadlineError {
    #[error("deadline duration is too large")]
    DurationOverflow,

    #[error("deadline timestamp is invalid")]
    InvalidTimestamp,
}

/// A monotonic deadline for an analysis operation.
///
/// The deadline uses `Instant` so wall-clock changes cannot extend or
/// shorten an active operation.
#[derive(Clone, Debug)]
pub struct AnalysisDeadline {
    started_at: Instant,
    expires_at: Instant,
}

impl AnalysisDeadline {
    /// Creates a deadline relative to the current monotonic clock.
    pub fn after(duration: Duration) -> Result<Self, DeadlineError> {
        let started_at = Instant::now();
        let expires_at = started_at
            .checked_add(duration)
            .ok_or(DeadlineError::DurationOverflow)?;

        Ok(Self {
            started_at,
            expires_at,
        })
    }

    /// Creates a deadline that expires immediately.
    pub fn immediate() -> Self {
        let now = Instant::now();

        Self {
            started_at: now,
            expires_at: now,
        }
    }

    /// Returns true once the deadline has expired.
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    /// Returns the remaining time, or zero after expiration.
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }

    /// Returns the configured deadline duration.
    pub fn duration(&self) -> Duration {
        self.expires_at
            .saturating_duration_since(self.started_at)
    }

    /// Checks expiration and requests cancellation when necessary.
    ///
    /// An already-cancelled token retains its original reason.
    pub fn enforce(
        &self,
        token: &CancellationToken,
    ) -> Result<(), crate::analysis_cancellation::CancellationError> {
        if self.is_expired() {
            token.cancel(CancellationReason::DeadlineExceeded);
        }

        token.check_cancelled()
    }
}

/// Serializable wall-clock deadline metadata.
///
/// This type is intended for reports and checkpoints. It is not used
/// for enforcing runtime deadlines because wall clocks can change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlineMetadata {
    pub created_unix_ms: u64,
    pub expires_unix_ms: u64,
}

impl DeadlineMetadata {
    /// Creates metadata from a duration and the current system clock.
    pub fn after(duration: Duration) -> Result<Self, DeadlineError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DeadlineError::InvalidTimestamp)?;

        let created_unix_ms = u64::try_from(now.as_millis())
            .map_err(|_| DeadlineError::InvalidTimestamp)?;

        let duration_ms = u64::try_from(duration.as_millis())
            .map_err(|_| DeadlineError::DurationOverflow)?;

        let expires_unix_ms = created_unix_ms
            .checked_add(duration_ms)
            .ok_or(DeadlineError::DurationOverflow)?;

        Ok(Self {
            created_unix_ms,
            expires_unix_ms,
        })
    }

    /// Returns true if the recorded deadline has passed.
    pub fn is_expired_at(&self, unix_ms: u64) -> bool {
        unix_ms >= self.expires_unix_ms
    }

    /// Returns the remaining milliseconds at a supplied timestamp.
    pub fn remaining_ms_at(&self, unix_ms: u64) -> u64 {
        self.expires_unix_ms.saturating_sub(unix_ms)
    }

    /// Validates the metadata.
    pub fn validate(&self) -> Result<(), DeadlineError> {
        if self.expires_unix_ms < self.created_unix_ms {
            return Err(DeadlineError::InvalidTimestamp);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_has_initial_remaining_time() {
        let deadline = AnalysisDeadline::after(Duration::from_secs(10))
            .unwrap();

        assert!(!deadline.is_expired());
        assert!(deadline.remaining() <= Duration::from_secs(10));
        assert!(deadline.remaining() > Duration::ZERO);
    }

    #[test]
    fn immediate_deadline_is_expired() {
        let deadline = AnalysisDeadline::immediate();

        assert!(deadline.is_expired());
        assert_eq!(deadline.remaining(), Duration::ZERO);
    }

    #[test]
    fn deadline_duration_is_preserved() {
        let deadline = AnalysisDeadline::after(Duration::from_secs(5))
            .unwrap();

        assert_eq!(deadline.duration(), Duration::from_secs(5));
    }

    #[test]
    fn expired_deadline_cancels_token() {
        let deadline = AnalysisDeadline::immediate();
        let token = CancellationToken::new();

        let result = deadline.enforce(&token);

        assert!(result.is_err());
        assert_eq!(
            token.reason(),
            Some(CancellationReason::DeadlineExceeded)
        );
    }

    #[test]
    fn active_deadline_does_not_cancel_token() {
        let deadline = AnalysisDeadline::after(Duration::from_secs(30))
            .unwrap();
        let token = CancellationToken::new();

        assert!(deadline.enforce(&token).is_ok());
        assert!(!token.is_cancelled());
    }

    #[test]
    fn existing_cancellation_reason_is_preserved() {
        let deadline = AnalysisDeadline::immediate();
        let token = CancellationToken::new();

        token.cancel(CancellationReason::UserRequested);

        let _ = deadline.enforce(&token);

        assert_eq!(
            token.reason(),
            Some(CancellationReason::UserRequested)
        );
    }

    #[test]
    fn metadata_tracks_expiration() {
        let metadata = DeadlineMetadata {
            created_unix_ms: 1_000,
            expires_unix_ms: 5_000,
        };

        assert!(metadata.validate().is_ok());
        assert!(!metadata.is_expired_at(4_999));
        assert!(metadata.is_expired_at(5_000));
        assert_eq!(metadata.remaining_ms_at(2_000), 3_000);
        assert_eq!(metadata.remaining_ms_at(6_000), 0);
    }

    #[test]
    fn metadata_rejects_reversed_timestamps() {
        let metadata = DeadlineMetadata {
            created_unix_ms: 5_000,
            expires_unix_ms: 4_000,
        };

        assert_eq!(
            metadata.validate(),
            Err(DeadlineError::InvalidTimestamp)
        );
    }
}
