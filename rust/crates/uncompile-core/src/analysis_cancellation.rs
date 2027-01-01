use serde::{Deserialize, Serialize};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use thiserror::Error;

/// Why an analysis operation was cancelled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancellationReason {
    UserRequested,
    DeadlineExceeded,
    ResourceLimit,
    ParentCancelled,
    Shutdown,
    Other(String),
}

/// Error returned when a cancelled operation is checked.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("analysis cancelled: {reason:?}")]
pub struct CancellationError {
    pub reason: CancellationReason,
}

impl CancellationError {
    pub fn reason(&self) -> &CancellationReason {
        &self.reason
    }
}

/// Shared cooperative cancellation token.
///
/// Clones refer to the same cancellation state. Cancellation is one-shot:
/// once cancelled, a token cannot be reset.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    reason: Arc<Mutex<Option<CancellationReason>>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Creates a new active cancellation token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            reason: Arc::new(Mutex::new(None)),
        }
    }

    /// Requests cancellation.
    ///
    /// Returns true only for the first successful cancellation request.
    pub fn cancel(&self, reason: CancellationReason) -> bool {
        let mut stored_reason = self
            .reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if self.cancelled.load(Ordering::Relaxed) {
            return false;
        }

        *stored_reason = Some(reason);
        self.cancelled.store(true, Ordering::Release);
        true
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Returns the cancellation reason, if cancellation was requested.
    pub fn reason(&self) -> Option<CancellationReason> {
        if !self.is_cancelled() {
            return None;
        }

        self.reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Checks whether the operation should continue.
    pub fn check_cancelled(&self) -> Result<(), CancellationError> {
        match self.reason() {
            Some(reason) => Err(CancellationError { reason }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_token_is_active() {
        let token = CancellationToken::new();

        assert!(!token.is_cancelled());
        assert_eq!(token.reason(), None);
        assert!(token.check_cancelled().is_ok());
    }

    #[test]
    fn cancellation_stores_reason() {
        let token = CancellationToken::new();

        assert!(token.cancel(CancellationReason::UserRequested));
        assert!(token.is_cancelled());
        assert_eq!(
            token.reason(),
            Some(CancellationReason::UserRequested)
        );
    }

    #[test]
    fn cloned_tokens_share_state() {
        let original = CancellationToken::new();
        let clone = original.clone();

        assert!(clone.cancel(CancellationReason::Shutdown));
        assert!(original.is_cancelled());
        assert_eq!(
            original.reason(),
            Some(CancellationReason::Shutdown)
        );
    }

    #[test]
    fn first_cancellation_reason_wins() {
        let token = CancellationToken::new();

        assert!(token.cancel(CancellationReason::ResourceLimit));
        assert!(!token.cancel(CancellationReason::Shutdown));

        assert_eq!(
            token.reason(),
            Some(CancellationReason::ResourceLimit)
        );
    }

    #[test]
    fn check_returns_cancellation_error() {
        let token = CancellationToken::new();
        token.cancel(CancellationReason::DeadlineExceeded);

        let error = token.check_cancelled().unwrap_err();

        assert_eq!(
            error.reason(),
            &CancellationReason::DeadlineExceeded
        );
    }

    #[test]
    fn concurrent_cancellation_preserves_one_reason() {
        let token = CancellationToken::new();

        let first = token.clone();
        let second = token.clone();

        let a = std::thread::spawn(move || {
            first.cancel(CancellationReason::UserRequested)
        });

        let b = std::thread::spawn(move || {
            second.cancel(CancellationReason::Shutdown)
        });

        let results = [a.join().unwrap(), b.join().unwrap()];

        assert_eq!(results.iter().filter(|&&value| value).count(), 1);
        assert!(token.is_cancelled());
        assert!(token.reason().is_some());
    }
}
