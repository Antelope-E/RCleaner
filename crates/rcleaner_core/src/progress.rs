//! Lock-free cooperative cancellation tokens and progress reporting primitives.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Lock-free cooperative cancellation token shared across worker threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Creates an active (non-cancelled) token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signals cancellation immediately across all cloned handles.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns a cloned handle sharing the same atomic cancellation state.
    pub fn child_clone(&self) -> Self {
        Self {
            cancelled: Arc::clone(&self.cancelled),
        }
    }

    /// Returns `Err(CoreError::Cancelled)` if cancellation has been requested.
    pub fn check(&self) -> CoreResult<()> {
        if self.is_cancelled() {
            Err(CoreError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Logical execution stage emitted in `ProgressEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStage {
    CleanerScan,
    CleanerExecute,
    RegistryOrphanScan,
    RegistryOrphanClean,
    DuplicateWalk,
    DuplicatePartialHash,
    DuplicateFullHash,
    SocialScan,
    AiStorageScan,
    DiskMftScan,
    DiskFastWalk,
    SystemToolsScan,
    WinGetBatchUpgrade,
    HealthCheck,
}

/// Snapshot of progress reported during long-running core operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub stage: ProgressStage,
    pub processed_items: u64,
    pub estimated_total_items: Option<u64>,
    pub scanned_bytes: u64,
    pub current_path_summary: Option<String>,
}

/// Thread-safe callback interface for receiving progress updates from core operations.
pub trait ProgressReporter: Send + Sync {
    fn report(&self, event: ProgressEvent);
}

impl<T: ProgressReporter + ?Sized> ProgressReporter for Arc<T> {
    fn report(&self, event: ProgressEvent) {
        (**self).report(event);
    }
}

/// Default no-op progress reporter for callers that do not display live progress.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgressReporter;

impl ProgressReporter for NoopProgressReporter {
    fn report(&self, _event: ProgressEvent) {}
}

/// Closure adapter implementing `ProgressReporter`.
pub struct ClosureProgressReporter<F> {
    callback: F,
}

impl<F> ClosureProgressReporter<F>
where
    F: Fn(ProgressEvent) + Send + Sync,
{
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> ProgressReporter for ClosureProgressReporter<F>
where
    F: Fn(ProgressEvent) + Send + Sync,
{
    fn report(&self, event: ProgressEvent) {
        (self.callback)(event);
    }
}

/// Convenience constructor wrapping a closure as a `ProgressReporter`.
pub fn progress_reporter_fn<F>(callback: F) -> ClosureProgressReporter<F>
where
    F: Fn(ProgressEvent) + Send + Sync,
{
    ClosureProgressReporter::new(callback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::thread;

    #[test]
    fn cancel_token_propagates_across_threads_immediately() {
        let token = CancelToken::new();
        let child = token.child_clone();
        assert!(!token.is_cancelled());
        assert!(child.check().is_ok());

        let handle = thread::spawn(move || {
            child.cancel();
        });
        handle.join().unwrap();

        assert!(token.is_cancelled());
        assert!(matches!(token.check(), Err(CoreError::Cancelled)));
    }

    #[test]
    fn closure_progress_reporter_captures_events() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let reporter = progress_reporter_fn(move |evt| {
            sink.lock().unwrap().push(evt);
        });

        reporter.report(ProgressEvent {
            stage: ProgressStage::CleanerScan,
            processed_items: 3,
            estimated_total_items: Some(10),
            scanned_bytes: 2048,
            current_path_summary: Some("sandbox/temp".to_string()),
        });

        let captured = events.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].stage, ProgressStage::CleanerScan);
        assert_eq!(captured[0].processed_items, 3);
        assert_eq!(captured[0].scanned_bytes, 2048);
    }
}
