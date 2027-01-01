//! Per-operation observations. No callback, transport body or identity data is retained.
use crate::wire::{Error, Result};
use std::{
    cell::RefCell,
    future::poll_fn,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Stage {
    #[default]
    Starting = 0,
    Storage = 1,
    ReadKit = 2,
    SaveKit = 3,
    RecoveryHistory = 4,
    Membership = 5,
    Register = 6,
    Takeover = 7,
    Commit = 8,
    ServiceRead = 9,
    ServiceAction = 10,
    ServiceManagement = 11,
    Rename = 12,
    Pairing = 13,
}
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Outcome {
    #[default]
    Running = 0,
    Complete = 1,
    Failed = 2,
    Cancelled = 3,
    Partial = 4,
}
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Action {
    #[default]
    None = 0,
    RetryRead = 1,
    Refresh = 2,
    Review = 3,
    CheckStorage = 4,
}
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cause {
    #[default]
    None = 0,
    Invalid = 1,
    Denied = 2,
    Storage = 3,
    Offline = 4,
    Unsupported = 5,
    Conflict = 6,
    Entropy = 7,
    Throttled = 8,
    TimedOut = 9,
}
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Expiry {
    #[default]
    None = 0,
    History = 1,
    Session = 2,
    Pairing = 3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub stage: Stage,
    pub outcome: Outcome,
    pub cause: Cause,
    pub action: Action,
    pub verified_pages: u32,
    pub retry_after: Duration,
    pub expiry: Expiry,
    pub remaining: Option<Duration>,
}

#[derive(Default)]
struct State {
    view: Snapshot,
    deadline: Option<Instant>,
    retry_at: Option<Instant>,
    reconcile: bool,
    partial: bool,
}
impl State {
    fn snapshot(&self, now: Instant) -> Snapshot {
        Snapshot {
            remaining: self.deadline.map(|d| d.saturating_duration_since(now)),
            retry_after: self
                .retry_at
                .map(|d| d.saturating_duration_since(now))
                .unwrap_or_default(),
            ..self.view
        }
    }
    fn failure(&mut self, error: &Error) {
        self.view.cause = match error {
            Error::Invalid => Cause::Invalid,
            Error::Storage => Cause::Storage,
            Error::Conflict => Cause::Conflict,
            Error::Denied => Cause::Denied,
            Error::Unsupported => Cause::Unsupported,
            Error::Entropy => Cause::Entropy,
            Error::Offline if matches!(self.view.cause, Cause::Throttled | Cause::TimedOut) => {
                self.view.cause
            }
            Error::Offline => Cause::Offline,
        };
        if matches!(error, Error::Offline) {
            self.retry_at
                .get_or_insert_with(|| Instant::now() + Duration::from_secs(5));
        } else {
            self.retry_at = None;
        }
        self.view.action = match error {
            Error::Storage => Action::CheckStorage,
            Error::Conflict => Action::Review,
            _ if self.reconcile => Action::Refresh,
            Error::Offline
                if matches!(
                    self.view.stage,
                    Stage::Membership | Stage::RecoveryHistory | Stage::ServiceRead
                ) =>
            {
                Action::RetryRead
            }
            _ => Action::None,
        };
    }
}

#[derive(Clone, Default)]
pub struct Progress(Arc<Mutex<State>>);
impl Progress {
    fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(|poison| poison.into_inner()))
    }
    // Background transport polls have their own scope. Propagate the original
    // deadline only when this job actually consumes the failed response.
    #[cfg(all(feature = "native", tessera_platform))]
    pub(crate) fn propagate_failure(&self) {
        let (cause, retry_at) = self.update(|s| (s.view.cause, s.retry_at));
        update(|s| {
            s.view.cause = cause;
            s.retry_at = retry_at;
        });
    }
    /// Reading never drives the future or consumes its result.
    pub fn snapshot(&self) -> Snapshot {
        self.update(|s| s.snapshot(Instant::now()))
    }
}

// Install only during an individual poll. No active scope crosses a suspension.
// Restore outer scopes on nested polls and unwinding, including on another executor thread.
thread_local! {static ACTIVE:RefCell<Option<Progress>>=const {RefCell::new(None)};}
struct Scope(Option<Progress>);
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.set(self.0.take());
    }
}
fn update(f: impl FnOnce(&mut State)) {
    ACTIVE.with_borrow(|active| {
        if let Some(p) = active {
            p.update(f)
        }
    });
}

pub(crate) struct Monitor(Progress);
pub(crate) fn monitor() -> (Progress, Monitor) {
    let p = Progress::default();
    (p.clone(), Monitor(p))
}

/// Wrap exactly one SDK operation. Drop the returned future to stop waiting.
///
/// ```
/// use tessera::{client::{Client, Transport}, operation::{observe, Outcome}, wire::Result};
///
/// async fn refresh(client: &mut Client<impl Transport>) -> Result<()> {
///     let (progress, task) = observe(client.resume());
///     assert_eq!(progress.snapshot().outcome, Outcome::Running);
///     let result = task.await;
///     let status = progress.snapshot();
///     assert_ne!(status.outcome, Outcome::Running);
///     result
/// }
/// ```
pub fn observe<T>(
    future: impl Future<Output = Result<T>>,
) -> (Progress, impl Future<Output = Result<T>>) {
    let (progress, monitor) = monitor();
    (progress, monitor.track(future))
}
impl Monitor {
    #[cfg(feature = "native")]
    pub(crate) fn failed(self, error: &Error) {
        self.0.update(|s| {
            s.failure(error);
            s.view.outcome = Outcome::Failed;
        });
    }
    pub(crate) async fn track<T>(self, future: impl Future<Output = Result<T>>) -> Result<T> {
        let mut future = std::pin::pin!(future);
        let result = poll_fn(|cx| {
            let _scope = Scope(ACTIVE.replace(Some(self.0.clone())));
            future.as_mut().poll(cx)
        })
        .await;
        self.0.update(|s| {
            s.deadline = None;
            s.view.expiry = Expiry::None;
            s.view.outcome = match &result {
                Ok(_) if s.partial => Outcome::Partial,
                Ok(_) => {
                    s.view.cause = Cause::None;
                    s.retry_at = None;
                    Outcome::Complete
                }
                Err(e) => {
                    s.failure(e);
                    Outcome::Failed
                }
            };
        });
        result
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        self.0.update(|s| {
            if s.view.outcome == Outcome::Running {
                s.view.outcome = Outcome::Cancelled;
                s.view.action = if s.reconcile {
                    Action::Refresh
                } else {
                    Action::None
                };
                s.deadline = None;
                s.view.expiry = Expiry::None;
            }
        });
    }
}

pub(crate) fn stage(stage: Stage) {
    update(|s| {
        s.view.stage = stage;
        s.deadline = None;
        s.view.expiry = Expiry::None;
    });
}
pub(crate) fn expiring(stage_id: Stage, kind: Expiry, deadline: Instant) {
    update(|s| {
        s.view.stage = stage_id;
        s.view.expiry = kind;
        s.deadline = Some(deadline);
    });
}
pub(crate) fn verified_page() {
    update(|s| s.view.verified_pages = s.view.verified_pages.saturating_add(1));
}
pub(crate) fn reconcile() {
    update(|s| s.reconcile = true);
}
#[cfg(all(feature = "native", tessera_platform))]
pub(crate) fn partial(error: &Error) {
    update(|s| {
        s.failure(error);
        s.partial = true;
    });
}
pub(crate) fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        update(|s| s.view.cause = Cause::TimedOut);
        return Err(Error::Offline);
    }
    Ok(())
}

/// Map the provider response without storing raw headers. Optional Retry-After
/// accepts delta seconds only. The result never authorizes automatic replay.
pub fn http_status(status: u16, retry_after: Option<&str>) -> Result<()> {
    use Error::*;
    match status {
        200 => Ok(()),
        401 | 403 => Err(Denied),
        404 => Err(Unsupported),
        408 | 429 | 500..=599 => {
            let seconds = retry_after
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_default()
                .clamp(if status == 429 { 60 } else { 5 }, 86400);
            update(|s| {
                s.retry_at = Some(Instant::now() + Duration::from_secs(seconds));
                if status == 429 {
                    s.view.cause = Cause::Throttled;
                }
            });
            Err(Offline)
        }
        _ => Err(Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};
    #[test]
    fn executor_migration_keeps_one_operation_scope() {
        let (progress, job) = observe(async {
            stage(Stage::Membership);
            let mut first = true;
            poll_fn(|_| {
                if std::mem::take(&mut first) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            verified_page();
            Err::<(), _>(Error::Conflict)
        });
        let mut job = Box::pin(job);
        assert!(
            job.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        std::thread::spawn(move || assert_eq!(run(job), Err(Error::Conflict)))
            .join()
            .unwrap();
        let s = progress.snapshot();
        assert_eq!(s.stage, Stage::Membership);
        assert_eq!(s.verified_pages, 1);
        assert_eq!(s.action, Action::Review);
        assert_eq!(s.cause, Cause::Conflict);
    }
    fn run<F: Future>(future: F) -> F::Output {
        let Poll::Ready(result) =
            std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("fixture did not complete")
        };
        result
    }
    #[test]
    fn retry_is_bounded_and_never_replays_pending_writes() {
        for (status, header, seconds, cause) in [
            (429, Some("120"), 120, Cause::Throttled),
            (429, Some("0"), 60, Cause::Throttled),
            (429, Some("garbage"), 60, Cause::Throttled),
            (503, Some("86401"), 86400, Cause::Offline),
            (503, Some("-10"), 5, Cause::Offline),
            (503, None, 5, Cause::Offline),
        ] {
            let (progress, future) = observe(async {
                stage(Stage::Membership);
                http_status(status, header)
            });
            assert_eq!(run(future), Err(Error::Offline));
            let s = progress.snapshot();
            assert_eq!(s.outcome, Outcome::Failed);
            assert_eq!(s.action, Action::RetryRead);
            assert_eq!(s.cause, cause);
            assert!(
                s.retry_after <= Duration::from_secs(seconds)
                    && s.retry_after > Duration::from_secs(seconds - 1)
            );
            assert_eq!(
                progress.update(|s| s
                    .snapshot(Instant::now() + Duration::from_secs(seconds))
                    .retry_after),
                Duration::ZERO
            );
        }
        let (progress, future) = observe(async {
            stage(Stage::Commit);
            reconcile();
            http_status(429, None)
        });
        assert_eq!(run(future), Err(Error::Offline));
        assert_eq!(progress.snapshot().action, Action::Refresh);
        for (status, cause) in [
            (401, Cause::Denied),
            (404, Cause::Unsupported),
            (413, Cause::Invalid),
            (302, Cause::Invalid),
        ] {
            let (progress, future) = observe(async {
                stage(Stage::RecoveryHistory);
                http_status(status, Some("120"))
            });
            assert!(run(future).is_err());
            assert_eq!(progress.snapshot().cause, cause);
            assert_eq!(progress.snapshot().action, Action::None);
            assert_eq!(progress.snapshot().retry_after, Duration::ZERO);
        }
    }
    #[test]
    fn suspension_is_isolated_and_drop_preserves_reconciliation() {
        let (p, job) = observe(async {
            expiring(
                Stage::Takeover,
                Expiry::History,
                Instant::now() + Duration::from_secs(9),
            );
            reconcile();
            std::future::pending::<Result<()>>().await
        });
        let mut job = Box::pin(job);
        assert!(
            job.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let s = p.snapshot();
        assert_eq!(s.outcome, Outcome::Running);
        assert_eq!(s.expiry, Expiry::History);
        assert!(s.remaining.is_some_and(|r| !r.is_zero()));
        stage(Stage::Rename);
        let (outer, job2) = observe(async {
            stage(Stage::Membership);
            let (inner, nested) = observe(async {
                stage(Stage::ReadKit);
                Err::<(), _>(Error::Invalid)
            });
            assert!(run(nested).is_err());
            verified_page();
            assert_eq!(inner.snapshot().verified_pages, 0);
            Ok(())
        });
        run(job2).unwrap();
        assert_eq!(outer.snapshot().stage, Stage::Membership);
        assert_eq!(outer.snapshot().verified_pages, 1);
        assert_eq!(p.snapshot().stage, Stage::Takeover);
        drop(job);
        assert_eq!(p.snapshot().outcome, Outcome::Cancelled);
        assert_eq!(p.snapshot().action, Action::Refresh);
        assert!(p.snapshot().remaining.is_none());
        let (unstarted, never) = observe(async { Ok(()) });
        drop(never);
        assert_eq!(unstarted.snapshot().outcome, Outcome::Cancelled);
    }
    #[test]
    fn elapsed_budget_is_distinct_from_denial() {
        let (p, job) = observe(async {
            let deadline = Instant::now();
            expiring(Stage::Membership, Expiry::History, deadline);
            check_deadline(deadline)
        });
        assert_eq!(run(job), Err(Error::Offline));
        assert_eq!(p.snapshot().cause, Cause::TimedOut);
        assert_eq!(p.snapshot().action, Action::RetryRead);
    }
}
