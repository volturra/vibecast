//! Credentials that expire and are refreshed while requests use them.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

/// How long [`Refreshable::refresh_early`] waits. The refresh itself continues,
/// and later requests use its result.
pub const EARLY_REFRESH_TIMEOUT: Duration = Duration::from_secs(3);
/// How long [`Refreshable::refresh_early`] leaves a value alone after a failed
/// or stalled refresh.
const EARLY_REFRESH_RETRY_DELAY: Duration = Duration::from_secs(30);

/// The boxed future a `fetch` closure returns when its type has to be written
/// out.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A credential that a service replaces from time to time.
pub struct Refreshable<T> {
    value: StdMutex<T>,
    /// Held across a refresh, so that concurrent callers share one. When the
    /// last one failed, callers that were waiting for it share the failure too.
    failed_at: Mutex<Option<Instant>>,
    /// When an early refresh last took too long.
    stalled_at: StdMutex<Option<Instant>>,
}

impl<T: Clone + Send + 'static> Refreshable<T> {
    /// Hold a credential.
    #[must_use]
    pub fn new(value: T) -> Arc<Self> {
        Arc::new(Self {
            value: StdMutex::new(value),
            failed_at: Mutex::new(None),
            stalled_at: StdMutex::new(None),
        })
    }

    fn value(&self) -> MutexGuard<'_, T> {
        self.value.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The current credential.
    #[must_use]
    pub fn current(&self) -> T {
        self.value().clone()
    }

    /// Replace the credential through `fetch` if it is `stale`. Returns `false`
    /// if that failed and it is still stale. The refresh runs in its own task:
    /// a cancelled caller must not lose a credential that the service has
    /// already replaced on its side.
    ///
    /// `fetch` must end by itself, for example through a request timeout: other
    /// refreshes of the credential wait for it.
    pub async fn refresh<F>(
        self: &Arc<Self>,
        stale: impl Fn(&T) -> bool + Send + 'static,
        fetch: impl FnOnce(T) -> F + Send + 'static,
    ) -> bool
    where
        F: Future<Output = Option<T>> + Send,
    {
        self.refresh_unless_failed_since(Instant::now(), stale, fetch)
            .await
    }

    /// Like [`refresh`](Self::refresh), for a credential that may still be
    /// accepted: waits only for a short time, and does nothing soon after a
    /// failed or stalled refresh.
    pub async fn refresh_early<F>(
        self: &Arc<Self>,
        stale: impl Fn(&T) -> bool + Send + 'static,
        fetch: impl FnOnce(T) -> F + Send + 'static,
    ) where
        F: Future<Output = Option<T>> + Send,
    {
        let now = Instant::now();
        let since = now.checked_sub(EARLY_REFRESH_RETRY_DELAY).unwrap_or(now);
        let stalled_at = || {
            self.stalled_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if stalled_at().is_some_and(|stalled_at| stalled_at >= since) {
            return;
        }
        let refresh = self.refresh_unless_failed_since(since, stale, fetch);
        let result = tokio::time::timeout(EARLY_REFRESH_TIMEOUT, refresh).await;
        if result.is_err() {
            *stalled_at() = Some(now);
        }
    }

    async fn refresh_unless_failed_since<F>(
        self: &Arc<Self>,
        since: Instant,
        stale: impl Fn(&T) -> bool + Send + 'static,
        fetch: impl FnOnce(T) -> F + Send + 'static,
    ) -> bool
    where
        F: Future<Output = Option<T>> + Send,
    {
        if !stale(&self.current()) {
            return true;
        }
        let this = self.clone();
        let task = tokio::spawn(async move {
            let mut failed_at = this.failed_at.lock().await;
            let current = this.current();
            if !stale(&current) {
                return true;
            }
            if failed_at.is_some_and(|failed_at| failed_at >= since) {
                return false;
            }
            match fetch(current).await {
                Some(fresh) => {
                    *this.value() = fresh;
                    true
                }
                None => {
                    *failed_at = Some(Instant::now());
                    false
                }
            }
        });
        match task.await {
            Ok(replaced) => replaced,
            Err(error) => match error.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                // The runtime is shutting down.
                Err(_) => false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A failed early refresh is not repeated by the next request, but a
    /// rejected credential is always worth a try.
    #[tokio::test]
    async fn an_early_refresh_is_not_repeated_right_after_a_failure() {
        let credential = Refreshable::new("old");
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetch = |result: Option<&'static str>| {
            let fetches = fetches.clone();
            move |_| async move {
                fetches.fetch_add(1, Ordering::SeqCst);
                result
            }
        };
        let stale = |value: &&str| *value == "old";
        credential.refresh_early(stale, fetch(None)).await;
        credential.refresh_early(stale, fetch(Some("new"))).await;
        assert_eq!(credential.current(), "old");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert!(credential.refresh(stale, fetch(Some("new"))).await);
        assert_eq!(credential.current(), "new");
    }

    #[tokio::test]
    async fn an_early_refresh_does_not_wait_again_for_a_stalled_one() {
        let credential = Refreshable::new("old");
        let stalled = |_| std::future::pending();
        credential.refresh_early(|_| true, stalled).await;
        let again = credential.refresh_early(|_| true, stalled);
        tokio::time::timeout(EARLY_REFRESH_TIMEOUT / 2, again)
            .await
            .expect("the second request must not wait");
    }
}
