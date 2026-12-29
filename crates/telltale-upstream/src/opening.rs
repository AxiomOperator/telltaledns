//! REQ: UPS-008, UPS-009, NFR-004 (ADR-331) — one attempt at a time to open a connection (or to
//! look up an upstream's address), shared by every query that needs it.
//!
//! The attempt runs in a task of its own: a query that runs out of time leaves it running, and
//! the next query finds its result. It has a limit, so an attempt begun while the network
//! was away doesn't outlast the outage, and queries can't pile up attempts of their own.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;

use crate::upstream::ExchangeError;

/// The longest an attempt to open a connection may take, from the lookup of the address to the
/// end of the TLS handshake: as long as the longest wait for one (the pre-save check's 5 s).
pub(crate) const OPEN_LIMIT: Duration = Duration::from_secs(5);

type Outcome<T> = Option<Result<T, Arc<ExchangeError>>>;

/// The attempt in progress, if any.
pub(crate) struct Opening<T>(Mutex<Option<watch::Receiver<Outcome<T>>>>);

impl<T> Default for Opening<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<T: Clone + Send + Sync + 'static> Opening<T> {
    /// Whether an attempt is in progress.
    pub(crate) fn running(&self) -> bool {
        self.0.lock().as_ref().is_some_and(in_progress)
    }

    /// The outcome of the attempt in progress, or else of `open`, started now with `limit`.
    pub(crate) async fn join<F>(&self, limit: Duration, open: F) -> Result<T, ExchangeError>
    where
        F: Future<Output = Result<T, ExchangeError>> + Send + 'static,
    {
        let mut rx = {
            let mut current = self.0.lock();
            if let Some(rx) = current.as_ref().filter(|rx| in_progress(rx)) {
                rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                tokio::spawn(async move {
                    let r = tokio::time::timeout(limit, open)
                        .await
                        .unwrap_or(Err(ExchangeError::Timeout));
                    // Nobody may be waiting any more.
                    let _ = tx.send(Some(r.map_err(Arc::new)));
                });
                *current = Some(rx.clone());
                rx
            }
        };
        let outcome = rx.wait_for(Option::is_some).await;
        match outcome.as_deref() {
            Ok(Some(Ok(v))) => Ok(v.clone()),
            Ok(Some(Err(e))) => Err(copy(e)),
            // The task ended without an outcome (a panic, the runtime stopping).
            _ => Err(ExchangeError::Io(io::Error::other(
                "opening the connection was stopped",
            ))),
        }
    }
}

/// Neither an outcome yet, nor a task gone without one.
fn in_progress<T>(rx: &watch::Receiver<Outcome<T>>) -> bool {
    rx.has_changed().is_ok() && rx.borrow().is_none()
}

/// The error again, for each query that waited ([`io::Error`] can't be cloned).
fn copy(e: &ExchangeError) -> ExchangeError {
    match e {
        ExchangeError::Io(e) => ExchangeError::Io(io::Error::new(e.kind(), e.to_string())),
        ExchangeError::Timeout => ExchangeError::Timeout,
        ExchangeError::BadResponse => ExchangeError::BadResponse,
        ExchangeError::Unresolved => ExchangeError::Unresolved,
        ExchangeError::Lame => ExchangeError::Lame,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// REQ: UPS-008, NFR-004 (ADR-331) — queries that need a connection at once share one attempt
    /// and its outcome, an attempt outlives the query that started it, and the next one after a
    /// failure is a new one.
    #[tokio::test]
    async fn ups_008_one_attempt_is_shared_and_outlives_its_query() {
        let opening = Arc::new(Opening::<u8>::default());
        let started = Arc::new(AtomicUsize::new(0));
        let attempt = |outcome: Result<u8, ExchangeError>| {
            let started = Arc::clone(&started);
            async move {
                started.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                outcome
            }
        };
        let long = Duration::from_secs(5);
        let gone = tokio::time::timeout(
            Duration::from_millis(10),
            opening.join(long, attempt(Err(ExchangeError::Unresolved))),
        )
        .await;
        assert!(gone.is_err(), "the query ran out of time");
        assert!(opening.running());
        let (a, b) = tokio::join!(
            opening.join(long, attempt(Ok(1))),
            opening.join(long, attempt(Ok(2)))
        );
        assert!(matches!(a, Err(ExchangeError::Unresolved)), "{a:?}");
        assert!(matches!(b, Err(ExchangeError::Unresolved)), "{b:?}");
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(opening.join(long, attempt(Ok(3))).await.unwrap(), 3);
        assert_eq!(started.load(Ordering::SeqCst), 2);
    }

    /// REQ: NFR-004 (ADR-331) — an attempt ends at its limit.
    #[tokio::test]
    async fn nfr_004_an_attempt_to_connect_has_a_limit() {
        let opening = Opening::<u8>::default();
        let r = opening
            .join(Duration::from_millis(50), std::future::pending())
            .await;
        assert!(matches!(r, Err(ExchangeError::Timeout)), "{r:?}");
        assert!(!opening.running());
    }
}
