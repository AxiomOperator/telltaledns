//! DNS over HTTPS upstreams (RFC 8484) over HTTP/2.
//!
//! REQ: UPS-001, UPS-008 — one HTTP/2 connection per upstream multiplexes every in-flight
//! query as its own stream; it is re-established on failure, and when it has gone silent.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use http::{HeaderName, HeaderValue, Method, Request};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::conn::{BoxIo, Connector, STALE};
use crate::opening::{OPEN_LIMIT, Opening};
use crate::upstream::ExchangeError;

const DNS_MESSAGE: &str = "application/dns-message";

pub(crate) struct Doh {
    connector: Connector,
    uri: String,
    /// REQ: UPS-011 (T9.9) — GET with `?dns=` instead of POST.
    get: bool,
    headers: Vec<(HeaderName, HeaderValue)>,
    /// Set by the task that opened it, so a connection whose query has gone is found too.
    current: Arc<Mutex<Option<Session>>>,
    opening: Opening<Session>,
}

/// How long a query waits before the connection is asked for a sign of life.
const PING_AFTER: Duration = Duration::from_secs(1);
/// How long the sign of life may take: until [`STALE`] after the query.
const PING_ANSWER: Duration = STALE.saturating_sub(PING_AFTER);

/// One HTTP/2 connection.
#[derive(Clone)]
struct Session {
    send: SendRequest<Bytes>,
    live: Arc<Live>,
}

/// REQ: UPS-001, UPS-008 (ADR-331) — whether a connection still answers.
#[derive(Default)]
struct Live {
    /// Ended, or given up on.
    dead: AtomicBool,
    /// When the first query went out that nothing has been heard since.
    waiting: Mutex<Option<Instant>>,
    asked: Notify,
}

impl Live {
    fn asked(&self) {
        self.waiting.lock().get_or_insert_with(Instant::now);
        self.asked.notify_one();
    }

    fn heard(&self) {
        *self.waiting.lock() = None;
    }
}

/// Runs one connection until it ends, or until it says nothing for [`STALE`] while a query
/// waits: dropping it then ends the queries on it, which are sent again on a new one.
async fn serve(mut conn: h2::client::Connection<BoxIo, Bytes>, live: Arc<Live>) {
    let ping = conn.ping_pong();
    tokio::select! {
        _ = conn => {}
        () = silence(ping, &live) => {
            tracing::debug!("DoH: the connection went silent: closed");
        }
    }
    live.dead.store(true, Ordering::Release);
}

/// REQ: UPS-001, UPS-008 (ADR-331) — ends when the connection has gone silent. A silently dropped
/// connection (no FIN, no reset) would else be used until TCP gives up, many minutes later. A
/// query that waits isn't proof, since the server may be slow with that name: after
/// [`PING_AFTER`] an HTTP/2 PING is sent, and only silence to that as well, until [`STALE`]
/// after the query, counts. Costs nothing while no query waits.
async fn silence(ping: Option<h2::PingPong>, live: &Live) {
    let Some(mut ping) = ping else {
        return std::future::pending().await;
    };
    loop {
        live.asked.notified().await;
        tokio::time::sleep(PING_AFTER).await;
        // Answered; a query sent since has left its own notice.
        let Some(since) = *live.waiting.lock() else {
            continue;
        };
        match tokio::time::timeout(PING_ANSWER, ping.ping(h2::Ping::opaque())).await {
            Ok(Ok(_)) => live.heard(),
            // The connection is ending by itself.
            Ok(Err(_)) => return std::future::pending().await,
            Err(_) if *live.waiting.lock() == Some(since) => return,
            // Answers, but none to the PING yet: no other can be sent before it. The connection may
            // still go silent meanwhile, so the wait goes on only while something is heard.
            Err(_) => loop {
                let waited = live.waiting.lock().map_or(Duration::ZERO, |s| s.elapsed());
                let left = STALE.saturating_sub(waited);
                if left.is_zero() {
                    return;
                }
                let answer = std::future::poll_fn(|cx| ping.poll_pong(cx));
                match tokio::time::timeout(left, answer).await {
                    Ok(Ok(_)) => {
                        live.heard();
                        break;
                    }
                    Ok(Err(_)) => return std::future::pending().await,
                    Err(_) => {}
                }
            },
        }
    }
}

impl std::fmt::Debug for Doh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // REQ: API-002, UPS-011 (ADR-261) — the address, with the values of its query hidden (a token
        // there is a credential).
        f.debug_struct("Doh")
            .field(
                "uri",
                &telltale_config::url_secrets::hide_url(
                    &self.uri,
                    telltale_config::url_secrets::Shape::Web,
                ),
            )
            .finish_non_exhaustive()
    }
}

fn io_err(e: impl std::fmt::Display) -> ExchangeError {
    ExchangeError::Io(io::Error::other(e.to_string()))
}

impl Doh {
    /// `authority` is the HTTP host (the URL host, or `tls_server_name`).
    pub(crate) fn new(
        connector: Connector,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        get: bool,
    ) -> Result<Self, String> {
        let mut hs = Vec::new();
        for (k, v) in headers {
            let name =
                HeaderName::try_from(k.as_str()).map_err(|e| format!("header `{k}`: {e}"))?;
            let value =
                HeaderValue::try_from(v.as_str()).map_err(|e| format!("header `{k}`: {e}"))?;
            hs.push((name, value));
        }
        Ok(Self {
            connector,
            uri: format!("https://{authority}{path}"),
            get,
            headers: hs,
            current: Arc::default(),
            opening: Opening::default(),
        })
    }

    /// The connection in use, or a new one if there is none or it has ended. `failed`: the one
    /// a query just failed on, which isn't used again.
    async fn session(&self, failed: Option<&Session>) -> Result<Session, ExchangeError> {
        {
            let mut current = self.current.lock();
            let gone = |s: &Session| {
                s.live.dead.load(Ordering::Acquire)
                    || failed.is_some_and(|f| Arc::ptr_eq(&f.live, &s.live))
            };
            match current.as_ref() {
                Some(s) if !gone(s) => return Ok(s.clone()),
                _ => *current = None,
            }
        }
        // REQ: UPS-008, NFR-004 (ADR-331) — as the stream pool's: one at a time, in a task of
        // its own, within a limit.
        let (connector, slot) = (Arc::clone(&self.connector), Arc::clone(&self.current));
        self.opening
            .join(OPEN_LIMIT, async move {
                let io = connector().await?;
                let (send, conn) = h2::client::handshake(io).await.map_err(io_err)?;
                let live = Arc::new(Live::default());
                tokio::spawn(serve(conn, Arc::clone(&live)));
                let s = Session { send, live };
                *slot.lock() = Some(s.clone());
                Ok(s)
            })
            .await
    }

    /// POSTs `query` (ID 0 per RFC 8484 §4.1) and returns the response body.
    pub(crate) async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, ExchangeError> {
        let body = Bytes::copy_from_slice(query);
        let mut failed = None;
        for attempt in 0..2 {
            let session = self.session(failed.as_ref()).await?;
            match self.send(&session, body.clone()).await {
                Ok(v) => return Ok(v),
                // A broken connection (GOAWAY, reset, silence) gets one retry on a new one.
                Err(SendError::Connection(_)) if attempt == 0 => failed = Some(session),
                Err(SendError::Connection(e) | SendError::Other(e)) => return Err(e),
            }
        }
        Err(io_err("DoH connection failed"))
    }

    async fn send(&self, session: &Session, body: Bytes) -> Result<Vec<u8>, SendError> {
        session.live.asked();
        let mut sender = session
            .send
            .clone()
            .ready()
            .await
            .map_err(|e| SendError::Connection(io_err(e)))?;
        let builder = if self.get {
            // RFC 8484 §4.1: base64url without padding, in `dns=`.
            let sep = if self.uri.contains('?') { '&' } else { '?' };
            Request::builder()
                .method(Method::GET)
                .uri(format!("{}{sep}dns={}", self.uri, b64url(&body)))
                .header(http::header::ACCEPT, DNS_MESSAGE)
        } else {
            Request::builder()
                .method(Method::POST)
                .uri(&self.uri)
                .header(http::header::CONTENT_TYPE, DNS_MESSAGE)
                .header(http::header::ACCEPT, DNS_MESSAGE)
                .header(http::header::CONTENT_LENGTH, body.len())
        };
        let mut req = builder.body(()).map_err(|e| SendError::Other(io_err(e)))?;
        for (k, v) in &self.headers {
            req.headers_mut().insert(k.clone(), v.clone());
        }
        let (resp, mut stream) = sender
            .send_request(req, self.get)
            .map_err(|e| SendError::Connection(io_err(e)))?;
        if !self.get {
            stream
                .send_data(body, true)
                .map_err(|e| SendError::Connection(io_err(e)))?;
        }
        let resp = resp.await.map_err(|e| SendError::Connection(io_err(e)))?;
        session.live.heard();
        if resp.status() != http::StatusCode::OK {
            return Err(SendError::Other(io_err(format!("HTTP {}", resp.status()))));
        }
        let mut body = resp.into_body();
        let mut out = Vec::with_capacity(512);
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| SendError::Other(io_err(e)))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            if out.len() + chunk.len() > usize::from(u16::MAX) {
                return Err(SendError::Other(ExchangeError::BadResponse));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

/// URL-safe base64 without padding (RFC 4648 §5).
fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s
}

enum SendError {
    Connection(ExchangeError),
    Other(ExchangeError),
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::Doh;

    fn never_connects() -> crate::conn::ConnectFuture {
        Box::pin(async {
            Err::<crate::conn::BoxIo, _>(std::io::Error::other("not connected in this test"))
        })
    }

    /// REQ: API-002, UPS-011 (ADR-261) — a DoH upstream prints its address with the values of its
    /// query hidden, so a token there is not in a `Debug` print or a log line built from one.
    #[test]
    fn api_002_a_doh_upstream_prints_its_address_without_the_query_values() {
        let connector: crate::conn::Connector = Arc::new(never_connects);
        let doh = Doh::new(
            connector,
            "dns.example",
            "/dns-query?token=SECRET_D1&k=SECRET_D2",
            &[],
            false,
        )
        .expect("a DoH upstream with no headers is built");
        let printed = format!("{doh:?}");
        assert!(!printed.contains("SECRET"), "{printed}");
        assert!(
            printed.contains("https://dns.example/dns-query?token=(hidden)&k=(hidden)"),
            "{printed}"
        );
    }

    /// REQ: UPS-001, UPS-008 (ADR-331) — a connection that answered something while the PING was out, and
    /// then goes silent, is given up too.
    #[tokio::test]
    async fn ups_008_silence_after_a_late_answer_is_noticed() {
        use super::{Duration, Live, PING_AFTER, STALE, silence};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        // A server that says hello (an empty SETTINGS frame) and answers no PING.
        tokio::spawn(async move {
            theirs
                .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            while theirs.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        let (_send, mut conn) = h2::client::handshake(ours).await.unwrap();
        let ping = conn.ping_pong();
        tokio::spawn(conn);
        let live = Arc::new(Live::default());
        live.asked();
        let l = Arc::clone(&live);
        tokio::spawn(async move {
            // The first query is answered while the PING is out; the next one isn't.
            tokio::time::sleep(PING_AFTER + Duration::from_millis(500)).await;
            l.heard();
            l.asked();
        });
        let limit = PING_AFTER + STALE + Duration::from_secs(4);
        tokio::time::timeout(limit, silence(ping, &live))
            .await
            .expect("given up");
    }
}
