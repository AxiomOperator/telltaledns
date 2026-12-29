//! REQ: UPS-001, UPS-008, UPS-009, NFR-004 (ADR-331) — upstreams when something says nothing: a DoH
//! connection dropped without a word, a bootstrap server or an address that doesn't reply, a
//! server that accepts a connection and goes no further.

#![allow(clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use telltale_proto::{NameBuf, ResponseBuilder, parse_query, rcode, rtype, summarize};
use telltale_upstream::{Bootstrap, Endpoint, Question, TlsOptions, Upstream, UpstreamOptions};
use tokio::net::{TcpListener, UdpSocket};

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Another loopback address, for the upstream's address that doesn't work.
const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// The answer to `req`: `ips` for an A question, no data for any other.
fn answer(req: &[u8], ips: &[Ipv4Addr]) -> Vec<u8> {
    let q = parse_query(req).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    if q.qtype == rtype::A {
        for ip in ips {
            b.answer_a(300, *ip).unwrap();
        }
    }
    let len = b.finish(None).unwrap();
    out[..len].to_vec()
}

fn question(name: &str) -> Question {
    Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype: rtype::A,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    }
}

/// A UDP DNS server on `ip:port` that answers every A question with `ips`, or says nothing
/// (`None`); it counts the questions.
async fn dns_server(
    at: (Ipv4Addr, u16),
    ips: Option<Vec<Ipv4Addr>>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind(at).await.unwrap();
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            if let Some(ips) = &ips {
                let _ = sock.send_to(&answer(&buf[..n], ips), peer).await;
            }
        }
    });
    (addr, asked)
}

fn plain(url: &str, bootstrap: Vec<SocketAddr>) -> Upstream {
    let o = UpstreamOptions {
        timeout: Duration::from_secs(1),
        bootstrap: (!bootstrap.is_empty()).then(|| Arc::new(Bootstrap::new(bootstrap))),
        ..UpstreamOptions::default()
    };
    let ep = Endpoint::parse(url).unwrap();
    Upstream::build(1, "u", ep, &o, &TlsOptions::default()).unwrap()
}

/// What the first DoH connection does with its queries; later ones answer at once.
#[derive(Clone, Copy, PartialEq)]
enum First {
    /// Stops reading and writing once a query has come (a connection dropped on the way).
    GoesSilent,
    /// Answers after 4 s, and everything else of HTTP/2 at once (a slow name).
    IsSlow,
}

async fn doh(first: First, connections: Arc<AtomicUsize>) -> Upstream {
    let c = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
    let der: CertificateDer<'static> = c.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let tls = tls.clone();
            let nth = connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let s = tls.accept(tcp).await.unwrap();
                let mut conn = h2::server::handshake(s).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    if nth == 0 && first == First::GoesSilent {
                        // The connection stays open, and nothing is read or written any more.
                        std::future::pending::<()>().await;
                    }
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let mut msg = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            msg.extend_from_slice(&chunk);
                        }
                        if nth == 0 {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                        }
                        let head = http::Response::new(());
                        if let Ok(mut send) = respond.send_response(head, false) {
                            let ip = Ipv4Addr::new(192, 0, 2, 7);
                            let _ = send.send_data(Bytes::from(answer(&msg, &[ip])), true);
                        }
                    });
                }
            });
        }
    });
    let o = UpstreamOptions {
        timeout: Duration::from_secs(1),
        tls_server_name: Some("dns.test".into()),
        ..UpstreamOptions::default()
    };
    let ep = Endpoint::parse(&format!("https://{addr}/dns-query")).unwrap();
    let trusted = TlsOptions {
        extra_roots: vec![der],
    };
    Upstream::build(1, "doh", ep, &o, &trusted).unwrap()
}

/// REQ: UPS-001, UPS-008 (ADR-331) — a DoH connection that goes silent is given up 3 s after a query
/// has waited on it, and the next query opens a new one.
#[tokio::test]
async fn ups_008_a_silent_doh_connection_is_replaced() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = doh(First::GoesSilent, Arc::clone(&connections)).await;
    let short = Duration::from_millis(300);
    assert!(up.exchange(&question("a.example"), short).await.is_err());
    // A query that waits long enough sees the connection given up on, and is sent again.
    let began = Instant::now();
    let long = Duration::from_secs(8);
    let resp = up.exchange(&question("b.example"), long).await.unwrap();
    assert_eq!(summarize(&resp).unwrap().answers, 1);
    assert!(began.elapsed() < Duration::from_secs(5));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// REQ: UPS-001, UPS-008 (ADR-331) — a server that takes long over a name still answers the PING:
/// its connection is kept, and the slow answer arrives.
#[tokio::test]
async fn ups_008_a_slow_doh_answer_does_not_end_the_connection() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = doh(First::IsSlow, Arc::clone(&connections)).await;
    let long = Duration::from_secs(8);
    let resp = up.exchange(&question("slow.example"), long).await.unwrap();
    assert_eq!(summarize(&resp).unwrap().answers, 1);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

/// REQ: UPS-009 (ADR-331) — a first bootstrap server that says nothing doesn't keep a query from
/// the second one's answer, within an ordinary attempt's second.
#[tokio::test]
async fn ups_009_a_silent_bootstrap_server_leaves_the_next() {
    let (server, _) = dns_server((LOOPBACK, 0), Some(vec![Ipv4Addr::new(192, 0, 2, 7)])).await;
    let (silent, asked) = dns_server((LOOPBACK, 0), None).await;
    let (works, _) = dns_server((LOOPBACK, 0), Some(vec![LOOPBACK])).await;
    let url = format!("udp://dns.test:{}", server.port());
    let up = plain(&url, vec![silent, works]);
    let resp = up
        .exchange(&question("www.example"), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(summarize(&resp).unwrap().answers, 1);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "asked first: A and AAAA");
}

/// REQ: UPS-009 (ADR-331) — a lookup slower than the query that began it serves the next query.
#[tokio::test]
async fn ups_009_a_lookup_outlives_the_query_that_started_it() {
    let (server, _) = dns_server((LOOPBACK, 0), Some(vec![Ipv4Addr::new(192, 0, 2, 7)])).await;
    let (silent, asked) = dns_server((LOOPBACK, 0), None).await;
    let (works, _) = dns_server((LOOPBACK, 0), Some(vec![LOOPBACK])).await;
    let url = format!("udp://dns.test:{}", server.port());
    let up = plain(&url, vec![silent, works]);
    let short = Duration::from_millis(100);
    assert!(up.exchange(&question("a.example"), short).await.is_err());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(up.exchange(&question("b.example"), short).await.is_ok());
    assert_eq!(asked.load(Ordering::SeqCst), 2, "one lookup");
}

/// REQ: UPS-009 (ADR-331) — a hostname's second address is used when the first refuses a TCP
/// connection, and over UDP once the first has said nothing three times in a row.
#[tokio::test]
async fn ups_009_a_hostnames_next_address_is_tried() {
    let (bootstrap, _) = dns_server((LOOPBACK, 0), Some(vec![OTHER, LOOPBACK])).await;

    // UDP: silent on the first address, answering on the second.
    let (server, _) = dns_server((LOOPBACK, 0), Some(vec![Ipv4Addr::new(192, 0, 2, 7)])).await;
    let (_, silent) = dns_server((OTHER, server.port()), None).await;
    let up = plain(
        &format!("udp://dns.test:{}", server.port()),
        vec![bootstrap],
    );
    let short = Duration::from_millis(100);
    for _ in 0..3 {
        assert!(up.exchange(&question("a.example"), short).await.is_err());
    }
    for _ in 0..5 {
        assert!(up.exchange(&question("b.example"), short).await.is_ok());
    }
    assert_eq!(silent.load(Ordering::SeqCst), 3);

    // TCP: nothing listens on the first address.
    let l = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = tokio::spawn(async move { l.accept().await.map(|_| ()) });
    let up = plain(&format!("tcp://dns.test:{port}"), vec![bootstrap]);
    let _ = up.exchange(&question("a.example"), short).await;
    tokio::time::timeout(Duration::from_secs(2), accepted)
        .await
        .expect("connected to the second address")
        .unwrap()
        .unwrap();
}

/// REQ: UPS-008, NFR-004 (ADR-331) — queries toward a server that accepts connections and then says
/// nothing share one attempt, instead of opening a connection each.
#[tokio::test]
async fn ups_008_queries_share_one_attempt_to_connect() {
    let l = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut kept = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            kept.push(s);
        }
    });
    let up = Arc::new(plain(&format!("tls://{addr}"), Vec::new()));
    let mut queries = tokio::task::JoinSet::new();
    for i in 0..30 {
        let up = Arc::clone(&up);
        queries.spawn(async move {
            let q = question(&format!("h{i}.example"));
            up.exchange(&q, Duration::from_millis(200)).await.is_err()
        });
    }
    while let Some(failed) = queries.join_next().await {
        assert!(failed.unwrap());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
