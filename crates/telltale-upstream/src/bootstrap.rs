//! Bootstrap resolution for hostname upstreams (`tls://dns.quad9.net`).
//!
//! REQ: UPS-009 — hostnames resolve through bootstrap DNS servers (per upstream `bootstrap`,
//! else the system resolvers from `/etc/resolv.conf`), never through ourselves. Results are
//! cached for their TTL (clamped to 1 min – 1 h).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use telltale_proto::{NameBuf, Section, rcode, records, rtype, summarize};
use tokio::net::UdpSocket;

use crate::opening::Opening;
use crate::upstream::{ExchangeError, Question, encode_query_with, matches_query};

const MIN_TTL: u32 = 60;
const MAX_TTL: u32 = 3600;
const TIMEOUT: Duration = Duration::from_secs(2);
/// REQ: UPS-009 (ADR-331) — how long a server may take before the next one is asked as well.
const NEXT_AFTER: Duration = Duration::from_millis(300);
/// The longest a whole lookup may take, more than its servers can.
const LOOKUP_LIMIT: Duration = Duration::from_secs(30);

type Cache = HashMap<String, (Vec<IpAddr>, Instant)>;

/// Resolves upstream hostnames via plain DNS to a fixed set of servers.
///
/// REQ: UPS-009 (ADR-331) — a lookup runs in a task of its own, shared by the queries that need
/// it, so one that takes longer than a query still serves the next. It asks the servers in
/// their order, the next one as soon as one fails or takes longer than `NEXT_AFTER`.
pub struct Bootstrap {
    servers: Arc<[SocketAddr]>,
    /// REQ: UPS-009 (ADR-192) — whether lookups carry the loop-detection option.
    loop_tag: bool,
    cache: Arc<Mutex<Cache>>,
    /// The lookups in progress, by name (the few names of the configuration).
    lookups: Mutex<HashMap<String, Arc<Opening<Vec<IpAddr>>>>>,
}

impl std::fmt::Debug for Bootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bootstrap")
            .field("servers", &self.servers)
            .field("loop_tag", &self.loop_tag)
            .finish_non_exhaustive()
    }
}

impl Bootstrap {
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers: servers.into(),
            loop_tag: true,
            cache: Arc::default(),
            lookups: Mutex::default(),
        }
    }

    /// REQ: UPS-009 (ADR-192) — `false`: lookups through these servers carry no loop-detection
    /// option (the own `bootstrap` of an upstream with `loop_tag = false`). The system resolvers
    /// ([`Bootstrap::system`]), shared by every hostname upstream without its own, keep it.
    #[must_use]
    pub fn with_loop_tag(mut self, on: bool) -> Self {
        self.loop_tag = on;
        self
    }

    /// Whether lookups carry the loop-detection option.
    pub fn loop_tag(&self) -> bool {
        self.loop_tag
    }

    /// Uses the `nameserver` lines of `/etc/resolv.conf`, minus any address in `exclude`
    /// (our own listeners — resolving our upstreams through ourselves would loop).
    pub fn system(exclude: &[SocketAddr]) -> Self {
        let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        Self::new(parse_resolv_conf(&text, exclude))
    }

    /// A lookup result, as if a server had given it.
    #[cfg(test)]
    pub(crate) fn remember(&self, host: &str, ips: Vec<IpAddr>) {
        let until = Instant::now() + Duration::from_secs(60);
        self.cache.lock().insert(host.to_owned(), (ips, until));
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// IPv4 addresses first, then IPv6.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ExchangeError> {
        if let Some((ips, exp)) = self.cache.lock().get(host)
            && Instant::now() < *exp
        {
            return Ok(ips.clone());
        }
        let name = NameBuf::from_presentation(host).map_err(|_| ExchangeError::Unresolved)?;
        let lookup = Arc::clone(self.lookups.lock().entry(host.to_owned()).or_default());
        let (servers, loop_tag) = (Arc::clone(&self.servers), self.loop_tag);
        let (cache, host) = (Arc::clone(&self.cache), host.to_owned());
        lookup
            .join(LOOKUP_LIMIT, async move {
                let (v4, v6) = tokio::join!(
                    query(&servers, loop_tag, name, rtype::A),
                    query(&servers, loop_tag, name, rtype::AAAA)
                );
                let mut ips = Vec::new();
                let mut ttl = MAX_TTL;
                for (found, t) in [v4, v6].into_iter().flatten() {
                    ips.extend(found);
                    ttl = ttl.min(t);
                }
                if ips.is_empty() {
                    return Err(ExchangeError::Unresolved);
                }
                let ttl = Duration::from_secs(u64::from(ttl.clamp(MIN_TTL, MAX_TTL)));
                cache
                    .lock()
                    .insert(host, (ips.clone(), Instant::now() + ttl));
                Ok(ips)
            })
            .await
    }
}

/// The addresses of `name` from the first of `servers` that has an answer, and their TTL.
async fn query(
    servers: &[SocketAddr],
    loop_tag: bool,
    name: NameBuf,
    qtype: u16,
) -> Option<(Vec<IpAddr>, u32)> {
    let mut rest = servers.iter();
    let mut waiting = FuturesUnordered::new();
    loop {
        if let Some(&server) = rest.next() {
            waiting.push(ask(server, loop_tag, name, qtype));
        } else if waiting.is_empty() {
            return None;
        }
        tokio::select! {
            Some(answer) = waiting.next() => {
                if answer.is_some() {
                    return answer;
                }
            }
            () = tokio::time::sleep(NEXT_AFTER), if rest.len() > 0 => {}
        }
    }
}

/// One server's answer, if it gives a usable one in time. One that can't answer (SERVFAIL,
/// REFUSED) leaves the question to the others.
async fn ask(
    server: SocketAddr,
    loop_tag: bool,
    name: NameBuf,
    qtype: u16,
) -> Option<(Vec<IpAddr>, u32)> {
    let q = Question {
        name,
        qtype,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    };
    let id: u16 = rand::random();
    let mut buf = [0u8; 512];
    // REQ: UPS-009 (ADR-192) — with the loop tag unless these servers go without it.
    let len = encode_query_with(&q, id, &mut buf, &[], loop_tag)?;
    let resp = tokio::time::timeout(TIMEOUT, udp_query(server, &buf[..len], id))
        .await
        .ok()?
        .ok()?;
    let code = summarize(&resp).ok()?.rcode;
    if !matches!(code, rcode::NOERROR | rcode::NXDOMAIN) {
        return None;
    }
    let mut ips = Vec::new();
    let mut ttl = MAX_TTL;
    for r in records(&resp).ok()?.flatten() {
        if r.section != Section::Answer {
            continue;
        }
        let rd = r.rdata(&resp);
        let ip = match (r.rtype, rd.len()) {
            (rtype::A, 4) => IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            (rtype::AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rd);
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => continue,
        };
        ips.push(ip);
        ttl = ttl.min(r.ttl);
    }
    Some((ips, ttl))
}

async fn udp_query(server: SocketAddr, query: &[u8], id: u16) -> std::io::Result<Vec<u8>> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await?;
        // REQ: UPS-009 (review 03-07) — as on the upstream UDP path: a datagram that matches the
        // query but doesn't parse is a stray, not "no addresses".
        if matches_query(&buf[..n], query, id) && summarize(&buf[..n]).is_ok() {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

/// Extracts `nameserver` addresses (port 53), skipping excluded ones.
pub(crate) fn parse_resolv_conf(text: &str, exclude: &[SocketAddr]) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().split('%').next()?.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .filter(|sa| {
            !exclude.iter().any(|ex| {
                ex.port() == 53
                    && (ex.ip() == sa.ip() || (ex.ip().is_unspecified() && sa.ip().is_loopback()))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ups_009_resolv_conf_parsing_excludes_our_listeners() {
        let text = "# comment\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nsearch lan\nnameserver fe80::1%eth0\n";
        let all = parse_resolv_conf(text, &[]);
        assert_eq!(all.len(), 3);
        // Listening on 0.0.0.0:53 means loopback resolvers would be us.
        let ours = parse_resolv_conf(text, &["0.0.0.0:53".parse().unwrap()]);
        assert_eq!(
            ours,
            vec![
                "192.168.1.1:53".parse().unwrap(),
                "[fe80::1]:53".parse().unwrap()
            ]
        );
    }

    /// REQ: UPS-009 (review 03-07) — a datagram with the query's ID and question that doesn't
    /// parse (here: it announces an answer that isn't there) is a stray: the wait goes on for
    /// the real reply instead of ending as "no addresses".
    #[tokio::test]
    async fn ups_009_bootstrap_ignores_a_reply_that_does_not_parse() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            if let Ok((n, from)) = server.recv_from(&mut b).await {
                let mut torn = b[..n].to_vec();
                torn[2] |= 0x80; // QR
                torn[7] = 5; // ANCOUNT 5, with nothing after the question
                let _ = server.send_to(&torn, from).await;
                let mut real = b[..n].to_vec();
                real[2] |= 0x80;
                let _ = server.send_to(&real, from).await;
            }
        });
        let name = NameBuf::from_presentation("www.example.com").unwrap();
        let mut buf = [0u8; 512];
        let len =
            telltale_proto::build_query(&mut buf, 0x4242, &name, rtype::A, 1, true, None).unwrap();
        let resp = udp_query(addr, &buf[..len], 0x4242).await.unwrap();
        assert!(summarize(&resp).is_ok(), "the reply that parses");
        assert_eq!(resp[7], 0, "not the torn one");
    }
}
