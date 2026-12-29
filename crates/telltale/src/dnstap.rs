//! dnstap output (REQ: OBS-007, `spec/06` §5; T7.18): client queries and responses as dnstap
//! messages (`CLIENT_QUERY`, `CLIENT_RESPONSE`), and (T9.19, `forwarder = true`) queries to
//! upstreams and their answers (`FORWARDER_QUERY`, `FORWARDER_RESPONSE`), over Frame Streams,
//! to a Unix socket or TCP
//! (`dnstap-read`, `fstrm_capture`, Vector, Logstash and others read it).
//!
//! The query path pays one relaxed atomic load while dnstap is off. When it's on, one query in
//! `sample_every` is copied (its query and response messages) into a bounded queue with
//! `try_send`; a full queue drops the copy (counted), never the query. A writer thread speaks
//! Frame Streams (the bidirectional handshake: READY → ACCEPT → START) and reconnects with
//! backoff when the reader goes away.
//!
//! `[telemetry.qlog] privacy_level` holds here too (ADR-343): at 2 the copies don't say which client
//! asked, at 3 there are none. The names stay: a DNS message without them is of no use.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use telltale_net::Transport;
use telltale_upstream::Protocol;
use tracing::{info, warn};

const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";

/// Control frame types (Frame Streams).
const ACCEPT: u32 = 1;
const START: u32 = 2;
const STOP: u32 = 3;
const READY: u32 = 4;
const FIELD_CONTENT_TYPE: u32 = 1;

/// dnstap `Message.Type`.
const CLIENT_QUERY: u64 = 5;
const CLIENT_RESPONSE: u64 = 6;
const FORWARDER_QUERY: u64 = 7;
const FORWARDER_RESPONSE: u64 = 8;

/// Privacy levels (`[telemetry.qlog] privacy_level`): from this one no client is named, and from
/// this one nothing is copied.
const NO_CLIENTS: u8 = 2;
const NOTHING: u8 = 3;

/// Who the exchange was with.
enum Side {
    /// A client's query to us.
    Client {
        /// `None`: left out, by the privacy level.
        peer: Option<IpAddr>,
        transport: Transport,
    },
    /// Our query to an upstream (its address, if known, and dnstap's `SocketProtocol`).
    Forwarder {
        upstream: Option<std::net::SocketAddr>,
        protocol: u64,
    },
}

/// One sampled exchange.
struct Copy {
    side: Side,
    query: Vec<u8>,
    response: Option<Vec<u8>>,
    /// Wall clock of the query and of the response, in nanoseconds since the epoch.
    query_ns: u128,
    response_ns: u128,
}

impl Copy {
    /// REQ: OBS-007, OBS-003 (ADR-343) — removes what says which client asked: its address, and in the
    /// messages (a client's, or the one sent on to an upstream) the EDNS options that carry one.
    fn leave_out_client(&mut self) {
        if let Side::Client { peer, .. } = &mut self.side {
            *peer = None;
        }
        for m in std::iter::once(&mut self.query).chain(self.response.as_mut()) {
            if !blank_client_options(m) {
                m.clear();
            }
        }
    }
}

/// Zeroes the values of the EDNS options in `m` that may tell clients apart: the address of a client
/// subnet, and every option that isn't one of the standard ones known to say nothing of the client (so
/// cookies, dnsmasq's MAC address, and what vendors add). The message keeps its length and stays
/// readable. `false`: it can't be read to its end, so they may be anywhere.
fn blank_client_options(m: &mut [u8]) -> bool {
    use telltale_proto::opt;
    let Ok(records) = telltale_proto::records(m) else {
        return false;
    };
    let mut opts = Vec::new();
    for r in records {
        match r {
            Ok(r) if r.is_opt() => opts.push((r.rdata_off, usize::from(r.rdlen))),
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    for (off, len) in opts {
        let Some(mut rest) = m.get_mut(off..off + len) else {
            return false;
        };
        while !rest.is_empty() {
            let [c0, c1, l0, l1, after @ ..] = rest else {
                return false;
            };
            let code = u16::from_be_bytes([*c0, *c1]);
            let n = usize::from(u16::from_be_bytes([*l0, *l1]));
            let Some((value, next)) = after.split_at_mut_checked(n) else {
                return false;
            };
            match code {
                // Family and prefix lengths, then the address.
                opt::ECS => value.iter_mut().skip(4).for_each(|b| *b = 0),
                // NSID, DNSSEC algorithms, expire, keepalive, padding, chain, key tags, errors.
                opt::NSID | 5..=7 | 9 | 11..=15 => {}
                _ => value.fill(0),
            }
            rest = next;
        }
    }
    true
}

/// The query path's handle: sampling and the queue.
pub(crate) struct Tap {
    every: u64,
    seen: AtomicU64,
    /// REQ: OBS-007 (T9.19) — upstream exchanges seen (sampled on their own count).
    seen_forwarder: AtomicU64,
    /// REQ: OBS-007, OBS-003 (ADR-343) — `[telemetry.qlog] privacy_level`, read by the writer too.
    privacy: std::sync::Arc<AtomicU8>,
    tx: SyncSender<Copy>,
    /// Copies dropped: the queue was full, the reader couldn't be reached, or a write to it
    /// failed (`telltale_dnstap_dropped_total`).
    pub(crate) dropped: std::sync::Arc<AtomicU64>,
}

impl std::fmt::Debug for Tap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tap")
            .field("every", &self.every)
            .finish_non_exhaustive()
    }
}

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// REQ: OBS-007, OBS-003 (ADR-343) — what the level means for dnstap, said once when it is set.
fn say_level(level: u8) {
    if level >= NOTHING {
        warn!(
            privacy_level = level,
            "dnstap: nothing is copied at this privacy level"
        );
    } else if level > 0 {
        warn!(
            privacy_level = level,
            client_addresses = level < NO_CLIENTS,
            "dnstap sends the names asked for as they are, at this privacy level too"
        );
    }
}

impl Tap {
    /// REQ: OBS-007, OBS-003 (ADR-343) — the privacy level after a reload.
    pub(crate) fn set_privacy(&self, level: u8) {
        if self.privacy.swap(level, Ordering::Relaxed) != level {
            say_level(level);
        }
    }

    /// Offers one answered (or dropped) query; copies it if it's sampled.
    pub(crate) fn offer(
        &self,
        peer: IpAddr,
        transport: Transport,
        query: &[u8],
        response: Option<&[u8]>,
        query_us: u64,
    ) {
        if !self
            .seen
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(self.every)
            || self.privacy.load(Ordering::Relaxed) >= NOTHING
        {
            return;
        }
        let c = Copy {
            side: Side::Client {
                peer: Some(peer),
                transport,
            },
            query: query.to_vec(),
            response: response.map(<[u8]>::to_vec),
            query_ns: u128::from(query_us) * 1000,
            response_ns: now_ns(),
        };
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(c) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Tap {
    /// REQ: OBS-007 (T9.19) — offers one exchange with an upstream; copies it if sampled.
    pub(crate) fn offer_forwarder(&self, e: &telltale_upstream::Exchange<'_>) {
        if !self
            .seen_forwarder
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(self.every)
            || self.privacy.load(Ordering::Relaxed) >= NOTHING
        {
            return;
        }
        // dnstap SocketProtocol: UDP 1, TCP 2, DOT 3, DOH 4, DNSCryptUDP 5, DOQ 7.
        let protocol = match e.protocol {
            Protocol::Udp => 1,
            Protocol::Tls => 3,
            Protocol::Https | Protocol::H3 => 4,
            Protocol::DnsCrypt => 5,
            Protocol::Quic => 7,
            _ => 2,
        };
        let sent_ns = e
            .sent
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let c = Copy {
            side: Side::Forwarder {
                upstream: e.addr,
                protocol,
            },
            query: e.query.to_vec(),
            response: e.response.map(<[u8]>::to_vec),
            query_ns: sent_ns,
            response_ns: now_ns(),
        };
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(c) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Starts the writer for `[telemetry.dnstap]`, if configured.
pub(crate) fn start(cfg: &telltale_config::Config) -> Option<std::sync::Arc<Tap>> {
    let d = &cfg.telemetry.dnstap;
    let target = match (&d.socket, &d.address) {
        (Some(s), _) => Target::Unix(s.to_string()),
        (None, Some(a)) => Target::Tcp(a.trim_start_matches("tcp://").to_owned()),
        (None, None) => return None,
    };
    let (tx, rx) = sync_channel::<Copy>(usize::try_from(d.buffer).unwrap_or(10_000));
    let identity = crate::http::node_name(cfg);
    let dropped = std::sync::Arc::new(AtomicU64::new(0));
    let writer_dropped = std::sync::Arc::clone(&dropped);
    let privacy = std::sync::Arc::new(AtomicU8::new(cfg.telemetry.qlog.privacy_level));
    let writer_privacy = std::sync::Arc::clone(&privacy);
    let spawned = std::thread::Builder::new()
        .name("dnstap".into())
        .spawn(move || {
            writer(
                &target,
                &rx,
                identity.as_bytes(),
                &writer_dropped,
                &writer_privacy,
            );
        });
    if let Err(e) = spawned {
        warn!("dnstap disabled: cannot start its thread: {e}");
        return None;
    }
    info!(sample_every = d.sample_every, "dnstap output started");
    say_level(cfg.telemetry.qlog.privacy_level);
    let tap = std::sync::Arc::new(Tap {
        every: u64::from(d.sample_every.max(1)),
        seen: AtomicU64::new(0),
        seen_forwarder: AtomicU64::new(0),
        privacy,
        tx,
        dropped,
    });
    // REQ: OBS-007 (T9.19) — upstream exchanges too.
    if d.forwarder {
        let t = std::sync::Arc::clone(&tap);
        telltale_upstream::set_exchange_observer(Box::new(move |e| t.offer_forwarder(e)));
    }
    Some(tap)
}

#[derive(Debug, Clone)]
enum Target {
    Unix(String),
    Tcp(String),
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Longest wait for the reader: connecting, its handshake reply, and each write. Without a
/// write timeout a reader that stops reading (its socket buffer full) parks this thread for
/// good, and the queue's drops are the only sign.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn connect(t: &Target) -> std::io::Result<Box<dyn Stream>> {
    let mut s: Box<dyn Stream> = match t {
        Target::Unix(p) => {
            let s = std::os::unix::net::UnixStream::connect(p)?;
            s.set_read_timeout(Some(IO_TIMEOUT))?;
            s.set_write_timeout(Some(IO_TIMEOUT))?;
            Box::new(s)
        }
        Target::Tcp(a) => {
            use std::net::ToSocketAddrs as _;
            let addr = a
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| std::io::Error::other(format!("{a}: no address")))?;
            let s = TcpStream::connect_timeout(&addr, IO_TIMEOUT)?;
            s.set_read_timeout(Some(IO_TIMEOUT))?;
            s.set_write_timeout(Some(IO_TIMEOUT))?;
            s.set_nodelay(true)?;
            Box::new(s)
        }
    };
    // Bidirectional handshake: READY (our content type), the reader's ACCEPT, then START.
    s.write_all(&control(READY, true))?;
    let accepted = read_control(&mut s)?;
    if accepted != ACCEPT {
        return Err(std::io::Error::other(format!(
            "expected ACCEPT, got control frame {accepted}"
        )));
    }
    s.write_all(&control(START, true))?;
    Ok(s)
}

/// A control frame: escape (0), length, type, and the content-type field.
fn control(kind: u32, with_type: bool) -> Vec<u8> {
    let mut body = kind.to_be_bytes().to_vec();
    if with_type {
        body.extend_from_slice(&FIELD_CONTENT_TYPE.to_be_bytes());
        body.extend_from_slice(&u32::try_from(CONTENT_TYPE.len()).unwrap_or(0).to_be_bytes());
        body.extend_from_slice(CONTENT_TYPE);
    }
    let mut f = 0u32.to_be_bytes().to_vec();
    f.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
    f.extend(body);
    f
}

/// Reads one control frame and returns its type.
fn read_control(s: &mut dyn Stream) -> std::io::Result<u32> {
    let mut w = [0u8; 4];
    s.read_exact(&mut w)?;
    if u32::from_be_bytes(w) != 0 {
        return Err(std::io::Error::other("expected a control frame"));
    }
    s.read_exact(&mut w)?;
    let len = u32::from_be_bytes(w) as usize;
    if !(4..=512).contains(&len) {
        return Err(std::io::Error::other("bad control frame length"));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

fn writer(
    target: &Target,
    rx: &Receiver<Copy>,
    identity: &[u8],
    dropped: &AtomicU64,
    privacy: &AtomicU8,
) {
    let version = format!("TelltaleDNS {}", crate::build_info::VERSION);
    let mut conn: Option<Box<dyn Stream>> = None;
    let mut backoff = Duration::from_secs(1);
    let mut next_try = std::time::Instant::now();
    let mut warned = false;
    let mut write_warned = false;
    loop {
        let c = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(c) => Some(c),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if conn.is_none() && std::time::Instant::now() >= next_try {
            match connect(target) {
                Ok(s) => {
                    info!(?target, "dnstap: connected");
                    conn = Some(s);
                    backoff = Duration::from_secs(1);
                    warned = false;
                }
                Err(e) => {
                    if !warned {
                        warn!(?target, error = %e, "dnstap: can't reach the reader; retrying (copies are dropped meanwhile)");
                        warned = true;
                    }
                    next_try = std::time::Instant::now() + backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        let Some(mut c) = c else {
            continue;
        };
        // REQ: OBS-007, OBS-003 (ADR-343) — the level now: the copy may have waited since before a change.
        match privacy.load(Ordering::Relaxed) {
            NOTHING.. => continue,
            NO_CLIENTS => c.leave_out_client(),
            _ => {}
        }
        let Some(s) = conn.as_mut() else {
            dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let mut frames = Vec::with_capacity(1024);
        let kinds = match c.side {
            Side::Client { .. } => [CLIENT_QUERY, CLIENT_RESPONSE],
            Side::Forwarder { .. } => [FORWARDER_QUERY, FORWARDER_RESPONSE],
        };
        for kind in kinds {
            if matches!(kind, CLIENT_RESPONSE | FORWARDER_RESPONSE) && c.response.is_none() {
                continue;
            }
            let payload = dnstap(identity, version.as_bytes(), kind, &c);
            frames.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_be_bytes());
            frames.extend(payload);
        }
        match s.write_all(&frames) {
            Ok(()) => write_warned = false,
            Err(e) => {
                // REQ: OBS-007 (review 04-08) — a reader that stopped reading shows up here
                // (the write timed out): say so once, and reconnect after the backoff.
                if !write_warned {
                    warn!(?target, error = %e, "dnstap: the reader isn't taking copies; reconnecting (copies are dropped meanwhile)");
                    write_warned = true;
                }
                dropped.fetch_add(1, Ordering::Relaxed);
                conn = None;
                next_try = std::time::Instant::now() + backoff;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    if let Some(mut s) = conn {
        let _ = s.write_all(&control(STOP, false));
    }
}

// Protobuf encoding, by hand (the dnstap schema is small and fixed).
fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}
fn key(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, (u64::from(field) << 3) | u64::from(wire));
}
fn bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    key(out, field, 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn uint(out: &mut Vec<u8>, field: u32, v: u64) {
    key(out, field, 0);
    varint(out, v);
}
fn fixed32(out: &mut Vec<u8>, field: u32, v: u32) {
    key(out, field, 5);
    out.extend_from_slice(&v.to_le_bytes());
}

/// One `Dnstap` message wrapping a `Message` of `kind`.
fn dnstap(identity: &[u8], version: &[u8], kind: u64, c: &Copy) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + c.query.len() + c.response.as_ref().map_or(0, Vec::len));
    uint(&mut m, 1, kind);
    let family_addr = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (1, v4.octets().to_vec()),
            None => (2, v6.octets().to_vec()),
        },
    };
    match c.side {
        Side::Client { peer, transport } => {
            let from = peer.map(family_addr);
            if let Some((family, _)) = &from {
                uint(&mut m, 2, *family);
            }
            // SocketProtocol: UDP 1, TCP 2, DOT 3, DOH 4, DOQ 7.
            let proto = match transport {
                Transport::Udp => 1,
                Transport::Tcp => 2,
                Transport::Dot => 3,
                Transport::Doh => 4,
                Transport::Doq => 7,
            };
            uint(&mut m, 3, proto);
            if let Some((_, addr)) = &from {
                bytes(&mut m, 4, addr);
            }
        }
        // REQ: OBS-007 (T9.19) — the upstream is the responder: response_address/port.
        Side::Forwarder { upstream, protocol } => {
            if let Some(a) = upstream {
                let (family, addr) = family_addr(a.ip());
                uint(&mut m, 2, family);
                uint(&mut m, 3, protocol);
                bytes(&mut m, 5, &addr);
                uint(&mut m, 7, u64::from(a.port()));
            } else {
                uint(&mut m, 3, protocol);
            }
        }
    }
    let secs = |ns: u128| u64::try_from(ns / 1_000_000_000).unwrap_or(0);
    let nanos = |ns: u128| u32::try_from(ns % 1_000_000_000).unwrap_or(0);
    uint(&mut m, 8, secs(c.query_ns));
    fixed32(&mut m, 9, nanos(c.query_ns));
    if !c.query.is_empty() {
        bytes(&mut m, 10, &c.query);
    }
    if matches!(kind, CLIENT_RESPONSE | FORWARDER_RESPONSE)
        && let Some(r) = &c.response
    {
        uint(&mut m, 12, secs(c.response_ns));
        fixed32(&mut m, 13, nanos(c.response_ns));
        if !r.is_empty() {
            bytes(&mut m, 14, r);
        }
    }
    let mut d = Vec::with_capacity(m.len() + 64);
    bytes(&mut d, 1, identity);
    bytes(&mut d, 2, version);
    bytes(&mut d, 14, &m);
    uint(&mut d, 15, 1); // Dnstap.Type MESSAGE
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal protobuf reader for the test: (field, wire, value bytes / varint).
    #[allow(clippy::many_single_char_names)]
    fn fields(mut b: &[u8]) -> Vec<(u32, Vec<u8>, u64)> {
        let mut out = Vec::new();
        let rd = |b: &mut &[u8]| {
            let mut v = 0u64;
            let mut shift = 0;
            loop {
                let x = b[0];
                *b = &b[1..];
                v |= u64::from(x & 0x7f) << shift;
                if x & 0x80 == 0 {
                    return v;
                }
                shift += 7;
            }
        };
        while !b.is_empty() {
            let k = rd(&mut b);
            let (f, w) = (u32::try_from(k >> 3).unwrap(), k & 7);
            match w {
                0 => {
                    let v = rd(&mut b);
                    out.push((f, Vec::new(), v));
                }
                2 => {
                    let n = usize::try_from(rd(&mut b)).unwrap();
                    out.push((f, b[..n].to_vec(), 0));
                    b = &b[n..];
                }
                5 => {
                    out.push((f, b[..4].to_vec(), 0));
                    b = &b[4..];
                }
                _ => panic!("wire type {w}"),
            }
        }
        out
    }

    /// REQ: OBS-007 — the Frame Streams handshake, then `CLIENT_QUERY` and `CLIENT_RESPONSE`
    /// messages carrying the client, the transport, and both wire messages; sampling.
    #[test]
    fn obs_007_dnstap_over_frame_streams() {
        let dir = std::env::temp_dir().join(format!("tt-dnstap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dnstap.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut s: &mut dyn Stream = &mut s;
            assert_eq!(read_control(s).unwrap(), READY);
            s.write_all(&control(ACCEPT, true)).unwrap();
            assert_eq!(read_control(s).unwrap(), START);
            let mut msgs = Vec::new();
            for _ in 0..2 {
                let mut l = [0u8; 4];
                s.read_exact(&mut l).unwrap();
                let mut f = vec![0u8; u32::from_be_bytes(l) as usize];
                s.read_exact(&mut f).unwrap();
                msgs.push(f);
            }
            let _ = &mut s;
            msgs
        });
        let mut cfg = telltale_config::Config::default();
        cfg.telemetry.dnstap.socket =
            Some(telltale_config::SafeString::new(path.to_str().unwrap()).unwrap());
        cfg.telemetry.dnstap.sample_every = 2;
        let tap = start(&cfg).unwrap();
        let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01".to_vec();
        let mut r = q.clone();
        r[2] = 0x81;
        let peer: IpAddr = "192.168.1.5".parse().unwrap();
        // The writer connects on its first loop: give it a moment, then offer 3 (2 sampled).
        std::thread::sleep(Duration::from_millis(200));
        tap.offer(peer, Transport::Dot, &q, Some(&r), 1_700_000_000_000_000);
        tap.offer(peer, Transport::Dot, &q, Some(&r), 1_700_000_000_000_000);
        let msgs = reader.join().unwrap();
        for (i, m) in msgs.iter().enumerate() {
            let top = fields(m);
            assert_eq!(
                top.iter().find(|x| x.0 == 15).unwrap().2,
                1,
                "Dnstap.Type MESSAGE"
            );
            let inner = fields(&top.iter().find(|x| x.0 == 14).unwrap().1);
            let get = |f: u32| inner.iter().find(|x| x.0 == f).unwrap();
            let kind = get(1).2;
            assert_eq!(
                kind,
                if i == 0 {
                    CLIENT_QUERY
                } else {
                    CLIENT_RESPONSE
                }
            );
            assert_eq!((get(2).2, get(3).2), (1, 3), "INET, DOT");
            assert_eq!(get(4).1, vec![192, 168, 1, 5]);
            assert_eq!(get(8).2, 1_700_000_000, "query time");
            assert_eq!(get(10).1, q);
            if kind == CLIENT_RESPONSE {
                assert_eq!(get(14).1, r);
            }
        }
        assert_eq!(tap.seen.load(Ordering::Relaxed), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REQ: OBS-007 (T9.19) — a forwarder copy: `FORWARDER_QUERY`/`FORWARDER_RESPONSE` with the
    /// upstream as the responder (address, port, protocol) and both wire messages.
    #[test]
    fn obs_007_dnstap_forwarder_messages() {
        let q =
            b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01".to_vec();
        let c = Copy {
            side: Side::Forwarder {
                upstream: Some("9.9.9.9:853".parse().unwrap()),
                protocol: 3,
            },
            query: q.clone(),
            response: Some(q.clone()),
            query_ns: 1_700_000_000_000_000_000,
            response_ns: 1_700_000_000_500_000_000,
        };
        for kind in [FORWARDER_QUERY, FORWARDER_RESPONSE] {
            let top = fields(&dnstap(b"node", b"v", kind, &c));
            let inner = fields(&top.iter().find(|x| x.0 == 14).unwrap().1);
            let get = |f: u32| inner.iter().find(|x| x.0 == f).unwrap();
            assert_eq!(get(1).2, kind);
            assert_eq!((get(2).2, get(3).2), (1, 3), "INET, DOT");
            assert_eq!(get(5).1, vec![9, 9, 9, 9], "the upstream answers");
            assert_eq!(get(7).2, 853);
            assert!(inner.iter().all(|x| x.0 != 4), "no client address");
            assert_eq!(get(10).1, q);
            assert_eq!(inner.iter().any(|x| x.0 == 14), kind == FORWARDER_RESPONSE);
        }
    }

    /// A query for `a.` with an OPT record that holds `options` (code, value).
    fn with_options(options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut rdata = Vec::new();
        for (code, value) in options {
            rdata.extend_from_slice(&code.to_be_bytes());
            rdata.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            rdata.extend_from_slice(value);
        }
        let mut m =
            b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x01a\x00\x00\x01\x00\x01".to_vec();
        m.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00");
        m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        m.extend(rdata);
        m
    }

    /// REQ: OBS-007, OBS-003 (ADR-343) — from privacy level 2 a copy doesn't say which client asked: no
    /// address in the frame, and none in the messages' EDNS options, the one to an upstream included. What
    /// can't be read to its end is left out.
    #[test]
    fn obs_007_no_client_is_named_from_privacy_level_2() {
        let mac = [2u8, 0, 0, 0xaa, 0xbb, 0xcc];
        let q = with_options(&[
            (8, &[0, 1, 32, 0, 192, 168, 1, 5]),
            (10, b"cookie-1"),
            (12, &[7, 7]),
            (20292, b"ODNS-192.168.1.5"),
            (65001, &mac),
        ]);
        let blank = with_options(&[
            (8, &[0, 1, 32, 0, 0, 0, 0, 0]),
            (10, &[0; 8]),
            (12, &[7, 7]),
            (20292, &[0; 16]),
            (65001, &[0; 6]),
        ]);
        let copy = |side, query: &[u8]| Copy {
            side,
            query: query.to_vec(),
            response: Some(query.to_vec()),
            query_ns: 1,
            response_ns: 2,
        };
        let client = || Side::Client {
            peer: Some("192.168.1.5".parse().unwrap()),
            transport: Transport::Dot,
        };
        let upstream = || Side::Forwarder {
            upstream: Some("9.9.9.9:853".parse().unwrap()),
            protocol: 3,
        };
        let inner = |c: &Copy, kind| {
            let top = fields(&dnstap(b"node", b"v", kind, c));
            fields(&top.iter().find(|x| x.0 == 14).unwrap().1)
        };
        for (side, kind) in [
            (client(), CLIENT_RESPONSE),
            (upstream(), FORWARDER_RESPONSE),
        ] {
            let mut c = copy(side, &q);
            c.leave_out_client();
            let f = inner(&c, kind);
            let get = |n: u32| f.iter().find(|x| x.0 == n);
            assert!(get(4).is_none(), "no client address");
            assert_eq!(get(3).unwrap().2, 3, "the protocol stays");
            assert_eq!(get(10).unwrap().1, blank);
            assert_eq!(get(14).unwrap().1, blank);
            assert_eq!(get(5).is_some(), kind == FORWARDER_RESPONSE);
        }
        // Cut short inside the options.
        let mut c = copy(client(), &q[..q.len() - 3]);
        c.leave_out_client();
        let f = inner(&c, CLIENT_RESPONSE);
        assert!(f.iter().all(|x| x.0 != 10 && x.0 != 14), "no message");
    }

    /// REQ: OBS-007, OBS-003 (ADR-343) — the level is the one in effect now: 3 copies nothing, a copy that
    /// waited in the queue is sent as the new level says, and a lower level brings the copies back.
    #[test]
    fn obs_007_the_privacy_level_is_followed_while_running() {
        let q = with_options(&[]);
        let peer: IpAddr = "192.168.1.5".parse().unwrap();
        let (tx, rx) = sync_channel::<Copy>(10);
        let tap = Tap {
            every: 1,
            seen: AtomicU64::new(0),
            seen_forwarder: AtomicU64::new(0),
            privacy: std::sync::Arc::new(AtomicU8::new(3)),
            tx,
            dropped: std::sync::Arc::new(AtomicU64::new(0)),
        };
        tap.offer(peer, Transport::Udp, &q, None, 1);
        assert!(rx.try_recv().is_err(), "nothing at level 3");
        tap.set_privacy(0);
        tap.offer(peer, Transport::Udp, &q, None, 1);
        assert!(rx.try_recv().is_ok());

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = Target::Tcp(l.local_addr().unwrap().to_string());
        for (level, sent) in [(0, Some(true)), (2, Some(false)), (3, None)] {
            tap.set_privacy(0);
            // Taken at level 0, written at `level`.
            tap.offer(peer, Transport::Udp, &q, None, 1);
            let c = rx.try_recv().unwrap();
            let (tx, rx) = sync_channel::<Copy>(1);
            let privacy = AtomicU8::new(level);
            let got = std::thread::scope(|s| {
                let reader = s.spawn(|| {
                    let (mut s, _) = l.accept().unwrap();
                    let s: &mut dyn Stream = &mut s;
                    assert_eq!(read_control(s).unwrap(), READY);
                    s.write_all(&control(ACCEPT, true)).unwrap();
                    assert_eq!(read_control(s).unwrap(), START);
                    let mut rest = Vec::new();
                    s.read_to_end(&mut rest).unwrap();
                    rest
                });
                let (target, privacy) = (&target, &privacy);
                s.spawn(move || writer(target, &rx, b"node", &AtomicU64::new(0), privacy));
                tx.send(c).unwrap();
                drop(tx);
                reader.join().unwrap()
            });
            let stop = control(STOP, false);
            let frames = got.strip_suffix(stop.as_slice()).unwrap();
            let named = frames.windows(4).any(|w| w == [192, 168, 1, 5]);
            assert_eq!((!frames.is_empty()).then_some(named), sent, "level {level}");
        }
    }
}
