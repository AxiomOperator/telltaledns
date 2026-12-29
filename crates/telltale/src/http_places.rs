//! REQ: NFR-001, API-003 — who gets a connection on an HTTP listener (the API's, plain or HTTPS, and
//! the metrics one).
//!
//! A listener holds a fixed number of connections. Taken first come first served, one device that
//! opens them all and sends nothing keeps everyone else out, a Kubernetes probe or `telltale
//! health` included, and the pod is restarted for it. So the last places are for addresses that hold
//! few, and addresses outside `[access] allowed_networks`, which only ever get a 403, have a few places
//! of their own.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// Connections a listener holds open for addresses that aren't allowed, to answer 403.
const REFUSED: usize = 16;
/// An address that holds this many gets none of the last places.
const FEW: usize = 4;

/// Whether an address may use the listener.
pub(crate) type Allowed = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

#[derive(Default)]
struct Held {
    allowed: usize,
    refused: usize,
    by_address: HashMap<IpAddr, usize>,
}

/// The places of one listener.
pub(crate) struct Places {
    max: usize,
    /// The last places, an eighth of them.
    last: usize,
    allowed: Allowed,
    held: Mutex<Held>,
}

/// One connection's place; given back when dropped.
pub(crate) struct Place {
    places: Arc<Places>,
    ip: IpAddr,
    allowed: bool,
}

/// What connections are counted by: an IPv6 device picks its own addresses in its /64.
fn counted_as(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() & (u128::MAX << 64)).into()),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Places {
    pub(crate) fn new(max: usize, allowed: Allowed) -> Arc<Self> {
        let max = max.max(1);
        Arc::new(Self {
            max,
            last: max / 8,
            allowed,
            held: Mutex::default(),
        })
    }

    /// A place for a connection from `ip`, or `None` when it is to be closed.
    pub(crate) fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let allowed = (self.allowed)(ip);
        let ip = counted_as(ip);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if allowed {
            let mine = held.by_address.get(&ip).copied().unwrap_or(0);
            let limit = if mine < FEW {
                self.max
            } else {
                self.max - self.last
            };
            if held.allowed >= limit {
                return None;
            }
            held.allowed += 1;
            held.by_address.insert(ip, mine + 1);
        } else {
            if held.refused >= REFUSED {
                return None;
            }
            held.refused += 1;
        }
        drop(held);
        Some(Place {
            places: Arc::clone(self),
            ip,
            allowed,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self
            .places
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.allowed {
            held.refused = held.refused.saturating_sub(1);
            return;
        }
        held.allowed = held.allowed.saturating_sub(1);
        if let Some(n) = held.by_address.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                held.by_address.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: NFR-001, API-003 — one address can't take every place: a probe from another still gets
    /// in, and so do a few connections each from many others. Places come back when they are dropped.
    #[test]
    fn nfr_001_one_address_never_takes_every_place() {
        let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
        let p = Places::new(256, Arc::new(|_| true));
        let mut hog: Vec<Place> = std::iter::from_fn(|| p.enter(ip(1))).collect();
        assert_eq!(hog.len(), 224);
        // Eight others with four each, then it is full for everyone.
        let mut others: Vec<Place> = (2..10)
            .flat_map(|n| std::iter::from_fn(|| p.enter(ip(n))).collect::<Vec<_>>())
            .collect();
        assert_eq!(others.len(), 32);
        assert!(p.enter(ip(99)).is_none());
        others.pop();
        assert!(p.enter(ip(1)).is_none(), "not one of the last places");
        assert!(p.enter(ip(99)).is_some());
        hog.clear();
        others.clear();
        let held = p.held.lock().unwrap();
        assert_eq!((held.allowed, held.by_address.len()), (0, 0));
    }

    /// REQ: NFR-001, API-003 — an IPv6 device counts once, whichever of its addresses it uses.
    #[test]
    fn nfr_001_an_ipv6_network_counts_as_one_address() {
        let p = Places::new(16, Arc::new(|_| true));
        let mut n = 0u32;
        let held: Vec<Place> = std::iter::from_fn(|| {
            n += 1;
            p.enter(format!("2001:db8:0:1::{n:x}").parse().unwrap())
        })
        .collect();
        assert_eq!(held.len(), 14);
        assert!(p.enter("2001:db8:0:2::1".parse().unwrap()).is_some());
        assert!(p.enter("::ffff:192.0.2.1".parse().unwrap()).is_some());
    }

    /// REQ: OPS-009, NFR-001 — addresses that aren't allowed take none of the listener's places.
    #[test]
    fn nfr_001_addresses_that_are_not_allowed_take_no_place() {
        let p = Places::new(8, Arc::new(|ip| ip.is_loopback()));
        let away = IpAddr::from([203, 0, 113, 7]);
        let refused: Vec<Place> = std::iter::from_fn(|| p.enter(away)).collect();
        assert_eq!(refused.len(), REFUSED);
        let here = IpAddr::from([127, 0, 0, 1]);
        let mine: Vec<Place> = std::iter::from_fn(|| p.enter(here)).collect();
        assert_eq!(mine.len(), 7);
        drop(refused);
        assert!(p.enter(away).is_some());
    }
}
