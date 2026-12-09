//! What each client may download in REQ results: an allowance of bytes that
//! refills at a steady rate. A client may take a burst's worth at once; once
//! it's spent, its next REQ waits until there's room again, then is answered
//! in full. An app opening never notices, and a client downloading the whole
//! store gets it all, at the rate.
//!
//! What's charged is what's sent, after it's sent, so one REQ's results are
//! never cut short: a client can overdraw by a REQ's worth, or by several
//! sent at once, and waits that much longer after.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::auth::Authed;
use crate::config::{Config, Exempt};
use crate::plugin::Peer;

use super::monitors::ConnId;

/// How often clients whose allowance has refilled are forgotten.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// How often, at most, a client being held back is logged.
const SAY_EVERY: Duration = Duration::from_secs(60);

/// Who an allowance is for: an IPv4 address, an IPv6 /64, which one
/// machine usually has to itself, or one connection over Tor, whose clients
/// all come from nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Client {
    V4(Ipv4Addr),
    V6(u64),
    Tor(ConnId),
}

impl Client {
    pub fn of(peer: Peer, conn: ConnId) -> Client {
        match peer {
            Peer::Tor => Client::Tor(conn),
            Peer::Ip(ip) => match ip.to_canonical() {
                IpAddr::V4(ip) => Client::V4(ip),
                IpAddr::V6(ip) => Client::V6((u128::from(ip) >> 64) as u64),
            },
        }
    }
}

/// A client's allowance, spent: what's been sent and hasn't refilled yet.
struct Spent {
    bytes: f64,
    at: Instant,
    /// When the client was last logged as held back.
    said: Option<Instant>,
}

struct Clients {
    spent: HashMap<Client, Spent>,
    swept: Instant,
}

pub struct Throttle {
    /// Bytes a second.
    rate: f64,
    burst: f64,
    max_wait: Duration,
    exempt: Vec<Exempt>,
    clients: Mutex<Clients>,
}

/// What a REQ is to do about its client's allowance.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Run now.
    Go,
    /// Run after this long.
    Wait(Duration),
    /// Refuse: it would wait this long, past the most a REQ may.
    Refuse(Duration),
}

impl Throttle {
    /// The allowance `config` sets, if it's on.
    pub fn new(config: &Config, now: Instant) -> Option<Throttle> {
        (config.req_bytes_per_second > 0).then(|| Throttle {
            rate: config.req_bytes_per_second as f64,
            burst: config.req_burst_bytes as f64,
            max_wait: Duration::from_secs(config.req_max_wait_seconds),
            exempt: config.req_exempt.clone(),
            clients: Mutex::new(Clients {
                spent: HashMap::new(),
                swept: now,
            }),
        })
    }

    /// Whether a connection from `peer` has no allowance at all.
    pub fn exempts_peer(&self, peer: Peer) -> bool {
        match peer {
            Peer::Ip(ip) => self.exempt.iter().any(|exempt| exempt.covers(ip)),
            Peer::Tor => false,
        }
    }

    /// Whether a connection authenticated as `authed` has no allowance.
    pub fn exempts_authed(&self, authed: &Authed) -> bool {
        self.exempt
            .iter()
            .any(|exempt| matches!(exempt, Exempt::Pubkey(pubkey) if authed.contains(pubkey)))
    }

    fn clients(&self) -> std::sync::MutexGuard<'_, Clients> {
        self.clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// What's left of `spent` at `now`, as it refills.
    fn left(&self, spent: &Spent, now: Instant) -> f64 {
        let refilled = now.saturating_duration_since(spent.at).as_secs_f64() * self.rate;
        (spent.bytes - refilled).max(0.0)
    }

    /// What `client`'s next REQ is to do, at `now`.
    pub fn verdict(&self, client: Client, now: Instant) -> Verdict {
        let clients = self.clients();
        let Some(spent) = clients.spent.get(&client) else {
            return Verdict::Go;
        };
        let over = self.left(spent, now) - self.burst;
        if over <= 0.0 {
            return Verdict::Go;
        }
        let wait = Duration::from_secs_f64(over / self.rate);
        match wait <= self.max_wait {
            true => Verdict::Wait(wait),
            false => Verdict::Refuse(wait),
        }
    }

    /// Note that `client` was sent `bytes` at `now`.
    pub fn charge(&self, client: Client, bytes: usize, now: Instant) {
        let mut clients = self.clients();
        if now.saturating_duration_since(clients.swept) >= SWEEP_EVERY {
            clients.swept = now;
            clients.spent.retain(|_, spent| self.left(spent, now) > 0.0);
        }
        let spent = clients.spent.entry(client).or_insert(Spent {
            bytes: 0.0,
            at: now,
            said: None,
        });
        spent.bytes = self.left(spent, now) + bytes as f64;
        spent.at = now;
    }

    /// Whether to log that `client` is being held back, at `now`: once a
    /// minute at most.
    pub fn say(&self, client: Client, now: Instant) -> bool {
        let mut clients = self.clients();
        let Some(spent) = clients.spent.get_mut(&client) else {
            return false;
        };
        if spent
            .said
            .is_some_and(|said| now.saturating_duration_since(said) < SAY_EVERY)
        {
            return false;
        }
        spent.said = Some(now);
        true
    }

    /// How much `client` has spent past its burst, at `now`, in bytes.
    pub fn owed(&self, client: Client, now: Instant) -> u64 {
        let clients = self.clients();
        clients.spent.get(&client).map_or(0, |spent| {
            (self.left(spent, now) - self.burst).max(0.0) as u64
        })
    }

    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.clients().spent.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn throttle(rate: u64, burst: u64, max_wait: u64, now: Instant) -> Throttle {
        let mut config = crate::relay::tests_config();
        config.req_bytes_per_second = rate;
        config.req_burst_bytes = burst;
        config.req_max_wait_seconds = max_wait;
        Throttle::new(&config, now).unwrap()
    }

    fn ip(text: &str) -> Client {
        Client::of(Peer::Ip(text.parse().unwrap()), 0)
    }

    #[test]
    fn off_at_zero() {
        let mut config = crate::relay::tests_config();
        config.req_bytes_per_second = 0;
        assert!(Throttle::new(&config, Instant::now()).is_none());
    }

    #[test]
    fn a_burst_is_free_and_then_it_refills_at_the_rate() {
        let now = Instant::now();
        let t = throttle(1000, 5000, 60, now);
        let a = ip("192.0.2.1");
        assert_eq!(t.verdict(a, now), Verdict::Go);
        t.charge(a, 5000, now);
        assert_eq!(t.verdict(a, now), Verdict::Go);
        // 3000 past the burst: three seconds at 1000 a second.
        t.charge(a, 3000, now);
        assert_eq!(t.verdict(a, now), Verdict::Wait(Duration::from_secs(3)));
        assert_eq!(t.owed(a, now), 3000);
        let later = now + Duration::from_secs(2);
        assert_eq!(t.verdict(a, later), Verdict::Wait(Duration::from_secs(1)));
        assert_eq!(t.verdict(a, now + Duration::from_secs(3)), Verdict::Go);
        // Others aren't held back.
        assert_eq!(t.verdict(ip("192.0.2.2"), now), Verdict::Go);
    }

    #[test]
    fn refuses_what_would_wait_too_long() {
        let now = Instant::now();
        let t = throttle(1000, 0, 10, now);
        let a = ip("192.0.2.1");
        t.charge(a, 10_000, now);
        assert_eq!(t.verdict(a, now), Verdict::Wait(Duration::from_secs(10)));
        t.charge(a, 1, now);
        assert!(matches!(t.verdict(a, now), Verdict::Refuse(_)));
    }

    #[test]
    fn an_ipv6_client_is_its_64() {
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
        assert_ne!(Client::of(Peer::Tor, 1), Client::of(Peer::Tor, 2));
    }

    #[test]
    fn forgets_clients_once_theyve_refilled() {
        let now = Instant::now();
        let t = throttle(1000, 0, 60, now);
        t.charge(ip("192.0.2.1"), 1000, now);
        t.charge(ip("192.0.2.2"), 1_000_000, now);
        let later = now + SWEEP_EVERY;
        t.charge(ip("192.0.2.3"), 1, later);
        assert_eq!(t.remembered(), 2);
    }

    #[test]
    fn says_so_once_a_minute() {
        let now = Instant::now();
        let t = throttle(1, 0, 60, now);
        let a = ip("192.0.2.1");
        assert!(!t.say(a, now));
        t.charge(a, 1_000_000, now);
        assert!(t.say(a, now));
        assert!(!t.say(a, now + Duration::from_secs(59)));
        assert!(t.say(a, now + SAY_EVERY));
    }

    #[test]
    fn exempts_addresses_and_pubkeys() {
        let mut config = crate::relay::tests_config();
        config.req_bytes_per_second = 1000;
        config.req_exempt = vec![
            Exempt::Net {
                net: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            },
            Exempt::Pubkey([7; 32]),
        ];
        let t = Throttle::new(&config, Instant::now()).unwrap();
        assert!(t.exempts_peer(Peer::Ip("10.1.2.3".parse().unwrap())));
        assert!(!t.exempts_peer(Peer::Ip("11.1.2.3".parse().unwrap())));
        assert!(!t.exempts_peer(Peer::Tor));
        assert!(t.exempts_authed(&[[7; 32]].into()));
        assert!(!t.exempts_authed(&[[8; 32]].into()));
    }
}
