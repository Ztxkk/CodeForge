//! Limits that keep single visitors from guessing passwords or exhausting the server.

use crate::error::{ApiError, ApiResult};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Number of actions per key and period. The period starts with the first action.
pub struct Limiter<K> {
    limit: u32,
    period: Duration,
    state: Mutex<State<K>>,
}

struct State<K> {
    counts: HashMap<K, (u32, Instant)>,
    cleaned: Instant,
}

impl<K: Eq + Hash> Limiter<K> {
    pub fn new(limit: u32, period: Duration) -> Limiter<K> {
        Limiter { limit, period, state: Mutex::new(State { counts: HashMap::new(), cleaned: Instant::now() }) }
    }

    /// Counts an action and tells whether it is allowed. Counting before the action, not after it, also
    /// stops many simultaneous ones.
    pub fn take(&self, key: K) -> ApiResult<bool> {
        let mut state = self.state.lock().map_err(ApiError::internal)?;
        if state.cleaned.elapsed() > self.period {
            state.counts.retain(|_, (_, since)| since.elapsed() < self.period);
            state.cleaned = Instant::now();
        }
        let (count, since) = state.counts.entry(key).or_insert((0, Instant::now()));
        if since.elapsed() >= self.period {
            (*count, *since) = (0, Instant::now());
        }
        *count = count.saturating_add(1);
        Ok(*count <= self.limit)
    }

    /// Takes one action back.
    pub fn give_back(&self, key: &K) -> ApiResult<()> {
        if let Some((count, _)) = self.state.lock().map_err(ApiError::internal)?.counts.get_mut(key) {
            *count = count.saturating_sub(1);
        }
        Ok(())
    }

    /// Starts again from zero.
    pub fn forget(&self, key: &K) -> ApiResult<()> {
        self.state.lock().map_err(ApiError::internal)?.counts.remove(key);
        Ok(())
    }
}

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

pub struct Limits {
    /// All requests of an address.
    pub requests: Limiter<IpAddr>,
    /// Failed sign-ins of an address.
    pub sign_ins: Limiter<IpAddr>,
    /// Failed sign-ins for a name, from any address.
    pub names: Limiter<String>,
    /// Attempts to register, which cost computing time.
    pub registration_attempts: Limiter<IpAddr>,
    pub registrations: Limiter<IpAddr>,
    pub all_registrations: Limiter<()>,
    /// Analyses that a member starts.
    pub analyses: Limiter<i64>,
    /// Reports that arrive for the projects of a member.
    pub uploads: Limiter<i64>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            requests: Limiter::new(600, MINUTE),
            sign_ins: Limiter::new(10, 15 * MINUTE),
            names: Limiter::new(20, 15 * MINUTE),
            registration_attempts: Limiter::new(20, HOUR),
            registrations: Limiter::new(3, DAY),
            all_registrations: Limiter::new(200, DAY),
            analyses: Limiter::new(10, HOUR),
            uploads: Limiter::new(30, HOUR),
        }
    }
}

/// What counts as one visitor. Providers give every customer a whole /64 network of IPv6 addresses.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_are_limited_per_key_and_period() {
        let limiter = Limiter::new(2, Duration::from_millis(80));
        assert!(limiter.take("a").unwrap() && limiter.take("a").unwrap() && !limiter.take("a").unwrap());
        assert!(limiter.take("b").unwrap());
        limiter.forget(&"a").unwrap();
        assert!(limiter.take("a").unwrap() && limiter.take("a").unwrap());
        limiter.give_back(&"a").unwrap();
        assert!(limiter.take("a").unwrap() && !limiter.take("a").unwrap());
        std::thread::sleep(Duration::from_millis(100));
        assert!(limiter.take("a").unwrap());
        assert_eq!(limiter.state.lock().unwrap().counts.len(), 1, "old entries do not pile up");
    }

    #[test]
    fn a_network_counts_as_one_visitor() {
        let of = |text: &str| network(text.parse().unwrap()).to_string();
        assert_eq!(of("2001:db8:1:2:aaaa::1"), of("2001:db8:1:2:bbbb::2"));
        assert_ne!(of("2001:db8:1:2::1"), of("2001:db8:1:3::1"));
        assert_eq!(of("::ffff:192.0.2.1"), "192.0.2.1");
    }
}
