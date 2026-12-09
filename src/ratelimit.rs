// SPDX-License-Identifier: Apache-2.0
//! A per-client limit for the handshake endpoint.
//!
//! Each handshake costs the server an ML-KEM-768 key generation, an X25519 key generation and
//! two signatures, and occupies one of [`alterion_ecdh::MAX_HANDSHAKES`] slots for 60 seconds.
//! That cap is global, so without a per-client limit one sender at roughly 170 requests per
//! second keeps the table full and every other client gets 503.
//!
//! [`ClientLimiter`] is a token bucket per client key. With the default of 30 handshakes per
//! minute, one client can hold at most 30 pending slots, so filling the table takes more than
//! 330 distinct clients instead of one.
//!
//! What it is not: protection against a distributed flood, or against a client that can change
//! its address at will. Put a network-level limit in front as well. Its own memory is bounded
//! ([`MAX_TRACKED_CLIENTS`]); when the table is full of active clients, unknown clients are
//! refused rather than admitted unmetered.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default handshakes per client per minute.
pub const DEFAULT_HANDSHAKES_PER_MINUTE: u32 = 30;

/// Upper bound on clients tracked at once. About 100 bytes each.
pub const MAX_TRACKED_CLIENTS: usize = 100_000;

struct Bucket {
    tokens: f64,
    last:   Instant,
}

/// Token bucket per client key. Cheap to share behind an `Arc`.
pub struct ClientLimiter {
    per_minute: u32,
    buckets:    Mutex<HashMap<String, Bucket>>,
}

impl ClientLimiter {
    /// `per_minute` is both the refill rate and the burst size. `0` disables the limit.
    pub fn new(per_minute: u32) -> Self {
        Self { per_minute, buckets: Mutex::new(HashMap::new()) }
    }

    pub fn per_minute(&self) -> u32 { self.per_minute }

    /// Takes one token for `client`. `false` means the client is over its limit.
    pub fn allow(&self, client: &str) -> bool {
        self.allow_at(client, Instant::now())
    }

    fn allow_at(&self, client: &str, now: Instant) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let burst = f64::from(self.per_minute);
        let rate  = burst / 60.0;
        // A poisoned lock means another thread panicked mid-update; the map is still usable.
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = buckets.get_mut(client) {
            let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
            b.tokens = (b.tokens + elapsed * rate).min(burst);
            b.last   = now;
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                return true;
            }
            return false;
        }
        if buckets.len() >= MAX_TRACKED_CLIENTS {
            // Drop clients whose bucket has refilled completely: they carry no state worth
            // keeping. If none can be dropped, the table is full of active clients.
            let full_after = Duration::from_secs(60);
            buckets.retain(|_, b| now.saturating_duration_since(b.last) < full_after);
            if buckets.len() >= MAX_TRACKED_CLIENTS {
                return false;
            }
        }
        buckets.insert(client.to_owned(), Bucket { tokens: burst - 1.0, last: now });
        true
    }
}

/// The limiter key for a client address.
///
/// An IPv4 address is used whole. An IPv6 address is cut to its /64, because one subscriber
/// normally controls a whole /64 and could otherwise use a fresh address per request.
///
/// Pass the address of the real client. Behind a reverse proxy that is the address the proxy
/// reports, and only when the connection really comes from that proxy; a forwarded header taken
/// from an arbitrary caller lets the caller choose its own key.
pub fn client_key(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_gets_its_burst_then_is_refused_then_refills() {
        let l = ClientLimiter::new(30);
        let t0 = Instant::now();
        for i in 0..30 {
            assert!(l.allow_at("a", t0), "request {i} is inside the burst");
        }
        assert!(!l.allow_at("a", t0), "request 31 in the same instant is refused");
        // 30 per minute is one every two seconds.
        assert!(!l.allow_at("a", t0 + Duration::from_millis(1900)));
        assert!(l.allow_at("a", t0 + Duration::from_millis(4100)));
        assert!(l.allow_at("a", t0 + Duration::from_secs(600)));
    }

    #[test]
    fn one_client_cannot_use_another_clients_allowance() {
        let l = ClientLimiter::new(2);
        let t0 = Instant::now();
        assert!(l.allow_at("a", t0) && l.allow_at("a", t0) && !l.allow_at("a", t0));
        assert!(l.allow_at("b", t0), "b is unaffected by a");
    }

    #[test]
    fn the_bucket_never_holds_more_than_the_burst() {
        let l = ClientLimiter::new(3);
        let t0 = Instant::now();
        assert!(l.allow_at("a", t0));
        let later = t0 + Duration::from_secs(86_400);
        assert!(l.allow_at("a", later) && l.allow_at("a", later) && l.allow_at("a", later));
        assert!(!l.allow_at("a", later), "a day of idleness buys one burst, not more");
    }

    #[test]
    fn zero_disables_the_limit() {
        let l = ClientLimiter::new(0);
        for _ in 0..1000 {
            assert!(l.allow("a"));
        }
    }

    #[test]
    fn the_table_is_bounded_and_refuses_new_clients_when_full_of_active_ones() {
        let l = ClientLimiter::new(30);
        let t0 = Instant::now();
        for i in 0..MAX_TRACKED_CLIENTS {
            assert!(l.allow_at(&i.to_string(), t0));
        }
        assert!(!l.allow_at("one-too-many", t0), "full of active clients: unknown client refused");
        assert!(l.allow_at("0", t0), "a tracked client keeps its own allowance");
        // A minute later every idle bucket has refilled and can be dropped.
        assert!(l.allow_at("one-too-many", t0 + Duration::from_secs(61)));
        assert!(l.buckets.lock().unwrap().len() <= MAX_TRACKED_CLIENTS);
    }

    #[test]
    fn ipv6_is_keyed_by_its_slash_64_and_mapped_ipv4_by_the_ipv4_address() {
        let a: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(client_key(v4), "192.0.2.7");
        assert_eq!(client_key(mapped), client_key(v4));
    }
}
