//! In-memory per-IP token-bucket rate limiter (single instance, stage 1).
//!
//! Stage 2 (multiple app instances) needs a shared store; see
//! INFRASTRUCTURE_1000_USERS.md §5. Memory is bounded: idle buckets are
//! pruned, and the table never grows beyond `max_entries`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug)]
pub struct RateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
    idle_after: Duration,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl RateLimiter {
    pub fn per_minute(limit: u32) -> Self {
        Self::new(limit, Duration::from_secs(60), 100_000)
    }

    pub fn new(limit: u32, window: Duration, max_entries: usize) -> Self {
        let capacity = f64::from(limit.max(1));
        Self {
            capacity,
            refill_per_sec: capacity / window.as_secs_f64().max(0.001),
            max_entries: max_entries.max(1),
            idle_after: window * 2,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true when the request may proceed.
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }

    pub fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        // A poisoned lock means a panic elsewhere; fail closed for this request.
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };

        if map.len() >= self.max_entries && !map.contains_key(&ip) {
            let idle = self.idle_after;
            map.retain(|_, b| now.saturating_duration_since(b.last) < idle);
            if map.len() >= self.max_entries {
                // Table full of active clients (likely a distributed flood):
                // refuse new clients rather than grow memory without bound.
                return false;
            }
        }

        let bucket = map.entry(ip).or_insert(Bucket {
            tokens: self.capacity,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 2));

    #[test]
    fn allows_up_to_limit_then_blocks() {
        let rl = RateLimiter::new(3, Duration::from_secs(60), 10);
        let t = Instant::now();
        assert!(rl.check_at(A, t));
        assert!(rl.check_at(A, t));
        assert!(rl.check_at(A, t));
        assert!(!rl.check_at(A, t));
    }

    #[test]
    fn buckets_are_per_ip() {
        let rl = RateLimiter::new(1, Duration::from_secs(60), 10);
        let t = Instant::now();
        assert!(rl.check_at(A, t));
        assert!(!rl.check_at(A, t));
        assert!(rl.check_at(B, t));
    }

    #[test]
    fn refills_over_time() {
        let rl = RateLimiter::new(60, Duration::from_secs(60), 10);
        let t = Instant::now();
        for _ in 0..60 {
            assert!(rl.check_at(A, t));
        }
        assert!(!rl.check_at(A, t));
        assert!(rl.check_at(A, t + Duration::from_millis(1_100)));
    }

    #[test]
    fn memory_is_bounded_and_idle_entries_are_pruned() {
        let rl = RateLimiter::new(5, Duration::from_secs(1), 2);
        let t = Instant::now();
        assert!(rl.check_at(A, t));
        assert!(rl.check_at(B, t));
        let c: IpAddr = [198, 51, 100, 3].into();
        // Table is full of active clients: new client refused, no growth.
        assert!(!rl.check_at(c, t));
        assert_eq!(rl.len(), 2);
        // After the idle period the old entries are pruned.
        assert!(rl.check_at(c, t + Duration::from_secs(5)));
        assert_eq!(rl.len(), 1);
    }
}
