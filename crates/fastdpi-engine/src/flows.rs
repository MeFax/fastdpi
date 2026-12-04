//! Socket owner table fed by the WinDivert SOCKET layer.
//!
//! The socket tracker thread inserts `(protocol, local port) → pid` on
//! CONNECT/BIND events and removes it on CLOSE; workers look the sender of a
//! first-flight packet up here before falling back to the (much slower) OS
//! connection tables. Lookups that had to use the fallback are cached here as
//! well.
//!
//! Entries expire `ttl` after they were inserted (a port may be reused by
//! another process once its socket is gone and the CLOSE event was missed).
//! The table never holds more than `capacity` entries: expired entries are
//! dropped first, then the oldest ones.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct Owner {
    pid: u32,
    at: Instant,
}

/// `(ip protocol, local port) → pid` with expiry.
pub struct OwnerTable {
    capacity: usize,
    ttl: Duration,
    map: Mutex<HashMap<(u8, u16), Owner>>,
}

impl OwnerTable {
    /// A `capacity` of 0 is treated as 1.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            ttl,
            map: Mutex::new(HashMap::with_capacity(capacity.min(4096))),
        }
    }

    /// Records (or refreshes) the owner of a local port.
    pub fn insert(&self, protocol: u8, local_port: u16, pid: u32, now: Instant) {
        let key = (protocol, local_port);
        let mut map = self.map.lock();
        if map.len() >= self.capacity && !map.contains_key(&key) {
            let ttl = self.ttl;
            map.retain(|_, o| !expired(o, now, ttl));
            while map.len() >= self.capacity {
                let Some(oldest) = map.iter().min_by_key(|(_, o)| o.at).map(|(k, _)| *k) else {
                    break;
                };
                map.remove(&oldest);
            }
        }
        map.insert(key, Owner { pid, at: now });
    }

    pub fn remove(&self, protocol: u8, local_port: u16) {
        self.map.lock().remove(&(protocol, local_port));
    }

    /// Removes the entry only while it still belongs to `pid` (a CLOSE event
    /// arriving after the port was re-bound by another process must not
    /// delete the new owner). Returns whether an entry was removed.
    pub fn remove_owned(&self, protocol: u8, local_port: u16, pid: u32) -> bool {
        let mut map = self.map.lock();
        let key = (protocol, local_port);
        if map.get(&key).is_some_and(|o| o.pid == pid) {
            map.remove(&key);
            true
        } else {
            false
        }
    }

    pub fn get(&self, protocol: u8, local_port: u16, now: Instant) -> Option<u32> {
        let key = (protocol, local_port);
        let mut map = self.map.lock();
        let owner = *map.get(&key)?;
        if expired(&owner, now, self.ttl) {
            map.remove(&key);
            return None;
        }
        Some(owner.pid)
    }

    pub fn expire(&self, now: Instant) {
        let ttl = self.ttl;
        self.map.lock().retain(|_, o| !expired(o, now, ttl));
    }

    pub fn len(&self) -> usize {
        self.map.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.lock().is_empty()
    }

    /// Forgets every entry.
    pub fn clear(&self) {
        self.map.lock().clear();
    }
}

impl std::fmt::Debug for OwnerTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerTable")
            .field("capacity", &self.capacity)
            .field("ttl", &self.ttl)
            .field("len", &self.len())
            .finish()
    }
}

fn expired(owner: &Owner, now: Instant, ttl: Duration) -> bool {
    now.saturating_duration_since(owner.at) > ttl
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    #[test]
    fn insert_get_remove() {
        let t = OwnerTable::new(16, Duration::from_secs(60));
        let now = Instant::now();
        assert!(t.is_empty());
        t.insert(TCP, 50000, 1234, now);
        t.insert(UDP, 50000, 99, now);
        assert_eq!(t.get(TCP, 50000, now), Some(1234));
        assert_eq!(t.get(UDP, 50000, now), Some(99));
        assert_eq!(t.get(TCP, 50001, now), None);
        assert_eq!(t.len(), 2);
        t.remove(TCP, 50000);
        assert_eq!(t.get(TCP, 50000, now), None);
        assert_eq!(t.get(UDP, 50000, now), Some(99));
        t.clear();
        assert!(t.is_empty());
    }

    #[test]
    fn reinsert_replaces_owner() {
        let t = OwnerTable::new(16, Duration::from_secs(60));
        let now = Instant::now();
        t.insert(TCP, 1, 10, now);
        t.insert(TCP, 1, 20, now);
        assert_eq!(t.get(TCP, 1, now), Some(20));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn remove_owned_checks_pid() {
        let t = OwnerTable::new(16, Duration::from_secs(60));
        let now = Instant::now();
        t.insert(TCP, 1, 10, now);
        assert!(!t.remove_owned(TCP, 1, 11));
        assert_eq!(t.get(TCP, 1, now), Some(10));
        assert!(t.remove_owned(TCP, 1, 10));
        assert_eq!(t.get(TCP, 1, now), None);
        assert!(!t.remove_owned(TCP, 1, 10));
    }

    #[test]
    fn expiry() {
        let ttl = Duration::from_secs(5);
        let t = OwnerTable::new(16, ttl);
        let t0 = Instant::now();
        t.insert(TCP, 1, 10, t0);
        t.insert(TCP, 2, 20, t0 + Duration::from_secs(3));
        assert_eq!(t.get(TCP, 1, t0 + ttl), Some(10), "live at exactly ttl");
        // Expired on lookup (and removed).
        assert_eq!(t.get(TCP, 1, t0 + ttl + Duration::from_millis(1)), None);
        assert_eq!(t.len(), 1);
        t.expire(t0 + Duration::from_secs(9));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn bounded_evicts_expired_then_oldest() {
        let ttl = Duration::from_secs(10);
        let t = OwnerTable::new(3, ttl);
        let t0 = Instant::now();
        t.insert(TCP, 1, 1, t0);
        t.insert(TCP, 2, 2, t0 + Duration::from_secs(1));
        t.insert(TCP, 3, 3, t0 + Duration::from_secs(2));
        // Full of live entries: the oldest one goes.
        t.insert(TCP, 4, 4, t0 + Duration::from_secs(3));
        assert_eq!(t.len(), 3);
        let now = t0 + Duration::from_secs(3);
        assert_eq!(t.get(TCP, 1, now), None);
        assert_eq!(t.get(TCP, 4, now), Some(4));
        // Updating an existing key never evicts.
        t.insert(TCP, 2, 22, now);
        assert_eq!(t.len(), 3);
        assert_eq!(t.get(TCP, 3, now), Some(3));
        // Expired entries are dropped before live ones: port 3 (inserted at
        // t0+2s) has expired, ports 2 and 4 (t0+3s) have not.
        let late = t0 + Duration::from_millis(12_500);
        t.insert(TCP, 5, 5, late);
        assert_eq!(t.len(), 3);
        assert_eq!(t.get(TCP, 3, late), None);
        assert_eq!(t.get(TCP, 2, late), Some(22));
        assert_eq!(t.get(TCP, 4, late), Some(4));
        assert_eq!(t.get(TCP, 5, late), Some(5));
    }

    #[test]
    fn zero_capacity_holds_one() {
        let t = OwnerTable::new(0, Duration::from_secs(1));
        let now = Instant::now();
        t.insert(TCP, 1, 1, now);
        t.insert(TCP, 2, 2, now);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(TCP, 2, now), Some(2));
    }

    #[test]
    fn concurrent_use() {
        let t = std::sync::Arc::new(OwnerTable::new(1024, Duration::from_secs(60)));
        let now = Instant::now();
        let threads: Vec<_> = (0..4u16)
            .map(|i| {
                let t = std::sync::Arc::clone(&t);
                std::thread::spawn(move || {
                    for p in 0..200u16 {
                        let port = i * 1000 + p;
                        t.insert(TCP, port, u32::from(port), now);
                        assert_eq!(t.get(TCP, port, now), Some(u32::from(port)));
                    }
                })
            })
            .collect();
        for th in threads {
            th.join().unwrap();
        }
        assert_eq!(t.len(), 800);
    }
}
