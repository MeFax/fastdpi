//! Socket owner table fed by the WinDivert SOCKET layer.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// `(ip protocol, local port) → pid` with expiry.
pub struct OwnerTable {
    entries: Mutex<HashMap<(u8, u16), (u32, Instant)>>,
    capacity: usize,
    ttl: Duration,
}

impl OwnerTable {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self { entries: Mutex::new(HashMap::new()), capacity: capacity.max(1), ttl }
    }
    pub fn insert(&self, protocol: u8, local_port: u16, pid: u32, now: Instant) {
        let mut entries = self.entries.lock();
        if entries.len() >= self.capacity && !entries.contains_key(&(protocol, local_port)) {
            entries.retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
            if entries.len() >= self.capacity {
                // Ports are reused quickly; the oldest binding is the least
                // likely to still be right.
                if let Some(oldest) = entries.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k) {
                    entries.remove(&oldest);
                }
            }
        }
        entries.insert((protocol, local_port), (pid, now));
    }
    pub fn remove(&self, protocol: u8, local_port: u16) {
        self.entries.lock().remove(&(protocol, local_port));
    }
    pub fn get(&self, protocol: u8, local_port: u16, now: Instant) -> Option<u32> {
        let entries = self.entries.lock();
        let &(pid, at) = entries.get(&(protocol, local_port))?;
        (now.saturating_duration_since(at) <= self.ttl).then_some(pid)
    }
    pub fn expire(&self, now: Instant) {
        self.entries.lock().retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
    }
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
