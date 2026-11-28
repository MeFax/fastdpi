//! Socket owner table fed by the WinDivert SOCKET layer.

use std::time::{Duration, Instant};

/// `(ip protocol, local port) → pid` with expiry.
pub struct OwnerTable {
    // implementation-defined
    _private: (),
}

impl OwnerTable {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let _ = (capacity, ttl);
        todo!("fastdpi-engine: OwnerTable::new")
    }
    pub fn insert(&self, protocol: u8, local_port: u16, pid: u32, now: Instant) {
        let _ = (protocol, local_port, pid, now);
        todo!("fastdpi-engine: OwnerTable::insert")
    }
    pub fn remove(&self, protocol: u8, local_port: u16) {
        let _ = (protocol, local_port);
        todo!("fastdpi-engine: OwnerTable::remove")
    }
    pub fn get(&self, protocol: u8, local_port: u16, now: Instant) -> Option<u32> {
        let _ = (protocol, local_port, now);
        todo!("fastdpi-engine: OwnerTable::get")
    }
    pub fn expire(&self, now: Instant) {
        let _ = now;
        todo!("fastdpi-engine: OwnerTable::expire")
    }
    pub fn len(&self) -> usize {
        todo!("fastdpi-engine: OwnerTable::len")
    }
}
