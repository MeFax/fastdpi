//! Socket owner table fed by the WinDivert SOCKET layer.
//!
//! Sockets are told apart by protocol, local address and local port: an
//! IPv4 and an IPv6 socket can share a port, and so can sockets bound to
//! different local addresses, each of another app. A socket bound to the
//! wildcard address (`0.0.0.0`, `::`) is kept under it and covers every
//! address of its family that has no socket of its own on the port.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Protocol, local address (the family's unspecified address for a
/// wildcard bind) and local port.
type Key = (u8, IpAddr, u16);

/// `(ip protocol, local address, local port) → pid` with expiry.
pub struct OwnerTable {
    entries: Mutex<HashMap<Key, (u32, Instant)>>,
    capacity: usize,
    ttl: Duration,
}

/// `local` as the table keys it: IPv4-mapped IPv6 addresses as IPv4.
fn key(protocol: u8, local: IpAddr, local_port: u16) -> Key {
    (protocol, local.to_canonical(), local_port)
}

/// The wildcard address of `local`'s family.
fn wildcard(local: IpAddr) -> IpAddr {
    match local.to_canonical() {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

impl OwnerTable {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self { entries: Mutex::new(HashMap::new()), capacity: capacity.max(1), ttl }
    }
    /// A socket of `pid` on `local:local_port` (`local` unspecified for a
    /// wildcard bind).
    pub fn insert(&self, protocol: u8, local: IpAddr, local_port: u16, pid: u32, now: Instant) {
        let key = key(protocol, local, local_port);
        let mut entries = self.entries.lock();
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            self.make_room(&mut entries, now);
        }
        entries.insert(key, (pid, now));
    }
    /// Drops the expired bindings of a full table, then, if it is still
    /// full, the oldest eighth: ports are reused quickly, and the oldest
    /// bindings are the least likely to still be right. A batch at once, so
    /// that a full table is scanned once per eighth of its inserts, not on
    /// every socket event, under the lock the packet path takes too.
    fn make_room(&self, entries: &mut HashMap<Key, (u32, Instant)>, now: Instant) {
        entries.retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
        if entries.len() < self.capacity {
            return;
        }
        crate::table::drop_oldest_eighth(entries, |&(_, at)| at);
    }
    /// The socket of `pid` on `local:local_port` closed. A wildcard bind of
    /// the same process on the port goes with it: a socket that was bound
    /// before it connected closes under its connected address.
    pub fn remove(&self, protocol: u8, local: IpAddr, local_port: u16, pid: u32) {
        let mut entries = self.entries.lock();
        entries.remove(&key(protocol, local, local_port));
        let any = (protocol, wildcard(local), local_port);
        if entries.get(&any).is_some_and(|&(owner, _)| owner == pid) {
            entries.remove(&any);
        }
    }
    /// The process whose socket sends from `local:local_port`: the one bound
    /// to that address, else the one bound to its family's wildcard.
    pub fn get(&self, protocol: u8, local: IpAddr, local_port: u16, now: Instant) -> Option<u32> {
        let entries = self.entries.lock();
        let live = |key: &Key| {
            let &(pid, at) = entries.get(key)?;
            (now.saturating_duration_since(at) <= self.ttl).then_some(pid)
        };
        live(&key(protocol, local, local_port)).or_else(|| live(&(protocol, wildcard(local), local_port)))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A full table drops its oldest bindings an eighth at a time: one
    /// scan per eighth of the inserts, not one per insert, under the lock
    /// the packet path takes too. The newest bindings stay.
    #[test]
    fn a_full_table_makes_room_in_batches() {
        let capacity = 1024;
        let table = OwnerTable::new(capacity, Duration::from_secs(600));
        let now = Instant::now();
        let local: IpAddr = "10.0.0.2".parse().unwrap();
        let mut batches = 0;
        let total = capacity as u16 * 4;
        for port in 0..total {
            let before = table.len();
            table.insert(6, local, port, u32::from(port), now);
            let after = table.len();
            assert!(after <= capacity);
            if after <= before {
                batches += 1;
                assert_eq!(after, capacity - capacity / 8 + 1, "an eighth went at once");
            }
            assert_eq!(table.get(6, local, port, now), Some(u32::from(port)), "the newest stays");
        }
        // 3 * 1024 inserts past a full table, 128 at a time.
        assert!(batches <= 3 * 8 + 1, "{batches} batches");
        // The oldest went first.
        assert_eq!(table.get(6, local, 0, now), None);
        assert_eq!(table.get(6, local, total - 1, now), Some(u32::from(total - 1)));
        assert!(table.get(6, local, total - (capacity - capacity / 8) as u16, now).is_some());
    }

    /// Bindings made within one tick tie on their time: still exactly an
    /// eighth goes.
    #[test]
    fn bindings_made_at_once_lose_an_eighth() {
        let capacity = 1024;
        let table = OwnerTable::new(capacity, Duration::from_secs(600));
        let now = Instant::now();
        let local: IpAddr = "10.0.0.2".parse().unwrap();
        for port in 0..=capacity as u16 {
            table.insert(6, local, port, 1, now);
        }
        assert_eq!(table.len(), capacity - capacity / 8 + 1);
    }
}
