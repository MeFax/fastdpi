//! Transparent DNS redirection (pure logic; the engine feeds packets).
//!
//! Outbound UDP/53 queries the policy wants redirected get their destination
//! rewritten to the configured upstream (e.g. `77.88.8.8:1253`). The original
//! destination is remembered under `(client port, txid)`; when the reply comes
//! back from the upstream, its source is rewritten to the original server so
//! the OS resolver accepts it. Entries expire after 10 s.

use fastdpi_packet::Packet;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Outstanding queries are few (one per lookup in flight); the cap only
/// guards against a flood of queries that never get answered.
const MAX_PENDING: usize = 8192;

/// Redirect table.
pub struct DnsRedirector {
    upstream: SocketAddr,
    upstream_v6: Option<SocketAddr>,
    ttl: Duration,
    /// `(client port, txid)` → (original server, when the query left).
    pending: Mutex<HashMap<(u16, u16), (SocketAddr, Instant)>>,
}

fn txid(payload: &[u8]) -> Option<u16> {
    payload.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

impl DnsRedirector {
    pub fn new(upstream: SocketAddr, upstream_v6: Option<SocketAddr>, ttl: Duration) -> Self {
        Self { upstream, upstream_v6, ttl, pending: Mutex::new(HashMap::new()) }
    }

    fn upstream_for(&self, packet: &Packet) -> Option<SocketAddr> {
        match packet.dst() {
            SocketAddr::V4(_) => Some(self.upstream).filter(SocketAddr::is_ipv4),
            SocketAddr::V6(_) => self.upstream_v6.filter(SocketAddr::is_ipv6),
        }
    }

    /// Outbound query → rewritten packet (checksums fixed), or None when the
    /// address family has no upstream / payload is not a query.
    pub fn redirect_query(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !packet.info().is_udp() || packet.dst().port() != 53 {
            return None;
        }
        let upstream = self.upstream_for(packet)?;
        let (id, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        if is_response {
            return None;
        }
        let mut redirected = packet.clone();
        redirected.set_dst(upstream).ok()?;
        let mut pending = self.pending.lock();
        if pending.len() >= MAX_PENDING {
            pending.retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
            if pending.len() >= MAX_PENDING {
                pending.clear();
            }
        }
        pending.insert((packet.src().port(), id), (packet.dst(), now));
        Some(redirected)
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !self.is_upstream_reply(packet) {
            return None;
        }
        let id = txid(packet.payload())?;
        let (original, at) = self.pending.lock().remove(&(packet.dst().port(), id))?;
        if now.saturating_duration_since(at) > self.ttl {
            return None;
        }
        let mut restored = packet.clone();
        restored.set_src(original).ok()?;
        Some(restored)
    }

    /// True when `packet` is a reply from one of the upstreams.
    pub fn is_upstream_reply(&self, packet: &Packet) -> bool {
        packet.info().is_udp() && (packet.src() == self.upstream || Some(packet.src()) == self.upstream_v6)
    }

    pub fn expire(&self, now: Instant) {
        self.pending.lock().retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
    }

    /// Queries waiting for a reply (diagnostics).
    pub fn pending(&self) -> usize {
        self.pending.lock().len()
    }
}
