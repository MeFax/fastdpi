//! Transparent DNS redirection (pure logic; the engine feeds packets).
//!
//! Outbound UDP/53 queries the policy wants redirected get their destination
//! rewritten to the configured upstream (e.g. `77.88.8.8:1253`). The original
//! destination is remembered under `(client port, txid)`; when the reply comes
//! back from the upstream, its source is rewritten to the original server so
//! the OS resolver accepts it. Entries expire after 10 s.

use fastdpi_packet::Packet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Redirect table.
pub struct DnsRedirector {
    // implementation-defined: HashMap<(u16 port, u16 txid), (SocketAddr, Instant)>
    _private: (),
}

impl DnsRedirector {
    pub fn new(upstream: SocketAddr, upstream_v6: Option<SocketAddr>, ttl: Duration) -> Self {
        let _ = (upstream, upstream_v6, ttl);
        todo!("fastdpi-engine: DnsRedirector::new")
    }

    /// Outbound query → rewritten packet (checksums fixed), or None when the
    /// address family has no upstream / payload is not a query.
    pub fn redirect_query(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        let _ = (packet, now);
        todo!("fastdpi-engine: DnsRedirector::redirect_query")
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        let _ = (packet, now);
        todo!("fastdpi-engine: DnsRedirector::restore_reply")
    }

    /// True when `packet` is a reply from one of the upstreams.
    pub fn is_upstream_reply(&self, packet: &Packet) -> bool {
        let _ = packet;
        todo!("fastdpi-engine: DnsRedirector::is_upstream_reply")
    }

    pub fn expire(&self, now: Instant) {
        let _ = now;
        todo!("fastdpi-engine: DnsRedirector::expire")
    }
}
