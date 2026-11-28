//! Resolvers used by the diagnostics.

use crate::Resolution;
use std::net::SocketAddr;
use std::time::Duration;

/// System resolver (`ToSocketAddrs`), run on a helper thread so the timeout
/// is enforced.
pub fn resolve_system(domain: &str, timeout: Duration) -> Resolution {
    let _ = (domain, timeout);
    todo!("fastdpi-check: dns::resolve_system")
}

/// DNS-over-HTTPS JSON API (A and AAAA). Tries Cloudflare then Google.
pub fn resolve_doh(domain: &str, timeout: Duration) -> Resolution {
    let _ = (domain, timeout);
    todo!("fastdpi-check: dns::resolve_doh")
}

/// Plain UDP DNS against `server` (A and AAAA), using fastdpi-proto's DNS
/// builder/parser, random txid, response id verification.
pub fn resolve_udp(domain: &str, server: SocketAddr, timeout: Duration) -> Resolution {
    let _ = (domain, server, timeout);
    todo!("fastdpi-check: dns::resolve_udp")
}
