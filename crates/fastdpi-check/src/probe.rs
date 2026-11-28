//! TLS / HTTP reachability probes.

use crate::ProbeResult;
use std::net::SocketAddr;
use std::time::Duration;

/// TCP connect + full rustls handshake with `sni`. Classifies failures:
/// ECONNRESET → Reset, timeouts → Timeout (if TCP connected) or
/// ConnectFailed (if not), certificate errors → CertError, alerts → Alert.
pub fn probe_tls(addr: SocketAddr, sni: &str, timeout: Duration) -> ProbeResult {
    let _ = (addr, sni, timeout);
    todo!("fastdpi-check: probe::probe_tls")
}

/// `GET / HTTP/1.1` with `Host: host` to `addr` (port 80). A 3xx whose
/// Location points to another registrable domain, or a body containing
/// known block-page markers, yields BlockPage.
pub fn probe_http(addr: SocketAddr, host: &str, timeout: Duration) -> ProbeResult {
    let _ = (addr, host, timeout);
    todo!("fastdpi-check: probe::probe_http")
}
