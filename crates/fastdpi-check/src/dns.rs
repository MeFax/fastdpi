//! Resolvers used by the diagnostics.

use crate::Resolution;
use fastdpi_proto::dns;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// DNS-over-HTTPS JSON endpoints, addressed by IP so that resolving them
/// cannot itself be poisoned.
const DOH_ENDPOINTS: [&str; 2] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"];

/// System resolver (`ToSocketAddrs`), run on a helper thread so the timeout
/// is enforced.
pub fn resolve_system(domain: &str, timeout: Duration) -> Resolution {
    let (tx, rx) = std::sync::mpsc::channel();
    let name = domain.to_string();
    // The thread is detached: a resolver stuck past the timeout finishes on
    // its own and its answer is simply dropped.
    std::thread::spawn(move || {
        let _ = tx.send((name.as_str(), 0).to_socket_addrs().map(|addrs| addrs.map(|a| a.ip()).collect::<Vec<_>>()));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) => Resolution::Ok(dedup(addrs)),
        Ok(Err(e)) if is_not_found(&e) => Resolution::NxDomain,
        Ok(Err(e)) => Resolution::Failed(e.to_string()),
        Err(_) => Resolution::Failed("timeout".into()),
    }
}

/// `getaddrinfo` reports "no such name" differently per platform.
fn is_not_found(e: &std::io::Error) -> bool {
    // WSAHOST_NOT_FOUND / WSANO_DATA on Windows.
    if matches!(e.raw_os_error(), Some(11001 | 11004)) {
        return true;
    }
    let text = e.to_string().to_ascii_lowercase();
    ["not known", "no such host", "nodename nor servname", "no address associated"].iter().any(|m| text.contains(m))
}

fn dedup(addrs: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    for ip in addrs {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// DNS-over-HTTPS JSON API (A and AAAA). Tries Cloudflare then Google.
pub fn resolve_doh(domain: &str, timeout: Duration) -> Resolution {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).build().into();
    let mut last_error = String::from("no DoH endpoint answered");
    for endpoint in DOH_ENDPOINTS {
        let mut addrs = Vec::new();
        let mut result = Ok(false);
        for qtype in ["A", "AAAA"] {
            match doh_query(&agent, endpoint, domain, qtype) {
                Ok(DohAnswer::Addrs(found)) => addrs.extend(found),
                Ok(DohAnswer::NxDomain) => {
                    result = Ok(true);
                    break;
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        match result {
            Ok(true) => return Resolution::NxDomain,
            Ok(false) => return Resolution::Ok(dedup(addrs)),
            Err(e) => last_error = format!("{endpoint}: {e}"),
        }
    }
    Resolution::Failed(last_error)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DohAnswer {
    Addrs(Vec<IpAddr>),
    NxDomain,
}

fn doh_query(agent: &ureq::Agent, endpoint: &str, domain: &str, qtype: &str) -> Result<DohAnswer, String> {
    let mut response = agent
        .get(endpoint)
        .query("name", domain)
        .query("type", qtype)
        .header("accept", "application/dns-json")
        .call()
        .map_err(|e| e.to_string())?;
    let body = response.body_mut().read_to_string().map_err(|e| e.to_string())?;
    parse_doh_json(&body)
}

/// Parses the `application/dns-json` format shared by Cloudflare and Google.
pub(crate) fn parse_doh_json(body: &str) -> Result<DohAnswer, String> {
    let json: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("invalid DoH answer: {e}"))?;
    match json.get("Status").and_then(serde_json::Value::as_u64) {
        Some(0) => {}
        Some(3) => return Ok(DohAnswer::NxDomain),
        Some(code) => return Err(format!("DNS error code {code}")),
        None => return Err("DoH answer without Status".into()),
    }
    let addrs = json
        .get("Answer")
        .and_then(serde_json::Value::as_array)
        .map(|answers| {
            answers
                .iter()
                .filter(|a| matches!(a.get("type").and_then(serde_json::Value::as_u64), Some(1 | 28)))
                .filter_map(|a| a.get("data")?.as_str()?.parse::<IpAddr>().ok())
                .collect()
        })
        .unwrap_or_default();
    Ok(DohAnswer::Addrs(addrs))
}

/// Plain UDP DNS against `server` (A and AAAA), using fastdpi-proto's DNS
/// builder/parser, random txid, response id verification.
pub fn resolve_udp(domain: &str, server: SocketAddr, timeout: Duration) -> Resolution {
    let bind: SocketAddr =
        if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = match UdpSocket::bind(bind).and_then(|s| s.connect(server).map(|()| s)) {
        Ok(s) => s,
        Err(e) => return Resolution::Failed(e.to_string()),
    };
    let deadline = Instant::now() + timeout;
    let mut addrs = Vec::new();
    for qtype in [dns::TYPE_A, dns::TYPE_AAAA] {
        match udp_query(&socket, domain, qtype, deadline) {
            Ok(UdpAnswer::Addrs(found)) => addrs.extend(found),
            Ok(UdpAnswer::NxDomain) => return Resolution::NxDomain,
            // AAAA failing after A worked still leaves a usable answer.
            Err(_) if !addrs.is_empty() => break,
            Err(e) => return Resolution::Failed(e),
        }
    }
    Resolution::Ok(dedup(addrs))
}

enum UdpAnswer {
    Addrs(Vec<IpAddr>),
    NxDomain,
}

fn udp_query(socket: &UdpSocket, domain: &str, qtype: u16, deadline: Instant) -> Result<UdpAnswer, String> {
    let id = random_id();
    socket.send(&dns::build_query(id, domain, qtype)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timeout".into());
        }
        socket.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err("timeout".into());
            }
            Err(e) => return Err(e.to_string()),
        };
        let reply = &buf[..n];
        // Ignore stray or spoofed datagrams that do not answer this query.
        match dns::parse_header(reply) {
            Some((reply_id, true, rcode)) if reply_id == id => {
                return match rcode {
                    0 => dns::parse_response_addrs(reply).map(UdpAnswer::Addrs).map_err(|e| e.to_string()),
                    3 => Ok(UdpAnswer::NxDomain),
                    code => Err(format!("DNS error code {code}")),
                };
            }
            _ => continue,
        }
    }
}

fn random_id() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(Instant::now()) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_json() {
        let answer = r#"{"Status":0,"Answer":[
            {"name":"discord.com","type":5,"TTL":300,"data":"x.discord.com."},
            {"name":"discord.com","type":1,"TTL":300,"data":"162.159.137.232"},
            {"name":"discord.com","type":28,"TTL":300,"data":"2606:4700::6810:1"}]}"#;
        assert_eq!(
            parse_doh_json(answer).unwrap(),
            DohAnswer::Addrs(vec!["162.159.137.232".parse().unwrap(), "2606:4700::6810:1".parse().unwrap()])
        );
        assert_eq!(parse_doh_json(r#"{"Status":3}"#).unwrap(), DohAnswer::NxDomain);
        assert_eq!(parse_doh_json(r#"{"Status":0}"#).unwrap(), DohAnswer::Addrs(vec![]));
        assert!(parse_doh_json(r#"{"Status":2}"#).is_err());
        assert!(parse_doh_json("<html>").is_err());
    }

    #[test]
    fn localhost_resolves() {
        let r = resolve_system("localhost", Duration::from_secs(5));
        assert!(r.addrs().iter().any(|ip| ip.is_loopback()), "{r:?}");
    }
}
