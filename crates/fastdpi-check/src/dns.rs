//! Resolvers used by the diagnostics.
//!
//! Three independent views of a name are collected:
//!
//! * [`resolve_system`] – whatever the OS resolver (and therefore the ISP)
//!   answers. This is the answer under suspicion.
//! * [`resolve_doh`] – DNS-over-HTTPS JSON API against Cloudflare and Google,
//!   addressed by IP so that no plain DNS lookup is involved. HTTPS cannot be
//!   spoofed by an on-path injector, so this is the trusted answer.
//! * [`resolve_udp`] – plain DNS against an arbitrary server, typically a
//!   public resolver on a non-standard port that ISP interception ignores.
//!
//! All resolvers are panic free on hostile input and bounded by their
//! timeout (DoH allows a short grace period for its provider fallback).

use crate::Resolution;
use crate::util::{clamp_timeout, deadline_after, dedup_addrs, ms, remaining};
use fastdpi_proto::dns as wire;
use serde::Deserialize;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A DoH JSON endpoint, addressed by IP literal so no bootstrap lookup is
/// needed (both certificates carry IP SANs).
struct DohProvider {
    name: &'static str,
    url: &'static str,
}

/// Tried in order; the next one is started early (happy-eyeballs style) when
/// the previous one is slow, and immediately when it fails.
const DOH_PROVIDERS: [DohProvider; 2] = [
    DohProvider {
        name: "cloudflare",
        url: "https://1.1.1.1/dns-query",
    },
    DohProvider {
        name: "google",
        url: "https://8.8.8.8/resolve",
    },
];

/// Longest head start the primary DoH provider gets before the fallback is
/// launched in parallel.
const DOH_STAGGER_MAX: Duration = Duration::from_millis(1000);

/// Extra time granted to a DoH provider launched late.
const DOH_GRACE: Duration = Duration::from_millis(500);

/// DoH JSON answers are tiny; anything larger is not a DoH answer.
const DOH_BODY_LIMIT: u64 = 64 * 1024;

/// Number of transmissions per UDP query (initial + one retry).
const UDP_ATTEMPTS: u32 = 2;

/// Outcome of a single (name, type) query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QueryOutcome {
    /// NOERROR with these addresses (possibly none).
    Addrs(Vec<IpAddr>),
    /// The server says the name does not exist.
    NxDomain,
    /// Transport error, timeout, SERVFAIL, malformed answer...
    Failed(String),
}

/// Merges the A and AAAA outcomes of one resolver into a [`Resolution`].
///
/// The A query is authoritative for the overall status; AAAA only
/// contributes addresses (or NXDOMAIN when A could not be answered).
pub(crate) fn combine(a: QueryOutcome, aaaa: QueryOutcome) -> Resolution {
    use QueryOutcome::{Addrs, Failed, NxDomain};
    match (a, aaaa) {
        (Addrs(mut v4), Addrs(v6)) => {
            v4.extend(v6);
            dedup_addrs(&mut v4);
            Resolution::Ok(v4)
        }
        (Addrs(v), _) if !v.is_empty() => Resolution::Ok(v),
        (_, Addrs(v)) if !v.is_empty() => Resolution::Ok(v),
        (NxDomain, _) => Resolution::NxDomain,
        (Addrs(_), _) => Resolution::Ok(Vec::new()),
        (Failed(_), NxDomain) => Resolution::NxDomain,
        (Failed(e), _) => Resolution::Failed(e),
    }
}

/// Human name of a DNS response code.
pub(crate) fn rcode_name(rcode: u32) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("rcode {other}"),
    }
}

/// Validates and canonicalises a name for resolution: trims whitespace and
/// the trailing dot, lowercases, and rejects names that no resolver could
/// answer (empty, too long, empty/oversized labels, spaces, non-ASCII).
pub(crate) fn prepare_name(domain: &str) -> Result<String, Resolution> {
    let name = domain.trim().trim_end_matches('.');
    let invalid = |why: &str| {
        Err(Resolution::Failed(format!(
            "invalid domain name {domain:?}: {why}"
        )))
    };
    if name.is_empty() {
        return invalid("empty");
    }
    if name.len() > 253 {
        return invalid("longer than 253 characters");
    }
    if !name.is_ascii() {
        return invalid("non-ASCII names must be given in punycode (xn--) form");
    }
    if name.bytes().any(|b| !b.is_ascii_graphic()) {
        return invalid("contains whitespace or control characters");
    }
    if name
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return invalid("empty label or label longer than 63 characters");
    }
    Ok(name.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// System resolver
// ---------------------------------------------------------------------------

/// System resolver (`ToSocketAddrs`), run on a helper thread so the timeout
/// is enforced.
///
/// `getaddrinfo` cannot be cancelled; on timeout the helper thread is left
/// to finish on its own and its late answer is discarded.
pub fn resolve_system(domain: &str, timeout: Duration) -> Resolution {
    let name = match prepare_name(domain) {
        Ok(name) => name,
        Err(failed) => return failed,
    };
    let timeout = clamp_timeout(timeout);
    let (tx, rx) = mpsc::sync_channel(1);
    let spawned = thread::Builder::new()
        .name("fastdpi-dns-system".into())
        .spawn(move || {
            let result = (name.as_str(), 0u16)
                .to_socket_addrs()
                .map(|it| it.map(|sa| sa.ip()).collect::<Vec<IpAddr>>());
            // The receiver may have given up already; that is fine.
            let _ = tx.send(result);
        });
    if let Err(e) = spawned {
        return Resolution::Failed(format!("cannot spawn resolver thread: {e}"));
    }
    match rx.recv_timeout(timeout) {
        Ok(Ok(mut addrs)) => {
            dedup_addrs(&mut addrs);
            Resolution::Ok(addrs)
        }
        Ok(Err(e)) => classify_lookup_error(&e),
        Err(RecvTimeoutError::Timeout) => {
            Resolution::Failed(format!("timed out after {} ms", ms(timeout)))
        }
        Err(RecvTimeoutError::Disconnected) => {
            Resolution::Failed("resolver thread exited unexpectedly".into())
        }
    }
}

/// Maps a `getaddrinfo` failure to NXDOMAIN / no-data / failure.
pub(crate) fn classify_lookup_error(e: &io::Error) -> Resolution {
    #[cfg(windows)]
    {
        const WSAHOST_NOT_FOUND: i32 = 11001;
        const WSANO_DATA: i32 = 11004;
        match e.raw_os_error() {
            Some(WSAHOST_NOT_FOUND) => return Resolution::NxDomain,
            Some(WSANO_DATA) => return Resolution::Ok(Vec::new()),
            _ => {}
        }
    }
    let msg = e.to_string().to_ascii_lowercase();
    const NXDOMAIN_HINTS: [&str; 4] = [
        "name or service not known",
        "nodename nor servname",
        "no such host",
        "host not found",
    ];
    const NODATA_HINTS: [&str; 2] = ["no address associated", "no data record"];
    if NXDOMAIN_HINTS.iter().any(|h| msg.contains(h)) {
        Resolution::NxDomain
    } else if NODATA_HINTS.iter().any(|h| msg.contains(h)) {
        Resolution::Ok(Vec::new())
    } else {
        Resolution::Failed(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// DNS-over-HTTPS (JSON API)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DohMessage {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Option<Vec<DohRecord>>,
}

#[derive(Deserialize)]
struct DohRecord {
    #[serde(rename = "type", default)]
    rtype: u32,
    #[serde(default)]
    data: String,
}

/// Parses a DoH JSON (`application/dns-json`) answer for `qtype` (A or
/// AAAA). Records of other types (CNAME chains, RRSIG...) and data that is
/// not an address of the queried family are ignored.
pub(crate) fn parse_doh_json(body: &[u8], qtype: u16) -> QueryOutcome {
    let msg: DohMessage = match serde_json::from_slice(body) {
        Ok(msg) => msg,
        Err(e) => return QueryOutcome::Failed(format!("invalid DoH JSON: {e}")),
    };
    match msg.status {
        0 => {
            let mut addrs: Vec<IpAddr> = msg
                .answer
                .unwrap_or_default()
                .iter()
                .filter(|r| r.rtype == u32::from(qtype))
                .filter_map(|r| r.data.trim().parse::<IpAddr>().ok())
                .filter(|ip| family_matches(*ip, qtype))
                .collect();
            dedup_addrs(&mut addrs);
            QueryOutcome::Addrs(addrs)
        }
        3 => QueryOutcome::NxDomain,
        other => QueryOutcome::Failed(rcode_name(other)),
    }
}

fn family_matches(ip: IpAddr, qtype: u16) -> bool {
    match qtype {
        wire::TYPE_A => ip.is_ipv4(),
        wire::TYPE_AAAA => ip.is_ipv6(),
        _ => true,
    }
}

/// Process-wide DoH agent (keeps TLS connections to the providers alive
/// between lookups, which makes `check_many` much faster).
fn doh_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(true)
            .user_agent(concat!("fastdpi-check/", env!("CARGO_PKG_VERSION")))
            .accept("application/dns-json")
            .max_redirects(0)
            .max_idle_connections_per_host(4)
            .build();
        ureq::Agent::new_with_config(config)
    })
}

/// One DoH JSON request.
fn doh_request(
    agent: &ureq::Agent,
    url: &str,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> QueryOutcome {
    let type_name = if qtype == wire::TYPE_AAAA {
        "AAAA"
    } else {
        "A"
    };
    let response = agent
        .get(url)
        .query("name", name)
        .query("type", type_name)
        .header("accept", "application/dns-json")
        .config()
        .timeout_global(Some(timeout))
        .build()
        .call();
    let mut response = match response {
        Ok(r) => r,
        Err(e) => return QueryOutcome::Failed(e.to_string()),
    };
    match response
        .body_mut()
        .with_config()
        .limit(DOH_BODY_LIMIT)
        .read_to_vec()
    {
        Ok(body) => parse_doh_json(&body, qtype),
        Err(e) => QueryOutcome::Failed(format!("reading DoH body: {e}")),
    }
}

/// A and AAAA against one provider, in parallel. `Err` means the provider
/// gave no usable answer and the next one should be consulted.
fn doh_provider(
    agent: &ureq::Agent,
    url: &str,
    name: &str,
    timeout: Duration,
) -> Result<Resolution, String> {
    let (a, aaaa) = thread::scope(|s| {
        let aaaa = s.spawn(|| doh_request(agent, url, name, wire::TYPE_AAAA, timeout));
        let a = doh_request(agent, url, name, wire::TYPE_A, timeout);
        let aaaa = aaaa.join().unwrap_or_else(|_| {
            QueryOutcome::Failed("internal error (AAAA query panicked)".into())
        });
        (a, aaaa)
    });
    match combine(a, aaaa) {
        Resolution::Failed(e) => Err(e),
        other => Ok(other),
    }
}

/// DNS-over-HTTPS JSON API (A and AAAA). Tries Cloudflare then Google.
///
/// Google is started immediately when Cloudflare fails, and in parallel when
/// Cloudflare has not answered within a quarter of the timeout (at most one
/// second), so a blocked primary costs little. The first usable answer wins.
pub fn resolve_doh(domain: &str, timeout: Duration) -> Resolution {
    let name = match prepare_name(domain) {
        Ok(name) => name,
        Err(failed) => return failed,
    };
    let timeout = clamp_timeout(timeout);
    let start = Instant::now();
    let deadline = deadline_after(start, timeout.saturating_add(DOH_GRACE));
    let stagger = (timeout / 4).min(DOH_STAGGER_MAX);

    let (tx, rx) = mpsc::channel::<(usize, Result<Resolution, String>)>();
    let mut errors: Vec<String> = Vec::new();
    let mut launched = 0usize;
    let mut pending = 0usize;

    let launch = |index: usize, errors: &mut Vec<String>| -> bool {
        let Some(provider) = DOH_PROVIDERS.get(index) else {
            return false;
        };
        let tx = tx.clone();
        let agent = doh_agent().clone();
        let name = name.clone();
        let spawned = thread::Builder::new()
            .name("fastdpi-doh".into())
            .spawn(move || {
                let result = doh_provider(&agent, provider.url, &name, timeout);
                let _ = tx.send((index, result));
            });
        match spawned {
            Ok(_) => true,
            Err(e) => {
                errors.push(format!("{}: cannot spawn thread: {e}", provider.name));
                false
            }
        }
    };

    loop {
        if pending == 0 {
            if launched >= DOH_PROVIDERS.len() {
                break;
            }
            let index = launched;
            launched += 1;
            if launch(index, &mut errors) {
                pending += 1;
            }
            continue;
        }

        let next_launch = (launched < DOH_PROVIDERS.len()).then(|| {
            deadline_after(
                start,
                stagger.saturating_mul(u32::try_from(launched).unwrap_or(u32::MAX)),
            )
        });
        let wait_until = next_launch.map_or(deadline, |t| t.min(deadline));
        match rx.recv_timeout(wait_until.saturating_duration_since(Instant::now())) {
            Ok((_, Ok(resolution))) => return resolution,
            Ok((index, Err(e))) => {
                pending -= 1;
                let provider = DOH_PROVIDERS.get(index).map_or("doh", |p| p.name);
                errors.push(format!("{provider}: {e}"));
            }
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    errors.push(format!("no DoH answer within {} ms", ms(timeout)));
                    break;
                }
                if launched < DOH_PROVIDERS.len() {
                    let index = launched;
                    launched += 1;
                    if launch(index, &mut errors) {
                        pending += 1;
                    }
                }
            }
            // We hold a sender ourselves, so this cannot happen; bail out
            // defensively instead of spinning.
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Resolution::Failed(if errors.is_empty() {
        "DoH failed".into()
    } else {
        errors.join("; ")
    })
}

// ---------------------------------------------------------------------------
// Plain UDP DNS
// ---------------------------------------------------------------------------

/// Random 16-bit transaction id without a `rand` dependency: std's
/// `RandomState` is keyed from OS randomness; the wall clock and a process
/// counter make every call distinct.
pub(crate) fn next_txid() -> u16 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut h = RandomState::new().build_hasher();
    h.write_u64(n);
    h.write_u128(nanos);
    let x = h.finish();
    (x ^ (x >> 16) ^ (x >> 32) ^ (x >> 48)) as u16
}

/// Offset just past the first question of a message we built ourselves
/// (uncompressed name). `None` when it cannot be determined.
fn question_end(msg: &[u8]) -> Option<usize> {
    let qdcount = u16::from_be_bytes([*msg.get(4)?, *msg.get(5)?]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len)?;
    }
    let end = pos.checked_add(4)?;
    (end <= msg.len()).then_some(end)
}

/// True when `response` echoes the question of `query` (case-insensitive).
/// Guards against stray / spoofed datagrams that merely guess the id.
pub(crate) fn question_matches(query: &[u8], response: &[u8]) -> bool {
    let Some(end) = question_end(query) else {
        // Layout of our own query unknown: rely on the id check alone.
        return true;
    };
    match (query.get(12..end), response.get(12..end)) {
        (Some(q), Some(r)) => q.eq_ignore_ascii_case(r),
        _ => false,
    }
}

struct UdpQuery {
    id: u16,
    qtype: u16,
    packet: Vec<u8>,
}

/// Interprets a datagram; `Some((index, outcome))` when it answers one of
/// our outstanding queries.
fn match_response(msg: &[u8], queries: &[UdpQuery]) -> Option<(usize, QueryOutcome)> {
    let (id, is_response, rcode) = wire::parse_header(msg)?;
    if !is_response {
        return None;
    }
    let index = queries.iter().position(|q| q.id == id)?;
    let query = queries.get(index)?;
    if !question_matches(&query.packet, msg) {
        return None;
    }
    let outcome = match rcode {
        0 => match wire::parse_response_addrs(msg) {
            Ok(mut addrs) => {
                addrs.retain(|ip| family_matches(*ip, query.qtype));
                dedup_addrs(&mut addrs);
                QueryOutcome::Addrs(addrs)
            }
            Err(e) => QueryOutcome::Failed(format!("malformed DNS response: {e}")),
        },
        3 => QueryOutcome::NxDomain,
        other => QueryOutcome::Failed(rcode_name(u32::from(other))),
    };
    Some((index, outcome))
}

/// Plain UDP DNS against `server` (A and AAAA), using fastdpi-proto's DNS
/// builder/parser, random txid, response id verification.
///
/// Both queries are sent at once on one socket and matched by id (and
/// echoed question); unanswered queries are retransmitted once halfway
/// through the timeout.
pub fn resolve_udp(domain: &str, server: SocketAddr, timeout: Duration) -> Resolution {
    let name = match prepare_name(domain) {
        Ok(name) => name,
        Err(failed) => return failed,
    };
    let timeout = clamp_timeout(timeout);
    let bind_addr: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => return Resolution::Failed(format!("cannot bind UDP socket: {e}")),
    };
    if let Err(e) = socket.connect(server) {
        return Resolution::Failed(format!("cannot reach {server}: {e}"));
    }

    let id_a = next_txid();
    let mut id_aaaa = next_txid();
    while id_aaaa == id_a {
        id_aaaa = next_txid();
    }
    let queries = [
        UdpQuery {
            id: id_a,
            qtype: wire::TYPE_A,
            packet: wire::build_query(id_a, &name, wire::TYPE_A),
        },
        UdpQuery {
            id: id_aaaa,
            qtype: wire::TYPE_AAAA,
            packet: wire::build_query(id_aaaa, &name, wire::TYPE_AAAA),
        },
    ];
    let mut answers: [Option<QueryOutcome>; 2] = [None, None];

    let start = Instant::now();
    let deadline = deadline_after(start, timeout);
    let mut buf = [0u8; 4096];

    'attempts: for attempt in 1..=UDP_ATTEMPTS {
        for (query, answer) in queries.iter().zip(answers.iter_mut()) {
            if answer.is_none()
                && let Err(e) = socket.send(&query.packet)
            {
                *answer = Some(QueryOutcome::Failed(format!(
                    "send to {server} failed: {e}"
                )));
            }
        }
        let attempt_deadline = if attempt == UDP_ATTEMPTS {
            deadline
        } else {
            deadline_after(start, timeout / UDP_ATTEMPTS * attempt)
        };

        while answers.iter().any(Option::is_none) {
            let Some(left) = remaining(attempt_deadline) else {
                break;
            };
            if socket.set_read_timeout(Some(left)).is_err() {
                break 'attempts;
            }
            match socket.recv(&mut buf) {
                Ok(n) => {
                    let Some(msg) = buf.get(..n) else { continue };
                    if let Some((index, outcome)) = match_response(msg, &queries)
                        && let Some(slot) = answers.get_mut(index)
                        && slot.is_none()
                    {
                        *slot = Some(outcome);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    break;
                }
                Err(e) => {
                    // ICMP port unreachable surfaces as ConnectionReset /
                    // ConnectionRefused on a connected UDP socket.
                    let why = match e.kind() {
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused => {
                            format!("{server} is unreachable (port closed)")
                        }
                        _ => format!("receive from {server} failed: {e}"),
                    };
                    for slot in answers.iter_mut().filter(|s| s.is_none()) {
                        *slot = Some(QueryOutcome::Failed(why.clone()));
                    }
                    break 'attempts;
                }
            }
        }
        if answers.iter().all(Option::is_some) {
            break;
        }
    }

    let [a, aaaa] = answers.map(|answer| {
        answer.unwrap_or_else(|| {
            QueryOutcome::Failed(format!("no answer from {server} within {} ms", ms(timeout)))
        })
    });
    combine(a, aaaa)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn doh_json_cloudflare_a() {
        let body = br#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,
            "Question":[{"name":"www.example.com","type":1}],
            "Answer":[
              {"name":"www.example.com","type":5,"TTL":300,"data":"www.example.com-v4.edgesuite.net."},
              {"name":"a1422.dscr.akamai.net","type":1,"TTL":20,"data":"23.215.0.136"},
              {"name":"a1422.dscr.akamai.net","type":1,"TTL":20,"data":"23.215.0.138"},
              {"name":"a1422.dscr.akamai.net","type":1,"TTL":20,"data":"23.215.0.138"}
            ]}"#;
        assert_eq!(
            parse_doh_json(body, wire::TYPE_A),
            QueryOutcome::Addrs(vec![v4(23, 215, 0, 136), v4(23, 215, 0, 138)])
        );
    }

    #[test]
    fn doh_json_google_aaaa() {
        let body = br#"{"Status": 0,"TC": false,"RD": true,"RA": true,"AD": false,"CD": false,
            "Question": [{"name": "example.com.","type": 28}],
            "Answer": [{"name": "example.com.","type": 28,"TTL": 3600,"data": "2606:2800:21f:cb07:6820:80da:af6b:8b2c"}],
            "Comment": "Response from 2001:db8::1."}"#;
        let expected: IpAddr = "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap();
        assert_eq!(
            parse_doh_json(body, wire::TYPE_AAAA),
            QueryOutcome::Addrs(vec![expected])
        );
    }

    #[test]
    fn doh_json_wrong_family_and_garbage_data_ignored() {
        let body = br#"{"Status":0,"Answer":[
            {"type":1,"data":"::1"},
            {"type":1,"data":"not-an-ip"},
            {"type":1,"data":" 1.2.3.4 "},
            {"type":28,"data":"5.6.7.8"}]}"#;
        assert_eq!(
            parse_doh_json(body, wire::TYPE_A),
            QueryOutcome::Addrs(vec![v4(1, 2, 3, 4)])
        );
        assert_eq!(
            parse_doh_json(body, wire::TYPE_AAAA),
            QueryOutcome::Addrs(vec![])
        );
    }

    #[test]
    fn doh_json_no_answer_section() {
        let body = br#"{"Status":0,"Question":[{"name":"ipv4only.arpa","type":28}],
            "Authority":[{"name":"arpa","type":6,"TTL":60,"data":"a.root-servers.net. ..."}]}"#;
        assert_eq!(
            parse_doh_json(body, wire::TYPE_AAAA),
            QueryOutcome::Addrs(vec![])
        );
        let null_answer = br#"{"Status":0,"Answer":null}"#;
        assert_eq!(
            parse_doh_json(null_answer, wire::TYPE_A),
            QueryOutcome::Addrs(vec![])
        );
    }

    #[test]
    fn doh_json_status_codes() {
        assert_eq!(
            parse_doh_json(br#"{"Status":3,"Question":[]}"#, wire::TYPE_A),
            QueryOutcome::NxDomain
        );
        assert_eq!(
            parse_doh_json(br#"{"Status":2}"#, wire::TYPE_A),
            QueryOutcome::Failed("SERVFAIL".into())
        );
        assert_eq!(
            parse_doh_json(br#"{"Status":5}"#, wire::TYPE_A),
            QueryOutcome::Failed("REFUSED".into())
        );
        assert_eq!(
            parse_doh_json(br#"{"Status":17}"#, wire::TYPE_A),
            QueryOutcome::Failed("rcode 17".into())
        );
    }

    #[test]
    fn doh_json_malformed() {
        for body in [
            &b""[..],
            b"<html>blocked</html>",
            b"{\"Answer\":[]}",
            b"{\"Status\":\"x\"}",
            b"\xff\xfe",
        ] {
            assert!(
                matches!(parse_doh_json(body, wire::TYPE_A), QueryOutcome::Failed(_)),
                "{body:?}"
            );
        }
    }

    #[test]
    fn combine_rules() {
        use QueryOutcome::*;
        let a = v4(1, 1, 1, 1);
        let six: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            combine(Addrs(vec![a]), Addrs(vec![six])),
            Resolution::Ok(vec![a, six])
        );
        assert_eq!(
            combine(Addrs(vec![a]), Failed("x".into())),
            Resolution::Ok(vec![a])
        );
        assert_eq!(
            combine(Failed("x".into()), Addrs(vec![six])),
            Resolution::Ok(vec![six])
        );
        assert_eq!(combine(NxDomain, NxDomain), Resolution::NxDomain);
        assert_eq!(combine(NxDomain, Failed("x".into())), Resolution::NxDomain);
        assert_eq!(combine(Failed("x".into()), NxDomain), Resolution::NxDomain);
        assert_eq!(
            combine(Addrs(vec![]), Addrs(vec![])),
            Resolution::Ok(vec![])
        );
        assert_eq!(
            combine(Addrs(vec![]), Failed("y".into())),
            Resolution::Ok(vec![])
        );
        assert_eq!(
            combine(Failed("a".into()), Addrs(vec![])),
            Resolution::Failed("a".into())
        );
        assert_eq!(
            combine(Failed("a".into()), Failed("b".into())),
            Resolution::Failed("a".into())
        );
    }

    #[test]
    fn prepare_name_validation() {
        assert_eq!(
            prepare_name(" Example.COM. "),
            Ok("example.com".to_string())
        );
        assert_eq!(prepare_name("1.1.1.1"), Ok("1.1.1.1".to_string()));
        for bad in [
            "",
            ".",
            "a..b",
            "ex ample.com",
            "türkiye.gov.tr",
            &"a".repeat(64),
            &"a.".repeat(130),
        ] {
            assert!(
                matches!(prepare_name(bad), Err(Resolution::Failed(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn txids_vary() {
        let ids: Vec<u16> = (0..64).map(|_| next_txid()).collect();
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        // 64 draws from 65536 values: collisions are possible but rare.
        assert!(unique.len() >= 60, "{ids:?}");
    }

    /// Hand-built query for `example.com` A (what any builder produces).
    fn sample_query(id: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q
    }

    #[test]
    fn question_echo_verification() {
        let query = sample_query(0x1234);
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        assert!(question_matches(&query, &response));
        // 0x20-style case randomisation is accepted.
        let mut mixed = response.clone();
        mixed[13] = b'E';
        assert!(question_matches(&query, &mixed));
        // Different name is rejected.
        let mut other = response.clone();
        other[13] = b'x';
        assert!(!question_matches(&query, &other));
        // Truncated response is rejected.
        assert!(!question_matches(&query, &response[..14]));
        // Unknown layout of our own packet: accept (id check only).
        assert!(question_matches(&[0u8; 4], &response));
    }

    #[test]
    fn question_end_is_bounds_checked() {
        assert_eq!(question_end(&sample_query(1)), Some(29));
        assert_eq!(question_end(&[0u8; 12]), None);
        let mut q = sample_query(1);
        q.truncate(20);
        assert_eq!(question_end(&q), None);
        // Huge label length pointing past the end.
        let mut q = sample_query(1);
        q[12] = 0x3f;
        assert_eq!(question_end(&q), None);
    }

    #[test]
    fn lookup_error_classification() {
        let nx =
            io::Error::other("failed to lookup address information: Name or service not known");
        assert_eq!(classify_lookup_error(&nx), Resolution::NxDomain);
        let nodata = io::Error::other(
            "failed to lookup address information: No address associated with hostname",
        );
        assert_eq!(classify_lookup_error(&nodata), Resolution::Ok(vec![]));
        let other = io::Error::other("temporary failure in name resolution");
        assert!(matches!(
            classify_lookup_error(&other),
            Resolution::Failed(_)
        ));
        #[cfg(windows)]
        {
            assert_eq!(
                classify_lookup_error(&io::Error::from_raw_os_error(11001)),
                Resolution::NxDomain
            );
            assert_eq!(
                classify_lookup_error(&io::Error::from_raw_os_error(11004)),
                Resolution::Ok(vec![])
            );
        }
    }

    #[test]
    fn system_resolver_handles_literals_and_invalid_names() {
        assert_eq!(
            resolve_system("127.0.0.1", Duration::from_secs(5)),
            Resolution::Ok(vec![v4(127, 0, 0, 1)])
        );
        assert!(matches!(
            resolve_system("", Duration::from_secs(1)),
            Resolution::Failed(_)
        ));
        assert!(matches!(
            resolve_doh("bad name", Duration::from_secs(1)),
            Resolution::Failed(_)
        ));
        assert!(matches!(
            resolve_udp("", "127.0.0.1:53".parse().unwrap(), Duration::from_secs(1)),
            Resolution::Failed(_)
        ));
    }

    #[test]
    fn rcode_names() {
        assert_eq!(rcode_name(0), "NOERROR");
        assert_eq!(rcode_name(3), "NXDOMAIN");
        assert_eq!(rcode_name(9), "rcode 9");
    }
}
