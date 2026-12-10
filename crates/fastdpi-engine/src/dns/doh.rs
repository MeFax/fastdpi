//! DNS over HTTPS (RFC 8484) for `[dns] mode = "doh"`.
//!
//! The pipeline hands the plain UDP/53 queries it takes to [`Doh::submit`]
//! instead of redirecting them, and drops them. The runtime's DoH threads
//! take them from there ([`Doh::next`]), post each to a DoH server
//! ([`Doh::resolve`]) and inject the answer as a UDP packet from the
//! server the client asked to the client's address and port, as if that
//! server had answered: the client sees an ordinary DNS answer, the network
//! sees TLS to the DoH server. What the scope leaves alone, and with
//! `only-targets` what is not targeted, goes to the server the system
//! asked, as in redirect mode.
//!
//! **What is sent.** The client's message as it is, but for its id, which
//! is 0 (RFC 8484 §4.1). An answer is given back only when it parses as a
//! DNS response with id 0 and echoes the question asked (name, type and
//! class); it then gets the client's id. An answer larger than the client
//! takes over UDP (512 bytes, or the EDNS size it advertises, at most
//! [`MAX_UDP_ANSWER`]) is replaced by an empty one with the TC bit set: the
//! client asks again over TCP, which the engine does not divert, so that
//! query goes to the server the system asked.
//!
//! **Servers.** The servers are tried in the order of the profile; a query
//! goes to the first one in use and, should it fail, to the next one, as
//! long as [`BUDGET`] allows (each request waits at most [`TIMEOUT`]).
//! Connections are kept open for the next query. A server is paused for
//! [`PAUSE`] after [`STRIKES`] requests in a row failed (no connection, a
//! TLS or HTTP error, a status other than 200 and 4xx, or an answer that is
//! not one); a 4xx status rejects one message, not the server. While every
//! server is paused, one query a [`PROBE_EVERY`] tries one again; its first
//! failure pauses it again, an answer ends the pause.
//!
//! **Fallback.** DNS is never black-holed: a query no DoH server can take
//! (all paused, or [`QUEUE`] queries already waiting) or answer within
//! [`BUDGET`] is redirected to the profile's `upstream` (`upstream-v6`), as
//! in redirect mode, or, while that cannot take it either, sent on
//! unchanged to the server the system asked. A client that asks again
//! while its query is with a DoH server (same address, port, server and
//! id) is answered once, by that answer.

use super::{PAUSE, PROBE_EVERY, STRIKES};
use crossbeam_channel::{Receiver, Sender};
use fastdpi_config::DohServer;
use fastdpi_packet::{Packet, UdpPacketBuilder};
use fastdpi_proto::dns;
use fastdpi_windivert::Address;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How long one request to a DoH server may take, connecting included.
pub const TIMEOUT: Duration = Duration::from_secs(3);
/// How long a query may take in all, from when it was taken: past this it
/// goes to the fallback (a client's resolver asks again after a second or
/// two, and gives up after about ten).
pub const BUDGET: Duration = Duration::from_secs(5);
/// Threads that post queries (and connections kept open per server).
pub const WORKERS: usize = 4;
/// Queries waiting for a thread; more go to the fallback.
pub const QUEUE: usize = 64;
/// The longest query posted; a longer one goes to the fallback.
pub const MAX_QUERY: usize = 4096;
/// The largest answer given back over UDP, whatever size the client
/// advertises: larger ones come back truncated.
pub const MAX_UDP_ANSWER: u16 = 4096;
/// The longest answer read from a DoH server (a DNS message's limit).
const MAX_RESPONSE: u64 = 65_535;
/// A request is not started with less time left than this.
const MIN_ATTEMPT: Duration = Duration::from_millis(250);

/// A query taken by [`Doh::submit`].
#[derive(Debug)]
pub struct Job {
    /// The client's query packet, as diverted.
    pub packet: Packet,
    /// Its address, as diverted (outbound).
    pub addr: Address,
    /// When it was taken.
    pub at: Instant,
}

impl Job {
    fn key(&self) -> Key {
        (self.packet.src(), self.packet.dst(), id_of(self.packet.payload()))
    }
}

/// A query in flight: client, server it asked, id.
type Key = (SocketAddr, SocketAddr, u16);

fn id_of(message: &[u8]) -> u16 {
    message.get(..2).map_or(0, |id| u16::from_be_bytes([id[0], id[1]]))
}

/// What [`Doh::submit`] did with a query.
#[derive(Debug, PartialEq, Eq)]
pub enum Submit {
    /// Queued for a DoH thread: drop the packet.
    Queued,
    /// The same query is with a DoH server already: drop the packet.
    InFlight,
    /// Not taken: no server in use, too many waiting, or too long. The
    /// fallback decides (counted as a fallback).
    Fallback,
}

/// Why a request to a DoH server got no answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server is unreachable or misbehaves: counts towards its pause.
    Down(String),
    /// It rejected this message (HTTP 4xx): it is up.
    Refused(u16),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Down(why) => f.write_str(why),
            Failure::Refused(status) => write!(f, "HTTP {status}"),
        }
    }
}

/// Whether a DoH server answers (see the module docs).
#[derive(Debug, Default)]
struct Health {
    /// Requests that failed in a row.
    failures: u32,
    paused_until: Option<Instant>,
    /// When a query last tried it while it was paused, or it was paused.
    tried: Option<Instant>,
}

impl Health {
    fn paused(&self, now: Instant) -> bool {
        self.paused_until.is_some_and(|until| now < until)
    }

    fn probe_due(&self, now: Instant) -> bool {
        self.tried.is_none_or(|at| now.saturating_duration_since(at) >= PROBE_EVERY)
    }
}

struct Server {
    config: DohServer,
    health: Mutex<Health>,
}

/// DoH counters and the server in use, for the status.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DohStats {
    /// URL of the server queries go to first; None while every one is
    /// paused.
    pub server: Option<String>,
    /// Queries answered over DoH.
    pub answered: u64,
    /// Requests to a DoH server that failed (the next server may have
    /// answered the query).
    pub failed: u64,
    /// Queries sent on by the fallback (see the module docs).
    pub fallback: u64,
}

/// The DoH servers of a profile, their health and the queries for them.
pub struct Doh {
    servers: Vec<Server>,
    agent: ureq::Agent,
    jobs: (Sender<Job>, Receiver<Job>),
    /// Queries taken and not done, by [`Key`], with when they were taken.
    in_flight: Mutex<HashMap<Key, Instant>>,
    answered: AtomicU64,
    failed: AtomicU64,
    fallback: AtomicU64,
}

impl Doh {
    pub fn new(servers: Vec<DohServer>) -> Self {
        let agent = agent(&servers);
        Self {
            servers: servers.into_iter().map(|config| Server { config, health: Mutex::default() }).collect(),
            agent,
            jobs: crossbeam_channel::bounded(QUEUE),
            in_flight: Mutex::new(HashMap::new()),
            answered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            fallback: AtomicU64::new(0),
        }
    }

    /// Whether a query may be taken at `now`: a server is in use, or a
    /// paused one may be tried.
    fn available(&self, now: Instant) -> bool {
        self.servers.iter().any(|s| {
            let health = s.health.lock();
            !health.paused(now) || health.probe_due(now)
        })
    }

    /// Takes the query `packet` (diverted with `addr`) for a DoH thread,
    /// unless the fallback must (see [`Submit`]).
    pub fn submit(&self, packet: &Packet, addr: Address, now: Instant) -> Submit {
        let query = dns::parse_header(packet.payload()).is_some_and(|(_, response, _)| !response);
        if !query || packet.payload().len() > MAX_QUERY || !self.available(now) {
            self.fallback.fetch_add(1, Ordering::Relaxed);
            return Submit::Fallback;
        }
        let job = Job { packet: packet.clone(), addr, at: now };
        let key = job.key();
        let mut in_flight = self.in_flight.lock();
        // An entry older than any query can be (a thread that died) is
        // stale.
        let fresh = |at: &Instant| now.saturating_duration_since(*at) <= BUDGET + TIMEOUT;
        if in_flight.get(&key).is_some_and(fresh) {
            return Submit::InFlight;
        }
        if self.jobs.0.try_send(job).is_err() {
            self.fallback.fetch_add(1, Ordering::Relaxed);
            return Submit::Fallback;
        }
        if in_flight.len() >= 2 * (QUEUE + WORKERS) {
            in_flight.retain(|_, at| fresh(at));
        }
        in_flight.insert(key, now);
        Submit::Queued
    }

    /// The next query taken, waiting up to `timeout`.
    pub fn next(&self, timeout: Duration) -> Option<Job> {
        self.jobs.1.recv_timeout(timeout).ok()
    }

    /// `job` is answered or gone to the fallback: the client's next query
    /// with its id is a new one.
    pub fn done(&self, job: &Job) {
        self.in_flight.lock().remove(&job.key());
    }

    /// Posts `job`'s query to the servers in use, one after the other
    /// (blocking), and returns the answer packet to inject inbound with the
    /// URL of the server that gave it; None when no server answered in
    /// time: the query is the fallback's (counted).
    pub fn resolve(&self, job: &Job) -> Option<(Packet, &str)> {
        self.resolve_with(job, |server, message, timeout| post(&self.agent, server, message, timeout))
    }

    /// [`Self::resolve`] with `exchange` posting a message to a server.
    fn resolve_with(
        &self,
        job: &Job,
        mut exchange: impl FnMut(&DohServer, &[u8], Duration) -> Result<Vec<u8>, Failure>,
    ) -> Option<(Packet, &str)> {
        let query = job.packet.payload();
        let mut message = query.to_vec();
        message[..2].copy_from_slice(&[0, 0]);
        let deadline = job.at + BUDGET;
        for i in self.order(Instant::now()) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left < MIN_ATTEMPT {
                break;
            }
            let server = &self.servers[i];
            let outcome = exchange(&server.config, &message, left.min(TIMEOUT))
                .and_then(|response| answer(query, &response).map_err(|why| Failure::Down(why.into())));
            match outcome {
                Ok(answer) => {
                    self.succeeded(i, Instant::now());
                    self.answered.fetch_add(1, Ordering::Relaxed);
                    let packet = UdpPacketBuilder::new(job.packet.dst(), job.packet.src()).payload(answer).build();
                    return Some((packet, &server.config.url));
                }
                Err(failure) => {
                    tracing::debug!(url = %server.config.url, "DoH request failed: {failure}");
                    self.failed.fetch_add(1, Ordering::Relaxed);
                    if let Failure::Down(_) = failure {
                        self.down(i, Instant::now());
                    }
                }
            }
        }
        self.fallback.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// The servers a query tries at `now`, in order: those in use, else
    /// one paused server due a try (marked as tried).
    fn order(&self, now: Instant) -> Vec<usize> {
        let in_use: Vec<usize> =
            (0..self.servers.len()).filter(|&i| !self.servers[i].health.lock().paused(now)).collect();
        if !in_use.is_empty() {
            return in_use;
        }
        let due = self.servers.iter().position(|s| {
            let mut health = s.health.lock();
            let due = health.probe_due(now);
            if due {
                health.tried = Some(now);
            }
            due
        });
        due.into_iter().collect()
    }

    fn succeeded(&self, i: usize, now: Instant) {
        let mut health = self.servers[i].health.lock();
        if health.paused(now) {
            tracing::info!(url = %self.servers[i].config.url, "the DoH server answers again");
        }
        *health = Health::default();
    }

    /// Server `i` failed at `now` (see the module docs).
    fn down(&self, i: usize, now: Instant) {
        let mut health = self.servers[i].health.lock();
        health.failures = health.failures.saturating_add(1);
        if health.failures < STRIKES {
            return;
        }
        if health.paused_until.is_none() {
            tracing::warn!(
                url = %self.servers[i].config.url,
                "the DoH server failed {} times in a row: queries go to the next one, or to the fallback, \
                 until it answers again (HTTPS to it may be blocked on this network)",
                health.failures
            );
        }
        health.paused_until = Some(now + PAUSE);
        health.tried = Some(now);
    }

    /// Counters and the server in use at `now`.
    pub fn stats(&self, now: Instant) -> DohStats {
        let server = self.servers.iter().find(|s| !s.health.lock().paused(now)).map(|s| s.config.url.clone());
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        DohStats { server, answered: get(&self.answered), failed: get(&self.failed), fallback: get(&self.fallback) }
    }
}

/// What the client gets for its `query` from the DoH server's `response`:
/// the response with the client's id, or an empty truncated one when it is
/// larger than the client takes over UDP. An error when the response is
/// not a DNS response with id 0 that echoes the question of the query.
pub fn answer(query: &[u8], response: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (id, is_response, _) = dns::parse_header(response).ok_or("not a DNS message")?;
    if !is_response || id != 0 {
        return Err("not the response to the query");
    }
    let asked = dns::parse_question(query).map_err(|_| "the query has no question")?;
    let echoed = dns::parse_question(response).map_err(|_| "the response has no question")?;
    if (asked.qname, asked.qtype, asked.qclass) != (echoed.qname, echoed.qtype, echoed.qclass) {
        return Err("the response answers another question");
    }
    let mut answer = response.to_vec();
    answer[..2].copy_from_slice(&query[..2]);
    let edns = dns::extensions(query).ok().and_then(|e| e.udp_size).map(|(size, _)| size.clamp(512, MAX_UDP_ANSWER));
    if answer.len() > usize::from(edns.unwrap_or(512)) {
        return dns::truncated_response(&answer, edns).map_err(|_| "the response cannot be truncated");
    }
    Ok(answer)
}

/// Connects to a DoH server at the addresses of its entry, never looking
/// a name up (see [`fastdpi_config::DohServer`]).
#[derive(Debug)]
struct Addresses(HashMap<(String, u16), Vec<SocketAddr>>);

impl ureq::unversioned::resolver::Resolver for Addresses {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let port = uri.port_u16().unwrap_or(443);
        let found = self.0.get(&(host, port)).filter(|addrs| !addrs.is_empty()).ok_or(ureq::Error::HostNotFound)?;
        let mut addrs = self.empty();
        for addr in found.iter().take(16) {
            addrs.push(*addr);
        }
        Ok(addrs)
    }
}

/// The HTTP client for `servers`: HTTPS only, no proxy (it could need a
/// lookup, and the engine's own traffic must not leave through another
/// program), no redirects (another host would), connections kept open.
fn agent(servers: &[DohServer]) -> ureq::Agent {
    let addresses = servers
        .iter()
        .map(|s| ((s.host.clone(), s.port), s.addrs.iter().map(|&ip| SocketAddr::new(ip, s.port)).collect()))
        .collect();
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .max_idle_connections_per_host(WORKERS)
        .timeout_global(Some(TIMEOUT))
        .build();
    ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::new(), Addresses(addresses))
}

/// Posts `message` to `server` (RFC 8484, `application/dns-message`) and
/// returns the response body.
fn post(agent: &ureq::Agent, server: &DohServer, message: &[u8], timeout: Duration) -> Result<Vec<u8>, Failure> {
    let down = |e: ureq::Error| Failure::Down(e.to_string());
    let mut response = agent
        .post(&server.url)
        .config()
        .timeout_global(Some(timeout))
        .build()
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .send(message)
        .map_err(down)?;
    match response.status().as_u16() {
        200 => response.body_mut().with_config().limit(MAX_RESPONSE).read_to_vec().map_err(down),
        status @ 400..=499 => Err(Failure::Refused(status)),
        status => Err(Failure::Down(format!("HTTP {status}"))),
    }
}

#[cfg(test)]
mod tests;
