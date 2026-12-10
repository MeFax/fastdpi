//! Flows the policy has made a decision for and waits to hear back about.

use fastdpi_desync::{FakeHello, Strategy};
use fastdpi_packet::FlowKey;
use fastdpi_proto::Protocol;
use fastdpi_proto::tls::SessionId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Which chain a level indexes: a rule's (or the profile's) `tls` or
/// `http` chain. Serialized as `"tls"` and `"http"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Tls,
    Http,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Tls => "tls",
            RuleKind::Http => "http",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct FlowState {
    pub protocol: Protocol,
    pub rule: RuleKind,
    pub host: Option<Arc<str>>,
    pub app: Option<String>,
    /// Strategy applied; None while only observing a non-targeted host.
    pub strategy: Option<Arc<Strategy>>,
    /// Level of the strategy last applied; a retransmission can move it up.
    pub level: Option<usize>,
    /// The host's learned level `level` was chosen for: `level` itself, or
    /// the MD5-only level a server not known to be Unix skipped (see
    /// `server_os`). None while observing.
    pub learned_level: Option<usize>,
    /// The host's level epoch when the flow started (see `Learning` in
    /// `learning`): its failures count towards escalating only while the
    /// host is still on the level the flow started at.
    pub epoch: u64,
    /// Sequence number of the first ClientHello / request segment.
    pub first_seq: Option<u32>,
    /// When the last ClientHello / request was sent (handshake timeout).
    pub hello_at: Instant,
    /// The server answered (ServerHello / response / RST): nothing more to
    /// learn from this flow.
    pub resolved: bool,
    /// Level at which a failure was already counted for this flow, so one
    /// stalled connection is not counted once per retransmission.
    pub failed_at_level: Option<usize>,
    /// Retransmissions of the first segment not counted as a failure yet
    /// (see `RETRANSMISSIONS_FOR_FAILURE` in `decide`).
    pub retransmissions: u8,
    pub last_seen: Instant,
    /// Session id of the real ClientHello.
    pub session_id: Option<SessionId>,
    /// Fake hellos sent on this flow (see [`fastdpi_desync::Plan`]).
    pub fakes: Vec<FakeHello>,
    /// Set once the server answered while `auto.success-bytes` is on: the
    /// flow counts as a success only when enough data follows.
    pub confirm: Option<Confirm>,
}

/// Most fake hellos remembered per flow (a few attempts' worth).
pub(crate) const MAX_FAKES: usize = 8;

/// How far the server's answer got, from sniffed segments.
///
/// Only some segments are seen (the kernel filter samples them), so
/// progress is measured in sequence space: any segment tells how far the
/// stream reached, whichever came before it. Every segment that ends a
/// server write (PSH) is seen, though, and so is every client write after
/// the answer: together they tell a connection that is merely idle from
/// one that stalled (see [`Confirm::stall_clock`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Confirm {
    /// Sequence number of the answer's first byte, once a segment was seen.
    base: Option<u32>,
    /// Bytes of the server's stream seen so far, from `base`.
    pub progress: u32,
    /// When the server answered.
    pub since: Instant,
    /// When `progress` last grew.
    pub progress_at: Instant,
    /// The segment that took the stream to `progress` ended a write of the
    /// server (it had PSH): the server said what it had to say for now.
    write_end: bool,
    /// The client's first data after the answer (the rest of its handshake,
    /// usually with its first request): when, and `progress` at that time.
    asked: Option<(Instant, u32)>,
    /// The server chose TLS 1.2 or older.
    tls12: bool,
}

/// Bytes a server's first flight (ServerHello to the end of its
/// handshake messages, certificates included) stays below.
pub(crate) const HANDSHAKE_FLIGHT: u32 = 16 * 1024;

impl Confirm {
    pub(crate) fn new(now: Instant) -> Self {
        Self { base: None, progress: 0, since: now, progress_at: now, write_end: false, asked: None, tls12: false }
    }

    /// Marks a server that chose TLS 1.2 or older.
    pub(crate) fn tls12(mut self, tls12: bool) -> Self {
        self.tls12 = tls12;
        self
    }

    /// A segment of the server's stream: `len` bytes at `seq`, `push` when it
    /// ended a write (PSH). The first one seen (the answer itself) sets the
    /// base.
    pub(crate) fn advance(&mut self, seq: u32, len: u32, push: bool, now: Instant) {
        let base = *self.base.get_or_insert(seq);
        let end = seq.wrapping_add(len).wrapping_sub(base);
        // Behind the base (wrapped around) or implausibly far ahead: a
        // segment from before the answer, not progress.
        if end > self.progress && end < 1 << 30 {
            self.progress = end;
            self.progress_at = now;
            self.write_end = push;
        } else if end == self.progress && push && len > 0 {
            // The segment that ends there, seen again (or after a sample of
            // itself): it ended a write.
            self.write_end = true;
        }
    }

    /// The client sent data after the answer. Only the first time counts:
    /// a healthy server always answers that (TLS 1.2 with its Finished,
    /// TLS 1.3 servers with session tickets or the response), while later
    /// client data may need no answer at all (a cancelled request, an
    /// upstream-only message).
    pub(crate) fn client_data(&mut self, now: Instant) {
        if self.asked.is_none() {
            self.asked = Some((now, self.progress));
        }
    }

    /// The server sent nothing since the client's first data after the
    /// answer.
    pub(crate) fn waiting(&self) -> bool {
        self.asked.is_some_and(|(_, progress)| self.progress == progress)
    }

    /// The exchange is complete for now: the client sent its first data
    /// after the answer, the server answered it, and its last write ended.
    /// Neither side owes the other anything.
    pub(crate) fn settled(&self) -> bool {
        self.write_end && self.asked.is_some() && !self.waiting()
    }

    /// Since when the connection has been stuck, None while it is merely
    /// idle. It is stuck when the server's stream stopped in the middle of
    /// a write (the last segment seen did not end one: the rest is held
    /// up), or when the client's first data after the answer got nothing
    /// back. It is idle when the server finished a write and owes the
    /// client nothing: an HTTP/2 or WebSocket connection with a small
    /// answer, kept open for later.
    /// The server stopped in the middle of a write while still sending its
    /// first flight (the handshake: under [`HANDSHAKE_FLIGHT`] bytes) and
    /// the client has not sent anything yet. Nothing a client does holds
    /// such a write up, so it is judged as soon as a missing ServerHello
    /// is: a fake that reached a firewall in front of the server can make
    /// it drop the rest of the flight (a Turkish government site in the
    /// field).
    ///
    /// A TLS 1.2 server must also answer the client's first data (its
    /// ClientKeyExchange and Finished) with its own Finished at once, so the
    /// same holds when that got nothing back. TLS 1.3 servers owe the
    /// client's Finished nothing (session tickets are optional), so there
    /// an unanswered client waits for the stall timeout, which an unused
    /// preconnected socket never reaches.
    pub(crate) fn stuck_in_handshake(&self) -> bool {
        self.progress < HANDSHAKE_FLIGHT
            && ((!self.write_end && self.asked.is_none()) || (self.tls12 && self.waiting()))
    }

    pub(crate) fn stall_clock(&self) -> Option<Instant> {
        match self.asked {
            _ if !self.write_end => Some(self.progress_at),
            Some((at, _)) if self.waiting() => Some(at),
            _ => None,
        }
    }
}

impl FlowState {
    pub(crate) fn observing(&self) -> bool {
        self.strategy.is_none()
    }

    /// The fake hello a ServerHello echoing `echo` answered, if any.
    pub(crate) fn answered_fake(&self, echo: SessionId) -> Option<FakeHello> {
        if echo.is_empty() || self.session_id == Some(echo) {
            return None;
        }
        self.fakes.iter().find(|f| f.session_id == echo).copied()
    }

    /// Level used for "already failed at this level" bookkeeping; observing
    /// flows use a sentinel that cannot collide with a real level.
    pub(crate) fn failure_level(&self) -> usize {
        self.level.unwrap_or(usize::MAX)
    }
}

/// Bounded flow table. When full, expired and resolved flows go first,
/// then the least recently seen eighth.
#[derive(Debug)]
pub(crate) struct FlowTable {
    flows: HashMap<FlowKey, FlowState>,
    max: usize,
}

impl FlowTable {
    pub(crate) fn new(max: usize) -> Self {
        Self { flows: HashMap::new(), max: max.max(16) }
    }

    pub(crate) fn len(&self) -> usize {
        self.flows.len()
    }

    pub(crate) fn get(&self, key: &FlowKey) -> Option<&FlowState> {
        self.flows.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &FlowKey) -> Option<&mut FlowState> {
        self.flows.get_mut(key)
    }

    pub(crate) fn remove(&mut self, key: &FlowKey) -> Option<FlowState> {
        self.flows.remove(key)
    }

    pub(crate) fn insert(&mut self, key: FlowKey, state: FlowState, now: Instant, ttl: Duration) {
        if self.flows.len() >= self.max && !self.flows.contains_key(&key) {
            self.make_room(now, ttl);
        }
        self.flows.insert(key, state);
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&FlowKey, &mut FlowState)> {
        self.flows.iter_mut()
    }

    /// Drops flows idle for longer than `ttl`.
    pub(crate) fn expire(&mut self, now: Instant, ttl: Duration) {
        self.flows.retain(|_, f| now.saturating_duration_since(f.last_seen) <= ttl);
    }

    fn make_room(&mut self, now: Instant, ttl: Duration) {
        self.expire(now, ttl);
        if self.flows.len() < self.max {
            return;
        }
        self.flows.retain(|_, f| !f.resolved);
        if self.flows.len() < self.max {
            return;
        }
        // Evict the oldest eighth in one go so the next inserts are cheap.
        // Exactly an eighth: flows seen within one tick tie on the time, so
        // ties are broken by the key (keeping only the flows newer than the
        // cut-off would drop every flow that ties it).
        let mut seen: Vec<(Instant, FlowKey)> = self.flows.iter().map(|(key, f)| (f.last_seen, *key)).collect();
        let cut = (seen.len() / 8).max(1);
        seen.select_nth_unstable(cut - 1);
        for (_, key) in &seen[..cut] {
            self.flows.remove(key);
        }
    }
}
