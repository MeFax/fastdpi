//! Feedback about flows: [`Policy::on_signal`], [`Policy::note_fakes`] and
//! the timeouts of [`Policy::tick`].

use crate::flows::{Confirm, FlowState, MAX_FAKES};
use crate::{Evidence, Policy, RuleKind, blockpage, rules};
use fastdpi_config::AutoConfig;
use fastdpi_desync::FakeHello;
use fastdpi_packet::FlowKey;
use fastdpi_proto::tls::SessionId;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::time::Instant;

/// Feedback about a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// TLS ServerHello received from the remote: handshake progressed.
    /// `session_id` is the session id it echoes, when it could be read; a
    /// TLS 1.3 server echoes the one of the hello it answered.
    ServerHello {
        session_id: Option<SessionId>,
        /// The server chose TLS 1.2 or older (no `supported_versions`
        /// extension naming 1.3). Such a server must answer the client's
        /// Finished right away with its own.
        tls12: bool,
    },
    /// TCP RST received from the remote.
    Reset,
    /// HTTP response head received (status, Location).
    HttpResponse { status: u16, location: Option<String> },
    /// A segment of the server's stream: `len` payload bytes at sequence
    /// number `seq`, with FIN when the server closed its side and `push`
    /// when it ended a write of the server (PSH). Send it for the answer
    /// itself too (right after its `ServerHello`), so progress is counted
    /// from there.
    Data { seq: u32, len: u32, fin: bool, push: bool },
    /// The client sent data on the connection (a segment that ended one of
    /// its writes), after the first flight.
    ClientData,
    /// A plaintext TLS alert from the server (a 2-byte alert record): it
    /// gave up on the handshake. After a desync, most often because a fake
    /// reached it (see `ALERT_FAILURE`); TLS 1.3 servers encrypt their
    /// alerts once they sent the ServerHello.
    Alert,
    /// The client closed or reset the connection.
    ClientClosed,
    /// Flow closed / forgotten.
    Closed,
}

/// What a signal or tick concluded (for events, stats and plugins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub host: String,
    pub app: Option<String>,
    /// Strategy that was active (None when the flow was only observed).
    pub strategy: Option<String>,
    pub level: Option<usize>,
    pub kind: OutcomeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum OutcomeKind {
    Success,
    Failure {
        reason: String,
    },
    /// Host moved from level `from` to level `to`: up the chain, or from
    /// its last level back to 0 when every level failed.
    Escalated {
        from: usize,
        to: usize,
    },
    /// Host added to the automatic host list.
    AutoListed,
}

/// The failure a plaintext TLS alert from the server is after a desync.
///
/// A plaintext alert ends a handshake the server gave up on. After a
/// desync that is most often a fake the server took for the client's
/// hello: a Windows server accepts MD5-signed fakes, answers the fake's
/// hello, and rejects what the real one appends (or a Finished that does
/// not match), and a TLS 1.2 server, which answers with a session id of
/// its own, gives no other sign of it. But it proves nothing: servers
/// reject hellos for reasons of their own too (`unrecognized_name`,
/// `handshake_failure`). So it is a failure like any other, even when
/// every fake was TTL-limited, and never lowers the hop estimate, which
/// every host on the address shares (see `hops`).
const ALERT_FAILURE: &str = "handshake alert from the server";

/// What a signal says about a flow still waiting for its verdict.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Nothing yet: keep waiting.
    Pending,
    /// Nothing either way, and nothing more will: the flow is let go.
    Void,
    Success,
    /// `fake` is the fake hello the server answered, when it answered one.
    Failure {
        reason: String,
        evidence: Evidence,
        fake: Option<FakeHello>,
    },
}

impl Verdict {
    fn failure(reason: impl Into<String>, evidence: Evidence) -> Verdict {
        Verdict::Failure { reason: reason.into(), evidence, fake: None }
    }
}

impl Policy {
    /// Feeds an observation for `flow` (normalized, local = this host).
    /// Unknown flows are ignored (returns empty).
    pub fn on_signal(&self, flow: &FlowKey, signal: Signal, now: Instant) -> Vec<Outcome> {
        let profile = self.profile.load();
        let auto = &profile.profile.auto;
        let mut flows = self.flows.lock();
        if signal == Signal::Closed {
            flows.remove(flow);
            return Vec::new();
        }
        let Some(state) = flows.get_mut(flow) else { return Vec::new() };
        state.last_seen = now;
        if state.resolved {
            return Vec::new();
        }
        let verdict = match state.confirm.as_mut() {
            Some(confirm) => judge_confirming(confirm, &signal, auto, now),
            None => judge_answer(state, &signal, auto, now),
        };
        let (failure, fake) = match verdict {
            Verdict::Pending => return Vec::new(),
            Verdict::Void => {
                state.resolved = true;
                return Vec::new();
            }
            Verdict::Success => (None, None),
            Verdict::Failure { reason, evidence, fake } => (Some((reason, evidence)), fake),
        };
        state.resolved = true;
        let snapshot = state.clone();
        if let Some(fake) = fake {
            self.fake_reached(flow, &snapshot, fake, now);
        }
        let mut learning = self.learning.lock();
        match failure {
            None => self.record_success(&mut learning, &snapshot, now),
            Some(_) if snapshot.failed_at_level == Some(snapshot.failure_level()) => Vec::new(),
            Some((reason, evidence)) => {
                self.record_failure(&profile, &mut learning, &snapshot, flow, &reason, evidence, now)
            }
        }
    }

    /// A fake hello sent on `flow` reached the server, as the echo in its
    /// ServerHello proves. A TTL-limited one lowers the server's hop
    /// estimate below its TTL.
    fn fake_reached(&self, flow: &FlowKey, state: &FlowState, fake: FakeHello, now: Instant) {
        self.fakes_reached.fetch_add(1, Ordering::Relaxed);
        let host = state.host.as_deref().map_or("?", rules::host_of);
        let remote = flow.remote.ip();
        match fake.ttl {
            Some(ttl) => {
                let estimate = self.hops.lock().fake_reached(remote, ttl, now);
                tracing::info!(
                    host,
                    remote = %remote,
                    ttl,
                    hops = ?estimate,
                    "a fake reached the server: later fakes to it get a lower TTL"
                );
            }
            None => tracing::info!(host, remote = %remote, "a fake reached the server"),
        }
    }

    /// Remembers the fake hellos the engine sent on `flow` (from
    /// [`fastdpi_desync::plan_packet`]), so that a ServerHello answering
    /// one of them is recognised. Call it after [`Policy::decide`].
    pub fn note_fakes(&self, flow: &FlowKey, fakes: &[FakeHello]) {
        if fakes.is_empty() {
            return;
        }
        let mut flows = self.flows.lock();
        let Some(state) = flows.get_mut(flow).filter(|s| !s.resolved) else { return };
        for fake in fakes {
            if !state.fakes.contains(fake) {
                if state.fakes.len() >= MAX_FAKES {
                    state.fakes.remove(0);
                }
                state.fakes.push(*fake);
            }
        }
    }

    /// Periodic maintenance (call ~1/s): handshake timeouts → failures,
    /// flow expiry, and once a minute the decay rules (see [`decay`]),
    /// whose changes are logged and collected for
    /// [`Policy::take_decay_events`].
    ///
    /// Also returns outcomes that `decide` produced for retransmissions.
    ///
    /// [`decay`]: crate::decay
    pub fn tick(&self, now: Instant) -> Vec<Outcome> {
        let profile = self.profile.load();
        let mut flows = self.flows.lock();
        let mut timed_out = Vec::new();
        for (key, state) in flows.iter_mut() {
            if state.resolved {
                continue;
            }
            if let Some((reason, evidence)) = self.timeout(state, now) {
                state.resolved = true;
                if evidence == Evidence::Stall {
                    self.stalls.fetch_add(1, Ordering::Relaxed);
                }
                if state.failed_at_level != Some(state.failure_level()) {
                    timed_out.push((*key, state.clone(), reason, evidence));
                }
            }
        }
        flows.expire(now, self.options.flow_ttl);
        drop(flows);

        let mut learning = self.learning.lock();
        learning.outage.expire(now);
        let mut outcomes = std::mem::take(&mut learning.pending);
        for (key, state, reason, evidence) in timed_out {
            outcomes.extend(self.record_failure(&profile, &mut learning, &state, &key, &reason, evidence, now));
        }
        self.maintain(&profile, &mut learning, now);
        outcomes
    }

    /// The failure an unresolved flow is at `now`, if its time ran out.
    /// A flow whose time ran out without saying anything is resolved here.
    fn timeout(&self, state: &mut FlowState, now: Instant) -> Option<(String, Evidence)> {
        let since = |at: Instant| now.saturating_duration_since(at);
        match &state.confirm {
            None if since(state.hello_at) >= self.options.handshake_timeout => match state.rule {
                RuleKind::Tls => Some(("no answer (timeout)".to_string(), Evidence::Strong)),
                RuleKind::Http if state.observing() => {
                    // Sent unchanged and not answered yet: a long
                    // poll as likely as a block (see `Unanswered`).
                    state.resolved = true;
                    None
                }
                RuleKind::Http => Some(("no response head (timeout)".to_string(), Evidence::Unanswered)),
            },
            Some(c)
                if c.stall_clock().is_some_and(|at| {
                    let limit = if c.stuck_in_handshake() {
                        self.options.handshake_timeout
                    } else {
                        self.options.stall_timeout
                    };
                    since(at) >= limit
                }) =>
            {
                Some((format!("stalled after {} bytes", c.progress), Evidence::Stall))
            }
            Some(c) if since(c.since) >= self.options.confirm_timeout => {
                // Still receiving, just slowly: no verdict.
                state.resolved = true;
                None
            }
            _ => None,
        }
    }
}

/// Judges `signal` for a flow that got its answer and waits for
/// `auto.success-bytes` from the server.
fn judge_confirming(confirm: &mut Confirm, signal: &Signal, auto: &AutoConfig, now: Instant) -> Verdict {
    match *signal {
        Signal::ClientData => {
            confirm.client_data(now);
            Verdict::Pending
        }
        Signal::Data { seq, len, fin, push } => {
            confirm.advance(seq, len, push, now);
            if confirm.progress >= auto.success_bytes {
                Verdict::Success
            } else if !fin {
                Verdict::Pending
            } else if confirm.waiting() {
                // The server hung up on the client's first data after the
                // answer (the end of its handshake, its request) without a
                // word: no healthy server does.
                Verdict::failure(format!("closed after {} bytes without an answer", confirm.progress), Evidence::Stall)
            } else {
                // The server closed below success-bytes. A short exchange it
                // ends (an API call, `Connection: close`) looks the same as
                // a handshake a fake broke that it ends without an alert: no
                // verdict, never a success that would pin a level that
                // breaks it.
                Verdict::Void
            }
        }
        Signal::Alert => Verdict::failure(ALERT_FAILURE, Evidence::Strong),
        // Many servers end a complete exchange with an abortive reset
        // rather than a FIN (an API call answered): judged like the FIN
        // above. A reset in the middle of a write, or while the client
        // waits for an answer, is what a DPI cutting the transfer sends.
        Signal::Reset if confirm.settled() => Verdict::Void,
        Signal::Reset if auto.reset_is_failure => {
            Verdict::failure(format!("connection reset after {} bytes", confirm.progress), Evidence::Stall)
        }
        Signal::Reset | Signal::ClientClosed => Verdict::Void,
        _ => Verdict::Pending,
    }
}

/// Judges `signal` for a flow still waiting for the server's answer. A
/// ServerHello that needs `auto.success-bytes` to follow starts the
/// confirmation of `state`.
fn judge_answer(state: &mut FlowState, signal: &Signal, auto: &AutoConfig, now: Instant) -> Verdict {
    match (signal, state.rule) {
        (Signal::ServerHello { session_id, tls12 }, RuleKind::Tls) => {
            judge_server_hello(state, *session_id, *tls12, auto, now)
        }
        (Signal::HttpResponse { status, location }, RuleKind::Http) => {
            // Flows carry the learning key (`host#rule`); compare sites by
            // the plain host.
            let host = state.host.as_deref().map(rules::host_of);
            match blockpage::classify_response(*status, location.as_deref(), host) {
                Some(blocked) if blocked.redirect => Verdict::failure(blocked.reason, Evidence::Redirect),
                Some(blocked) => Verdict::failure(blocked.reason, Evidence::Strong),
                None => Verdict::Success,
            }
        }
        (Signal::Reset, _) if auto.reset_is_failure => Verdict::failure("connection reset by peer", Evidence::Strong),
        (Signal::Reset, _) => Verdict::Void,
        (Signal::Alert, RuleKind::Tls) if !state.observing() => Verdict::failure(ALERT_FAILURE, Evidence::Strong),
        // The server rejected a hello nothing touched: it is reachable, and
        // what it dislikes is no censorship.
        (Signal::Alert, RuleKind::Tls) => Verdict::Void,
        // The client gave up before the answer: a tab closed, a request
        // aborted, a slow server given up on. Nothing either way, unless
        // its first flight was already sent again (a hello a DPI drops is):
        // that one is still left to the handshake timeout.
        (Signal::ClientClosed, _) if state.retransmissions == 0 && state.failed_at_level.is_none() => Verdict::Void,
        // A ServerHello on an HTTP flow or a response on a TLS flow says
        // nothing about the request fastdpi touched; data before the answer
        // is left to the handshake timeout.
        _ => Verdict::Pending,
    }
}

/// Judges the ServerHello of a TLS flow, which echoes `session_id`.
fn judge_server_hello(
    state: &mut FlowState,
    session_id: Option<SessionId>,
    tls12: bool,
    auto: &AutoConfig,
    now: Instant,
) -> Verdict {
    match session_id.and_then(|echo| state.answered_fake(echo)) {
        Some(fake) => {
            let reason = match fake.ttl {
                Some(ttl) => format!("fake reached the server (ttl {ttl})"),
                None => "fake reached the server".to_string(),
            };
            // A TTL-limited fake got too far: the TTL was wrong, whatever
            // other fooling it carried.
            let evidence = if fake.ttl.is_some() { Evidence::Calibration } else { Evidence::Strong };
            Verdict::Failure { reason, evidence, fake: Some(fake) }
        }
        None if auto.success_bytes > 0 && !state.observing() => {
            // A TLS 1.2 server that echoes the client's own session id
            // resumes the session: it sent its Finished first and owes the
            // client's nothing.
            let resumed = session_id.is_some_and(|echo| !echo.is_empty() && state.session_id == Some(echo));
            state.confirm = Some(Confirm::new(now).tls12(tls12 && !resumed));
            Verdict::Pending
        }
        None => Verdict::Success,
    }
}
