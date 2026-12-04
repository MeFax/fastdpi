//! Grouping of QUIC client Initials whose ClientHello spans datagrams.
//!
//! A post-quantum ClientHello does not fit one Initial: Chrome and Edge send
//! two (or more) datagrams with the same Destination Connection ID, shuffle
//! the CRYPTO frames inside them, and the server_name often lands in the
//! second. Decided one by one, neither datagram has a name, so "block QUIC
//! for targeted hosts" would never fire.
//!
//! [`Initials::step`] therefore holds an Initial whose hello is incomplete,
//! adds the next Initials of the same flow and DCID, and runs
//! [`fastdpi_proto::quic::parse_initials`] over the group until the
//! server_name (or the end of the hello) shows up. The engine then decides
//! once for the whole group: drop all, send fakes before the first and the
//! group after them, or send the group unchanged. A timeout, a cap or a
//! datagram that cannot be added releases the group unchanged, in order.
//!
//! The decision is remembered per DCID for a while: later Initials of the
//! group are dropped with it or let through, and a retransmitted first
//! Initial is decided again with the server name the group had.

use crate::pipeline::Held;
use crate::reasm::HOLD_TIMEOUT;
use fastdpi_packet::FlowKey;
use fastdpi_proto::quic::{self, QuicInitialInfo};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ops::Range;
use std::time::{Duration, Instant};

/// Most Initials in one group (a 16 KB hello fits in 14).
const MAX_DATAGRAMS: usize = 16;
/// Most groups held at once; a new one beyond that is decided alone.
const MAX_HOLDS: usize = 256;
/// Most decided groups remembered.
const MAX_DONE: usize = 4096;
/// A decided group is forgotten after this long without an Initial.
const DONE_IDLE: Duration = Duration::from_secs(30);

/// How a group was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pass,
    Drop,
    Desync,
}

/// What [`Initials::step`] made of a datagram.
#[derive(Debug)]
pub(crate) enum InitialStep {
    /// Decide on this datagram alone: its hello is whole (or it is not part
    /// of a group, as an Initial that only carries an ACK).
    Alone,
    /// The first Initial of a decided group, sent again: decide again, with
    /// the server name the group had.
    Again { sni: Option<String> },
    /// A later Initial of a decided group.
    Follow(Outcome),
    /// Held until the group completes (or an exact copy of a held
    /// datagram); nothing to send now.
    Held,
    /// The group is complete: decide on `info` for all of `datagrams`.
    Complete { datagrams: Vec<Held>, info: Box<QuicInitialInfo> },
    /// The group cannot complete: send these unchanged, in order.
    Release(Vec<Held>),
}

type Key = (FlowKey, Vec<u8>);

struct Group {
    datagrams: Vec<Held>,
    /// Where each datagram's UDP payload is in its bytes.
    payloads: Vec<Range<usize>>,
    deadline: Instant,
}

impl Group {
    fn parse(&self) -> Option<QuicInitialInfo> {
        let all: Vec<&[u8]> = self.datagrams.iter().zip(&self.payloads).map(|(d, r)| &d.bytes[r.clone()]).collect();
        quic::parse_initials(&all).ok().or_else(|| {
            // One of them does not decrypt (a corrupt or foreign packet that
            // looks like an Initial): read the stream from the others.
            let good: Vec<&[u8]> = all.into_iter().filter(|p| quic::parse_initial(p).is_ok()).collect();
            (!good.is_empty()).then(|| quic::parse_initials(&good).ok()).flatten()
        })
    }
}

struct Decided {
    outcome: Outcome,
    sni: Option<String>,
    last_seen: Instant,
}

#[derive(Default)]
struct Tables {
    groups: HashMap<Key, Group>,
    decided: HashMap<Key, Decided>,
}

/// The group table. QUIC Initials are a few per connection, so one lock
/// is enough.
#[derive(Default)]
pub(crate) struct Initials {
    tables: Mutex<Tables>,
}

/// One diverted Initial datagram.
pub(crate) struct Datagram<'a> {
    pub bytes: &'a [u8],
    pub payload: Range<usize>,
    pub addr: fastdpi_windivert::Address,
}

impl Initials {
    /// Classifies an outbound client Initial of `flow`; `info` is what the
    /// datagram alone yields.
    pub(crate) fn step(&self, flow: FlowKey, info: &QuicInitialInfo, dgram: Datagram<'_>, now: Instant) -> InitialStep {
        let key = (flow, info.dcid.clone());
        let held = || Held { bytes: dgram.bytes.to_vec(), addr: dgram.addr };
        let mut tables = self.tables.lock();
        if let Some(group) = tables.groups.get_mut(&key) {
            if group.datagrams.iter().any(|d| d.bytes == dgram.bytes) {
                // An exact copy of a held datagram: the held one goes out.
                return InitialStep::Held;
            }
            group.datagrams.push(held());
            group.payloads.push(dgram.payload.clone());
            let parsed = group.parse();
            let complete =
                parsed.as_ref().is_some_and(|i| i.sni.is_some() || i.client_hello.as_ref().is_some_and(|h| h.complete));
            if let (true, Some(info)) = (complete, parsed) {
                let group = tables.groups.remove(&key).expect("present above");
                return InitialStep::Complete { datagrams: group.datagrams, info: Box::new(info) };
            }
            if group.datagrams.len() >= MAX_DATAGRAMS {
                let group = tables.groups.remove(&key).expect("present above");
                return InitialStep::Release(group.datagrams);
            }
            return InitialStep::Held;
        }
        if let Some(decided) = tables.decided.get_mut(&key) {
            decided.last_seen = now;
            return if info.client_hello.is_some() {
                InitialStep::Again { sni: info.sni.clone().or_else(|| decided.sni.clone()) }
            } else {
                InitialStep::Follow(decided.outcome)
            };
        }
        let incomplete = info.sni.is_none() && info.client_hello.as_ref().is_some_and(|h| !h.complete);
        if !incomplete || tables.groups.len() >= MAX_HOLDS {
            return InitialStep::Alone;
        }
        let group = Group { datagrams: vec![held()], payloads: vec![dgram.payload], deadline: now + HOLD_TIMEOUT };
        tables.groups.insert(key, group);
        InitialStep::Held
    }

    /// Remembers how the group of `flow`/`dcid` was decided.
    pub(crate) fn record(&self, flow: FlowKey, dcid: &[u8], outcome: Outcome, sni: Option<String>, now: Instant) {
        let mut tables = self.tables.lock();
        if tables.decided.len() >= MAX_DONE {
            tables.decided.retain(|_, d| now.saturating_duration_since(d.last_seen) < DONE_IDLE);
            if tables.decided.len() >= MAX_DONE {
                let mut seen: Vec<(Instant, Key)> =
                    tables.decided.iter().map(|(k, d)| (d.last_seen, k.clone())).collect();
                seen.sort_unstable_by_key(|(at, _)| *at);
                for (_, key) in seen.into_iter().take(MAX_DONE / 8) {
                    tables.decided.remove(&key);
                }
            }
        }
        tables.decided.insert((flow, dcid.to_vec()), Decided { outcome, sni, last_seen: now });
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.tables.lock().groups.values().map(|g| g.deadline).min()
    }

    /// Releases every group held past its deadline; `emit` runs under the
    /// lock (see [`crate::reasm::Flights::expire`]). Returns how many.
    pub(crate) fn expire(&self, now: Instant, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |g| g.deadline <= now)
    }

    /// Releases every held group.
    pub(crate) fn flush(&self, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |_| true)
    }

    fn release_where(&self, emit: &mut dyn FnMut(Vec<Held>), due: impl Fn(&Group) -> bool) -> usize {
        let mut tables = self.tables.lock();
        let keys: Vec<Key> = tables.groups.iter().filter(|(_, g)| due(g)).map(|(k, _)| k.clone()).collect();
        for key in &keys {
            if let Some(group) = tables.groups.remove(key) {
                emit(group.datagrams);
            }
        }
        keys.len()
    }

    pub(crate) fn expire_done(&self, now: Instant) {
        self.tables.lock().decided.retain(|_, d| now.saturating_duration_since(d.last_seen) < DONE_IDLE);
    }

    /// Groups currently held (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.tables.lock().groups.len()
    }
}
