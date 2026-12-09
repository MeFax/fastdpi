//! Grouping of QUIC client Initials whose ClientHello spans datagrams.
//!
//! A post-quantum ClientHello does not fit one Initial: Chrome and Edge send
//! two (or more) datagrams with the same Destination Connection ID, shuffle
//! the CRYPTO frames inside them, and the server_name often lands in the
//! second. Decided one by one, neither datagram has a name, so "block QUIC
//! for targeted hosts" would never fire.
//!
//! [`Initials::step`] therefore holds an Initial whose hello is incomplete
//! (or that carries a later piece of the hello and arrived before its
//! start), adds the next Initials of the same flow and DCID, and runs
//! [`fastdpi_proto::quic::parse_initials`] over the group until the
//! server_name (or the end of the hello) shows up. The engine then decides
//! once for the whole group: drop all, send fakes before the first and the
//! group after them, or send the group unchanged. A timeout, a cap or a
//! datagram that cannot be added releases the group unchanged, in order.
//!
//! Memory is bounded like the TCP reassembly's ([`crate::reasm`]): a group
//! holds at most [`MAX_DATAGRAMS`] datagrams and [`MAX_GROUP_BYTES`] bytes,
//! and all groups together at most [`MAX_HOLDS`] groups and
//! [`MAX_HELD_BYTES`] bytes. A datagram that would pass a group's limit
//! releases the group with it; a new group past the table's limits, or a
//! datagram larger than a group may be, is decided alone.
//!
//! The decision is remembered per DCID for a while: later Initials of the
//! group are dropped with it or let through, and a retransmitted first
//! Initial is decided again with the server name the group had.

use crate::pipeline::Held;
use crate::reasm::{HOLD_TIMEOUT, SHARD_HELD_BUDGET};
use fastdpi_packet::FlowKey;
use fastdpi_proto::quic::{self, QuicInitialInfo};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ops::Range;
use std::time::{Duration, Instant};

/// Most Initials in one group (a 16 KB hello fits in 14).
const MAX_DATAGRAMS: usize = 16;
/// Most bytes of original datagrams in one group: [`MAX_DATAGRAMS`]
/// Initials of a 1500-byte path with room for their IP headers. A 16 KB
/// hello needs about 22 KB of Initials.
const MAX_GROUP_BYTES: usize = MAX_DATAGRAMS * 1600;
/// Most groups held at once; a new one beyond that is decided alone.
const MAX_HOLDS: usize = 256;
/// Most bytes of original datagrams held at once, as much as one shard of
/// the TCP reassembly table: room for hundreds of post-quantum hellos
/// (two Initials, about 2.5 KB), while a flood of large groups cannot take
/// more.
const MAX_HELD_BYTES: usize = SHARD_HELD_BUDGET;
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
    /// Bytes of `datagrams`.
    bytes: usize,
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
    /// Bytes of every held group.
    held_bytes: usize,
}

impl Tables {
    fn remove_group(&mut self, key: &Key) -> Option<Group> {
        let group = self.groups.remove(key)?;
        self.held_bytes -= group.bytes;
        Some(group)
    }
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
        let size = dgram.bytes.len();
        let mut tables = self.tables.lock();
        let held_bytes = tables.held_bytes;
        if let Some(group) = tables.groups.get_mut(&key) {
            if group.datagrams.iter().any(|d| d.bytes == dgram.bytes) {
                // An exact copy of a held datagram: the held one goes out.
                return InitialStep::Held;
            }
            if group.bytes + size > MAX_GROUP_BYTES || held_bytes + size > MAX_HELD_BYTES {
                let mut group = tables.remove_group(&key).expect("present above");
                group.datagrams.push(held());
                return InitialStep::Release(group.datagrams);
            }
            group.datagrams.push(held());
            group.payloads.push(dgram.payload.clone());
            group.bytes += size;
            let parsed = group.parse();
            let full = group.datagrams.len() >= MAX_DATAGRAMS;
            tables.held_bytes += size;
            let complete =
                parsed.as_ref().is_some_and(|i| i.sni.is_some() || i.client_hello.as_ref().is_some_and(|h| h.complete));
            if let (true, Some(info)) = (complete, parsed) {
                let group = tables.remove_group(&key).expect("present above");
                return InitialStep::Complete { datagrams: group.datagrams, info: Box::new(info) };
            }
            if full {
                let group = tables.remove_group(&key).expect("present above");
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
        let incomplete = info.sni.is_none()
            && match &info.client_hello {
                Some(hello) => !hello.complete,
                // A later piece of the hello, ahead of its start (Chrome
                // shuffles its Initials): decided alone it would have no
                // name, and the decision would stick for the DCID.
                None => dgram.bytes.get(dgram.payload.clone()).is_some_and(quic::is_hello_continuation),
            };
        let room = tables.groups.len() < MAX_HOLDS && size <= MAX_GROUP_BYTES && held_bytes + size <= MAX_HELD_BYTES;
        if !incomplete || !room {
            return InitialStep::Alone;
        }
        let group =
            Group { datagrams: vec![held()], payloads: vec![dgram.payload], bytes: size, deadline: now + HOLD_TIMEOUT };
        tables.groups.insert(key, group);
        tables.held_bytes += size;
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
            if let Some(group) = tables.remove_group(key) {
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

    /// Bytes currently held (tests).
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        let tables = self.tables.lock();
        debug_assert_eq!(tables.held_bytes, tables.groups.values().map(|g| g.bytes).sum::<usize>());
        tables.held_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_proto::tls::ClientHelloInfo;

    fn flow() -> FlowKey {
        FlowKey { protocol: 17, local: "10.0.0.2:50000".parse().unwrap(), remote: "203.0.113.9:443".parse().unwrap() }
    }

    /// What an Initial with the start of a long hello yields alone.
    fn incomplete(dcid: u8) -> QuicInitialInfo {
        QuicInitialInfo {
            version: 1,
            dcid: vec![dcid; 8],
            scid: Vec::new(),
            sni: None,
            client_hello: Some(ClientHelloInfo { complete: false, ..ClientHelloInfo::default() }),
        }
    }

    fn step(initials: &Initials, info: &QuicInitialInfo, bytes: &[u8], now: Instant) -> InitialStep {
        let dgram = Datagram { bytes, payload: 0..bytes.len(), addr: fastdpi_windivert::Address::default() };
        initials.step(flow(), info, dgram, now)
    }

    /// Distinct datagrams of `len` bytes.
    fn datagram(i: usize, len: usize) -> Vec<u8> {
        let mut bytes = vec![0xC3; len];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        bytes
    }

    #[test]
    fn a_later_piece_of_the_hello_waits_for_its_start() {
        let one: &[u8] = include_bytes!("../../fastdpi-proto/tests/data/captures/quic_chrome_www_google_com_1.bin");
        let two: &[u8] = include_bytes!("../../fastdpi-proto/tests/data/captures/quic_chrome_www_google_com_2.bin");
        let (first, second) = (quic::parse_initial(one).unwrap(), quic::parse_initial(two).unwrap());
        assert_eq!((second.sni.as_deref(), second.client_hello.as_ref()), (None, None));
        let initials = Initials::default();
        let now = Instant::now();
        assert!(matches!(step(&initials, &second, two, now), InitialStep::Held));
        let InitialStep::Complete { datagrams, info } = step(&initials, &first, one, now) else {
            panic!("the start of the hello completes the group")
        };
        assert_eq!(info.sni.as_deref(), Some("www.google.com"));
        let order: Vec<&[u8]> = datagrams.iter().map(|d| d.bytes.as_slice()).collect();
        assert_eq!(order, [two, one], "in the order they came");
        // Without a hello and without CRYPTO data that decrypts, nothing to wait for.
        let ack_like = QuicInitialInfo { client_hello: None, ..incomplete(2) };
        assert!(matches!(step(&initials, &ack_like, &datagram(0, 1200), now), InitialStep::Alone));
        assert_eq!(initials.held(), 0);
    }

    #[test]
    fn a_group_past_its_byte_budget_is_released_in_order() {
        let initials = Initials::default();
        let now = Instant::now();
        let info = incomplete(1);
        let len = 4000;
        let fit = MAX_GROUP_BYTES / len;
        assert!(fit < MAX_DATAGRAMS, "the byte budget, not the count, ends the group");
        for i in 0..fit {
            assert!(matches!(step(&initials, &info, &datagram(i, len), now), InitialStep::Held), "{i}");
        }
        assert_eq!(initials.held_bytes(), fit * len);
        let InitialStep::Release(held) = step(&initials, &info, &datagram(fit, len), now) else {
            panic!("the group is released")
        };
        let released: Vec<Vec<u8>> = held.into_iter().map(|h| h.bytes).collect();
        assert_eq!(released, (0..=fit).map(|i| datagram(i, len)).collect::<Vec<_>>());
        assert_eq!((initials.held(), initials.held_bytes()), (0, 0));
    }

    #[test]
    fn a_datagram_larger_than_a_group_is_not_held() {
        let initials = Initials::default();
        let bytes = datagram(0, MAX_GROUP_BYTES + 1);
        assert!(matches!(step(&initials, &incomplete(1), &bytes, Instant::now()), InitialStep::Alone));
        assert_eq!(initials.held(), 0);
    }

    #[test]
    fn groups_share_a_byte_budget() {
        let initials = Initials::default();
        let now = Instant::now();
        let len = MAX_GROUP_BYTES;
        let fit = MAX_HELD_BYTES / len;
        assert!(fit < MAX_HOLDS, "the byte budget, not the count, ends the table");
        for g in 0..fit {
            let held = step(&initials, &incomplete(g as u8), &datagram(g, len), now);
            assert!(matches!(held, InitialStep::Held), "{g}");
        }
        let next = step(&initials, &incomplete(fit as u8), &datagram(fit, len), now);
        assert!(matches!(next, InitialStep::Alone), "a new group beyond the budget is decided alone");
        // A held group that would grow past the budget is released.
        let more = step(&initials, &incomplete(0), &datagram(1000, len / 2), now);
        assert!(matches!(more, InitialStep::Release(held) if held.len() == 2));
        assert_eq!(initials.held_bytes(), (fit - 1) * len);
        let mut released = 0;
        assert_eq!(initials.flush(&mut |held| released += held.len()), fit - 1);
        assert_eq!((released, initials.held_bytes()), (fit - 1, 0));
    }
}
