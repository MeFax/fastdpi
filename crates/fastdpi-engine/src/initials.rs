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
//! start), adds the next Initials of the same flow and DCID, and reads the
//! group's CRYPTO stream ([`fastdpi_proto::quic::parse_crypto`], which
//! reads like [`fastdpi_proto::quic::parse_initials`]) until the
//! server_name (or the end of the hello) shows up. Each datagram of a group
//! is decrypted once, when it comes, outside the table's locks; the group
//! keeps its CRYPTO frames (at most its size again), so a growing group is
//! read again without decrypting anything. The engine then decides
//! once for the whole group: drop all, send fakes before the first and the
//! group after them, or send the group unchanged. A timeout, a cap or a
//! datagram that cannot be added releases the group unchanged, in order.
//!
//! Memory is bounded like the TCP reassembly's ([`crate::reasm`]): a group
//! holds at most [`MAX_DATAGRAMS`] datagrams and [`MAX_GROUP_BYTES`] bytes,
//! and all groups together (over all [`SHARDS`] of the table) at most
//! [`MAX_HOLDS`] groups and [`MAX_HELD_BYTES`] bytes. A datagram that would pass a group's limit
//! releases the group with it; a new group past the table's limits, or a
//! datagram larger than a group may be, is decided alone.
//!
//! The decision is remembered per DCID for a while: later Initials of the
//! group are dropped with it or let through, and a retransmitted first
//! Initial is decided again with the server name the group had.

use crate::pipeline::Held;
use crate::reasm::{HOLD_TIMEOUT, SHARD_HELD_BUDGET};
use fastdpi_packet::FlowKey;
use fastdpi_proto::quic::InitialCrypto;
use fastdpi_proto::quic::{self, QuicInitialInfo};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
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
/// Shards of the table (by flow and DCID), to keep worker contention low.
const SHARDS: usize = 16;
/// Most decided groups remembered per shard ([`MAX_DONE`] in all).
const SHARD_DONE: usize = MAX_DONE / SHARDS;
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

/// What a datagram's CRYPTO frames are once it has been decrypted: `None`
/// when it does not decrypt (a corrupt or foreign packet that looks like an
/// Initial).
type Decrypted = Option<InitialCrypto>;

struct Group {
    datagrams: Vec<Held>,
    /// Each datagram's CRYPTO frames, decrypted once when it came.
    crypto: Vec<Decrypted>,
    /// Bytes of `datagrams`.
    bytes: usize,
    deadline: Instant,
}

impl Group {
    /// What the datagrams make together, as
    /// [`fastdpi_proto::quic::parse_initials`] reads them.
    fn parse(&self) -> Option<QuicInitialInfo> {
        let all: Option<Vec<&InitialCrypto>> = self.crypto.iter().map(Option::as_ref).collect();
        if let Some(info) = all.and_then(|all| quic::parse_crypto(&all).ok()) {
            return Some(info);
        }
        // One of them does not decrypt (a corrupt or foreign packet that
        // looks like an Initial): read the stream from the others.
        let good: Vec<&InitialCrypto> = self.crypto.iter().flatten().collect();
        (!good.is_empty()).then(|| quic::parse_crypto(&good).ok()).flatten()
    }
}

struct Decided {
    outcome: Outcome,
    sni: Option<String>,
    last_seen: Instant,
}

#[derive(Default)]
struct Shard {
    groups: HashMap<Key, Group>,
    decided: HashMap<Key, Decided>,
}

/// The group table, in shards by flow and DCID so that workers deciding on
/// other connections do not wait for each other. The caps on held groups
/// and bytes count over all shards together.
pub(crate) struct Initials {
    shards: Box<[Mutex<Shard>]>,
    /// Keyed at random for each table, so that nobody can aim the groups
    /// of many connection IDs at one shard.
    hasher: RandomState,
    /// Groups held in all shards.
    groups: AtomicUsize,
    /// Bytes of every held group.
    held_bytes: AtomicUsize,
}

impl Default for Initials {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            hasher: RandomState::new(),
            groups: AtomicUsize::new(0),
            held_bytes: AtomicUsize::new(0),
        }
    }
}

/// Takes `n` more of `held` if that stays within `cap`.
fn reserve(held: &AtomicUsize, n: usize, cap: usize) -> bool {
    // `fetch_update`, spelled out: it is deprecated for `try_update`, which
    // the minimum supported Rust does not have yet.
    let mut current = held.load(Ordering::Relaxed);
    loop {
        let Some(total) = current.checked_add(n).filter(|&total| total <= cap) else { return false };
        match held.compare_exchange_weak(current, total, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => current = now,
        }
    }
}

/// One diverted Initial datagram.
pub(crate) struct Datagram<'a> {
    pub bytes: &'a [u8],
    pub payload: Range<usize>,
    pub addr: fastdpi_windivert::Address,
}

impl Datagram<'_> {
    fn decrypt(&self) -> Decrypted {
        self.bytes.get(self.payload.clone()).and_then(|payload| InitialCrypto::decrypt(payload).ok())
    }
}

impl Initials {
    fn shard(&self, key: &Key) -> &Mutex<Shard> {
        &self.shards[(self.hasher.hash_one(key) % SHARDS as u64) as usize]
    }

    /// Classifies an outbound client Initial of `flow`; `info` is what the
    /// datagram alone yields.
    ///
    /// A datagram is decrypted (again: `info` came from decrypting it) only
    /// when a group needs its CRYPTO frames, once, and not while its shard
    /// is locked; the group keeps them, so reading the group as it grows
    /// decrypts nothing.
    pub(crate) fn step(&self, flow: FlowKey, info: &QuicInitialInfo, dgram: Datagram<'_>, now: Instant) -> InitialStep {
        let key = (flow, info.dcid.clone());
        let shard = self.shard(&key);
        let mut crypto = None;
        loop {
            if let Some(step) = self.step_in(&mut shard.lock(), &key, info, &dgram, &mut crypto, now) {
                return step;
            }
            // Asked for the CRYPTO frames, which only a missing `crypto`
            // does: with them, the next round decides.
            crypto = Some(dgram.decrypt());
        }
    }

    /// [`Self::step`] with the shard locked. `None` when it needs the
    /// datagram decrypted and `crypto` is not (it takes it when it is).
    fn step_in(
        &self,
        shard: &mut Shard,
        key: &Key,
        info: &QuicInitialInfo,
        dgram: &Datagram<'_>,
        crypto: &mut Option<Decrypted>,
        now: Instant,
    ) -> Option<InitialStep> {
        let held = || Held { bytes: dgram.bytes.to_vec(), addr: dgram.addr };
        let size = dgram.bytes.len();
        if let Some(group) = shard.groups.get(key) {
            if group.datagrams.iter().any(|d| d.bytes == dgram.bytes) {
                // An exact copy of a held datagram: the held one goes out.
                return Some(InitialStep::Held);
            }
            let crypto = crypto.take()?;
            if group.bytes + size > MAX_GROUP_BYTES || !reserve(&self.held_bytes, size, MAX_HELD_BYTES) {
                let mut group = self.take_group(shard, key).expect("present above");
                group.datagrams.push(held());
                return Some(InitialStep::Release(group.datagrams));
            }
            let group = shard.groups.get_mut(key).expect("present above");
            group.datagrams.push(held());
            group.crypto.push(crypto);
            group.bytes += size;
            let parsed = group.parse();
            let full = group.datagrams.len() >= MAX_DATAGRAMS;
            let complete =
                parsed.as_ref().is_some_and(|i| i.sni.is_some() || i.client_hello.as_ref().is_some_and(|h| h.complete));
            if let (true, Some(info)) = (complete, parsed) {
                let group = self.take_group(shard, key).expect("present above");
                return Some(InitialStep::Complete { datagrams: group.datagrams, info: Box::new(info) });
            }
            if full {
                let group = self.take_group(shard, key).expect("present above");
                return Some(InitialStep::Release(group.datagrams));
            }
            return Some(InitialStep::Held);
        }
        if let Some(decided) = shard.decided.get_mut(key) {
            decided.last_seen = now;
            return Some(if info.client_hello.is_some() {
                InitialStep::Again { sni: info.sni.clone().or_else(|| decided.sni.clone()) }
            } else {
                InitialStep::Follow(decided.outcome)
            });
        }
        let incomplete = info.sni.is_none()
            && match &info.client_hello {
                Some(hello) => !hello.complete,
                // A later piece of the hello, ahead of its start (Chrome
                // shuffles its Initials): decided alone it would have no
                // name, and the decision would stick for the DCID.
                None => crypto.as_ref()?.as_ref().is_some_and(InitialCrypto::is_hello_continuation),
            };
        let room = size <= MAX_GROUP_BYTES
            && self.groups.load(Ordering::Relaxed) < MAX_HOLDS
            && self.held_bytes.load(Ordering::Relaxed) + size <= MAX_HELD_BYTES;
        if !incomplete || !room {
            return Some(InitialStep::Alone);
        }
        let crypto = crypto.take()?;
        if !reserve(&self.groups, 1, MAX_HOLDS) {
            return Some(InitialStep::Alone);
        }
        if !reserve(&self.held_bytes, size, MAX_HELD_BYTES) {
            self.groups.fetch_sub(1, Ordering::Relaxed);
            return Some(InitialStep::Alone);
        }
        let group = Group { datagrams: vec![held()], crypto: vec![crypto], bytes: size, deadline: now + HOLD_TIMEOUT };
        shard.groups.insert(key.clone(), group);
        Some(InitialStep::Held)
    }

    /// Takes a group out of `shard` and off the totals.
    fn take_group(&self, shard: &mut Shard, key: &Key) -> Option<Group> {
        let group = shard.groups.remove(key)?;
        self.groups.fetch_sub(1, Ordering::Relaxed);
        self.held_bytes.fetch_sub(group.bytes, Ordering::Relaxed);
        Some(group)
    }

    /// Remembers how the group of `flow`/`dcid` was decided.
    pub(crate) fn record(&self, flow: FlowKey, dcid: &[u8], outcome: Outcome, sni: Option<String>, now: Instant) {
        let key = (flow, dcid.to_vec());
        let mut shard = self.shard(&key).lock();
        if shard.decided.len() >= SHARD_DONE {
            shard.decided.retain(|_, d| now.saturating_duration_since(d.last_seen) < DONE_IDLE);
            if shard.decided.len() >= SHARD_DONE {
                let mut seen: Vec<(Instant, Key)> =
                    shard.decided.iter().map(|(k, d)| (d.last_seen, k.clone())).collect();
                seen.sort_unstable_by_key(|(at, _)| *at);
                for (_, key) in seen.into_iter().take(SHARD_DONE / 8) {
                    shard.decided.remove(&key);
                }
            }
        }
        shard.decided.insert(key, Decided { outcome, sni, last_seen: now });
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.shards.iter().filter_map(|s| s.lock().groups.values().map(|g| g.deadline).min()).min()
    }

    /// Releases every group held past its deadline; `emit` runs under the
    /// group's shard lock (see [`crate::reasm::Flights::expire`]). Returns
    /// how many.
    pub(crate) fn expire(&self, now: Instant, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |g| g.deadline <= now)
    }

    /// Releases every held group.
    pub(crate) fn flush(&self, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |_| true)
    }

    fn release_where(&self, emit: &mut dyn FnMut(Vec<Held>), due: impl Fn(&Group) -> bool) -> usize {
        let mut released = 0;
        for shard in self.shards.iter() {
            let mut shard = shard.lock();
            let keys: Vec<Key> = shard.groups.iter().filter(|(_, g)| due(g)).map(|(k, _)| k.clone()).collect();
            for key in &keys {
                if let Some(group) = self.take_group(&mut shard, key) {
                    emit(group.datagrams);
                    released += 1;
                }
            }
        }
        released
    }

    pub(crate) fn expire_done(&self, now: Instant) {
        for shard in self.shards.iter() {
            shard.lock().decided.retain(|_, d| now.saturating_duration_since(d.last_seen) < DONE_IDLE);
        }
    }

    /// Groups currently held (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        let held = self.shards.iter().map(|s| s.lock().groups.len()).sum();
        debug_assert_eq!(held, self.groups.load(Ordering::Relaxed));
        held
    }

    /// Bytes currently held (tests).
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        let held = self.shards.iter().map(|s| s.lock().groups.values().map(|g| g.bytes).sum::<usize>()).sum();
        debug_assert_eq!(held, self.held_bytes.load(Ordering::Relaxed));
        held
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

    /// A group of [`MAX_DATAGRAMS`] Initials with one connection ID: a
    /// later piece of a hello, then corrupt copies that do not decrypt (the
    /// worst case: each one failed the group's reading and made every
    /// datagram be decrypted again, one by one). Each is decrypted once.
    #[test]
    fn each_initial_of_a_group_is_decrypted_once() {
        let two: &[u8] = include_bytes!("../../fastdpi-proto/tests/data/captures/quic_chrome_www_google_com_2.bin");
        let info = quic::parse_initial(two).unwrap();
        let corrupt: Vec<Vec<u8>> = (1..MAX_DATAGRAMS)
            .map(|i| {
                let mut bytes = two.to_vec();
                bytes[600 + i] ^= 0x55;
                assert!(quic::parse_initial(&bytes).is_err(), "does not decrypt");
                bytes
            })
            .collect();
        let initials = Initials::default();
        let now = Instant::now();
        let before = quic::decryptions();
        assert!(matches!(step(&initials, &info, two, now), InitialStep::Held));
        for (i, bytes) in corrupt.iter().enumerate() {
            match step(&initials, &info, bytes, now) {
                InitialStep::Held => assert!(i + 2 < MAX_DATAGRAMS, "{i}"),
                InitialStep::Release(held) => assert_eq!((i + 2, held.len()), (MAX_DATAGRAMS, MAX_DATAGRAMS)),
                other => panic!("{i}: {other:?}"),
            }
        }
        assert_eq!(initials.held(), 0);
        assert_eq!(quic::decryptions() - before, MAX_DATAGRAMS as u64, "one decryption per datagram");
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
