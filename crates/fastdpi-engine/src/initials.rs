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
//! and all groups together at most [`MAX_HOLDS`] groups and
//! [`MAX_HELD_BYTES`] bytes, an equal part in each of the [`SHARDS`] of
//! the table. A datagram that would pass a group's limit releases the group
//! with it; a datagram larger than a group may be is decided alone.
//!
//! **A full table makes room.** Any local program can send Initials, and
//! one that replays a later piece of a hello from many ports used to keep
//! every slot taken: other hosts' split hellos were then decided one
//! datagram at a time, without their name. Now a shard that is full pushes
//! out its oldest groups for the new one ([`InitialStep::Evict`]); they go
//! out unchanged, as on a timeout. A group that grows past the shard's
//! bytes does the same to the others. And one *source* (a local address
//! sending to one remote address) holds at most [`SOURCE_HOLDS`] groups of
//! a shard, a quarter of it: past that its own oldest group gives way, so
//! a replay to one server cannot push out anybody else's.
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
use std::net::IpAddr;
use std::ops::Range;
use std::time::{Duration, Instant};

/// Most Initials in one group (a 16 KB hello fits in 14).
const MAX_DATAGRAMS: usize = 16;
/// Most bytes of original datagrams in one group: [`MAX_DATAGRAMS`]
/// Initials of a 1500-byte path with room for their IP headers. A 16 KB
/// hello needs about 22 KB of Initials.
const MAX_GROUP_BYTES: usize = MAX_DATAGRAMS * 1600;
/// Most groups held at once; a new one beyond that pushes out the oldest.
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
/// Most groups held per shard ([`MAX_HOLDS`] in all).
const SHARD_HOLDS: usize = MAX_HOLDS / SHARDS;
/// Most bytes held per shard ([`MAX_HELD_BYTES`] in all); one group of the
/// largest size fits.
const SHARD_HELD_BYTES: usize = MAX_HELD_BYTES / SHARDS;
const _: () = assert!(MAX_GROUP_BYTES <= SHARD_HELD_BYTES);
/// Most groups of one source (local address, remote address) per shard.
const SOURCE_HOLDS: usize = SHARD_HOLDS / 4;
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
    /// Held as with [`Self::Held`]; to make room, these older groups were
    /// pushed out of the table: send each unchanged, in order, as on a
    /// timeout.
    Evict(Vec<Vec<Held>>),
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
    /// Bytes of every group in `groups`.
    bytes: usize,
    decided: HashMap<Key, Decided>,
}

/// Who sends a group, for [`SOURCE_HOLDS`]: the local and the remote
/// address of its flow.
type Source = (IpAddr, IpAddr);

fn source(key: &Key) -> Source {
    (key.0.local.ip(), key.0.remote.ip())
}

impl Shard {
    /// Takes a group out of the shard.
    fn take(&mut self, key: &Key) -> Option<Group> {
        let group = self.groups.remove(key)?;
        self.bytes -= group.bytes;
        Some(group)
    }

    /// Takes out the oldest group other than `keep` (of `of` only, when
    /// given) and returns its datagrams.
    fn evict_oldest(&mut self, keep: &Key, of: Option<Source>) -> Option<Vec<Held>> {
        let oldest = self
            .groups
            .iter()
            .filter(|(k, _)| *k != keep && of.is_none_or(|s| source(k) == s))
            .min_by_key(|(_, g)| g.deadline)
            .map(|(k, _)| k.clone())?;
        self.take(&oldest).map(|g| g.datagrams)
    }

    /// Pushes out the oldest groups other than `keep` until the shard is
    /// within its limits again.
    fn make_room(&mut self, keep: &Key, evicted: &mut Vec<Vec<Held>>) {
        while self.groups.len() > SHARD_HOLDS || self.bytes > SHARD_HELD_BYTES {
            let Some(group) = self.evict_oldest(keep, None) else { break };
            evicted.push(group);
        }
    }
}

/// The group table, in shards by flow and DCID so that workers deciding on
/// other connections do not wait for each other. Each shard holds its part
/// of the caps on groups and bytes and makes room in itself, so no worker
/// ever locks two shards.
pub(crate) struct Initials {
    shards: Box<[Mutex<Shard>]>,
    /// Keyed at random for each table, so that nobody can aim the groups
    /// of many connection IDs at one shard.
    hasher: RandomState,
}

impl Default for Initials {
    fn default() -> Self {
        Self { shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(), hasher: RandomState::new() }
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
        &self.shards[self.shard_index(key)]
    }

    fn shard_index(&self, key: &Key) -> usize {
        (self.hasher.hash_one(key) % SHARDS as u64) as usize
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
            if group.bytes + size > MAX_GROUP_BYTES {
                let mut group = shard.take(key).expect("present above");
                group.datagrams.push(held());
                return Some(InitialStep::Release(group.datagrams));
            }
            let group = shard.groups.get_mut(key).expect("present above");
            group.datagrams.push(held());
            group.crypto.push(crypto);
            group.bytes += size;
            shard.bytes += size;
            let group = &shard.groups[key];
            let parsed = group.parse();
            let full = group.datagrams.len() >= MAX_DATAGRAMS;
            let complete =
                parsed.as_ref().is_some_and(|i| i.sni.is_some() || i.client_hello.as_ref().is_some_and(|h| h.complete));
            if let (true, Some(info)) = (complete, parsed) {
                let group = shard.take(key).expect("present above");
                return Some(InitialStep::Complete { datagrams: group.datagrams, info: Box::new(info) });
            }
            if full {
                let group = shard.take(key).expect("present above");
                return Some(InitialStep::Release(group.datagrams));
            }
            // Still held: past the shard's bytes, older groups give way.
            let mut evicted = Vec::new();
            shard.make_room(key, &mut evicted);
            return Some(held_step(evicted));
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
        if !incomplete || size > MAX_GROUP_BYTES {
            return Some(InitialStep::Alone);
        }
        let crypto = crypto.take()?;
        let mut evicted = Vec::new();
        // A source at its share makes room among its own groups first.
        let from = source(key);
        if shard.groups.keys().filter(|k| source(k) == from).count() >= SOURCE_HOLDS
            && let Some(group) = shard.evict_oldest(key, Some(from))
        {
            evicted.push(group);
        }
        let group = Group { datagrams: vec![held()], crypto: vec![crypto], bytes: size, deadline: now + HOLD_TIMEOUT };
        shard.groups.insert(key.clone(), group);
        shard.bytes += size;
        shard.make_room(key, &mut evicted);
        Some(held_step(evicted))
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
                if let Some(group) = shard.take(key) {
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
        self.shards.iter().map(|s| s.lock().groups.len()).sum()
    }

    /// Bytes currently held (tests).
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        let shards = self.shards.iter().map(|s| s.lock());
        shards
            .map(|s| {
                debug_assert_eq!(s.bytes, s.groups.values().map(|g| g.bytes).sum::<usize>());
                s.bytes
            })
            .sum()
    }
}

/// [`InitialStep::Held`], or [`InitialStep::Evict`] when groups were
/// pushed out to make room.
fn held_step(evicted: Vec<Vec<Held>>) -> InitialStep {
    if evicted.is_empty() { InitialStep::Held } else { InitialStep::Evict(evicted) }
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

    /// Flows from 10.0.0.2 port `port` to remote address number `remote`
    /// (in 198.18.0.0/15), port 443.
    fn flow_to(port: u16, remote: u16) -> FlowKey {
        let remote = format!("198.18.{}.{}:443", remote >> 8, remote & 0xff).parse().unwrap();
        FlowKey { protocol: 17, local: format!("10.0.0.2:{port}").parse().unwrap(), remote }
    }

    /// The first `n` of `flows` (each with an incomplete hello under
    /// connection ID byte 1) whose groups land in one shard.
    fn one_shard(initials: &Initials, n: usize, flows: impl Iterator<Item = FlowKey>) -> Vec<FlowKey> {
        let shard = |flow: &FlowKey| initials.shard_index(&(*flow, incomplete(1).dcid));
        let flows: Vec<FlowKey> = flows.collect();
        let target = shard(&flows[0]);
        let same: Vec<FlowKey> = flows.into_iter().filter(|f| shard(f) == target).take(n).collect();
        assert_eq!(same.len(), n, "not enough flows for one shard");
        same
    }

    fn step_on(initials: &Initials, flow: FlowKey, bytes: &[u8], now: Instant) -> InitialStep {
        let dgram = Datagram { bytes, payload: 0..bytes.len(), addr: fastdpi_windivert::Address::default() };
        initials.step(flow, &incomplete(1), dgram, now)
    }

    /// The datagrams of every group an [`InitialStep::Evict`] pushed out.
    fn evicted(step: InitialStep) -> Vec<Vec<Vec<u8>>> {
        match step {
            InitialStep::Evict(groups) => {
                groups.into_iter().map(|g| g.into_iter().map(|h| h.bytes).collect()).collect()
            }
            other => panic!("expected Evict, got {other:?}"),
        }
    }

    #[test]
    fn a_full_shard_pushes_out_its_oldest_group() {
        let initials = Initials::default();
        let start = Instant::now();
        let at = |i: usize| start + Duration::from_millis(i as u64);
        // Every group from another source, so only the table's limit counts.
        let flows = one_shard(&initials, SHARD_HOLDS + 2, (0..4096).map(|r| flow_to(50_000, r)));
        for (i, &flow) in flows[..SHARD_HOLDS].iter().enumerate() {
            assert!(matches!(step_on(&initials, flow, &datagram(i, 1200), at(i)), InitialStep::Held), "{i}");
        }
        // Full: the next group pushes out the oldest, unchanged.
        let step = step_on(&initials, flows[SHARD_HOLDS], &datagram(100, 1200), at(SHARD_HOLDS));
        assert_eq!(evicted(step), [[datagram(0, 1200)]]);
        let step = step_on(&initials, flows[SHARD_HOLDS + 1], &datagram(101, 1200), at(SHARD_HOLDS + 1));
        assert_eq!(evicted(step), [[datagram(1, 1200)]]);
        assert_eq!(initials.held(), SHARD_HOLDS);
        // A group pushed out is gone: its next Initial starts a new one.
        let again = step_on(&initials, flows[0], &datagram(102, 1200), at(SHARD_HOLDS + 2));
        assert_eq!(evicted(again), [[datagram(2, 1200)]]);
        assert_eq!(initials.flush(&mut |_| {}), SHARD_HOLDS);
    }

    #[test]
    fn one_source_holds_a_quarter_of_a_shard() {
        let initials = Initials::default();
        let start = Instant::now();
        let at = |i: usize| start + Duration::from_millis(i as u64);
        // Older groups of other sources, then one source's groups from many
        // ports to one server.
        let others = one_shard(&initials, 3, (1..4096).map(|r| flow_to(50_000, r)));
        let target = initials.shard_index(&(others[0], incomplete(1).dcid));
        let replays: Vec<FlowKey> = (20_000..u16::MAX)
            .map(|port| flow_to(port, 0))
            .filter(|f| initials.shard_index(&(*f, incomplete(1).dcid)) == target)
            .take(SOURCE_HOLDS + 2)
            .collect();
        for (i, &flow) in others.iter().enumerate() {
            assert!(matches!(step_on(&initials, flow, &datagram(i, 1200), at(i)), InitialStep::Held));
        }
        for (i, &flow) in replays[..SOURCE_HOLDS].iter().enumerate() {
            assert!(matches!(step_on(&initials, flow, &datagram(10 + i, 1200), at(10 + i)), InitialStep::Held));
        }
        // At its share, the source's own oldest group gives way, though the
        // shard has room and the other sources' groups are older.
        for (i, &flow) in replays[SOURCE_HOLDS..].iter().enumerate() {
            let step = step_on(&initials, flow, &datagram(20 + i, 1200), at(20 + i));
            assert_eq!(evicted(step), [[datagram(10 + i, 1200)]]);
        }
        assert_eq!(initials.held(), others.len() + SOURCE_HOLDS);
        // The other sources' groups are all still there.
        let mut released = Vec::new();
        initials.flush(&mut |held| released.extend(held.into_iter().map(|h| h.bytes)));
        for i in 0..others.len() {
            assert!(released.contains(&datagram(i, 1200)), "{i}");
        }
    }

    #[test]
    fn groups_share_a_byte_budget() {
        let initials = Initials::default();
        let start = Instant::now();
        let at = |i: usize| start + Duration::from_millis(i as u64);
        let len = 20_000;
        let fit = SHARD_HELD_BYTES / len;
        assert!(fit < SOURCE_HOLDS, "the byte budget, not the count, ends the shard");
        let flows = one_shard(&initials, fit + 1, (0..4096).map(|r| flow_to(50_000, r)));
        for (g, &flow) in flows[..fit].iter().enumerate() {
            assert!(matches!(step_on(&initials, flow, &datagram(g, len), at(g)), InitialStep::Held), "{g}");
        }
        // A new group beyond the budget pushes out the oldest.
        let next = step_on(&initials, flows[fit], &datagram(fit, len), at(fit));
        assert_eq!(evicted(next), [[datagram(0, len)]]);
        assert_eq!(initials.held_bytes(), fit * len);
        // A group that grows past it does the same to the others, oldest
        // first, each sent in order.
        let more = step_on(&initials, flows[1], &datagram(100, 3000), at(fit + 1));
        assert!(matches!(more, InitialStep::Held), "still within the budget");
        let more = step_on(&initials, flows[fit], &datagram(101, 3000), at(fit + 2));
        assert_eq!(evicted(more), [[datagram(1, len), datagram(100, 3000)]]);
        assert_eq!(initials.held_bytes(), (fit - 1) * len + 3000);
        let mut released = 0;
        assert_eq!(initials.flush(&mut |held| released += held.len()), fit - 1);
        assert_eq!((released, initials.held_bytes()), (fit, 0));
    }
}
