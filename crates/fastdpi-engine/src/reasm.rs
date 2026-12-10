//! Reassembly of first flights that span several TCP segments.
//!
//! A post-quantum ClientHello (Chrome, Edge, Firefox: 1.8–2 KB) does not fit
//! one segment, and the server_name can sit in the second one; an HTTP
//! request head can be cut the same way. The kernel diverts every outbound
//! segment to the TLS/HTTP ports, and [`Flights::step`] tells the engine what
//! to do with each:
//!
//! * a segment that starts a first flight (ClientHello or HTTP request)
//!   which is whole → [`Step::Whole`]: decided on its own;
//! * one that starts a first flight which is not → **held** (also a segment
//!   with no more than the first 5 bytes of a hello, which cannot show it
//!   is one yet, see [`kind_of`]); the flow's next segments are held
//!   behind it until the hello is complete (for HTTP: the Host header or
//!   the end of the head is in), [`HOLD_TIMEOUT`] passes or a cap is hit;
//! * **caps**: a flight holds at most [`MAX_FLIGHT`] bytes of stream,
//!   [`MAX_SEGMENTS`] segments and [`MAX_HELD_PER_FLIGHT`] bytes of
//!   original packets (a first segment larger than that is not held at
//!   all); past a cap its originals go out unchanged. A shard holds at most
//!   [`MAX_HOLDS`] flights and [`SHARD_HELD_BUDGET`] bytes of packets; a new
//!   flight beyond that is decided on its first segment alone, as without
//!   reassembly, and one that would grow past it is released unchanged;
//! * anything else → [`Step::Pass`] after one hash lookup (the fast path).
//!
//! A complete flight is decided on as a whole and planned on a combined
//! packet; [`fit`] then cuts the plan so that no real segment crosses an
//! original segment boundary and nothing is longer than the largest original
//! packet. On a pass, a timeout or an error the held originals go out
//! unchanged and in order. Segments that repeat held bytes are swallowed,
//! because the held copy goes out anyway: nothing is sent twice, nothing is
//! lost.
//!
//! **Per-flow cutoff.** Once a flight is done the flow is marked, and later
//! segments are passed without being parsed, even if they happen to look
//! like a ClientHello (a TLS 1.2 Finished record does, one time in 256).
//! Only a retransmission of the first segment, a second ClientHello right
//! after the first (the answer to a TLS 1.3 HelloRetryRequest, possibly
//! behind a 6-byte ChangeCipherSpec record, and with the header of a TLS 1.3
//! hello: a TLS 1.2 client resuming a session sends its encrypted Finished
//! there, see [`fastdpi_proto::tls::second_client_hello_start`]), a new
//! HTTP request on a keep-alive connection, or a hello far away in sequence
//! space (the port was reused) start a new flight.
//!
//! **Records in front.** A ClientHello can follow whole ChangeCipherSpec
//! records in the same segment (that answer to a HelloRetryRequest, sent in
//! one piece). The segment starts a flight all the same; the flight's bytes
//! include the records ([`lead`] says how many), and the engine sends them
//! first, unchanged, and decides and plans on the hello alone.
//!
//! **Position.** Every flow the table knows counts the client's data
//! segments and remembers where its first flight started, so each flight
//! comes with its [`FlowPosition`] for a strategy's `cutoff`.
//!
//! **Retransmissions.** The bytes of a finished flight are kept for a while.
//! When the client retransmits the first segment alone (the usual RTO
//! retransmission) the flight is completed from memory, so the policy sees
//! the retransmission of the same hello and the desync is applied to the
//! whole hello again, as on the first attempt.

use crate::pipeline::Held;
use fastdpi_desync::FlowPosition;
use fastdpi_packet::{FlowKey, Packet};
use fastdpi_windivert::Address;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant};

/// How long the first segment of an incomplete flight is held. The rest of
/// a hello is written by the same `send` and follows within microseconds;
/// the timeout only bounds the damage when it does not (Nagle's algorithm
/// on a socket without `TCP_NODELAY` waits for the first segment's ACK).
pub(crate) const HOLD_TIMEOUT: Duration = Duration::from_millis(150);
/// Largest flight held: one full TLS record (5 + 16384 bytes) and a margin.
/// Longer ones are released unchanged.
pub(crate) const MAX_FLIGHT: usize = 16 * 1024 + 1024;
/// Most segments held for one flight.
const MAX_SEGMENTS: usize = 32;
/// Most bytes of original packets held for one flight: a whole flight and
/// the IP and TCP headers of its segments. Segments that overlap what is
/// held (retransmissions with more data) count in full, so this bounds a
/// flight's memory where [`MAX_FLIGHT`] alone does not; and a first
/// segment longer than this (a 64 KB send before segmentation offload) is
/// not held at all.
pub(crate) const MAX_HELD_PER_FLIGHT: usize = MAX_FLIGHT + 4096;
/// Shards of the flow table (by flow hash), to keep worker contention low.
const SHARDS: usize = 16;
/// Most flights held at once per shard; a new one beyond that is decided on
/// its first segment alone, as without reassembly.
const MAX_HOLDS: usize = 256;
/// Most bytes of original packets held at once per shard (16 MiB in all):
/// room for hundreds of post-quantum hellos (about 2 KB each), while a
/// flood of large incomplete flights cannot take more.
pub(crate) const SHARD_HELD_BUDGET: usize = 1024 * 1024;
/// Most finished flows remembered per shard (the cutoff marks).
const MAX_DONE: usize = 4096;
/// Bytes of finished flights kept per shard for retransmissions.
const MEMORY_BUDGET: usize = 256 * 1024;
/// A finished flow is forgotten after this long without a packet.
const DONE_IDLE: Duration = Duration::from_secs(120);
/// The bytes of a finished flight are dropped after this long. RTO
/// retransmissions of a first flight happen within seconds.
const MEMORY_TTL: Duration = Duration::from_secs(30);
/// A hello this far past a finished flight belongs to a new connection on
/// the same ports, not to the old one.
const NEAR: usize = 1 << 20;
/// The ChangeCipherSpec record a TLS 1.3 client in middlebox compatibility
/// mode sends before its second ClientHello.
const CHANGE_CIPHER_SPEC_LEN: usize = fastdpi_proto::tls::CHANGE_CIPHER_SPEC_RECORD_LEN;

/// What starts a first flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Tls,
    Http,
}

/// One diverted segment, as handed to [`Flights::step`].
#[derive(Clone, Copy)]
pub(crate) struct Segment<'a> {
    pub seq: u32,
    /// The TCP payload.
    pub payload: &'a [u8],
    /// The whole packet as diverted.
    pub bytes: &'a [u8],
    pub addr: Address,
}

impl Segment<'_> {
    fn held(&self) -> Held {
        Held { bytes: self.bytes.to_vec(), addr: self.addr }
    }
}

/// A complete first flight, ready to be decided on.
#[derive(Debug)]
pub(crate) struct Flight {
    pub kind: Kind,
    /// Sequence number of the flight's first byte.
    pub start_seq: u32,
    /// The flight's bytes.
    pub stream: Vec<u8>,
    /// Stream offsets where original segments end, ascending; the last one
    /// is `stream.len()`.
    pub bounds: Vec<usize>,
    /// Length of the largest original IP packet.
    pub max_len: usize,
    /// The originals, in order, as they were diverted. For a retransmission
    /// completed from memory, only the retransmitted segment.
    pub originals: Vec<Held>,
    /// Completed from memory for a retransmitted first segment.
    pub retransmission: bool,
    /// Where the flight starts in its connection.
    pub position: FlowPosition,
}

/// What [`Flights::step`] made of a segment.
#[derive(Debug)]
pub(crate) enum Step {
    /// Not part of a first flight (or past the cutoff): send it unchanged.
    Pass,
    /// Starts a first flight that is whole in this segment, at this
    /// position in its connection.
    Whole(FlowPosition),
    /// Held until the flight completes; nothing to send now.
    Held,
    /// Repeats bytes that are held; the held copy goes out with the flight.
    Duplicate,
    /// The flight is complete.
    Complete(Flight),
    /// The flight cannot complete (a gap, a cap, a malformed hello): send
    /// these originals, in order and unchanged. The segment that triggered
    /// it is the last one.
    Release(Vec<Held>),
}

/// How far a flight's bytes get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    Complete,
    Incomplete,
    Invalid,
}

/// The kind of first flight `payload` starts, by its bytes alone: a
/// ClientHello (possibly behind ChangeCipherSpec records, see [`lead`]) or
/// an HTTP request. A segment too short to show a whole hello header (at
/// most 5 bytes of a handshake record, possibly behind the records) counts
/// as the start of a hello: a client sending its hello in tiny segments
/// would otherwise get it past the desync. It is held like any incomplete
/// flight, and released unchanged as soon as more bytes show it is not one.
pub(crate) fn kind_of(payload: &[u8]) -> Option<Kind> {
    if fastdpi_proto::tls::client_hello_start(payload).is_some() {
        Some(Kind::Tls)
    } else if fastdpi_proto::http::is_http_request(payload) {
        Some(Kind::Http)
    } else {
        None
    }
}

/// Bytes of `stream` ahead of the message that starts its first flight:
/// the whole ChangeCipherSpec records in front of a ClientHello (a TLS 1.3
/// client answering a HelloRetryRequest sends one with its second hello),
/// 0 for anything else. They belong to the flight, so they are held and
/// sent with it, but the hello is decided and planned on alone.
pub(crate) fn lead(kind: Kind, stream: &[u8]) -> usize {
    match kind {
        Kind::Tls => fastdpi_proto::tls::client_hello_start(stream).unwrap_or(0),
        Kind::Http => 0,
    }
}

/// A first flight carried by `packet`, with `lead` bytes of records in
/// front of its hello, taken apart: the records, unchanged, in a segment of
/// their own, and the hello in another that starts `lead` bytes later in
/// sequence space. Both have valid checksums; PSH and FIN stay with the
/// hello, which ends the payload. None when there is nothing in front or
/// nothing behind.
pub(crate) fn split_lead(packet: &Packet, lead: usize) -> Option<(Packet, Packet)> {
    let len = packet.payload().len();
    if lead == 0 || lead >= len {
        return None;
    }
    Some((packet.tcp_segment(0, lead).ok()?, packet.tcp_segment(lead, len).ok()?))
}

fn progress(kind: Kind, stream: &[u8]) -> Progress {
    let message = stream.get(lead(kind, stream)..).unwrap_or_default();
    match kind {
        Kind::Tls => match fastdpi_proto::tls::parse_client_hello(message) {
            Ok(hello) if hello.complete => Progress::Complete,
            Ok(_) | Err(fastdpi_proto::ProtoError::Truncated) => Progress::Incomplete,
            Err(_) => Progress::Invalid,
        },
        // The Host value (complete once its line is) is all the policy and
        // the planner use; the end of the head settles a request without one.
        Kind::Http => match fastdpi_proto::http::parse_request(message) {
            Ok(request) if request.host.is_some() || request.headers_end.is_some() => Progress::Complete,
            Ok(_) if names_http_version(message) => Progress::Incomplete,
            Ok(_) | Err(_) => Progress::Invalid,
        },
    }
}

/// Whether the request line, once it is complete, ends in an HTTP version:
/// a chunk of an upload that happens to start with "GET " is not a request
/// and must not be held.
fn names_http_version(stream: &[u8]) -> bool {
    let Some(lf) = stream.iter().position(|&b| b == b'\n') else { return true };
    let line = &stream[..lf];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.rsplit(|&b| b == b' ').next().is_some_and(|version| version.starts_with(b"HTTP/"))
}

/// The client's progress on a connection, for [`FlowPosition`].
#[derive(Debug, Clone, Copy)]
struct Count {
    /// Sequence number of the first data byte seen on the connection.
    origin: u32,
    /// Data segments seen on the connection.
    packets: u32,
}

impl Count {
    fn position(&self, seq: u32, packet: u32) -> FlowPosition {
        FlowPosition { data_packet: packet, rel_seq: seq.wrapping_sub(self.origin).wrapping_add(1) }
    }

    fn bump(&mut self) {
        self.packets = self.packets.saturating_add(1);
    }
}

/// A flight being collected.
struct Hold {
    kind: Kind,
    start_seq: u32,
    count: Count,
    /// Number of the flight's first segment among the connection's.
    first_packet: u32,
    stream: Vec<u8>,
    bounds: Vec<usize>,
    segments: Vec<Held>,
    /// Bytes of `segments`.
    held_bytes: usize,
    max_len: usize,
    deadline: Instant,
}

impl Hold {
    fn release(self) -> Vec<Held> {
        self.segments
    }
}

/// A finished flow: the cutoff mark, and the flight's bytes for a while.
struct Done {
    kind: Kind,
    start_seq: u32,
    len: usize,
    count: Count,
    last_seen: Instant,
    memory: Option<Memory>,
}

struct Memory {
    stream: Vec<u8>,
    bounds: Vec<usize>,
    max_len: usize,
    at: Instant,
}

#[derive(Default)]
struct Shard {
    holds: HashMap<FlowKey, Hold>,
    /// Bytes of original packets in `holds`.
    held_bytes: usize,
    done: HashMap<FlowKey, Done>,
    /// Bytes in `done[..].memory`.
    memory_bytes: usize,
}

/// The flow table. `Send + Sync`; every method takes one shard lock.
pub(crate) struct Flights {
    shards: Box<[Mutex<Shard>]>,
    /// Keyed at random for each table, so that nobody can aim many flows
    /// at one shard (and its budget).
    hasher: RandomState,
}

impl Default for Flights {
    fn default() -> Self {
        Self { shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(), hasher: RandomState::new() }
    }
}

impl Flights {
    fn shard(&self, key: &FlowKey) -> &Mutex<Shard> {
        &self.shards[(self.hasher.hash_one(key) % SHARDS as u64) as usize]
    }

    /// Classifies one outbound segment with payload of flow `key`. `start`
    /// says whether the payload looks like the start of a first flight the
    /// profile cares about (a ClientHello to a TLS port, a request to an
    /// HTTP port).
    pub(crate) fn step(&self, key: FlowKey, seg: Segment<'_>, start: Option<Kind>, now: Instant) -> Step {
        let mut shard = self.shard(&key).lock();
        if shard.holds.contains_key(&key) {
            return shard.extend(key, seg, now);
        }
        let Some(kind) = start else {
            if let Some(done) = shard.done.get_mut(&key) {
                done.last_seen = now;
                done.count.bump();
            }
            return Step::Pass;
        };
        // What the connection saw before this segment (`start` counts it): a
        // new connection starts from scratch.
        let mut count = Count { origin: seg.seq, packets: 0 };
        if let Some(done) = shard.done.get_mut(&key) {
            done.last_seen = now;
            let before = done.count;
            done.count.bump();
            let off = seg.seq.wrapping_sub(done.start_seq) as usize;
            if off == 0 {
                if let Some(flight) = done.complete_from_memory(kind, seg) {
                    return Step::Complete(flight);
                }
                // The first segment again, with nothing to complete it from.
                count = before;
            } else {
                // `off` wrapped around: the segment lies before the flight.
                let behind = off > u32::MAX as usize / 2;
                let next = match (done.kind, kind) {
                    (Kind::Http, Kind::Http) => off >= done.len,
                    // Only a TLS 1.3 client's answer to a HelloRetryRequest:
                    // a TLS 1.2 client's encrypted Finished can look like a
                    // hello there, but has no hello's header.
                    (Kind::Tls, Kind::Tls) => {
                        (off == done.len || off == done.len + CHANGE_CIPHER_SPEC_LEN)
                            && fastdpi_proto::tls::second_client_hello_start(seg.payload).is_some()
                    }
                    _ => false,
                };
                if !behind && !next && off <= done.len + NEAR {
                    return Step::Pass;
                }
                if next {
                    // The next flight of the same connection.
                    count = before;
                }
            }
            shard.forget(&key);
        }
        shard.start(key, kind, seg, count, now)
    }

    /// The earliest deadline of a held flight.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.shards.iter().filter_map(|s| s.lock().holds.values().map(|h| h.deadline).min()).min()
    }

    /// Releases every flight held past its deadline: `emit` gets the
    /// originals of each, in order, while the flow's shard is locked, so a
    /// later segment of the flow cannot overtake them. Returns how many.
    pub(crate) fn expire(&self, now: Instant, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |h| h.deadline <= now)
    }

    /// Releases every held flight (shutdown, see [`Flights::expire`]).
    pub(crate) fn flush(&self, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.release_where(emit, |_| true)
    }

    fn release_where(&self, emit: &mut dyn FnMut(Vec<Held>), due: impl Fn(&Hold) -> bool) -> usize {
        let mut released = 0;
        for shard in self.shards.iter() {
            let mut shard = shard.lock();
            let keys: Vec<FlowKey> = shard.holds.iter().filter(|(_, h)| due(h)).map(|(k, _)| *k).collect();
            for key in keys {
                if let Some(hold) = shard.take_hold(&key) {
                    let (len, count) = (hold.stream.len(), hold.count);
                    shard.mark_done(key, hold.kind, hold.start_seq, len, count, None, hold.deadline);
                    released += 1;
                    emit(hold.release());
                }
            }
        }
        released
    }

    /// Drops finished flows and remembered bytes that are no longer useful.
    pub(crate) fn expire_done(&self, now: Instant) {
        for shard in self.shards.iter() {
            let mut shard = shard.lock();
            let mut freed = 0;
            shard.done.retain(|_, done| {
                let keep = now.saturating_duration_since(done.last_seen) < DONE_IDLE;
                if let Some(memory) = &done.memory
                    && (!keep || now.saturating_duration_since(memory.at) >= MEMORY_TTL)
                {
                    freed += memory.stream.len();
                    done.memory = None;
                }
                keep
            });
            shard.memory_bytes -= freed;
        }
    }

    /// Flights currently held (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.shards.iter().map(|s| s.lock().holds.len()).sum()
    }

    /// Bytes of original packets currently held (tests).
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                let shard = s.lock();
                debug_assert_eq!(shard.held_bytes, shard.holds.values().map(|h| h.held_bytes).sum::<usize>());
                shard.held_bytes
            })
            .sum()
    }
}

impl Done {
    /// A retransmitted first segment, completed with the remembered rest of
    /// the flight. None when there is nothing (matching) to complete it with.
    fn complete_from_memory(&self, kind: Kind, seg: Segment<'_>) -> Option<Flight> {
        let memory = self.memory.as_ref()?;
        if kind != self.kind || seg.payload.len() >= memory.stream.len() || !memory.stream.starts_with(seg.payload) {
            return None;
        }
        let mut bounds = vec![seg.payload.len()];
        bounds.extend(memory.bounds.iter().copied().filter(|&b| b > seg.payload.len()));
        Some(Flight {
            kind: self.kind,
            start_seq: self.start_seq,
            stream: memory.stream.clone(),
            bounds,
            max_len: memory.max_len.max(seg.bytes.len()),
            originals: vec![seg.held()],
            retransmission: true,
            position: self.count.position(seg.seq, self.count.packets),
        })
    }
}

impl Shard {
    /// A segment that starts a first flight on a flow with nothing held;
    /// `count` is what the flow saw before it.
    fn start(&mut self, key: FlowKey, kind: Kind, seg: Segment<'_>, mut count: Count, now: Instant) -> Step {
        count.bump();
        let position = count.position(seg.seq, count.packets);
        match progress(kind, seg.payload) {
            Progress::Complete => {
                self.mark_done(key, kind, seg.seq, seg.payload.len(), count, None, now);
                Step::Whole(position)
            }
            // Not what it looked like; nothing to hold or decide.
            Progress::Invalid => Step::Pass,
            // Larger than any flight held: it cannot complete within the
            // caps, so it goes out unchanged at once instead of after the
            // next segment.
            Progress::Incomplete if seg.bytes.len() > MAX_HELD_PER_FLIGHT || seg.payload.len() > MAX_FLIGHT => {
                self.mark_done(key, kind, seg.seq, seg.payload.len(), count, None, now);
                Step::Pass
            }
            Progress::Incomplete
                if self.holds.len() >= MAX_HOLDS || self.held_bytes + seg.bytes.len() > SHARD_HELD_BUDGET =>
            {
                self.mark_done(key, kind, seg.seq, seg.payload.len(), count, None, now);
                Step::Whole(position)
            }
            Progress::Incomplete => {
                let hold = Hold {
                    kind,
                    start_seq: seg.seq,
                    count,
                    first_packet: count.packets,
                    stream: seg.payload.to_vec(),
                    bounds: vec![seg.payload.len()],
                    segments: vec![seg.held()],
                    held_bytes: seg.bytes.len(),
                    max_len: seg.bytes.len(),
                    deadline: now + HOLD_TIMEOUT,
                };
                self.held_bytes += hold.held_bytes;
                self.holds.insert(key, hold);
                Step::Held
            }
        }
    }

    /// A segment of a flow whose flight is being held.
    fn extend(&mut self, key: FlowKey, seg: Segment<'_>, now: Instant) -> Step {
        let Some(hold) = self.holds.get_mut(&key) else { return Step::Pass };
        hold.count.bump();
        // Offsets relative to the flight start, in sequence space: a segment
        // before the start has a negative offset.
        let start = i64::from(seg.seq.wrapping_sub(hold.start_seq) as i32);
        let end = start + seg.payload.len() as i64;
        let held = hold.stream.len() as i64;
        if start >= 0 && end <= held {
            return Step::Duplicate;
        }
        if end <= 0 {
            // Bytes from before the flight (an earlier request on this
            // connection being retransmitted) precede everything held. A
            // segment that also carries held bytes must not go out ahead of
            // them: it straddles the start, below.
            return Step::Pass;
        }
        if start > held || start < 0 {
            // A gap (or data straddling the flight start): the bytes in
            // between never came through here, so the flight cannot be put
            // together. Send everything as it came.
            return self.give_up(key, seg, now);
        }
        let new = &seg.payload[(held - start) as usize..];
        if hold.stream.len() + new.len() > MAX_FLIGHT
            || hold.segments.len() >= MAX_SEGMENTS
            || hold.held_bytes + seg.bytes.len() > MAX_HELD_PER_FLIGHT
            || self.held_bytes + seg.bytes.len() > SHARD_HELD_BUDGET
        {
            return self.give_up(key, seg, now);
        }
        hold.stream.extend_from_slice(new);
        hold.bounds.push(hold.stream.len());
        hold.segments.push(seg.held());
        hold.held_bytes += seg.bytes.len();
        hold.max_len = hold.max_len.max(seg.bytes.len());
        self.held_bytes += seg.bytes.len();
        match progress(hold.kind, &hold.stream) {
            Progress::Incomplete => Step::Held,
            Progress::Invalid => {
                let hold = self.take_hold(&key).expect("held above");
                self.mark_done(key, hold.kind, hold.start_seq, hold.stream.len(), hold.count, None, now);
                Step::Release(hold.release())
            }
            Progress::Complete => {
                let hold = self.take_hold(&key).expect("held above");
                let memory =
                    Memory { stream: hold.stream.clone(), bounds: hold.bounds.clone(), max_len: hold.max_len, at: now };
                let len = hold.stream.len();
                self.mark_done(key, hold.kind, hold.start_seq, len, hold.count, Some(memory), now);
                Step::Complete(Flight {
                    kind: hold.kind,
                    position: hold.count.position(hold.start_seq, hold.first_packet),
                    start_seq: hold.start_seq,
                    stream: hold.stream,
                    bounds: hold.bounds,
                    max_len: hold.max_len,
                    originals: hold.segments,
                    retransmission: false,
                })
            }
        }
    }

    /// Removes the flight held for `key`, keeping the byte count.
    fn take_hold(&mut self, key: &FlowKey) -> Option<Hold> {
        let hold = self.holds.remove(key)?;
        self.held_bytes -= hold.held_bytes;
        Some(hold)
    }

    fn give_up(&mut self, key: FlowKey, seg: Segment<'_>, now: Instant) -> Step {
        let Some(hold) = self.take_hold(&key) else { return Step::Pass };
        self.mark_done(key, hold.kind, hold.start_seq, hold.stream.len(), hold.count, None, now);
        let mut originals = hold.release();
        originals.push(seg.held());
        Step::Release(originals)
    }

    fn forget(&mut self, key: &FlowKey) {
        if let Some(memory) = self.done.remove(key).and_then(|d| d.memory) {
            self.memory_bytes -= memory.stream.len();
        }
    }

    /// Marks `key` finished (the cutoff), keeping `memory` within budget.
    #[allow(clippy::too_many_arguments)]
    fn mark_done(
        &mut self,
        key: FlowKey,
        kind: Kind,
        start_seq: u32,
        len: usize,
        count: Count,
        memory: Option<Memory>,
        now: Instant,
    ) {
        self.forget(&key);
        if self.done.len() >= MAX_DONE {
            self.evict_done(now);
        }
        if let Some(memory) = &memory {
            self.memory_bytes += memory.stream.len();
        }
        self.done.insert(key, Done { kind, start_seq, len, count, last_seen: now, memory });
        while self.memory_bytes > MEMORY_BUDGET {
            // Oldest remembered flight first.
            let oldest = self
                .done
                .iter()
                .filter_map(|(k, d)| d.memory.as_ref().map(|m| (m.at, *k)))
                .min_by_key(|(at, _)| *at)
                .map(|(_, k)| k);
            let Some(memory) = oldest.and_then(|k| self.done.get_mut(&k)).and_then(|d| d.memory.take()) else {
                break;
            };
            self.memory_bytes -= memory.stream.len();
        }
    }

    /// Makes room in a full `done` table: idle entries first, then the
    /// eighth that was seen least recently.
    fn evict_done(&mut self, now: Instant) {
        let mut freed = 0;
        self.done.retain(|_, d| {
            let keep = now.saturating_duration_since(d.last_seen) < DONE_IDLE;
            if !keep {
                freed += d.memory.as_ref().map_or(0, |m| m.stream.len());
            }
            keep
        });
        self.memory_bytes -= freed;
        if self.done.len() < MAX_DONE {
            return;
        }
        let mut seen: Vec<(Instant, FlowKey)> = self.done.iter().map(|(k, d)| (d.last_seen, *k)).collect();
        seen.sort_unstable_by_key(|(at, _)| *at);
        for (_, key) in seen.into_iter().take(MAX_DONE / 8) {
            self.forget(&key);
        }
    }
}

/// Cuts a plan made on `combined` (all of a flight's bytes in one packet)
/// back to sizes the network took from the client:
///
/// * a packet carrying flight bytes (real data, a `seqovl` segment that
///   starts early with its decoy, and fakes that reuse the real sequence
///   numbers) is cut at every original segment boundary it spans, so a
///   real segment never carries more than the original did;
/// * anything still longer than the largest original packet (`max_len`) is
///   cut into pieces that fit (fakes with a different `seq`, or with a TCP
///   option added);
/// * the IP fragment pair of `ipfrag` is rebuilt the same way when either
///   fragment is too long or the real data crosses a boundary, and the
///   piece that contains the cut is fragmented again there.
///
/// Fooling survives the cut: TTL, flags and options are copied, sequence
/// numbers advance with the offset, and a deliberately broken checksum is
/// broken again on every piece.
pub(crate) fn fit(packets: Vec<Packet>, combined: &Packet, bounds: &[usize], max_len: usize) -> Vec<Packet> {
    let Some(start) = combined.tcp().map(|t| t.seq) else { return packets };
    let stream_len = combined.payload().len();
    let mut out = Vec::with_capacity(packets.len() + bounds.len());
    let mut packets = packets.into_iter().peekable();
    while let Some(packet) = packets.next() {
        if packet.info().is_fragment
            && packet.tcp().is_some()
            && let Some(second) = packets.next_if(|p| p.info().is_fragment && p.tcp().is_none())
        {
            out.extend(fit_fragments(packet, second, combined, start, bounds, max_len));
            continue;
        }
        out.extend(cut(packet, start, stream_len, bounds, max_len));
    }
    out
}

/// Packets up to this long are never cut by [`fit_single`]: every IPv6 link
/// carries them (RFC 8200), and IPv4 paths narrower than that are rare.
pub(crate) const MIN_PATH_MTU: usize = 1280;

/// [`fit`] for a first flight that came in one packet, `original`. A plan
/// can be larger than what it was made from (a TCP option on `md5sig`
/// fakes, a longer name in a fake hello, the `seqovl` prefix), and past
/// the path MTU it would be dropped on the way. Nothing goes out longer
/// than the original, or than [`MIN_PATH_MTU`] if that is more: the plan
/// for a small hello, which no path is too narrow for, keeps its shape.
///
/// A SYN carrying data (TCP Fast Open) is never planned (the engine and
/// the planner pass it); should a plan for one turn up, it is left alone,
/// since cutting it would make every piece a SYN.
pub(crate) fn fit_single(packets: Vec<Packet>, original: &Packet) -> Vec<Packet> {
    match original.tcp() {
        Some(tcp) if !tcp.flags.syn() => {
            fit(packets, original, &[original.payload().len()], original.len().max(MIN_PATH_MTU))
        }
        _ => packets,
    }
}

/// Pieces of one unfragmented TCP packet (see [`fit`]).
fn cut(packet: Packet, start: u32, stream_len: usize, bounds: &[usize], max_len: usize) -> Vec<Packet> {
    let Some(tcp) = packet.tcp().copied() else { return vec![packet] };
    let len = packet.payload().len();
    if packet.info().is_fragment || len == 0 {
        return vec![packet];
    }
    // Where the packet starts in the flight: negative for a `seqovl`
    // segment, whose decoy comes before the flight's first byte.
    let off = i64::from(tcp.seq.wrapping_sub(start) as i32);
    let end = off + len as i64;
    let mut at: Vec<usize> = Vec::new();
    if end <= stream_len as i64 {
        at.extend(bounds.iter().map(|&b| b as i64).filter(|&b| b > off && b < end).map(|b| (b - off) as usize));
    }
    let room = max_len.saturating_sub(packet.len() - len);
    if room > 0 {
        let mut sized = Vec::with_capacity(at.len());
        let mut from = 0;
        for edge in at.iter().copied().chain([len]) {
            let mut next = from + room;
            while next < edge {
                sized.push(next);
                next += room;
            }
            if edge < len {
                sized.push(edge);
            }
            from = edge;
        }
        at = sized;
    }
    if at.is_empty() {
        return vec![packet];
    }
    let broken = !packet.verify_checksums();
    let mut edges = Vec::with_capacity(at.len() + 2);
    edges.push(0);
    edges.extend(at);
    edges.push(len);
    let pieces: Result<Vec<Packet>, _> = edges.windows(2).map(|w| packet.tcp_segment(w[0], w[1])).collect();
    match pieces {
        Ok(mut pieces) => {
            if broken {
                pieces.iter_mut().for_each(Packet::corrupt_transport_checksum);
            }
            pieces
        }
        // Cannot happen for in-range edges of an unfragmented TCP packet.
        Err(_) => vec![packet],
    }
}

/// The `ipfrag` pair `first` + `second` (see [`fit`]).
fn fit_fragments(
    first: Packet,
    second: Packet,
    combined: &Packet,
    start: u32,
    bounds: &[usize],
    max_len: usize,
) -> Vec<Packet> {
    let Some(tcp) = first.tcp().copied() else { return vec![first, second] };
    let at = first.payload().len();
    let total = at + second.payload().len();
    // Where a packet starts in the flight: negative for a `seqovl` segment,
    // whose decoy comes before the flight's first byte.
    let offset = |p: &Packet| p.tcp().map_or(0, |t| i64::from(t.seq.wrapping_sub(start) as i32));
    let off = offset(&first);
    let end = off + total as i64;
    let crosses = bounds.iter().any(|&b| (b as i64) > off && (b as i64) < end);
    if first.len() <= max_len && second.len() <= max_len && !crosses {
        return vec![first, second];
    }
    // The fragments carry a real segment, possibly with an HTTP transform
    // applied or a `seqovl` decoy in front: rebuild it from their bytes,
    // with the headers of the flight's segment and the pair's sequence
    // number.
    let (Ok(from), Ok(to)) = (usize::try_from(off.max(0)), usize::try_from(end)) else { return vec![first, second] };
    let bytes = [first.payload(), second.payload()].concat();
    let Ok(mut whole) = combined.tcp_segment(from, to).and_then(|real| real.try_with_payload(&bytes)) else {
        return vec![first, second];
    };
    whole.set_tcp_seq(tcp.seq);

    let stream_len = combined.payload().len();
    let mut pieces = cut(whole, start, stream_len, bounds, max_len);
    let split = off + at as i64;
    if let Some(i) = pieces.iter().position(|p| {
        let from = offset(p);
        from < split && split < from + p.payload().len() as i64
    }) {
        let piece = &pieces[i];
        let from = offset(piece);
        let header = piece.info().payload_offset - piece.info().transport_offset;
        // As in the planner: fragments split at multiples of 8 bytes, and a
        // split near the piece's start must not cut its TCP header (found by
        // fuzzing), so the first fragment always ends after it.
        let first_cut = (header + 7) & !7;
        if let Ok([a, b]) = piece.ip_fragment((header + (split - from) as usize).max(first_cut))
            && a.len() <= max_len
            && b.len() <= max_len
        {
            pieces.splice(i..=i, [a, b]);
        }
    }
    pieces
}
