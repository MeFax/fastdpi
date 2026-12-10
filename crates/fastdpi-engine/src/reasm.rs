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
//!   the end of the head is in), [`HOLD_TIMEOUT`] passes or a cap is hit
//!   (but for a segment whose bytes went out before, see
//!   **Retransmissions**);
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
//! original segment boundary or is longer than the largest original packet,
//! no fake is longer than that or [`MIN_PATH_MTU`], and the plan keeps
//! within its packet cap. On a pass, a timeout or an error the held
//! originals go out unchanged and in order. Segments that repeat held bytes
//! are swallowed, because the held copy goes out anyway: nothing is sent
//! twice, nothing is lost.
//!
//! **Per-flow cutoff.** Once a flight is done the flow is marked, and later
//! segments are passed without being parsed, even if they happen to look
//! like a ClientHello (a TLS 1.2 Finished record does, one time in 256) or
//! a request (an upload of one). Only a retransmission of the first
//! segment, a second ClientHello right after the first (the answer to a TLS
//! 1.3 HelloRetryRequest, possibly behind a 6-byte ChangeCipherSpec record,
//! and with the whole header of a TLS 1.3 hello: a TLS 1.2 client resuming
//! a session sends its encrypted Finished there, see
//! [`fastdpi_proto::tls::second_client_hello_start`]; once per connection,
//! so that a connection cannot be held again after every timeout), a new
//! HTTP request on a keep-alive connection exactly where the one before
//! ends, or a hello before the connection's first flight or far past what
//! it sent (the port was reused) start a new flight.
//!
//! **Requests.** Of an HTTP connection, the bytes from a flight on are read
//! as the client sends them ([`RequestFraming`]): where each request head
//! ends and how long its body is (`Content-Length`). A request body that
//! happens to start like a request is no flight. Where that cannot be told
//! (a chunked body, `Upgrade`, `CONNECT`, bytes missing because a packet
//! was not seen), no later request on the connection starts a flight.
//!
//! **Records in front.** A ClientHello can follow whole ChangeCipherSpec
//! records in the same segment (that answer to a HelloRetryRequest, sent in
//! one piece). The segment starts a flight all the same; the flight's bytes
//! include the records ([`lead`] says how many), and the engine sends them
//! first, unchanged, and decides and plans on the hello alone.
//!
//! **Position.** Every flow the table knows counts the client's data
//! segments and remembers where its first flight started, so each flight
//! comes with its [`FlowPosition`] for a strategy's `cutoff` (and
//! `seqovl`). A connection can carry more than the 4 GiB its sequence
//! numbers count: where a segment lies is told by its signed distance from
//! the furthest byte the connection sent, so bytes past 4 GiB are new ones
//! and not taken for bytes that went out before.
//!
//! **Retransmissions.** The bytes of a finished flight are kept for a while.
//! When the client retransmits the first segment alone (the usual RTO
//! retransmission) the flight is completed from memory, so the policy sees
//! the retransmission of the same hello and the desync is applied to the
//! whole hello again, as on the first attempt. When nothing completes it
//! (the bytes were pushed out of memory, the flight was released on its
//! timeout, or it came whole and is sent again in pieces), the segment is
//! decided on alone at once ([`Step::Whole`]), like a flight the table has
//! no room for: the rest of the flight went out before it, or follows only
//! once the server acknowledges it, so held it would only wait for the
//! timeout and go out unchanged.
//!
//! **Edited bytes.** A strategy's HTTP host edits change bytes of a flight,
//! and the server may already hold some of them when the client sends them
//! again: every later copy must carry the same bytes, or the server's
//! stream mixes both (`Host:exammple.com`). What an edit changed is kept
//! per connection as a [`Patch`] ([`Flights::sent`]) and written into every
//! segment that carries those bytes again: passed ones come back as
//! [`Step::Rewrite`], released and held ones are rewritten in place. A
//! flight that repeats bytes which went out before (a retransmission) is
//! planned on the bytes as they went out, without edits ([`Flight::keep`],
//! [`Step::Whole`]`::again`). Patches live as long as their connection is
//! remembered ([`DONE_IDLE`] after its last packet) and it has not sent
//! [`PATCH_REACH`] past them, within [`PATCH_BUDGET`] per shard and
//! [`MAX_PATCHES`] per connection.
//!
//! **Reused ports.** A new connection on the same ports owes nothing to
//! the old one: not its flight's place, not its patches. One whose first
//! bytes are far from the old one's tells by its sequence numbers alone
//! (above), but a clock-driven ISN on a port reused soon lands near them.
//! The engine sees every SYN-ACK of the ports it reassembles for
//! ([`Flights::synack`]): one acknowledging another first byte than the
//! connection's (the byte its first flight starts at, or one up to
//! [`NEAR`] before it, where other data came first) announces a new
//! connection, and the client's first data segment, which starts exactly
//! there, confirms it ([`Flights::step`]), so a forged SYN-ACK cannot make
//! a live connection forget its patches. FINs and resets are no such sign:
//! edited bytes can be sent again after the client's FIN, and a reset may
//! be forged or out of window. A SYN with data (TCP Fast Open) is the
//! client's own: it starts the connection afresh at once
//! ([`Flights::forget`]).

use crate::pipeline::Held;
use fastdpi_desync::{FlowPosition, MAX_PLAN_PACKETS};
use fastdpi_packet::{FlowKey, Packet};
use fastdpi_proto::http::RequestFraming;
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
pub(crate) const DONE_IDLE: Duration = Duration::from_secs(120);
/// The bytes of a finished flight are dropped after this long. RTO
/// retransmissions of a first flight happen within seconds.
const MEMORY_TTL: Duration = Duration::from_secs(30);
/// A hello this far past the furthest byte a connection sent belongs to a
/// new connection on the same ports, not to the old one.
const NEAR: usize = 1 << 20;
/// Most patches kept per connection: one per edited request, the oldest
/// dropped first (its bytes were acknowledged long before).
const MAX_PATCHES: usize = 64;
/// Bytes of patches kept per shard; past it the connections whose patches
/// were used least recently lose them.
const PATCH_BUDGET: usize = 256 * 1024;
/// A patch this far behind the furthest byte its connection sent is
/// dropped: a retransmission is never further back than the largest TCP
/// window (65535 << 14 bytes, under 1 GiB), and 4 GiB on its sequence
/// numbers come back for other bytes.
const PATCH_REACH: i64 = 1 << 30;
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
    /// Its bytes went out before (a retransmission): `stream` and
    /// `originals` carry them as they went out, and the plan must keep them
    /// so (no edits).
    pub keep: bool,
    /// Where the flight starts in its connection.
    pub position: FlowPosition,
}

/// Bytes that went out other than the client sent them, at `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Patch {
    pub seq: u32,
    pub bytes: Vec<u8>,
}

impl Patch {
    /// What an edit of `before` into `after` (as long), starting at `seq`,
    /// changed: from the first changed byte to the last. None when nothing.
    pub(crate) fn between(seq: u32, before: &[u8], after: &[u8]) -> Option<Patch> {
        let changed = |(a, b): (&u8, &u8)| a != b;
        let first = before.iter().zip(after).position(changed)?;
        let last = before.iter().zip(after).rposition(changed)?;
        Some(Patch { seq: seq.wrapping_add(first as u32), bytes: after.get(first..=last)?.to_vec() })
    }
}

/// Writes what `patches` cover into `payload`, whose first byte is at
/// `seq`. Returns whether a byte changed.
fn apply(payload: &mut [u8], seq: u32, patches: &[Patch]) -> bool {
    let mut changed = false;
    for patch in patches {
        // Where the patch starts relative to the payload.
        let at = i64::from(patch.seq.wrapping_sub(seq) as i32);
        let from = at.max(0);
        let to = (at + patch.bytes.len() as i64).min(payload.len() as i64);
        if from >= to {
            continue;
        }
        let src = &patch.bytes[(from - at) as usize..(to - at) as usize];
        let dst = &mut payload[from as usize..to as usize];
        if dst != src {
            dst.copy_from_slice(src);
            changed = true;
        }
    }
    changed
}

/// Whether `patches` cover any of `len` bytes at `seq`.
fn overlaps(seq: u32, len: usize, patches: &[Patch]) -> bool {
    patches.iter().any(|patch| {
        let at = i64::from(patch.seq.wrapping_sub(seq) as i32);
        at < len as i64 && at + patch.bytes.len() as i64 > 0
    })
}

/// Rewrites what `patches` cover of the TCP segment `held`, with fresh
/// checksums (and its address saying so). Returns whether it changed.
pub(crate) fn rewrite(held: &mut Held, patches: &[Patch]) -> bool {
    let Ok(packet) = Packet::from_slice(&held.bytes) else { return false };
    let Some(seq) = packet.tcp().map(|t| t.seq) else { return false };
    let mut payload = packet.payload().to_vec();
    if !apply(&mut payload, seq, patches) {
        return false;
    }
    let Ok(rewritten) = packet.try_with_payload(&payload) else { return false };
    held.bytes = rewritten.into_bytes();
    held.addr.set_checksums_valid();
    true
}

/// The patches of a connection.
struct Patches {
    list: Vec<Patch>,
    /// When the connection was last seen.
    at: Instant,
    /// Where the connection's first flight started ([`Count::origin`]).
    origin: Option<u32>,
    /// Where a new connection on the same ports starts, as its SYN-ACK
    /// said (see **Reused ports**).
    restart: Option<u32>,
}

/// What [`Flights::step`] made of a segment.
#[derive(Debug)]
pub(crate) enum Step {
    /// Not part of a first flight (or past the cutoff): send it unchanged.
    Pass,
    /// Carries bytes that went out edited before: send it as rewritten.
    Rewrite(Held),
    /// Starts a first flight that is whole in this segment, at this
    /// position in its connection. `again` when its bytes went out before:
    /// the segment as they went out, to be planned on without edits.
    Whole { position: FlowPosition, again: Option<Held> },
    /// Held until the flight completes; nothing to send now.
    Held,
    /// Repeats bytes that are held; the held copy goes out with the flight.
    Duplicate,
    /// The flight is complete.
    Complete(Flight),
    /// The flight cannot complete (a gap, a cap, a malformed hello): send
    /// these originals, in order and unchanged (but for bytes that went out
    /// edited before). The segment that triggered it is the last one.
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
///
/// A connection can carry more than the 4 GiB its sequence numbers count
/// before they wrap, so a sequence number is placed by its signed 32-bit
/// distance from the end of the furthest segment seen (as [`crate::seqs`]
/// does), not by its distance from the first byte: that one starts over
/// after 4 GiB, and every byte after it would look sent before.
#[derive(Debug, Clone, Copy)]
struct Count {
    /// Sequence number of the first data byte seen on the connection.
    origin: u32,
    /// Data segments seen on the connection.
    packets: u32,
    /// Bytes from `origin` to the end of the furthest segment seen (more
    /// than 4 GiB on a long connection).
    reach: u64,
    /// A second ClientHello started a flight: a connection has no third.
    second_hello: bool,
}

impl Count {
    /// A connection whose first data segment starts at `seq`.
    fn new(seq: u32) -> Self {
        Count { origin: seq, packets: 0, reach: 0, second_hello: false }
    }

    /// Where `seq` lies in the connection's stream, from its first byte;
    /// negative before it.
    fn offset(&self, seq: u32) -> i64 {
        let end = self.origin.wrapping_add(self.reach as u32);
        self.reach as i64 - i64::from(end.wrapping_sub(seq) as i32)
    }

    /// Where a flight at `seq` starts in its connection: past 4 GiB its
    /// relative sequence number stays at the largest value instead of
    /// starting over (and a `cutoff(s..)` with it).
    fn position(&self, seq: u32, packet: u32) -> FlowPosition {
        let rel_seq = u32::try_from(self.offset(seq).max(0) + 1).unwrap_or(u32::MAX);
        FlowPosition { data_packet: packet, rel_seq }
    }

    fn bump(&mut self) {
        self.packets = self.packets.saturating_add(1);
    }

    /// Whether a segment at `seq` belongs to this connection: not before
    /// its first byte and not far past the furthest one seen. Anything
    /// else is a new connection on the same ports.
    fn near(&self, seq: u32) -> bool {
        (0..=self.reach as i64 + NEAR as i64).contains(&self.offset(seq))
    }

    /// Whether a segment at `seq` starts with bytes the connection sent
    /// before (they went out).
    fn repeats(&self, seq: u32) -> bool {
        (0..self.reach as i64).contains(&self.offset(seq))
    }

    /// Notes a segment of `len` bytes at `seq` of this connection.
    fn reached(&mut self, seq: u32, len: usize) {
        if self.near(seq) {
            self.reach = self.reach.max((self.offset(seq) + len as i64) as u64);
        }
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
    /// Its first segment repeats bytes that went out before.
    keep: bool,
}

impl Hold {
    fn release(self) -> Vec<Held> {
        self.segments
    }
}

/// The bytes of a finished flight, for [`Shard::mark_done`]: whether they
/// start a request (or a hello) or turned out not to.
#[derive(Clone, Copy)]
enum Framed<'a> {
    Request(&'a [u8]),
    Not(&'a [u8]),
}

/// A finished flow: the cutoff mark, and the flight's bytes for a while.
struct Done {
    kind: Kind,
    start_seq: u32,
    len: usize,
    count: Count,
    last_seen: Instant,
    memory: Option<Memory>,
    /// Where the requests of an HTTP connection end, read from the flight's
    /// start on: the next flight starts only where one ends. None for TLS.
    requests: Option<RequestFraming>,
    /// Where a new connection on the same ports starts, as its SYN-ACK
    /// said (see **Reused ports**).
    restart: Option<u32>,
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
    /// What went out edited, by connection.
    patches: HashMap<FlowKey, Patches>,
    /// Bytes in `patches`.
    patch_bytes: usize,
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
        let mut guard = self.shard(&key).lock();
        let shard = &mut *guard;
        if shard.restarts(&key, seg.seq) {
            // The first data segment of a new connection on the same ports.
            shard.forget(&key);
            shard.drop_patches(&key);
        }
        if let Some(patches) = shard.patches.get_mut(&key) {
            patches.at = now;
        }
        if shard.holds.contains_key(&key) {
            return shard.extend(key, seg, now);
        }
        let Some(kind) = start else {
            if let Some(done) = shard.done.get_mut(&key) {
                done.last_seen = now;
                done.count.bump();
                done.follow(seg);
                shard.drop_stale_patches(&key);
            }
            return shard.pass(&key, seg);
        };
        // What the connection saw before this segment (`start` counts it): a
        // new connection starts from scratch.
        let mut count = Count::new(seg.seq);
        // Whether the segment repeats bytes that went out before.
        let mut again = false;
        if let Some(done) = shard.done.get_mut(&key) {
            done.last_seen = now;
            let before = done.count;
            done.count.bump();
            let off = seg.seq.wrapping_sub(done.start_seq) as usize;
            // The flight's first segment again (not bytes 4 GiB on, whose
            // sequence numbers come back to it).
            if off == 0 && before.repeats(seg.seq) {
                if let Some(mut flight) = done.complete_from_memory(kind, seg) {
                    if let Some(patches) = shard.patches.get(&key) {
                        flight.patch(&patches.list);
                    }
                    return Step::Complete(flight);
                }
                // The first segment again, with nothing to complete it from.
                count = before;
                again = true;
            } else {
                let next = match (done.kind, kind) {
                    // Only where the request before has ended: a body that
                    // happens to start like a request is no new one.
                    (Kind::Http, Kind::Http) => done.request_starts_at(seg.seq),
                    // Only a TLS 1.3 client's answer to a HelloRetryRequest:
                    // a TLS 1.2 client's encrypted Finished can look like a
                    // hello there, but has no hello's header. There is one
                    // such answer: a connection that sends a hello's start
                    // again after every timeout is not held again each time.
                    (Kind::Tls, Kind::Tls) => {
                        !before.second_hello
                            && (off == done.len || off == done.len + CHANGE_CIPHER_SPEC_LEN)
                            && fastdpi_proto::tls::second_client_hello_start(seg.payload).is_some()
                    }
                    _ => false,
                };
                if !next && before.near(seg.seq) {
                    // Data of the connection (a retransmission included).
                    done.follow(seg);
                    shard.drop_stale_patches(&key);
                    return shard.pass(&key, seg);
                }
                if next {
                    // The next flight of the same connection; its bytes may
                    // have gone out already, in a segment that carried the
                    // flight before too.
                    count = before;
                    count.second_hello |= kind == Kind::Tls;
                    again = before.repeats(seg.seq);
                } else {
                    // A new connection on the same ports: what went out
                    // edited on the old one is nothing to it.
                    shard.drop_patches(&key);
                }
            }
            // The finished flight is replaced once the new one is decided
            // on or held: until then (a segment that turns out to start
            // nothing) it still stands.
        }
        shard.start(key, kind, seg, count, again, now)
    }

    /// An inbound SYN-ACK of the connection of `key` (`local` is the
    /// client), acknowledging `ack`: the client's first data byte. Unless
    /// the connection known for `key` started there (its own SYN-ACK again:
    /// its first flight starts at that byte, or a little after it when
    /// other data came first), a new connection on the same ports starts
    /// there, and the first segment of the client's that does forgets the
    /// old one (see **Reused ports**).
    pub(crate) fn synack(&self, key: &FlowKey, ack: u32) {
        let mut guard = self.shard(key).lock();
        let shard = &mut *guard;
        let origin = match shard.done.get(key) {
            Some(done) => Some(done.count.origin),
            None => shard.patches.get(key).and_then(|p| p.origin),
        };
        if origin.is_some_and(|origin| origin.wrapping_sub(ack) <= NEAR as u32) {
            return;
        }
        if let Some(done) = shard.done.get_mut(key) {
            done.restart = Some(ack);
        }
        if let Some(patches) = shard.patches.get_mut(key) {
            patches.restart = Some(ack);
        }
    }

    /// Forgets the finished flight and the patches of `key`: the client
    /// opened a new connection on its ports (a SYN with data, TCP Fast
    /// Open). A flight held for it is left to its deadline.
    pub(crate) fn forget(&self, key: &FlowKey) {
        let mut shard = self.shard(key).lock();
        shard.forget(key);
        shard.drop_patches(key);
    }

    /// Remembers that `patch` went out edited on the connection of `key`
    /// (a strategy's host edits of a flight): its bytes are written into
    /// every later segment that carries them.
    pub(crate) fn sent(&self, key: FlowKey, patch: Patch, now: Instant) {
        self.shard(&key).lock().add_patch(key, patch, now);
    }

    /// Whether the connection of `key` has a flight held, or bytes that
    /// went out edited: its segments must go through [`Flights::step`], in
    /// order, never around it.
    pub(crate) fn pending(&self, key: &FlowKey) -> bool {
        let shard = self.shard(key).lock();
        shard.holds.contains_key(key) || shard.patches.contains_key(key)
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
                    let (kind, start_seq, count) = (hold.kind, hold.start_seq, hold.count);
                    shard.mark_done(key, kind, start_seq, Framed::Request(&hold.stream), count, None, hold.deadline);
                    released += 1;
                    emit(shard.release(&key, hold));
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
            let idle: Vec<FlowKey> = shard
                .patches
                .iter()
                .filter(|(_, p)| now.saturating_duration_since(p.at) >= DONE_IDLE)
                .map(|(k, _)| *k)
                .collect();
            idle.iter().for_each(|key| shard.drop_patches(key));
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
    /// Notes a segment of the connection that starts no flight: how far the
    /// connection got, and where its requests end.
    fn follow(&mut self, seg: Segment<'_>) {
        if !self.count.near(seg.seq) {
            return;
        }
        self.count.reached(seg.seq, seg.payload.len());
        let Some(requests) = self.requests.as_mut().filter(|r| !r.is_lost()) else { return };
        let fed = self.start_seq.wrapping_add(requests.fed() as u32);
        // Where the segment starts relative to the bytes fed: behind them
        // it repeats some, past them bytes are missing.
        let at = i64::from(seg.seq.wrapping_sub(fed) as i32);
        if at > 0 {
            // Bytes that never came through here (a packet sent while its
            // worker was behind): the requests cannot be followed.
            requests.lose();
        } else if let Some(new) = seg.payload.get(at.unsigned_abs() as usize..) {
            requests.feed(new);
        }
    }

    /// Whether an HTTP request starting at `seq` starts where the one
    /// before ended.
    fn request_starts_at(&self, seq: u32) -> bool {
        self.requests
            .as_ref()
            .is_some_and(|r| r.at_request_start() && seq == self.start_seq.wrapping_add(r.fed() as u32))
    }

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
            keep: true,
            position: self.count.position(seg.seq, self.count.packets),
        })
    }
}

impl Flight {
    /// Writes what `patches` cover into the flight's bytes and originals:
    /// it then carries them as they went out before, and is to be kept so.
    fn patch(&mut self, patches: &[Patch]) {
        if !overlaps(self.start_seq, self.stream.len(), patches) {
            return;
        }
        self.keep = true;
        apply(&mut self.stream, self.start_seq, patches);
        for original in &mut self.originals {
            rewrite(original, patches);
        }
    }
}

impl Shard {
    /// A segment that starts a first flight on a flow with nothing held;
    /// `count` is what the flow saw before it, `again` whether the segment
    /// repeats bytes that went out before.
    fn start(
        &mut self,
        key: FlowKey,
        kind: Kind,
        seg: Segment<'_>,
        mut count: Count,
        again: bool,
        now: Instant,
    ) -> Step {
        count.bump();
        let position = count.position(seg.seq, count.packets);
        let patches = self.patches.get(&key).map(|p| p.list.clone()).unwrap_or_default();
        // Its bytes went out before (patches are of bytes that did).
        let keep = again || overlaps(seg.seq, seg.payload.len(), &patches);
        // The segment as its bytes went out before.
        let again = || {
            keep.then(|| {
                let mut held = seg.held();
                rewrite(&mut held, &patches);
                held
            })
        };
        match progress(kind, seg.payload) {
            Progress::Complete => {
                self.mark_done(key, kind, seg.seq, Framed::Request(seg.payload), count, None, now);
                Step::Whole { position, again: again() }
            }
            // Not what it looked like; nothing to hold or decide. On a
            // connection with a finished flight, what it is cannot be told:
            // its requests are not followed any more.
            Progress::Invalid => {
                if let Some(done) = self.done.get_mut(&key) {
                    done.follow(seg);
                    if let Some(requests) = done.requests.as_mut() {
                        requests.lose();
                    }
                    self.drop_stale_patches(&key);
                }
                self.pass(&key, seg)
            }
            // Larger than any flight held: it cannot complete within the
            // caps, so it goes out unchanged at once instead of after the
            // next segment.
            Progress::Incomplete if seg.bytes.len() > MAX_HELD_PER_FLIGHT || seg.payload.len() > MAX_FLIGHT => {
                self.mark_done(key, kind, seg.seq, Framed::Request(seg.payload), count, None, now);
                self.pass(&key, seg)
            }
            // Decided on alone at once: a segment whose bytes went out
            // before, which nothing completes (a retransmission whose flight
            // was pushed out of memory, released on its timeout or came
            // whole): the rest of its flight went out before it too, or
            // follows only once the server acknowledges it, so held it would
            // only wait for the timeout and go out unchanged. Or a flight
            // the table has no room for.
            Progress::Incomplete
                if keep || self.holds.len() >= MAX_HOLDS || self.held_bytes + seg.bytes.len() > SHARD_HELD_BUDGET =>
            {
                self.mark_done(key, kind, seg.seq, Framed::Request(seg.payload), count, None, now);
                Step::Whole { position, again: again() }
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
                    keep,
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
            return self.pass(&key, seg);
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
                self.mark_done(key, hold.kind, hold.start_seq, Framed::Not(&hold.stream), hold.count, None, now);
                Step::Release(self.release(&key, hold))
            }
            Progress::Complete => {
                let hold = self.take_hold(&key).expect("held above");
                let memory =
                    Memory { stream: hold.stream.clone(), bounds: hold.bounds.clone(), max_len: hold.max_len, at: now };
                let stream = Framed::Request(&hold.stream);
                self.mark_done(key, hold.kind, hold.start_seq, stream, hold.count, Some(memory), now);
                let mut flight = Flight {
                    kind: hold.kind,
                    position: hold.count.position(hold.start_seq, hold.first_packet),
                    start_seq: hold.start_seq,
                    stream: hold.stream,
                    bounds: hold.bounds,
                    max_len: hold.max_len,
                    originals: hold.segments,
                    retransmission: false,
                    keep: hold.keep,
                };
                if let Some(patches) = self.patches.get(&key) {
                    flight.patch(&patches.list);
                }
                Step::Complete(flight)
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
        self.mark_done(key, hold.kind, hold.start_seq, Framed::Request(&hold.stream), hold.count, None, now);
        let mut last = seg.held();
        if let Some(patches) = self.patches.get(&key) {
            rewrite(&mut last, &patches.list);
        }
        let mut originals = self.release(&key, hold);
        originals.push(last);
        Step::Release(originals)
    }

    /// A segment that starts no flight: unchanged, or rewritten where it
    /// carries bytes that went out edited.
    fn pass(&self, key: &FlowKey, seg: Segment<'_>) -> Step {
        if let Some(patches) = self.patches.get(key)
            && overlaps(seg.seq, seg.payload.len(), &patches.list)
        {
            let mut held = seg.held();
            if rewrite(&mut held, &patches.list) {
                return Step::Rewrite(held);
            }
        }
        Step::Pass
    }

    /// The originals of a flight that is released, as its bytes went out
    /// before where they did edited.
    fn release(&self, key: &FlowKey, hold: Hold) -> Vec<Held> {
        let mut originals = hold.release();
        if let Some(patches) = self.patches.get(key) {
            for original in &mut originals {
                rewrite(original, &patches.list);
            }
        }
        originals
    }

    fn add_patch(&mut self, key: FlowKey, patch: Patch, now: Instant) {
        let len = patch.bytes.len();
        let origin = self.done.get(&key).map(|d| d.count.origin);
        let patches =
            self.patches.entry(key).or_insert_with(|| Patches { list: Vec::new(), at: now, origin, restart: None });
        patches.at = now;
        if patches.list.len() >= MAX_PATCHES {
            self.patch_bytes -= patches.list.remove(0).bytes.len();
        }
        patches.list.push(patch);
        self.patch_bytes += len;
        while self.patch_bytes > PATCH_BUDGET {
            // The connection seen least recently loses its patches; this
            // one only its oldest, and only when it is alone.
            let oldest = self.patches.iter().filter(|(k, _)| **k != key).min_by_key(|(_, p)| p.at).map(|(k, _)| *k);
            match oldest {
                Some(other) => self.drop_patches(&other),
                None => {
                    let Some(patches) = self.patches.get_mut(&key) else { break };
                    if patches.list.is_empty() {
                        break;
                    }
                    self.patch_bytes -= patches.list.remove(0).bytes.len();
                }
            }
        }
    }

    /// Drops the patches of `key` that lie [`PATCH_REACH`] or more behind
    /// the furthest byte the connection sent.
    fn drop_stale_patches(&mut self, key: &FlowKey) {
        let (Some(done), Some(patches)) = (self.done.get(key), self.patches.get_mut(key)) else { return };
        let count = done.count;
        let mut freed = 0;
        patches.list.retain(|patch| {
            let end = patch.seq.wrapping_add(patch.bytes.len() as u32);
            let keep = count.reach as i64 - count.offset(end) < PATCH_REACH;
            if !keep {
                freed += patch.bytes.len();
            }
            keep
        });
        self.patch_bytes -= freed;
        if patches.list.is_empty() {
            self.patches.remove(key);
        }
    }

    /// Whether a segment at `seq` starts the new connection a SYN-ACK
    /// announced on the ports of `key`.
    fn restarts(&self, key: &FlowKey, seq: u32) -> bool {
        self.done.get(key).is_some_and(|d| d.restart == Some(seq))
            || self.patches.get(key).is_some_and(|p| p.restart == Some(seq))
    }

    fn drop_patches(&mut self, key: &FlowKey) {
        if let Some(patches) = self.patches.remove(key) {
            self.patch_bytes -= patches.list.iter().map(|p| p.bytes.len()).sum::<usize>();
        }
    }

    fn forget(&mut self, key: &FlowKey) {
        if let Some(memory) = self.done.remove(key).and_then(|d| d.memory) {
            self.memory_bytes -= memory.stream.len();
        }
    }

    /// Marks `key` finished (the cutoff) with its flight's `stream`, keeping
    /// `memory` within budget.
    #[allow(clippy::too_many_arguments)]
    fn mark_done(
        &mut self,
        key: FlowKey,
        kind: Kind,
        start_seq: u32,
        stream: Framed<'_>,
        mut count: Count,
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
        let (Framed::Request(bytes) | Framed::Not(bytes)) = stream;
        let len = bytes.len();
        count.reached(start_seq, len);
        let requests = (kind == Kind::Http).then(|| {
            let mut requests = RequestFraming::new();
            match stream {
                Framed::Request(bytes) => requests.feed(bytes),
                Framed::Not(_) => requests.lose(),
            }
            requests
        });
        self.done.insert(key, Done { kind, start_seq, len, count, last_seen: now, memory, requests, restart: None });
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

/// Cuts a plan made on `combined` (all of a flight's bytes in one packet,
/// as the plan's real segments carry them: with the strategy's HTTP edits,
/// see [`fastdpi_desync::real_packet`]) back to sizes the network took from
/// the client:
///
/// * a packet carrying real data (a `seqovl` segment that starts early
///   with its decoy included) is cut at every original segment boundary it
///   spans, so a real segment never carries more than the original did, and
///   anything of it still longer than the largest original packet
///   (`max_len`) is cut into pieces that fit;
/// * a fake (told from real data by [`crate::pipeline::is_real`]) need not
///   follow the client's segments: it is cut only into pieces no longer
///   than `max_len` or [`MIN_PATH_MTU`], whichever is more (as for a flight
///   in one packet, see [`fit_single`]). Cut to the client's segments, one
///   large fake would make dozens of packets, too small for a DPI to take
///   for a hello; and a fake whose headers leave no room still carries as
///   much as the client's segments;
/// * the IP fragment pair of `ipfrag` is rebuilt the same way when either
///   fragment is too long or the real data crosses a boundary, and the
///   piece that contains the cut is fragmented again there;
/// * the plan stays within [`MAX_PLAN_PACKETS`]: the fakes' pieces past it
///   are left out, never real data (which alone may need more).
///
/// Fooling survives the cut: TTL, flags and options are copied, sequence
/// numbers advance with the offset, and a deliberately broken checksum is
/// broken again on every piece.
pub(crate) fn fit(packets: Vec<Packet>, combined: &Packet, bounds: &[usize], max_len: usize) -> Vec<Packet> {
    let Some(start) = combined.tcp().map(|t| t.seq) else { return packets };
    let stream_len = combined.payload().len();
    let fake_len = max_len.max(MIN_PATH_MTU);
    // What a piece of a fake carries when its headers alone take that much.
    let fake_room = max_len.saturating_sub(combined.len() - stream_len).max(1);
    // Real data is cut first: what it leaves of the cap is the fakes'.
    let mut parts = Vec::with_capacity(packets.len());
    let mut real = 0;
    let mut packets = packets.into_iter().peekable();
    while let Some(packet) = packets.next() {
        let pieces = if packet.info().is_fragment
            && packet.tcp().is_some()
            && let Some(second) = packets.next_if(|p| p.info().is_fragment && p.tcp().is_none())
        {
            fit_fragments(packet, second, combined, start, bounds, max_len)
        } else if crate::pipeline::is_real(&packet, combined) {
            cut(packet, start, stream_len, bounds, max_len, 0, usize::MAX)
        } else {
            parts.push(Err(packet));
            continue;
        };
        real += pieces.len();
        parts.push(Ok(pieces));
    }
    let mut room = MAX_PLAN_PACKETS.saturating_sub(real);
    let mut out = Vec::with_capacity(real + room);
    for part in parts {
        match part {
            Ok(pieces) => out.extend(pieces),
            Err(fake) => {
                let pieces = cut(fake, start, stream_len, &[], fake_len, fake_room, room);
                room -= pieces.len();
                out.extend(pieces);
            }
        }
    }
    out
}

/// Packets up to this long are never cut by [`fit_single`]: every IPv6 link
/// carries them (RFC 8200), and IPv4 paths narrower than that are rare.
pub(crate) const MIN_PATH_MTU: usize = 1280;

/// [`fit`] for a first flight that came in one packet, `original` (as the
/// plan's real segments carry it, like `combined` for [`fit`]). A plan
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

/// Pieces of one unfragmented TCP packet (see [`fit`]): cut at `bounds`,
/// and into pieces no longer than `max_len`, or of `min_room` bytes of
/// payload when its headers alone take that much (0: then left whole); the
/// first `most` of them.
fn cut(
    packet: Packet,
    start: u32,
    stream_len: usize,
    bounds: &[usize],
    max_len: usize,
    min_room: usize,
    most: usize,
) -> Vec<Packet> {
    if most == 0 {
        return Vec::new();
    }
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
    let room = match max_len.saturating_sub(packet.len() - len) {
        0 => min_room,
        room => room,
    };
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
    edges.truncate(most.saturating_add(1));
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
    let mut pieces = cut(whole, start, stream_len, bounds, max_len, 0, usize::MAX);
    let split = off + at as i64;
    if let Some(i) = pieces.iter().position(|p| {
        let from = offset(p);
        from < split && split < from + p.payload().len() as i64
    }) {
        let piece = &pieces[i];
        let from = offset(piece);
        // As in the planner: the cut counts from the fragmentable part, with
        // the headers in front of the payload there (TCP's, and IPv6
        // extension headers not repeated in every fragment); fragments split
        // at multiples of 8 bytes, and a split near the piece's start must
        // not cut those headers (found by fuzzing), so the first fragment
        // always ends after them.
        if let Some(header) = piece.fragmentable_offset().and_then(|at| piece.info().payload_offset.checked_sub(at))
            && let Ok([a, b]) = piece.ip_fragment((header + (split - from) as usize).max((header + 7) & !7))
            && a.len() <= max_len
            && b.len() <= max_len
        {
            pieces.splice(i..=i, [a, b]);
        }
    }
    pieces
}
