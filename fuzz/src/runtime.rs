//! Fuzz targets for the runtime: the engine's first-flight tables, DNS
//! redirector and whole per-packet processing (`fastdpi-engine`, through
//! its hidden `fuzzing` module) and the control-pipe protocol of the
//! `fastdpi` command. The conventions are those of `targets.rs`: one plain
//! function per target, panic free on any input with overflow checks on,
//! asserts for what the engine relies on, and a fixed-size header decoded
//! with `arbitrary` in front of structured inputs.
//! `crates/fastdpi/tests/fuzz_targets.rs` replays them on stable.
//!
//! The table targets feed operations (segments or datagrams in any order,
//! repeats, time passing, expiry) and keep a model of what should be held,
//! so that every packet is accounted for: sent at once, swallowed as a
//! repeat of held bytes, or released exactly once and unchanged (or planned
//! on, for a complete flight).

use arbitrary::{Arbitrary, Unstructured};
use fastdpi::ipc::{self, Request, Response};
use fastdpi_desync::{DesyncContext, Strategy, Verdict};
use fastdpi_engine::EngineEvent;
use fastdpi_engine::dns::{DnsRedirector, PAUSE, PROBE_EVERY, SERVERS_PER_ID, STRIKES};
use fastdpi_engine::fuzzing::{
    self, DONE_IDLE, Flight, Flights, HOLD_TIMEOUT, InitialStep, Initials, MAX_FLIGHT, Originals, Outcome, Step,
};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_proto::{L7, dns, http, quic, tls};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// A target body: any input, no panic.
pub type Target = fn(&[u8]);

/// Every target, by the name of its `fuzz_targets/<name>.rs` file.
pub const ALL: &[(&str, Target)] = &[
    ("engine_flights", engine_flights),
    ("engine_initials", engine_initials),
    ("engine_dns", engine_dns),
    ("engine_pipeline", engine_pipeline),
    ("control_pipe", control_pipe),
];

/// Most operations of one input.
const MAX_OPS: usize = 64;

// ---------------------------------------------------------------------------
// TCP first flights (`reasm`)

/// Header of [`engine_flights`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlightsHeader {
    /// Sequence number of the stream's first byte.
    pub seq: u32,
    /// Operations after the header (modulo [`MAX_OPS`] + 1).
    pub ops: u8,
    /// The strategy planned on complete flights: an index into the tuner's
    /// TLS or HTTP candidates.
    pub strategy: u8,
    /// Hop count to the server (`ttl=auto` fakes); 0 when unknown.
    pub hops: u8,
    pub ipv6: bool,
}

impl FlightsHeader {
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = self.seq.to_le_bytes().to_vec();
        out.extend_from_slice(&[self.ops, self.strategy, self.hops, u8::from(self.ipv6)]);
        out
    }
}

/// One operation of [`engine_flights`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmentOp {
    /// Low nibble: what to do (see [`engine_flights`]). Bit 4: which of two
    /// connections. For a segment out of place, bits 5 and 6 shift `seq` by
    /// 0, 8, 16 or 24 bits and bit 7 makes it negative.
    pub kind: u8,
    /// Where the segment starts in the stream; a time step in milliseconds;
    /// which earlier packet to send again.
    pub at: u16,
    /// Segment length (at least 1).
    pub len: u16,
    /// How far a segment out of place is moved in sequence space.
    pub seq: u16,
}

impl SegmentOp {
    pub const IN_ORDER: u8 = 0;
    pub const OUT_OF_PLACE: u8 = 6;
    pub const AGAIN: u8 = 7;
    pub const EXPIRE: u8 = 8;
    pub const EXPIRE_DONE: u8 = 9;
    pub const WAIT: u8 = 10;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![self.kind];
        for v in [self.at, self.len, self.seq] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

/// What happened to a packet handed to a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// Sent (or decided on) at once.
    Sent,
    /// Repeats held bytes; the held copy goes out instead.
    Swallowed,
    Held,
    /// Released unchanged, or planned on as part of a complete flight.
    Done,
}

/// A flight being held, as the model sees it.
struct Hold {
    start_seq: u32,
    /// Bytes held.
    len: usize,
    /// The held packets, as indices into the packets sent.
    packets: Vec<usize>,
    /// When the first one was held.
    since: Duration,
}

/// A TCP stream (a ClientHello or HTTP request, say) sent as segments in
/// any order, with any sequence numbers and lengths, repeats, and time
/// passing, through the engine's first-flight table. Input: a
/// [`FlightsHeader`], `ops` [`SegmentOp`]s, then the stream.
///
/// Operations (low nibble of `kind`): 0-5 and 11-15 send `stream[at..at +
/// len]` at its place; 6 sends it moved in sequence space; 7 sends an
/// earlier packet again, byte for byte; 8 lets `at` ms pass and expires
/// held flights; 9 lets `at` seconds pass (modulo 300) and expires finished
/// flows; 10 lets `at` ms pass.
///
/// Checked: every segment is sent, swallowed as a repeat of held bytes, or
/// held and later released once, unchanged and in order (or planned on);
/// nothing held is sent ahead of its flight; holds end on their deadline;
/// the first segment of a flight the table remembers, sent again, is never
/// held (its bytes went out before);
/// a complete flight is the bytes that came, with the original segment
/// boundaries; and `fit` cuts a plan for it (and `fit_single` one for a
/// flight in one packet) so that the real bytes are sent exactly once, no
/// real segment crosses an original boundary and nothing outgrows the
/// largest original packet, and only a flight at the connection's first
/// byte gets a `seqovl` decoy.
pub fn engine_flights(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let header = FlightsHeader::arbitrary(&mut u).unwrap_or_default();
    let ops: Vec<SegmentOp> = (0..usize::from(header.ops) % (MAX_OPS + 1))
        .map(|_| SegmentOp::arbitrary(&mut u).unwrap_or_default())
        .collect();
    let stream = u.take_rest();
    let port = if tls::client_hello_offset(stream).is_some() { 443 } else { 80 };

    let flights = Flights::default();
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let mut sent: Vec<Packet> = Vec::new();
    let mut fates: Vec<Fate> = Vec::new();
    let mut holds: HashMap<u8, Hold> = HashMap::new();
    let mut completed: HashMap<u8, Vec<Vec<u8>>> = HashMap::new();
    // Where the flight the table remembers last on each flow starts, as
    // long as it surely remembers it.
    let mut starts: HashMap<u8, u32> = HashMap::new();

    for (index, op) in ops.iter().enumerate() {
        let flow = (op.kind >> 4) & 1;
        let packet = match op.kind & 0x0f {
            SegmentOp::AGAIN => match sent.get(usize::from(op.at) % sent.len().max(1)) {
                Some(p) => p.clone(),
                None => continue,
            },
            SegmentOp::EXPIRE => {
                elapsed += Duration::from_millis(u64::from(op.at));
                let (count, released) = flights.expire(start + elapsed);
                assert_eq!(count, released.len());
                for originals in released {
                    let flow = released_hold(&mut holds, &originals, &sent, &mut fates);
                    completed.remove(&flow);
                }
                // Every hold past its deadline went.
                for hold in holds.values() {
                    assert!(hold.since + HOLD_TIMEOUT > elapsed, "a flight held past its deadline stays held");
                }
                check_deadline(&flights, &holds, start);
                continue;
            }
            SegmentOp::EXPIRE_DONE => {
                elapsed += Duration::from_secs(u64::from(op.at) % 300);
                flights.expire_done(start + elapsed);
                starts.clear();
                continue;
            }
            SegmentOp::WAIT => {
                elapsed += Duration::from_millis(u64::from(op.at));
                continue;
            }
            kind => {
                let from = usize::from(op.at) % (stream.len() + 1);
                let to = stream.len().min(from + usize::from(op.len).max(1));
                if from == to {
                    continue;
                }
                let mut seq = header.seq.wrapping_add(from as u32);
                if kind == SegmentOp::OUT_OF_PLACE {
                    let delta = u32::from(op.seq) << (8 * ((op.kind >> 5) & 3));
                    seq = if op.kind & 0x80 != 0 { seq.wrapping_sub(delta) } else { seq.wrapping_add(delta) };
                }
                tcp_segment(&header, flow, port, seq, &stream[from..to], index as u16, to == stream.len())
            }
        };
        // The flow of the packet (a repeat may be another flow's).
        let flow = (packet.src().port() - 50_000) as u8;
        let now = start + elapsed;
        let i = sent.len();
        sent.push(packet.clone());
        fates.push(Fate::Sent);
        let step = flights.step(&packet, now).expect("a TCP segment with data reaches the table");
        let seq = packet.tcp().expect("TCP").seq;
        let payload = packet.payload();
        // Where the segment lies relative to the flight held on its flow.
        let offset = |hold: &Hold| i64::from(seq.wrapping_sub(hold.start_seq) as i32);
        match step {
            Step::Pass => {
                // A first segment too large to hold is remembered as a
                // flight's start, unless it is none: which, the model cannot
                // tell.
                if payload.len() > MAX_FLIGHT && starts_flight(payload) {
                    starts.remove(&flow);
                }
                if let Some(hold) = holds.get(&flow) {
                    assert!(
                        offset(hold) + payload.len() as i64 <= 0,
                        "a segment carrying held bytes ({}..{} of {}) is sent ahead of its flight",
                        offset(hold),
                        offset(hold) + payload.len() as i64,
                        hold.len
                    );
                }
            }
            // Only bytes that went out edited are rewritten, and nothing is
            // planned on here.
            Step::Rewrite(_) => panic!("a segment rewritten while nothing went out edited"),
            Step::Whole(position) => {
                assert!(!holds.contains_key(&flow), "a flight is whole while another is held");
                assert!(starts_flight(payload), "a segment that starts nothing is whole");
                assert!(position.data_packet >= 1);
                check_plan_single(&packet, &header, position);
                completed.remove(&flow);
                starts.insert(flow, seq);
            }
            Step::Held => {
                fates[i] = Fate::Held;
                match holds.get_mut(&flow) {
                    Some(hold) => {
                        let at = offset(hold);
                        let end = at + payload.len() as i64;
                        assert!(
                            at >= 0 && at <= hold.len as i64 && end > hold.len as i64,
                            "held a segment ({at}..{end}) that does not extend the {} bytes held",
                            hold.len
                        );
                        hold.len = end as usize;
                        hold.packets.push(i);
                    }
                    None => {
                        assert!(starts_flight(payload), "held a segment that starts nothing");
                        assert_ne!(starts.insert(flow, seq), Some(seq), "held the first segment of a flight again");
                        holds.insert(
                            flow,
                            Hold { start_seq: seq, len: payload.len(), packets: vec![i], since: elapsed },
                        );
                    }
                }
            }
            Step::Duplicate => {
                let hold = holds.get(&flow).expect("a duplicate with nothing held");
                let at = offset(hold);
                assert!(at >= 0 && at as usize + payload.len() <= hold.len, "a duplicate of bytes not held");
                fates[i] = Fate::Swallowed;
            }
            Step::Complete(flight) => {
                fates[i] = Fate::Done;
                if flight.retransmission {
                    assert!(!holds.contains_key(&flow), "completed from memory while a flight is held");
                    assert_eq!(flight.originals, [packet.as_bytes()], "a retransmission carries more than itself");
                    assert_eq!(flight.start_seq, seq);
                    assert!(flight.stream.len() > payload.len() && flight.stream.starts_with(payload));
                    assert_eq!(flight.bounds[0], payload.len());
                    let earlier = completed.get(&flow).map(Vec::as_slice).unwrap_or_default();
                    assert!(earlier.contains(&flight.stream), "completed from memory with bytes that never came");
                } else {
                    let hold = holds.remove(&flow).expect("a flight completed with nothing held");
                    let expected: Vec<&Packet> = hold.packets.iter().map(|&k| &sent[k]).chain([&packet]).collect();
                    assert_originals(&flight.originals, &expected, "complete flight");
                    hold.packets.iter().for_each(|&k| fates[k] = Fate::Done);
                    assert_eq!(flight.start_seq, hold.start_seq);
                    check_stream(&flight, &expected);
                    completed.entry(flow).or_default().push(flight.stream.clone());
                }
                check_flight(&flight);
                check_plan_flight(&flight, &header, port);
            }
            Step::Release(originals) => {
                let hold = holds.remove(&flow).expect("a release with nothing held");
                let expected: Vec<&Packet> = hold.packets.iter().map(|&k| &sent[k]).chain([&packet]).collect();
                assert_originals(&originals, &expected, "released flight");
                hold.packets.iter().for_each(|&k| fates[k] = Fate::Done);
                fates[i] = Fate::Done;
                completed.remove(&flow);
            }
        }
        check_deadline(&flights, &holds, start);
    }

    let (count, released) = flights.flush();
    assert_eq!(count, released.len());
    for originals in released {
        released_hold(&mut holds, &originals, &sent, &mut fates);
    }
    assert!(holds.is_empty(), "flush kept a flight");
    assert!(flights.next_deadline().is_none());
    assert!(fates.iter().all(|&f| f != Fate::Held), "a held segment was never sent");
}

/// Matches released `originals` to the hold they must be (all of its
/// packets, in order, unchanged), removes it and returns its flow.
fn released_hold(holds: &mut HashMap<u8, Hold>, originals: &Originals, sent: &[Packet], fates: &mut [Fate]) -> u8 {
    let flow = holds
        .iter()
        .find(|(_, h)| {
            h.packets.len() == originals.len()
                && h.packets.iter().zip(originals).all(|(&k, o)| sent[k].as_bytes() == o.as_slice())
        })
        .map(|(&flow, _)| flow)
        .unwrap_or_else(|| panic!("released {} packets that are not a held flight", originals.len()));
    let hold = holds.remove(&flow).expect("found above");
    hold.packets.iter().for_each(|&k| fates[k] = Fate::Done);
    flow
}

fn assert_originals(originals: &Originals, expected: &[&Packet], what: &str) {
    let expected: Vec<&[u8]> = expected.iter().map(|p| p.as_bytes()).collect();
    let got: Vec<&[u8]> = originals.iter().map(Vec::as_slice).collect();
    assert!(
        got == expected,
        "{what}: {} originals, not the {} packets held and the last one",
        got.len(),
        expected.len()
    );
}

/// The table's next deadline is the first held packet's plus the timeout.
fn check_deadline(flights: &Flights, holds: &HashMap<u8, Hold>, start: Instant) {
    let expected = holds.values().map(|h| start + h.since + HOLD_TIMEOUT).min();
    assert_eq!(flights.next_deadline(), expected, "the hold deadline is not the first segment's");
}

/// Whether the reassembly takes `payload` for the start of a first flight:
/// a ClientHello (possibly behind ChangeCipherSpec records, or as little as
/// its first byte) or an HTTP request.
fn starts_flight(payload: &[u8]) -> bool {
    let engine = fuzzing::starts_flight(payload);
    assert_eq!(engine, tls::client_hello_start(payload).is_some() || http::is_http_request(payload));
    engine
}

/// What the pipeline plans on for a first flight that `packet` carries
/// whole, with the original segments ending at `bounds`: the packet, or
/// the hello alone when records (ChangeCipherSpec) come in front of it.
/// Those go out first, unchanged, in a segment of their own.
fn behind_lead(packet: &Packet, bounds: &[usize]) -> (Packet, Vec<usize>) {
    let lead = fuzzing::lead(packet.payload());
    if lead == 0 {
        return (packet.clone(), bounds.to_vec());
    }
    let (records, hello) = fuzzing::split_lead(packet, lead).expect("a hello follows the records in front");
    assert_eq!(records.payload(), &packet.payload()[..lead], "the records in front are not sent unchanged");
    assert_eq!(hello.payload(), &packet.payload()[lead..], "the hello is not the rest");
    let seq = packet.tcp().expect("TCP").seq;
    assert_eq!(records.tcp().expect("TCP").seq, seq);
    assert_eq!(hello.tcp().expect("TCP").seq, seq.wrapping_add(lead as u32));
    assert!(records.verify_checksums() && hello.verify_checksums());
    let bounds = bounds.iter().filter(|&&b| b > lead).map(|&b| b - lead).collect();
    (hello, bounds)
}

fn tcp_segment(h: &FlightsHeader, flow: u8, port: u16, seq: u32, payload: &[u8], id: u16, last: bool) -> Packet {
    let (client, server): (SocketAddr, SocketAddr) = if h.ipv6 {
        (
            format!("[2001:db8::2]:{}", 50_000 + u16::from(flow)).parse().unwrap(),
            format!("[2001:db8::9]:{port}").parse().unwrap(),
        )
    } else {
        (
            format!("10.0.0.2:{}", 50_000 + u16::from(flow)).parse().unwrap(),
            format!("203.0.113.9:{port}").parse().unwrap(),
        )
    };
    let flags = if last { TcpFlags::ACK | TcpFlags::PSH } else { TcpFlags::ACK };
    TcpPacketBuilder::new(client, server)
        .seq(seq)
        .ack(0x2000_0000)
        .ttl(128)
        .ip_id(id)
        .flags(TcpFlags(flags))
        .payload(&payload[..payload.len().min(60_000)])
        .build()
}

/// A complete flight is the bytes of its segments: the first one, then
/// what each later one added, with a boundary where each ended.
fn check_stream(flight: &Flight, originals: &[&Packet]) {
    assert_eq!(flight.bounds.len(), originals.len(), "one boundary per original segment");
    let mut from = 0;
    for (p, &bound) in originals.iter().zip(&flight.bounds) {
        let offset = p.tcp().expect("TCP").seq.wrapping_sub(flight.start_seq) as usize;
        assert!(offset <= from, "a gap before a segment of the flight");
        assert_eq!(bound, offset + p.payload().len(), "a boundary is not where a segment ended");
        assert_eq!(&flight.stream[from..bound], &p.payload()[from - offset..], "the flight is not the bytes that came");
        from = bound;
    }
    let largest = originals.iter().map(|p| p.len()).max().unwrap_or(0);
    assert_eq!(flight.max_len, largest);
}

fn check_flight(flight: &Flight) {
    assert!(!flight.originals.is_empty() && !flight.bounds.is_empty());
    assert!(flight.bounds.windows(2).all(|w| w[0] < w[1]), "boundaries out of order: {:?}", flight.bounds);
    assert_eq!(flight.bounds.last(), Some(&flight.stream.len()));
    assert!(flight.originals.iter().all(|o| o.len() <= flight.max_len));
    assert!(flight.position.data_packet >= 1);
}

/// The tuner's candidates, parsed once.
fn candidates(l7: &L7) -> &'static [Strategy] {
    static TLS: OnceLock<Vec<Strategy>> = OnceLock::new();
    static HTTP: OnceLock<Vec<Strategy>> = OnceLock::new();
    match l7 {
        L7::Http(_) => HTTP.get_or_init(fastdpi_desync::presets::http_candidates),
        _ => TLS.get_or_init(fastdpi_desync::presets::tls_candidates),
    }
}

fn context(header: &FlightsHeader, position: fastdpi_desync::FlowPosition) -> DesyncContext {
    DesyncContext {
        hops: (header.hops != 0).then_some(header.hops),
        fallback_ttl: 5,
        seed: 7,
        position: Some(position),
        nearby_hops: None,
    }
}

/// Plans a complete flight the way the pipeline does (on one packet that
/// carries all of it, with the first segment's header and the last one's
/// PSH and FIN), then checks what `fit` makes of the plan.
fn check_plan_flight(flight: &Flight, header: &FlightsHeader, port: u16) {
    let lead = Packet::from_slice(&flight.originals[0]).expect("a held original parses");
    let mut combined = lead.with_payload(&flight.stream);
    let tail = Packet::from_slice(flight.originals.last().expect("not empty")).expect("a held original parses");
    let tail_flags = tail.tcp().map_or(0, |t| t.flags.0) & (TcpFlags::PSH | TcpFlags::FIN);
    let flags = combined.tcp().expect("TCP").flags.0 | tail_flags;
    combined.set_tcp_flags(TcpFlags(flags));
    combined.recompute_checksums();

    // The flight unplanned: cut exactly at the original boundaries.
    let pieces = fuzzing::fit(vec![combined.clone()], &combined, &flight.bounds, flight.max_len);
    let mut at = 0;
    for piece in &pieces {
        let offset = piece.tcp().expect("TCP").seq.wrapping_sub(flight.start_seq) as usize;
        assert_eq!(offset, at, "fit leaves a gap or an overlap");
        at += piece.payload().len();
        assert!(
            fits(piece, flight.max_len),
            "fit leaves a {}-byte piece (largest original {})",
            piece.len(),
            flight.max_len
        );
        assert!(flight.bounds.contains(&at) || !crosses(&flight.bounds, offset, at), "a piece crosses a boundary");
    }
    assert_eq!(at, flight.stream.len());
    let joined: Vec<u8> = pieces.iter().flat_map(|p| p.payload().iter().copied()).collect();
    assert_eq!(joined, flight.stream, "fit changed the bytes");

    let (planned, bounds) = behind_lead(&combined, &flight.bounds);
    let position = behind_records(flight.position, &combined, &planned);
    let l7 = fastdpi_proto::inspect(6, port, planned.payload());
    let strategies = candidates(&l7);
    let strategy = &strategies[usize::from(header.strategy) % strategies.len()];
    let plan = fastdpi_desync::plan_packet(strategy, &planned, &l7, &context(header, position));
    if let Verdict::Replace(packets) = plan.verdict {
        let real = fastdpi_desync::real_packet(strategy, &planned, &l7);
        let out = fuzzing::fit(packets.clone(), &real, &bounds, flight.max_len);
        check_cut_plan(strategy, &packets, &out, &real, &bounds, flight.max_len, position);
    }
}

/// A flight that came in one packet at `position`, planned and cut as the
/// pipeline does.
fn check_plan_single(packet: &Packet, header: &FlightsHeader, position: fastdpi_desync::FlowPosition) {
    let (planned, bounds) = behind_lead(packet, &[packet.payload().len()]);
    let position = behind_records(position, packet, &planned);
    let l7 = fastdpi_proto::inspect(6, packet.dst().port(), planned.payload());
    let strategies = candidates(&l7);
    let strategy = &strategies[usize::from(header.strategy) % strategies.len()];
    let plan = fastdpi_desync::plan_packet(strategy, &planned, &l7, &context(header, position));
    if let Verdict::Replace(packets) = plan.verdict {
        let max_len = packet.len().max(fuzzing::MIN_PATH_MTU);
        let real = fastdpi_desync::real_packet(strategy, &planned, &l7);
        let out = if planned.len() == packet.len() {
            fuzzing::fit_single(packets.clone(), &real)
        } else {
            fuzzing::fit(packets.clone(), &real, &bounds, max_len)
        };
        check_cut_plan(strategy, &packets, &out, &real, &bounds, max_len, position);
    }
}

/// Where the hello that `planned` carries starts, for a flight at
/// `position` carried by `whole`: as the pipeline counts it, behind the
/// records in front of it.
fn behind_records(
    position: fastdpi_desync::FlowPosition,
    whole: &Packet,
    planned: &Packet,
) -> fastdpi_desync::FlowPosition {
    let lead = whole.payload().len() - planned.payload().len();
    fastdpi_desync::FlowPosition { rel_seq: position.rel_seq.wrapping_add(lead as u32), ..position }
}

/// Whether a packet is within `max_len`, or could not be: its headers alone
/// take that much.
fn fits(p: &Packet, max_len: usize) -> bool {
    p.len() <= max_len || p.len() - p.payload().len() >= max_len
}

/// Whether `from..to` strictly contains one of `bounds`.
fn crosses(bounds: &[usize], from: usize, to: usize) -> bool {
    bounds.iter().any(|&b| from < b && b < to)
}

/// What the engine sends for a flight planned into `plan`: every packet
/// well formed, real data within `max_len` and fakes within it or
/// `MIN_PATH_MTU`; the real bytes (`real`'s payload: the flight, or it with
/// the HTTP Host transforms applied) exactly once each; no real segment
/// across an original boundary; and at most `MAX_PLAN_PACKETS` packets
/// (or the real data alone), with every byte of the plan in them unless
/// that cap is reached; and a `seqovl` decoy only in front of a flight at
/// the connection's first byte (`position`), where it lies before the
/// server's window.
fn check_cut_plan(
    strategy: &Strategy,
    plan: &[Packet],
    out: &[Packet],
    real: &Packet,
    bounds: &[usize],
    max_len: usize,
    position: fastdpi_desync::FlowPosition,
) {
    let fake_len = max_len.max(fuzzing::MIN_PATH_MTU);
    let real_count = out.iter().filter(|p| fuzzing::is_real(p, real)).count();
    let cap = fastdpi_desync::MAX_PLAN_PACKETS.max(real_count);
    assert!(out.len() <= cap, "{strategy}: {} packets, {real_count} of them real", out.len());
    let bytes = |packets: &[Packet]| packets.iter().map(|p| p.payload().len()).sum::<usize>();
    assert!(out.len() == cap || bytes(out) == bytes(plan), "{strategy}: fakes left out of {} packets", out.len());
    let stream = real.payload();
    let start = real.tcp().expect("TCP").seq;
    let mut seen = vec![false; stream.len()];
    let mut i = 0;
    while i < out.len() {
        let p = &out[i];
        assert_eq!(fastdpi_packet::parse(p.as_bytes()).as_ref(), Ok(p.info()), "{strategy}: a malformed packet");
        assert!(fits(p, fake_len), "{strategy}: a {}-byte packet (at most {fake_len})", p.len());
        let (offset, data): (i64, Vec<u8>) = if p.info().is_fragment {
            // A fragment pair carries one real segment.
            let second = out.get(i + 1).expect("fragments come in pairs");
            assert!(second.info().is_fragment && second.tcp().is_none(), "{strategy}: a lone fragment");
            for f in [p, second] {
                assert!(fits(f, max_len), "{strategy}: a {}-byte fragment (at most {max_len})", f.len());
            }
            i += 1;
            let seq = p.tcp().expect("the first fragment has the TCP header").seq;
            (i64::from(seq.wrapping_sub(start) as i32), [p.payload(), second.payload()].concat())
        } else if fuzzing::is_real(p, real) {
            assert!(fits(p, max_len), "{strategy}: a {}-byte real segment (at most {max_len})", p.len());
            let seq = p.tcp().expect("TCP").seq;
            (i64::from(seq.wrapping_sub(start) as i32), p.payload().to_vec())
        } else {
            i += 1;
            continue;
        };
        i += 1;
        // A seqovl segment starts early, with decoy bytes the server drops.
        let decoy = usize::try_from(-offset).unwrap_or(0);
        assert!(
            decoy == 0 || position.rel_seq == 1,
            "{strategy}: a {decoy}-byte decoy in front of a flight at {position:?}"
        );
        let from = usize::try_from(offset).unwrap_or(0);
        let real_bytes = data.get(decoy..).unwrap_or_default();
        let to = from + real_bytes.len();
        assert!(to <= stream.len(), "{strategy}: real bytes past the stream");
        assert_eq!(real_bytes, &stream[from..to], "{strategy}: a real segment with other bytes");
        assert!(!crosses(bounds, from, to), "{strategy}: real bytes {from}..{to} cross a boundary of {bounds:?}");
        for (k, s) in seen[from..to].iter_mut().enumerate() {
            assert!(!*s, "{strategy}: byte {} is sent twice", from + k);
            *s = true;
        }
    }
    let missing = seen.iter().position(|&s| !s);
    assert!(missing.is_none(), "{strategy}: byte {missing:?} of the stream is never sent");
}

// ---------------------------------------------------------------------------
// QUIC Initial groups (`initials`)

/// Header of [`engine_initials`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InitialsHeader {
    /// Operations after the header (modulo [`MAX_OPS`] + 1).
    pub ops: u8,
    /// Datagrams after the operations, minus one (low two bits). Every one
    /// but the last has a little-endian `u16` length before it.
    pub datagrams: u8,
}

impl InitialsHeader {
    pub fn to_bytes(self) -> Vec<u8> {
        vec![self.ops, self.datagrams]
    }
}

/// One operation of [`engine_initials`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InitialOp {
    /// Low three bits: what to do (see [`engine_initials`]). Bit 4: which
    /// of two flows. Bits 5-7: how a group is decided (pass, drop, desync).
    pub kind: u8,
    /// Which datagram; a time step; which earlier packet.
    pub arg: u16,
}

impl InitialOp {
    pub const SEND: u8 = 0;
    pub const AGAIN: u8 = 4;
    pub const EXPIRE: u8 = 5;
    pub const EXPIRE_DONE: u8 = 6;
    pub const WAIT: u8 = 7;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![self.kind];
        out.extend_from_slice(&self.arg.to_le_bytes());
        out
    }
}

/// A group of Initials, as the model sees it.
struct Group {
    packets: Vec<usize>,
    since: Duration,
}

type GroupKey = (u8, Vec<u8>);

/// Client Initial datagrams (encrypted, as captured) sent in any order and
/// repeated on two flows through the engine's grouping, which is decided
/// the way the pipeline decides it. Input: an [`InitialsHeader`], `ops`
/// [`InitialOp`]s, then the datagrams.
///
/// Operations (low three bits of `kind`): 0-3 send datagram `arg` (a new
/// packet each time); 4 sends an earlier packet again, byte for byte; 5
/// lets `arg` ms pass and expires held groups; 6 lets `arg` seconds pass
/// (modulo 120) and expires decided groups; 7 lets `arg` ms pass.
///
/// Checked: every datagram is decided on at once, swallowed as a copy of a
/// held one, or held and later released once, unchanged and in order (or
/// decided on with its group); only an incomplete hello (or a later piece
/// of one, ahead of its start) starts a group; a
/// complete group's hello has a name or is whole and is what the group's
/// datagrams make together; later Initials follow the group's decision;
/// holds end on their deadline; groups pushed out to make room for another
/// (a full shard, or a source past its share) were held, and go out
/// unchanged and in order.
pub fn engine_initials(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let header = InitialsHeader::arbitrary(&mut u).unwrap_or_default();
    let ops: Vec<InitialOp> = (0..usize::from(header.ops) % (MAX_OPS + 1))
        .map(|_| InitialOp::arbitrary(&mut u).unwrap_or_default())
        .collect();
    let datagrams = chunks(&mut u, usize::from(header.datagrams % 4) + 1);

    let initials = Initials::default();
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let mut sent: Vec<Packet> = Vec::new();
    let mut fates: Vec<Fate> = Vec::new();
    let mut groups: HashMap<GroupKey, Group> = HashMap::new();
    let mut decided: HashMap<GroupKey, Outcome> = HashMap::new();

    for (index, op) in ops.iter().enumerate() {
        let flow = (op.kind >> 4) & 1;
        let outcome = [Outcome::Pass, Outcome::Drop, Outcome::Desync][usize::from(op.kind >> 5) % 3];
        let packet = match op.kind & 7 {
            InitialOp::AGAIN => match sent.get(usize::from(op.arg) % sent.len().max(1)) {
                Some(p) => p.clone(),
                None => continue,
            },
            InitialOp::EXPIRE => {
                elapsed += Duration::from_millis(u64::from(op.arg));
                let (count, released) = initials.expire(start + elapsed);
                assert_eq!(count, released.len());
                for originals in released {
                    released_group(&mut groups, &originals, &sent, &mut fates);
                }
                for group in groups.values() {
                    assert!(group.since + HOLD_TIMEOUT > elapsed, "a group held past its deadline stays held");
                }
                check_group_deadline(&initials, &groups, start);
                continue;
            }
            InitialOp::EXPIRE_DONE => {
                elapsed += Duration::from_secs(u64::from(op.arg) % 120);
                initials.expire_done(start + elapsed);
                continue;
            }
            InitialOp::WAIT => {
                elapsed += Duration::from_millis(u64::from(op.arg));
                continue;
            }
            _ => {
                let datagram = datagrams[usize::from(op.arg) % datagrams.len()];
                let client: SocketAddr = format!("10.0.0.2:{}", 50_000 + u16::from(flow)).parse().unwrap();
                UdpPacketBuilder::new(client, "203.0.113.9:443".parse().unwrap())
                    .ttl(64)
                    .ip_id(index as u16)
                    .payload(&datagram[..datagram.len().min(60_000)])
                    .build()
            }
        };
        // The flow of the packet (a repeat may be another flow's).
        let flow = (packet.src().port() - 50_000) as u8;
        let now = start + elapsed;
        let i = sent.len();
        sent.push(packet.clone());
        fates.push(Fate::Sent);
        let Some((info, step)) = initials.step(&packet, now) else { continue };
        let key: GroupKey = (flow, info.dcid.clone());
        // An incomplete hello, or a later piece of one ahead of its start.
        let incomplete = info.sni.is_none()
            && match &info.client_hello {
                Some(hello) => !hello.complete,
                None => quic::is_hello_continuation(packet.payload()),
            };
        // Groups pushed out to make room for this datagram's: other groups,
        // which go out unchanged, as on a timeout.
        let step = match step {
            InitialStep::Evict(pushed_out) => {
                assert!(!pushed_out.is_empty(), "nothing pushed out");
                let had = groups.contains_key(&key);
                for originals in &pushed_out {
                    released_group(&mut groups, originals, &sent, &mut fates);
                }
                assert_eq!(groups.contains_key(&key), had, "pushed out the group that made room");
                InitialStep::Held
            }
            step => step,
        };
        match step {
            InitialStep::Evict(_) => unreachable!("handled above"),
            InitialStep::Alone => {
                assert!(!groups.contains_key(&key), "decided alone while its group is held");
                assert!(!incomplete, "an incomplete hello is decided alone");
                initials.record(&packet, &info.dcid, outcome, info.sni.clone(), now);
                decided.insert(key, outcome);
            }
            InitialStep::Again { sni } => {
                assert!(!groups.contains_key(&key), "decided again while its group is held");
                assert!(info.client_hello.is_some(), "a datagram without a hello is decided again");
                assert!(decided.contains_key(&key), "decided again, but never decided");
                if info.sni.is_some() {
                    assert_eq!(sni, info.sni, "a name of its own is replaced");
                }
                initials.record(&packet, &info.dcid, outcome, sni, now);
                decided.insert(key, outcome);
            }
            InitialStep::Follow(followed) => {
                assert!(!groups.contains_key(&key), "follows a decision while its group is held");
                assert!(info.client_hello.is_none(), "a hello follows an earlier decision");
                assert_eq!(decided.get(&key), Some(&followed), "follows a decision that was not made");
            }
            InitialStep::Held => {
                fates[i] = Fate::Held;
                match groups.get_mut(&key) {
                    Some(group) if group.packets.iter().any(|&k| sent[k].as_bytes() == packet.as_bytes()) => {
                        fates[i] = Fate::Swallowed;
                    }
                    Some(group) => group.packets.push(i),
                    None => {
                        assert!(incomplete, "held a datagram whose hello is not incomplete");
                        groups.insert(key, Group { packets: vec![i], since: elapsed });
                    }
                }
            }
            InitialStep::Complete { datagrams: originals, info: group_info } => {
                let group = groups.remove(&key).expect("a group completed with nothing held");
                let expected: Vec<&Packet> = group.packets.iter().map(|&k| &sent[k]).chain([&packet]).collect();
                assert_originals(&originals, &expected, "complete group");
                group.packets.iter().for_each(|&k| fates[k] = Fate::Done);
                fates[i] = Fate::Done;
                let hello_whole = group_info.client_hello.as_ref().is_some_and(|h| h.complete);
                assert!(group_info.sni.is_some() || hello_whole, "a group is complete without a name");
                assert_eq!(group_info.dcid, info.dcid, "a group decided under another connection ID");
                assert_eq!(
                    Some(&*group_info),
                    group_parse(&expected).as_ref(),
                    "the group's hello is not its datagrams'"
                );
                initials.record(&packet, &group_info.dcid, outcome, group_info.sni.clone(), now);
                decided.insert(key, outcome);
            }
            InitialStep::Release(originals) => {
                let group = groups.remove(&key).expect("a release with nothing held");
                let expected: Vec<&Packet> = group.packets.iter().map(|&k| &sent[k]).chain([&packet]).collect();
                assert_originals(&originals, &expected, "released group");
                assert!(originals.len() > 1);
                group.packets.iter().for_each(|&k| fates[k] = Fate::Done);
                fates[i] = Fate::Done;
            }
        }
        check_group_deadline(&initials, &groups, start);
    }

    let (count, released) = initials.flush();
    assert_eq!(count, released.len());
    for originals in released {
        released_group(&mut groups, &originals, &sent, &mut fates);
    }
    assert!(groups.is_empty(), "flush kept a group");
    assert!(fates.iter().all(|&f| f != Fate::Held), "a held datagram was never sent");
}

/// What a group's datagrams make together, as the grouping reads them
/// (leaving out datagrams that do not decrypt).
fn group_parse(packets: &[&Packet]) -> Option<quic::QuicInitialInfo> {
    let all: Vec<&[u8]> = packets.iter().map(|p| p.payload()).collect();
    quic::parse_initials(&all).ok().or_else(|| {
        let good: Vec<&[u8]> = all.into_iter().filter(|d| quic::parse_initial(d).is_ok()).collect();
        if good.is_empty() { None } else { quic::parse_initials(&good).ok() }
    })
}

fn released_group(groups: &mut HashMap<GroupKey, Group>, originals: &Originals, sent: &[Packet], fates: &mut [Fate]) {
    let key = groups
        .iter()
        .find(|(_, g)| {
            g.packets.len() == originals.len()
                && g.packets.iter().zip(originals).all(|(&k, o)| sent[k].as_bytes() == o.as_slice())
        })
        .map(|(key, _)| key.clone())
        .unwrap_or_else(|| panic!("released {} datagrams that are not a held group", originals.len()));
    let group = groups.remove(&key).expect("found above");
    group.packets.iter().for_each(|&k| fates[k] = Fate::Done);
}

fn check_group_deadline(initials: &Initials, groups: &HashMap<GroupKey, Group>, start: Instant) {
    let expected = groups.values().map(|g| start + g.since + HOLD_TIMEOUT).min();
    assert_eq!(initials.next_deadline(), expected, "the group deadline is not the first datagram's");
}

// ---------------------------------------------------------------------------
// DNS redirect

/// Header of [`engine_dns`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsHeader {
    /// An IPv6 upstream is configured.
    pub v6_upstream: bool,
    /// This machine has a route to it, at first.
    pub v6_route: bool,
    /// Operations after the header (modulo [`MAX_OPS`] + 1).
    pub ops: u8,
}

impl DnsHeader {
    pub fn to_bytes(self) -> Vec<u8> {
        vec![u8::from(self.v6_upstream), u8::from(self.v6_route), self.ops]
    }
}

/// One operation of [`engine_dns`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsOp {
    /// Low three bits: what to do (see [`engine_dns`]). Bit 3: a query to
    /// another port than 53 (`arg`). Bit 4: a query with the QR bit as it
    /// is in the message, not cleared. Bit 5: `arg % 16` seconds pass first.
    /// Bit 6: an answer of the message's header alone, its record counts
    /// zeroed (an error answer without the question, with an rcode). Bit 7:
    /// an answer damaged on its way (its UDP checksum broken).
    pub kind: u8,
    /// Which client (two IPv4, two global IPv6 sockets; then a link-local
    /// and a unique-local IPv6 one and an IPv4 link-local one, which cannot
    /// reach the upstream).
    pub client: u8,
    /// Which server of the client's family.
    pub server: u8,
    /// Transaction id.
    pub id: u16,
    pub arg: u16,
}

impl DnsOp {
    pub const QUERY: u8 = 0;
    pub const REPLY: u8 = 3;
    pub const SPOOFED: u8 = 5;
    pub const EXPIRE: u8 = 6;
    pub const ROUTE: u8 = 7;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![self.kind, self.client, self.server];
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.arg.to_le_bytes());
        out
    }
}

const UPSTREAM: &str = "77.88.8.8:1253";
const UPSTREAM_V6: &str = "[2a02:6b8::feed:ff]:1253";
const DNS_TTL: Duration = Duration::from_secs(10);

/// What [`engine_dns`] expects of one upstream's health, in time since the
/// start (the rules of `fastdpi_engine::dns`, "Upstream health").
#[derive(Debug, Default)]
struct HealthModel {
    /// Queries lost in a row with nothing heard from the upstream since.
    lost: u32,
    answered: Option<Duration>,
    paused_until: Option<Duration>,
    probed: Option<Duration>,
    pauses: u64,
}

impl HealthModel {
    fn paused(&self, at: Duration) -> bool {
        self.paused_until.is_some_and(|until| at < until)
    }

    fn pause(&mut self, at: Duration) {
        self.lost = 0;
        self.paused_until = Some(at + PAUSE);
        self.pauses += 1;
    }

    /// An answer from the upstream to a query in flight, or a test query
    /// it answered.
    fn alive(&mut self, at: Duration) {
        self.lost = 0;
        self.answered = Some(self.answered.map_or(at, |a| a.max(at)));
        self.paused_until = None;
    }

    fn lose(&mut self, lost: u32, at: Duration) {
        if lost > 0 && !self.paused(at) {
            self.lost += lost;
            if self.lost >= STRIKES {
                self.pause(at);
            }
        }
    }

    /// A test query that got no answer.
    fn unanswered(&mut self, at: Duration) {
        // Answered since the test query left: the test query got lost.
        if self.answered.is_some_and(|a| self.probed.is_some_and(|p| a >= p)) {
            return;
        }
        if self.paused(at) {
            self.paused_until = Some(at + PAUSE);
        } else {
            self.pause(at);
        }
    }
}

/// What doh mode gives a client back for its query `message` (with id
/// 0x5EED) when the DoH server answers with `message` as a response (id 0,
/// QR set): a response with the client's id that echoes the question asked
/// (or is an error without a question) and fits what the client takes over
/// UDP (512 bytes, or the EDNS size it advertises, at most
/// `MAX_UDP_ANSWER`), or nothing.
fn check_doh_answer(message: &[u8]) {
    use fastdpi_engine::dns::doh::{MAX_UDP_ANSWER, answer};
    if message.len() < 3 {
        return;
    }
    let mut query = message.to_vec();
    query[..2].copy_from_slice(&0x5EEDu16.to_be_bytes());
    query[2] &= 0x7F;
    let mut response = message.to_vec();
    response[..2].copy_from_slice(&[0, 0]);
    response[2] |= 0x80;
    let Ok(given) = answer(&query, &response) else { return };
    assert!(matches!(dns::parse_header(&given), Some((0x5EED, true, _))), "{given:?}");
    let question = |m: &[u8]| dns::parse_question(m).map(|q| (q.qname, q.qtype, q.qclass)).ok();
    let bare_error = dns::parse_header(&given).is_some_and(|(_, _, rcode)| rcode != 0) && given[4..6] == [0, 0];
    if !bare_error {
        assert_eq!(question(&given), question(&query), "the answer echoes another question");
    }
    let size = dns::extensions(&query).ok().and_then(|e| e.udp_size).map(|(size, _)| size.clamp(512, MAX_UDP_ANSWER));
    assert!(given.len() <= usize::from(size.unwrap_or(512)), "{} bytes for a client taking {size:?}", given.len());
}

/// DNS queries and answers through the redirector: queries from seven
/// clients to their servers, answers from the upstream and from others,
/// IPv6 routes coming and going, time passing. Input: a [`DnsHeader`],
/// `ops` [`DnsOp`]s, then a DNS message used as every query (with the op's
/// id) and, with the QR bit set, as every answer.
///
/// Operations (low three bits of `kind`): 0-2 a query; 3-4 an answer from
/// the upstream; 5 an answer from the server the client asked (not
/// redirected, must be left alone); 6 lets `arg` ms pass and expires
/// queries; 7 sets the IPv6 route (`arg & 1`), or with `arg & 2` takes the
/// test queries due and reports one to the IPv4 upstream (IPv6 with
/// `arg & 4`) as answered (`arg & 1`) or not.
///
/// Checked: a redirected query goes to the upstream of its family,
/// unchanged otherwise, and only when it is a query to port 53 from a
/// source that can reach the upstream (not a link-local or unique-local
/// one) (and for IPv6, while the IPv6 upstream is in use); a query the
/// pipeline would redirect (one that parses) is; an answer from the upstream is restored
/// to the address and port the client asked, unchanged otherwise, only for
/// a query in flight and within the timeout (of the client's queries with
/// its id, one per server asked, the one asked longest ago that it answers), only when it echoes the
/// query's question or is an error without one, never twice, and never when
/// its checksum is bad (such an answer answers nothing: it is passed on as it
/// came); an answer in time for a query in flight is never lost; nothing else
/// is touched. Each
/// upstream's redirect pauses (its queries are left alone) after
/// [`STRIKES`] queries in a row expire with no answer from it since they
/// left, or a test query it does not answer, for [`PAUSE`], and resumes on
/// an answer from it to a query in flight or a test query it answers
/// (never on a reply that answers no query); test queries are due once per
/// upstream in use, then every [`PROBE_EVERY`] while paused (see
/// [`HealthModel`]). And doh mode's answer to the message, see
/// [`check_doh_answer`].
pub fn engine_dns(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let header = DnsHeader::arbitrary(&mut u).unwrap_or_default();
    let ops: Vec<DnsOp> =
        (0..usize::from(header.ops) % (MAX_OPS + 1)).map(|_| DnsOp::arbitrary(&mut u).unwrap_or_default()).collect();
    let message = u.take_rest();
    let message = &message[..message.len().min(1400)];
    check_doh_answer(message);

    let upstream: SocketAddr = UPSTREAM.parse().unwrap();
    let upstream_v6: SocketAddr = UPSTREAM_V6.parse().unwrap();
    let dns_redirector = DnsRedirector::new(upstream, header.v6_upstream.then_some(upstream_v6), DNS_TTL);
    let mut route = header.v6_route;
    dns_redirector.set_v6_route(route);
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    // (client, id) → for each server it asked, the one asked longest ago
    // first: (server, when, its question if it parses).
    type Question = Option<(String, u16, u16)>;
    type Asked = (SocketAddr, Duration, Question);
    let question_of =
        |payload: &[u8]| -> Question { dns::parse_question(payload).ok().map(|q| (q.qname, q.qtype, q.qclass)) };
    let mut pending: HashMap<(SocketAddr, u16), Vec<Asked>> = HashMap::new();
    let mut health = [HealthModel::default(), HealthModel::default()];
    // The upstream of a family is configured and (IPv6) has a route.
    let reachable = |family: usize, route: bool| family == 0 || (header.v6_upstream && route);
    // The last three cannot reach the upstream: Windows asks a link-local
    // or unique-local resolver from such an address (RFC 6724, rule 2), and
    // no router forwards it to a global one; nor an IPv4 link-local one.
    let clients: [SocketAddr; 7] = [
        "10.0.0.2:50000",
        "10.0.0.3:50000",
        "[2001:db8::2]:50000",
        "[2001:db8::2]:50001",
        "[fe80::2]:50000",
        "[fd00::2]:50000",
        "169.254.7.2:50000",
    ]
    .map(|a| a.parse().unwrap());
    let reaches_upstream = |client: SocketAddr| clients[..4].contains(&client);
    let servers: [[SocketAddr; 2]; 2] = [
        ["192.168.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()],
        ["[fe80::1]:53".parse().unwrap(), "[2001:4860:4860::8888]:53".parse().unwrap()],
    ];

    for op in &ops {
        if op.kind & 0x20 != 0 {
            elapsed += Duration::from_secs(u64::from(op.arg % 16));
        }
        let now = start + elapsed;
        let client = clients[usize::from(op.client) % clients.len()];
        let family = usize::from(client.is_ipv6());
        let server = servers[family][usize::from(op.server) % 2];
        let with_id = |response: bool| {
            let mut m = message.to_vec();
            if let Some(id) = m.get_mut(..2) {
                id.copy_from_slice(&op.id.to_be_bytes());
            }
            if let Some(flags) = m.get_mut(2) {
                if response {
                    *flags |= 0x80;
                } else if op.kind & 0x10 == 0 {
                    *flags &= 0x7f;
                }
            }
            m
        };
        match op.kind & 7 {
            0..=2 => {
                let port = if op.kind & 0x08 != 0 { op.arg } else { 53 };
                let query =
                    UdpPacketBuilder::new(client, SocketAddr::new(server.ip(), port)).payload(with_id(false)).build();
                let v6_active = dns_redirector.v6_active(now);
                let usable = reachable(family, route) && !health[family].paused(elapsed) && reaches_upstream(client);
                let is_query = dns::parse_header(query.payload()).is_some_and(|(_, response, _)| !response);
                match dns_redirector.redirect_query(&query, now) {
                    Some(redirected) => {
                        assert!(port == 53 && is_query, "redirected what is not a DNS query");
                        assert!(usable, "a query redirected to a paused or unreachable upstream");
                        let to = if client.is_ipv4() {
                            upstream
                        } else {
                            assert!(header.v6_upstream && v6_active, "an IPv6 query redirected while IPv6 is off");
                            upstream_v6
                        };
                        assert_eq!(redirected.dst(), to, "a query went to another server than the upstream");
                        assert_eq!(redirected.src(), query.src());
                        // Only the advertised EDNS UDP size may change: the
                        // engine caps it (unsigned messages only) so that
                        // answers are not fragmented.
                        let mut expected = query.payload().to_vec();
                        let _ = dns::clamp_udp_payload_size(&mut expected, fastdpi_engine::dns::EDNS_UDP_SIZE);
                        assert_eq!(redirected.payload(), &expected[..], "a redirected query was changed");
                        let changed = query.payload().iter().zip(redirected.payload()).filter(|(a, b)| a != b).count();
                        assert!(changed <= 2, "a redirected query was changed beyond its EDNS size");
                        assert!(redirected.verify_checksums(), "a redirected query has a bad checksum");
                        assert_eq!(fastdpi_packet::parse(redirected.as_bytes()).as_ref(), Ok(redirected.info()));
                        // Asked again: the query waits as sent now.
                        let queries = pending.entry((client, op.id)).or_default();
                        queries.retain(|(asked, _, _)| *asked != query.dst());
                        if queries.len() >= SERVERS_PER_ID {
                            queries.remove(0);
                        }
                        queries.push((query.dst(), elapsed, question_of(query.payload())));
                    }
                    None => {
                        let parses = dns::parse_query(query.payload()).is_ok();
                        assert!(!(port == 53 && parses && usable), "a query that parses was not redirected");
                    }
                }
            }
            3..=5 => {
                let spoofed = op.kind & 7 == DnsOp::SPOOFED;
                let from = if spoofed { server } else { [upstream, upstream_v6][family] };
                let mut payload = with_id(true);
                if op.kind & 0x40 != 0 && payload.len() >= 12 {
                    payload.truncate(12);
                    payload[4..].fill(0);
                }
                let mut answer = UdpPacketBuilder::new(from, client).payload(payload).build();
                let damaged = op.kind & 0x80 != 0;
                if damaged {
                    answer.corrupt_transport_checksum();
                }
                // A damaged answer is no answer: it leaves its query pending
                // and says nothing about the upstream.
                let from_upstream = !damaged && (from == upstream || (header.v6_upstream && from == upstream_v6));
                // An answer takes a query off the table only when it is a
                // response that echoes the query's question (when the query
                // had one that parses), or an error with no question (RFC
                // 1035 allows one); anything else leaves it pending. Of the
                // client's queries with the id (one per server asked), it
                // answers the one asked longest ago that it matches.
                let key = (client, op.id);
                let bare_error = dns::parse_header(answer.payload()).is_some_and(|(_, _, rcode)| rcode != 0)
                    && answer.payload()[4..6] == [0, 0];
                let response =
                    from_upstream && dns::parse_header(answer.payload()).is_some_and(|(_, response, _)| response);
                let matches = |(_, _, asked): &Asked| {
                    response && (asked.is_none() || bare_error || *asked == question_of(answer.payload()))
                };
                let in_time = |(_, at, _): &Asked| elapsed - *at <= DNS_TTL;
                let parses = from_upstream && dns::parse_header(answer.payload()).is_some();
                let mut answers = false;
                let mut entry = None;
                if let Some(queries) = pending.get_mut(&key).filter(|_| parses) {
                    answers = queries.iter().any(matches);
                    entry = queries.iter().position(|q| matches(q) && in_time(q)).map(|i| queries.remove(i));
                    // A reply for queries that are too old takes them off
                    // the table whatever it says.
                    queries.retain(in_time);
                    if queries.is_empty() {
                        pending.remove(&key);
                    }
                }
                // Only an answer to a query in flight (a late one too) shows
                // the upstream is there: anyone can send from its address.
                if answers {
                    health[family].alive(elapsed);
                }
                match dns_redirector.restore_reply(&answer, now) {
                    Some(restored) => {
                        assert!(!spoofed, "an answer from another server than the upstream was rewritten");
                        assert!(!damaged, "an answer with a bad checksum was given a valid one");
                        let (asked, at, _) = entry.expect("an answer restored for no query in flight");
                        assert!(elapsed - at <= DNS_TTL, "a late answer was restored");
                        assert_eq!(restored.src(), asked, "an answer is not restored to the server the client asked");
                        assert_eq!(restored.dst(), answer.dst());
                        assert_eq!(restored.payload(), answer.payload(), "a restored answer was changed");
                        assert!(restored.verify_checksums(), "a restored answer has a bad checksum");
                        assert_eq!(fastdpi_packet::parse(restored.as_bytes()).as_ref(), Ok(restored.info()));
                    }
                    None => {
                        assert!(entry.is_none(), "an answer in time for a query in flight was lost");
                    }
                }
            }
            DnsOp::EXPIRE => {
                elapsed += Duration::from_millis(u64::from(op.arg));
                dns_redirector.expire(start + elapsed);
                let mut lost = [0u32; 2];
                pending.retain(|(client, _), queries| {
                    queries.retain(|(_, at, _)| {
                        let keep = elapsed - *at <= DNS_TTL;
                        let family = usize::from(client.is_ipv6());
                        lost[family] += u32::from(!keep && health[family].answered.is_none_or(|a| a < *at));
                        keep
                    });
                    !queries.is_empty()
                });
                for (family, lost) in lost.into_iter().enumerate() {
                    health[family].lose(lost, elapsed);
                }
            }
            _ if op.arg & 2 != 0 => {
                let expected: Vec<SocketAddr> = (0..2)
                    .filter(|&family| reachable(family, route))
                    .filter(|&family| {
                        let h = &mut health[family];
                        let due = h.probed.is_none_or(|at| h.paused(elapsed) && elapsed - at >= PROBE_EVERY);
                        if due {
                            h.probed = Some(elapsed);
                        }
                        due
                    })
                    .map(|family| [upstream, upstream_v6][family])
                    .collect();
                assert_eq!(dns_redirector.probes_due(now), expected, "other test queries are due");
                let family = usize::from(op.arg & 4 != 0);
                let answered = op.arg & 1 == 1;
                dns_redirector.probed([upstream, upstream_v6][family], answered, now);
                if family == 0 || header.v6_upstream {
                    if answered {
                        health[family].alive(elapsed);
                    } else {
                        health[family].unanswered(elapsed);
                    }
                }
            }
            _ => {
                let wanted = op.arg & 1 == 1;
                assert_eq!(dns_redirector.set_v6_route(wanted), wanted != route, "set_v6_route misreports a change");
                route = wanted;
                if !route {
                    assert!(!dns_redirector.v6_active(now), "IPv6 is redirected without a route");
                }
            }
        }
        let in_flight = pending.values().map(Vec::len).sum::<usize>();
        assert!(dns_redirector.pending() >= in_flight, "a query in flight was forgotten");
        let now = start + elapsed;
        let active = |family: usize| reachable(family, route) && !health[family].paused(elapsed);
        assert_eq!(dns_redirector.v4_active(now), active(0), "IPv4 redirection is not as expected: {health:?}");
        assert_eq!(dns_redirector.v6_active(now), active(1), "IPv6 redirection is not as expected: {health:?}");
        let paused: Vec<SocketAddr> = (0..2)
            .filter(|&family| (family == 0 || header.v6_upstream) && health[family].paused(elapsed))
            .map(|family| [upstream, upstream_v6][family])
            .collect();
        assert_eq!(dns_redirector.paused_upstreams(now), paused, "other upstreams are paused");
        assert_eq!(dns_redirector.pauses(), health.iter().map(|h| h.pauses).sum::<u64>(), "pauses miscounted");
    }
}

// ---------------------------------------------------------------------------
// The whole packet path (`pipeline`)

/// The built-in profiles [`engine_pipeline`] runs under: every kind of plan
/// at their first level (fakes by TTL, MD5 signature, bad sequence and
/// checksum, splits and disorder, HTTP Host tampering, QUIC blocking, the
/// DNS redirect), all in the global scope.
pub const PIPELINE_PROFILES: &[&str] = &["default", "turkey", "aggressive", "minimal", "universal"];

/// Header of [`engine_pipeline`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PipelineHeader {
    /// Low seven bits: which of [`PIPELINE_PROFILES`]. Bit 7: with
    /// `advanced.drop-passive-dpi` on.
    pub profile: u8,
    /// Operations after the header (modulo [`MAX_OPS`] + 1).
    pub ops: u8,
    pub ipv6: bool,
}

impl PipelineHeader {
    pub fn to_bytes(self) -> Vec<u8> {
        vec![self.profile, self.ops, u8::from(self.ipv6)]
    }
}

/// One operation of [`engine_pipeline`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketOp {
    /// Low nibble: what to do (see [`engine_pipeline`]). Bits 4-5: which
    /// of four connections of the kind. Bit 6: TLS or HTTP connection, the
    /// first or second QUIC datagram, another DNS server; for a raw packet,
    /// inbound. Bit 7: the first packet the engine builds for it cannot be
    /// sent, so the runtime sends the fallback after the rest; for a
    /// sniffed packet, the client's rather than the server's.
    pub kind: u8,
    pub at: u16,
    pub len: u16,
}

impl PacketOp {
    pub const TLS: u8 = 0;
    pub const HTTP: u8 = 2;
    pub const AGAIN: u8 = 4;
    pub const SYN_ACK: u8 = 5;
    pub const FROM_SERVER: u8 = 6;
    pub const QUIC: u8 = 7;
    pub const DNS_QUERY: u8 = 8;
    pub const DNS_ANSWER: u8 = 9;
    pub const RAW: u8 = 10;
    pub const EXPIRE: u8 = 11;
    pub const EXPIRE_DONE: u8 = 12;
    pub const WAIT: u8 = 13;
    pub const SNIFFED: u8 = 15;
    /// Flag: the first packet built for it cannot be sent.
    pub const FAIL: u8 = 0x80;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![self.kind];
        out.extend_from_slice(&self.at.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out
    }
}

/// The client's first sequence number on every connection, and the
/// server's (its SYN-ACK acknowledges the one, the client's segments the
/// other).
const CLIENT_ISN: u32 = 0x1000_0000;
const SERVER_ISN: u32 = 0x7000_0000;
const CLIENT_TTL: u8 = 128;
/// Longest segment or datagram the operations send.
const MAX_SEGMENT: usize = 60_000;
/// Real data of a planned packet at least this long cannot be a fake by
/// chance (a fake hello starts like the real one).
const SURELY_REAL: usize = 64;

/// A client TCP connection as the model sees it.
struct Connection {
    client: SocketAddr,
    server: SocketAddr,
    stream: Vec<u8>,
    /// Bytes the client sent, at least once.
    sent: Vec<bool>,
    /// Bytes that went out in a packet the server takes.
    delivered: Vec<bool>,
    /// What the server got of each byte first: every later copy must be the
    /// same, or its stream mixes two versions (a retransmission of bytes a
    /// strategy edited).
    received: Vec<Option<u8>>,
    /// Bytes a strategy may change: the Host header lines of the requests
    /// the engine may take for flights (see [`mark_host_lines`]).
    loose: Vec<bool>,
    /// Where the engine's first flight on the connection starts: where it
    /// starts following its requests (HTTP only).
    origin: Option<usize>,
    /// When a packet of it was last sent, and whether the engine may have
    /// forgotten the connection since.
    last_seen: Duration,
    forgotten: bool,
    /// A packet of it was dropped on purpose.
    dropped: bool,
    /// A raw packet of the operations claimed to be of this connection:
    /// what it carries is not the model's.
    tainted: bool,
}

/// A client QUIC (UDP) flow as the model sees it.
struct Datagrams {
    client: SocketAddr,
    server: SocketAddr,
    /// Payloads sent, and whether each went out.
    sent: Vec<(Vec<u8>, bool)>,
    dropped: bool,
    tainted: bool,
}

/// Marks in `loose` the Host header lines (from `Host:` to the end of the
/// line), which `hostcase`, `hostmixcase` and `hostspace` change, of the
/// requests in `stream` from one at `from` on that start where the one
/// before ends (`http::RequestFraming`): the engine takes a request for a
/// flight nowhere else, so a body that looks like a request keeps its bytes.
fn mark_host_lines(stream: &[u8], from: usize, loose: &mut [bool]) {
    let mut requests = http::RequestFraming::new();
    for at in from..=stream.len() {
        let rest = &stream[at..];
        if requests.at_request_start()
            && let Ok(info) = http::parse_request(rest)
            && let Some(line) = info.host_line_offset.map(|line| at + line)
        {
            let end = stream[line..].iter().position(|&b| b == b'\n').map_or(stream.len(), |n| line + n);
            loose[line..end].iter_mut().for_each(|b| *b = true);
        }
        requests.feed(&stream[at..stream.len().min(at + 1)]);
        if requests.is_lost() {
            break;
        }
    }
}

/// Whether the engine takes an HTTP segment carrying `payload` for the
/// start of a flight that it remembers once done: a request with its Host
/// line or the end of its head, or one whose request line, when complete,
/// names an HTTP version.
fn starts_request(payload: &[u8]) -> bool {
    let Ok(request) = http::parse_request(payload) else { return false };
    let line = payload.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    request.host.is_some()
        || request.headers_end.is_some()
        || !payload.contains(&b'\n')
        || line.rsplit(|&b| b == b' ').next().is_some_and(|v| v.starts_with(b"HTTP/"))
}

fn load_profiles() -> &'static [fastdpi_config::Profile] {
    static PROFILES: OnceLock<Vec<fastdpi_config::Profile>> = OnceLock::new();
    PROFILES.get_or_init(|| {
        let root = std::env::temp_dir().join("fastdpi-fuzz-unused");
        let store = fastdpi_config::ProfileStore::new(fastdpi_config::Paths::with_root(root));
        PIPELINE_PROFILES.iter().map(|name| store.load(name).expect("a built-in profile loads")).collect()
    })
}

/// Raw packets in both directions through the engine's whole per-packet
/// processing (`Pipeline::process`) under a built-in profile: TCP
/// connections carrying a TLS and an HTTP first flight in segments of any
/// size, in any order, repeated; the server's SYN-ACKs and other packets
/// (resets, redirects); QUIC Initials; DNS queries and answers; arbitrary
/// packets; time passing. Input: a [`PipelineHeader`], `ops`
/// [`PacketOp`]s, then six chunks (each but the last after a little-endian
/// `u16` length): the TLS stream, the HTTP stream, two QUIC datagrams, a
/// DNS message, and bytes for raw packets.
///
/// Operations (low nibble of `kind`): 0-1 and 14 send `stream[at..at +
/// len]` of a TLS connection, 2-3 of an HTTP one, at its place; 4 sends an
/// earlier outbound segment again; 5 a SYN-ACK of a connection (TTL `at`);
/// 6 a packet from its server (TCP flags `len`, the first `at` raw bytes as
/// payload); 7 a QUIC datagram; 8 the DNS message as a query, 9 as an
/// answer from the profile's upstream; 10 `raw[at..at + len]` as a packet;
/// 11 lets `at` ms pass and expires what is held; 12 lets `at` seconds pass
/// (modulo 300) and expires finished flows; 13 lets `at` ms pass; 15 a
/// packet of a connection seen on the sniff handle (`Pipeline::on_sniffed`,
/// which feeds auto mode and the hop cache), from its server or (bit 7) its
/// client, with TCP flags the low byte of `len`, IPv4 identification its
/// high byte and the first `at` raw bytes as payload.
///
/// Checked: nothing panics; every packet the engine builds parses as what
/// it is; a drop is counted; nothing inbound is held; what the engine holds
/// goes out by its deadline and on a flush; no packet that the server would
/// take (the client's TTL and TCP header, valid checksums, in sequence)
/// carries other bytes than the client's at their place (but for the Host
/// lines of HTTP requests that start where the request before ends, which
/// strategies may tamper with: never those of a request body), or bytes
/// the client has not sent; and the server never gets a byte in two
/// versions, Host lines included, whatever the client sends again and
/// whichever built packet cannot be sent (bit 7 of an operation; the
/// fallback follows), as long as the engine remembers the connection; a
/// planned packet with real data has valid checksums; every byte the client
/// sent on a connection, and every QUIC datagram, goes out in such a packet
/// unless something of the connection was dropped on purpose; a redirected
/// DNS query or a restored answer is the same message with valid checksums;
/// a segment the engine holds marks its connection urgent, so that under
/// overload its next segments do not pass a full worker queue unprocessed.
pub fn engine_pipeline(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let header = PipelineHeader::arbitrary(&mut u).unwrap_or_default();
    let ops: Vec<PacketOp> =
        (0..usize::from(header.ops) % (MAX_OPS + 1)).map(|_| PacketOp::arbitrary(&mut u).unwrap_or_default()).collect();
    let [tls_stream, http_stream, quic_one, quic_two, dns_message, raw] = chunks(&mut u, 6)[..] else {
        unreachable!("six chunks")
    };

    let profiles = load_profiles();
    let mut profile = profiles[usize::from(header.profile & 0x7f) % profiles.len()].clone();
    profile.advanced.drop_passive_dpi = header.profile & 0x80 != 0;
    let pipeline = fuzzing::Pipeline::new(&profile).expect("a built-in profile compiles");
    let events = pipeline.subscribe(4096);
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;

    let ip = |v4: &str, v6: &str, port: u16| -> SocketAddr {
        let ip = if header.ipv6 { v6 } else { v4 };
        SocketAddr::new(ip.parse().unwrap(), port)
    };
    let stream_of = |http: bool| if http { http_stream } else { tls_stream };
    let mut connections: Vec<Connection> = (0..8)
        .map(|i| {
            let http = i >= 4;
            let stream = stream_of(http)[..stream_of(http).len().min(MAX_SEGMENT)].to_vec();
            let port = if http { 80 } else { 443 };
            Connection {
                client: ip("10.0.0.2", "2001:db8::2", 50_000 + i as u16),
                server: ip("203.0.113.9", "2001:db8::9", port),
                sent: vec![false; stream.len()],
                delivered: vec![false; stream.len()],
                received: vec![None; stream.len()],
                loose: vec![false; stream.len()],
                stream,
                origin: None,
                last_seen: Duration::ZERO,
                forgotten: false,
                dropped: false,
                tainted: false,
            }
        })
        .collect();
    let mut quic_flows: Vec<Datagrams> = (0..4)
        .map(|i| Datagrams {
            client: ip("10.0.0.2", "2001:db8::2", 51_000 + i),
            server: ip("142.250.1.1", "2001:db8::443", 443),
            sent: Vec::new(),
            dropped: false,
            tainted: false,
        })
        .collect();
    let mut outbound: Vec<Packet> = Vec::new();

    for op in &ops {
        let which = usize::from((op.kind >> 4) & 3);
        let other = op.kind & 0x40 != 0;
        let now = start + elapsed;
        let (packet, is_outbound) = match op.kind & 0x0f {
            PacketOp::EXPIRE => {
                elapsed += Duration::from_millis(u64::from(op.at));
                let now = start + elapsed;
                for originals in pipeline.expire(now) {
                    let released: Vec<Packet> = originals.iter().filter_map(|o| Packet::from_slice(o).ok()).collect();
                    deliver(&released, &[], &mut connections, &mut quic_flows);
                }
                assert!(pipeline.next_deadline().is_none_or(|due| due > now), "held past its deadline");
                continue;
            }
            PacketOp::EXPIRE_DONE => {
                elapsed += Duration::from_secs(u64::from(op.at) % 300);
                pipeline.expire_done(start + elapsed);
                // A connection the engine forgot starts afresh at its next
                // flight. The engine may have seen it last up to a hold
                // timeout before its last packet (a flight held, then
                // released).
                // So may be what went out edited: the server's copy of the
                // stream so far no longer binds the engine.
                for c in connections.iter_mut() {
                    if elapsed.saturating_sub(c.last_seen) + HOLD_TIMEOUT >= DONE_IDLE {
                        c.forgotten = true;
                        c.received.iter_mut().for_each(|r| *r = None);
                    }
                }
                continue;
            }
            PacketOp::WAIT => {
                elapsed += Duration::from_millis(u64::from(op.at));
                continue;
            }
            PacketOp::AGAIN => match outbound.get(usize::from(op.at) % outbound.len().max(1)) {
                Some(p) => (p.clone(), true),
                None => continue,
            },
            PacketOp::SYN_ACK | PacketOp::FROM_SERVER => {
                let c = &connections[which + if other { 4 } else { 0 }];
                let (flags, ttl, payload) = if op.kind & 0x0f == PacketOp::SYN_ACK {
                    (TcpFlags::SYN | TcpFlags::ACK, op.at as u8, &[][..])
                } else {
                    (op.len as u8, 64, take_at(raw, 0, usize::from(op.at)))
                };
                let packet = TcpPacketBuilder::new(c.server, c.client)
                    .seq(SERVER_ISN)
                    .ack(CLIENT_ISN)
                    .ttl(ttl)
                    .ip_id(op.len)
                    .flags(TcpFlags(flags))
                    .payload(payload)
                    .build();
                (packet, false)
            }
            PacketOp::SNIFFED => {
                // A copy: the engine sends nothing for it, and what it
                // learns from it (auto mode, the hop cache) must keep every
                // check below.
                let c = &connections[which + if other { 4 } else { 0 }];
                let client = op.kind & 0x80 != 0;
                let (from, to, seq, ack) = if client {
                    (c.client, c.server, CLIENT_ISN, SERVER_ISN.wrapping_add(1))
                } else {
                    (c.server, c.client, SERVER_ISN.wrapping_add(1), CLIENT_ISN)
                };
                let packet = TcpPacketBuilder::new(from, to)
                    .seq(seq)
                    .ack(ack)
                    .ttl(if client { CLIENT_TTL } else { 64 })
                    .ip_id(op.len >> 8)
                    .flags(TcpFlags(op.len as u8))
                    .payload(take_at(raw, 0, usize::from(op.at)))
                    .build();
                let stats = pipeline.stats();
                pipeline.sniffed(packet.as_bytes(), client, now);
                let after = pipeline.stats();
                assert_eq!(
                    (after.dropped, after.passive_dropped, after.injected),
                    (stats.dropped, stats.passive_dropped, stats.injected),
                    "a sniffed packet was acted on"
                );
                continue;
            }
            PacketOp::QUIC => {
                let datagram = if other { quic_two } else { quic_one };
                let flow = &mut quic_flows[which];
                let payload = &datagram[..datagram.len().min(MAX_SEGMENT)];
                flow.sent.push((payload.to_vec(), false));
                let packet = UdpPacketBuilder::new(flow.client, flow.server)
                    .ttl(CLIENT_TTL)
                    .ip_id(op.at)
                    .payload(payload)
                    .build();
                (packet, true)
            }
            PacketOp::DNS_QUERY | PacketOp::DNS_ANSWER => {
                let client = ip("10.0.0.2", "2001:db8::2", 53_000 + which as u16);
                let server =
                    if other { ip("8.8.8.8", "2001:4860:4860::8888", 53) } else { ip("192.168.1.1", "fe80::1", 53) };
                let message = &dns_message[..dns_message.len().min(1400)];
                if op.kind & 0x0f == PacketOp::DNS_QUERY {
                    let query = UdpPacketBuilder::new(client, server).payload(message).build();
                    let action = pipeline.process(query.as_bytes(), true, now);
                    check_dns(&action, &query, "query");
                    outbound.push(query);
                } else {
                    let upstream = if header.ipv6 { profile.dns.upstream_v6 } else { Some(profile.dns.upstream) };
                    let Some(upstream) = upstream else { continue };
                    let mut answer = message.to_vec();
                    if let Some(flags) = answer.get_mut(2) {
                        *flags |= 0x80;
                    }
                    let answer = UdpPacketBuilder::new(upstream, client).payload(answer).build();
                    let action = pipeline.process(answer.as_bytes(), false, now);
                    check_dns(&action, &answer, "answer");
                }
                continue;
            }
            PacketOp::RAW => {
                let bytes = take_at(raw, usize::from(op.at), usize::from(op.len));
                if let Ok(p) = Packet::from_slice(bytes) {
                    // A raw packet of a modelled flow makes the model's
                    // bytes of it unreliable.
                    for c in connections.iter_mut() {
                        if (p.src(), p.dst()) == (c.client, c.server) || (p.src(), p.dst()) == (c.server, c.client) {
                            c.tainted = true;
                        }
                    }
                    for f in quic_flows.iter_mut() {
                        if (p.src(), p.dst()) == (f.client, f.server) {
                            f.tainted = true;
                        }
                    }
                }
                let stats = pipeline.stats();
                let action = pipeline.process(bytes, !other, now);
                check_action(&action, &stats, &pipeline, !other);
                // What a raw packet makes the engine send is checked like
                // the rest.
                if let (fuzzing::Action::Emit(sent), Ok(current)) = (action, Packet::from_slice(bytes)) {
                    let (out, built) = resolve(sent, &current);
                    deliver(&out, &built, &mut connections, &mut quic_flows);
                }
                continue;
            }
            _ => {
                let http = matches!(op.kind & 0x0f, PacketOp::HTTP | 3);
                let c = &mut connections[which + if http { 4 } else { 0 }];
                let from = usize::from(op.at) % (c.stream.len() + 1);
                let to = c.stream.len().min(from + usize::from(op.len).max(1));
                if from == to {
                    continue;
                }
                c.sent[from..to].iter_mut().for_each(|s| *s = true);
                let flags = if to == c.stream.len() { TcpFlags::ACK | TcpFlags::PSH } else { TcpFlags::ACK };
                let packet = TcpPacketBuilder::new(c.client, c.server)
                    .seq(CLIENT_ISN.wrapping_add(from as u32))
                    .ack(SERVER_ISN.wrapping_add(1))
                    .ttl(CLIENT_TTL)
                    .ip_id(from as u16)
                    .flags(TcpFlags(flags))
                    .payload(&c.stream[from..to])
                    .build();
                (packet, true)
            }
        };
        if is_outbound {
            outbound.push(packet.clone());
            let flow = (packet.src(), packet.dst());
            if let (Some(tcp), Some(c)) = (packet.tcp(), connections.iter_mut().find(|c| (c.client, c.server) == flow))
            {
                // Where the engine starts following the requests: its first
                // flight on the connection, or an earlier one (it takes that
                // for a new connection on the same ports).
                let from = tcp.seq.wrapping_sub(CLIENT_ISN) as usize;
                if c.server.port() == 80
                    && from < c.stream.len()
                    && starts_request(packet.payload())
                    && (c.forgotten || c.origin.is_none_or(|origin| from < origin))
                {
                    // A new connection to the engine: what went out before
                    // (unchanged, or edited on what it took for another
                    // connection) it cannot know of. The client sends its
                    // first segment first; only these inputs send bytes
                    // before it.
                    c.received.iter_mut().for_each(|r| *r = None);
                    c.origin = Some(from);
                    c.forgotten = false;
                    mark_host_lines(&c.stream, from, &mut c.loose);
                }
                c.last_seen = elapsed;
            }
        }
        let stats = pipeline.stats();
        let action = if op.kind & PacketOp::FAIL != 0 {
            pipeline.process_failing(packet.as_bytes(), is_outbound, now, 0)
        } else {
            pipeline.process(packet.as_bytes(), is_outbound, now)
        };
        check_action(&action, &stats, &pipeline, is_outbound);
        match action {
            fuzzing::Action::Reinject => deliver(&[packet], &[], &mut connections, &mut quic_flows),
            fuzzing::Action::Drop => {
                let flow = (packet.src(), packet.dst());
                connections.iter_mut().filter(|c| (c.client, c.server) == flow).for_each(|c| c.dropped = true);
                quic_flows.iter_mut().filter(|f| (f.client, f.server) == flow).for_each(|f| f.dropped = true);
            }
            fuzzing::Action::Hold => {
                // While its flight is held, the connection's segments never
                // pass a full worker queue unprocessed: they would overtake
                // the held ones.
                if packet.tcp().is_some() {
                    assert!(pipeline.urgent(packet.as_bytes(), true, now), "a held flow is not urgent under overload");
                }
            }
            fuzzing::Action::Emit(sent) => {
                let (out, built) = resolve(sent, &packet);
                deliver(&out, &built, &mut connections, &mut quic_flows);
            }
        }
    }

    for originals in pipeline.flush() {
        let released: Vec<Packet> = originals.iter().filter_map(|o| Packet::from_slice(o).ok()).collect();
        deliver(&released, &[], &mut connections, &mut quic_flows);
    }
    assert!(pipeline.next_deadline().is_none(), "a flush kept something held");

    for c in connections.iter().filter(|c| !c.dropped && !c.tainted) {
        let lost = c.sent.iter().zip(&c.delivered).position(|(&sent, &delivered)| sent && !delivered);
        assert!(lost.is_none(), "{} -> {}: byte {lost:?} of the client's never went out", c.client, c.server);
    }
    for f in quic_flows.iter().filter(|f| !f.dropped && !f.tainted) {
        assert!(f.sent.iter().all(|(_, out)| *out), "{} -> {}: a QUIC datagram never went out", f.client, f.server);
    }
    let stats = pipeline.stats();
    let events: Vec<EngineEvent> = events.try_iter().collect();
    let count = |kind| events.iter().filter(|e| e.kind == kind).count() as u64;
    assert!(count(fastdpi_engine::EventKind::Drop) <= stats.dropped, "a drop event for no drop");
    assert!(count(fastdpi_engine::EventKind::Desync) <= stats.desynced, "a desync event for no desync");
}

/// `len` bytes of `bytes` from `at` (fewer at the end).
fn take_at(bytes: &[u8], at: usize, len: usize) -> &[u8] {
    let at = at.min(bytes.len());
    &bytes[at..bytes.len().min(at + len)]
}

/// The packets an [`fuzzing::Action::Emit`] sends, and which of them the
/// engine built.
fn resolve(sent: Vec<fuzzing::Sent>, current: &Packet) -> (Vec<Packet>, Vec<bool>) {
    sent.into_iter()
        .filter_map(|s| match s {
            fuzzing::Sent::Current => Some((current.clone(), false)),
            fuzzing::Sent::Original(bytes) => Packet::from_slice(&bytes).ok().map(|p| (p, false)),
            fuzzing::Sent::Built(p) => Some((p, true)),
        })
        .unzip()
}

/// What holds for any action: built packets parse as what they are, a
/// drop is counted, nothing inbound is held.
fn check_action(
    action: &fuzzing::Action,
    before: &fastdpi_engine::Stats,
    pipeline: &fuzzing::Pipeline,
    outbound: bool,
) {
    match action {
        fuzzing::Action::Drop => {
            let after = pipeline.stats();
            assert!(
                after.dropped + after.passive_dropped > before.dropped + before.passive_dropped,
                "a packet dropped without counting it"
            );
        }
        fuzzing::Action::Hold => assert!(outbound, "an inbound packet held"),
        fuzzing::Action::Emit(sent) => {
            for s in sent {
                if let fuzzing::Sent::Built(p) = s {
                    assert_eq!(fastdpi_packet::parse(p.as_bytes()).as_ref(), Ok(p.info()), "a malformed packet");
                }
            }
        }
        fuzzing::Action::Reinject => {}
    }
}

/// A DNS query goes out unchanged or redirected, an answer unchanged or
/// restored: the same message (but for the EDNS size a redirect may cap),
/// with valid checksums.
fn check_dns(action: &fuzzing::Action, original: &Packet, what: &str) {
    match action {
        fuzzing::Action::Reinject => {}
        fuzzing::Action::Emit(sent) => {
            let [fuzzing::Sent::Built(p)] = &sent[..] else { panic!("a DNS {what} became {sent:?}") };
            assert!(p.verify_checksums(), "a DNS {what} with a bad checksum");
            assert_eq!(p.payload().len(), original.payload().len(), "a DNS {what} changed its length");
            let changed = p.payload().iter().zip(original.payload()).filter(|(a, b)| a != b).count();
            assert!(changed <= 2, "a DNS {what} was changed beyond its EDNS size");
        }
        other => panic!("a DNS {what} was {other:?}"),
    }
}

/// Accounts for packets that go out (`built` says which the engine built):
/// the bytes of a modelled TCP connection that the server would take, the
/// QUIC datagrams.
fn deliver(out: &[Packet], built: &[bool], connections: &mut [Connection], quic_flows: &mut [Datagrams]) {
    let mut i = 0;
    while i < out.len() {
        let p = &out[i];
        let was_built = built.get(i).copied().unwrap_or(false);
        i += 1;
        let flow = (p.src(), p.dst());
        if let Some(tcp) = p.tcp() {
            let Some(c) = connections.iter_mut().find(|c| (c.client, c.server) == flow) else { continue };
            // A fragment pair carries one segment.
            let second = out.get(i).filter(|q| p.info().is_fragment && q.info().is_fragment && q.tcp().is_none());
            let (data, checksums) = match second {
                Some(second) => {
                    i += 1;
                    ([p.payload(), second.payload()].concat(), p.verify_checksums() && second.verify_checksums())
                }
                None => (p.payload().to_vec(), p.verify_checksums()),
            };
            if c.tainted || data.is_empty() {
                continue;
            }
            let offset = i64::from(tcp.seq.wrapping_sub(CLIENT_ISN) as i32);
            let decoy = usize::try_from(-offset).unwrap_or(0);
            let from = usize::try_from(offset).unwrap_or(0);
            let Some(real) = data.get(decoy..).filter(|r| !r.is_empty()) else { continue };
            let to = from + real.len();
            let shaped = p.info().ttl == CLIENT_TTL && tcp.header_len == 20 && tcp.flags.ack() && !tcp.flags.syn();
            let matches = to <= c.stream.len()
                && real.iter().zip(&c.stream[from..to]).zip(&c.loose[from..to]).all(|((a, b), &loose)| a == b || loose);
            if was_built && shaped && matches && real.len() >= SURELY_REAL {
                assert!(checksums, "{flow:?}: a real segment ({from}..{to}) with bad checksums");
            }
            if shaped && checksums {
                // The server takes it.
                assert!(matches, "{flow:?}: the server takes bytes {from}..{to} that are not the client's");
                assert!(
                    c.sent[from..to].iter().all(|&s| s),
                    "{flow:?}: bytes {from}..{to} before the client sent them"
                );
                c.delivered[from..to].iter_mut().for_each(|d| *d = true);
                for (at, (&byte, first)) in real.iter().zip(&mut c.received[from..to]).enumerate() {
                    let first = *first.get_or_insert(byte);
                    assert_eq!(first, byte, "{flow:?}: the server gets byte {} in two versions", from + at);
                }
            }
        } else if p.info().is_udp() {
            let Some(f) = quic_flows.iter_mut().find(|f| (f.client, f.server) == flow) else { continue };
            if f.tainted || p.info().ttl != CLIENT_TTL {
                continue;
            }
            let mut real = false;
            for (_, out) in f.sent.iter_mut().filter(|(payload, _)| payload == p.payload()) {
                *out = true;
                real = true;
            }
            if real && was_built {
                assert!(p.verify_checksums(), "{flow:?}: a real QUIC datagram with a bad checksum");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Control pipe

/// What a pipe peer sends: a byte for a line limit (`1 + 4 * byte`), then
/// the stream of lines.
///
/// Checked: `read_line` returns the stream's lines exactly, none longer
/// than the limit, and refuses an over-long or non-UTF-8 line as invalid
/// data; every line (read under the server's limit) that decodes as a
/// request, response or event encodes to one line that decodes to the same
/// message (and encodes the same again); a request is never both a state
/// change and a detail read, and a pause or its end is a state change
/// (only authorized clients may keep the engine off).
pub fn control_pipe(data: &[u8]) {
    let Some((&first, stream)) = data.split_first() else { return };
    check_framing(stream, 1 + 4 * u64::from(first));

    let mut reader = stream;
    while let Ok(Some(line)) = ipc::read_line(&mut reader, ipc::MAX_REQUEST_LINE) {
        if let Ok(request) = ipc::decode::<Request>(&line) {
            round_trip(&request);
            assert!(!(request.changes_state() && request.reveals_hosts()), "{request:?}");
            assert_eq!(request.refusal().is_some(), request.changes_state() || request.reveals_hosts());
            if matches!(request, Request::Pause | Request::Resume) {
                assert_eq!(request.refusal(), Some(ipc::DENIED), "{request:?}");
            }
        }
        if let Ok(response) = ipc::decode::<Response>(&line) {
            round_trip(&response);
        }
        if let Ok(event) = ipc::decode::<EngineEvent>(&line) {
            round_trip(&event);
        }
    }
}

/// `read_line` under `limit` splits `stream` into its lines.
fn check_framing(stream: &[u8], limit: u64) {
    let mut reader = stream;
    let mut rest = stream;
    loop {
        let expected = match rest.iter().position(|&b| b == b'\n') {
            Some(newline) => &rest[..=newline],
            None => rest,
        };
        let got = ipc::read_line(&mut reader, limit);
        if expected.is_empty() {
            assert!(matches!(got, Ok(None)), "more than the stream: {got:?}");
            return;
        }
        let too_long = expected.len() as u64 > limit;
        let text = std::str::from_utf8(expected).is_ok();
        match got {
            Ok(Some(line)) => {
                assert!(!too_long, "a {}-byte line read under a limit of {limit}", expected.len());
                assert!(text);
                assert_eq!(line.as_bytes(), expected, "read_line returned other bytes than the line");
                rest = &rest[expected.len()..];
            }
            Ok(None) => panic!("end of stream with {} bytes left", rest.len()),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}");
                assert!(too_long || !text, "a {}-byte line of text refused under a limit of {limit}", expected.len());
                return;
            }
        }
    }
}

/// `value` encodes to one line that decodes to it again.
fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) {
    let line = ipc::encode(value);
    assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'), "not one line: {line:?}");
    let back: T = ipc::decode(&line).unwrap_or_else(|e| panic!("{line:?} does not decode: {e}"));
    assert_eq!(&back, value, "{line:?} decodes to something else");
    assert_eq!(ipc::encode(&back), line, "encoding is not stable");
}

// ---------------------------------------------------------------------------
// helpers (as in `targets.rs`)

/// Up to `n` bytes.
fn take<'a>(u: &mut Unstructured<'a>, n: usize) -> &'a [u8] {
    let n = n.min(u.len());
    u.bytes(n).unwrap_or_default()
}

/// `count` chunks: each but the last after a little-endian `u16` length,
/// the last is the rest.
fn chunks<'a>(u: &mut Unstructured<'a>, count: usize) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(count);
    for _ in 1..count {
        let len = u16::arbitrary(u).unwrap_or(0);
        out.push(take(u, usize::from(len)));
    }
    let rest = std::mem::replace(u, Unstructured::new(&[]));
    out.push(rest.take_rest());
    out
}
