//! The engine's first-flight tables, for the fuzz targets in `fuzz/` and
//! their replay in `cargo test`. Not an API: hidden from the docs, and it
//! changes with the engine.
//!
//! Thin wrappers that hand [`crate::reasm`] and [`crate::initials`] whole
//! packets the way the pipeline does, and the per-packet processing itself
//! ([`Pipeline`]), and return plain data instead of the crate's own types.
//! The DNS redirector is public already ([`crate::dns::DnsRedirector`]).

use crate::pipeline::Held;
use crate::{initials, reasm};
use fastdpi_desync::FlowPosition;
use fastdpi_packet::{FlowKey, PROTO_UDP, Packet};
use fastdpi_proto::L7;
use fastdpi_proto::quic::QuicInitialInfo;
use fastdpi_windivert::Address;
use std::time::{Duration, Instant};

/// How long an incomplete first flight (or group of Initials) is held.
pub const HOLD_TIMEOUT: Duration = reasm::HOLD_TIMEOUT;
/// How long a finished flow is remembered without a packet.
pub const DONE_IDLE: Duration = reasm::DONE_IDLE;
/// Largest flight held: a first segment with more payload is never held.
pub const MAX_FLIGHT: usize = reasm::MAX_FLIGHT;
/// What [`fit_single`] lets a plan grow to (when the original is shorter).
pub const MIN_PATH_MTU: usize = reasm::MIN_PATH_MTU;

/// Packets, as their bytes.
pub type Originals = Vec<Vec<u8>>;

fn bytes(held: Vec<Held>) -> Originals {
    held.into_iter().map(|h| h.bytes).collect()
}

/// What the reassembly made of a TCP segment (see `reasm::Step`).
#[derive(Debug)]
pub enum Step {
    Pass,
    /// The segment, rewritten with bytes that went out edited before.
    Rewrite(Vec<u8>),
    Whole(FlowPosition),
    Held,
    Duplicate,
    Complete(Flight),
    Release(Originals),
}

/// A complete first flight (see `reasm::Flight`).
#[derive(Debug)]
pub struct Flight {
    pub start_seq: u32,
    pub stream: Vec<u8>,
    pub bounds: Vec<usize>,
    pub max_len: usize,
    pub originals: Originals,
    pub retransmission: bool,
    pub position: FlowPosition,
}

/// The TCP first-flight table.
#[derive(Default)]
pub struct Flights(reasm::Flights);

impl Flights {
    /// An outbound segment, as the pipeline hands it to the table: `None`
    /// for what the pipeline decides without it (not TCP, an IP fragment,
    /// no payload, a SYN). A ClientHello or an HTTP request starts a first
    /// flight, as if a TLS and an HTTP rule covered the port.
    pub fn step(&self, packet: &Packet, now: Instant) -> Option<Step> {
        let info = packet.info();
        let tcp = info.tcp()?;
        if info.is_fragment || info.payload_len == 0 || tcp.flags.syn() {
            return None;
        }
        let payload = packet.payload();
        let kind = reasm::kind_of(payload);
        let segment = reasm::Segment { seq: tcp.seq, payload, bytes: packet.as_bytes(), addr: Address::default() };
        Some(match self.0.step(FlowKey::from_info(info, true), segment, kind, now) {
            reasm::Step::Pass => Step::Pass,
            reasm::Step::Rewrite(held) => Step::Rewrite(held.bytes),
            reasm::Step::Whole { position, .. } => Step::Whole(position),
            reasm::Step::Held => Step::Held,
            reasm::Step::Duplicate => Step::Duplicate,
            reasm::Step::Release(held) => Step::Release(bytes(held)),
            reasm::Step::Complete(f) => Step::Complete(Flight {
                start_seq: f.start_seq,
                stream: f.stream,
                bounds: f.bounds,
                max_len: f.max_len,
                originals: bytes(f.originals),
                retransmission: f.retransmission,
                position: f.position,
            }),
        })
    }

    /// The flights held past their deadline, released, and how many the
    /// table counted.
    pub fn expire(&self, now: Instant) -> (usize, Vec<Originals>) {
        let mut out = Vec::new();
        let count = self.0.expire(now, &mut |held| out.push(bytes(held)));
        (count, out)
    }

    /// Every held flight, released.
    pub fn flush(&self) -> (usize, Vec<Originals>) {
        let mut out = Vec::new();
        let count = self.0.flush(&mut |held| out.push(bytes(held)));
        (count, out)
    }

    pub fn expire_done(&self, now: Instant) {
        self.0.expire_done(now);
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.0.next_deadline()
    }
}

/// Whether the reassembly takes `payload` for the start of a first flight
/// (`reasm::kind_of`).
pub fn starts_flight(payload: &[u8]) -> bool {
    reasm::kind_of(payload).is_some()
}

/// `reasm::lead`: bytes of records in front of the hello that starts
/// `stream` (0 for anything else).
pub fn lead(stream: &[u8]) -> usize {
    reasm::kind_of(stream).map_or(0, |kind| reasm::lead(kind, stream))
}

/// `reasm::split_lead`: the records in front of the hello that `packet`
/// carries, and the hello, in segments of their own.
pub fn split_lead(packet: &Packet, lead: usize) -> Option<(Packet, Packet)> {
    reasm::split_lead(packet, lead)
}

/// `reasm::fit`: a plan made on `combined` (as its real segments carry the
/// flight, see `fastdpi_desync::real_packet`) cut back to the original
/// sizes.
pub fn fit(packets: Vec<Packet>, combined: &Packet, bounds: &[usize], max_len: usize) -> Vec<Packet> {
    reasm::fit(packets, combined, bounds, max_len)
}

/// `reasm::fit_single`: a plan for a flight that came in one packet (as
/// its real segments carry it).
pub fn fit_single(packets: Vec<Packet>, original: &Packet) -> Vec<Packet> {
    reasm::fit_single(packets, original)
}

/// `pipeline::is_real`: whether `p` carries real stream data of `original`.
pub fn is_real(p: &Packet, original: &Packet) -> bool {
    crate::pipeline::is_real(p, original)
}

/// How a group of Initials was decided (see `initials::Outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Drop,
    Desync,
}

impl Outcome {
    fn from_engine(outcome: initials::Outcome) -> Self {
        match outcome {
            initials::Outcome::Pass => Outcome::Pass,
            initials::Outcome::Drop => Outcome::Drop,
            initials::Outcome::Desync => Outcome::Desync,
        }
    }

    fn to_engine(self) -> initials::Outcome {
        match self {
            Outcome::Pass => initials::Outcome::Pass,
            Outcome::Drop => initials::Outcome::Drop,
            Outcome::Desync => initials::Outcome::Desync,
        }
    }
}

/// What the grouping made of a client Initial (see `initials::InitialStep`).
#[derive(Debug)]
pub enum InitialStep {
    Alone,
    Again {
        sni: Option<String>,
    },
    Follow(Outcome),
    Held,
    /// Held; these older groups were pushed out to make room.
    Evict(Vec<Originals>),
    Complete {
        datagrams: Originals,
        info: Box<QuicInitialInfo>,
    },
    Release(Originals),
}

/// The QUIC Initial grouping table.
#[derive(Default)]
pub struct Initials(initials::Initials);

impl Initials {
    /// An outbound UDP datagram, as the pipeline hands it to the table:
    /// `None` unless it is a client Initial (`fastdpi_proto::inspect` says
    /// QUIC), otherwise what the datagram alone yields and the step.
    pub fn step(&self, packet: &Packet, now: Instant) -> Option<(QuicInitialInfo, InitialStep)> {
        let info = packet.info();
        if !info.is_udp() || info.is_fragment {
            return None;
        }
        let L7::Quic(initial) = fastdpi_proto::inspect(PROTO_UDP, info.dst_port, packet.payload()) else {
            return None;
        };
        let range = info.payload_offset..info.payload_offset + info.payload_len;
        let datagram = initials::Datagram { bytes: packet.as_bytes(), payload: range, addr: Address::default() };
        let step = match self.0.step(FlowKey::from_info(info, true), &initial, datagram, now) {
            initials::InitialStep::Alone => InitialStep::Alone,
            initials::InitialStep::Again { sni } => InitialStep::Again { sni },
            initials::InitialStep::Follow(outcome) => InitialStep::Follow(Outcome::from_engine(outcome)),
            initials::InitialStep::Held => InitialStep::Held,
            initials::InitialStep::Evict(groups) => InitialStep::Evict(groups.into_iter().map(bytes).collect()),
            initials::InitialStep::Complete { datagrams, info } => {
                InitialStep::Complete { datagrams: bytes(datagrams), info }
            }
            initials::InitialStep::Release(held) => InitialStep::Release(bytes(held)),
        };
        Some((initial, step))
    }

    /// Remembers how the group of `packet`'s flow and `dcid` was decided.
    pub fn record(&self, packet: &Packet, dcid: &[u8], outcome: Outcome, sni: Option<String>, now: Instant) {
        self.0.record(FlowKey::from_info(packet.info(), true), dcid, outcome.to_engine(), sni, now);
    }

    /// The groups held past their deadline, released, and how many the
    /// table counted.
    pub fn expire(&self, now: Instant) -> (usize, Vec<Originals>) {
        let mut out = Vec::new();
        let count = self.0.expire(now, &mut |held| out.push(bytes(held)));
        (count, out)
    }

    /// Every held group, released.
    pub fn flush(&self) -> (usize, Vec<Originals>) {
        let mut out = Vec::new();
        let count = self.0.flush(&mut |held| out.push(bytes(held)));
        (count, out)
    }

    pub fn expire_done(&self, now: Instant) {
        self.0.expire_done(now);
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.0.next_deadline()
    }
}

/// What the pipeline does with a packet (see `pipeline::Action`).
#[derive(Debug)]
pub enum Action {
    /// The packet goes out unchanged.
    Reinject,
    /// Dropped on purpose (counted in `Stats::dropped` or
    /// `Stats::passive_dropped`).
    Drop,
    /// Nothing goes out now: the packet is held, or repeats held bytes.
    Hold,
    /// These go out, in order.
    Emit(Vec<Sent>),
}

/// One packet of [`Action::Emit`] (see `pipeline::Out`).
#[derive(Debug)]
pub enum Sent {
    /// The packet being processed, unchanged.
    Current,
    /// A held original, unchanged.
    Original(Vec<u8>),
    /// A packet the engine built. Its checksums are final, and broken on
    /// purpose for `badsum` fakes.
    Built(Packet),
}

/// The engine's per-packet processing (`pipeline::Pipeline`) for one
/// profile, built as the engine builds it, less what needs the system: no
/// plugins, the global scope (no process lookups), learning in memory, and
/// the DNS redirect (when the profile has it) with the built-in scope rules
/// only. In doh mode no DoH server is asked: queries go to the redirect,
/// as when none is in use.
pub struct Pipeline(crate::pipeline::Pipeline);

impl Pipeline {
    /// Errors when the profile does not compile (a list file it names
    /// cannot be read, say).
    pub fn new(profile: &fastdpi_config::Profile) -> Result<Self, String> {
        let mut profile = profile.clone();
        profile.scope = fastdpi_config::Scope::default();
        let paths = fastdpi_config::Paths::with_root(std::env::temp_dir().join("fastdpi-fuzz-unused"));
        let compiled = fastdpi_policy::CompiledProfile::compile(&profile, &paths).map_err(|e| e.to_string())?;
        let learned = fastdpi_policy::LearnedStore::in_memory(&profile.name);
        let policy = fastdpi_policy::Policy::new(compiled, learned, fastdpi_policy::PolicyOptions::default());
        let dns = (profile.dns.mode != fastdpi_config::DnsMode::Off).then(|| {
            std::sync::Arc::new(crate::dns::DnsRedirector::new(
                profile.dns.upstream,
                profile.dns.upstream_v6,
                Duration::from_secs(10),
            ))
        });
        Ok(Self(crate::pipeline::Pipeline::new(
            std::sync::Arc::new(policy),
            None,
            dns,
            None,
            crate::flows::OwnerTable::new(1024, Duration::from_secs(60)),
            fastdpi_sys::process::NameCache::new(Duration::from_secs(1), 16),
            false,
        )))
    }

    /// A diverted packet.
    pub fn process(&self, bytes: &[u8], outbound: bool, now: Instant) -> Action {
        self.process_failing(bytes, outbound, now, usize::MAX)
    }

    /// A diverted packet, sent as the runtime sends what the engine makes
    /// of it, while the built packet number `fail` (counted from 0) cannot
    /// be sent: [`Action::Emit`] lists what went out.
    pub fn process_failing(&self, bytes: &[u8], outbound: bool, now: Instant, fail: usize) -> Action {
        let mut addr = Address::default();
        addr.set_outbound(outbound);
        let (out, fallback) = match self.0.process(bytes, addr, now) {
            crate::pipeline::Action::Reinject => return Action::Reinject,
            crate::pipeline::Action::Drop => return Action::Drop,
            crate::pipeline::Action::Hold => return Action::Hold,
            crate::pipeline::Action::Emit { out, fallback } => (out, fallback),
        };
        let mut sent = Vec::new();
        let mut built = 0;
        crate::pipeline::send_emit(out, fallback, |item| {
            match item {
                crate::pipeline::Out::Current => sent.push(Sent::Current),
                crate::pipeline::Out::Original(held) => sent.push(Sent::Original(held.bytes)),
                crate::pipeline::Out::Built(packet, _) => {
                    built += 1;
                    if built - 1 == fail {
                        return false;
                    }
                    sent.push(Sent::Built(packet));
                }
            }
            true
        });
        Action::Emit(sent)
    }

    /// A packet seen on the sniff handle (`Pipeline::on_sniffed`): the
    /// server's answers, resets and progress, the client's writes and
    /// closing. A copy: nothing is sent for it.
    pub fn sniffed(&self, bytes: &[u8], outbound: bool, now: Instant) {
        self.0.on_sniffed(bytes, outbound, now);
    }

    /// The flights and groups held past their deadline, released.
    pub fn expire(&self, now: Instant) -> Vec<Originals> {
        let mut out = Vec::new();
        let count = self.0.expire(now, &mut |held| out.push(bytes(held)));
        debug_assert_eq!(count, out.len());
        out
    }

    /// Everything held, released.
    pub fn flush(&self) -> Vec<Originals> {
        let mut out = Vec::new();
        self.0.flush(&mut |held| out.push(bytes(held)));
        out
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.0.next_deadline()
    }

    pub fn expire_done(&self, now: Instant) {
        self.0.expire_done(now);
    }

    pub fn stats(&self) -> crate::Stats {
        self.0.counters.snapshot()
    }

    /// Whether the runtime processes `bytes` even when its worker's queue
    /// is full (`Pipeline::urgent`).
    pub fn urgent(&self, bytes: &[u8], outbound: bool, now: Instant) -> bool {
        self.0.urgent(bytes, outbound, now)
    }

    /// Events from now on (lossy past `capacity`).
    pub fn subscribe(&self, capacity: usize) -> crossbeam_channel::Receiver<crate::EngineEvent> {
        self.0.events.subscribe(capacity)
    }
}
