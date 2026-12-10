//! Per-packet processing, independent of WinDivert I/O so it can be tested
//! with synthetic packets. The runtime feeds it diverted packets and sends
//! what it returns; packets of an incomplete first flight are held in the
//! reassembly tables ([`crate::reasm`], [`crate::initials`]) and come back
//! out of a later call, of [`Pipeline::expire`] or of [`Pipeline::flush`].
//!
//! Every path ends in the original bytes being sent unchanged unless a
//! decision says otherwise, so the engine never black-holes a connection.

use crate::dns::doh::{Doh, Job, Submit};
use crate::dns::{DnsRedirector, Query};
use crate::events::{EventBus, now_ms};
use crate::flows::OwnerTable;
use crate::initials::{Datagram, InitialStep, Initials, Outcome};
use crate::plugins::Plugins;
use crate::reasm::{Flight, Flights, Kind, Patch, Segment, Step};
use crate::seqs::ServerSeqs;
use crate::{EngineEvent, EventKind, Stats};
use arc_swap::ArcSwapOption;
use fastdpi_desync::{DesyncContext, FlowPosition, Strategy, Verdict};
use fastdpi_packet::{FlowKey, PROTO_TCP, PROTO_UDP, Packet, PacketInfo, TcpFlags, TcpHeader, Transport};
use fastdpi_plugin::ConnectionEvent;
use fastdpi_policy::{Decision, Outcome as PolicyOutcome, OutcomeKind, PacketMeta, PassReason, Policy, Signal};
use fastdpi_proto::quic::QuicInitialInfo;
use fastdpi_proto::{L7, Protocol};
use fastdpi_windivert::Address;
use std::borrow::Cow;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// A diverted packet kept back, with the address to re-inject it with.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    pub bytes: Vec<u8>,
    pub addr: Address,
}

/// One packet to send.
#[derive(Debug)]
pub(crate) enum Out {
    /// The packet being processed, unchanged.
    Current,
    /// A held original, unchanged, but for bytes that went out edited
    /// before: those are written into it (`reasm::rewrite`, checksums
    /// computed and its address saying so).
    Original(Held),
    /// A packet the engine built: its checksums are final (and broken on
    /// purpose for `badsum` fakes), so offload must leave them alone.
    Built(Packet, Address),
}

/// What to do with a diverted packet.
#[derive(Debug)]
pub(crate) enum Action {
    /// Send the original bytes back unchanged.
    Reinject,
    Drop,
    /// Nothing to send now: the packet is held for reassembly, or repeats
    /// held bytes that go out with the held copy.
    Hold,
    /// Send `out` in order. If a built packet cannot be sent, `fallback`
    /// is sent after it, so the data still gets through; repeated bytes are
    /// harmless to TCP and QUIC. The fallback carries every byte as the
    /// packets of `out` do (the originals, with a strategy's edits written
    /// into them), so whatever of `out` went out first, the server gets no
    /// byte in two versions.
    Emit {
        out: Vec<Out>,
        fallback: Vec<Out>,
    },
}

impl Action {
    /// Built packets in place of the current one.
    fn replace(packets: Vec<Packet>, addr: Address) -> Action {
        Action::Emit { out: packets.into_iter().map(|p| Out::Built(p, addr)).collect(), fallback: vec![Out::Current] }
    }

    /// Held originals, unchanged and in order.
    fn originals(held: Vec<Held>) -> Action {
        Action::Emit { out: held.into_iter().map(Out::Original).collect(), fallback: Vec::new() }
    }
}

/// Sends what an [`Action::Emit`] says with `send`, which tells whether a
/// packet went out: `out` in order, then `fallback` if a built packet of
/// `out` did not.
pub(crate) fn send_emit(out: Vec<Out>, fallback: Vec<Out>, mut send: impl FnMut(Out) -> bool) {
    let mut failed = false;
    for item in out {
        let built = matches!(item, Out::Built(..));
        failed |= !send(item) && built;
    }
    if failed {
        fallback.into_iter().for_each(|item| {
            send(item);
        });
    }
}

/// Monotonic counters behind [`Stats`].
#[derive(Default)]
pub(crate) struct Counters {
    pub diverted: AtomicU64,
    pub passed: AtomicU64,
    pub desynced: AtomicU64,
    pub dropped: AtomicU64,
    pub injected: AtomicU64,
    pub fakes: AtomicU64,
    pub dns_redirected: AtomicU64,
    pub dns_skipped: AtomicU64,
    pub tls: AtomicU64,
    pub http: AtomicU64,
    pub quic: AtomicU64,
    pub voice: AtomicU64,
    pub errors: AtomicU64,
    pub panics: AtomicU64,
    pub reassembled: AtomicU64,
    pub hold_timeouts: AtomicU64,
    pub passive_dropped: AtomicU64,
    pub plugin_busy: AtomicU64,
    pub plugin_results_dropped: AtomicU64,
    pub queue_full: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Counters {
    pub(crate) fn snapshot(&self) -> Stats {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Stats {
            diverted: get(&self.diverted),
            passed: get(&self.passed),
            desynced: get(&self.desynced),
            dropped: get(&self.dropped),
            injected: get(&self.injected),
            fakes: get(&self.fakes),
            dns_redirected: get(&self.dns_redirected),
            dns_skipped: get(&self.dns_skipped),
            tls: get(&self.tls),
            http: get(&self.http),
            quic: get(&self.quic),
            voice: get(&self.voice),
            errors: get(&self.errors),
            panics: get(&self.panics),
            reassembled: get(&self.reassembled),
            hold_timeouts: get(&self.hold_timeouts),
            passive_dropped: get(&self.passive_dropped),
            plugin_busy: get(&self.plugin_busy),
            plugin_results_dropped: get(&self.plugin_results_dropped),
            queue_full: get(&self.queue_full),
            ..Stats::default()
        }
    }
}

/// What a first flight that was held (or came whole) gets: sent
/// unchanged, dropped, or replaced by these packets, which carry bytes
/// edited as the patch says (if the strategy edits any).
enum Planned {
    Pass,
    Drop,
    Emit(Vec<Packet>, Option<Patch>),
}

/// Outcome of deciding and planning on one first flight.
enum Judgement {
    Pass,
    Drop,
    Desync(Vec<Packet>, Desynced),
}

/// What the Desync event reports.
struct Desynced {
    strategy: Arc<Strategy>,
    level: usize,
    host: Option<Arc<str>>,
    app: Option<Arc<str>>,
    /// The judged packet as the plan's real segments carry it, when the
    /// strategy's HTTP transforms changed it (see [`is_real`]).
    real: Option<Box<Packet>>,
}

pub(crate) struct Pipeline {
    pub policy: Arc<Policy>,
    pub plugins: ArcSwapOption<Plugins>,
    pub dns: ArcSwapOption<DnsRedirector>,
    /// DNS over HTTPS (`[dns] mode = "doh"`); `dns` is its fallback.
    pub doh: ArcSwapOption<Doh>,
    pub owners: OwnerTable,
    pub names: fastdpi_sys::process::NameCache,
    /// Resolve the sender's PID even if the profile does not need it (tuner
    /// PID scope).
    pub track_pid: AtomicBool,
    pub counters: Counters,
    pub events: EventBus,
    pub flights: Flights,
    pub initials: Initials,
    /// Where the server's resets and answers may fall on the connections
    /// auto mode watches (see [`crate::seqs`]).
    pub server_seqs: ServerSeqs,
    /// A plugin's strategy with MD5-only fakes was refused for a server not
    /// known to be Unix (reported once).
    plugin_md5_refused: AtomicBool,
    /// Tests: makes deciding on a first flight panic.
    #[cfg(test)]
    pub fail_judge: AtomicBool,
}

impl Pipeline {
    pub(crate) fn new(
        policy: Arc<Policy>,
        plugins: Option<Arc<Plugins>>,
        dns: Option<Arc<DnsRedirector>>,
        doh: Option<Arc<Doh>>,
        owners: OwnerTable,
        names: fastdpi_sys::process::NameCache,
        track_pid: bool,
    ) -> Pipeline {
        Pipeline {
            policy,
            plugins: ArcSwapOption::new(plugins),
            dns: ArcSwapOption::new(dns),
            doh: ArcSwapOption::new(doh),
            owners,
            names,
            track_pid: AtomicBool::new(track_pid),
            counters: Counters::default(),
            events: EventBus::default(),
            flights: Flights::default(),
            initials: Initials::default(),
            server_seqs: ServerSeqs::default(),
            plugin_md5_refused: AtomicBool::new(false),
            #[cfg(test)]
            fail_judge: AtomicBool::new(false),
        }
    }

    /// Decides what happens to one diverted packet.
    pub(crate) fn process(&self, bytes: &[u8], addr: Address, now: Instant) -> Action {
        bump(&self.counters.diverted);
        let Ok(info) = fastdpi_packet::parse(bytes) else { return Action::Reinject };
        if !addr.outbound() {
            return self.inbound(bytes, &info, addr, now);
        }
        match info.transport {
            Transport::Tcp(tcp) if !info.is_fragment && info.payload_len > 0 => {
                self.outbound_tcp(bytes, &info, &tcp, addr, now)
            }
            Transport::Udp { .. } if info.dst_port == 53 => self.dns_query(bytes, addr, now),
            Transport::Udp { .. } if !info.is_fragment => self.outbound_udp(bytes, &info, addr, now),
            _ => Action::Reinject,
        }
    }

    /// Whether `bytes`, a packet sent (`outbound`) or received, must not
    /// pass unprocessed when its worker is behind. Cheap and safe from any
    /// thread. Those are:
    ///
    /// * a packet the DNS redirect would take ([`DnsRedirector::handles`]):
    ///   a query that must not reach the system's resolver unredirected, or
    ///   an answer from the upstream; in doh mode every UDP query to port
    ///   53;
    /// * a client's TCP segment with data of a connection whose first
    ///   flight is held, or whose bytes went out edited
    ///   ([`Flights::pending`]): passed on, it would overtake the held
    ///   segments, or carry edited bytes in their original version.
    pub(crate) fn urgent(&self, bytes: &[u8], outbound: bool, now: Instant) -> bool {
        let Ok(info) = fastdpi_packet::parse(bytes) else { return false };
        if self.dns.load().as_ref().is_some_and(|dns| dns.handles(&info, outbound, now)) {
            return true;
        }
        if outbound && info.is_udp() && info.dst_port == 53 && self.doh.load().is_some() {
            return true;
        }
        outbound
            && info.is_tcp()
            && !info.is_fragment
            && info.payload_len > 0
            && self.flights.pending(&FlowKey::from_info(&info, true))
    }

    /// Inbound: SYN-ACKs (auto-TTL), replies from the DNS upstream, and
    /// what passive DPI forged.
    fn inbound(&self, bytes: &[u8], info: &PacketInfo, addr: Address, now: Instant) -> Action {
        if let Some(tcp) = info.tcp() {
            if tcp.flags.syn() && tcp.flags.ack() {
                // Diverted rather than sniffed so the distance is known before
                // the client can answer with its hello: it sees the SYN-ACK
                // only once this returns and the packet is re-injected. Its
                // TTL counts once the client's hello confirms it
                // (`outbound_tcp`), so a forged one cannot set it.
                let flow = FlowKey::from_info(info, false);
                self.policy.record_synack(&flow, tcp.seq, tcp.ack, info.ttl, now);
                // It may open a new connection on the ports of an old one.
                self.flights.synack(&flow, tcp.ack);
                return Action::Reinject;
            }
            if self.is_passive_dpi(bytes, info) {
                bump(&self.counters.passive_dropped);
                return Action::Drop;
            }
            return Action::Reinject;
        }
        let Ok(packet) = Packet::from_slice(bytes) else { return Action::Reinject };
        let restored = self.dns.load().as_ref().and_then(|dns| dns.restore_reply(&packet, now));
        restored.map_or(Action::Reinject, |p| Action::replace(vec![p], addr))
    }

    fn is_passive_dpi(&self, bytes: &[u8], info: &PacketInfo) -> bool {
        let profile = self.policy.profile();
        profile.profile.advanced.drop_passive_dpi && crate::passive::is_injected(bytes, info, &profile.profile)
    }

    /// The kind of first flight `payload` starts, if a rule wants it on
    /// this port.
    fn flight_kind(&self, payload: &[u8], dst_port: u16) -> Option<Kind> {
        // Byte tests first: most segments are mid-stream data.
        let kind = crate::reasm::kind_of(payload)?;
        let profile = self.policy.profile();
        let rule = match kind {
            Kind::Tls => &profile.profile.tls,
            Kind::Http => &profile.profile.http,
        };
        (rule.enabled && rule.ports.contains(dst_port)).then_some(kind)
    }

    fn outbound_tcp(&self, bytes: &[u8], info: &PacketInfo, tcp: &TcpHeader, addr: Address, now: Instant) -> Action {
        let payload = &bytes[info.payload_offset..info.payload_offset + info.payload_len];
        let kind = self.flight_kind(payload, info.dst_port);
        if tcp.flags.syn() {
            // A new connection: nothing of an old one on its ports holds
            // for it (only a SYN with data is diverted).
            self.flights.forget(&FlowKey::from_info(info, true));
            // Data on a SYN (TCP Fast Open) goes out unchanged: split, every
            // piece would be a SYN, and a fake would be another connection
            // attempt (the planner refuses it too). When the server does not
            // take the data, the client sends it again after the handshake,
            // and that segment is handled like any first flight.
            if kind.is_some() {
                bump(&self.counters.passed);
                tracing::debug!(flow = %FlowKey::from_info(info, true), "first flight on a SYN (TCP Fast Open): passed");
            }
            return Action::Reinject;
        }
        let key = FlowKey::from_info(info, true);
        if kind.is_some() {
            // The client's first data segment answers the SYN-ACK: only now
            // does its TTL count for the hop estimate, just in time for this
            // hello's plan.
            self.policy.confirm_synack(&key, tcp.seq, tcp.ack, now);
            // And says where the server's next byte is: its resets and
            // answers on this connection are checked against that.
            if tcp.flags.ack() {
                self.server_seqs.acked(key, tcp.ack, now);
            }
        } else if tcp.flags.ack() {
            // Later data acknowledges what the server sent since: the
            // window follows it even when none of the server's data is
            // sniffed (`auto.success-bytes = 0`).
            self.server_seqs.later_ack(&key, tcp.ack, now);
        }
        let segment = Segment { seq: tcp.seq, payload, bytes, addr };
        match self.flights.step(key, segment, kind, now) {
            Step::Pass => Action::Reinject,
            // If it cannot be sent, the client sends it again.
            Step::Rewrite(held) => Action::originals(vec![held]),
            Step::Held | Step::Duplicate => Action::Hold,
            Step::Release(held) => Action::originals(held),
            Step::Complete(flight) => self.flight(key, flight, now),
            Step::Whole { position, again } => match kind {
                Some(kind) => self.whole(key, bytes, again, kind, position, addr, now),
                None => again.map_or(Action::Reinject, |held| Action::originals(vec![held])),
            },
        }
    }

    /// A TCP first flight that came whole in one segment, `bytes`, or as
    /// `again` when its bytes went out before (planned on so, without
    /// edits). The plan is cut so that nothing in it outgrows the path, as
    /// [`crate::reasm::fit_single`] does.
    #[allow(clippy::too_many_arguments)]
    fn whole(
        &self,
        key: FlowKey,
        bytes: &[u8],
        again: Option<Held>,
        kind: Kind,
        position: FlowPosition,
        addr: Address,
        now: Instant,
    ) -> Action {
        let keep = again.is_some();
        // What goes out when the plan does not replace it.
        let unchanged = |again: Option<Held>| match again {
            Some(held) if held.bytes != bytes => Action::originals(vec![held]),
            _ => Action::Reinject,
        };
        let Ok(packet) = Packet::from_slice(again.as_ref().map_or(bytes, |held| &held.bytes)) else {
            return unchanged(again);
        };
        let lead = crate::reasm::lead(kind, packet.payload());
        let bounds = [packet.payload().len()];
        let max_len = packet.len().max(crate::reasm::MIN_PATH_MTU);
        match self.plan_tcp(&packet, lead, &bounds, max_len, position, keep, now) {
            Planned::Pass => unchanged(again),
            Planned::Drop => Action::Drop,
            Planned::Emit(packets, patch) => {
                let fallback = match (again, patch) {
                    (Some(held), _) if held.bytes != bytes => Out::Original(held),
                    (Some(_), _) => Out::Current,
                    (None, Some(patch)) => {
                        let mut held = Held { bytes: bytes.to_vec(), addr };
                        crate::reasm::rewrite(&mut held, std::slice::from_ref(&patch));
                        self.flights.sent(key, patch, now);
                        Out::Original(held)
                    }
                    (None, None) => Out::Current,
                };
                Action::Emit {
                    out: packets.into_iter().map(|p| Out::Built(p, addr)).collect(),
                    fallback: vec![fallback],
                }
            }
        }
    }

    /// Decides on a reassembled first flight and plans on one packet that
    /// carries all of it, then cuts the plan back to the original sizes.
    ///
    /// The reassembly has handed the held originals over and holds them no
    /// more, so a panic while deciding must not lose them: the runtime's
    /// guard would re-inject only the packet being processed, the last of
    /// them. It is caught here instead, counted like the runtime counts its
    /// own, and the originals go out unchanged and in order.
    fn flight(&self, key: FlowKey, flight: Flight, now: Instant) -> Action {
        let Some(addr) = flight.originals.first().map(|h| h.addr) else { return Action::Reinject };
        let planned = std::panic::catch_unwind(AssertUnwindSafe(|| self.plan_flight(&flight, now)))
            .unwrap_or_else(|_| self.caught_panic("a reassembled TCP first flight"));
        match planned {
            Planned::Pass => Action::originals(flight.originals),
            Planned::Drop => Action::Drop,
            Planned::Emit(packets, patch) => {
                let mut fallback = flight.originals;
                if let Some(patch) = patch {
                    for original in &mut fallback {
                        crate::reasm::rewrite(original, std::slice::from_ref(&patch));
                    }
                    self.flights.sent(key, patch, now);
                }
                Action::Emit {
                    out: packets.into_iter().map(|p| Out::Built(p, addr)).collect(),
                    fallback: fallback.into_iter().map(Out::Original).collect(),
                }
            }
        }
    }

    /// [`Self::flight`] up to its plan.
    fn plan_flight(&self, flight: &Flight, now: Instant) -> Planned {
        let Some(first) = flight.originals.first() else { return Planned::Pass };
        let Ok(first) = Packet::from_slice(&first.bytes) else { return Planned::Pass };
        let Ok(mut combined) = first.try_with_payload(&flight.stream) else { return Planned::Pass };
        if let Some(tcp) = combined.tcp().copied() {
            // PSH (and a FIN) belong to the end of the flight, where the
            // last original segment had them.
            let tail = flight.originals.last().and_then(|h| fastdpi_packet::parse(&h.bytes).ok());
            let tail_flags = tail.and_then(|i| i.tcp().map(|t| t.flags.0)).unwrap_or(0);
            let flags = TcpFlags(tcp.flags.0 | (tail_flags & (TcpFlags::PSH | TcpFlags::FIN)));
            if flags != tcp.flags {
                combined.set_tcp_flags(flags);
            }
        }
        if !flight.retransmission {
            bump(&self.counters.reassembled);
        }
        let lead = crate::reasm::lead(flight.kind, &flight.stream);
        self.plan_tcp(&combined, lead, &flight.bounds, flight.max_len, flight.position, flight.keep, now)
    }

    /// Decides on a TCP first flight that `packet` carries whole, and plans
    /// on it: `bounds` are the payload offsets where the client's own
    /// segments end, `max_len` the length of the longest of them, and
    /// `position` where the flight starts in its connection. The plan is cut
    /// back to those sizes ([`crate::reasm::fit`]).
    ///
    /// `lead` bytes of records in front of a ClientHello (ChangeCipherSpec,
    /// see [`crate::reasm::lead`]) go out first, unchanged, in a segment of
    /// their own. The hello is decided and planned on alone, so that every
    /// position of the strategy (split points, `sni` and `sld` markers,
    /// `ipfrag`, the `tlsrec` of fakes) counts from its first byte and fakes
    /// stand in for it, as for a hello at the start of a segment.
    ///
    /// With `keep` (its bytes went out before) the strategy's edits are
    /// left out; otherwise what they change comes with the plan.
    #[allow(clippy::too_many_arguments)]
    fn plan_tcp(
        &self,
        packet: &Packet,
        lead: usize,
        bounds: &[usize],
        max_len: usize,
        position: FlowPosition,
        keep: bool,
        now: Instant,
    ) -> Planned {
        let (records, hello, bounds, position) = match crate::reasm::split_lead(packet, lead) {
            _ if lead == 0 => (None, Cow::Borrowed(packet), Cow::Borrowed(bounds), position),
            Some((records, hello)) => {
                let bounds: Vec<usize> = bounds.iter().filter(|&&b| b > lead).map(|&b| b - lead).collect();
                let position = FlowPosition { rel_seq: position.rel_seq.wrapping_add(lead as u32), ..position };
                (Some(records), Cow::Owned(hello), Cow::Owned(bounds), position)
            }
            None => return Planned::Pass,
        };
        let l7 = fastdpi_proto::inspect(PROTO_TCP, hello.info().dst_port, hello.payload());
        let seq = hello.tcp().map(|t| t.seq);
        match self.judge(&hello, &l7, seq, Some(position), keep, now) {
            Judgement::Pass => Planned::Pass,
            Judgement::Drop => Planned::Drop,
            Judgement::Desync(packets, desynced) => {
                let real = desynced.real.as_deref().unwrap_or(&hello);
                let packets = crate::reasm::fit(packets, real, &bounds, max_len);
                self.report_desync(&l7, &desynced, &packets, &hello);
                let patch = desynced
                    .real
                    .as_deref()
                    .and_then(|real| Patch::between(seq.unwrap_or(0), hello.payload(), real.payload()));
                Planned::Emit(records.into_iter().chain(packets).collect(), patch)
            }
        }
    }

    /// Counts a panic caught while deciding on packets the reassembly had
    /// handed over (as the runtime counts the ones it catches), so that they
    /// can go out unchanged.
    fn caught_panic(&self, what: &str) -> Planned {
        bump(&self.counters.panics);
        tracing::error!("panic while deciding on {what}: its packets go out unchanged");
        Planned::Pass
    }

    /// A datagram decided on alone.
    fn single(&self, packet: &Packet, l7: &L7, addr: Address, now: Instant) -> Action {
        match self.judge(packet, l7, None, None, false, now) {
            Judgement::Pass => Action::Reinject,
            Judgement::Drop => Action::Drop,
            Judgement::Desync(packets, desynced) => {
                let packets = crate::reasm::fit_single(packets, desynced.real.as_deref().unwrap_or(packet));
                self.report_desync(l7, &desynced, &packets, packet);
                Action::replace(packets, addr)
            }
        }
    }

    fn outbound_udp(&self, bytes: &[u8], info: &PacketInfo, addr: Address, now: Instant) -> Action {
        let payload = &bytes[info.payload_offset..info.payload_offset + info.payload_len];
        let l7 = fastdpi_proto::inspect(PROTO_UDP, info.dst_port, payload);
        if let L7::Quic(initial) = &l7 {
            return self.quic_initial(bytes, info, initial, addr, now);
        }
        let Ok(packet) = Packet::from_slice(bytes) else { return Action::Reinject };
        self.single(&packet, &l7, addr, now)
    }

    /// A client Initial: decided alone when its hello is whole, otherwise
    /// held and decided together with the rest of its group.
    fn quic_initial(
        &self,
        bytes: &[u8],
        info: &PacketInfo,
        initial: &QuicInitialInfo,
        addr: Address,
        now: Instant,
    ) -> Action {
        bump(&self.counters.quic);
        let flow = FlowKey::from_info(info, true);
        let range = info.payload_offset..info.payload_offset + info.payload_len;
        let datagram = Datagram { bytes, payload: range, addr };
        let decide_alone = |l7: L7| {
            let Ok(packet) = Packet::from_slice(bytes) else { return Action::Reinject };
            let (outcome, action) = match self.judge(&packet, &l7, None, None, false, now) {
                Judgement::Pass => (Outcome::Pass, Action::Reinject),
                Judgement::Drop => (Outcome::Drop, Action::Drop),
                Judgement::Desync(packets, desynced) => {
                    self.report_desync(&l7, &desynced, &packets, &packet);
                    (Outcome::Desync, Action::replace(packets, addr))
                }
            };
            self.initials.record(flow, &initial.dcid, outcome, l7.host().map(str::to_string), now);
            action
        };
        match self.initials.step(flow, initial, datagram, now) {
            InitialStep::Alone => decide_alone(L7::Quic(initial.clone())),
            InitialStep::Again { sni } => decide_alone(L7::Quic(QuicInitialInfo { sni, ..initial.clone() })),
            InitialStep::Follow(Outcome::Drop) => {
                bump(&self.counters.dropped);
                Action::Drop
            }
            InitialStep::Follow(_) => Action::Reinject,
            InitialStep::Held => Action::Hold,
            // Held, and older groups pushed out to make room go out
            // unchanged. Their deadlines came before the new one's, so the
            // hold timer already wakes in time for it.
            InitialStep::Evict(groups) => Action::originals(groups.into_iter().flatten().collect()),
            InitialStep::Release(held) => Action::originals(held),
            InitialStep::Complete { datagrams, info: group } => self.quic_group(flow, datagrams, *group, now),
        }
    }

    /// One decision for a group of Initials: drop them all, send fakes
    /// before the first and the group after them, or send it unchanged.
    /// Like a reassembled TCP flight ([`Self::flight`]), the group is held
    /// nowhere else any more: on a panic it goes out unchanged.
    fn quic_group(&self, flow: FlowKey, datagrams: Vec<Held>, info: QuicInitialInfo, now: Instant) -> Action {
        let Some(addr) = datagrams.first().map(|d| d.addr) else { return Action::Reinject };
        let planned = std::panic::catch_unwind(AssertUnwindSafe(|| self.plan_group(flow, &datagrams, info, now)))
            .unwrap_or_else(|_| self.caught_panic("a group of QUIC Initials"));
        match planned {
            Planned::Pass => Action::originals(datagrams),
            Planned::Drop => Action::Drop,
            Planned::Emit(packets, _) => {
                let mut out: Vec<Out> = packets.into_iter().map(|p| Out::Built(p, addr)).collect();
                out.extend(datagrams.iter().skip(1).cloned().map(Out::Original));
                Action::Emit { out, fallback: datagrams.into_iter().map(Out::Original).collect() }
            }
        }
    }

    /// [`Self::quic_group`] up to its plan: the packets to send in place of
    /// the first datagram.
    fn plan_group(&self, flow: FlowKey, datagrams: &[Held], info: QuicInitialInfo, now: Instant) -> Planned {
        let Some(first) = datagrams.first() else { return Planned::Pass };
        let Ok(lead) = Packet::from_slice(&first.bytes) else { return Planned::Pass };
        bump(&self.counters.reassembled);
        let dcid = info.dcid.clone();
        let l7 = L7::Quic(info);
        let host = l7.host().map(str::to_string);
        match self.judge(&lead, &l7, None, None, false, now) {
            Judgement::Pass => {
                self.initials.record(flow, &dcid, Outcome::Pass, host, now);
                Planned::Pass
            }
            Judgement::Drop => {
                self.initials.record(flow, &dcid, Outcome::Drop, host, now);
                Planned::Drop
            }
            Judgement::Desync(packets, desynced) => {
                self.initials.record(flow, &dcid, Outcome::Desync, host, now);
                self.report_desync(&l7, &desynced, &packets, &lead);
                Planned::Emit(packets, None)
            }
        }
    }

    /// Policy decision (with plugin override) and desync plan for one first
    /// flight carried by `packet`, which starts at `position` in its TCP
    /// connection (for `cutoff`). With `keep` its bytes went out before, as
    /// they are: the strategy's edits (`hostcase`, `hostmixcase`,
    /// `hostspace`) are left out, so that the server never gets a byte in
    /// two versions.
    fn judge(
        &self,
        packet: &Packet,
        l7: &L7,
        tcp_seq: Option<u32>,
        position: Option<FlowPosition>,
        keep: bool,
        now: Instant,
    ) -> Judgement {
        #[cfg(test)]
        if self.fail_judge.load(Ordering::Relaxed) {
            panic!("deciding on a first flight failed on purpose (test)");
        }
        let info = packet.info();
        match l7.protocol() {
            Protocol::Tls => bump(&self.counters.tls),
            Protocol::Http => bump(&self.counters.http),
            Protocol::DiscordVoice | Protocol::Stun => bump(&self.counters.voice),
            // QUIC is counted per datagram by the caller.
            Protocol::Quic | Protocol::Dns | Protocol::Unknown => {}
        }

        let profile = self.policy.profile();
        let plugins = self.plugins.load_full().filter(|p| p.wants_connections());
        let (pid, app) = if profile.needs_process_info() || plugins.is_some() || self.track_pid.load(Ordering::Relaxed)
        {
            self.owner_of(info, now)
        } else {
            (None, None)
        };
        let meta = PacketMeta { flow: packet.flow(true), tcp_seq, pid, app: app.as_deref(), now };
        let mut decision = self.policy.decide(&meta, l7);
        if let Some(plugins) = plugins
            && !matches!(decision, Decision::Pass(PassReason::OutOfScope))
        {
            decision = self.consult_plugins(&plugins, decision, l7, info, &meta.flow, pid, app.as_deref());
        }

        match decision {
            Decision::Pass(_) => {
                bump(&self.counters.passed);
                Judgement::Pass
            }
            Decision::Drop { host } => {
                bump(&self.counters.dropped);
                self.flow_event(EventKind::Drop, l7, host.as_deref(), app.as_deref(), None, None, "dropped");
                Judgement::Drop
            }
            Decision::Desync { strategy, level, host } => {
                let strategy = if keep { without_edits(strategy) } else { strategy };
                let (hops, nearby_hops) = self.policy.hop_estimate(info.dst);
                let ctx = DesyncContext {
                    hops,
                    nearby_hops,
                    fallback_ttl: profile.profile.advanced.fallback_ttl,
                    seed: fastdpi_packet::random_u64(),
                    position,
                };
                // With checksum offload, a captured outbound packet carries a
                // placeholder checksum that the NIC fills in later. Everything
                // the planner emits is sent marked "checksums valid", so start
                // from a packet whose checksums really are; badsum fakes are
                // broken on purpose afterwards.
                let mut packet = packet.clone();
                packet.recompute_checksums();
                let plan = fastdpi_desync::plan_packet(&strategy, &packet, l7, &ctx);
                // So that a ServerHello answering a fake is recognised.
                self.policy.note_fakes(&meta.flow, &plan.fakes);
                match plan.verdict {
                    Verdict::Pass => {
                        bump(&self.counters.passed);
                        Judgement::Pass
                    }
                    Verdict::Drop => {
                        bump(&self.counters.dropped);
                        Judgement::Drop
                    }
                    Verdict::Replace(packets) => {
                        let real = match fastdpi_desync::real_packet(&strategy, &packet, l7) {
                            Cow::Owned(real) => Some(Box::new(real)),
                            Cow::Borrowed(_) => None,
                        };
                        Judgement::Desync(packets, Desynced { strategy, level, host, app, real })
                    }
                }
            }
        }
    }

    /// Counts a desync of `original` into `packets` and reports it.
    fn report_desync(&self, l7: &L7, d: &Desynced, packets: &[Packet], original: &Packet) {
        bump(&self.counters.desynced);
        let real = d.real.as_deref().unwrap_or(original);
        let fakes = packets.iter().filter(|p| !is_real(p, real)).count();
        self.counters.fakes.fetch_add(fakes as u64, Ordering::Relaxed);
        if self.events.has_subscribers() {
            let text = d.strategy.to_string();
            let detail = format!("{} packets, {fakes} fake", packets.len());
            let (host, app) = (d.host.as_deref(), d.app.as_deref());
            self.flow_event(EventKind::Desync, l7, host, app, Some(&text), Some(d.level), &detail);
        }
    }

    fn dns_query(&self, bytes: &[u8], addr: Address, now: Instant) -> Action {
        let Some(dns) = self.dns.load_full() else { return Action::Reinject };
        let Ok(packet) = Packet::from_slice(bytes) else { return Action::Reinject };
        let Ok(question) = fastdpi_proto::dns::parse_query(packet.payload()) else { return Action::Reinject };
        if !self.policy.dns_should_redirect(&question.qname) {
            return Action::Reinject;
        }
        let if_idx = addr.network().0;
        let Some(doh) = self.doh.load_full() else {
            return match dns.query(&packet, &question, if_idx, now) {
                Query::Redirected(redirected) => self.redirected(redirected, &question.qname, addr),
                Query::Skipped(why) => self.skipped(&packet, &question.qname, why),
                Query::Untouched => Action::Reinject,
            };
        };
        if let Some(why) = dns.skip(&packet, &question, if_idx, now) {
            return self.skipped(&packet, &question.qname, why);
        }
        match doh.submit(&packet, addr, now) {
            // Answered later (see `doh_answered`).
            Submit::Queued | Submit::InFlight => Action::Drop,
            Submit::Fallback => self.dns_fallback(&packet, &question.qname, addr, now),
        }
    }

    /// A query redirected to the upstream, in place of the client's.
    fn redirected(&self, redirected: Packet, qname: &str, addr: Address) -> Action {
        bump(&self.counters.dns_redirected);
        if self.events.has_subscribers() {
            let detail = format!("query sent to {}", redirected.dst());
            self.emit(EventKind::DnsRedirect, Some("dns"), Some(qname), None, None, None, &detail);
        }
        Action::replace(vec![redirected], addr)
    }

    /// A query left to the server the system asked: a name only it can
    /// answer, or an exclusion of the profile.
    fn skipped(&self, packet: &Packet, qname: &str, why: crate::dns::Skip) -> Action {
        bump(&self.counters.dns_skipped);
        tracing::debug!(name = %qname, server = %packet.dst(), "DNS query not redirected: {why}");
        Action::Reinject
    }

    /// A query DNS over HTTPS does not answer: redirected while the
    /// upstream takes it, else sent on unchanged.
    fn dns_fallback(&self, packet: &Packet, qname: &str, addr: Address, now: Instant) -> Action {
        match self.dns.load().as_ref().and_then(|dns| dns.redirect_query(packet, now)) {
            Some(redirected) => self.redirected(redirected, qname, addr),
            None => Action::Reinject,
        }
    }

    /// What becomes of `job`, a query [`Doh::submit`] took, given what
    /// [`Doh::resolve`] made of it: the answer is injected, with the query
    /// as the fallback should that fail; without one, the fallback takes
    /// the query. The action is for `job`'s packet and address.
    pub(crate) fn doh_answered(&self, job: &Job, resolved: Option<(Packet, &str)>) -> Action {
        let qname = || fastdpi_proto::dns::parse_question(job.packet.payload()).map(|q| q.qname).unwrap_or_default();
        let Some((answer, url)) = resolved else {
            return self.dns_fallback(&job.packet, &qname(), job.addr, Instant::now());
        };
        if self.events.has_subscribers() {
            let detail = format!("answered by {url}");
            self.emit(EventKind::DnsRedirect, Some("dns"), Some(&qname()), None, None, None, &detail);
        }
        let mut inbound = job.addr;
        inbound.set_outbound(false);
        Action::replace(vec![answer], inbound)
    }

    // ------------------------------------------------------------------
    // Held packets.
    // ------------------------------------------------------------------

    /// When the next held flight or group times out.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        match (self.flights.next_deadline(), self.initials.next_deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Re-injects, unchanged and in order, whatever has been held longer
    /// than its timeout. `emit` is called once per flight or group, while
    /// its flow is locked, so later packets of the flow cannot overtake it.
    pub(crate) fn expire(&self, now: Instant, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        let released = self.flights.expire(now, emit) + self.initials.expire(now, emit);
        self.counters.hold_timeouts.fetch_add(released as u64, Ordering::Relaxed);
        released
    }

    /// Re-injects everything held (the handle is about to close).
    pub(crate) fn flush(&self, emit: &mut dyn FnMut(Vec<Held>)) -> usize {
        self.flights.flush(emit) + self.initials.flush(emit)
    }

    /// Forgets finished flows that went quiet (maintenance, ~1/s).
    pub(crate) fn expire_done(&self, now: Instant) {
        self.flights.expire_done(now);
        self.initials.expire_done(now);
        self.server_seqs.expire(now);
    }

    // ------------------------------------------------------------------
    // Process owners, plugins, feedback, events.
    // ------------------------------------------------------------------

    /// PID and executable of the packet's sender: SOCKET-layer table first,
    /// the system connection table as a fallback.
    fn owner_of(&self, info: &PacketInfo, now: Instant) -> (Option<u32>, Option<Arc<str>>) {
        let pid = self.owners.get(info.protocol, info.src, info.src_port, now).or_else(|| match info.protocol {
            PROTO_TCP => fastdpi_sys::netstat::tcp_owner(info.src_socket(), info.dst_socket()),
            PROTO_UDP => fastdpi_sys::netstat::udp_owner(info.src_port, info.dst.is_ipv6()),
            _ => None,
        });
        (pid, pid.and_then(|pid| self.names.get(pid)))
    }

    /// Lets plugins override the policy's decision; an invalid strategy from
    /// a plugin is reported and ignored. So is one with MD5-only fakes for a
    /// server not known to be Unix, which the policy keeps them from as it
    /// skips such levels (see `fastdpi_policy::server_os`); reported once.
    /// When the plugins are busy with another call for too long, the
    /// policy's decision stands. A connection a plugin decided on tested
    /// none of the policy's levels: the policy stops tracking it, so auto
    /// mode learns nothing from it.
    #[allow(clippy::too_many_arguments)]
    fn consult_plugins(
        &self,
        plugins: &Plugins,
        decision: Decision,
        l7: &L7,
        info: &PacketInfo,
        flow: &FlowKey,
        pid: Option<u32>,
        app: Option<&str>,
    ) -> Decision {
        let (strategy, level, host) = match &decision {
            Decision::Desync { strategy, level, host } => (Some(strategy.to_string()), *level, host.clone()),
            Decision::Drop { host } => (None, 0, host.clone()),
            Decision::Pass(_) => (None, 0, l7.host().map(Arc::from)),
        };
        let event = ConnectionEvent {
            protocol: l7.protocol().as_str(),
            host: l7.host(),
            app,
            pid,
            remote_ip: info.dst,
            remote_port: info.dst_port,
            local_port: info.src_port,
            strategy: strategy.as_deref(),
            level,
            payload_len: info.payload_len,
        };
        let Some(answer) = plugins.on_connection(&event) else {
            bump(&self.counters.plugin_busy);
            tracing::debug!(host = l7.host(), "plugins busy: decided without them");
            return decision;
        };
        let overridden = match answer {
            fastdpi_plugin::Decision::Default => None,
            // Passing what the policy passes changes nothing.
            fastdpi_plugin::Decision::Pass if matches!(decision, Decision::Pass(_)) => None,
            fastdpi_plugin::Decision::Pass => Some(Decision::Pass(PassReason::Noop)),
            fastdpi_plugin::Decision::Drop => Some(Decision::Drop { host }),
            fastdpi_plugin::Decision::Strategy(text) => match text.parse::<fastdpi_desync::Strategy>() {
                Ok(strategy)
                    if strategy.md5_only_fakes()
                        && !fastdpi_policy::server_os::drops_md5_only(self.policy.server_os(info.dst)) =>
                {
                    tracing::debug!(host = l7.host(), remote = %info.dst, "plugin strategy with MD5-only fakes refused");
                    if !self.plugin_md5_refused.swap(true, Ordering::Relaxed) {
                        let detail = format!(
                            "plugin strategy '{text}' sends fakes only an MD5 option protects, which a server not \
                             known to be Unix ({}) may accept as data: fastdpi's own decision applies to such servers",
                            info.dst
                        );
                        tracing::warn!("{detail}");
                        self.events.notice(EventKind::PluginError, detail);
                    }
                    None
                }
                Ok(strategy) => Some(Decision::Desync { strategy: Arc::new(strategy), level, host }),
                Err(e) => {
                    self.events
                        .notice(EventKind::PluginError, format!("plugin returned an invalid strategy '{text}': {e}"));
                    None
                }
            },
        };
        match overridden {
            Some(decision) => {
                self.policy.untrack(flow);
                decision
            }
            None => decision,
        }
    }

    /// Feeds one sniffed packet to the policy: the server's answers and
    /// resets, its progress (sampled segments, those ending a write, and
    /// FIN, for `auto.success-bytes`), and the client's writes and closing.
    pub(crate) fn on_sniffed(&self, bytes: &[u8], outbound: bool, now: Instant) {
        let Ok(packet) = Packet::from_slice(bytes) else { return };
        let info = packet.info();
        let Some(tcp) = info.tcp() else { return };
        if outbound {
            let signal = if tcp.flags.fin() || tcp.flags.rst() {
                Signal::ClientClosed
            } else if info.payload_len > 0 {
                Signal::ClientData
            } else {
                return;
            };
            let outcomes = self.policy.on_signal(&packet.flow(true), signal, now);
            self.report(outcomes);
            return;
        }
        if tcp.flags.syn() && tcp.flags.ack() {
            // Diverted nowadays (see `inbound`); harmless if one turns up here.
            self.policy.record_synack(&packet.flow(false), tcp.seq, tcp.ack, info.ttl, now);
            return;
        }
        // What passive DPI forged is dropped on the divert handle and must
        // not count as the server's answer either.
        if self.is_passive_dpi(bytes, info) {
            return;
        }
        let flow = packet.flow(false);
        let payload = packet.payload();
        // Nor what the client's stack ignores: a reset or data outside the
        // server's window is a middlebox's or an off-path guess.
        let fin = tcp.flags.fin() && !tcp.flags.rst();
        if !self.server_seqs.admit(&flow, tcp.seq, payload.len() as u32, fin, now) {
            tracing::debug!(%flow, seq = tcp.seq, rst = tcp.flags.rst(), "sniffed segment outside the server's window: ignored");
            return;
        }
        let signal = if tcp.flags.rst() {
            Some(Signal::Reset)
        } else if is_plain_tls_alert(payload) {
            Some(Signal::Alert)
        } else if fastdpi_proto::tls::is_server_hello(payload) {
            let hello = fastdpi_proto::tls::parse_server_hello(payload).ok();
            let session_id = hello.as_ref().map(|hello| hello.session_id);
            // Unknown (a cut or malformed hello) counts as TLS 1.3: the
            // stricter TLS 1.2 handshake rule only applies when it is sure.
            let tls12 = hello.is_some_and(|hello| hello.selected_version.is_none_or(|v| v < 0x0304));
            Some(Signal::ServerHello { session_id, tls12 })
        } else if fastdpi_proto::http::is_http_response(payload) {
            fastdpi_proto::http::parse_response(payload)
                .ok()
                .map(|r| Signal::HttpResponse { status: r.status, location: r.location })
        } else {
            None
        };
        let mut outcomes = Vec::new();
        if let Some(signal) = signal {
            outcomes = self.policy.on_signal(&flow, signal, now);
        }
        // The answer itself counts as progress too, so it goes after it.
        if !tcp.flags.rst() && (!payload.is_empty() || tcp.flags.fin()) {
            let data =
                Signal::Data { seq: tcp.seq, len: payload.len() as u32, fin: tcp.flags.fin(), push: tcp.flags.psh() };
            outcomes.extend(self.policy.on_signal(&flow, data, now));
        }
        self.report(outcomes);
    }

    /// Records a SOCKET-layer event in the owner table.
    pub(crate) fn on_socket(
        &self,
        event: fastdpi_windivert::Event,
        data: &fastdpi_windivert::SocketData,
        now: Instant,
    ) {
        use fastdpi_windivert::Event;
        match event {
            Event::SocketConnect | Event::SocketBind | Event::SocketAccept => {
                self.owners.insert(data.protocol, data.local_addr, data.local_port, data.process_id, now);
            }
            Event::SocketClose => self.owners.remove(data.protocol, data.local_addr, data.local_port, data.process_id),
            _ => {}
        }
    }

    /// Publishes what auto mode's decay changed. Deleted entries are only
    /// logged: they are housekeeping, not something users act on.
    ///
    /// Entries learned under a `[[rules]]` entry are keyed `host#rule`; the
    /// event names the plain host, like every other event, and the rule in
    /// its detail.
    pub(crate) fn report_decay(&self, events: Vec<fastdpi_policy::DecayEvent>) {
        use fastdpi_policy::DecayEvent;
        use fastdpi_policy::rules::{host_of, rule_of};
        for event in events {
            let (kind, mut detail) = match &event {
                DecayEvent::Deescalated { from, to, .. } => {
                    (EventKind::Deescalated, format!("level {from} -> {to} after a quiet period"))
                }
                DecayEvent::Unlisted { .. } => (EventKind::Unlisted, "left the automatic host list".to_string()),
                DecayEvent::Forgotten { host, stale } => {
                    tracing::debug!(host, stale, "learned entry forgotten");
                    continue;
                }
            };
            let key = event.host();
            if let Some(rule) = rule_of(key) {
                detail.push_str(&format!(" (rule {rule})"));
            }
            self.emit(kind, None, Some(host_of(key)), None, None, None, &detail);
        }
    }

    /// Publishes policy outcomes as events and to plugins (whose `on_result`
    /// runs later, on the plugin thread).
    pub(crate) fn report(&self, outcomes: Vec<PolicyOutcome>) {
        if outcomes.is_empty() {
            return;
        }
        let plugins = self.plugins.load_full().filter(|p| p.wants_results());
        for o in outcomes {
            let (kind, detail) = match &o.kind {
                OutcomeKind::Success => (EventKind::Success, "handshake completed".to_string()),
                OutcomeKind::Failure { reason } => (EventKind::Failure, reason.clone()),
                OutcomeKind::Escalated { from, to } => (EventKind::Escalated, format!("level {from} -> {to}")),
                OutcomeKind::AutoListed => (EventKind::AutoListed, "added to the automatic host list".into()),
            };
            if let Some(plugins) = &plugins
                && let OutcomeKind::Success | OutcomeKind::Failure { .. } = o.kind
            {
                let queued = plugins.on_result(crate::plugins::Outcome {
                    host: o.host.clone(),
                    app: o.app.clone(),
                    strategy: o.strategy.clone(),
                    success: kind == EventKind::Success,
                    reason: detail.clone(),
                });
                if !queued {
                    bump(&self.counters.plugin_results_dropped);
                    tracing::debug!(host = %o.host, "plugin result queue full: outcome not reported to plugins");
                }
            }
            self.emit(kind, None, Some(&o.host), o.app.as_deref(), o.strategy.as_deref(), o.level, &detail);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn flow_event(
        &self,
        kind: EventKind,
        l7: &L7,
        host: Option<&str>,
        app: Option<&str>,
        strategy: Option<&str>,
        level: Option<usize>,
        detail: &str,
    ) {
        if self.events.has_subscribers() {
            self.emit(kind, Some(l7.protocol().as_str()), host.or(l7.host()), app, strategy, level, detail);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        kind: EventKind,
        protocol: Option<&str>,
        host: Option<&str>,
        app: Option<&str>,
        strategy: Option<&str>,
        level: Option<usize>,
        detail: &str,
    ) {
        self.events.emit(EngineEvent {
            ts_ms: now_ms(),
            kind,
            protocol: protocol.map(str::to_string),
            host: host.map(str::to_string),
            app: app.map(str::to_string),
            strategy: strategy.map(str::to_string),
            level,
            detail: detail.to_string(),
        });
    }
}

/// `strategy` without the actions that edit the real bytes (the HTTP host
/// edits), for a flight whose bytes went out before.
fn without_edits(strategy: Arc<Strategy>) -> Arc<Strategy> {
    use fastdpi_desync::Action as Edit;
    if !strategy.actions.iter().any(|a| matches!(a, Edit::HostCase | Edit::HostMixCase | Edit::HostRemoveSpace)) {
        return strategy;
    }
    let actions = strategy
        .actions
        .iter()
        .filter(|a| !matches!(a, Edit::HostCase | Edit::HostMixCase | Edit::HostRemoveSpace))
        .cloned()
        .collect();
    Arc::new(Strategy { actions })
}

/// Whether `p` carries real stream data of `original` (as opposed to a
/// fake): same TTL, valid checksums, original header size and bytes that
/// match the original payload at its sequence offset. Fragments are real.
///
/// A `seqovl` segment starts before `original`, with a decoy the server
/// trims; it is real when what follows the decoy is. One that carries
/// nothing but decoy (a piece [`crate::reasm::fit`] cut off) is a fake.
/// A segment that starts with a plaintext TLS alert record (SSL 3.0 to
/// TLS 1.3 record version, 2 bytes long): the server gave up on a
/// handshake. Encrypted alerts (a TLS 1.2 close_notify, every TLS 1.3
/// alert after the ServerHello) are longer, or not alert records on the
/// wire.
pub(crate) fn is_plain_tls_alert(payload: &[u8]) -> bool {
    matches!(payload, [0x15, 0x03, 0x00..=0x04, 0x00, 0x02, _, _, ..])
}

pub(crate) fn is_real(p: &Packet, original: &Packet) -> bool {
    if p.info().is_fragment {
        return true;
    }
    if p.info().ttl != original.info().ttl || !p.verify_checksums() {
        return false;
    }
    match (p.tcp(), original.tcp()) {
        (Some(t), Some(o)) => {
            if t.header_len != o.header_len || t.flags.ack() != o.flags.ack() {
                return false;
            }
            // Where `p` starts relative to the original, in sequence space.
            let offset = t.seq.wrapping_sub(o.seq) as i32;
            let (decoy, from) = match usize::try_from(offset) {
                Ok(from) => (0, from),
                Err(_) => (offset.unsigned_abs() as usize, 0),
            };
            match p.payload().get(decoy..) {
                Some(data) if !data.is_empty() => {
                    original.payload().get(from..from.saturating_add(data.len())) == Some(data)
                }
                _ => false,
            }
        }
        _ => p.payload() == original.payload(),
    }
}
