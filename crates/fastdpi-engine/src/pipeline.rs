//! Per-packet processing, independent of WinDivert so it can be tested with
//! synthetic packets. The runtime feeds it bytes and sends what it returns.

use crate::dns::DnsRedirector;
use crate::events::{EventBus, now_ms};
use crate::flows::OwnerTable;
use crate::{EngineEvent, EventKind, Stats};
use arc_swap::ArcSwapOption;
use fastdpi_desync::{DesyncContext, Verdict};
use fastdpi_packet::{PROTO_TCP, PROTO_UDP, Packet, PacketInfo};
use fastdpi_plugin::{ConnectionEvent, PluginHost, ResultEvent};
use fastdpi_policy::{Decision, Outcome, OutcomeKind, PacketMeta, PassReason, Policy, Signal};
use fastdpi_proto::{L7, Protocol};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// What to do with a diverted packet.
#[derive(Debug)]
pub(crate) enum Action {
    /// Send the original bytes back unchanged.
    Reinject,
    Drop,
    /// Send these packets instead, in order.
    Send(Vec<Packet>),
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
    pub tls: AtomicU64,
    pub http: AtomicU64,
    pub quic: AtomicU64,
    pub voice: AtomicU64,
    pub errors: AtomicU64,
    pub panics: AtomicU64,
    pub passive_dropped: AtomicU64,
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
            tls: get(&self.tls),
            http: get(&self.http),
            quic: get(&self.quic),
            voice: get(&self.voice),
            errors: get(&self.errors),
            panics: get(&self.panics),
            passive_dropped: get(&self.passive_dropped),
            ..Stats::default()
        }
    }
}

pub(crate) struct Pipeline {
    pub policy: Arc<Policy>,
    pub plugins: ArcSwapOption<Mutex<PluginHost>>,
    pub dns: ArcSwapOption<DnsRedirector>,
    pub owners: OwnerTable,
    pub names: fastdpi_sys::process::NameCache,
    /// Resolve the sender's PID even if the profile does not need it (tuner
    /// PID scope).
    pub track_pid: AtomicBool,
    pub counters: Counters,
    pub events: EventBus,
}

impl Pipeline {
    /// Decides what happens to one diverted packet.
    pub(crate) fn process(&self, bytes: &[u8], outbound: bool, now: Instant) -> Action {
        bump(&self.counters.diverted);
        let Ok(packet) = Packet::from_slice(bytes) else { return Action::Reinject };
        let info = *packet.info();

        if !outbound {
            // Inbound: what passive DPI forged, and replies from the DNS
            // upstream.
            if info.is_tcp() {
                if self.is_passive_dpi(bytes, &info) {
                    bump(&self.counters.passive_dropped);
                    return Action::Drop;
                }
                return Action::Reinject;
            }
            let restored = self.dns.load().as_ref().and_then(|dns| dns.restore_reply(&packet, now));
            return restored.map_or(Action::Reinject, |p| Action::Send(vec![p]));
        }
        if info.is_udp() && info.dst_port == 53 {
            return self.dns_query(&packet, now);
        }

        let l7 = fastdpi_proto::inspect(info.protocol, info.dst_port, packet.payload());
        match l7.protocol() {
            Protocol::Tls => bump(&self.counters.tls),
            Protocol::Http => bump(&self.counters.http),
            Protocol::Quic => bump(&self.counters.quic),
            Protocol::DiscordVoice | Protocol::Stun => bump(&self.counters.voice),
            Protocol::Dns | Protocol::Unknown => {}
        }

        let profile = self.policy.profile();
        let plugins = self.plugins.load_full().filter(|p| p.lock().wants_connections());
        let (pid, app) = if profile.needs_process_info() || plugins.is_some() || self.track_pid.load(Ordering::Relaxed)
        {
            self.owner_of(&info, now)
        } else {
            (None, None)
        };
        let meta =
            PacketMeta { flow: packet.flow(true), tcp_seq: info.tcp().map(|t| t.seq), pid, app: app.as_deref(), now };
        let mut decision = self.policy.decide(&meta, &l7);
        if let Some(plugins) = plugins
            && !matches!(decision, Decision::Pass(PassReason::OutOfScope))
        {
            decision = self.consult_plugins(&plugins, decision, &l7, &info, pid, app.as_deref());
        }

        match decision {
            Decision::Pass(_) => {
                bump(&self.counters.passed);
                Action::Reinject
            }
            Decision::Drop { host } => {
                bump(&self.counters.dropped);
                self.flow_event(EventKind::Drop, &l7, host.as_deref(), app.as_deref(), None, None, "dropped");
                Action::Drop
            }
            Decision::Desync { strategy, level, host } => {
                let ctx = DesyncContext {
                    hops: self.policy.hops(info.dst),
                    fallback_ttl: profile.profile.advanced.fallback_ttl,
                    seed: fastdpi_packet::random_u64(),
                };
                match fastdpi_desync::apply(&strategy, &packet, &l7, &ctx) {
                    Verdict::Pass => {
                        bump(&self.counters.passed);
                        Action::Reinject
                    }
                    Verdict::Drop => {
                        bump(&self.counters.dropped);
                        Action::Drop
                    }
                    Verdict::Replace(packets) => {
                        bump(&self.counters.desynced);
                        let fakes = packets.iter().filter(|p| !is_real(p, &packet)).count();
                        self.counters.fakes.fetch_add(fakes as u64, Ordering::Relaxed);
                        if self.events.has_subscribers() {
                            let text = strategy.to_string();
                            let detail = format!("{} packets, {fakes} fake", packets.len());
                            self.flow_event(
                                EventKind::Desync,
                                &l7,
                                host.as_deref(),
                                app.as_deref(),
                                Some(&text),
                                Some(level),
                                &detail,
                            );
                        }
                        Action::Send(packets)
                    }
                }
            }
        }
    }

    fn is_passive_dpi(&self, bytes: &[u8], info: &PacketInfo) -> bool {
        let profile = self.policy.profile();
        profile.profile.advanced.drop_passive_dpi && crate::passive::is_injected(bytes, info, &profile.profile)
    }

    fn dns_query(&self, packet: &Packet, now: Instant) -> Action {
        let Some(dns) = self.dns.load_full() else { return Action::Reinject };
        let Ok(question) = fastdpi_proto::dns::parse_query(packet.payload()) else { return Action::Reinject };
        if !self.policy.dns_should_redirect(&question.qname) {
            return Action::Reinject;
        }
        match dns.redirect_query(packet, now) {
            Some(redirected) => {
                bump(&self.counters.dns_redirected);
                if self.events.has_subscribers() {
                    let detail = format!("query sent to {}", redirected.dst());
                    self.emit(EventKind::DnsRedirect, Some("dns"), Some(&question.qname), None, None, None, &detail);
                }
                Action::Send(vec![redirected])
            }
            None => Action::Reinject,
        }
    }

    /// PID and executable of the packet's sender: SOCKET-layer table first,
    /// the system connection table as a fallback.
    fn owner_of(&self, info: &PacketInfo, now: Instant) -> (Option<u32>, Option<Arc<str>>) {
        let pid = self.owners.get(info.protocol, info.src_port, now).or_else(|| match info.protocol {
            PROTO_TCP => fastdpi_sys::netstat::tcp_owner(info.src_socket(), info.dst_socket()),
            PROTO_UDP => fastdpi_sys::netstat::udp_owner(info.src_port, info.dst.is_ipv6()),
            _ => None,
        });
        (pid, pid.and_then(|pid| self.names.get(pid)))
    }

    /// Lets plugins override the policy's decision; an invalid strategy from
    /// a plugin is reported and ignored.
    fn consult_plugins(
        &self,
        plugins: &Mutex<PluginHost>,
        decision: Decision,
        l7: &L7,
        info: &PacketInfo,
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
        match plugins.lock().on_connection(&event) {
            fastdpi_plugin::Decision::Default => decision,
            fastdpi_plugin::Decision::Pass => Decision::Pass(PassReason::Noop),
            fastdpi_plugin::Decision::Drop => Decision::Drop { host },
            fastdpi_plugin::Decision::Strategy(text) => match text.parse::<fastdpi_desync::Strategy>() {
                Ok(strategy) => Decision::Desync { strategy: Arc::new(strategy), level, host },
                Err(e) => {
                    self.events
                        .notice(EventKind::PluginError, format!("plugin returned an invalid strategy '{text}': {e}"));
                    decision
                }
            },
        }
    }

    /// Feeds one sniffed inbound packet to the policy.
    pub(crate) fn on_sniffed(&self, bytes: &[u8], now: Instant) {
        let Ok(packet) = Packet::from_slice(bytes) else { return };
        let info = packet.info();
        let Some(tcp) = info.tcp() else { return };
        if tcp.flags.syn() && tcp.flags.ack() {
            self.policy.record_synack_ttl(info.src, info.ttl);
            return;
        }
        // What passive DPI forged is dropped on the divert handle and must
        // not count as the server's answer either.
        if self.is_passive_dpi(bytes, info) {
            return;
        }
        let payload = packet.payload();
        let signal = if tcp.flags.rst() {
            Some(Signal::Reset)
        } else if fastdpi_proto::tls::is_server_hello(payload) {
            Some(Signal::ServerHello)
        } else if fastdpi_proto::http::is_http_response(payload) {
            fastdpi_proto::http::parse_response(payload)
                .ok()
                .map(|r| Signal::HttpResponse { status: r.status, location: r.location })
        } else {
            None
        };
        if let Some(signal) = signal {
            let outcomes = self.policy.on_signal(&packet.flow(false), signal, now);
            self.report(outcomes);
        }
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
                self.owners.insert(data.protocol, data.local_port, data.process_id, now);
            }
            Event::SocketClose => self.owners.remove(data.protocol, data.local_port),
            _ => {}
        }
    }

    /// Publishes policy outcomes as events and to plugins.
    pub(crate) fn report(&self, outcomes: Vec<Outcome>) {
        if outcomes.is_empty() {
            return;
        }
        let plugins = self.plugins.load_full().filter(|p| p.lock().wants_results());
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
                plugins.lock().on_result(&ResultEvent {
                    host: &o.host,
                    app: o.app.as_deref(),
                    strategy: o.strategy.as_deref(),
                    success: kind == EventKind::Success,
                    reason: &detail,
                });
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

/// Whether `p` carries real stream data of `original` (as opposed to a
/// fake): same TTL, valid checksums, original header size and bytes that
/// match the original payload at its sequence offset. Fragments are real.
pub(crate) fn is_real(p: &Packet, original: &Packet) -> bool {
    if p.info().is_fragment {
        return true;
    }
    if p.info().ttl != original.info().ttl || !p.verify_checksums() {
        return false;
    }
    match (p.tcp(), original.tcp()) {
        (Some(t), Some(o)) => {
            let offset = t.seq.wrapping_sub(o.seq) as usize;
            t.header_len == o.header_len
                && t.flags.ack() == o.flags.ack()
                && original.payload().get(offset..offset.saturating_add(p.payload().len())) == Some(p.payload())
        }
        _ => p.payload() == original.payload(),
    }
}
