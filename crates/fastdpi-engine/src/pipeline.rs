//! Platform-independent packet pipeline.
//!
//! [`Core`] holds everything the packet threads share (policy, DNS
//! redirector, owner table, counters, events, plugin configuration).
//! [`Core::handle`] turns one diverted packet into an [`Action`]; the
//! WinDivert loops in `runtime` are thin wrappers that receive, call it and
//! inject the result. Nothing here touches WinDivert, so the whole decision
//! path is unit-tested on synthetic packets.

use crate::dns::DnsRedirector;
use crate::events::{Counters, EventBus, add, bump};
use crate::flows::OwnerTable;
use crate::{EngineEvent, EventKind};
use arc_swap::{ArcSwap, ArcSwapOption};
use crossbeam_channel::{Receiver, Sender};
use fastdpi_config::{Paths, PluginsConfig, Profile};
use fastdpi_desync::{DesyncContext, Strategy, Verdict};
use fastdpi_packet::{FlowKey, PROTO_TCP, PROTO_UDP, Packet, PacketInfo, SplitMix64};
use fastdpi_plugin::{ConnectionEvent, PluginHost, PluginLimits, ResultEvent};
use fastdpi_policy::{
    CompiledProfile, Decision, Outcome, OutcomeKind, PacketMeta, PassReason, Policy, Signal,
};
use fastdpi_proto::{L7, Protocol};
use fastdpi_sys::process::NameCache;
use std::borrow::Cow;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What to do with a diverted packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Inject the original packet unchanged (with its original address).
    Reinject,
    /// Swallow the original packet.
    Drop,
    /// Swallow the original and inject these packets, in order. Their
    /// checksums are final (`set_checksums_valid` on the address).
    Send(Vec<Packet>),
}

/// Owner table sizing: one entry per active local port and protocol.
const OWNER_CAPACITY: usize = 65_536;
/// How long a socket owner is trusted without a CLOSE event.
const OWNER_TTL: Duration = Duration::from_secs(300);
/// PID → exe name cache.
const NAME_TTL: Duration = Duration::from_secs(30);
const NAME_CAPACITY: usize = 4096;
/// Plugin outcome notifications queued for the maintenance thread.
const RESULT_QUEUE: usize = 4096;
/// Parsed plugin strategies cached per worker.
const STRATEGY_CACHE: usize = 64;

/// Plugin configuration shared by every plugin host (workers, maintenance).
///
/// Hosts compare [`PluginSetup::generation`] with the one they were built
/// from and rebuild themselves when it changed (profile reload).
#[derive(Debug, Clone, Default)]
pub(crate) struct PluginSetup {
    pub(crate) generation: u64,
    /// `<root>/plugins`.
    pub(crate) dir: PathBuf,
    /// Plugins to load, in order (empty when plugins are disabled).
    pub(crate) names: Vec<String>,
    /// `[plugins.settings.<name>]` converted to JSON.
    pub(crate) settings: HashMap<String, serde_json::Value>,
    pub(crate) limits: PluginLimits,
    /// Names reported by the validating load (for `status`).
    pub(crate) loaded: Vec<String>,
    /// Some loaded plugin defines `on_result`.
    pub(crate) wants_results: bool,
}

impl PluginSetup {
    /// Setup for `profile`; `enabled = false` (or an empty plugin list)
    /// yields a setup that loads nothing.
    pub(crate) fn new(profile: &Profile, paths: &Paths, enabled: bool) -> Self {
        let cfg = &profile.plugins;
        let names = if enabled {
            cfg.enabled.clone()
        } else {
            Vec::new()
        };
        Self {
            generation: 0,
            dir: paths.plugins_dir(),
            settings: if names.is_empty() {
                HashMap::new()
            } else {
                plugin_settings(cfg)
            },
            names,
            limits: PluginLimits::default(),
            loaded: Vec::new(),
            wants_results: false,
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.names.is_empty()
    }

    /// Same plugins with the same settings (no reload needed).
    pub(crate) fn same_source(&self, other: &PluginSetup) -> bool {
        if !self.is_active() && !other.is_active() {
            return true;
        }
        self.dir == other.dir
            && self.names == other.names
            && self.settings == other.settings
            && self.limits == other.limits
    }

    /// A fresh host with every plugin loaded; `None` when inactive.
    pub(crate) fn build_host(&self) -> Result<Option<PluginHost>, fastdpi_plugin::PluginError> {
        if !self.is_active() {
            return Ok(None);
        }
        let mut host = PluginHost::new(self.limits);
        host.load_named(&self.dir, &self.names, &|name| {
            self.settings.get(name).cloned()
        })?;
        Ok(Some(host))
    }

    /// Loads the plugins once (validation), records what was loaded and
    /// returns the host.
    pub(crate) fn probe(&mut self) -> Result<Option<PluginHost>, fastdpi_plugin::PluginError> {
        let host = self.build_host()?;
        let infos = host.as_ref().map(PluginHost::plugins).unwrap_or_default();
        self.loaded = infos.iter().map(|i| i.name.clone()).collect();
        self.wants_results = infos.iter().any(|i| i.has_on_result);
        Ok(host)
    }
}

/// `[plugins.settings]` (TOML) → JSON per plugin name.
fn plugin_settings(cfg: &PluginsConfig) -> HashMap<String, serde_json::Value> {
    let mut out = HashMap::with_capacity(cfg.settings.len());
    for (name, value) in cfg.settings.iter() {
        match serde_json::to_value(value) {
            Ok(json) => {
                out.insert(name.clone(), json);
            }
            Err(e) => tracing::warn!(plugin = %name, "plugin settings cannot be converted: {e}"),
        }
    }
    out
}

/// Per-worker mutable state (never shared between threads).
pub(crate) struct WorkerState {
    plugins: Option<PluginHost>,
    /// Generation of [`PluginSetup`] the host was built from.
    plugins_gen: Option<u64>,
    /// Plugin strategy texts → parsed strategy (or the parse error).
    strategies: HashMap<String, Result<Arc<Strategy>, String>>,
    rng: SplitMix64,
}

impl WorkerState {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            plugins: None,
            plugins_gen: None,
            strategies: HashMap::new(),
            rng: SplitMix64::new(seed),
        }
    }

    /// State with a ready plugin host (tests): `generation` must be the
    /// core's current setup generation or the host is rebuilt.
    #[cfg(test)]
    pub(crate) fn with_plugins(seed: u64, host: PluginHost, generation: u64) -> Self {
        Self {
            plugins: Some(host),
            plugins_gen: Some(generation),
            ..Self::new(seed)
        }
    }

    /// The worker's plugin host, (re)built when the setup changed.
    pub(crate) fn plugins(&mut self, core: &Core) -> Option<&mut PluginHost> {
        let setup = core.plugins.load();
        if self.plugins_gen != Some(setup.generation) {
            self.plugins_gen = Some(setup.generation);
            self.strategies.clear();
            self.plugins = None;
            match setup.build_host() {
                Ok(host) => self.plugins = host,
                Err(e) => {
                    tracing::error!("plugins could not be loaded in a worker: {e}");
                    core.events
                        .emit_with(|| EngineEvent::new(EventKind::PluginError, e.to_string()));
                }
            }
        }
        self.plugins.as_mut()
    }

    /// Forces the plugin host to be rebuilt (after a panic inside it).
    pub(crate) fn reset_plugins(&mut self) {
        self.plugins = None;
        self.plugins_gen = None;
        self.strategies.clear();
    }

    /// Parses (cached) a strategy returned by a plugin.
    fn plugin_strategy(&mut self, text: &str) -> Result<Arc<Strategy>, String> {
        if let Some(cached) = self.strategies.get(text) {
            return cached.clone();
        }
        let parsed = text
            .parse::<Strategy>()
            .map(Arc::new)
            .map_err(|e| e.to_string());
        if let Err(e) = &parsed {
            tracing::warn!(strategy = %text, "plugin returned an invalid strategy: {e}");
        }
        if self.strategies.len() >= STRATEGY_CACHE {
            self.strategies.clear();
        }
        self.strategies.insert(text.to_owned(), parsed.clone());
        parsed
    }
}

/// The decision after plugins had their say.
enum Plan {
    Pass,
    Drop {
        host: Option<Arc<str>>,
    },
    Desync {
        strategy: Arc<Strategy>,
        level: usize,
        host: Option<Arc<str>>,
        /// Strategy text supplied by a plugin.
        text: Option<String>,
    },
}

/// Shared packet-processing state.
pub(crate) struct Core {
    pub(crate) policy: Policy,
    pub(crate) dns: ArcSwapOption<DnsRedirector>,
    pub(crate) owners: OwnerTable,
    pub(crate) names: NameCache,
    pub(crate) events: EventBus,
    pub(crate) counters: Counters,
    pub(crate) plugins: ArcSwap<PluginSetup>,
    /// Tuner PID restriction (process info is needed for it).
    pub(crate) pid_scope: Option<u32>,
    results_tx: Sender<Outcome>,
    results_rx: Receiver<Outcome>,
    #[cfg(test)]
    pub(crate) inject_panic: std::sync::atomic::AtomicBool,
}

impl Core {
    pub(crate) fn new(
        policy: Policy,
        dns: Option<DnsRedirector>,
        plugins: PluginSetup,
        pid_scope: Option<u32>,
        event_buffer: usize,
    ) -> Self {
        let (results_tx, results_rx) = crossbeam_channel::bounded(RESULT_QUEUE);
        Self {
            policy,
            dns: ArcSwapOption::from(dns.map(Arc::new)),
            owners: OwnerTable::new(OWNER_CAPACITY, OWNER_TTL),
            names: NameCache::new(NAME_TTL, NAME_CAPACITY),
            events: EventBus::new(event_buffer),
            counters: Counters::default(),
            plugins: ArcSwap::from_pointee(plugins),
            pid_scope,
            results_tx,
            results_rx,
            #[cfg(test)]
            inject_panic: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Outcomes waiting for plugin `on_result` delivery.
    pub(crate) fn results(&self) -> &Receiver<Outcome> {
        &self.results_rx
    }

    /// [`Core::process`] inside `catch_unwind`: a panic re-injects the
    /// original packet (and counts in `stats.panics`).
    pub(crate) fn handle(
        &self,
        worker: &mut WorkerState,
        bytes: &[u8],
        outbound: bool,
        now: Instant,
    ) -> Action {
        match catch_unwind(AssertUnwindSafe(|| {
            self.process(worker, bytes, outbound, now)
        })) {
            Ok(action) => action,
            Err(payload) => {
                bump(&self.counters.panics);
                // The plugin host may have been mid-call: start afresh.
                worker.reset_plugins();
                let msg = panic_message(payload.as_ref());
                tracing::error!("packet processing panicked (packet re-injected): {msg}");
                self.events.emit_with(|| {
                    EngineEvent::new(
                        EventKind::Error,
                        format!("internal error (packet re-injected): {msg}"),
                    )
                });
                Action::Reinject
            }
        }
    }

    /// Classifies one diverted packet and decides what to inject.
    pub(crate) fn process(
        &self,
        worker: &mut WorkerState,
        bytes: &[u8],
        outbound: bool,
        now: Instant,
    ) -> Action {
        bump(&self.counters.diverted);
        #[cfg(test)]
        if self.inject_panic.load(std::sync::atomic::Ordering::Relaxed) {
            panic!("injected test panic");
        }
        let Ok(info) = fastdpi_packet::parse(bytes) else {
            return self.pass();
        };
        if info.is_fragment {
            return self.pass();
        }
        let payload = info
            .payload_offset
            .checked_add(info.payload_len)
            .and_then(|end| bytes.get(info.payload_offset..end))
            .unwrap_or_default();
        if info.protocol == PROTO_UDP {
            if let Some(action) = self.process_dns(&info, bytes, payload, outbound, now) {
                return action;
            }
        }
        if !outbound {
            return self.pass();
        }

        let l7 = fastdpi_proto::inspect(info.protocol, info.dst_port, payload);
        let protocol = l7.protocol();
        match protocol {
            Protocol::Tls => bump(&self.counters.tls),
            Protocol::Http => bump(&self.counters.http),
            Protocol::Quic => bump(&self.counters.quic),
            Protocol::DiscordVoice | Protocol::Stun => bump(&self.counters.voice),
            Protocol::Dns | Protocol::Unknown => return self.pass(),
        }

        let cp = self.policy.profile();
        let (pid, app) = self.owner(&info, &cp, now);
        let meta = PacketMeta {
            flow: FlowKey::from_info(&info, true),
            tcp_seq: info.tcp().map(|t| t.seq),
            pid,
            app: app.as_deref(),
            now,
        };
        let decision = self.policy.decide(&meta, &l7);
        let plan = self.consult_plugins(worker, &cp, &l7, &meta, &info, decision);
        self.execute(
            worker,
            &cp,
            plan,
            bytes,
            &info,
            payload,
            &l7,
            app.as_deref(),
        )
    }

    fn pass(&self) -> Action {
        bump(&self.counters.passed);
        Action::Reinject
    }

    /// DNS redirection: outbound queries to port 53 and inbound replies
    /// from the upstream. `None` when the packet is not DNS business.
    fn process_dns(
        &self,
        info: &PacketInfo,
        bytes: &[u8],
        payload: &[u8],
        outbound: bool,
        now: Instant,
    ) -> Option<Action> {
        let guard = self.dns.load();
        let dns = guard.as_deref()?;
        if outbound {
            if info.dst_port != 53 {
                return None;
            }
            let query = fastdpi_proto::dns::parse_query(payload).ok()?;
            if !self.policy.dns_should_redirect(&query.qname) {
                return Some(self.pass());
            }
            let packet = Packet::from_slice(bytes).ok()?;
            let Some(out) = dns.redirect_query(&packet, now) else {
                return Some(self.pass());
            };
            bump(&self.counters.dns_redirected);
            bump(&self.counters.injected);
            self.events.emit_with(|| EngineEvent {
                protocol: Some(Protocol::Dns.as_str().to_owned()),
                host: Some(query.qname.clone()),
                ..EngineEvent::new(
                    EventKind::DnsRedirect,
                    format!("{} -> {}", info.dst_socket(), out.dst()),
                )
            });
            Some(Action::Send(vec![out]))
        } else {
            if !dns.is_upstream_reply_info(info) {
                return None;
            }
            let packet = Packet::from_slice(bytes).ok()?;
            match dns.restore_reply(&packet, now) {
                Some(out) => {
                    bump(&self.counters.injected);
                    Some(Action::Send(vec![out]))
                }
                None => Some(self.pass()),
            }
        }
    }

    /// Sending process of an outbound packet, when the profile (or the
    /// tuner's PID scope) needs it: owner table, then the OS tables.
    fn owner(
        &self,
        info: &PacketInfo,
        cp: &CompiledProfile,
        now: Instant,
    ) -> (Option<u32>, Option<Arc<str>>) {
        if !(cp.needs_process_info() || self.pid_scope.is_some()) {
            return (None, None);
        }
        let port = info.src_port;
        let pid = self.owners.get(info.protocol, port, now).or_else(|| {
            let pid = match info.protocol {
                PROTO_TCP => fastdpi_sys::netstat::tcp_owner(info.src_socket(), info.dst_socket()),
                PROTO_UDP => fastdpi_sys::netstat::udp_owner(port, info.src.is_ipv6()),
                _ => None,
            }?;
            self.owners.insert(info.protocol, port, pid, now);
            Some(pid)
        });
        let app = pid.and_then(|p| self.names.get(p));
        (pid, app)
    }

    /// Lets plugins override the policy decision. Senders outside the
    /// scope and excluded hosts are a hard boundary plugins cannot cross.
    fn consult_plugins(
        &self,
        worker: &mut WorkerState,
        cp: &CompiledProfile,
        l7: &L7,
        meta: &PacketMeta<'_>,
        info: &PacketInfo,
        decision: Decision,
    ) -> Plan {
        let plan = match decision {
            Decision::Pass(PassReason::OutOfScope | PassReason::Excluded) => return Plan::Pass,
            Decision::Pass(_) => Plan::Pass,
            Decision::Drop { host } => Plan::Drop { host },
            Decision::Desync {
                strategy,
                level,
                host,
            } => Plan::Desync {
                strategy,
                level,
                host,
                text: None,
            },
        };
        let Some(host) = worker.plugins(self) else {
            return plan;
        };
        if !host.wants_connections() {
            return plan;
        }
        let protocol = l7.protocol();
        let (label, level, decided_host): (Option<Cow<'_, str>>, usize, Option<&str>) = match &plan
        {
            Plan::Pass => (None, 0, None),
            Plan::Drop { host } => (Some(Cow::Borrowed("drop")), 0, host.as_deref()),
            Plan::Desync {
                strategy,
                level,
                host,
                ..
            } => (
                Some(strategy_label(cp, protocol, *level, strategy)),
                *level,
                host.as_deref(),
            ),
        };
        let event = ConnectionEvent {
            protocol: protocol.as_str(),
            host: decided_host.or_else(|| l7.host()),
            app: meta.app,
            pid: meta.pid,
            remote_ip: meta.flow.remote.ip(),
            remote_port: meta.flow.remote.port(),
            local_port: meta.flow.local.port(),
            strategy: label.as_deref(),
            level,
            payload_len: info.payload_len,
        };
        let verdict = host.on_connection(&event);
        let host_of = |plan: &Plan| match plan {
            Plan::Pass => None,
            Plan::Drop { host } | Plan::Desync { host, .. } => host.clone(),
        };
        match verdict {
            fastdpi_plugin::Decision::Default => plan,
            fastdpi_plugin::Decision::Pass => Plan::Pass,
            fastdpi_plugin::Decision::Drop => Plan::Drop {
                host: host_of(&plan).or_else(|| l7.host().map(Arc::from)),
            },
            fastdpi_plugin::Decision::Strategy(text) => match worker.plugin_strategy(&text) {
                Ok(strategy) => Plan::Desync {
                    strategy,
                    level,
                    host: host_of(&plan).or_else(|| l7.host().map(Arc::from)),
                    text: Some(text),
                },
                Err(error) => {
                    self.events.emit_with(|| EngineEvent {
                        protocol: Some(protocol.as_str().to_owned()),
                        host: l7.host().map(str::to_owned),
                        app: meta.app.map(str::to_owned),
                        strategy: Some(text.clone()),
                        ..EngineEvent::new(
                            EventKind::PluginError,
                            format!("plugin returned an invalid strategy: {error}"),
                        )
                    });
                    plan
                }
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        worker: &mut WorkerState,
        cp: &CompiledProfile,
        plan: Plan,
        bytes: &[u8],
        info: &PacketInfo,
        payload: &[u8],
        l7: &L7,
        app: Option<&str>,
    ) -> Action {
        let protocol = l7.protocol();
        let (strategy, level, host, text) = match plan {
            Plan::Pass => return self.pass(),
            Plan::Drop { host } => return self.drop_packet(protocol, host.as_deref(), app, None),
            Plan::Desync {
                strategy,
                level,
                host,
                text,
            } => (strategy, level, host, text),
        };
        if strategy.is_noop() {
            return self.pass();
        }
        if strategy.is_drop() {
            return self.drop_packet(protocol, host.as_deref(), app, Some(level));
        }
        let Ok(packet) = Packet::from_slice(bytes) else {
            return self.pass();
        };
        let ctx = DesyncContext {
            hops: self.policy.hops(info.dst),
            fallback_ttl: cp.profile.advanced.fallback_ttl,
            seed: worker.rng.next_u64(),
        };
        match fastdpi_desync::apply(&strategy, &packet, l7, &ctx) {
            Verdict::Pass => self.pass(),
            Verdict::Drop => self.drop_packet(protocol, host.as_deref(), app, Some(level)),
            Verdict::Replace(packets) if packets.is_empty() => {
                self.drop_packet(protocol, host.as_deref(), app, Some(level))
            }
            Verdict::Replace(packets) => {
                let http = protocol == Protocol::Http;
                let fakes = packets
                    .iter()
                    .filter(|p| is_fake(info, payload, p, http))
                    .count();
                bump(&self.counters.desynced);
                add(&self.counters.injected, packets.len());
                add(&self.counters.fakes, fakes);
                self.events.emit_with(|| EngineEvent {
                    protocol: Some(protocol.as_str().to_owned()),
                    host: host.as_deref().map(str::to_owned),
                    app: app.map(str::to_owned),
                    strategy: Some(match text {
                        Some(t) => t,
                        None => strategy_label(cp, protocol, level, &strategy).into_owned(),
                    }),
                    level: Some(level),
                    ..EngineEvent::new(
                        EventKind::Desync,
                        format!("{} packets ({fakes} fake)", packets.len()),
                    )
                });
                Action::Send(packets)
            }
        }
    }

    fn drop_packet(
        &self,
        protocol: Protocol,
        host: Option<&str>,
        app: Option<&str>,
        level: Option<usize>,
    ) -> Action {
        bump(&self.counters.dropped);
        self.events.emit_with(|| EngineEvent {
            protocol: Some(protocol.as_str().to_owned()),
            host: host.map(str::to_owned),
            app: app.map(str::to_owned),
            level,
            ..EngineEvent::new(EventKind::Drop, "packet dropped")
        });
        Action::Drop
    }

    /// Feedback from the sniff handle (inbound TCP): SYN-ACK TTLs for
    /// auto-TTL, RST / ServerHello / HTTP response for auto mode.
    pub(crate) fn feedback(&self, bytes: &[u8], now: Instant) -> Vec<Outcome> {
        let Ok(info) = fastdpi_packet::parse(bytes) else {
            return Vec::new();
        };
        let Some(tcp) = info.tcp().copied() else {
            return Vec::new();
        };
        let flow = FlowKey::from_info(&info, false);
        if tcp.flags.syn() && tcp.flags.ack() {
            self.policy.record_synack_ttl(info.src, info.ttl);
            return Vec::new();
        }
        if tcp.flags.rst() {
            return self.policy.on_signal(&flow, Signal::Reset, now);
        }
        let payload = info
            .payload_offset
            .checked_add(info.payload_len)
            .and_then(|end| bytes.get(info.payload_offset..end))
            .unwrap_or_default();
        if fastdpi_proto::tls::is_server_hello(payload) {
            return self.policy.on_signal(&flow, Signal::ServerHello, now);
        }
        if fastdpi_proto::http::is_http_response(payload) {
            if let Ok(resp) = fastdpi_proto::http::parse_response(payload) {
                return self.policy.on_signal(
                    &flow,
                    Signal::HttpResponse {
                        status: resp.status,
                        location: resp.location,
                    },
                    now,
                );
            }
        }
        Vec::new()
    }

    /// Turns outcomes into events and queues them for plugin `on_result`.
    pub(crate) fn publish_outcomes(&self, outcomes: Vec<Outcome>) {
        if outcomes.is_empty() {
            return;
        }
        if self.events.has_subscribers() {
            for o in &outcomes {
                self.events.emit(outcome_event(o));
            }
        }
        if self.plugins.load().wants_results {
            for o in outcomes {
                if matches!(o.kind, OutcomeKind::Success | OutcomeKind::Failure { .. }) {
                    // Lossy under overload, like events.
                    let _ = self.results_tx.try_send(o);
                }
            }
        }
    }
}

/// Delivers one outcome to `on_result` hooks.
pub(crate) fn deliver_result(host: &mut PluginHost, outcome: &Outcome) {
    if !host.wants_results() {
        return;
    }
    let (success, reason) = match &outcome.kind {
        OutcomeKind::Success => (true, "ok"),
        OutcomeKind::Failure { reason } => (false, reason.as_str()),
        OutcomeKind::Escalated { .. } | OutcomeKind::AutoListed => return,
    };
    host.on_result(&ResultEvent {
        host: &outcome.host,
        app: outcome.app.as_deref(),
        strategy: outcome.strategy.as_deref(),
        success,
        reason,
    });
}

/// Event for a policy outcome.
pub(crate) fn outcome_event(o: &Outcome) -> EngineEvent {
    let (kind, detail) = match &o.kind {
        OutcomeKind::Success => (EventKind::Success, "handshake completed".to_owned()),
        OutcomeKind::Failure { reason } => (EventKind::Failure, reason.clone()),
        OutcomeKind::Escalated { from, to } => {
            (EventKind::Escalated, format!("level {from} -> {to}"))
        }
        OutcomeKind::AutoListed => (
            EventKind::AutoListed,
            "added to the auto host list".to_owned(),
        ),
    };
    EngineEvent {
        host: Some(o.host.clone()),
        app: o.app.clone(),
        strategy: o.strategy.clone(),
        level: o.level,
        ..EngineEvent::new(kind, detail)
    }
}

/// Source text of a strategy for logs/plugins: the profile text when it is
/// one of the profile's own strategies, the canonical form otherwise.
fn strategy_label<'a>(
    cp: &'a CompiledProfile,
    protocol: Protocol,
    level: usize,
    strategy: &Arc<Strategy>,
) -> Cow<'a, str> {
    let profile = &cp.profile;
    match protocol {
        Protocol::Tls | Protocol::Http => {
            let rule = if protocol == Protocol::Tls {
                &cp.tls
            } else {
                &cp.http
            };
            if rule
                .chain
                .get(level)
                .is_some_and(|s| Arc::ptr_eq(s, strategy))
            {
                if let Some(label) = cp.strategy_label(protocol, level) {
                    return Cow::Borrowed(label);
                }
            }
        }
        Protocol::Quic if Arc::ptr_eq(&cp.quic_strategy, strategy) => {
            return Cow::Borrowed(profile.quic.strategy.as_str().trim());
        }
        Protocol::DiscordVoice | Protocol::Stun if Arc::ptr_eq(&cp.voice_strategy, strategy) => {
            return Cow::Borrowed(profile.voice.strategy.as_str().trim());
        }
        _ => {}
    }
    Cow::Owned(strategy.to_string())
}

/// Heuristic: is `p` (emitted for the original packet `orig`) a fake rather
/// than a piece of the real data? Fakes differ from real segments in TTL,
/// checksum, TCP header length (md5sig), ACK flag (datanoack), sequence
/// range (badseq) or content. IP fragments are always real data.
fn is_fake(orig: &PacketInfo, orig_payload: &[u8], p: &Packet, http: bool) -> bool {
    let pi = p.info();
    if pi.is_fragment {
        return false;
    }
    if pi.ttl != orig.ttl {
        return true;
    }
    match (orig.tcp(), pi.tcp()) {
        (Some(o), Some(t)) => {
            if t.header_len != o.header_len || t.flags.ack() != o.flags.ack() {
                return true;
            }
            let rel = t.seq.wrapping_sub(o.seq) as usize;
            let Some(expected) = rel
                .checked_add(p.payload().len())
                .and_then(|end| orig_payload.get(rel..end))
            else {
                return true;
            };
            if !p.verify_checksums() {
                return true;
            }
            // HTTP host tampering changes real bytes without changing length.
            !http && expected != p.payload()
        }
        (None, None) => !p.verify_checksums() || p.payload() != orig_payload,
        _ => true,
    }
}

/// Text of a panic payload.
pub(crate) fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_owned())
}
