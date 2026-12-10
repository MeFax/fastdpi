//! [`Policy::decide`]: what to do with a first-flight packet.

use crate::flows::{FlowState, FlowTable};
use crate::{CompiledProfile, Evidence, NO_PID, OverrideMode, Policy, RuleKind, rules, server_os};
use fastdpi_config::QuicAction;
use fastdpi_desync::Strategy;
use fastdpi_packet::FlowKey;
use fastdpi_proto::L7;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// Packet metadata supplied by the engine.
#[derive(Debug, Clone, Copy)]
pub struct PacketMeta<'a> {
    pub flow: FlowKey,
    /// TCP sequence number (for retransmission detection).
    pub tcp_seq: Option<u32>,
    pub pid: Option<u32>,
    /// Executable file name of the sending process, when known.
    pub app: Option<&'a str>,
    pub now: Instant,
}

/// Why a packet is passed untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PassReason {
    /// Sender not in scope.
    OutOfScope,
    /// Host matched an exclude rule.
    Excluded,
    /// Host not targeted (and not auto-listed).
    NotTargeted,
    /// Not targeted, but tracked so auto-hostlist can learn from failures.
    Observing,
    /// No hostname could be extracted, targets are not `all` and no IP set
    /// covers the destination.
    NoHost,
    /// Protocol rule disabled or port not covered.
    RuleDisabled,
    /// Strategy is a no-op.
    Noop,
    /// The destination is on this network (see [`is_local_destination`])
    /// and no `targets.ips` entry names it.
    LocalDestination,
    /// The server is not known to be Unix (it looks like Windows, or its
    /// system is unknown) and every level the host could use sends fakes
    /// only an MD5 option protects, which Windows accepts as data (see
    /// [`server_os`]), or the tuner's candidate does (see
    /// [`crate::OverrideMode::Gated`]).
    NotUnixServer,
}

/// Addresses on this network or a VPN's: loopback, RFC 1918, shared
/// (CGNAT and Tailscale, 100.64.0.0/10), link-local, unique-local and
/// unspecified. Nobody censors them, and a fake sent there arrives with a
/// full TTL: an MD5-signed one becomes stream data on a Windows server on
/// the LAN. GoodbyeDPI leaves them alone too.
pub fn is_local_destination(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (a == 100 && (64..128).contains(&b))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_destination(std::net::IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

/// Result of [`Policy::decide`].
#[derive(Debug, Clone)]
pub enum Decision {
    Pass(PassReason),
    Drop { host: Option<Arc<str>> },
    Desync { strategy: Arc<Strategy>, level: usize, host: Option<Arc<str>> },
}

/// Retransmissions of a first flight that count as a failure: one is
/// packet loss more often than censorship (see `decide_tcp`). The
/// handshake timeout still counts from the last one.
const RETRANSMISSIONS_FOR_FAILURE: u8 = 2;

/// Turns the strategy chosen for a packet into a decision.
fn strategy_decision(strategy: Arc<Strategy>, level: usize, host: Option<Arc<str>>) -> Decision {
    if strategy.is_drop() {
        Decision::Drop { host }
    } else if strategy.is_noop() {
        Decision::Pass(PassReason::Noop)
    } else {
        Decision::Desync { strategy, level, host }
    }
}

impl Policy {
    /// Decides what to do with an outbound first-flight packet.
    ///
    /// * TLS/HTTP: scope → rule enabled & port → host → exclude → targeted
    ///   (lists / all / auto-listed) → level (learned, auto) → Desync.
    ///   Non-targeted hosts are tracked as `Observing` when auto-hostlist is
    ///   on. A packet whose flow+seq was already seen is a retransmission:
    ///   the second one of a connection counts as a failure (if
    ///   `retransmit-is-failure`) and, if that escalates the host, the *new*
    ///   level is used right away.
    /// * QUIC: action pass → Pass; block → Drop for targeted hosts (or all
    ///   when targets.all, also when SNI is unknown); desync → Desync.
    /// * TLS, HTTP and QUIC destinations in the IP sets are targeted when the
    ///   name is missing or matches no list (an excluded name still passes).
    /// * DiscordVoice/Stun: voice rule enabled + sub-flag + port + scope →
    ///   Desync(voice strategy).
    /// * DNS/Unknown → Pass (DNS is handled via [`Policy::dns_should_redirect`]).
    pub fn decide(&self, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let profile = self.profile.load();
        if !self.in_scope(&profile, meta) {
            return Decision::Pass(PassReason::OutOfScope);
        }
        let remote = meta.flow.remote.ip();
        if is_local_destination(remote) && !profile.ips.contains(remote) {
            return Decision::Pass(PassReason::LocalDestination);
        }
        match l7 {
            L7::Tls(_) => self.decide_tcp(&profile, RuleKind::Tls, meta, l7),
            L7::Http(_) => self.decide_tcp(&profile, RuleKind::Http, meta, l7),
            L7::Quic(_) => self.decide_quic(&profile, meta, l7),
            L7::DiscordVoice | L7::Stun => self.decide_voice(&profile, meta, l7),
            L7::Dns(_) => Decision::Pass(PassReason::RuleDisabled),
            L7::Unknown => Decision::Pass(PassReason::NoHost),
        }
    }

    fn in_scope(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>) -> bool {
        match self.pid_scope.load(Ordering::Acquire) {
            NO_PID => profile.app_in_scope(meta.app),
            pid => meta.pid.is_some_and(|p| u64::from(p) == pid),
        }
    }

    pub(crate) fn is_auto_listed(&self, host: &str) -> bool {
        self.learning.lock().auto_listed(host)
    }

    /// The name a TCP connection is judged by: the TLS server name or the
    /// HTTP Host header. A proxy-style HTTP request (`GET http://a/` with
    /// `Host: b`) names two hosts; the server goes by the request line (RFC
    /// 9112 §3.2.2) and DPI boxes mostly by the Host header, so the request
    /// is targeted when either name is, and judged by the targeted one.
    fn tcp_host<'a>(
        &self,
        profile: &CompiledProfile,
        kind: RuleKind,
        meta: &PacketMeta<'_>,
        l7: &'a L7,
    ) -> Option<&'a str> {
        let primary = l7.host();
        let L7::Http(request) = l7 else { return primary };
        let Some(target) = request.target_host.as_deref().filter(|&t| Some(t) != primary) else { return primary };
        let targeted = |name: &str| {
            !profile.hosts.exclude.matches(name)
                && (profile.select(kind, Some(name), meta.flow.remote.ip()).0.is_some()
                    || profile.hosts.include.matches(name)
                    || self.is_auto_listed(name))
        };
        if primary.is_none_or(|name| !targeted(name)) && targeted(target) { Some(target) } else { primary }
    }

    fn decide_tcp(&self, profile: &CompiledProfile, kind: RuleKind, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let host: Option<Arc<str>> = self.tcp_host(profile, kind, meta, l7).map(Arc::from);
        if let Some(chosen) = self.override_strategy.load_full() {
            // A gated override keeps MD5-only fakes from a server not known
            // to be Unix, as the levels below do.
            if chosen.mode == OverrideMode::Gated
                && chosen.strategy.md5_only_fakes()
                && !server_os::drops_md5_only(self.server_os(meta.flow.remote.ip()))
            {
                return Decision::Pass(PassReason::NotUnixServer);
            }
            return Decision::Desync { strategy: chosen.strategy.clone(), level: 0, host };
        }
        let rule = profile.rule(kind);
        if !rule.enabled || rule.chain.is_empty() || !rule.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        let (matched, chain) = profile.select(kind, host.as_deref(), meta.flow.remote.ip());
        // MD5-only fakes go only to a server known to be Unix (see
        // `server_os`).
        let md5_ok = server_os::drops_md5_only(self.server_os(meta.flow.remote.ip()));
        let usable = |level: usize| if md5_ok { Some(level) } else { server_os::level_without_md5_only(chain, level) };
        let Some(host) = host else {
            // Without a name there is nothing to learn; only `targets.all`,
            // the IP sets and rules matching the address reach such
            // connections.
            return if matched.is_some() || profile.hosts.all || profile.ips.contains(meta.flow.remote.ip()) {
                usable(0)
                    .map_or(Decision::Pass(PassReason::NotUnixServer), |l| strategy_decision(chain[l].clone(), l, None))
            } else {
                Decision::Pass(PassReason::NoHost)
            };
        };
        if profile.hosts.exclude.matches(&host) {
            return Decision::Pass(PassReason::Excluded);
        }
        let p = &profile.profile;
        let listed = matched.is_some()
            || profile.hosts.all
            || profile.hosts.include.matches(&host)
            || profile.ips.contains(meta.flow.remote.ip());
        if !listed && !p.targets.auto_hostlist && !self.is_auto_listed(&host) {
            return Decision::Pass(PassReason::NotTargeted);
        }

        let mut flows = self.flows.lock();
        let mut learning = self.learning.lock();

        // A repeated first segment means the previous attempt got nowhere.
        // Once is not enough to say so: on a lossy link (Wi-Fi) a hello is
        // lost now and then, and two such losses within `auto.window`
        // would list or escalate a host nobody blocks. A hello lost twice
        // in a row is far less likely by chance, while a hello a DPI drops
        // is sent again and again, the second time about a second after
        // the first: soon enough to move the connection on in flight.
        if let Some(state) = flows.get_mut(&meta.flow)
            && state.rule == kind
            && !state.resolved
            && meta.tcp_seq.is_some()
            && state.first_seq == meta.tcp_seq
        {
            state.last_seen = meta.now;
            state.hello_at = meta.now;
            state.retransmissions = state.retransmissions.saturating_add(1);
            if p.auto.retransmit_is_failure
                && state.retransmissions >= RETRANSMISSIONS_FOR_FAILURE
                && state.failed_at_level != Some(state.failure_level())
            {
                state.retransmissions = 0;
                state.failed_at_level = Some(state.failure_level());
                let snapshot = state.clone();
                let outcomes = self.record_failure(
                    profile,
                    &mut learning,
                    &snapshot,
                    &meta.flow,
                    "retransmission",
                    Evidence::Strong,
                    meta.now,
                );
                learning.pending.extend(outcomes);
            }
        }

        // Levels are learned per chain: under a rule, the key is `host#rule`,
        // and plain HTTP learns apart from TLS (`http:host`).
        let key = rules::protocol_key(rules::learning_key(&host, matched), kind);
        let targeted = listed || learning.auto_listed(&host);
        let entry = learning.store.get(&key);
        let (strategy, level, learned) = if targeted {
            let learned = if p.auto.enabled { entry.map_or(0, |e| e.level) } else { 0 }.min(chain.len() - 1);
            let Some(level) = usable(learned) else {
                return Decision::Pass(PassReason::NotUnixServer);
            };
            (Some(chain[level].clone()), Some(level), Some(learned))
        } else {
            (None, None, None)
        };
        let epoch = learning.epoch_of(&key);
        drop(learning);

        // Flows carry the learning key (`host#rule` under a rule); the
        // ClientHello in `l7` provides the real session id.
        self.track(&mut flows, meta, kind, l7, &key, strategy.clone(), level, learned, epoch);
        match (strategy, level) {
            (Some(strategy), Some(level)) => strategy_decision(strategy, level, Some(host)),
            _ => Decision::Pass(PassReason::Observing),
        }
    }

    /// Creates or refreshes the flow entry for a first-flight packet.
    #[allow(clippy::too_many_arguments)]
    fn track(
        &self,
        flows: &mut FlowTable,
        meta: &PacketMeta<'_>,
        kind: RuleKind,
        l7: &L7,
        host: &Arc<str>,
        strategy: Option<Arc<Strategy>>,
        level: Option<usize>,
        learned_level: Option<usize>,
        epoch: u64,
    ) {
        let session_id = match l7 {
            L7::Tls(hello) => hello.session_id,
            _ => None,
        };
        if let Some(state) = flows.get_mut(&meta.flow) {
            // The same first segment again (a retransmission): refresh what
            // applies now (the epoch stays the one it started with). A new
            // first segment (HTTP keep-alive, or the port reused by another
            // connection, perhaps to another host) starts a new attempt
            // below, also while the previous one still waits for its
            // verdict: that verdict would be charged to the wrong host and
            // level, and timed from the wrong hello.
            let new_attempt = meta.tcp_seq != state.first_seq;
            if !new_attempt {
                state.strategy = strategy;
                state.level = level;
                state.learned_level = learned_level;
                state.last_seen = meta.now;
                state.session_id = session_id.or(state.session_id);
                return;
            }
        }
        let state = FlowState {
            protocol: l7.protocol(),
            rule: kind,
            host: Some(host.clone()),
            app: meta.app.map(str::to_string),
            strategy,
            level,
            learned_level,
            epoch,
            first_seq: meta.tcp_seq,
            hello_at: meta.now,
            resolved: false,
            failed_at_level: None,
            retransmissions: 0,
            last_seen: meta.now,
            session_id,
            fakes: Vec::new(),
            confirm: None,
        };
        flows.insert(meta.flow, state, meta.now, self.options.flow_ttl);
    }

    fn decide_quic(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let host: Option<Arc<str>> = l7.host().map(Arc::from);
        if self.override_strategy.load().is_some() {
            // While tuning TCP strategies, keep the browser off HTTP/3.
            return Decision::Drop { host };
        }
        let quic = &profile.profile.quic;
        let rule = profile.rules.find(host.as_deref(), meta.flow.remote.ip());
        let (action, strategy) = profile.quic_for(rule);
        if !quic.enabled || action == QuicAction::Pass || !quic.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        // A rule matching the name or the address targets the connection.
        let by_ip = || rule.is_some() || profile.ips.contains(meta.flow.remote.ip());
        let targeted = match &host {
            Some(h) if profile.hosts.exclude.matches(h) => return Decision::Pass(PassReason::Excluded),
            Some(h) => profile.hosts.all || profile.hosts.include.matches(h) || by_ip() || self.is_auto_listed(h),
            None => profile.hosts.all || by_ip(),
        };
        if !targeted {
            return Decision::Pass(if host.is_some() { PassReason::NotTargeted } else { PassReason::NoHost });
        }
        match action {
            QuicAction::Block => Decision::Drop { host },
            _ => strategy_decision(strategy, 0, host),
        }
    }

    fn decide_voice(&self, profile: &CompiledProfile, meta: &PacketMeta<'_>, l7: &L7) -> Decision {
        let voice = &profile.profile.voice;
        let wanted = match l7 {
            L7::DiscordVoice => voice.discord,
            L7::Stun => voice.stun,
            _ => false,
        };
        if !voice.enabled || !wanted || !voice.ports.contains(meta.flow.remote.port()) {
            return Decision::Pass(PassReason::RuleDisabled);
        }
        strategy_decision(profile.voice_strategy.clone(), 0, None)
    }
}
