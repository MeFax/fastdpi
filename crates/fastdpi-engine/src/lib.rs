//! fastdpi packet engine runtime (Windows, WinDivert).
//!
//! # Threads
//!
//! * **receiver** – `recv` on the *divert* handle; hands each packet to the
//!   worker of its flow (a hash of the 5-tuple, the same for both
//!   directions, keyed at random when the engine starts), so packets of one
//!   flow are processed and sent in the order the kernel diverted them. It
//!   never waits for a worker: a packet whose worker's queue is full is sent
//!   on unchanged and counted (`Stats::queue_full`), except a DNS query the
//!   redirect would take or an answer from its upstream, which the receiver
//!   processes itself (cheap; let through, a query could fetch a hijacked
//!   answer the client then caches).
//! * **workers** (`advanced.workers`, default 2) – classify with
//!   `fastdpi_proto::inspect`, resolve the sending process (only when the
//!   profile needs it), ask the policy, let plugins override, plan with
//!   `fastdpi_desync::apply`, and `send` the result. Every packet is
//!   processed inside `catch_unwind`; on panic or any error the original
//!   packet is re-injected unchanged, so the engine can never black hole
//!   traffic. Deciding on a first flight the reassembly held (below) has
//!   its own guard, so that on a panic all of its held packets go out
//!   unchanged, not only the last one. Outbound DNS queries / inbound DNS
//!   replies are handled by the DNS redirector instead of the policy (in
//!   doh mode, queries are handed to the DoH threads and dropped);
//!   inbound resets and redirects forged by passive DPI are dropped when
//!   `advanced.drop-passive-dpi` is on.
//!   Inbound SYN-ACKs from TLS/HTTP ports are diverted too: they go to
//!   `Policy::record_synack` before they are re-injected, so the client
//!   cannot send its hello (and `ttl=auto` plan it) before the distance to
//!   the server is known. Their TTL counts only once the client's hello
//!   answers them (`Policy::confirm_synack`, right before the hello is
//!   planned), so forged SYN-ACKs cannot set it. The fakes of a plan are
//!   reported to `Policy::note_fakes`, so a ServerHello answering one is
//!   recognised.
//! * **hold timer** – re-injects held first flights (below) whose rest did
//!   not arrive within 150 ms, unchanged and in order.
//! * **sniffer** – `recv` on the *sniff* handle (SNIFF|RECV_ONLY): RST,
//!   ServerHello (with the session id it echoes), HTTP response, a sample of
//!   the server's segments and its FIN (how far its answer got, for
//!   `auto.success-bytes`), and the client's FIN or RST → `Policy::on_signal`.
//!   The server's segments count only inside its receive window, bounded
//!   by what the client's first flight acknowledged (`seqs`): an
//!   out-of-window reset or answer is ignored, as the client's stack does.
//! * **socket tracker** – only when `needs_process_info`: SOCKET layer
//!   CONNECT/BIND/CLOSE events → `(protocol, local address, local port) → pid`
//!   table (a wildcard bind covers its address family). Misses
//!   fall back to `fastdpi_sys::netstat`.
//! * **maintenance** – every second: `Policy::tick`, periodic
//!   `save_learned` (every 30 s when dirty), DNS map expiry, expiry of
//!   finished flows; every 30 s, whether the IPv6 DNS upstream has a route
//!   (IPv6 queries are only redirected while it has).
//! * **DoH** (`dns::doh::WORKERS`, started with the first profile in doh
//!   mode) – post the DNS queries the workers handed over to a DNS-over-HTTPS
//!   server and inject the answers inbound, or send the queries on to the
//!   redirect's upstream (or unchanged) when no server answers in time.
//! * **plugins** – only while a plugin has `on_result`: calls it for the
//!   outcomes the sniffer and maintenance threads queue (bounded, lossy),
//!   so a slow plugin never holds those threads up. Workers call
//!   `on_connection` themselves, but wait at most 2 ms for the Lua state
//!   and otherwise keep the policy's decision (see `plugins`).
//! * **anti-cheat guard** – every 2 s (when `anticheat.mode = pause`):
//!   process snapshot; while a listed process runs (a built-in anti-cheat
//!   service name only counts for an elevated or service process, or one
//!   whose image only administrators can change; see `guard`) the engine is
//!   *paused*
//!   (all WinDivert handles closed; with `unload-driver` the `WinDivert`
//!   service is stopped so the kernel driver is unloaded). Resumes
//!   `resume-delay` seconds after the last one exits.
//!
//! # First flights across packets
//!
//! A post-quantum ClientHello (Chrome, Edge, Firefox) spans two TCP segments
//! and its server_name may be in the second; the same hello over QUIC spans
//! two Initial datagrams. The kernel diverts every outbound segment to the
//! TLS/HTTP ports, and the engine holds the first part of an incomplete
//! first flight until the rest arrives (TCP: `reasm`; QUIC, grouped by
//! Destination Connection ID: `initials`). It decides once on the whole
//! flight, plans on a combined packet and cuts the plan back so no real
//! segment is larger than the client's own. Passes, timeouts and errors
//! re-inject the held originals unchanged and in order; repeats of held
//! bytes are not sent twice. Everything else is passed straight back after a
//! hash lookup, and a flow is no longer looked at once its first flight is
//! done (except for retransmissions of it and new HTTP requests).
//!
//! A first flight that came in one packet can still outgrow it when planned
//! (the TCP option of `md5sig` fakes, a longer name in a fake hello, the
//! `seqovl` prefix); such a plan is cut too, so that nothing goes out longer
//! than the packet, or than 1280 bytes if that is more.
//!
//! # Sending
//!
//! Every packet the engine emits has had its checksums computed in software
//! (`fastdpi-packet`), so the address must be marked with
//! `Address::set_checksums_valid()` before `send` – otherwise checksum
//! offload would "repair" deliberately broken `badsum` fakes. If a built
//! packet cannot be sent, the originals are sent after the rest.
//!
//! # Toggling
//!
//! `set_enabled(false)` closes every handle (traffic flows natively, the
//! kernel driver stays loaded so re-enabling is instant); `set_enabled(true)`
//! re-opens them. `reload` swaps the compiled policy atomically and re-opens
//! handles only when the generated filters changed. Closing loses nothing:
//! the divert handle first stops receiving (new packets flow natively), the
//! packets already queued are drained and sent, held packets are re-injected,
//! and only then is the handle closed.

use fastdpi_config::{Paths, Profile};
use fastdpi_policy::{LearnedEntry, OverrideMode, ServerOs};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod dns;
mod events;
pub mod flows;
#[doc(hidden)]
pub mod fuzzing;
mod guard;
mod initials;
mod passive;
mod pipeline;
mod plugins;
mod reasm;
mod runtime;
mod seqs;
mod table;

/// Engine errors.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    WinDivert(#[from] fastdpi_windivert::Error),
    #[error(transparent)]
    Policy(#[from] fastdpi_policy::PolicyError),
    #[error(transparent)]
    Config(#[from] fastdpi_config::ConfigError),
    #[error("plugin error: {0}")]
    Plugin(String),
    #[error("administrator privileges are required")]
    NotElevated,
    #[error("engine is stopped")]
    Stopped,
    #[error("{0}")]
    Other(String),
}

/// Options for [`Engine::start`].
#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub profile: Profile,
    pub paths: Paths,
    /// Load plugins listed in the profile.
    pub plugins: bool,
    /// Tuner mode: only this PID is in scope and the given strategy (if any)
    /// is forced; learning is not persisted and the anti-cheat guard is off.
    pub pid_scope: Option<u32>,
    /// `fastdpi run --strategy`: forced on every server, MD5-only fakes
    /// included ([`OverrideMode::Forced`]).
    pub strategy_override: Option<String>,
    /// Start enabled (true) or opened-but-disabled.
    pub enabled: bool,
    /// Capacity of each subscriber channel.
    pub event_buffer: usize,
}

impl EngineOptions {
    pub fn new(profile: Profile, paths: Paths) -> Self {
        Self {
            profile,
            paths,
            plugins: true,
            pid_scope: None,
            strategy_override: None,
            enabled: true,
            event_buffer: 1024,
        }
    }
}

/// Coarse engine state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state")]
pub enum EngineState {
    /// Intercepting and bypassing.
    Running,
    /// Turned off by the user (handles closed).
    Disabled,
    /// Paused automatically (anti-cheat guard).
    Paused {
        reason: String,
    },
    /// Fatal error; handles closed.
    Failed {
        error: String,
    },
    Stopped,
}

/// Counters (monotonic since start).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub diverted: u64,
    pub passed: u64,
    pub desynced: u64,
    pub dropped: u64,
    pub injected: u64,
    pub fakes: u64,
    pub dns_redirected: u64,
    /// DNS queries the redirect would have taken but left to the server
    /// the system asked: local names, reverse lookups of local addresses,
    /// `dns.exclude-*` (see [`dns::scope`]).
    #[serde(default)]
    pub dns_skipped: u64,
    /// DNS upstreams whose redirect is paused because they stopped
    /// answering (see [`dns`]): their queries go to the server the system
    /// asked until they answer again.
    #[serde(default)]
    pub dns_paused: Vec<std::net::SocketAddr>,
    /// Times a DNS redirect paused since the `[dns]` settings were applied.
    #[serde(default)]
    pub dns_pauses: u64,
    /// DNS over HTTPS in doh mode, since the `[dns]` settings were applied
    /// (see [`dns::doh`]); None in the other modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<dns::doh::DohStats>,
    pub tls: u64,
    pub http: u64,
    pub quic: u64,
    pub voice: u64,
    pub errors: u64,
    pub panics: u64,
    /// First flights (TLS/HTTP) or QUIC Initial groups put together from
    /// several packets before deciding.
    pub reassembled: u64,
    /// Held first flights re-injected unchanged because the rest did not
    /// arrive in time.
    pub hold_timeouts: u64,
    /// Resets and redirects forged by passive DPI that were dropped.
    pub passive_dropped: u64,
    pub successes: u64,
    pub failures: u64,
    pub escalations: u64,
    /// Levels lowered again by auto mode's decay.
    #[serde(default)]
    pub deescalations: u64,
    /// Automatically listed hosts that expired.
    #[serde(default)]
    pub unlisted: u64,
    /// Fakes the server answered: they got past their TTL (the hop
    /// estimate for that server is lowered) or their fooling.
    #[serde(default)]
    pub fakes_reached: u64,
    /// Desynced TLS connections that went quiet below `auto.success-bytes`.
    #[serde(default)]
    pub stalls: u64,
    /// Broad outages (a captive portal, a dead uplink) during which auto
    /// mode held its learning: many sites failed at once, hardly any worked.
    #[serde(default)]
    pub outages: u64,
    /// Auto mode holds its learning right now because of such an outage.
    #[serde(default)]
    pub learning_held: bool,
    /// First flights judged without plugins because the plugins were busy
    /// with another call for longer than a worker waits.
    #[serde(default)]
    pub plugin_busy: u64,
    /// Outcomes not reported to `on_result` because the plugins had fallen
    /// too far behind.
    #[serde(default)]
    pub plugin_results_dropped: u64,
    /// Packets sent on unchanged, without being looked at, because the
    /// worker of their flow had fallen too far behind.
    #[serde(default)]
    pub queue_full: u64,
    pub tracked_flows: u64,
    pub learned_hosts: u64,
}

/// Snapshot returned by [`Engine::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    #[serde(flatten)]
    pub state: EngineState,
    pub profile: String,
    pub uptime_secs: u64,
    pub stats: Stats,
    /// Loaded WinDivert.dll path.
    pub windivert: Option<String>,
    pub plugins: Vec<String>,
    pub workers: usize,
    /// SIDs of the user accounts the control pipe obeys without elevation:
    /// the engine's own and the one that asked for it to be started
    /// (`--controller`). The engine leaves it empty; the control server
    /// fills it in for the clients it authorizes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controllers: Vec<String>,
    /// This engine is the background one (`fastdpi on`'s daemon or the
    /// service), not a foreground `fastdpi run`. The engine leaves it false;
    /// the process hosting it sets it.
    #[serde(default)]
    pub background: bool,
}

/// Live event for `fastdpi run` / `fastdpi logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEvent {
    /// Milliseconds since the Unix epoch.
    pub ts_ms: u64,
    pub kind: EventKind,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub strategy: Option<String>,
    pub level: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    Desync,
    Drop,
    DnsRedirect,
    Success,
    Failure,
    Escalated,
    AutoListed,
    /// Auto mode lowered a host's level after a quiet period.
    Deescalated,
    /// An automatically listed host expired from the list.
    Unlisted,
    Enabled,
    Disabled,
    Paused,
    Resumed,
    Reloaded,
    PluginError,
    Error,
}

/// Handle to a running engine. Cheap to clone; all methods are thread-safe.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<runtime::Inner>,
}

impl Engine {
    /// Requires elevation (`EngineError::NotElevated` otherwise). Loads
    /// WinDivert (search dirs incl. `paths.driver_dir()`), compiles the
    /// policy, loads plugins, validates the filters, opens handles (when
    /// `enabled`) and spawns the threads.
    pub fn start(opts: EngineOptions) -> Result<Engine, EngineError> {
        runtime::Inner::start(opts).map(|inner| Engine { inner })
    }

    pub fn status(&self) -> EngineStatus {
        self.inner.status()
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    /// Instant on/off (see crate docs). Idempotent.
    pub fn set_enabled(&self, enabled: bool) -> Result<(), EngineError> {
        self.inner.set_enabled(enabled)
    }

    /// Switches to another profile without dropping traffic. Plugins are
    /// loaded again from disk.
    pub fn reload(&self, profile: Profile) -> Result<(), EngineError> {
        self.inner.reload(profile)
    }

    /// Uses `strategy` for every in-scope TLS/HTTP first flight (tuner);
    /// None clears it. With [`OverrideMode::Gated`], MD5-only fakes go only
    /// to servers known to be Unix, as auto mode sends them.
    pub fn set_strategy_override(&self, strategy: Option<&str>, mode: OverrideMode) -> Result<(), EngineError> {
        self.inner.set_strategy_override(strategy, mode)
    }

    /// New event subscriber (bounded, lossy: slow consumers miss events).
    pub fn subscribe(&self) -> crossbeam_channel::Receiver<EngineEvent> {
        self.inner.subscribe()
    }

    pub fn learned(&self) -> Vec<LearnedEntry> {
        self.inner.policy().learned()
    }

    pub fn forget(&self, host: Option<&str>) -> usize {
        self.inner.policy().forget(host)
    }

    /// What the last confirmed SYN-ACK from `ip` says about the server's
    /// system (see `fastdpi_policy::server_os`); the tuner asks it.
    pub fn server_os(&self, ip: std::net::IpAddr) -> Option<ServerOs> {
        self.inner.policy().server_os(ip)
    }

    /// Disables the engine and stops the WinDivert driver service.
    pub fn unload_driver(&self) -> Result<bool, EngineError> {
        self.inner.unload_driver()
    }

    /// Stops all threads, closes handles, saves learned state. Idempotent;
    /// other clones observe `EngineState::Stopped`.
    pub fn shutdown(&self) -> Result<(), EngineError> {
        self.inner.shutdown()
    }
}

#[cfg(test)]
mod tests;
