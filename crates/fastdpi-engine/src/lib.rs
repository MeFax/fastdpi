//! fastdpi packet engine runtime (Windows, WinDivert).
//!
//! # Threads
//!
//! * **workers** (`advanced.workers`, default 2) – `recv` on the *divert*
//!   handle, classify with `fastdpi_proto::inspect`, resolve the sending
//!   process (only when the profile needs it), ask the policy, let plugins
//!   override, plan with `fastdpi_desync::apply`, and `send` the result. Every
//!   packet is processed inside `catch_unwind`; on panic or any error the
//!   original packet is re-injected unchanged, so the engine can never black
//!   hole traffic. Outbound DNS queries / inbound DNS replies are handled by
//!   the DNS redirector instead of the policy.
//! * **sniffer** – `recv` on the *sniff* handle (SNIFF|RECV_ONLY): SYN-ACK
//!   TTLs → `Policy::record_synack_ttl`, RST / ServerHello / HTTP response →
//!   `Policy::on_signal`.
//! * **socket tracker** – only when `needs_process_info`: SOCKET layer
//!   CONNECT/BIND/CLOSE events → `(protocol, local port) → pid` table. Misses
//!   fall back to `fastdpi_sys::netstat`.
//! * **maintenance** – every second: `Policy::tick`, periodic
//!   `save_learned` (every 30 s when dirty), DNS map expiry.
//! * **anti-cheat guard** – every 2 s (when `anticheat.mode = pause`):
//!   process snapshot; while a listed process runs the engine is *paused*
//!   (all WinDivert handles closed; with `unload-driver` the `WinDivert`
//!   service is stopped so the kernel driver is unloaded). Resumes
//!   `resume-delay` seconds after the last one exits.
//!
//! # Sending
//!
//! Every packet the engine emits has had its checksums computed in software
//! (`fastdpi-packet`), so the address must be marked with
//! `Address::set_checksums_valid()` before `send` – otherwise checksum
//! offload would "repair" deliberately broken `badsum` fakes.
//!
//! # Toggling
//!
//! `set_enabled(false)` shuts down and closes every handle (traffic flows
//! natively, the kernel driver stays loaded so re-enabling is instant);
//! `set_enabled(true)` re-opens them. `reload` swaps the compiled policy
//! atomically and re-opens handles only when the generated filters changed.
//!
//! # Details
//!
//! * **Per-packet core.** The decision path (`Core::handle`) is independent
//!   of WinDivert: it takes the raw packet and its direction and returns
//!   *re-inject*, *drop* or *send these packets*. The WinDivert loops only
//!   receive, call it and inject; this is what the unit tests exercise.
//! * **Plugins.** Every worker owns its own `PluginHost` (plugins are loaded
//!   when the worker starts and again after a reload changed them). A plugin
//!   may replace the decision with *pass*, *drop* or a strategy text; texts
//!   are parsed once per worker and cached, an invalid one emits a
//!   `plugin-error` event and the policy decision stands. Plugins are not
//!   consulted for senders outside the profile scope or hosts matching
//!   `targets.exclude`: those are never touched. Outcome notifications
//!   (`on_result`) are delivered by the maintenance thread, which owns a
//!   dedicated plugin host; the sniffer forwards outcomes to it through a
//!   bounded channel (lossy under overload, like events).
//! * **Process attribution** is looked up only when the profile needs it
//!   (`scope.mode = apps`, `exclude-apps`) or a tuner PID scope is set; the
//!   tuner also opens the SOCKET layer for that.
//! * **Reload** re-opens handles when the filters or handle parameters
//!   (workers, priority, queue length/time) changed. The new handles are
//!   opened before the old ones are closed, so there is no gap; if opening
//!   fails the old profile stays active. The DNS redirector is rebuilt only
//!   when its mode or upstreams changed.
//! * **Anti-cheat.** A trigger already running when the engine starts keeps
//!   it paused from the beginning (no handle is ever opened). Process names
//!   match case-insensitively, with a trailing `*` as prefix wildcard. The
//!   guard is off in tuner mode.
//! * **Tuner mode** (`EngineOptions::pid_scope`): learned state lives in
//!   memory only and the anti-cheat guard is not started.
//! * **Data directory.** The engine creates the directories it needs; the
//!   caller is responsible for protecting them (`fastdpi_sys::fsacl`).

use fastdpi_config::{Paths, Profile};
use fastdpi_policy::LearnedEntry;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod dns;
mod events;
pub mod flows;
mod guard;
mod pipeline;
mod runtime;
#[cfg(test)]
mod tests;

use crate::guard::{GuardState, ProcessMatcher};
use crate::pipeline::{Core, PluginSetup};
use crate::runtime::{Backend, SessionConfig, Shared, WinDivertBackend};
use parking_lot::Mutex;
use std::thread::JoinHandle;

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
    /// Packets received on the divert handle.
    pub diverted: u64,
    /// Packets re-injected unchanged.
    pub passed: u64,
    /// Packets replaced by a desync plan.
    pub desynced: u64,
    /// Packets dropped (QUIC block, `drop` strategies, plugins).
    pub dropped: u64,
    /// Packets the engine injected in place of an original (desync output,
    /// rewritten DNS queries and replies).
    pub injected: u64,
    /// Of `injected`, the fake packets.
    pub fakes: u64,
    /// DNS queries redirected to the upstream.
    pub dns_redirected: u64,
    /// Classified first-flight packets per protocol.
    pub tls: u64,
    pub http: u64,
    pub quic: u64,
    /// Discord IP discovery and STUN packets.
    pub voice: u64,
    /// WinDivert receive/send failures.
    pub errors: u64,
    /// Panics caught while processing a packet (packet re-injected).
    pub panics: u64,
    /// Auto-mode feedback (from the policy).
    pub successes: u64,
    pub failures: u64,
    pub escalations: u64,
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
    /// Running packet worker threads (0 while disabled or paused).
    pub workers: usize,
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
    Enabled,
    Disabled,
    Paused,
    Resumed,
    Reloaded,
    PluginError,
    Error,
}

/// Handle to a running engine. Cheap to clone; all methods are thread-safe.
///
/// Dropping the last clone shuts the engine down (like [`Engine::shutdown`]).
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Inner>,
}

/// The engine handle is shared across threads (IPC server, hotkey, ...).
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
};

/// Owned by the [`Engine`] clones only (background threads hold
/// [`Shared`]), so dropping the last clone runs the shutdown.
struct Inner {
    shared: Arc<Shared>,
    /// Dropping the sender stops the background threads.
    stop: Mutex<Option<crossbeam_channel::Sender<()>>>,
    background: Mutex<Vec<JoinHandle<()>>>,
    /// Serializes shutdown; true once done.
    shutdown: Mutex<bool>,
}

impl Inner {
    fn shutdown(&self) -> Result<(), EngineError> {
        let mut done = self.shutdown.lock();
        if *done {
            return Ok(());
        }
        *done = true;
        drop(self.stop.lock().take());
        let threads = std::mem::take(&mut *self.background.lock());
        for t in threads {
            if t.join().is_err() {
                tracing::error!("a background thread terminated with a panic");
            }
        }
        self.shared.shutdown()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Err(e) = self.shutdown() {
            tracing::error!("engine shutdown: {e}");
        }
    }
}

impl Engine {
    /// Requires elevation (`EngineError::NotElevated` otherwise). Loads
    /// WinDivert (search dirs incl. `paths.driver_dir()`), compiles the
    /// policy, loads plugins, validates the filters, opens handles (when
    /// `enabled`) and spawns the threads.
    pub fn start(opts: EngineOptions) -> Result<Engine, EngineError> {
        if !fastdpi_sys::admin::is_elevated() {
            return Err(EngineError::NotElevated);
        }
        opts.paths
            .ensure()
            .map_err(|source| fastdpi_config::ConfigError::Io {
                path: opts.paths.root().to_path_buf(),
                source,
            })?;
        let wd = fastdpi_windivert::WinDivert::load(Some(&opts.paths.driver_dir()))?;
        tracing::info!(path = %wd.path().display(), "WinDivert loaded");
        Self::start_with(opts, Box::new(WinDivertBackend::new(wd)))
    }

    /// [`Engine::start`] after the platform checks, on any backend.
    pub(crate) fn start_with(
        opts: EngineOptions,
        backend: Box<dyn Backend>,
    ) -> Result<Engine, EngineError> {
        let EngineOptions {
            profile,
            paths,
            plugins,
            pid_scope,
            strategy_override,
            enabled,
            event_buffer,
        } = opts;
        let tuner = pid_scope.is_some();
        for warning in profile.validate_structure()? {
            tracing::warn!(profile = %profile.name, "{warning}");
        }
        let policy_options = fastdpi_policy::PolicyOptions {
            max_flows: profile.advanced.max_flows.max(1),
            ..fastdpi_policy::PolicyOptions::default()
        };
        let policy = if tuner {
            fastdpi_policy::Policy::new(
                fastdpi_policy::CompiledProfile::compile(&profile, &paths)?,
                fastdpi_policy::LearnedStore::in_memory(&profile.name),
                policy_options,
            )
        } else {
            fastdpi_policy::load_policy(&profile, &paths, policy_options)?
        };
        policy.set_pid_scope(pid_scope);
        if let Some(text) = strategy_override.as_deref() {
            policy.set_override(Some(runtime::parse_override(text)?));
        }

        let config = SessionConfig::new(&policy.profile(), pid_scope);
        runtime::validate_filters(&*backend, &config.filters)?;

        let mut setup = PluginSetup::new(&profile, &paths, plugins);
        let results_host = setup
            .probe()
            .map_err(|e| EngineError::Plugin(e.to_string()))?
            .filter(|_| setup.wants_results);
        if !setup.loaded.is_empty() {
            tracing::info!(plugins = ?setup.loaded, "plugins loaded");
        }

        let dns = dns::DnsRedirector::from_config(&profile.dns);
        let core = Arc::new(Core::new(policy, dns, setup, pid_scope, event_buffer));
        let shared = Arc::new(Shared::new(
            core, backend, paths, plugins, tuner, config, enabled,
        ));

        // A trigger process that is already running keeps every handle
        // closed from the very beginning.
        let mut guard = GuardState::default();
        let mut matcher = ProcessMatcher::default();
        if !tuner {
            shared.guard_step(&mut guard, &mut matcher);
        }
        if let Err(e) = shared.open_initial() {
            let _ = shared.shutdown();
            return Err(e);
        }

        let (stop_tx, stop_rx) = crossbeam_channel::bounded::<()>(0);
        let background =
            match runtime::spawn_background(&shared, &stop_rx, results_host, guard, matcher) {
                Ok(threads) => threads,
                Err(e) => {
                    drop(stop_tx);
                    let _ = shared.shutdown();
                    return Err(e);
                }
            };
        tracing::info!(
            profile = %shared.core.policy.profile().name(),
            tuner,
            "engine started"
        );
        Ok(Engine {
            inner: Arc::new(Inner {
                shared,
                stop: Mutex::new(Some(stop_tx)),
                background: Mutex::new(background),
                shutdown: Mutex::new(false),
            }),
        })
    }

    fn shared(&self) -> &Shared {
        &self.inner.shared
    }

    /// Current state and counters. Never waits for a control operation in
    /// progress.
    pub fn status(&self) -> EngineStatus {
        self.shared().status()
    }

    /// Whether the user wants the bypass on (also true while paused by the
    /// anti-cheat guard or after handles failed to open).
    pub fn is_enabled(&self) -> bool {
        self.shared().is_enabled()
    }

    /// Instant on/off (see crate docs). Idempotent.
    pub fn set_enabled(&self, enabled: bool) -> Result<(), EngineError> {
        self.shared().set_enabled(enabled)
    }

    /// Switches to another profile without dropping traffic.
    pub fn reload(&self, profile: Profile) -> Result<(), EngineError> {
        self.shared().reload(profile)
    }

    /// Forces a strategy for in-scope TLS/HTTP (tuner); None clears it.
    pub fn set_strategy_override(&self, strategy: Option<&str>) -> Result<(), EngineError> {
        self.shared().set_override(strategy)
    }

    /// New event subscriber (bounded, lossy: slow consumers miss events).
    ///
    /// After [`Engine::shutdown`] the receiver is disconnected.
    pub fn subscribe(&self) -> crossbeam_channel::Receiver<EngineEvent> {
        self.shared().core.events.subscribe()
    }

    pub fn learned(&self) -> Vec<LearnedEntry> {
        self.shared().core.policy.learned()
    }

    pub fn forget(&self, host: Option<&str>) -> usize {
        self.shared().core.policy.forget(host)
    }

    /// Disables the engine and stops the WinDivert driver service.
    pub fn unload_driver(&self) -> Result<bool, EngineError> {
        self.shared().unload_driver()
    }

    /// Stops all threads, closes handles, saves learned state. Idempotent;
    /// other clones observe `EngineState::Stopped`.
    pub fn shutdown(&self) -> Result<(), EngineError> {
        self.inner.shutdown()
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = self.status();
        f.debug_struct("Engine")
            .field("state", &status.state)
            .field("profile", &status.profile)
            .field("workers", &status.workers)
            .finish_non_exhaustive()
    }
}
