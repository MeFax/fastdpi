//! WinDivert runtime: sessions (handles + packet threads), control
//! operations and the background threads.
//!
//! * A [`Session`] owns the divert / sniff / socket handles and the threads
//!   reading them. Closing it shuts the handles down for receiving (the
//!   workers drain what is queued, re-injecting it), waits for the threads
//!   and closes the handles.
//! * [`Shared`] serializes control operations (enable/disable, reload,
//!   pause/resume, shutdown) behind one mutex and publishes the resulting
//!   state separately, so `status` never waits for a slow operation.
//! * The WinDivert specifics sit behind [`Backend`], so the control logic is
//!   tested with a fake backend.

use crate::dns::DnsRedirector;
use crate::events::bump;
use crate::guard::{GuardState, GuardStep, ProcessMatcher};
use crate::pipeline::{Action, Core, PluginSetup, WorkerState, deliver_result, panic_message};
use crate::{EngineError, EngineEvent, EngineState, EngineStatus, EventKind};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use fastdpi_config::{AntiCheatMode, DnsConfig, Paths, Profile};
use fastdpi_plugin::PluginHost;
use fastdpi_policy::{CompiledProfile, KernelFilters, PolicyError};
use fastdpi_sys::process::ProcessEntry;
use fastdpi_windivert::{
    Address, Handle, Layer, MAX_PACKET, OpenFlags, PRIORITY_HIGHEST, PRIORITY_LOWEST, Param,
    ShutdownHow, WinDivert,
};
use parking_lot::Mutex;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Maintenance period (policy tick, expiry).
const TICK: Duration = Duration::from_secs(1);
/// Learned state is written at most this often (when changed).
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// Anti-cheat process scan period.
const GUARD_PERIOD: Duration = Duration::from_secs(2);
/// How long closing a session waits for its threads to drain the queue
/// before the handles are closed regardless.
const CLOSE_GRACE: Duration = Duration::from_secs(3);
/// Timeout for stopping the WinDivert driver service.
const DRIVER_STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// WinDivert parameter limits (`windivert.h`).
const QUEUE_LENGTH_RANGE: (u64, u64) = (32, 16_384);
const QUEUE_TIME_RANGE: (u64, u64) = (100, 16_000);
/// Worker thread limits (`advanced.workers`).
const WORKERS_RANGE: (usize, usize) = (1, 16);

// ------------------------------------------------------------------ config

/// Everything a session is opened with; a reload re-opens handles only
/// when this changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionConfig {
    pub(crate) filters: KernelFilters,
    pub(crate) workers: usize,
    pub(crate) priority: i16,
    pub(crate) queue_length: u64,
    pub(crate) queue_time: u64,
}

impl SessionConfig {
    /// Filters and handle parameters for `cp`. With a tuner PID scope the
    /// SOCKET layer is tracked even when the profile does not need it, so
    /// the tuner's own connections are attributed without OS table scans.
    pub(crate) fn new(cp: &CompiledProfile, pid_scope: Option<u32>) -> Self {
        let mut filters = cp.filters();
        if pid_scope.is_some() && filters.socket.is_none() {
            filters.socket = Some(fastdpi_policy::filter::SOCKET_FILTER.to_owned());
        }
        let adv = &cp.profile.advanced;
        Self {
            filters,
            workers: adv.workers.clamp(WORKERS_RANGE.0, WORKERS_RANGE.1),
            priority: adv.priority.clamp(PRIORITY_LOWEST, PRIORITY_HIGHEST),
            queue_length: adv
                .queue_length
                .clamp(QUEUE_LENGTH_RANGE.0, QUEUE_LENGTH_RANGE.1),
            queue_time: adv.queue_time.clamp(QUEUE_TIME_RANGE.0, QUEUE_TIME_RANGE.1),
        }
    }
}

/// Checks every generated filter with `WinDivertHelperCompileFilter`.
pub(crate) fn validate_filters(
    backend: &dyn Backend,
    filters: &KernelFilters,
) -> Result<(), EngineError> {
    let parts = [
        ("divert", Some(filters.divert.as_str()), Layer::Network),
        ("sniff", filters.sniff.as_deref(), Layer::Network),
        ("socket", filters.socket.as_deref(), Layer::Socket),
    ];
    for (name, filter, layer) in parts {
        let Some(filter) = filter else { continue };
        backend.check_filter(filter, layer).map_err(|e| {
            EngineError::Other(format!(
                "the generated {name} filter was rejected by WinDivert: {e} (filter: {filter})"
            ))
        })?;
    }
    Ok(())
}

/// A strategy forced by the tuner.
pub(crate) fn parse_override(text: &str) -> Result<fastdpi_desync::Strategy, EngineError> {
    text.parse().map_err(|source| {
        EngineError::Policy(PolicyError::Strategy {
            field: "strategy-override".to_owned(),
            text: text.to_owned(),
            source,
        })
    })
}

// ----------------------------------------------------------------- backend

/// The platform services the runtime needs (WinDivert, SCM, processes).
pub(crate) trait Backend: Send + Sync + 'static {
    fn check_filter(&self, filter: &str, layer: Layer) -> Result<(), fastdpi_windivert::Error>;
    /// Opens the handles of `cfg` and starts their threads.
    fn open(&self, core: &Arc<Core>, cfg: &SessionConfig) -> Result<Session, EngineError>;
    fn library_path(&self) -> Option<String>;
    /// Stops the WinDivert driver service (`Ok(false)`: was not running).
    fn stop_driver(&self) -> std::io::Result<bool>;
    fn processes(&self) -> Vec<ProcessEntry>;
}

/// The real backend.
pub(crate) struct WinDivertBackend {
    wd: Arc<WinDivert>,
}

impl WinDivertBackend {
    pub(crate) fn new(wd: Arc<WinDivert>) -> Self {
        Self { wd }
    }
}

impl Backend for WinDivertBackend {
    fn check_filter(&self, filter: &str, layer: Layer) -> Result<(), fastdpi_windivert::Error> {
        self.wd.check_filter(filter, layer)
    }

    fn open(&self, core: &Arc<Core>, cfg: &SessionConfig) -> Result<Session, EngineError> {
        open_session(&self.wd, core, cfg)
    }

    fn library_path(&self) -> Option<String> {
        Some(self.wd.path().display().to_string())
    }

    fn stop_driver(&self) -> std::io::Result<bool> {
        fastdpi_sys::service::stop(fastdpi_sys::service::WINDIVERT_SERVICE, DRIVER_STOP_TIMEOUT)
    }

    fn processes(&self) -> Vec<ProcessEntry> {
        fastdpi_sys::process::list()
    }
}

// ----------------------------------------------------------------- session

/// Open handles plus the threads reading them. Dropping closes it.
pub(crate) struct Session {
    handles: Vec<Arc<Handle>>,
    threads: Vec<JoinHandle<()>>,
    workers: usize,
    #[cfg(test)]
    on_close: Option<Box<dyn FnOnce() + Send>>,
}

impl Session {
    fn new() -> Self {
        Self {
            handles: Vec::new(),
            threads: Vec::new(),
            workers: 0,
            #[cfg(test)]
            on_close: None,
        }
    }

    /// A session without handles (fake backends).
    #[cfg(test)]
    pub(crate) fn fake(workers: usize, on_close: Box<dyn FnOnce() + Send>) -> Self {
        let mut session = Self::new();
        session.workers = workers;
        session.on_close = Some(on_close);
        session
    }

    pub(crate) fn workers(&self) -> usize {
        self.workers
    }

    /// Shutdown (receive) → wait for the threads (bounded) → close → join.
    /// Idempotent.
    pub(crate) fn close(&mut self) {
        for h in &self.handles {
            if let Err(e) = h.shutdown(ShutdownHow::Recv) {
                tracing::debug!(layer = ?h.layer(), "WinDivert shutdown failed: {e}");
            }
        }
        let deadline = Instant::now() + CLOSE_GRACE;
        while self.threads.iter().any(|t| !t.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        for h in self.handles.drain(..) {
            if let Err(e) = h.close() {
                tracing::warn!(layer = ?h.layer(), "closing a WinDivert handle failed: {e}");
            }
        }
        for t in self.threads.drain(..) {
            let name = t.thread().name().unwrap_or("packet thread").to_owned();
            if t.join().is_err() {
                tracing::error!("{name} terminated with a panic");
            }
        }
        self.workers = 0;
        #[cfg(test)]
        if let Some(f) = self.on_close.take() {
            f();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

fn spawn(name: String, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>, EngineError> {
    std::thread::Builder::new()
        .name(name.clone())
        .spawn(f)
        .map_err(|e| EngineError::Other(format!("cannot start thread {name}: {e}")))
}

/// Opens the handles of `cfg` and starts workers, sniffer and tracker. On
/// error everything opened so far is closed again (by `Session::drop`).
fn open_session(
    wd: &Arc<WinDivert>,
    core: &Arc<Core>,
    cfg: &SessionConfig,
) -> Result<Session, EngineError> {
    let mut session = Session::new();
    let filters = &cfg.filters;
    let sniff_flags = OpenFlags::SNIFF | OpenFlags::RECV_ONLY;

    // The observing handles first: if one of them fails, no traffic was
    // ever queued on a divert handle that would then be closed.
    let sniff = match filters.sniff.as_deref() {
        Some(f) => {
            let h = Arc::new(wd.open(f, Layer::Network, cfg.priority, sniff_flags)?);
            session.handles.push(Arc::clone(&h));
            Some(h)
        }
        None => None,
    };
    let socket = match filters.socket.as_deref() {
        Some(f) => {
            let h = Arc::new(wd.open(f, Layer::Socket, cfg.priority, sniff_flags)?);
            session.handles.push(Arc::clone(&h));
            Some(h)
        }
        None => None,
    };
    let divert = if filters.divert.trim() == "false" {
        tracing::info!("nothing to intercept (every rule is disabled)");
        None
    } else {
        let h = Arc::new(wd.open(
            &filters.divert,
            Layer::Network,
            cfg.priority,
            OpenFlags::NONE,
        )?);
        for (param, value) in [
            (Param::QueueLength, cfg.queue_length),
            (Param::QueueTime, cfg.queue_time),
        ] {
            if let Err(e) = h.set_param(param, value) {
                tracing::warn!(?param, value, "WinDivertSetParam failed: {e}");
            }
        }
        session.handles.push(Arc::clone(&h));
        Some(h)
    };

    // Sniffer and tracker before the workers, so feedback and owners are
    // collected from the first diverted packet on.
    if let Some(h) = sniff {
        let core = Arc::clone(core);
        session
            .threads
            .push(spawn("fastdpi-sniffer".into(), move || {
                sniffer_loop(&core, &h)
            })?);
    }
    if let Some(h) = socket {
        let core = Arc::clone(core);
        session
            .threads
            .push(spawn("fastdpi-sockets".into(), move || {
                tracker_loop(&core, &h)
            })?);
    }
    if let Some(h) = divert {
        let seed_base = crate::events::now_ms() ^ u64::from(std::process::id()).rotate_left(32);
        for i in 0..cfg.workers {
            let (core, h) = (Arc::clone(core), Arc::clone(&h));
            let seed = seed_base ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            session
                .threads
                .push(spawn(format!("fastdpi-worker-{i}"), move || {
                    worker_loop(&core, &h, seed);
                })?);
            session.workers += 1;
        }
    }
    tracing::info!(
        workers = session.workers,
        sniff = filters.sniff.is_some(),
        socket = filters.socket.is_some(),
        priority = cfg.priority,
        "WinDivert handles opened"
    );
    tracing::debug!(divert = %filters.divert, sniff = ?filters.sniff, "filters");
    Ok(session)
}

/// Logs the first and then every 1000th occurrence.
#[derive(Default)]
struct Throttle(u64);

impl Throttle {
    fn hit(&mut self) -> bool {
        self.0 = self.0.wrapping_add(1);
        self.0 == 1 || self.0 % 1000 == 0
    }
}

/// Backoff after a failed `recv` so a persistent error cannot spin a core.
fn recv_backoff(consecutive: u32) {
    if consecutive > 3 {
        std::thread::sleep(Duration::from_millis(u64::from(consecutive.min(100))));
    }
}

fn worker_loop(core: &Core, handle: &Handle, seed: u64) {
    let mut state = WorkerState::new(seed);
    // Load plugins now rather than on the first packet.
    let _ = state.plugins(core);
    let mut buf = vec![0u8; MAX_PACKET];
    let mut consecutive = 0u32;
    let mut recv_log = Throttle::default();
    let mut send_log = Throttle::default();
    loop {
        let (len, addr) = match handle.recv(&mut buf) {
            Ok(v) => {
                consecutive = 0;
                v
            }
            Err(fastdpi_windivert::Error::Shutdown) => break,
            Err(e) => {
                if handle.is_closed() {
                    break;
                }
                bump(&core.counters.errors);
                consecutive = consecutive.saturating_add(1);
                if recv_log.hit() {
                    tracing::warn!("WinDivertRecv failed: {e}");
                }
                recv_backoff(consecutive);
                continue;
            }
        };
        let Some(packet) = buf.get(..len) else {
            continue;
        };
        let action = core.handle(&mut state, packet, addr.outbound(), Instant::now());
        dispatch(core, handle, packet, &addr, action, &mut send_log);
    }
    tracing::debug!("worker stopped");
}

/// Injects the result of [`Core::handle`]. If emitting the replacement
/// fails the original is re-injected, so the connection never stalls.
fn dispatch(
    core: &Core,
    handle: &Handle,
    original: &[u8],
    addr: &Address,
    action: Action,
    log: &mut Throttle,
) {
    let mut send = |bytes: &[u8], addr: &Address| match handle.send(bytes, addr) {
        Ok(_) => true,
        Err(fastdpi_windivert::Error::Shutdown) => false,
        Err(e) => {
            bump(&core.counters.errors);
            if log.hit() {
                tracing::warn!("WinDivertSend failed: {e}");
            }
            false
        }
    };
    match action {
        Action::Reinject => {
            send(original, addr);
        }
        Action::Drop => {}
        Action::Send(packets) => {
            // Checksums were computed in software (and some deliberately
            // broken): offload must not touch them.
            let mut out = *addr;
            out.set_checksums_valid();
            if !packets.iter().all(|p| send(p.as_bytes(), &out)) {
                send(original, addr);
            }
        }
    }
}

fn sniffer_loop(core: &Core, handle: &Handle) {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut consecutive = 0u32;
    let mut log = Throttle::default();
    loop {
        let len = match handle.recv(&mut buf) {
            Ok((len, _)) => {
                consecutive = 0;
                len
            }
            Err(fastdpi_windivert::Error::Shutdown) => break,
            Err(e) => {
                if handle.is_closed() {
                    break;
                }
                bump(&core.counters.errors);
                consecutive = consecutive.saturating_add(1);
                if log.hit() {
                    tracing::warn!("sniffer: WinDivertRecv failed: {e}");
                }
                recv_backoff(consecutive);
                continue;
            }
        };
        let Some(packet) = buf.get(..len) else {
            continue;
        };
        match catch_unwind(AssertUnwindSafe(|| core.feedback(packet, Instant::now()))) {
            Ok(outcomes) => core.publish_outcomes(outcomes),
            Err(payload) => {
                bump(&core.counters.panics);
                tracing::error!("sniffer panicked: {}", panic_message(payload.as_ref()));
            }
        }
    }
    tracing::debug!("sniffer stopped");
}

fn tracker_loop(core: &Core, handle: &Handle) {
    use fastdpi_windivert::Event;
    let mut consecutive = 0u32;
    let mut log = Throttle::default();
    loop {
        let addr = match handle.recv(&mut []) {
            Ok((_, addr)) => {
                consecutive = 0;
                addr
            }
            Err(fastdpi_windivert::Error::Shutdown) => break,
            Err(e) => {
                if handle.is_closed() {
                    break;
                }
                bump(&core.counters.errors);
                consecutive = consecutive.saturating_add(1);
                if log.hit() {
                    tracing::warn!("socket tracker: WinDivertRecv failed: {e}");
                }
                recv_backoff(consecutive);
                continue;
            }
        };
        let Some(s) = addr.socket() else { continue };
        if s.process_id == 0 || s.local_port == 0 {
            continue;
        }
        match addr.event() {
            Event::SocketConnect | Event::SocketBind => {
                core.owners
                    .insert(s.protocol, s.local_port, s.process_id, Instant::now());
            }
            Event::SocketClose => {
                core.owners
                    .remove_owned(s.protocol, s.local_port, s.process_id);
            }
            _ => {}
        }
    }
    tracing::debug!("socket tracker stopped");
}

// ------------------------------------------------------------------ shared

/// Mutable control state (behind [`Shared::control`]).
struct Control {
    session: Option<Session>,
    /// What the session is (or would be) opened with.
    config: SessionConfig,
    /// Desired by the user (`set_enabled`).
    user_enabled: bool,
    /// Set by the anti-cheat guard.
    paused: Option<String>,
    /// Last failure to open handles.
    failed: Option<String>,
    stopped: bool,
}

#[derive(Debug, Clone)]
struct Published {
    state: EngineState,
    workers: usize,
}

/// State shared by the engine handle and its background threads.
pub(crate) struct Shared {
    pub(crate) core: Arc<Core>,
    backend: Box<dyn Backend>,
    paths: Paths,
    /// `EngineOptions::plugins`.
    plugins_enabled: bool,
    /// Tuner mode: learning is not persisted, no anti-cheat guard.
    pub(crate) tuner: bool,
    started: Instant,
    control: Mutex<Control>,
    published: Mutex<Published>,
    user_enabled: AtomicBool,
}

impl Shared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        core: Arc<Core>,
        backend: Box<dyn Backend>,
        paths: Paths,
        plugins_enabled: bool,
        tuner: bool,
        config: SessionConfig,
        enabled: bool,
    ) -> Self {
        Self {
            core,
            backend,
            paths,
            plugins_enabled,
            tuner,
            started: Instant::now(),
            control: Mutex::new(Control {
                session: None,
                config,
                user_enabled: enabled,
                paused: None,
                failed: None,
                stopped: false,
            }),
            published: Mutex::new(Published {
                state: EngineState::Disabled,
                workers: 0,
            }),
            user_enabled: AtomicBool::new(enabled),
        }
    }

    fn emit(&self, event: EngineEvent) {
        self.core.events.emit(event);
    }

    /// Recomputes the published state from `ctl`.
    fn publish(&self, ctl: &Control) {
        let state = if ctl.stopped {
            EngineState::Stopped
        } else if ctl.session.is_some() {
            EngineState::Running
        } else if !ctl.user_enabled {
            EngineState::Disabled
        } else if let Some(reason) = &ctl.paused {
            EngineState::Paused {
                reason: reason.clone(),
            }
        } else if let Some(error) = &ctl.failed {
            EngineState::Failed {
                error: error.clone(),
            }
        } else {
            EngineState::Disabled
        };
        *self.published.lock() = Published {
            state,
            workers: ctl.session.as_ref().map_or(0, Session::workers),
        };
        self.user_enabled.store(ctl.user_enabled, Ordering::Release);
    }

    /// Opens or closes the session to match the desired state.
    fn apply(&self, ctl: &mut Control) -> Result<(), EngineError> {
        let want = !ctl.stopped && ctl.user_enabled && ctl.paused.is_none();
        let result = if want && ctl.session.is_none() {
            match self.backend.open(&self.core, &ctl.config) {
                Ok(session) => {
                    ctl.session = Some(session);
                    ctl.failed = None;
                    Ok(())
                }
                Err(e) => {
                    tracing::error!("opening WinDivert handles failed: {e}");
                    ctl.failed = Some(e.to_string());
                    Err(e)
                }
            }
        } else {
            if !want {
                if let Some(mut session) = ctl.session.take() {
                    session.close();
                    tracing::info!("WinDivert handles closed");
                }
                if !ctl.user_enabled {
                    ctl.failed = None;
                }
            }
            Ok(())
        };
        self.publish(ctl);
        result
    }

    /// First reconciliation after start (opens handles when enabled).
    pub(crate) fn open_initial(&self) -> Result<(), EngineError> {
        let mut ctl = self.control.lock();
        let result = self.apply(&mut ctl);
        let (enabled, paused) = (ctl.user_enabled, ctl.paused.clone());
        drop(ctl);
        result?;
        if enabled && paused.is_none() {
            self.emit(EngineEvent::new(EventKind::Enabled, "bypass enabled"));
        }
        Ok(())
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.user_enabled.load(Ordering::Acquire)
    }

    pub(crate) fn is_stopped(&self) -> bool {
        matches!(self.published.lock().state, EngineState::Stopped)
    }

    pub(crate) fn status(&self) -> EngineStatus {
        let published = self.published.lock().clone();
        let policy_stats = self.core.policy.stats();
        EngineStatus {
            state: published.state,
            profile: self.core.policy.profile().name().to_owned(),
            uptime_secs: self.started.elapsed().as_secs(),
            stats: self.core.counters.snapshot(&policy_stats),
            windivert: self.backend.library_path(),
            plugins: self.core.plugins.load().loaded.clone(),
            workers: published.workers,
        }
    }

    pub(crate) fn set_enabled(&self, enabled: bool) -> Result<(), EngineError> {
        let mut ctl = self.control.lock();
        if ctl.stopped {
            return Err(EngineError::Stopped);
        }
        let changed = ctl.user_enabled != enabled;
        ctl.user_enabled = enabled;
        let result = self.apply(&mut ctl);
        let paused = ctl.paused.clone();
        drop(ctl);
        match &result {
            Ok(()) if changed && enabled => {
                let detail = match paused {
                    Some(reason) => format!("bypass enabled (paused: {reason})"),
                    None => "bypass enabled".to_owned(),
                };
                tracing::info!("{detail}");
                self.emit(EngineEvent::new(EventKind::Enabled, detail));
            }
            Ok(()) if changed => {
                tracing::info!("bypass disabled");
                self.emit(EngineEvent::new(EventKind::Disabled, "bypass disabled"));
            }
            Ok(()) => {}
            Err(e) => self.emit(EngineEvent::new(EventKind::Error, e.to_string())),
        }
        result
    }

    pub(crate) fn reload(&self, profile: Profile) -> Result<(), EngineError> {
        let mut ctl = self.control.lock();
        if ctl.stopped {
            return Err(EngineError::Stopped);
        }
        for warning in profile.validate_structure()? {
            tracing::warn!(profile = %profile.name, "{warning}");
        }
        let compiled = CompiledProfile::compile(&profile, &self.paths)?;
        let config = SessionConfig::new(&compiled, self.core.pid_scope);
        if config.filters != ctl.config.filters {
            validate_filters(&*self.backend, &config.filters)?;
        }

        let old_setup = self.core.plugins.load_full();
        let mut setup = PluginSetup::new(&profile, &self.paths, self.plugins_enabled);
        let plugins_changed = !setup.same_source(&old_setup);
        if plugins_changed {
            setup
                .probe()
                .map_err(|e| EngineError::Plugin(e.to_string()))?;
            setup.generation = old_setup.generation.wrapping_add(1);
        }

        // New handles first, old ones closed afterwards: there is no moment
        // without a handle (both share the priority, so a packet is
        // diverted to exactly one of them).
        let reopen = config != ctl.config;
        let mut retired = None;
        if reopen && ctl.session.is_some() {
            let session = self.backend.open(&self.core, &config)?;
            retired = ctl.session.replace(session);
        }
        ctl.config = config;

        let old_dns = self.core.policy.profile().profile.dns.clone();
        let name = compiled.profile.name.clone();
        self.core.policy.swap_profile(compiled);
        if dns_changed(&old_dns, &profile.dns) {
            self.core
                .dns
                .store(DnsRedirector::from_config(&profile.dns).map(Arc::new));
        }
        if plugins_changed {
            self.core.plugins.store(Arc::new(setup));
        }
        let reopened = retired.is_some();
        if let Some(mut old) = retired {
            old.close();
        }
        // Handles that failed to open before (Failed state) are retried with
        // the new profile; otherwise this only republishes the state.
        let opened = self.apply(&mut ctl);
        drop(ctl);

        let detail = if reopened {
            format!("profile '{name}' active (handles re-opened)")
        } else {
            format!("profile '{name}' active")
        };
        tracing::info!("{detail}");
        self.emit(EngineEvent::new(EventKind::Reloaded, detail));
        if let Err(e) = &opened {
            self.emit(EngineEvent::new(EventKind::Error, e.to_string()));
        }
        opened
    }

    pub(crate) fn set_override(&self, strategy: Option<&str>) -> Result<(), EngineError> {
        if self.is_stopped() {
            return Err(EngineError::Stopped);
        }
        let parsed = strategy.map(parse_override).transpose()?;
        self.core.policy.set_override(parsed);
        Ok(())
    }

    /// Disables the engine and stops the driver service.
    pub(crate) fn unload_driver(&self) -> Result<bool, EngineError> {
        self.set_enabled(false)?;
        let stopped = self.backend.stop_driver().map_err(|e| {
            EngineError::Other(format!("stopping the WinDivert driver service failed: {e}"))
        })?;
        if stopped {
            tracing::info!("WinDivert driver unloaded");
        }
        Ok(stopped)
    }

    /// Anti-cheat pause: closes every handle (and unloads the driver).
    fn pause(&self, reason: String, unload_driver: bool) {
        let mut ctl = self.control.lock();
        if ctl.stopped || ctl.paused.is_some() {
            return;
        }
        ctl.paused = Some(reason.clone());
        // Closing never fails.
        let _ = self.apply(&mut ctl);
        if unload_driver {
            match self.backend.stop_driver() {
                Ok(true) => tracing::info!("WinDivert driver unloaded while paused"),
                Ok(false) => {}
                Err(e) => tracing::warn!("could not unload the WinDivert driver: {e}"),
            }
        }
        drop(ctl);
        tracing::warn!("interception paused: {reason}");
        self.emit(EngineEvent::new(EventKind::Paused, reason));
    }

    /// End of an anti-cheat pause: reopens unless the user disabled.
    fn resume(&self) {
        let mut ctl = self.control.lock();
        if ctl.stopped || ctl.paused.is_none() {
            return;
        }
        ctl.paused = None;
        let result = self.apply(&mut ctl);
        let enabled = ctl.user_enabled;
        drop(ctl);
        let detail = if enabled {
            "anti-cheat process gone; interception resumed"
        } else {
            "anti-cheat process gone (bypass stays disabled)"
        };
        tracing::info!("{detail}");
        self.emit(EngineEvent::new(EventKind::Resumed, detail));
        if let Err(e) = result {
            self.emit(EngineEvent::new(EventKind::Error, e.to_string()));
        }
    }

    /// One anti-cheat evaluation (see [`GuardState`]).
    pub(crate) fn guard_step(&self, guard: &mut GuardState, matcher: &mut ProcessMatcher) {
        let cp = self.core.policy.profile();
        let ac = &cp.profile.anticheat;
        let now = Instant::now();
        let active = !self.tuner && ac.mode == AntiCheatMode::Pause;
        let step = if active {
            matcher.update(&ac.processes);
            if matcher.is_empty() {
                guard.step(None, now, Duration::ZERO)
            } else {
                let processes = self.backend.processes();
                if processes.is_empty() {
                    // Snapshot failed: no information, change nothing.
                    return;
                }
                guard.step(
                    matcher.first_running(&processes),
                    now,
                    Duration::from_secs(ac.resume_delay),
                )
            }
        } else {
            guard.step(None, now, Duration::ZERO)
        };
        let unload = ac.unload_driver;
        drop(cp);
        match step {
            GuardStep::Pause(name) => {
                self.pause(format!("anti-cheat process {name} is running"), unload);
            }
            GuardStep::Resume => self.resume(),
            GuardStep::Stay => {}
        }
    }

    /// Final stop: closes handles, saves learned state, disconnects
    /// subscribers. Idempotent.
    pub(crate) fn shutdown(&self) -> Result<(), EngineError> {
        let mut ctl = self.control.lock();
        if ctl.stopped {
            return Ok(());
        }
        ctl.stopped = true;
        if let Some(mut session) = ctl.session.take() {
            session.close();
        }
        self.publish(&ctl);
        drop(ctl);
        let saved = if self.tuner {
            Ok(())
        } else {
            self.core
                .policy
                .save_learned()
                .map(|_| ())
                .map_err(EngineError::from)
        };
        if let Err(e) = &saved {
            tracing::error!("saving learned state failed: {e}");
        }
        self.core.events.close();
        tracing::info!("engine stopped");
        saved
    }
}

fn dns_changed(old: &DnsConfig, new: &DnsConfig) -> bool {
    old.mode != new.mode || old.upstream != new.upstream || old.upstream_v6 != new.upstream_v6
}

// -------------------------------------------------------------- background

enum Wake {
    Stop,
    Result(Option<fastdpi_policy::Outcome>),
    Timeout,
}

/// Maintenance thread: policy tick (timeouts → outcomes), periodic saving,
/// expiry, and plugin `on_result` delivery (this thread owns the results
/// plugin host; outcomes from the sniffer arrive through a channel).
pub(crate) fn maintenance_loop(
    shared: &Shared,
    stop: &Receiver<()>,
    mut host: Option<PluginHost>,
    mut host_gen: u64,
) {
    let core = &*shared.core;
    let results = core.results().clone();
    let mut next_tick = Instant::now() + TICK;
    let mut next_save = Instant::now() + SAVE_EVERY;
    loop {
        let timeout = next_tick.saturating_duration_since(Instant::now());
        let wake = crossbeam_channel::select! {
            recv(stop) -> _ => Wake::Stop,
            recv(results) -> msg => Wake::Result(msg.ok()),
            default(timeout) => Wake::Timeout,
        };
        match wake {
            Wake::Stop => break,
            Wake::Result(Some(outcome)) => {
                if let Some(h) = host.as_mut() {
                    if let Err(payload) =
                        catch_unwind(AssertUnwindSafe(|| deliver_result(h, &outcome)))
                    {
                        bump(&core.counters.panics);
                        tracing::error!(
                            "plugin on_result panicked: {}",
                            panic_message(payload.as_ref())
                        );
                        host = None;
                        host_gen = host_gen.wrapping_add(1);
                    }
                }
            }
            Wake::Result(None) | Wake::Timeout => {}
        }
        let now = Instant::now();
        if now < next_tick {
            continue;
        }
        next_tick = now + TICK;
        let work = catch_unwind(AssertUnwindSafe(|| {
            core.publish_outcomes(core.policy.tick(now));
            if let Some(dns) = core.dns.load().as_deref() {
                dns.expire(now);
            }
            core.owners.expire(now);

            let setup = core.plugins.load();
            if setup.generation != host_gen {
                host_gen = setup.generation;
                host = None;
                if setup.wants_results {
                    match setup.build_host() {
                        Ok(h) => host = h,
                        Err(e) => tracing::error!("plugins could not be loaded for results: {e}"),
                    }
                }
            }

            if !shared.tuner && now >= next_save {
                next_save = now + SAVE_EVERY;
                match core.policy.save_learned() {
                    Ok(true) => tracing::debug!("learned state saved"),
                    Ok(false) => {}
                    Err(e) => tracing::warn!("saving learned state failed: {e}"),
                }
            }
        }));
        if let Err(payload) = work {
            bump(&core.counters.panics);
            tracing::error!("maintenance panicked: {}", panic_message(payload.as_ref()));
        }
    }
    tracing::debug!("maintenance stopped");
}

/// Anti-cheat guard thread.
pub(crate) fn guard_loop(
    shared: &Shared,
    stop: &Receiver<()>,
    mut guard: GuardState,
    mut matcher: ProcessMatcher,
) {
    // Nothing is ever sent on `stop`: dropping the sender (disconnect) ends
    // the loop.
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(GUARD_PERIOD) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            shared.guard_step(&mut guard, &mut matcher)
        })) {
            tracing::error!(
                "anti-cheat guard panicked: {}",
                panic_message(payload.as_ref())
            );
        }
    }
    tracing::debug!("anti-cheat guard stopped");
}

/// Starts the background threads (maintenance always; the anti-cheat guard
/// unless in tuner mode).
pub(crate) fn spawn_background(
    shared: &Arc<Shared>,
    stop: &Receiver<()>,
    results_host: Option<PluginHost>,
    guard: GuardState,
    matcher: ProcessMatcher,
) -> Result<Vec<JoinHandle<()>>, EngineError> {
    let mut threads = Vec::with_capacity(2);
    let generation = shared.core.plugins.load().generation;
    {
        let (shared, stop) = (Arc::clone(shared), stop.clone());
        threads.push(spawn("fastdpi-maintenance".into(), move || {
            maintenance_loop(&shared, &stop, results_host, generation);
        })?);
    }
    if !shared.tuner {
        let (shared, stop) = (Arc::clone(shared), stop.clone());
        // On failure the maintenance thread exits by itself once the caller
        // drops the stop sender.
        threads.push(spawn("fastdpi-anticheat".into(), move || {
            guard_loop(&shared, &stop, guard, matcher);
        })?);
    }
    Ok(threads)
}
