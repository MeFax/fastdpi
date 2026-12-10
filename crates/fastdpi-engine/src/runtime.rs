//! Threads and WinDivert handle lifecycle behind [`crate::Engine`].

use crate::dns::doh::Doh;
use crate::dns::{DnsRedirector, Scope, route_exists};
use crate::guard::{GuardAction, GuardRunner, SystemProcesses};
use crate::pipeline::{Action, Counters, Held, Out, Pipeline, send_emit};
use crate::plugins::Plugins;
use crate::{EngineError, EngineEvent, EngineOptions, EngineState, EngineStatus, EventKind, Stats};
use arc_swap::{ArcSwap, ArcSwapOption};
use crossbeam_channel::{Receiver, Sender, TrySendError};
use fastdpi_config::{DnsMode, DohFallback, Paths, Profile};
use fastdpi_plugin::{PluginHost, PluginLimits};
use fastdpi_policy::{CompiledProfile, KernelFilters, LearnedStore, OverrideMode, Policy, PolicyOptions};
use fastdpi_windivert::{Address, Handle, Layer, OpenFlags, Param, ShutdownHow, WinDivert};
use parking_lot::{Condvar, Mutex};
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DNS_ENTRY_TTL: Duration = Duration::from_secs(10);
/// How often the route to the IPv6 DNS upstream is checked again (the
/// machine may have joined or left a network with IPv6).
const DNS_ROUTE_EVERY: Duration = Duration::from_secs(30);
/// How long a test query to a DNS upstream waits for its answer.
const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const SAVE_EVERY: Duration = Duration::from_secs(30);
const GUARD_EVERY: Duration = Duration::from_secs(2);
const DRIVER_STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// Diverted packets waiting for each worker.
const JOB_QUEUE: usize = 1024;
/// Least time between two warnings that packets passed a full worker queue.
const QUEUE_FULL_LOG_EVERY: Duration = Duration::from_secs(10);
/// Longest a close waits for queued and in-flight packets to go out.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest the hold timer sleeps while nothing is held.
const HOLD_IDLE: Duration = Duration::from_secs(1);

/// The open WinDivert handles; replaced as a whole on toggle / reload.
///
/// Every diverted packet in flight holds a reference, so a close can tell
/// when the last one has been sent.
struct Handles {
    divert: Handle,
    sniff: Option<Handle>,
    socket: Option<Handle>,
}

/// One diverted packet on its way to a worker.
struct Job {
    handles: Arc<Handles>,
    bytes: Vec<u8>,
    addr: Address,
}

/// Picks the worker for a packet by its flow, so packets of one flow are
/// processed (and sent) in the order the kernel diverted them: held first
/// segments and their continuations depend on it. Both directions of a
/// flow map to the same worker.
///
/// The flow hash is keyed at random once, when the engine starts, and kept
/// for its lifetime: a flow keeps its worker, while no local program can
/// pick flows that all land on one worker and fill its queue.
pub(crate) struct Router {
    hasher: RandomState,
    workers: usize,
}

impl Router {
    pub(crate) fn new(workers: usize) -> Self {
        Self { hasher: RandomState::new(), workers: workers.max(1) }
    }

    pub(crate) fn worker(&self, bytes: &[u8], outbound: bool) -> usize {
        if self.workers <= 1 {
            return 0;
        }
        let Ok(info) = fastdpi_packet::parse(bytes) else { return 0 };
        let key = fastdpi_packet::FlowKey::from_info(&info, outbound);
        (self.hasher.hash_one(key) % self.workers as u64) as usize
    }
}

/// What became of a packet handed to [`Dispatcher::dispatch`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Dispatch<T> {
    /// In its worker's queue.
    Queued,
    /// Its worker's queue is full: the packet is the caller's to send on
    /// unchanged (counted in `queue_full`), so that one worker that is
    /// behind does not hold up the receiver, and every other flow, too.
    Full(T),
    /// Its worker's queue is full, but the packet must not pass
    /// unprocessed (see [`Dispatcher::with_urgent`]): the caller processes
    /// it itself. Not counted in `queue_full`.
    Urgent(T),
    /// Its worker is gone: the caller processes the packet itself.
    Gone(T),
}

/// Hands diverted packets to the queues of the workers by flow, without
/// ever waiting for a queue.
pub(crate) struct Dispatcher<T> {
    router: Arc<Router>,
    queues: Vec<Sender<T>>,
    /// Packets that must not pass unprocessed (see [`Self::with_urgent`]).
    urgent: Option<Urgent>,
    /// Packets passed because a queue was full since the last warning, and
    /// when that was.
    unlogged: u64,
    last_log: Option<Instant>,
}

/// Tells the packets ([`Dispatcher::with_urgent`]) that must not pass
/// unprocessed: its bytes, whether it is outbound, now.
type Urgent = Box<dyn Fn(&[u8], bool, Instant) -> bool + Send>;

impl<T> Dispatcher<T> {
    /// One queue per worker of `router`.
    pub(crate) fn new(router: Arc<Router>, queues: Vec<Sender<T>>) -> Self {
        debug_assert_eq!(queues.len(), router.workers);
        Self { router, queues, urgent: None, unlogged: 0, last_log: None }
    }

    /// Packets of a full queue for which `urgent` (bytes, outbound, now)
    /// holds come back as [`Dispatch::Urgent`] rather than
    /// [`Dispatch::Full`] (see [`Pipeline::urgent`]): a DNS query the
    /// redirect would take, passed on unchanged, reaches the resolver that
    /// hijacks answers, and the client keeps the hijacked answer until its
    /// cache expires; a segment of a connection with a held flight or
    /// edited bytes would overtake the one, or undo the other.
    pub(crate) fn with_urgent(mut self, urgent: impl Fn(&[u8], bool, Instant) -> bool + Send + 'static) -> Self {
        self.urgent = Some(Box::new(urgent));
        self
    }

    /// Queues `job`, the diverted packet `bytes`, for the worker of its
    /// flow. A full queue is counted in `counters.queue_full` and warned
    /// about at most once per [`QUEUE_FULL_LOG_EVERY`].
    pub(crate) fn dispatch(
        &mut self,
        bytes: &[u8],
        outbound: bool,
        job: T,
        counters: &Counters,
        now: Instant,
    ) -> Dispatch<T> {
        let worker = self.router.worker(bytes, outbound);
        match self.queues[worker].try_send(job) {
            Ok(()) => Dispatch::Queued,
            Err(TrySendError::Full(job)) if self.urgent.as_ref().is_some_and(|urgent| urgent(bytes, outbound, now)) => {
                Dispatch::Urgent(job)
            }
            Err(TrySendError::Full(job)) => {
                counters.queue_full.fetch_add(1, Ordering::Relaxed);
                self.unlogged += 1;
                if self.last_log.is_none_or(|at| now.saturating_duration_since(at) >= QUEUE_FULL_LOG_EVERY) {
                    self.last_log = Some(now);
                    let passed = std::mem::take(&mut self.unlogged);
                    tracing::warn!(
                        "packet worker {worker} is behind: {passed} packet(s) sent on unchanged since the last warning"
                    );
                }
                Dispatch::Full(job)
            }
            Err(TrySendError::Disconnected(job)) => {
                tracing::error!("packet worker {worker} is gone");
                Dispatch::Gone(job)
            }
        }
    }
}

#[derive(Default)]
struct Control {
    user_enabled: bool,
    paused: Option<String>,
    failed: Option<String>,
    stopped: bool,
}

pub(crate) struct Inner {
    windivert: Arc<WinDivert>,
    pipeline: Arc<Pipeline>,
    profile: ArcSwap<Profile>,
    filters: ArcSwap<KernelFilters>,
    paths: Paths,
    plugins_enabled: bool,
    tuner: bool,
    workers: usize,
    /// Which worker each flow goes to, for the engine's lifetime.
    router: Arc<Router>,
    event_buffer: usize,
    started: Instant,
    handles: ArcSwapOption<Handles>,
    /// Serializes state changes (open/close/reload).
    control: Mutex<Control>,
    /// Wakes threads waiting for handles or for shutdown.
    wake_lock: Mutex<()>,
    wake: Condvar,
    /// Wakes the hold timer when something new is held.
    holds_lock: Mutex<()>,
    holds_wake: Condvar,
    stop: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// The DoH threads run (started with the first profile in doh mode).
    doh_threads: AtomicBool,
}

/// The plugins `profile` enables, each file read through `paths`
/// ([`Paths::read_file`]): the host gives the engine paths whose reader
/// checks the handle it reads from, at start and on every reload.
fn load_plugins(profile: &Profile, paths: &Paths) -> Result<Option<Arc<Plugins>>, EngineError> {
    if profile.plugins.enabled.is_empty() {
        return Ok(None);
    }
    let mut host = PluginHost::new(PluginLimits::default());
    let settings = |name: &str| profile.plugins.settings.get(name).and_then(|v| serde_json::to_value(v).ok());
    host.load_named_with(&paths.plugins_dir(), &profile.plugins.enabled, &settings, &|path| paths.read_file(path))
        .map_err(|e| EngineError::Plugin(e.to_string()))?;
    Ok(Some(Arc::new(Plugins::new(host))))
}

/// The DNS redirect of `profile`: in redirect mode, and as the fallback of
/// doh mode. With `doh-fallback = "system"` it has no upstream: it only
/// holds the scope, redirects nothing and sends no test query.
fn dns_redirector(profile: &Profile) -> Option<Arc<DnsRedirector>> {
    let dns = &profile.dns;
    if dns.mode == DnsMode::Off {
        return None;
    }
    let (upstream, upstream_v6) = redirect_upstreams(dns);
    let redirector =
        Arc::new(DnsRedirector::new(upstream, upstream_v6, DNS_ENTRY_TTL).with_scope(Scope::from_config(dns)));
    check_v6_route(&redirector);
    Some(redirector)
}

/// The upstreams the redirect of `dns` sends queries to: none (an
/// unspecified address) in doh mode with `doh-fallback = "system"`.
pub(crate) fn redirect_upstreams(dns: &fastdpi_config::DnsConfig) -> (SocketAddr, Option<SocketAddr>) {
    if dns.mode == DnsMode::Doh && dns.doh_fallback == DohFallback::System {
        (SocketAddr::from(([0, 0, 0, 0], 0)), None)
    } else {
        (dns.upstream, dns.upstream_v6)
    }
}

/// The DoH servers of `profile`, in doh mode.
fn doh_client(profile: &Profile) -> Option<Arc<Doh>> {
    (profile.dns.mode == DnsMode::Doh).then(|| Arc::new(Doh::new(profile.dns.doh_servers())))
}

/// Looks the route to the IPv6 upstream up again (no packet is sent) and
/// logs when that changes whether IPv6 queries are redirected.
fn check_v6_route(dns: &DnsRedirector) {
    let Some(upstream) = dns.upstream_v6() else { return };
    let route = route_exists(upstream);
    if dns.set_v6_route(route) || !route {
        if route {
            tracing::info!(%upstream, "IPv6 DNS upstream reachable: IPv6 queries are redirected to it");
        } else {
            tracing::debug!(%upstream, "no route to the IPv6 DNS upstream: IPv6 queries pass untouched");
        }
    }
}

/// Sends the test queries `dns` wants now (see
/// [`DnsRedirector::probes_due`]), each from a thread of its own, and
/// reports their outcome.
fn probe_dns(dns: &Arc<DnsRedirector>, now: Instant) {
    for upstream in dns.probes_due(now) {
        let redirector = dns.clone();
        let probe = move || {
            let answered = crate::dns::probe(upstream, DNS_PROBE_TIMEOUT);
            if let Err(e) = &answered {
                tracing::debug!(%upstream, "DNS test query: {e}");
            }
            redirector.probed(upstream, answered.is_ok(), Instant::now());
        };
        if let Err(e) = std::thread::Builder::new().name("fastdpi-dns-probe".into()).spawn(probe) {
            tracing::warn!("cannot start a DNS test query: {e}");
        }
    }
}

/// The DNS redirect's health and the DoH counters, into `stats`.
pub(crate) fn dns_stats(stats: &mut Stats, dns: Option<&DnsRedirector>, doh: Option<&Doh>, now: Instant) {
    if let Some(dns) = dns {
        stats.dns_paused = dns.paused_upstreams(now);
        stats.dns_pauses = dns.pauses();
    }
    stats.doh = doh.map(|doh| doh.stats(now));
}

impl Inner {
    pub(crate) fn start(opts: EngineOptions) -> Result<Arc<Inner>, EngineError> {
        #[cfg(windows)]
        if !fastdpi_sys::admin::is_elevated() {
            return Err(EngineError::NotElevated);
        }
        let windivert = WinDivert::load(Some(&opts.paths.driver_dir()))?;
        let profile = opts.profile;
        let compiled = CompiledProfile::compile(&profile, &opts.paths)?;
        let filters = compiled.filters();
        check_filters(&windivert, &filters)?;

        let tuner = opts.pid_scope.is_some();
        let learned = if tuner {
            LearnedStore::in_memory(&profile.name)
        } else {
            LearnedStore::load(&opts.paths.learned_file(), &profile.name)?
        };
        let policy_options = PolicyOptions { max_flows: profile.advanced.max_flows, ..PolicyOptions::default() };
        let policy = Arc::new(Policy::new(compiled, learned, policy_options));
        policy.set_pid_scope(opts.pid_scope);
        if let Some(text) = &opts.strategy_override {
            // `run --strategy`: on every server (the CLI warns).
            policy.set_override(Some(parse_strategy(text)?), OverrideMode::Forced);
        }

        let plugins = if opts.plugins { load_plugins(&profile, &opts.paths)? } else { None };
        let pipeline = Arc::new(Pipeline::new(
            policy,
            plugins,
            dns_redirector(&profile),
            doh_client(&profile),
            crate::flows::OwnerTable::new(65_536, Duration::from_secs(600)),
            fastdpi_sys::process::NameCache::new(Duration::from_secs(30), 4096),
            tuner,
        ));

        let workers = profile.advanced.workers.clamp(1, 16);
        let inner = Arc::new(Inner {
            windivert,
            pipeline,
            workers,
            router: Arc::new(Router::new(workers)),
            profile: ArcSwap::from_pointee(profile),
            filters: ArcSwap::from_pointee(filters),
            paths: opts.paths,
            plugins_enabled: opts.plugins,
            tuner,
            event_buffer: opts.event_buffer,
            started: Instant::now(),
            handles: ArcSwapOption::empty(),
            control: Mutex::new(Control { user_enabled: opts.enabled, ..Control::default() }),
            wake_lock: Mutex::new(()),
            wake: Condvar::new(),
            holds_lock: Mutex::new(()),
            holds_wake: Condvar::new(),
            stop: AtomicBool::new(false),
            threads: Mutex::new(Vec::new()),
            doh_threads: AtomicBool::new(false),
        });

        {
            let mut control = inner.control.lock();
            inner.apply(&mut control)?;
        }
        inner.spawn_threads();
        Ok(inner)
    }

    fn spawn_threads(self: &Arc<Self>) {
        let mut threads = self.threads.lock();
        let mut spawn = |name: String, body: Box<dyn FnOnce(Arc<Inner>) + Send>| {
            let inner = self.clone();
            match std::thread::Builder::new().name(name.clone()).spawn(move || body(inner)) {
                Ok(handle) => threads.push(handle),
                Err(e) => tracing::error!("cannot start thread {name}: {e}"),
            }
        };
        // One receiver hands packets to the workers by flow (see `Router`);
        // a worker exits once the receiver is gone and its queue is empty.
        let (queues, jobs): (Vec<Sender<Job>>, Vec<Receiver<Job>>) =
            (0..self.workers).map(|_| crossbeam_channel::bounded(JOB_QUEUE)).unzip();
        for (i, jobs) in jobs.into_iter().enumerate() {
            spawn(format!("fastdpi-worker-{i}"), Box::new(move |inner| inner.worker_loop(&jobs)));
        }
        let pipeline = self.pipeline.clone();
        let dispatcher = Dispatcher::new(self.router.clone(), queues)
            .with_urgent(move |bytes, outbound, now| pipeline.urgent(bytes, outbound, now));
        spawn("fastdpi-receiver".into(), Box::new(move |inner| inner.receiver_loop(dispatcher)));
        spawn("fastdpi-holds".into(), Box::new(Inner::hold_loop));
        spawn("fastdpi-sniffer".into(), Box::new(Inner::sniffer_loop));
        spawn("fastdpi-sockets".into(), Box::new(Inner::socket_loop));
        spawn("fastdpi-maintenance".into(), Box::new(Inner::maintenance_loop));
        if !self.tuner {
            spawn("fastdpi-guard".into(), Box::new(Inner::guard_loop));
        }
        drop(threads);
        self.spawn_doh_threads();
    }

    /// Starts the DoH threads once a profile uses DNS over HTTPS; they run
    /// until the engine stops.
    fn spawn_doh_threads(self: &Arc<Self>) {
        if self.pipeline.doh.load().is_none() || self.doh_threads.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut threads = self.threads.lock();
        for i in 0..crate::dns::doh::WORKERS {
            let inner = self.clone();
            match std::thread::Builder::new().name(format!("fastdpi-doh-{i}")).spawn(move || inner.doh_loop()) {
                Ok(handle) => threads.push(handle),
                Err(e) => tracing::error!("cannot start a DoH thread: {e}"),
            }
        }
    }

    // ------------------------------------------------------------------
    // State.
    // ------------------------------------------------------------------

    /// Opens or closes the handles to match `control`.
    fn apply(&self, control: &mut Control) -> Result<(), EngineError> {
        let want_open = control.user_enabled && control.paused.is_none() && !control.stopped;
        let is_open = self.handles.load().is_some();
        if want_open && !is_open {
            match self.open_handles() {
                Ok(handles) => {
                    control.failed = None;
                    self.handles.store(Some(Arc::new(handles)));
                    self.notify();
                }
                Err(e) => {
                    control.failed = Some(e.to_string());
                    self.pipeline.events.notice(EventKind::Error, e.to_string());
                    return Err(e);
                }
            }
        } else if !want_open && is_open {
            self.close_handles();
        }
        Ok(())
    }

    fn open_handles(&self) -> Result<Handles, EngineError> {
        let filters = self.filters.load();
        let advanced = &self.profile.load().advanced;
        let divert = self.windivert.open(&filters.divert, Layer::Network, advanced.priority, OpenFlags::NONE)?;
        divert.set_param(Param::QueueLength, advanced.queue_length)?;
        divert.set_param(Param::QueueTime, advanced.queue_time)?;
        let passive = OpenFlags::SNIFF | OpenFlags::RECV_ONLY;
        let sniff = match &filters.sniff {
            Some(filter) => Some(self.windivert.open(filter, Layer::Network, advanced.priority, passive)?),
            None => None,
        };
        let socket = match &filters.socket {
            Some(filter) => Some(self.windivert.open(filter, Layer::Socket, advanced.priority, passive)?),
            None => None,
        };
        Ok(Handles { divert, sniff, socket })
    }

    /// Takes the handles away and closes them without losing a packet:
    ///
    /// 1. the passive handles are closed (what they queued is only a copy);
    /// 2. the divert handle stops receiving: the kernel no longer queues
    ///    packets for it (they flow natively), but those already queued are
    ///    still delivered;
    /// 3. the receiver drains that queue and the workers process and send
    ///    every packet, which each hold a reference to the handles; the
    ///    hold timer may be sending too;
    /// 4. whatever is still held for reassembly is re-injected unchanged;
    /// 5. the divert handle is closed.
    ///
    /// Interception is off on return.
    fn close_handles(&self) {
        let Some(handles) = self.handles.swap(None) else {
            self.notify();
            return;
        };
        for handle in [handles.sniff.as_ref(), handles.socket.as_ref()].into_iter().flatten() {
            if let Err(e) = handle.close() {
                tracing::warn!("closing WinDivert handle: {e}");
            }
        }
        if let Err(e) = handles.divert.shutdown(ShutdownHow::Recv) {
            tracing::warn!("WinDivert shutdown (recv): {e}");
        }
        self.notify();
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        while Arc::strong_count(&handles) > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if Arc::strong_count(&handles) > 1 {
            tracing::warn!("closing the WinDivert handle while packets are still being processed");
        }
        let flushed = self.pipeline.flush(&mut |held| self.send_originals(&handles.divert, held));
        if flushed > 0 {
            tracing::debug!("re-injected {flushed} held first flights before closing");
        }
        if let Err(e) = handles.divert.close() {
            tracing::warn!("closing WinDivert handle: {e}");
        }
    }

    fn notify(&self) {
        let _guard = self.wake_lock.lock();
        self.wake.notify_all();
    }

    /// Sleeps up to `timeout` unless woken (handles changed or stop).
    fn wait(&self, timeout: Duration) {
        let mut guard = self.wake_lock.lock();
        if !self.stop.load(Ordering::Acquire) {
            self.wake.wait_for(&mut guard, timeout);
        }
    }

    /// Current handles, waiting while there are none. None on shutdown.
    fn wait_for_handles(&self) -> Option<Arc<Handles>> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            if let Some(handles) = self.handles.load_full() {
                return Some(handles);
            }
            self.wait(Duration::from_millis(500));
        }
    }

    pub(crate) fn state(&self) -> EngineState {
        let control = self.control.lock();
        if control.stopped {
            EngineState::Stopped
        } else if let Some(error) = &control.failed {
            EngineState::Failed { error: error.clone() }
        } else if let Some(reason) = &control.paused {
            EngineState::Paused { reason: reason.clone() }
        } else if !control.user_enabled {
            EngineState::Disabled
        } else {
            EngineState::Running
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        let control = self.control.lock();
        control.user_enabled && !control.stopped
    }

    pub(crate) fn set_enabled(&self, enabled: bool) -> Result<(), EngineError> {
        let mut control = self.control.lock();
        if control.stopped {
            return Err(EngineError::Stopped);
        }
        if control.user_enabled == enabled && control.failed.is_none() {
            return Ok(());
        }
        control.user_enabled = enabled;
        self.apply(&mut control)?;
        let kind = if enabled { EventKind::Enabled } else { EventKind::Disabled };
        self.pipeline.events.notice(kind, if enabled { "interception on" } else { "interception off" });
        Ok(())
    }

    pub(crate) fn reload(self: &Arc<Self>, profile: Profile) -> Result<(), EngineError> {
        let mut control = self.control.lock();
        if control.stopped {
            return Err(EngineError::Stopped);
        }
        let compiled = CompiledProfile::compile(&profile, &self.paths)?;
        let filters = compiled.filters();
        check_filters(&self.windivert, &filters)?;
        let old = self.profile.load_full();
        // Plugin files may have changed on disk even when the settings did not:
        // a reload always loads them afresh.
        if self.plugins_enabled {
            self.pipeline.plugins.store(load_plugins(&profile, &self.paths)?);
        }
        if old.dns != profile.dns {
            self.pipeline.dns.store(dns_redirector(&profile));
            // Queries still waiting for the old DoH servers go to the new
            // settings' fallback.
            if let Some(old) = self.pipeline.doh.swap(doh_client(&profile)) {
                while let Some(job) = old.next(Duration::ZERO) {
                    let action = self.pipeline.doh_answered(&job, None);
                    old.done(&job);
                    self.send_doh(&job, action);
                }
            }
            self.spawn_doh_threads();
        }
        let name = profile.name.clone();
        self.pipeline.policy.swap_profile(compiled);
        let reopen = **self.filters.load() != filters || old.advanced != profile.advanced;
        self.profile.store(Arc::new(profile));
        self.filters.store(Arc::new(filters));
        if reopen && self.handles.load().is_some() {
            self.close_handles();
        }
        self.apply(&mut control)?;
        self.pipeline.events.notice(EventKind::Reloaded, format!("profile '{name}'"));
        Ok(())
    }

    pub(crate) fn set_strategy_override(&self, strategy: Option<&str>, mode: OverrideMode) -> Result<(), EngineError> {
        let parsed = strategy.map(parse_strategy).transpose()?;
        self.pipeline.policy.set_override(parsed, mode);
        Ok(())
    }

    pub(crate) fn subscribe(&self) -> crossbeam_channel::Receiver<EngineEvent> {
        self.pipeline.events.subscribe(self.event_buffer)
    }

    pub(crate) fn policy(&self) -> &Policy {
        &self.pipeline.policy
    }

    pub(crate) fn unload_driver(&self) -> Result<bool, EngineError> {
        self.set_enabled(false)?;
        fastdpi_sys::service::stop(fastdpi_sys::service::WINDIVERT_SERVICE, DRIVER_STOP_TIMEOUT)
            .map_err(|e| EngineError::Other(format!("stopping the WinDivert driver: {e}")))
    }

    pub(crate) fn shutdown(&self) -> Result<(), EngineError> {
        {
            let mut control = self.control.lock();
            if control.stopped {
                return Ok(());
            }
            control.stopped = true;
            self.stop.store(true, Ordering::Release);
            self.notify_holds();
            self.close_handles();
        }
        let me = std::thread::current().id();
        let threads = std::mem::take(&mut *self.threads.lock());
        for thread in threads {
            if thread.thread().id() != me {
                let _ = thread.join();
            }
        }
        if !self.tuner {
            self.pipeline.policy.save_learned()?;
        }
        Ok(())
    }

    pub(crate) fn status(&self) -> EngineStatus {
        let mut stats = self.pipeline.counters.snapshot();
        let policy = self.pipeline.policy.stats();
        stats.successes = policy.successes;
        stats.failures = policy.failures;
        stats.escalations = policy.escalations;
        stats.deescalations = policy.deescalations;
        stats.unlisted = policy.unlisted;
        stats.fakes_reached = policy.fakes_reached;
        stats.stalls = policy.stalls;
        stats.outages = policy.outages;
        stats.learning_held = policy.learning_held;
        stats.tracked_flows = policy.tracked_flows as u64;
        stats.learned_hosts = policy.learned_hosts as u64;
        dns_stats(&mut stats, self.pipeline.dns.load().as_deref(), self.pipeline.doh.load().as_deref(), Instant::now());
        let plugins = self.pipeline.plugins.load_full().map(|p| p.names().to_vec());
        EngineStatus {
            state: self.state(),
            profile: self.profile.load().name.clone(),
            uptime_secs: self.started.elapsed().as_secs(),
            stats,
            windivert: Some(self.windivert.path().display().to_string()),
            plugins: plugins.unwrap_or_default(),
            workers: self.workers,
            controllers: Vec::new(),
            background: false,
        }
    }

    // ------------------------------------------------------------------
    // Threads.
    // ------------------------------------------------------------------

    /// Receives on the divert handle and hands each packet to the worker
    /// of its flow. A handle is drained until `recv` reports it shut down,
    /// so a close (or the engine stopping) loses none of the packets the
    /// kernel already queued. Exits on stop, which disconnects the workers.
    ///
    /// The receiver never waits for a worker: a packet whose worker's queue
    /// is full is sent on unchanged, as if the engine were off for it, and
    /// counted. A flood of one flow (or of flows that share a worker) then
    /// costs those flows their bypass, not every other flow its packets.
    /// Only packets that must not pass unprocessed are processed here
    /// instead ([`Pipeline::urgent`]): DNS packets the redirect takes (a
    /// query that escaped to the system's resolver could cache a hijacked
    /// answer), and segments of a connection whose first flight is held or
    /// whose bytes went out edited (they would overtake the held segments,
    /// or send edited bytes in their original version).
    fn receiver_loop(self: Arc<Self>, mut dispatcher: Dispatcher<Job>) {
        let mut buf = vec![0u8; fastdpi_windivert::MAX_PACKET];
        while let Some(handles) = self.wait_for_handles() {
            loop {
                match handles.divert.recv(&mut buf) {
                    Ok((n, addr)) => {
                        let bytes = buf[..n].to_vec();
                        let job = Job { handles: handles.clone(), bytes, addr };
                        let counters = &self.pipeline.counters;
                        match dispatcher.dispatch(&buf[..n], addr.outbound(), job, counters, Instant::now()) {
                            Dispatch::Queued => {}
                            Dispatch::Full(job) => self.send(&job.handles.divert, &job.bytes, &job.addr),
                            // A packet that must not pass unprocessed
                            // while its worker is behind (a DNS packet the
                            // redirect takes, a segment of a held or
                            // edited flight); or that worker died: do its
                            // work here rather than pass or lose it.
                            Dispatch::Urgent(job) | Dispatch::Gone(job) => {
                                self.handle_packet(&job.handles.divert, &job.bytes, job.addr)
                            }
                        }
                    }
                    Err(fastdpi_windivert::Error::Shutdown) => break,
                    Err(e) => self.io_error("recv", &e),
                }
            }
            if self.handles.load().as_ref().is_some_and(|h| Arc::ptr_eq(h, &handles)) {
                // Shut down by someone other than `close_handles` (which
                // swaps the handles out first): do not spin on it.
                drop(handles);
                self.wait(Duration::from_millis(10));
            }
        }
    }

    fn worker_loop(self: Arc<Self>, jobs: &Receiver<Job>) {
        for job in jobs {
            self.handle_packet(&job.handles.divert, &job.bytes, job.addr);
        }
    }

    fn handle_packet(&self, handle: &Handle, bytes: &[u8], addr: Address) {
        let counters = &self.pipeline.counters;
        // Re-injecting the current packet is all this guard can do. Packets
        // the reassembly held before it are re-injected by the pipeline's
        // own guard (`Pipeline::flight`, `Pipeline::quic_group`) once they
        // have left the tables, so a panic loses none of them either.
        let action = std::panic::catch_unwind(AssertUnwindSafe(|| self.pipeline.process(bytes, addr, Instant::now())))
            .unwrap_or_else(|_| {
                counters.panics.fetch_add(1, Ordering::Relaxed);
                Action::Reinject
            });
        self.perform(handle, bytes, addr, action);
    }

    /// Sends what `action` says for the packet `bytes` (with `addr`).
    fn perform(&self, handle: &Handle, bytes: &[u8], addr: Address, action: Action) {
        let counters = &self.pipeline.counters;
        match action {
            Action::Reinject => self.send(handle, bytes, &addr),
            Action::Drop => {}
            Action::Hold => self.notify_holds(),
            Action::Emit { out, fallback } => {
                let mut built = 0u64;
                // Never black-hole a connection because injection failed:
                // the fallback carries every byte, as the packets that may
                // have gone out already carry it; repeats are harmless.
                send_emit(out, fallback, |item| match item {
                    Out::Current => {
                        self.send(handle, bytes, &addr);
                        true
                    }
                    Out::Original(held) => {
                        self.send(handle, &held.bytes, &held.addr);
                        true
                    }
                    Out::Built(packet, mut out_addr) => {
                        // Checksums were computed (or broken on purpose) in
                        // software; offload must not touch them.
                        out_addr.set_checksums_valid();
                        match handle.send(packet.as_bytes(), &out_addr) {
                            Ok(_) => {
                                built += 1;
                                true
                            }
                            Err(e) => {
                                self.io_error("send", &e);
                                false
                            }
                        }
                    }
                });
                counters.injected.fetch_add(built, Ordering::Relaxed);
            }
        }
    }

    /// Answers the queries DNS over HTTPS took (see [`crate::dns::doh`]),
    /// one at a time, while the engine runs. A query whose answer comes
    /// while the handles are closed is lost: the client asks again.
    fn doh_loop(self: Arc<Self>) {
        while !self.stop.load(Ordering::Acquire) {
            let Some(doh) = self.pipeline.doh.load_full() else {
                self.wait(Duration::from_secs(1));
                continue;
            };
            let Some(job) = doh.next(Duration::from_millis(500)) else { continue };
            let pipeline = &self.pipeline;
            let go_on = || !self.stop.load(Ordering::Acquire);
            let answered = || pipeline.doh_answered(&job, doh.resolve(&job, go_on));
            let action = std::panic::catch_unwind(AssertUnwindSafe(answered)).unwrap_or_else(|_| {
                pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
                Action::Reinject
            });
            doh.done(&job);
            self.send_doh(&job, action);
        }
    }

    /// Sends what `action` says for `job`, a query DNS over HTTPS took.
    /// Without handles (interception off) the query is lost: there is no
    /// way to send, and the client asks again, natively.
    fn send_doh(&self, job: &crate::dns::doh::Job, action: Action) {
        if let Some(handles) = self.handles.load_full() {
            self.perform(&handles.divert, job.packet.as_bytes(), job.addr, action);
        }
    }

    /// Sends a packet unchanged.
    fn send(&self, handle: &Handle, bytes: &[u8], addr: &Address) {
        if let Err(e) = handle.send(bytes, addr) {
            self.io_error("send", &e);
        }
    }

    fn send_originals(&self, handle: &Handle, held: Vec<Held>) {
        for packet in held {
            self.send(handle, &packet.bytes, &packet.addr);
        }
    }

    fn notify_holds(&self) {
        let _guard = self.holds_lock.lock();
        self.holds_wake.notify_one();
    }

    /// Re-injects held first flights whose rest did not arrive in time.
    fn hold_loop(self: Arc<Self>) {
        while !self.stop.load(Ordering::Acquire) {
            // The deadline is read under the lock workers notify under, so
            // a hold made after the read cannot be missed by the wait.
            let mut guard = self.holds_lock.lock();
            let now = Instant::now();
            let sleep = match self.pipeline.next_deadline() {
                Some(due) if due <= now => match self.handles.load_full() {
                    Some(handles) => {
                        drop(guard);
                        let pipeline = &self.pipeline;
                        let expired = std::panic::catch_unwind(AssertUnwindSafe(|| {
                            pipeline.expire(now, &mut |held| self.send_originals(&handles.divert, held))
                        }));
                        if expired.is_err() {
                            pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    // Being closed: the close re-injects everything held.
                    None => Duration::from_millis(10),
                },
                Some(due) => due - now,
                None => HOLD_IDLE,
            };
            if !self.stop.load(Ordering::Acquire) {
                self.holds_wake.wait_for(&mut guard, sleep);
            }
        }
    }

    fn io_error(&self, op: &str, e: &fastdpi_windivert::Error) {
        if matches!(e, fastdpi_windivert::Error::Shutdown) {
            return;
        }
        self.pipeline.counters.errors.fetch_add(1, Ordering::Relaxed);
        tracing::debug!("WinDivert {op}: {e}");
        // Avoid spinning on a persistent error.
        std::thread::sleep(Duration::from_millis(5));
    }

    fn sniffer_loop(self: Arc<Self>) {
        let mut buf = vec![0u8; fastdpi_windivert::MAX_PACKET];
        while let Some(handles) = self.wait_for_handles() {
            let Some(sniff) = &handles.sniff else {
                self.wait(Duration::from_millis(500));
                continue;
            };
            match sniff.recv(&mut buf) {
                Ok((n, addr)) => {
                    let pipeline = &self.pipeline;
                    let r = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        pipeline.on_sniffed(&buf[..n], addr.outbound(), Instant::now())
                    }));
                    if r.is_err() {
                        pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(fastdpi_windivert::Error::Shutdown) => {}
                Err(e) => self.io_error("recv (sniff)", &e),
            }
        }
    }

    fn socket_loop(self: Arc<Self>) {
        let mut buf = [0u8; 64];
        while let Some(handles) = self.wait_for_handles() {
            let Some(socket) = &handles.socket else {
                self.wait(Duration::from_millis(500));
                continue;
            };
            match socket.recv(&mut buf) {
                Ok((_, addr)) => {
                    if let Some(data) = addr.socket() {
                        let pipeline = &self.pipeline;
                        let r = std::panic::catch_unwind(AssertUnwindSafe(|| {
                            pipeline.on_socket(addr.event(), &data, Instant::now())
                        }));
                        if r.is_err() {
                            pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(fastdpi_windivert::Error::Shutdown) => {}
                Err(e) => self.io_error("recv (socket)", &e),
            }
        }
    }

    fn maintenance_loop(self: Arc<Self>) {
        let mut last_save = Instant::now();
        let mut last_route_check = Instant::now();
        while !self.stop.load(Ordering::Acquire) {
            self.wait(Duration::from_secs(1));
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            let now = Instant::now();
            let pipeline = &self.pipeline;
            let tick = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let outcomes = pipeline.policy.tick(now);
                pipeline.report(outcomes);
                pipeline.report_decay(pipeline.policy.take_decay_events());
                if let Some(dns) = pipeline.dns.load().as_ref() {
                    dns.expire(now);
                    probe_dns(dns, now);
                }
                pipeline.owners.expire(now);
                pipeline.expire_done(now);
            }));
            if tick.is_err() {
                pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
            }
            if now.duration_since(last_route_check) >= DNS_ROUTE_EVERY {
                last_route_check = now;
                if let Some(dns) = pipeline.dns.load_full() {
                    check_v6_route(&dns);
                }
            }
            if !self.tuner && now.duration_since(last_save) >= SAVE_EVERY {
                last_save = now;
                if let Err(e) = pipeline.policy.save_learned() {
                    tracing::warn!("saving learned state: {e}");
                }
            }
        }
    }

    fn guard_loop(self: Arc<Self>) {
        let mut runner = GuardRunner::default();
        while !self.stop.load(Ordering::Acquire) {
            // A panic costs this pass, not the guard: the next one starts
            // from the state the guard had (a pause holds).
            let pass = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let profile = self.profile.load_full();
                match runner.pass(&profile.anticheat, &SystemProcesses, Instant::now()) {
                    Some(GuardAction::Pause { process }) => self.pause_for(&process, profile.anticheat.unload_driver),
                    Some(GuardAction::Resume) => self.resume_after_guard(),
                    None => {}
                }
            }));
            if pass.is_err() {
                self.pipeline.counters.panics.fetch_add(1, Ordering::Relaxed);
                tracing::error!("anti-cheat guard: a check panicked; retrying in {}s", GUARD_EVERY.as_secs());
            }
            self.wait(GUARD_EVERY);
        }
    }

    fn pause_for(&self, process: &str, unload_driver: bool) {
        let reason = format!("anti-cheat: {process} is running");
        {
            let mut control = self.control.lock();
            control.paused = Some(reason.clone());
            let _ = self.apply(&mut control);
        }
        if unload_driver
            && let Err(e) = fastdpi_sys::service::stop(fastdpi_sys::service::WINDIVERT_SERVICE, DRIVER_STOP_TIMEOUT)
        {
            tracing::warn!("could not unload the WinDivert driver: {e}");
        }
        tracing::info!("{reason}; interception paused");
        self.pipeline.events.notice(EventKind::Paused, reason);
    }

    fn resume_after_guard(&self) {
        let mut control = self.control.lock();
        if control.paused.take().is_none() {
            return;
        }
        // Re-opening the handle also starts the driver service again.
        let result = self.apply(&mut control);
        drop(control);
        match result {
            Ok(()) => {
                self.pipeline.events.notice(EventKind::Resumed, "anti-cheat process exited; interception resumed")
            }
            Err(e) => tracing::error!("resuming after anti-cheat pause: {e}"),
        }
    }
}

fn parse_strategy(text: &str) -> Result<fastdpi_desync::Strategy, EngineError> {
    text.parse().map_err(|e| EngineError::Other(format!("invalid strategy '{text}': {e}")))
}

/// Rejects filters WinDivert would not compile, before any handle changes.
fn check_filters(windivert: &WinDivert, filters: &KernelFilters) -> Result<(), EngineError> {
    windivert.check_filter(&filters.divert, Layer::Network)?;
    if let Some(sniff) = &filters.sniff {
        windivert.check_filter(sniff, Layer::Network)?;
    }
    if let Some(socket) = &filters.socket {
        windivert.check_filter(socket, Layer::Socket)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plugin files are read through the reader of the engine's paths:
    /// what it refuses is not loaded, whatever the file on disk says.
    #[test]
    fn plugins_are_read_through_the_paths_reader() {
        let root = std::env::temp_dir().join(format!("fastdpi-engine-plugin-reader-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = Paths::with_root(&root);
        std::fs::create_dir_all(paths.plugins_dir()).unwrap();
        std::fs::write(paths.plugin_file("mine"), "return { name = 'mine' }").unwrap();
        let mut profile = Profile::default();
        profile.plugins.enabled = vec!["mine".into()];
        assert!(load_plugins(&profile, &paths).unwrap().is_some(), "plain reads without a reader");

        let refusing = paths.clone().with_reader(Arc::new(|path: &std::path::Path| {
            Err(std::io::Error::other(format!("{} refused by the reader", path.display())))
        }));
        let err = load_plugins(&profile, &refusing).err().expect("refused");
        assert!(err.to_string().contains("refused by the reader"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
