//! Daemon side of the control protocol (see [`crate::ipc`]).
//!
//! [`ControlServer`] accepts pipe connections and answers requests through a
//! [`Backend`], which is the engine in production and a fake in tests.
//! `Shutdown` is not handled by the backend: it is forwarded to the owner of
//! the server through a stop channel, so whoever started the engine also
//! shuts it down.
//!
//! Requests that change the engine or reveal per-host detail pass an
//! [`AccessPolicy`] first (see "Who may do what" in [`crate::ipc`]), and
//! every connection is bounded in time (see the limits there): a client
//! cannot hold a thread by staying silent or by not reading.
//!
//! Two pipes are served: the main one, which every interactive user may
//! open, and [`ipc::authorized_pipe`], which the system lets only SYSTEM,
//! elevated administrators and the policy's controller accounts open. Each
//! has its own connection limit, and the main pipe also limits each
//! account, so other users can neither take the connections authorized
//! clients need nor crowd each other out.
//!
//! Pauses (see "Pauses" in [`crate::ipc`]) are kept by [`Pausable`], which
//! stands between the connections and the backend: a [`Lease`] belongs to
//! the connection thread that took it and ends when that thread does, so
//! the engine comes back on however the client goes away.

use crate::ipc::{self, PROTOCOL_VERSION, Request, Response};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use fastdpi_engine::{EngineEvent, EngineState, EngineStatus};
use fastdpi_policy::LearnedEntry;
use fastdpi_sys::pipe::{PeerToken, PipeListener, PipeStream, is_account_sid};
use std::collections::HashMap;
use std::io::{self, BufReader, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Concurrent connections served on the main pipe; more are dropped right
/// away.
const MAX_CONNECTIONS: usize = 32;
/// Of those, how many one account may hold.
const MAX_PER_ACCOUNT: usize = 4;
/// How many clients whose account cannot be read at all (neither from
/// their token nor from their process) may hold together...
const MAX_UNIDENTIFIED: usize = 4;
/// ... and how many of those one process may hold, so that one client
/// cannot take the whole share alone.
const MAX_PER_UNIDENTIFIED_PROCESS: usize = 1;
/// Concurrent connections served on the authorized pipe.
const MAX_AUTHORIZED_CONNECTIONS: usize = 16;
/// Concurrent event streams: they last long, so they may not take every
/// connection slot.
const MAX_SUBSCRIBERS: usize = 8;
/// How long a new client may take to send its hello (the CLI sends it
/// right away), and later request lines.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a write may wait for the client to read before it is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often an idle subscription checks for a departed client.
const SUBSCRIBER_POLL: Duration = Duration::from_millis(250);

/// What the server controls.
pub trait Backend: Send + Sync + 'static {
    /// False while the engine is still starting: requests are refused
    /// (the server is bound before the engine starts, so two engines can
    /// never run at once).
    fn ready(&self) -> bool {
        true
    }
    fn status(&self) -> EngineStatus;
    fn is_enabled(&self) -> bool;
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()>;
    /// Disables interception and stops the WinDivert driver service.
    fn unload_driver(&self) -> anyhow::Result<bool>;
    /// Switches to a profile by name (resolved in the daemon's data dir).
    fn use_profile(&self, name: &str) -> anyhow::Result<()>;
    /// Re-reads the active profile and plugins.
    fn reload(&self) -> anyhow::Result<()>;
    fn learned(&self) -> Vec<LearnedEntry>;
    fn forget(&self, host: Option<&str>) -> usize;
    fn subscribe(&self) -> Receiver<EngineEvent>;
}

const STARTING: &str = "the engine is still starting";
const TOO_MANY_FROM_ACCOUNT: &str = "this account already has too many connections to the engine";

/// Why an engine host stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// `fastdpi stop` (IPC `Shutdown`).
    Ipc,
    /// Ctrl+C in the foreground.
    CtrlC,
    /// Service control manager (stop / system shutdown).
    #[cfg_attr(not(windows), allow(dead_code))]
    Service,
}

/// Answers one request (everything except `Hello`, `Subscribe`, `Pause`,
/// `Resume` and `Shutdown`, which need the connection).
pub fn handle(backend: &dyn Backend, request: &Request) -> Response {
    if !backend.ready() {
        return Response::Error { message: STARTING.into() };
    }
    let status = |result: anyhow::Result<()>| match result {
        Ok(()) => Response::Status { status: backend.status() },
        Err(e) => Response::Error { message: format!("{e:#}") },
    };
    match request {
        Request::Status => Response::Status { status: backend.status() },
        Request::Enable => status(backend.set_enabled(true)),
        Request::Disable { unload: false } => status(backend.set_enabled(false)),
        Request::Disable { unload: true } => status(backend.unload_driver().map(drop)),
        Request::Toggle => status(backend.set_enabled(!backend.is_enabled())),
        Request::Use { profile } => {
            if !fastdpi_config::is_valid_name(profile) {
                return Response::Error { message: format!("invalid profile name '{profile}'") };
            }
            status(backend.use_profile(profile))
        }
        Request::Reload => status(backend.reload()),
        Request::Learned => Response::Learned { entries: backend.learned() },
        Request::Forget { host } => {
            let removed = backend.forget(host.as_deref());
            let what = if removed == 1 { "entry" } else { "entries" };
            Response::Ok { message: Some(format!("forgot {removed} learned {what}")) }
        }
        Request::Hello { .. } | Request::Subscribe | Request::Pause | Request::Resume | Request::Shutdown => {
            Response::Error { message: "request not valid here".into() }
        }
    }
}

/// Which clients are authorized (see [`crate::ipc`]): every client may read
/// the aggregate status; state changes and per-host detail need an elevated
/// client or one running as a controller account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessPolicy {
    /// SIDs of the accounts authorized without elevation.
    controllers: Vec<String>,
}

impl AccessPolicy {
    /// The account this process runs as, plus `extra` (the user who asked
    /// for the engine: `fastdpi on`, `fastdpi service install`) when it is
    /// the SID of a user account ([`is_account_sid`]): a group would let its
    /// members open the authorized pipe.
    pub fn for_this_process(extra: Option<&str>) -> AccessPolicy {
        let mut controllers = Vec::new();
        match fastdpi_sys::admin::current_user_sid() {
            Ok(sid) => controllers.push(sid),
            Err(e) => tracing::warn!(
                "control pipe: cannot read this process's account ({e}); only elevated clients are authorized"
            ),
        }
        match extra {
            Some(sid) if is_account_sid(sid) => {
                if !controllers.iter().any(|c| c.eq_ignore_ascii_case(sid)) {
                    // An administrator who approved the elevation prompt for
                    // a standard user finds the grant here, in `status` and
                    // in `doctor`.
                    let name = fastdpi_sys::admin::account_name(sid).unwrap_or_else(|| sid.to_string());
                    tracing::info!(
                        "control pipe: {name} ({sid}), which asked for this engine, may control it without elevation"
                    );
                    controllers.push(sid.to_string());
                }
            }
            Some(other) => tracing::warn!("control pipe: ignoring the controller {other:?}: not a user account's SID"),
            None => {}
        }
        AccessPolicy { controllers }
    }

    /// Exactly these accounts (and elevated clients).
    #[cfg(test)]
    pub fn with_controllers(controllers: Vec<String>) -> AccessPolicy {
        AccessPolicy { controllers }
    }

    /// The accounts the authorized pipe admits besides SYSTEM and
    /// administrators: the controllers that are user accounts (a service
    /// running under a virtual account still matches its own token here,
    /// but reaches the engine through the main pipe). Also what `status`
    /// shows authorized clients ([`EngineStatus::controllers`]).
    pub fn pipe_accounts(&self) -> Vec<&str> {
        self.controllers.iter().map(String::as_str).filter(|sid| is_account_sid(sid)).collect()
    }

    /// True when `peer` may change the engine and see per-host detail. An
    /// unidentified client may not.
    pub fn authorizes(&self, peer: Option<&PeerToken>) -> bool {
        peer.is_some_and(|peer| {
            peer.elevated || self.controllers.iter().any(|sid| sid.eq_ignore_ascii_case(&peer.user_sid))
        })
    }
}

/// The backend as the pipe's clients see it: the engine's own on/off
/// switch, with the pauses connections hold on top (see "Pauses" in
/// [`crate::ipc`]). Every switch of the engine goes through here, the
/// hotkey's included ([`ControlServer::backend`]), so that a manual change
/// ends the pauses rather than being undone by them.
pub struct Pausable {
    inner: Arc<dyn Backend>,
    pauses: Mutex<Pauses>,
    /// True while a pause keeps the engine off: what `status` shows,
    /// readable while a slow change (unloading the driver) holds `pauses`.
    showing: AtomicBool,
}

/// The pauses being held.
#[derive(Debug, Default)]
struct Pauses {
    /// Leases of this round that have not ended.
    holders: usize,
    /// The first lease turned the engine off, so the last one turns it on.
    resume: bool,
    /// Bumped when a round ends, so the leases a manual change ended do
    /// nothing when they go.
    round: u64,
}

/// One connection's pause, ended on drop.
pub struct Lease {
    owner: Arc<Pausable>,
    round: u64,
}

impl Pausable {
    pub fn new(inner: Arc<dyn Backend>) -> Arc<Pausable> {
        Arc::new(Pausable { inner, pauses: Mutex::new(Pauses::default()), showing: AtomicBool::new(false) })
    }

    fn pauses(&self) -> std::sync::MutexGuard<'_, Pauses> {
        self.pauses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Turns the engine off, if it is on, until the returned lease and
    /// every other one taken meanwhile have ended.
    fn pause(self: &Arc<Self>) -> anyhow::Result<Lease> {
        let mut pauses = self.pauses();
        if pauses.holders == 0 {
            let on = self.inner.is_enabled();
            if on {
                self.inner.set_enabled(false)?;
                tracing::info!("interception paused by fastdpi auto until its connection closes");
            }
            pauses.resume = on;
        }
        pauses.holders += 1;
        self.showing.store(pauses.resume, Ordering::Release);
        Ok(Lease { owner: self.clone(), round: pauses.round })
    }

    /// Ends the current round of pauses, if any: a manual change of the
    /// engine (`pauses` is held while it is made) takes over from them.
    fn end_round(&self, pauses: &mut Pauses) {
        if pauses.holders == 0 {
            return;
        }
        tracing::info!("a manual change of the engine ends the pause of fastdpi auto");
        *pauses = Pauses { holders: 0, resume: false, round: pauses.round.wrapping_add(1) };
        self.showing.store(false, Ordering::Release);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let owner = &self.owner;
        let mut pauses = owner.pauses();
        if pauses.round != self.round || pauses.holders == 0 {
            return;
        }
        pauses.holders -= 1;
        if pauses.holders > 0 {
            return;
        }
        let resume = pauses.resume;
        *pauses = Pauses { holders: 0, resume: false, round: pauses.round.wrapping_add(1) };
        owner.showing.store(false, Ordering::Release);
        if resume {
            match owner.inner.set_enabled(true) {
                Ok(()) => tracing::info!("the pause of fastdpi auto ended; interception is on again"),
                Err(e) => tracing::warn!("the pause of fastdpi auto ended, but the engine did not turn on: {e:#}"),
            }
        }
    }
}

impl Backend for Pausable {
    fn ready(&self) -> bool {
        self.inner.ready()
    }
    fn status(&self) -> EngineStatus {
        let mut status = self.inner.status();
        if status.state == EngineState::Disabled && self.showing.load(Ordering::Acquire) {
            status.state = EngineState::Paused { reason: ipc::PAUSED_BY_AUTO.into() };
        }
        status
    }
    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }
    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        let mut pauses = self.pauses();
        self.end_round(&mut pauses);
        self.inner.set_enabled(enabled)
    }
    fn unload_driver(&self) -> anyhow::Result<bool> {
        let mut pauses = self.pauses();
        self.end_round(&mut pauses);
        self.inner.unload_driver()
    }
    fn use_profile(&self, name: &str) -> anyhow::Result<()> {
        self.inner.use_profile(name)
    }
    fn reload(&self) -> anyhow::Result<()> {
        self.inner.reload()
    }
    fn learned(&self) -> Vec<LearnedEntry> {
        self.inner.learned()
    }
    fn forget(&self, host: Option<&str>) -> usize {
        self.inner.forget(host)
    }
    fn subscribe(&self) -> Receiver<EngineEvent> {
        self.inner.subscribe()
    }
}

/// Limits and policy of a [`ControlServer`].
#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub policy: AccessPolicy,
    /// How long a new client may take to send its hello line.
    pub hello_timeout: Duration,
    /// How long a client may take to send each later request line, counted
    /// from the previous answer.
    pub idle_timeout: Duration,
    /// How long one write may wait for the client to read.
    pub write_timeout: Duration,
}

impl ServerOptions {
    pub fn new(policy: AccessPolicy) -> ServerOptions {
        ServerOptions { policy, hello_timeout: HELLO_TIMEOUT, idle_timeout: IDLE_TIMEOUT, write_timeout: WRITE_TIMEOUT }
    }
}

/// A running pipe server (both pipes, see the module docs). Dropping it
/// does not stop it; call [`close`].
///
/// [`close`]: ControlServer::close
pub struct ControlServer {
    backend: Arc<Pausable>,
    listeners: Vec<Arc<PipeListener>>,
    closing: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

/// Which of the two pipes a connection came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    /// The main pipe: every interactive user.
    Main,
    /// [`ipc::authorized_pipe`]: only what the policy authorizes.
    Authorized,
}

impl Lane {
    fn limit(self) -> Limit {
        match self {
            Lane::Main => Limit::Connections,
            Lane::Authorized => Limit::Authorized,
        }
    }
}

impl ControlServer {
    /// Binds `pipe` (and its authorized pipe) and serves them on background
    /// threads, letting this process's account and elevated clients change
    /// the engine. Fails with `AddrInUse` when another server owns a name.
    #[cfg(test)]
    pub fn bind(pipe: &str, backend: Arc<dyn Backend>, stop: Sender<StopReason>) -> io::Result<ControlServer> {
        Self::bind_with(pipe, backend, stop, ServerOptions::new(AccessPolicy::for_this_process(None)))
    }

    /// [`bind`](Self::bind) with explicit limits and policy.
    pub fn bind_with(
        pipe: &str,
        backend: Arc<dyn Backend>,
        stop: Sender<StopReason>,
        options: ServerOptions,
    ) -> io::Result<ControlServer> {
        // The main pipe first: its name is what keeps a second engine out.
        let main = Arc::new(PipeListener::bind(pipe)?);
        let authorized =
            match PipeListener::bind_restricted(&ipc::authorized_pipe(pipe), &options.policy.pipe_accounts()) {
                Ok(listener) => Arc::new(listener),
                Err(e) => {
                    main.close();
                    return Err(e);
                }
            };
        let closing = Arc::new(AtomicBool::new(false));
        let backend = Pausable::new(backend);
        let shared = Arc::new(Shared {
            backend: backend.clone(),
            stop,
            closing: closing.clone(),
            options,
            connections: AtomicUsize::new(0),
            authorized: AtomicUsize::new(0),
            subscribers: AtomicUsize::new(0),
            holders: Mutex::new(Holders::default()),
        });
        let mut server =
            ControlServer { backend, listeners: vec![main.clone(), authorized.clone()], closing, threads: Vec::new() };
        for (listener, lane, name) in
            [(main, Lane::Main, "fastdpi-ipc"), (authorized, Lane::Authorized, "fastdpi-ipc-auth")]
        {
            let shared = shared.clone();
            match std::thread::Builder::new().name(name.into()).spawn(move || accept_loop(&listener, &shared, lane)) {
                Ok(thread) => server.threads.push(thread),
                Err(e) => {
                    server.close();
                    return Err(e);
                }
            }
        }
        Ok(server)
    }

    /// The backend as served, for switching the engine outside the pipe
    /// (the hotkey): such a switch ends the pauses like `fastdpi on/off`.
    pub fn backend(&self) -> Arc<dyn Backend> {
        self.backend.clone()
    }

    /// Stops accepting connections and ends subscriptions.
    pub fn close(&mut self) {
        self.closing.store(true, Ordering::Release);
        for listener in &self.listeners {
            listener.close();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.close();
    }
}

/// State every connection thread shares.
struct Shared {
    backend: Arc<Pausable>,
    stop: Sender<StopReason>,
    closing: Arc<AtomicBool>,
    options: ServerOptions,
    /// Connections on the main pipe.
    connections: AtomicUsize,
    /// Connections on the authorized pipe.
    authorized: AtomicUsize,
    subscribers: AtomicUsize,
    /// Connections on the main pipe, by who holds them.
    holders: Mutex<Holders>,
}

/// Which limited resource a [`Slot`] holds.
#[derive(Clone, Copy)]
enum Limit {
    Connections,
    Authorized,
    Subscribers,
}

/// One unit of a limited resource, given back on drop (also when the
/// connection thread panics).
struct Slot {
    shared: Arc<Shared>,
    limit: Limit,
}

impl Slot {
    /// Takes a unit unless all are taken.
    fn take(shared: &Arc<Shared>, limit: Limit) -> Option<Slot> {
        let (counter, max) = Self::counter(shared, limit);
        // A loser of a race overshoots briefly and gives its unit back.
        if counter.fetch_add(1, Ordering::AcqRel) >= max {
            counter.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Slot { shared: shared.clone(), limit })
    }

    fn counter(shared: &Shared, limit: Limit) -> (&AtomicUsize, usize) {
        match limit {
            Limit::Connections => (&shared.connections, MAX_CONNECTIONS),
            Limit::Authorized => (&shared.authorized, MAX_AUTHORIZED_CONNECTIONS),
            Limit::Subscribers => (&shared.subscribers, MAX_SUBSCRIBERS),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        Self::counter(&self.shared, self.limit).0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Who a connection on the main pipe counts for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Holder {
    /// An account (upper-case SID).
    Account(String),
    /// A client whose account cannot be read at all, by its process when
    /// that is known.
    Unidentified(Option<u32>),
}

impl Holder {
    /// The account `sid` when it is known, else the client process `pid`.
    fn of(sid: Option<&str>, pid: Option<u32>) -> Holder {
        match sid {
            Some(sid) => Holder::Account(sid.to_ascii_uppercase()),
            None => Holder::Unidentified(pid),
        }
    }
}

/// The main pipe's connections by who holds them: each account its own
/// share, and the clients whose account cannot be read one small share
/// together, of which each process gets only a part.
#[derive(Debug, Default)]
struct Holders {
    accounts: HashMap<String, usize>,
    unidentified: usize,
    processes: HashMap<u32, usize>,
}

impl Holders {
    /// Counts one more connection for `holder` unless it holds all it may.
    fn take(&mut self, holder: &Holder) -> bool {
        match holder {
            Holder::Account(sid) => {
                let held = self.accounts.entry(sid.clone()).or_insert(0);
                if *held >= MAX_PER_ACCOUNT {
                    return false;
                }
                *held += 1;
            }
            Holder::Unidentified(pid) => {
                let by_process = pid.map_or(0, |pid| self.processes.get(&pid).copied().unwrap_or(0));
                if self.unidentified >= MAX_UNIDENTIFIED || by_process >= MAX_PER_UNIDENTIFIED_PROCESS {
                    return false;
                }
                self.unidentified += 1;
                if let Some(pid) = pid {
                    *self.processes.entry(*pid).or_insert(0) += 1;
                }
            }
        }
        true
    }

    /// Gives back a connection [`take`](Self::take) counted for `holder`.
    fn give_back(&mut self, holder: &Holder) {
        fn release<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: &K) {
            if let Some(held) = map.get_mut(key) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    map.remove(key);
                }
            }
        }
        match holder {
            Holder::Account(sid) => release(&mut self.accounts, sid),
            Holder::Unidentified(pid) => {
                self.unidentified = self.unidentified.saturating_sub(1);
                if let Some(pid) = pid {
                    release(&mut self.processes, pid);
                }
            }
        }
    }
}

/// One connection's place in its holder's share of the main pipe, given
/// back on drop.
struct AccountSlot {
    shared: Arc<Shared>,
    holder: Holder,
}

impl AccountSlot {
    /// Takes one for `holder` unless it holds all it may.
    fn take(shared: &Arc<Shared>, holder: Holder) -> Option<AccountSlot> {
        let taken = shared.holders.lock().unwrap_or_else(PoisonError::into_inner).take(&holder);
        taken.then(|| AccountSlot { shared: shared.clone(), holder })
    }
}

impl Drop for AccountSlot {
    fn drop(&mut self) {
        self.shared.holders.lock().unwrap_or_else(PoisonError::into_inner).give_back(&self.holder);
    }
}

fn accept_loop(listener: &PipeListener, shared: &Arc<Shared>, lane: Lane) {
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(_) if shared.closing.load(Ordering::Acquire) => return,
            Err(e) => {
                tracing::warn!("control pipe: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // Taken before the thread starts, so a flood of connections cannot
        // start more threads than the limit.
        let Some(slot) = Slot::take(shared, lane.limit()) else {
            tracing::warn!("control pipe: too many connections ({lane:?} pipe), dropping one");
            continue;
        };
        // On the main pipe a connection counts for its account from the
        // start, by the process that opened it: silent clients, which are
        // only identified once they send a line, cannot take more than
        // their share either. Checked again when the client is identified.
        let account = match lane {
            Lane::Authorized => None,
            Lane::Main => {
                let sid = stream.peer_process_account();
                match AccountSlot::take(shared, Holder::of(sid.as_deref(), stream.peer_pid())) {
                    Some(account) => Some(account),
                    None => {
                        tracing::info!(
                            "control pipe: too many connections from {}, dropping one",
                            sid.as_deref().unwrap_or("unidentified clients")
                        );
                        refuse(stream, TOO_MANY_FROM_ACCOUNT);
                        continue;
                    }
                }
            }
        };
        let connection = Connection { shared: shared.clone(), lane, account, token_account: None };
        let spawned = std::thread::Builder::new().name("fastdpi-ipc-conn".into()).spawn(move || {
            let _slot = slot;
            let pid = stream.peer_pid();
            if let Err(e) = connection.serve(stream) {
                tracing::debug!("control pipe: connection from pid {pid:?} ended: {e}");
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("control pipe: cannot start a connection thread: {e}");
        }
    }
}

/// Reads with a deadline for a whole request line rather than for each
/// read, so a client sending one byte at a time cannot hold a connection.
struct DeadlineReader {
    stream: PipeStream,
    deadline: Option<Instant>,
}

impl DeadlineReader {
    /// The next line must be complete within `limit`, or forever (`None`).
    fn expire_in(&mut self, limit: Option<Duration>) {
        self.deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
    }
}

impl io::Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the client sent no complete request in time"));
                }
                Some(left)
            }
            None => None,
        };
        self.stream.set_read_timeout(left)?;
        self.stream.read(buf)
    }
}

struct Connection {
    shared: Arc<Shared>,
    lane: Lane,
    /// The place this connection holds in the share of the main pipe of
    /// the account its process runs as, for as long as it lasts.
    account: Option<AccountSlot>,
    /// Its place in the share of the account of its token, when that is
    /// another one: held as well, not instead, or a client writing as
    /// ANONYMOUS LOGON (which any process may impersonate) would give its
    /// own account's place back and could hold that share again and again.
    token_account: Option<AccountSlot>,
}

/// Answers a client that is not served with `message` (read as the answer
/// to its hello) and hangs up, without waiting on it.
fn refuse(mut stream: PipeStream, message: &str) {
    if stream.set_write_timeout(Some(Duration::from_millis(100))).is_ok() {
        let _ = send(&mut stream, &Response::Error { message: message.into() });
    }
}

impl Connection {
    fn serve(mut self, stream: PipeStream) -> io::Result<()> {
        let options = &self.shared.options;
        let mut writer = stream;
        writer.set_write_timeout(Some(options.write_timeout))?;
        let mut reader = BufReader::new(DeadlineReader { stream: writer.try_clone()?, deadline: None });
        let mut greeted = false;
        // Resolved after the first line: Windows only identifies a pipe
        // client once something has been read from it.
        let mut peer: Option<Option<PeerToken>> = None;
        // This connection's pause: it ends when this function returns,
        // however the client left (or panicking unwinds the thread).
        let mut lease: Option<Lease> = None;
        loop {
            // A pause lasts as long as its client, which says nothing
            // meanwhile: the read waits for the next line or the hang-up.
            let limit = match (greeted, &lease) {
                (false, _) => Some(options.hello_timeout),
                (true, None) => Some(options.idle_timeout),
                (true, Some(_)) => None,
            };
            reader.get_mut().expire_in(limit);
            let Some(line) = ipc::read_line(&mut reader, ipc::MAX_REQUEST_LINE)? else { break };
            let peer = match &mut peer {
                Some(known) => &*known,
                unknown => {
                    let identified = identify(&writer);
                    // Counted again for the account it connected as, when
                    // that is not the one its process runs as, keeping the
                    // place it got by its process. A client whose token
                    // cannot be believed holds only that one.
                    let sid = identified.as_ref().map(|p| p.user_sid.as_str());
                    let holder = sid.map(|sid| Holder::of(Some(sid), None));
                    if self.lane == Lane::Main
                        && let Some(holder) = holder
                        && self.account.as_ref().is_none_or(|slot| slot.holder != holder)
                    {
                        let Some(slot) = AccountSlot::take(&self.shared, holder) else {
                            let who = sid.unwrap_or_default();
                            tracing::info!("control pipe: too many connections from {who}, dropping one");
                            send(&mut writer, &Response::Error { message: TOO_MANY_FROM_ACCOUNT.into() })?;
                            return Ok(());
                        };
                        self.token_account = Some(slot);
                    }
                    &*unknown.insert(identified)
                }
            };
            let authorized = options.policy.authorizes(peer.as_ref());
            let request: Request = match ipc::decode(&line) {
                Ok(request) => request,
                Err(e) => {
                    let message = format!("{} {e}", ipc::MALFORMED_PREFIX);
                    send(&mut writer, &Response::Error { message })?;
                    return Ok(());
                }
            };
            match request {
                Request::Hello { version } => {
                    let hello = Response::Hello {
                        version: PROTOCOL_VERSION,
                        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                        pid: std::process::id(),
                    };
                    send(&mut writer, &hello)?;
                    if version != PROTOCOL_VERSION {
                        // The client reports the mismatch; nothing else is safe.
                        return Ok(());
                    }
                    greeted = true;
                }
                _ if !greeted => {
                    send(&mut writer, &Response::Error { message: "expected a hello first".into() })?;
                    return Ok(());
                }
                ref request if request.refusal().is_some() && !authorized => {
                    let denied = request.refusal().unwrap_or(ipc::DENIED);
                    let who = peer.as_ref().map_or("an unidentified client", |p| p.user_sid.as_str());
                    tracing::info!("control pipe: refused {request:?} from {who} (pid {:?})", writer.peer_pid());
                    send(&mut writer, &Response::Error { message: denied.into() })?;
                }
                Request::Subscribe | Request::Pause | Request::Resume if !self.shared.backend.ready() => {
                    send(&mut writer, &Response::Error { message: STARTING.into() })?;
                }
                Request::Pause => {
                    if lease.is_none() {
                        match self.shared.backend.pause() {
                            Ok(taken) => lease = Some(taken),
                            Err(e) => {
                                send(&mut writer, &Response::Error { message: format!("{e:#}") })?;
                                continue;
                            }
                        }
                    }
                    let status = Response::Status { status: self.shared.backend.status() };
                    send(&mut writer, &reveal_access(status, &options.policy, authorized))?;
                }
                Request::Resume => {
                    drop(lease.take());
                    let status = Response::Status { status: self.shared.backend.status() };
                    send(&mut writer, &reveal_access(status, &options.policy, authorized))?;
                }
                Request::Subscribe => {
                    let Some(_slot) = Slot::take(&self.shared, Limit::Subscribers) else {
                        send(&mut writer, &Response::Error { message: "too many live event streams are open".into() })?;
                        continue;
                    };
                    let events = self.shared.backend.subscribe();
                    send(&mut writer, &Response::Ok { message: None })?;
                    return self.stream_events(writer, events);
                }
                Request::Shutdown => {
                    send(&mut writer, &Response::Ok { message: Some("shutting down".into()) })?;
                    let _ = self.shared.stop.try_send(StopReason::Ipc);
                    return Ok(());
                }
                other => {
                    let response = handle(self.shared.backend.as_ref(), &other);
                    send(&mut writer, &reveal_access(response, &options.policy, authorized))?;
                }
            }
        }
        Ok(())
    }

    /// Writes events until the client goes away, the server closes, or a
    /// write stalls for the write timeout (the client stopped reading: it
    /// is dropped, and the engine's queue sheds events meanwhile).
    fn stream_events(&self, mut writer: PipeStream, events: Receiver<EngineEvent>) -> io::Result<()> {
        loop {
            if self.shared.closing.load(Ordering::Acquire) {
                return Ok(());
            }
            // The client sends nothing after Subscribe: a broken pipe means
            // it left, anything else that it is not a `logs` client.
            if writer.available()? > 0 {
                return Ok(());
            }
            match events.recv_timeout(SUBSCRIBER_POLL) {
                Ok(event) => send(&mut writer, &event)?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    }
}

/// `response` as this client sees it: a status names the accounts that may
/// control the engine without elevation only for a client `policy`
/// authorizes, which is one of them or an administrator (see "Who may do
/// what" in [`crate::ipc`]).
fn reveal_access(mut response: Response, policy: &AccessPolicy, authorized: bool) -> Response {
    if authorized && let Response::Status { status } = &mut response {
        status.controllers = policy.pipe_accounts().into_iter().map(str::to_string).collect();
    }
    response
}

/// The client's account and elevation, `None` when they cannot be read or
/// may not be believed, because the client allowed only identification
/// (see [`fastdpi_sys::pipe`]): the client is then treated as unprivileged.
fn identify(stream: &PipeStream) -> Option<PeerToken> {
    match stream.peer_token() {
        Ok(token) => Some(token),
        Err(e) => {
            tracing::debug!("control pipe: cannot identify the client (pid {:?}): {e}", stream.peer_pid());
            None
        }
    }
}

fn send<T: serde::Serialize>(writer: &mut PipeStream, message: &T) -> io::Result<()> {
    writer.write_all(ipc::encode(message).as_bytes())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::client::Client;
    use fastdpi_engine::{EngineState, EventKind, Stats};
    use std::sync::{Mutex, MutexGuard};

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// In-memory engine stand-in.
    pub struct FakeBackend {
        enabled: AtomicBool,
        profile: Mutex<String>,
        learned: Mutex<Vec<LearnedEntry>>,
        subscribers: Mutex<Vec<Sender<EngineEvent>>>,
        pub calls: Mutex<Vec<String>>,
    }

    impl FakeBackend {
        pub fn new() -> Arc<Self> {
            let entry = |host: &str| LearnedEntry {
                host: host.into(),
                level: 1,
                auto_listed: true,
                successes: 2,
                failures: 0,
                last_success: Some(1),
                last_failure: None,
                updated: 1,
                strategy: None,
            };
            Arc::new(FakeBackend {
                enabled: AtomicBool::new(true),
                profile: Mutex::new("default".into()),
                learned: Mutex::new(vec![entry("a.example"), entry("b.example")]),
                subscribers: Mutex::new(Vec::new()),
                calls: Mutex::new(Vec::new()),
            })
        }

        pub fn emit(&self, event: EngineEvent) {
            lock(&self.subscribers).retain(|tx| tx.send(event.clone()).is_ok());
        }

        pub fn subscriber_count(&self) -> usize {
            lock(&self.subscribers).len()
        }
    }

    impl Backend for FakeBackend {
        fn status(&self) -> EngineStatus {
            EngineStatus {
                state: if self.is_enabled() { EngineState::Running } else { EngineState::Disabled },
                profile: lock(&self.profile).clone(),
                uptime_secs: 7,
                stats: Stats { diverted: 5, ..Stats::default() },
                windivert: None,
                plugins: vec![],
                workers: 1,
                controllers: vec![],
            }
        }
        fn is_enabled(&self) -> bool {
            self.enabled.load(Ordering::SeqCst)
        }
        fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
            lock(&self.calls).push(format!("set_enabled {enabled}"));
            self.enabled.store(enabled, Ordering::SeqCst);
            Ok(())
        }
        fn unload_driver(&self) -> anyhow::Result<bool> {
            lock(&self.calls).push("unload".into());
            self.enabled.store(false, Ordering::SeqCst);
            Ok(true)
        }
        fn use_profile(&self, name: &str) -> anyhow::Result<()> {
            if name == "missing" {
                anyhow::bail!("profile 'missing' not found");
            }
            *lock(&self.profile) = name.to_string();
            Ok(())
        }
        fn reload(&self) -> anyhow::Result<()> {
            lock(&self.calls).push("reload".into());
            Ok(())
        }
        fn learned(&self) -> Vec<LearnedEntry> {
            lock(&self.learned).clone()
        }
        fn forget(&self, host: Option<&str>) -> usize {
            let mut learned = lock(&self.learned);
            let before = learned.len();
            learned.retain(|e| host.is_some_and(|h| !fastdpi_policy::rules::forgets(h, &e.host)));
            before - learned.len()
        }
        fn subscribe(&self) -> Receiver<EngineEvent> {
            let (tx, rx) = crossbeam_channel::unbounded();
            lock(&self.subscribers).push(tx);
            rx
        }
    }

    pub fn unique_pipe() -> String {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!("fastdpi-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst))
    }

    /// A fresh, empty data directory for one test.
    pub fn temp_home(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fastdpi-{tag}-{}-{}", std::process::id(), unique_pipe()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A context using `home` and `pipe`, without colours.
    pub fn test_ctx(home: &std::path::Path, pipe: &str) -> crate::ctx::Ctx {
        crate::ctx::Ctx {
            global: crate::cli::GlobalArgs {
                home: Some(home.to_path_buf()),
                verbose: 0,
                quiet: false,
                no_color: true,
                json: false,
            },
            paths: fastdpi_config::Paths::with_root(home),
            home_explicit: true,
            pipe: pipe.to_string(),
            service: false,
            elevated: false,
        }
    }

    /// The fake's current profile and enabled flag.
    pub fn fake_state(fake: &FakeBackend) -> (String, bool) {
        (lock(&fake.profile).clone(), fake.is_enabled())
    }

    #[test]
    fn requests_wait_for_a_ready_backend() {
        let late = crate::host::LateBackend::default();
        assert!(matches!(handle(&late, &Request::Status), Response::Error { message } if message == STARTING));
        assert!(matches!(handle(&late, &Request::Enable), Response::Error { .. }));
        late.set(FakeBackend::new());
        assert!(matches!(handle(&late, &Request::Status), Response::Status { .. }));
        assert!(matches!(handle(&late, &Request::Learned), Response::Learned { entries } if entries.len() == 2));
    }

    #[test]
    fn handle_maps_requests_to_the_backend() {
        let fake = FakeBackend::new();
        let Response::Status { status } = handle(fake.as_ref(), &Request::Toggle) else { panic!() };
        assert_eq!(status.state, EngineState::Disabled);
        let Response::Status { status } = handle(fake.as_ref(), &Request::Enable) else { panic!() };
        assert_eq!(status.state, EngineState::Running);
        let Response::Status { status } = handle(fake.as_ref(), &Request::Disable { unload: true }) else { panic!() };
        assert_eq!(status.state, EngineState::Disabled);
        assert!(matches!(handle(fake.as_ref(), &Request::Use { profile: "../x".into() }), Response::Error { .. }));
        assert!(matches!(handle(fake.as_ref(), &Request::Use { profile: "missing".into() }), Response::Error { .. }));
        let Response::Status { status } = handle(fake.as_ref(), &Request::Use { profile: "turkey".into() }) else {
            panic!()
        };
        assert_eq!(status.profile, "turkey");
        let Response::Ok { message } = handle(fake.as_ref(), &Request::Forget { host: Some("a.example".into()) })
        else {
            panic!()
        };
        assert_eq!(message.as_deref(), Some("forgot 1 learned entry"));
        assert!(matches!(handle(fake.as_ref(), &Request::Shutdown), Response::Error { .. }));
        assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true", "unload"]);
    }

    #[test]
    fn pipe_round_trip_with_a_fake_engine() {
        let pipe = unique_pipe();
        let fake = FakeBackend::new();
        let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
        let mut server = ControlServer::bind(&pipe, fake.clone(), stop_tx).unwrap();

        // A second server cannot take over the name.
        let (tx2, _rx2) = crossbeam_channel::bounded(1);
        let second = ControlServer::bind(&pipe, fake.clone(), tx2);
        assert_eq!(second.err().map(|e| e.kind()), Some(io::ErrorKind::AddrInUse));

        let mut client = Client::connect(&pipe).unwrap().expect("server is listening");
        assert_eq!(client.daemon_pid, std::process::id());
        assert_eq!(client.daemon_version, env!("CARGO_PKG_VERSION"));

        let status = client.status().unwrap();
        assert_eq!(status.state, EngineState::Running);
        assert_eq!(status.stats.diverted, 5);

        let status = client.expect_status(&Request::Toggle).unwrap();
        assert_eq!(status.state, EngineState::Disabled);
        let status = client.expect_status(&Request::Use { profile: "turkey".into() }).unwrap();
        assert_eq!(status.profile, "turkey");
        let err = client.expect_status(&Request::Use { profile: "missing".into() }).unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        client.expect_status(&Request::Reload).unwrap();

        let Response::Learned { entries } = client.request(&Request::Learned).unwrap() else { panic!() };
        assert_eq!(entries.len(), 2);
        let Response::Ok { message } = client.request(&Request::Forget { host: None }).unwrap() else { panic!() };
        assert_eq!(message.as_deref(), Some("forgot 2 learned entries"));
        drop(client);

        // Subscriptions stream events until the client leaves.
        let client = Client::connect(&pipe).unwrap().unwrap();
        let mut events = client.subscribe().unwrap();
        for _ in 0..100 {
            if fake.subscriber_count() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let event = EngineEvent {
            ts_ms: 1,
            kind: EventKind::Success,
            protocol: Some("tls".into()),
            host: Some("discord.com".into()),
            app: None,
            strategy: None,
            level: Some(0),
            detail: "ServerHello".into(),
        };
        fake.emit(event.clone());
        assert_eq!(events.next().unwrap().unwrap(), event);
        drop(events);

        // Shutdown reaches the owner through the stop channel.
        let mut client = Client::connect(&pipe).unwrap().unwrap();
        let Response::Ok { .. } = client.request(&Request::Shutdown).unwrap() else { panic!() };
        assert_eq!(stop_rx.recv_timeout(Duration::from_secs(5)).unwrap(), StopReason::Ipc);
        drop(client);

        server.close();
        assert!(Client::connect(&pipe).unwrap().is_none(), "nothing listens after close");
    }

    #[test]
    fn requests_before_hello_are_refused() {
        use std::io::BufRead;
        let pipe = unique_pipe();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let _server = ControlServer::bind(&pipe, FakeBackend::new(), stop_tx).unwrap();
        let mut stream = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
        stream.write_all(ipc::encode(&Request::Status).as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let response: Response = serde_json::from_str(&line).unwrap();
        assert!(matches!(response, Response::Error { .. }), "{line}");
    }

    fn peer(sid: &str, elevated: bool) -> PeerToken {
        PeerToken { user_sid: sid.into(), elevated }
    }

    #[test]
    fn policy_admits_elevated_clients_and_controllers_only() {
        let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-1-2-3-1001".into()]);
        assert!(policy.authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
        assert!(policy.authorizes(Some(&peer("s-1-5-21-1-2-3-1001", false))), "SIDs compare case-insensitively");
        assert!(policy.authorizes(Some(&peer("S-1-5-21-9-9-9-2002", true))));
        assert!(!policy.authorizes(Some(&peer("S-1-5-21-9-9-9-2002", false))));
        assert!(!policy.authorizes(None), "unidentified clients only read");
        assert!(!AccessPolicy::default().authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
    }

    #[test]
    fn this_process_controls_itself_and_extra_sids_are_validated() {
        let own = fastdpi_sys::admin::current_user_sid();
        let policy = AccessPolicy::for_this_process(Some("S-1-5-21-1-2-3-1001"));
        assert!(policy.authorizes(Some(&peer("S-1-5-21-1-2-3-1001", false))));
        if let Ok(own) = &own {
            assert!(policy.authorizes(Some(&peer(own, false))));
        }
        // Malformed or group SIDs never match a client's user SID, and a
        // group in the authorized pipe's DACL would let all its members in:
        // neither is recorded.
        for junk in ["Everyone", "S-1-1-0", "S-1-5-4", "S-1-5-32-545", "S-1-5-21-1)(A;;GA;;;WD"] {
            let policy = AccessPolicy::for_this_process(Some(junk));
            assert_eq!(policy.controllers.len(), usize::from(own.is_ok()), "{junk}");
        }
        let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-1-2-3-1001".into(), "S-1-5-80-1-2-3-4-5".into()]);
        assert_eq!(policy.pipe_accounts(), ["S-1-5-21-1-2-3-1001"]);
    }

    /// A server that authorizes this process's account, with adjusted limits.
    fn limited_server(fake: Arc<FakeBackend>, options: impl FnOnce(&mut ServerOptions)) -> (String, ControlServer) {
        let pipe = unique_pipe();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let mut opts = ServerOptions::new(AccessPolicy::for_this_process(None));
        options(&mut opts);
        let server = ControlServer::bind_with(&pipe, fake, stop_tx, opts).unwrap();
        (pipe, server)
    }

    #[test]
    fn other_accounts_see_only_the_aggregate_status() {
        let fake = FakeBackend::new();
        let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
        let pipe = unique_pipe();
        let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-0-0-0-1".into()]);
        let mut server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, ServerOptions::new(policy)).unwrap();
        let elevated = fastdpi_sys::admin::is_elevated();

        let mut client = Client::connect(&pipe).unwrap().unwrap();
        let status = client.status().unwrap();
        assert_eq!(status.state, EngineState::Running);
        assert_eq!(status.stats.diverted, 5, "counters are for everyone");
        // Who may control the engine is for those who may, and administrators.
        let controllers: &[&str] = if elevated { &["S-1-5-21-0-0-0-1"] } else { &[] };
        assert_eq!(status.controllers, controllers);
        let learned = client.request(&Request::Learned).unwrap();
        if elevated {
            assert!(matches!(learned, Response::Learned { entries } if entries.len() == 2));
        } else {
            // Which hosts the engine has seen is other users' browsing.
            assert_eq!(learned, Response::Error { message: ipc::DENIED_DETAILS.into() });
            let err = Client::connect(&pipe).unwrap().unwrap().subscribe().err().expect("an event stream");
            let report = crate::error::report(&err);
            assert!(report.message.starts_with("permission denied"), "{}", report.message);
            assert!(report.hint.unwrap().contains("elevated"));
            assert_eq!(fake.subscriber_count(), 0, "no stream was opened");
        }
        for request in [
            Request::Toggle,
            Request::Disable { unload: true },
            Request::Use { profile: "turkey".into() },
            Request::Reload,
            Request::Forget { host: None },
            Request::Shutdown,
        ] {
            let response = client.request(&request).unwrap();
            if elevated {
                // Elevated test runs are administrators: always allowed.
                assert!(!matches!(&response, Response::Error { message } if message == ipc::DENIED), "{request:?}");
            } else {
                assert_eq!(response, Response::Error { message: ipc::DENIED.into() }, "{request:?}");
            }
        }
        if !elevated {
            assert_eq!(fake_state(&fake), ("default".into(), true), "nothing changed");
            assert!(lock(&fake.calls).is_empty());
            assert!(stop_rx.try_recv().is_err(), "no shutdown");
            // The connection stays usable, and the CLI explains the refusal.
            let err = client.expect_status(&Request::Enable).unwrap_err();
            let report = crate::error::report(&err);
            assert!(report.message.starts_with("permission denied"), "{}", report.message);
            assert!(report.hint.unwrap().contains("elevated"));
            assert_eq!(client.status().unwrap().profile, "default");
        }
        drop(client);
        server.close();
    }

    #[test]
    fn silent_and_dribbling_clients_are_disconnected() {
        use std::io::Read;
        let (pipe, _server) = limited_server(FakeBackend::new(), |o| {
            o.hello_timeout = Duration::from_millis(300);
            o.idle_timeout = Duration::from_millis(300);
        });

        let started = std::time::Instant::now();
        let mut silent = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(silent.read(&mut buf).unwrap(), 0, "the server hangs up");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());

        // One byte at a time, each well within the timeout: the deadline
        // covers the whole line.
        let started = std::time::Instant::now();
        let mut slow = PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap();
        let hello = ipc::encode(&Request::Hello { version: PROTOCOL_VERSION });
        let mut closed = false;
        for byte in hello.as_bytes() {
            if slow.write_all(&[*byte]).is_err() {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !closed {
            let mut reader = BufReader::new(slow);
            let mut line = String::new();
            closed = std::io::BufRead::read_line(&mut reader, &mut line).map_or(true, |n| n == 0);
        }
        assert!(closed, "a dribbling client is cut off");
        assert!(started.elapsed() < Duration::from_secs(10));

        // Prompt clients are served as usual, until they idle too long.
        let mut client = Client::connect(&pipe).unwrap().unwrap();
        client.status().unwrap();
        std::thread::sleep(Duration::from_millis(600));
        assert!(client.status().is_err(), "an idle connection is closed");
    }

    fn big_event(n: usize) -> EngineEvent {
        EngineEvent {
            ts_ms: n as u64,
            kind: EventKind::Desync,
            protocol: Some("tls".into()),
            host: Some("example.com".into()),
            app: None,
            strategy: None,
            level: None,
            detail: "x".repeat(16 * 1024),
        }
    }

    #[test]
    fn subscribers_that_stop_reading_are_dropped() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |o| o.write_timeout = Duration::from_millis(200));

        // Subscribes, then never reads: the pipe buffer fills up.
        let client = Client::connect(&pipe).unwrap().unwrap();
        let _stalled = client.subscribe().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while fake.subscriber_count() == 0 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut n = 0;
        while fake.subscriber_count() > 0 {
            assert!(std::time::Instant::now() < deadline, "the stalled subscriber was never dropped");
            fake.emit(big_event(n));
            n += 1;
            std::thread::sleep(Duration::from_millis(5));
        }

        // The server is still responsive.
        let mut other = Client::connect(&pipe).unwrap().unwrap();
        other.status().unwrap();
    }

    #[test]
    fn a_flood_on_the_main_pipe_cannot_lock_authorized_clients_out() {
        let fake = FakeBackend::new();
        let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
        let pipe = unique_pipe();
        let mut options = ServerOptions::new(AccessPolicy::for_this_process(None));
        options.hello_timeout = Duration::from_secs(60);
        let _server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, options).unwrap();

        // Every connection the main pipe serves, held by clients that never
        // say hello, as any interactive user could.
        let _flood: Vec<PipeStream> =
            (0..MAX_CONNECTIONS).map(|_| PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap()).collect();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Client::connect_to(&pipe).is_ok() {
            assert!(Instant::now() < deadline, "the main pipe never filled up");
            std::thread::sleep(Duration::from_millis(20));
        }

        // An authorized client still gets through, and is obeyed.
        let mut client = Client::connect(&pipe).unwrap().expect("the engine is reachable");
        assert_eq!(client.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
        let Response::Ok { .. } = client.request(&Request::Shutdown).unwrap() else { panic!() };
        assert_eq!(stop_rx.recv_timeout(Duration::from_secs(5)).unwrap(), StopReason::Ipc);
    }

    /// `status` tells an authorized client which accounts may control the
    /// engine without elevation, whichever request answered with it.
    #[test]
    fn authorized_clients_see_the_controller_accounts() {
        let fake = FakeBackend::new();
        let pipe = unique_pipe();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let own = fastdpi_sys::admin::current_user_sid().unwrap();
        let policy = AccessPolicy::for_this_process(Some("S-1-5-21-1-2-3-1001"));
        let _server = ControlServer::bind_with(&pipe, fake, stop_tx, ServerOptions::new(policy)).unwrap();
        let expected = [own.as_str(), "S-1-5-21-1-2-3-1001"];
        let mut client = Client::connect(&pipe).unwrap().unwrap();
        assert_eq!(client.status().unwrap().controllers, expected);
        assert_eq!(client.expect_status(&Request::Disable { unload: false }).unwrap().controllers, expected);
        assert_eq!(client.expect_status(&Request::Pause).unwrap().controllers, expected);
        assert_eq!(client.expect_status(&Request::Resume).unwrap().controllers, expected);
        // Through the main pipe as well.
        assert_eq!(Client::connect_to(&pipe).unwrap().unwrap().status().unwrap().controllers, expected);
    }

    #[test]
    fn one_account_holds_only_a_few_main_pipe_connections() {
        let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
        // Through the main pipe, as an account that cannot open the
        // authorized one would come.
        let mut held: Vec<Client> = (0..MAX_PER_ACCOUNT).map(|_| Client::connect_to(&pipe).unwrap().unwrap()).collect();
        let err = Client::connect_to(&pipe).err().expect("one connection too many");
        let report = crate::error::report(&err);
        assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
        // Those still work, and the authorized pipe has no such limit.
        held[0].status().unwrap();
        Client::connect(&pipe).unwrap().unwrap().status().unwrap();
        // A connection that ends gives its place back.
        drop(held.pop());
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = Client::connect_to(&pipe) {
            assert!(Instant::now() < deadline, "{e:#}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn each_account_has_its_own_share_and_unidentified_processes_a_part_of_theirs() {
        let mut holders = Holders::default();
        let alice = Holder::of(Some("S-1-5-21-1-2-3-1001"), Some(10));
        let bob = Holder::of(Some("s-1-5-21-1-2-3-1002"), Some(11));
        assert_eq!(alice, Holder::of(Some("s-1-5-21-1-2-3-1001"), Some(99)), "by account, whatever the process");
        for _ in 0..MAX_PER_ACCOUNT {
            assert!(holders.take(&alice));
        }
        assert!(!holders.take(&alice), "alice's share is full");
        assert!(holders.take(&bob), "bob's is his own");
        // Clients whose account is unknown: one place per process, a few
        // in all, apart from every account's.
        assert!(holders.take(&Holder::Unidentified(Some(20))));
        assert!(!holders.take(&Holder::Unidentified(Some(20))), "one process cannot fill the share alone");
        for pid in 21..20 + MAX_UNIDENTIFIED as u32 {
            assert!(holders.take(&Holder::Unidentified(Some(pid))), "{pid}");
        }
        assert!(!holders.take(&Holder::Unidentified(Some(50))), "the share is full");
        assert!(!holders.take(&Holder::Unidentified(None)));
        assert!(holders.take(&bob), "accounts are unaffected");
        holders.give_back(&Holder::Unidentified(Some(20)));
        assert!(holders.take(&Holder::Unidentified(None)), "a place came back");
        holders.give_back(&Holder::Unidentified(None));
        assert!(holders.take(&Holder::Unidentified(Some(20))));
        holders.give_back(&alice);
        assert!(holders.take(&alice));
        for _ in 0..MAX_PER_ACCOUNT {
            holders.give_back(&alice);
        }
        assert!(!holders.accounts.contains_key("S-1-5-21-1-2-3-1001"), "emptied entries go");
        for pid in 20..20 + MAX_UNIDENTIFIED as u32 {
            holders.give_back(&Holder::Unidentified(Some(pid)));
        }
        assert_eq!(holders.unidentified, 0);
        assert!(holders.processes.is_empty());
    }

    /// A client that allows only identification is served (as anyone is,
    /// with the aggregate status) but its token cannot be believed: it
    /// still counts for the account its process runs as, not in the small
    /// share of clients whose account cannot be read at all, which it would
    /// otherwise help fill for everyone else in it.
    #[test]
    fn clients_that_allow_only_identification_count_for_their_account() {
        let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
        let ask = |stream: &mut PipeStream, reader: &mut BufReader<PipeStream>, request: &Request| {
            stream.write_all(ipc::encode(request).as_bytes()).unwrap();
            let line = ipc::read_line(reader, ipc::MAX_RESPONSE_LINE).unwrap().expect("an answer");
            ipc::decode::<Response>(&line).unwrap()
        };
        let held: Vec<_> = (0..MAX_PER_ACCOUNT)
            .map(|_| {
                let mut stream = PipeStream::connect_identify_only(&pipe, Duration::from_secs(2)).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let hello = ask(&mut stream, &mut reader, &Request::Hello { version: PROTOCOL_VERSION });
                assert!(matches!(hello, Response::Hello { .. }), "{hello:?}");
                let Response::Status { status } = ask(&mut stream, &mut reader, &Request::Status) else { panic!() };
                assert!(status.controllers.is_empty(), "not authorized, so not told");
                (stream, reader)
            })
            .collect();
        let err = Client::connect_to(&pipe).err().expect("this account's share is taken");
        let report = crate::error::report(&err);
        assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
        Client::connect(&pipe).unwrap().unwrap().status().unwrap();
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = Client::connect_to(&pipe) {
            assert!(Instant::now() < deadline, "{e:#}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A client may write its first line as ANONYMOUS LOGON, which any
    /// process may impersonate, so that its token names another account
    /// than its process. It counts for both: moving it out of its own
    /// account's share would let one user hold that share several times.
    #[cfg(windows)]
    #[test]
    fn clients_that_write_as_another_account_still_count_for_their_own() {
        let (pipe, _server) = limited_server(FakeBackend::new(), |_| {});
        let hello_as_anonymous = || {
            let mut stream = PipeStream::connect(&pipe, Duration::from_secs(2)).ok()?;
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            // A refused connection may already be closed: the write then
            // fails (broken pipe), which means refused as well.
            stream
                .write_all_as_anonymous(ipc::encode(&Request::Hello { version: PROTOCOL_VERSION }).as_bytes())
                .ok()?;
            let line = ipc::read_line(&mut reader, ipc::MAX_RESPONSE_LINE).ok()??;
            matches!(ipc::decode::<Response>(&line).unwrap(), Response::Hello { .. }).then_some((stream, reader))
        };
        let held: Vec<_> =
            (0..MAX_PER_ACCOUNT).map(|i| hello_as_anonymous().unwrap_or_else(|| panic!("connection {i}"))).collect();
        assert!(hello_as_anonymous().is_none(), "the share is full");
        let err = Client::connect_to(&pipe).err().expect("this account's share is taken");
        let report = crate::error::report(&err);
        assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
        Client::connect(&pipe).unwrap().unwrap().status().unwrap();
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = Client::connect_to(&pipe) {
            assert!(Instant::now() < deadline, "{e:#}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn silent_connections_count_for_their_account_from_the_start() {
        let (pipe, _server) = limited_server(FakeBackend::new(), |o| o.hello_timeout = Duration::from_secs(60));
        // They never send a line, so the server never reads their token:
        // the account of the process they come from counts instead.
        let silent: Vec<PipeStream> =
            (0..MAX_PER_ACCOUNT).map(|_| PipeStream::connect(&pipe, Duration::from_secs(2)).unwrap()).collect();
        let deadline = Instant::now() + Duration::from_secs(10);
        let err = loop {
            match Client::connect_to(&pipe) {
                Err(e) => break e,
                Ok(_) => {
                    assert!(Instant::now() < deadline, "silent connections took no share of the account");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        let report = crate::error::report(&err);
        assert!(report.message.contains(TOO_MANY_FROM_ACCOUNT), "{}", report.message);
        Client::connect(&pipe).unwrap().unwrap().status().unwrap();
        drop(silent);
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Err(e) = Client::connect_to(&pipe) {
            assert!(Instant::now() < deadline, "{e:#}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_taken_authorized_pipe_fails_the_bind_and_frees_the_main_one() {
        let pipe = unique_pipe();
        let squatter = PipeListener::bind(&ipc::authorized_pipe(&pipe)).unwrap();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let err =
            ControlServer::bind(&pipe, FakeBackend::new(), stop_tx.clone()).err().expect("bound beside a squatter");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{err}");
        drop(squatter);
        let _server = ControlServer::bind(&pipe, FakeBackend::new(), stop_tx).unwrap();
    }

    #[test]
    fn event_streams_are_capped() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |_| {});
        let streams: Vec<_> =
            (0..MAX_SUBSCRIBERS).map(|_| Client::connect(&pipe).unwrap().unwrap().subscribe().unwrap()).collect();
        let err = Client::connect(&pipe).unwrap().unwrap().subscribe().err().expect("one stream too many");
        assert!(crate::error::report(&err).message.contains("too many"), "{err:#}");
        // Requests still get through, and a slot frees up when a stream ends.
        Client::connect(&pipe).unwrap().unwrap().status().unwrap();
        drop(streams);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match Client::connect(&pipe).unwrap().unwrap().subscribe() {
                Ok(_) => break,
                Err(e) => {
                    assert!(std::time::Instant::now() < deadline, "{e:#}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    /// Waits up to 5 s for `fake` to be on (`true`) or off.
    fn wait_enabled(fake: &FakeBackend, enabled: bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while fake.is_enabled() != enabled {
            assert!(Instant::now() < deadline, "the engine never turned {}", if enabled { "on" } else { "off" });
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn paused_by_auto() -> EngineState {
        EngineState::Paused { reason: ipc::PAUSED_BY_AUTO.into() }
    }

    #[test]
    fn a_pause_lasts_only_while_its_connection_is_open() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |o| o.idle_timeout = Duration::from_millis(300));

        let mut holder = Client::connect(&pipe).unwrap().unwrap();
        assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
        assert!(!fake.is_enabled());
        // Everyone sees why the engine is off.
        assert_eq!(Client::connect(&pipe).unwrap().unwrap().status().unwrap().state, paused_by_auto());

        // A pause outlasts the idle timeout: tuning takes minutes.
        std::thread::sleep(Duration::from_millis(900));
        assert!(!fake.is_enabled(), "the pause ended while its holder waited");

        // The holder goes away without a word, as a closed window or a
        // killed process does: the engine comes back on.
        drop(holder);
        wait_enabled(&fake, true);
        assert_eq!(Client::connect(&pipe).unwrap().unwrap().status().unwrap().state, EngineState::Running);
        assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
    }

    #[test]
    fn resume_ends_a_pause_and_the_connection_is_served_as_before() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |o| o.idle_timeout = Duration::from_millis(300));
        let mut holder = Client::connect(&pipe).unwrap().unwrap();
        holder.expect_status(&Request::Pause).unwrap();
        // Pausing again on the same connection changes nothing.
        assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
        assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
        assert!(fake.is_enabled());
        // Nothing left to resume, and the idle timeout applies again.
        assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
        std::thread::sleep(Duration::from_millis(900));
        assert!(holder.status().is_err(), "an idle connection without a pause is closed");
        assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
    }

    #[test]
    fn the_engine_comes_back_when_the_last_pause_ends() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |_| {});
        let mut first = Client::connect(&pipe).unwrap().unwrap();
        let mut second = Client::connect(&pipe).unwrap().unwrap();
        first.expect_status(&Request::Pause).unwrap();
        assert_eq!(second.expect_status(&Request::Pause).unwrap().state, paused_by_auto());
        drop(first);
        // Gives the server time to see the first one go.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(second.status().unwrap().state, paused_by_auto(), "one pause still holds");
        assert_eq!(second.expect_status(&Request::Resume).unwrap().state, EngineState::Running);
        assert_eq!(*lock(&fake.calls), ["set_enabled false", "set_enabled true"]);
    }

    #[test]
    fn a_pause_of_an_engine_that_is_off_leaves_it_off() {
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |_| {});
        let mut client = Client::connect(&pipe).unwrap().unwrap();
        client.expect_status(&Request::Disable { unload: false }).unwrap();
        let mut holder = Client::connect(&pipe).unwrap().unwrap();
        assert_eq!(holder.expect_status(&Request::Pause).unwrap().state, EngineState::Disabled);
        drop(holder);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(client.status().unwrap().state, EngineState::Disabled);
        assert_eq!(*lock(&fake.calls), ["set_enabled false"]);
    }

    #[test]
    fn on_and_off_during_a_pause_win() {
        // `fastdpi on` during a pause: on now, and the pause is over.
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |_| {});
        let mut holder = Client::connect(&pipe).unwrap().unwrap();
        let mut user = Client::connect(&pipe).unwrap().unwrap();
        holder.expect_status(&Request::Pause).unwrap();
        assert_eq!(user.expect_status(&Request::Enable).unwrap().state, EngineState::Running);
        // Then `fastdpi off`: the end of the pause does not undo it.
        assert_eq!(user.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
        assert_eq!(holder.expect_status(&Request::Resume).unwrap().state, EngineState::Disabled);
        drop(holder);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!fake.is_enabled());

        // `fastdpi off` (or toggle) while paused: off it stays.
        let fake = FakeBackend::new();
        let (pipe, _server) = limited_server(fake.clone(), |_| {});
        let mut holder = Client::connect(&pipe).unwrap().unwrap();
        let mut user = Client::connect(&pipe).unwrap().unwrap();
        holder.expect_status(&Request::Pause).unwrap();
        assert_eq!(user.expect_status(&Request::Disable { unload: false }).unwrap().state, EngineState::Disabled);
        drop(holder);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(user.status().unwrap().state, EngineState::Disabled);
        assert!(!fake.is_enabled());
    }

    #[test]
    fn only_authorized_clients_pause() {
        let fake = FakeBackend::new();
        let (stop_tx, _stop_rx) = crossbeam_channel::bounded(4);
        let pipe = unique_pipe();
        let policy = AccessPolicy::with_controllers(vec!["S-1-5-21-0-0-0-1".into()]);
        let _server = ControlServer::bind_with(&pipe, fake.clone(), stop_tx, ServerOptions::new(policy)).unwrap();
        if fastdpi_sys::admin::is_elevated() {
            return;
        }
        let mut client = Client::connect(&pipe).unwrap().unwrap();
        for request in [Request::Pause, Request::Resume] {
            assert_eq!(client.request(&request).unwrap(), Response::Error { message: ipc::DENIED.into() });
        }
        assert!(fake.is_enabled());
    }
}
