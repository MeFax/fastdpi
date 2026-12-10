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
//!
//! The parts: `dispatch` answers requests through the [`Backend`],
//! `access` decides who may do what, `quota` keeps the connection limits,
//! `pause` the pauses, and `connection` accepts and serves the clients.

mod access;
mod connection;
mod dispatch;
mod pause;
mod quota;
#[cfg(test)]
pub mod tests;

pub use access::AccessPolicy;
pub use dispatch::{Backend, handle};
pub use pause::{Lease, Pausable};

use crate::ipc;
use connection::accept_loop;
use crossbeam_channel::Sender;
use fastdpi_sys::pipe::PipeListener;
use quota::{Holders, Limit};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// How long a new client may take to send its hello (the CLI sends it
/// right away), and later request lines.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a write may wait for the client to read before it is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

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
