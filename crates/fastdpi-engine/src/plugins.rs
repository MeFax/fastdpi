//! The plugin host as the packet path uses it.
//!
//! All plugins of a profile share one Lua state ([`PluginHost`]), so calls
//! into it take turns behind a lock, and a call may run for as long as the
//! plugin budget (200 ms). The packet path never waits for plugin work it
//! does not need:
//!
//! * which hooks the plugins have is kept in atomics, refreshed after every
//!   call (repeated failures disable a plugin), so a packet no hook applies
//!   to never touches the lock;
//! * `on_result` only reports, so outcomes go through a bounded queue to a
//!   thread of their own; when the queue is full they are dropped, and
//!   counted;
//! * `on_connection` decides about the packet in hand, so it runs on the
//!   worker, but waits at most [`BUSY_WAIT`] for the lock: a worker that
//!   cannot have it in time keeps the policy's decision, and that is
//!   counted too.

use crossbeam_channel::{Receiver, Sender, TrySendError};
use fastdpi_plugin::{ConnectionEvent, Decision, PluginHost, ResultEvent};
use parking_lot::{Mutex, MutexGuard};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Longest a worker waits for the plugin host before it decides without the
/// plugins. A call takes microseconds unless a plugin runs long, and then it
/// can take up to the plugin budget.
pub(crate) const BUSY_WAIT: Duration = Duration::from_millis(2);
/// Outcomes that may wait for `on_result`.
pub(crate) const RESULT_QUEUE: usize = 256;

/// An outcome for `on_result`, owned so it can wait in the queue.
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    pub host: String,
    pub app: Option<String>,
    pub strategy: Option<String>,
    pub success: bool,
    pub reason: String,
}

enum Job {
    Result(Outcome),
    /// Answered once every job queued before it is done.
    #[cfg(test)]
    Flush(Sender<()>),
}

struct Shared {
    host: Mutex<PluginHost>,
    wants_connections: AtomicBool,
    wants_results: AtomicBool,
    /// Set when the [`Plugins`] are replaced: outcomes still queued are not
    /// worth running plugins that are about to go.
    retired: AtomicBool,
}

impl Shared {
    /// Called after every call, with the lock held.
    fn refresh(&self, host: &PluginHost) {
        self.wants_connections.store(host.wants_connections(), Ordering::Relaxed);
        self.wants_results.store(host.wants_results(), Ordering::Relaxed);
    }
}

/// The loaded plugins. Dropping this stops the result thread once it has
/// finished the call it is in.
pub(crate) struct Plugins {
    shared: Arc<Shared>,
    /// None when no plugin has `on_result` (or its thread could not start).
    results: Option<Sender<Job>>,
    names: Vec<String>,
}

impl Plugins {
    pub(crate) fn new(host: PluginHost) -> Plugins {
        let names = host.plugins().into_iter().map(|p| p.name).collect();
        let shared = Arc::new(Shared {
            wants_connections: AtomicBool::new(host.wants_connections()),
            wants_results: AtomicBool::new(host.wants_results()),
            host: Mutex::new(host),
            retired: AtomicBool::new(false),
        });
        let results = if shared.wants_results.load(Ordering::Relaxed) { spawn_results(&shared) } else { None };
        Plugins { shared, results, names }
    }

    /// Names of the loaded plugins, in load order (disabled ones included).
    pub(crate) fn names(&self) -> &[String] {
        &self.names
    }

    /// Whether any active plugin has `on_connection`. Takes no lock.
    pub(crate) fn wants_connections(&self) -> bool {
        self.shared.wants_connections.load(Ordering::Relaxed)
    }

    /// Whether any active plugin has `on_result`. Takes no lock.
    pub(crate) fn wants_results(&self) -> bool {
        self.results.is_some() && self.shared.wants_results.load(Ordering::Relaxed)
    }

    /// Asks the plugins about a connection. None when the host stayed busy
    /// for [`BUSY_WAIT`] with another call.
    pub(crate) fn on_connection(&self, event: &ConnectionEvent<'_>) -> Option<Decision> {
        let mut host = self.shared.host.try_lock_for(BUSY_WAIT)?;
        let decision = host.on_connection(event);
        self.shared.refresh(&host);
        Some(decision)
    }

    /// Queues an outcome for `on_result`. False when the queue was full (or
    /// the result thread is gone) and the outcome was dropped.
    pub(crate) fn on_result(&self, outcome: Outcome) -> bool {
        let Some(results) = &self.results else { return false };
        match results.try_send(Job::Result(outcome)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    /// Waits until every outcome queued so far has been handled.
    #[cfg(test)]
    pub(crate) fn flush(&self) {
        if let Some(results) = &self.results {
            let (done, wait) = crossbeam_channel::bounded(1);
            if results.send(Job::Flush(done)).is_ok() {
                let _ = wait.recv();
            }
        }
    }

    /// The host's lock, as a long plugin call holds it.
    #[cfg(test)]
    pub(crate) fn hold(&self) -> MutexGuard<'_, PluginHost> {
        self.shared.host.lock()
    }
}

impl Drop for Plugins {
    fn drop(&mut self) {
        // The sender goes with `self`, which ends the result thread's loop.
        self.shared.retired.store(true, Ordering::Relaxed);
    }
}

fn spawn_results(shared: &Arc<Shared>) -> Option<Sender<Job>> {
    let (queue, jobs) = crossbeam_channel::bounded(RESULT_QUEUE);
    let shared = Arc::clone(shared);
    match std::thread::Builder::new().name("fastdpi-plugins".into()).spawn(move || results_loop(&shared, &jobs)) {
        Ok(_) => Some(queue),
        Err(e) => {
            tracing::error!("cannot start the plugin thread, so on_result is not called: {e}");
            None
        }
    }
}

/// Runs `on_result` for each queued outcome, one call at a time.
fn results_loop(shared: &Shared, jobs: &Receiver<Job>) {
    for job in jobs {
        match job {
            Job::Result(outcome) => {
                if shared.retired.load(Ordering::Relaxed) || !shared.wants_results.load(Ordering::Relaxed) {
                    continue;
                }
                let mut host = shared.host.lock();
                let event = ResultEvent {
                    host: &outcome.host,
                    app: outcome.app.as_deref(),
                    strategy: outcome.strategy.as_deref(),
                    success: outcome.success,
                    reason: &outcome.reason,
                };
                if std::panic::catch_unwind(AssertUnwindSafe(|| host.on_result(&event))).is_err() {
                    tracing::error!("a plugin's on_result panicked");
                }
                shared.refresh(&host);
                // Straight to a worker waiting for on_connection, if any, so
                // a queue of outcomes cannot keep it out.
                MutexGuard::unlock_fair(host);
            }
            #[cfg(test)]
            Job::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}
