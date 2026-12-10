//! Pauses that last as long as the connection holding them.

use super::Backend;
use crate::ipc;
use crossbeam_channel::Receiver;
use fastdpi_engine::{EngineEvent, EngineState, EngineStatus};
use fastdpi_policy::LearnedEntry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The backend as the pipe's clients see it: the engine's own on/off
/// switch, with the pauses connections hold on top (see "Pauses" in
/// [`crate::ipc`]). Every switch of the engine goes through here, the
/// hotkey's included ([`ControlServer::backend`](super::ControlServer::backend)), so that a manual change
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
    pub(super) fn pause(self: &Arc<Self>) -> anyhow::Result<Lease> {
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
