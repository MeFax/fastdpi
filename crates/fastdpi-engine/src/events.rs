//! Fan-out of [`EngineEvent`]s to any number of lossy subscribers.

use crate::{EngineEvent, EventKind};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;

#[derive(Default)]
pub(crate) struct EventBus {
    subscribers: Mutex<Vec<Sender<EngineEvent>>>,
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl EventBus {
    pub(crate) fn subscribe(&self, capacity: usize) -> Receiver<EngineEvent> {
        let (tx, rx) = bounded(capacity.max(1));
        self.subscribers.lock().push(tx);
        rx
    }

    /// Delivers to every subscriber that has room; slow consumers miss the
    /// event and departed ones are dropped. Never blocks the packet path.
    pub(crate) fn emit(&self, event: EngineEvent) {
        let mut subscribers = self.subscribers.lock();
        if subscribers.is_empty() {
            return;
        }
        subscribers.retain(|tx| !matches!(tx.try_send(event.clone()), Err(TrySendError::Disconnected(_))));
    }

    pub(crate) fn has_subscribers(&self) -> bool {
        !self.subscribers.lock().is_empty()
    }

    /// Shorthand for state-change events without flow details.
    pub(crate) fn notice(&self, kind: EventKind, detail: impl Into<String>) {
        self.emit(EngineEvent {
            ts_ms: now_ms(),
            kind,
            protocol: None,
            host: None,
            app: None,
            strategy: None,
            level: None,
            detail: detail.into(),
        });
    }
}
