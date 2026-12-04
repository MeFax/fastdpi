//! Event broadcasting and packet counters.

use crate::{EngineEvent, EventKind, Stats};
use crossbeam_channel::{Receiver, Sender, TrySendError};
use fastdpi_policy::PolicyStats;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl EngineEvent {
    /// An event of `kind` stamped with the current time.
    pub fn new(kind: EventKind, detail: impl Into<String>) -> Self {
        Self {
            ts_ms: now_ms(),
            kind,
            protocol: None,
            host: None,
            app: None,
            strategy: None,
            level: None,
            detail: detail.into(),
        }
    }
}

/// Fan-out of [`EngineEvent`]s to any number of bounded, lossy subscriber
/// channels.
///
/// Emission never blocks: a full channel misses the event, a disconnected
/// one is pruned. [`EventBus::has_subscribers`] is a single atomic load so the
/// packet path can skip building events nobody listens to.
pub(crate) struct EventBus {
    subscribers: Mutex<Vec<Sender<EngineEvent>>>,
    active: AtomicUsize,
    capacity: usize,
    closed: AtomicBool,
}

impl EventBus {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            capacity: capacity.max(1),
            closed: AtomicBool::new(false),
        }
    }

    /// New subscriber. After [`EventBus::close`] the returned receiver is
    /// already disconnected.
    pub(crate) fn subscribe(&self) -> Receiver<EngineEvent> {
        let (tx, rx) = crossbeam_channel::bounded(self.capacity);
        let mut subs = self.subscribers.lock();
        if !self.closed.load(Ordering::Acquire) {
            subs.push(tx);
            self.active.store(subs.len(), Ordering::Release);
        }
        rx
    }

    #[inline]
    pub(crate) fn has_subscribers(&self) -> bool {
        self.active.load(Ordering::Acquire) > 0
    }

    /// Sends `event` to every subscriber (lossy).
    pub(crate) fn emit(&self, event: EngineEvent) {
        let mut subs = self.subscribers.lock();
        if subs.is_empty() {
            return;
        }
        subs.retain(|tx| {
            !matches!(
                tx.try_send(event.clone()),
                Err(TrySendError::Disconnected(_))
            )
        });
        self.active.store(subs.len(), Ordering::Release);
    }

    /// Builds and sends an event only when somebody listens.
    #[inline]
    pub(crate) fn emit_with(&self, build: impl FnOnce() -> EngineEvent) {
        if self.has_subscribers() {
            self.emit(build());
        }
    }

    /// Disconnects every subscriber (their iterators end) and refuses new
    /// ones.
    pub(crate) fn close(&self) {
        let mut subs = self.subscribers.lock();
        self.closed.store(true, Ordering::Release);
        subs.clear();
        self.active.store(0, Ordering::Release);
    }
}

/// Monotonic packet counters, updated lock-free by every thread.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) diverted: AtomicU64,
    pub(crate) passed: AtomicU64,
    pub(crate) desynced: AtomicU64,
    pub(crate) dropped: AtomicU64,
    pub(crate) injected: AtomicU64,
    pub(crate) fakes: AtomicU64,
    pub(crate) dns_redirected: AtomicU64,
    pub(crate) tls: AtomicU64,
    pub(crate) http: AtomicU64,
    pub(crate) quic: AtomicU64,
    pub(crate) voice: AtomicU64,
    pub(crate) errors: AtomicU64,
    pub(crate) panics: AtomicU64,
}

#[inline]
pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

impl Counters {
    /// Packet counters combined with the policy's feedback counters.
    pub(crate) fn snapshot(&self, policy: &PolicyStats) -> Stats {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Stats {
            diverted: get(&self.diverted),
            passed: get(&self.passed),
            desynced: get(&self.desynced),
            dropped: get(&self.dropped),
            injected: get(&self.injected),
            fakes: get(&self.fakes),
            dns_redirected: get(&self.dns_redirected),
            tls: get(&self.tls),
            http: get(&self.http),
            quic: get(&self.quic),
            voice: get(&self.voice),
            errors: get(&self.errors),
            panics: get(&self.panics),
            successes: policy.successes,
            failures: policy.failures,
            escalations: policy.escalations,
            tracked_flows: u64::try_from(policy.tracked_flows).unwrap_or(u64::MAX),
            learned_hosts: u64::try_from(policy.learned_hosts).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_lossy_and_pruned() {
        let bus = EventBus::new(2);
        assert!(!bus.has_subscribers());
        let mut called = false;
        bus.emit_with(|| {
            called = true;
            EngineEvent::new(EventKind::Error, "x")
        });
        assert!(!called, "no event is built without subscribers");

        let a = bus.subscribe();
        let b = bus.subscribe();
        assert!(bus.has_subscribers());
        for i in 0..3 {
            bus.emit(EngineEvent::new(EventKind::Desync, format!("{i}")));
        }
        // Bounded: the third event was lost for both.
        let got: Vec<_> = a.try_iter().map(|e| e.detail).collect();
        assert_eq!(got, ["0", "1"]);
        assert_eq!(b.try_iter().count(), 2);

        drop(b);
        bus.emit(EngineEvent::new(EventKind::Drop, "after"));
        assert_eq!(
            bus.subscribers.lock().len(),
            1,
            "disconnected subscriber pruned"
        );
        assert_eq!(a.try_recv().unwrap().kind, EventKind::Drop);

        bus.close();
        assert!(!bus.has_subscribers());
        assert!(a.recv().is_err(), "closed bus disconnects subscribers");
        let late = bus.subscribe();
        assert!(late.recv().is_err());
    }

    #[test]
    fn event_timestamps() {
        let e = EngineEvent::new(EventKind::Enabled, "on");
        assert!(e.ts_ms > 1_600_000_000_000);
        assert_eq!(e.detail, "on");
        assert!(e.host.is_none() && e.level.is_none());
    }

    #[test]
    fn snapshot_merges_policy_stats() {
        let c = Counters::default();
        bump(&c.diverted);
        add(&c.injected, 3);
        let s = c.snapshot(&PolicyStats {
            tracked_flows: 4,
            learned_hosts: 5,
            auto_listed: 1,
            successes: 6,
            failures: 7,
            escalations: 8,
        });
        assert_eq!(s.diverted, 1);
        assert_eq!(s.injected, 3);
        assert_eq!(
            (
                s.successes,
                s.failures,
                s.escalations,
                s.tracked_flows,
                s.learned_hosts
            ),
            (6, 7, 8, 4, 5)
        );
    }
}
