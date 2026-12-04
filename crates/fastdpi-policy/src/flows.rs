//! Tracked first-flight flows (the feedback side of auto mode).
//!
//! A flow is tracked from its first ClientHello / HTTP request until it is
//! closed, reset, idle for `flow_ttl`, or evicted. Two time-ordered queues
//! keep [`FlowTable::due_timeouts`] and [`FlowTable::expire`] proportional to
//! the work that is actually due instead of scanning the whole table:
//!
//! * `timeouts` – one `(sent_at + handshake_timeout, key)` item per attempt
//!   (first packet and every retransmission). Items whose attempt was
//!   superseded or answered are skipped when popped.
//! * `expiry` – one `(last_seen + flow_ttl, key)` item per flow. A popped
//!   item of a flow that was seen again since is pushed back with its new
//!   deadline. The same queue drives LRU-ish eviction when the table is full.
//!
//! Both queues are nearly sorted (every item is "event time + constant") and
//! are rebuilt from the table if stale items ever pile up.

use fastdpi_packet::FlowKey;
use fastdpi_proto::Protocol;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Answer state of a flow's latest attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowState {
    /// First-flight data sent, no verdict yet.
    Pending,
    /// The server answered (ServerHello / HTTP response).
    Succeeded,
    /// A failure was recorded for the latest attempt.
    Failed,
}

/// What the policy remembers about one flow.
#[derive(Debug, Clone)]
pub(crate) struct FlowTrack {
    pub protocol: Protocol,
    pub host: Arc<str>,
    pub app: Option<Arc<str>>,
    /// Chain level used for the latest attempt; `None` = only observed.
    pub level: Option<usize>,
    /// TCP sequence number of the latest first-flight packet.
    pub last_seq: Option<u32>,
    /// When the latest first-flight packet was seen.
    pub sent_at: Instant,
    /// Last packet or signal of any kind.
    pub last_seen: Instant,
    pub state: FlowState,
    pub retransmits: u32,
}

/// Bounded flow table with deadline queues.
#[derive(Debug)]
pub(crate) struct FlowTable {
    map: HashMap<FlowKey, FlowTrack>,
    timeouts: VecDeque<(Instant, FlowKey)>,
    expiry: VecDeque<(Instant, FlowKey)>,
    max: usize,
    handshake_timeout: Duration,
    ttl: Duration,
}

/// How many times eviction may re-queue a recently seen flow before it
/// evicts regardless (keeps eviction O(1) amortized).
const EVICT_REQUEUE_LIMIT: usize = 64;

impl FlowTable {
    pub fn new(max: usize, handshake_timeout: Duration, ttl: Duration) -> Self {
        let max = max.max(1);
        Self {
            map: HashMap::with_capacity(max.min(4096)),
            timeouts: VecDeque::new(),
            expiry: VecDeque::new(),
            max,
            handshake_timeout,
            ttl,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowTrack> {
        self.map.get(key)
    }

    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut FlowTrack> {
        self.map.get_mut(key)
    }

    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowTrack> {
        self.map.remove(key)
    }

    /// Inserts or replaces a flow whose latest attempt was sent at
    /// `track.sent_at` (schedules its handshake timeout). Evicts the least
    /// recently inserted / seen flows when the table is full.
    pub fn upsert(&mut self, key: FlowKey, track: FlowTrack) {
        let sent_at = track.sent_at;
        let pending = track.state == FlowState::Pending;
        let last_seen = track.last_seen;
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = track;
        } else {
            if self.map.len() >= self.max {
                self.make_room();
            }
            self.map.insert(key, track);
            if let Some(due) = last_seen.checked_add(self.ttl) {
                self.expiry.push_back((due, key));
            }
        }
        if pending {
            if let Some(due) = sent_at.checked_add(self.handshake_timeout) {
                self.timeouts.push_back((due, key));
            }
        }
        self.compact_if_needed();
    }

    /// Keys of flows whose latest attempt is still pending at `now` after
    /// `handshake_timeout`. Pops at most `budget` queue items.
    pub fn due_timeouts(&mut self, now: Instant, budget: usize) -> Vec<FlowKey> {
        let mut due = Vec::new();
        for _ in 0..budget {
            let Some(&(deadline, key)) = self.timeouts.front() else {
                break;
            };
            if deadline > now {
                break;
            }
            self.timeouts.pop_front();
            if let Some(t) = self.map.get(&key) {
                if t.state == FlowState::Pending
                    && now.saturating_duration_since(t.sent_at) >= self.handshake_timeout
                    && !due.contains(&key)
                {
                    due.push(key);
                }
            }
        }
        due
    }

    /// Forgets flows idle for `ttl` at `now`. Pops at most `budget` queue
    /// items. Returns how many flows were removed.
    pub fn expire(&mut self, now: Instant, budget: usize) -> usize {
        let mut removed = 0;
        for _ in 0..budget {
            let Some(&(deadline, key)) = self.expiry.front() else {
                break;
            };
            if deadline > now {
                break;
            }
            self.expiry.pop_front();
            let Some(t) = self.map.get(&key) else {
                continue;
            };
            match t.last_seen.checked_add(self.ttl) {
                Some(idle_deadline) if idle_deadline > now => {
                    self.expiry.push_back((idle_deadline, key));
                }
                Some(_) => {
                    self.map.remove(&key);
                    removed += 1;
                }
                // ttl so large it never expires
                None => {}
            }
        }
        removed
    }

    /// Evicts a batch of the oldest flows (by insertion, refreshed by
    /// last-seen) so the table has room again.
    fn make_room(&mut self) {
        let keep = self.max - (self.max / 32).max(1);
        let mut requeued = 0;
        while self.map.len() > keep {
            let Some((deadline, key)) = self.expiry.pop_front() else {
                break;
            };
            let Some(t) = self.map.get(&key) else {
                continue;
            };
            if requeued < EVICT_REQUEUE_LIMIT {
                if let Some(fresh) = t.last_seen.checked_add(self.ttl) {
                    if fresh > deadline {
                        // seen again since it was queued: not the oldest
                        self.expiry.push_back((fresh, key));
                        requeued += 1;
                        continue;
                    }
                }
            }
            self.map.remove(&key);
        }
        if self.map.len() > keep {
            self.evict_by_scan(keep);
        }
    }

    /// Fallback eviction: removes the least recently seen flows by a full
    /// scan. Only reached if the expiry queue lost track of flows.
    fn evict_by_scan(&mut self, keep: usize) {
        let excess = self.map.len().saturating_sub(keep);
        if excess == 0 {
            return;
        }
        let mut ages: Vec<(Instant, FlowKey)> =
            self.map.iter().map(|(k, t)| (t.last_seen, *k)).collect();
        let nth = excess.min(ages.len()) - 1;
        ages.select_nth_unstable_by(nth, |a, b| a.0.cmp(&b.0));
        for (_, key) in ages.iter().take(excess) {
            self.map.remove(key);
        }
        self.rebuild_queues();
    }

    /// Rebuilds both queues from the table when stale items dominate.
    fn compact_if_needed(&mut self) {
        let limit = self.map.len().saturating_mul(2).max(self.max.min(1 << 20)) + 1024;
        if self.timeouts.len() > limit || self.expiry.len() > limit {
            self.rebuild_queues();
        }
    }

    fn rebuild_queues(&mut self) {
        let mut timeouts: Vec<(Instant, FlowKey)> = self
            .map
            .iter()
            .filter(|(_, t)| t.state == FlowState::Pending)
            .filter_map(|(k, t)| {
                t.sent_at
                    .checked_add(self.handshake_timeout)
                    .map(|d| (d, *k))
            })
            .collect();
        timeouts.sort_unstable_by_key(|a| a.0);
        self.timeouts = timeouts.into();
        let mut expiry: Vec<(Instant, FlowKey)> = self
            .map
            .iter()
            .filter_map(|(k, t)| t.last_seen.checked_add(self.ttl).map(|d| (d, *k)))
            .collect();
        expiry.sort_unstable_by_key(|a| a.0);
        self.expiry = expiry.into();
    }

    #[cfg(test)]
    pub fn queue_lens(&self) -> (usize, usize) {
        (self.timeouts.len(), self.expiry.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn key(port: u16) -> FlowKey {
        FlowKey {
            protocol: 6,
            local: SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), port)),
            remote: SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        }
    }

    fn track(at: Instant) -> FlowTrack {
        FlowTrack {
            protocol: Protocol::Tls,
            host: Arc::from("example.com"),
            app: None,
            level: Some(0),
            last_seq: Some(1),
            sent_at: at,
            last_seen: at,
            state: FlowState::Pending,
            retransmits: 0,
        }
    }

    const TIMEOUT: Duration = Duration::from_secs(5);
    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn timeouts_fire_once_per_attempt() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(16, TIMEOUT, TTL);
        table.upsert(key(1), track(t0));
        assert!(
            table
                .due_timeouts(t0 + Duration::from_secs(4), 100)
                .is_empty()
        );
        // retransmission at t0+3 moves the attempt
        let mut t = track(t0);
        t.sent_at = t0 + Duration::from_secs(3);
        t.last_seen = t.sent_at;
        table.upsert(key(1), t);
        assert!(
            table
                .due_timeouts(t0 + Duration::from_secs(5), 100)
                .is_empty()
        );
        assert_eq!(
            table.due_timeouts(t0 + Duration::from_secs(8), 100),
            vec![key(1)]
        );
        table.get_mut(&key(1)).unwrap().state = FlowState::Failed;
        assert!(
            table
                .due_timeouts(t0 + Duration::from_secs(20), 100)
                .is_empty()
        );
    }

    #[test]
    fn answered_flows_do_not_time_out() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(16, TIMEOUT, TTL);
        table.upsert(key(1), track(t0));
        table.get_mut(&key(1)).unwrap().state = FlowState::Succeeded;
        assert!(
            table
                .due_timeouts(t0 + Duration::from_secs(10), 100)
                .is_empty()
        );
    }

    #[test]
    fn expiry_respects_last_seen() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(16, TIMEOUT, TTL);
        table.upsert(key(1), track(t0));
        table.upsert(key(2), track(t0));
        table.get_mut(&key(2)).unwrap().last_seen = t0 + Duration::from_secs(30);
        assert_eq!(table.expire(t0 + Duration::from_secs(59), 100), 0);
        assert_eq!(table.expire(t0 + Duration::from_secs(60), 100), 1);
        assert!(table.get(&key(1)).is_none());
        assert!(table.get(&key(2)).is_some());
        assert_eq!(table.expire(t0 + Duration::from_secs(90), 100), 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn budget_bounds_work() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(1000, TIMEOUT, TTL);
        for p in 1..=100 {
            table.upsert(key(p), track(t0));
        }
        let later = t0 + Duration::from_secs(100);
        assert_eq!(table.due_timeouts(later, 10).len(), 10);
        assert_eq!(table.expire(later, 10), 10);
        assert_eq!(table.len(), 90);
        assert_eq!(table.expire(later, 1000), 90);
    }

    #[test]
    fn eviction_keeps_table_bounded_and_prefers_old_flows() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(64, TIMEOUT, TTL);
        for p in 0..64u16 {
            table.upsert(key(p + 1), track(t0 + Duration::from_millis(u64::from(p))));
        }
        // flow 1 is the oldest inserted but was seen recently
        table.get_mut(&key(1)).unwrap().last_seen = t0 + Duration::from_secs(10);
        for p in 64..1000u16 {
            table.upsert(key(p + 1), track(t0 + Duration::from_millis(u64::from(p))));
            assert!(table.len() <= 64);
        }
        assert!(table.get(&key(2)).is_none(), "oldest flows are evicted");
        assert!(table.get(&key(1000)).is_some(), "newest flows stay");
        let (timeouts, expiry) = table.queue_lens();
        assert!(timeouts < 4096 && expiry < 4096, "{timeouts} {expiry}");
    }

    #[test]
    fn max_one_flow() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(0, TIMEOUT, TTL);
        table.upsert(key(1), track(t0));
        table.upsert(key(2), track(t0));
        assert_eq!(table.len(), 1);
        assert!(table.get(&key(2)).is_some());
    }

    #[test]
    fn huge_durations_never_panic() {
        let t0 = Instant::now();
        let mut table = FlowTable::new(4, Duration::MAX, Duration::MAX);
        for p in 1..10 {
            table.upsert(key(p), track(t0));
        }
        assert!(
            table
                .due_timeouts(t0 + Duration::from_secs(1000), 100)
                .is_empty()
        );
        assert_eq!(table.expire(t0 + Duration::from_secs(1000), 100), 0);
        assert!(table.len() <= 4);
    }
}
