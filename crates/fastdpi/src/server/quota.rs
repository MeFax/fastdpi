//! Connection limits: per pipe, for event streams, and per account on the
//! main pipe.

use super::Shared;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};

/// Concurrent connections served on the main pipe; more are dropped right
/// away.
pub(super) const MAX_CONNECTIONS: usize = 32;
/// Of those, how many one account may hold.
pub(super) const MAX_PER_ACCOUNT: usize = 4;
/// How many clients whose account cannot be read at all (neither from
/// their token nor from their process) may hold together...
pub(super) const MAX_UNIDENTIFIED: usize = 4;
/// ... and how many of those one process may hold, so that one client
/// cannot take the whole share alone.
pub(super) const MAX_PER_UNIDENTIFIED_PROCESS: usize = 1;
/// Concurrent connections served on the authorized pipe.
pub(super) const MAX_AUTHORIZED_CONNECTIONS: usize = 16;
/// Concurrent event streams: they last long, so they may not take every
/// connection slot.
pub(super) const MAX_SUBSCRIBERS: usize = 8;

pub(super) const TOO_MANY_FROM_ACCOUNT: &str = "this account already has too many connections to the engine";

/// Which limited resource a [`Slot`] holds.
#[derive(Clone, Copy)]
pub(super) enum Limit {
    Connections,
    Authorized,
    Subscribers,
}

/// One unit of a limited resource, given back on drop (also when the
/// connection thread panics).
pub(super) struct Slot {
    shared: Arc<Shared>,
    limit: Limit,
}

impl Slot {
    /// Takes a unit unless all are taken.
    pub(super) fn take(shared: &Arc<Shared>, limit: Limit) -> Option<Slot> {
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
pub(super) enum Holder {
    /// An account (upper-case SID).
    Account(String),
    /// A client whose account cannot be read at all, by its process when
    /// that is known.
    Unidentified(Option<u32>),
}

impl Holder {
    /// The account `sid` when it is known, else the client process `pid`.
    pub(super) fn of(sid: Option<&str>, pid: Option<u32>) -> Holder {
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
pub(super) struct Holders {
    pub(super) accounts: HashMap<String, usize>,
    pub(super) unidentified: usize,
    pub(super) processes: HashMap<u32, usize>,
}

impl Holders {
    /// Counts one more connection for `holder` unless it holds all it may.
    pub(super) fn take(&mut self, holder: &Holder) -> bool {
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
    pub(super) fn give_back(&mut self, holder: &Holder) {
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
pub(super) struct AccountSlot {
    shared: Arc<Shared>,
    pub(super) holder: Holder,
}

impl AccountSlot {
    /// Takes one for `holder` unless it holds all it may.
    pub(super) fn take(shared: &Arc<Shared>, holder: Holder) -> Option<AccountSlot> {
        let taken = shared.holders.lock().unwrap_or_else(PoisonError::into_inner).take(&holder);
        taken.then(|| AccountSlot { shared: shared.clone(), holder })
    }
}

impl Drop for AccountSlot {
    fn drop(&mut self) {
        self.shared.holders.lock().unwrap_or_else(PoisonError::into_inner).give_back(&self.holder);
    }
}
