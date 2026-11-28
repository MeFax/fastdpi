//! Persistent knowledge of the auto mode.
//!
//! File format (`state/learned.json`), namespaced by profile because levels
//! index into a profile's own chain:
//!
//! ```json
//! { "version": 1,
//!   "profiles": {
//!     "turkey": {
//!       "discord.com": { "level": 1, "auto_listed": false, "successes": 12,
//!                        "failures": 0, "last_success": 1764300000,
//!                        "last_failure": 1764200000, "updated": 1764300000 }
//!     } } }
//! ```

use crate::PolicyError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// What auto mode knows about one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedEntry {
    pub host: String,
    /// Index into the rule chain.
    pub level: usize,
    /// Added by auto-hostlist (host was not in the target lists).
    pub auto_listed: bool,
    pub successes: u32,
    /// Failures in the current window (reset on success / escalation).
    pub failures: u32,
    /// Unix seconds.
    pub last_success: Option<u64>,
    pub last_failure: Option<u64>,
    pub updated: u64,
}

/// Learned entries of one profile plus the file they persist to.
#[derive(Debug, Clone)]
pub struct LearnedStore {
    // implementation-defined: path, profile name, HashMap<String, LearnedEntry>,
    // other profiles' raw data (preserved on save), dirty flag
    _private: (),
    path: Option<PathBuf>,
}

impl LearnedStore {
    /// Non-persistent store.
    pub fn in_memory(profile: &str) -> Self {
        let _ = profile;
        todo!("fastdpi-policy: LearnedStore::in_memory")
    }

    /// Loads the namespace of `profile` from `path`. A missing file yields an
    /// empty store; a corrupt file is renamed to `learned.json.corrupt` and
    /// an empty store is returned (logged with tracing::warn).
    pub fn load(path: &Path, profile: &str) -> Result<Self, PolicyError> {
        let _ = (path, profile);
        todo!("fastdpi-policy: LearnedStore::load")
    }

    /// Switches to another profile namespace (keeps the file).
    pub fn switch_profile(&mut self, profile: &str) {
        let _ = profile;
        todo!("fastdpi-policy: LearnedStore::switch_profile")
    }

    pub fn get(&self, host: &str) -> Option<&LearnedEntry> {
        let _ = host;
        todo!("fastdpi-policy: LearnedStore::get")
    }

    /// Inserts or updates (marks dirty).
    pub fn upsert(&mut self, entry: LearnedEntry) {
        let _ = entry;
        todo!("fastdpi-policy: LearnedStore::upsert")
    }

    pub fn remove(&mut self, host: &str) -> bool {
        let _ = host;
        todo!("fastdpi-policy: LearnedStore::remove")
    }

    pub fn clear(&mut self) -> usize {
        todo!("fastdpi-policy: LearnedStore::clear")
    }

    /// Entries of the current namespace sorted by host.
    pub fn entries(&self) -> Vec<LearnedEntry> {
        todo!("fastdpi-policy: LearnedStore::entries")
    }

    pub fn is_dirty(&self) -> bool {
        todo!("fastdpi-policy: LearnedStore::is_dirty")
    }

    /// Atomic write (temp + rename), preserving other profiles' namespaces.
    /// No-op for in-memory stores. Clears the dirty flag.
    pub fn save(&mut self) -> Result<(), PolicyError> {
        todo!("fastdpi-policy: LearnedStore::save")
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}
