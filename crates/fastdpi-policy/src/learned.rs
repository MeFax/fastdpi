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
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const FILE_VERSION: u32 = 1;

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

/// On-disk form of an entry: the host is the map key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredEntry {
    level: usize,
    #[serde(default)]
    auto_listed: bool,
    #[serde(default)]
    successes: u32,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    last_success: Option<u64>,
    #[serde(default)]
    last_failure: Option<u64>,
    #[serde(default)]
    updated: u64,
}

impl StoredEntry {
    fn into_entry(self, host: String) -> LearnedEntry {
        LearnedEntry {
            host,
            level: self.level,
            auto_listed: self.auto_listed,
            successes: self.successes,
            failures: self.failures,
            last_success: self.last_success,
            last_failure: self.last_failure,
            updated: self.updated,
        }
    }

    fn from_entry(e: &LearnedEntry) -> Self {
        Self {
            level: e.level,
            auto_listed: e.auto_listed,
            successes: e.successes,
            failures: e.failures,
            last_success: e.last_success,
            last_failure: e.last_failure,
            updated: e.updated,
        }
    }
}

type Namespace = BTreeMap<String, StoredEntry>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct LearnedFile {
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, Namespace>,
}

/// Learned entries of one profile plus the file they persist to.
#[derive(Debug, Clone)]
pub struct LearnedStore {
    profile: String,
    entries: HashMap<String, LearnedEntry>,
    /// Namespaces of the other profiles, written back untouched on save.
    others: BTreeMap<String, Namespace>,
    dirty: bool,
    path: Option<PathBuf>,
}

impl LearnedStore {
    /// Non-persistent store.
    pub fn in_memory(profile: &str) -> Self {
        Self {
            profile: profile.to_string(),
            entries: HashMap::new(),
            others: BTreeMap::new(),
            dirty: false,
            path: None,
        }
    }

    /// Loads the namespace of `profile` from `path`. A missing file yields an
    /// empty store; a corrupt file is renamed to `learned.json.corrupt` and
    /// an empty store is returned (logged with tracing::warn).
    pub fn load(path: &Path, profile: &str) -> Result<Self, PolicyError> {
        let mut store = Self { path: Some(path.to_path_buf()), ..Self::in_memory(profile) };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(state_error(path, e)),
        };
        let file = match serde_json::from_str::<LearnedFile>(&text) {
            Ok(file) if file.version == FILE_VERSION => file,
            Ok(file) => {
                set_aside(path, &format!("unsupported version {}", file.version))?;
                return Ok(store);
            }
            Err(e) => {
                set_aside(path, &e.to_string())?;
                return Ok(store);
            }
        };
        store.others = file.profiles;
        store.take_namespace();
        Ok(store)
    }

    /// Switches to another profile namespace (keeps the file).
    pub fn switch_profile(&mut self, profile: &str) {
        if profile == self.profile {
            return;
        }
        let current = self.namespace();
        if current.is_empty() {
            self.others.remove(&self.profile);
        } else {
            self.others.insert(std::mem::take(&mut self.profile), current);
        }
        self.profile = profile.to_string();
        self.take_namespace();
    }

    pub fn get(&self, host: &str) -> Option<&LearnedEntry> {
        self.entries.get(host)
    }

    /// Inserts or updates (marks dirty).
    pub fn upsert(&mut self, entry: LearnedEntry) {
        self.entries.insert(entry.host.clone(), entry);
        self.dirty = true;
    }

    pub fn remove(&mut self, host: &str) -> bool {
        let removed = self.entries.remove(host).is_some();
        self.dirty |= removed;
        removed
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        self.dirty |= n > 0;
        n
    }

    /// Entries of the current namespace sorted by host.
    pub fn entries(&self) -> Vec<LearnedEntry> {
        let mut entries: Vec<LearnedEntry> = self.entries.values().cloned().collect();
        entries.sort_by(|a, b| a.host.cmp(&b.host));
        entries
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Atomic write (temp + rename), preserving other profiles' namespaces.
    /// No-op for in-memory stores. Clears the dirty flag.
    pub fn save(&mut self) -> Result<(), PolicyError> {
        let Some(path) = self.path.clone() else {
            self.dirty = false;
            return Ok(());
        };
        let mut profiles = self.others.clone();
        let current = self.namespace();
        if !current.is_empty() {
            profiles.insert(self.profile.clone(), current);
        }
        let file = LearnedFile { version: FILE_VERSION, profiles };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| PolicyError::State { path: path.clone(), message: e.to_string() })?;
        write_atomic(&path, json.as_bytes()).map_err(|e| state_error(&path, e))?;
        self.dirty = false;
        Ok(())
    }

    /// Number of entries in the current namespace.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Profile namespace in use.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    fn namespace(&self) -> Namespace {
        self.entries.iter().map(|(host, e)| (host.clone(), StoredEntry::from_entry(e))).collect()
    }

    /// Moves the current profile's namespace out of `others` into `entries`.
    fn take_namespace(&mut self) {
        let namespace = self.others.remove(&self.profile).unwrap_or_default();
        self.entries = namespace.into_iter().map(|(host, e)| (host.clone(), e.into_entry(host))).collect();
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn state_error(path: &Path, e: std::io::Error) -> PolicyError {
    PolicyError::State { path: path.to_path_buf(), message: e.to_string() }
}

/// Renames an unreadable state file so the next save does not destroy what
/// may still be recoverable by hand.
fn set_aside(path: &Path, reason: &str) -> Result<(), PolicyError> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    let aside = path.with_file_name(name);
    tracing::warn!(path = %path.display(), aside = %aside.display(), "learned state is unreadable ({reason}); starting fresh");
    std::fs::rename(path, &aside).map_err(|e| state_error(path, e))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(host: &str, level: usize) -> LearnedEntry {
        LearnedEntry {
            host: host.into(),
            level,
            auto_listed: false,
            successes: 1,
            failures: 0,
            last_success: Some(10),
            last_failure: None,
            updated: 10,
        }
    }

    fn temp_file(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fastdpi-learned-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("state").join("learned.json")
    }

    #[test]
    fn round_trip_keeps_other_profiles() {
        let path = temp_file("roundtrip");
        let mut turkey = LearnedStore::load(&path, "turkey").unwrap();
        assert!(turkey.is_empty() && !turkey.is_dirty());
        turkey.upsert(entry("discord.com", 2));
        assert!(turkey.is_dirty());
        turkey.save().unwrap();
        assert!(!turkey.is_dirty());

        let mut default = LearnedStore::load(&path, "default").unwrap();
        assert!(default.is_empty());
        default.upsert(entry("youtube.com", 1));
        default.save().unwrap();

        let turkey = LearnedStore::load(&path, "turkey").unwrap();
        assert_eq!(turkey.entries(), [entry("discord.com", 2)]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"version\": 1") && text.contains("youtube.com"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn switching_namespaces() {
        let mut store = LearnedStore::in_memory("a");
        store.upsert(entry("x.com", 1));
        store.switch_profile("b");
        assert!(store.get("x.com").is_none());
        store.upsert(entry("y.com", 3));
        store.switch_profile("a");
        assert_eq!(store.get("x.com").unwrap().level, 1);
        assert!(store.get("y.com").is_none());
        store.switch_profile("b");
        assert_eq!(store.entries().len(), 1);
        assert_eq!(store.profile(), "b");
    }

    #[test]
    fn corrupt_file_is_set_aside() {
        let path = temp_file("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{ not json").unwrap();
        let store = LearnedStore::load(&path, "default").unwrap();
        assert!(store.is_empty());
        assert!(!path.exists());
        assert!(path.with_file_name("learned.json.corrupt").exists());

        std::fs::write(&path, r#"{"version": 99, "profiles": {}}"#).unwrap();
        assert!(LearnedStore::load(&path, "default").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn remove_and_clear_mark_dirty() {
        let mut store = LearnedStore::in_memory("p");
        assert!(!store.remove("nope"));
        assert!(!store.is_dirty());
        store.upsert(entry("b.com", 0));
        store.upsert(entry("a.com", 0));
        store.save().unwrap();
        assert!(!store.is_dirty(), "in-memory save clears the flag");
        assert_eq!(store.entries().iter().map(|e| e.host.as_str()).collect::<Vec<_>>(), ["a.com", "b.com"]);
        assert!(store.remove("a.com"));
        assert!(store.is_dirty());
        assert_eq!(store.clear(), 1);
        assert_eq!(store.clear(), 0);
    }
}
