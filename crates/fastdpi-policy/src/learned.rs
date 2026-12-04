//! Persistent knowledge of the auto mode.
//!
//! File format (`state/learned.json`), namespaced by profile because levels
//! index into a profile's own chain:
//!
//! ```json
//! { "version": 1,
//!   "profiles": {
//!     "turkey": {
//!       "blocked.example": { "level": 1, "auto_listed": false, "successes": 12,
//!                            "failures": 0, "last_success": 1764300000,
//!                            "last_failure": 1764200000, "updated": 1764300000,
//!                            "strategy": { "chain": "tls",
//!                                          "text": "fake(ttl=auto) disorder(2)" },
//!                            "since": 1764250000, "streak": 4, "proven": 2,
//!                            "was_listed": false, "backoff": 1, "restarts": 1 }
//!     } } }
//! ```
//!
//! `strategy` is what the level stood for when it was set: the chain it
//! indexes and the strategy there, as fastdpi writes it. When a profile's
//! chain is reordered or edited the level follows its strategy to its new
//! place, or starts again at 0 when the strategy is gone (see
//! [`crate::Policy::swap_profile`]). `since`, `streak`, `proven`,
//! `was_listed`, `backoff` and `restarts` are the [`DecayState`] (see
//! [`crate::decay`]). All of them are optional: files written before they
//! existed load with defaults (an entry without `strategy` keeps its bare
//! level), and older readers ignore them.
//!
//! The engine rewrites the file every 30 seconds with administrator rights,
//! so it is never written by path: the folder is opened without following
//! links when the store is loaded (or first saved) and every save goes
//! through [`DataRoot::write`], which refuses a link that appears there
//! later and never follows one in place of the file.

use crate::decay::{self, DecayEvent, DecayRules, DecayState};
use crate::{PolicyError, RuleKind};
use fastdpi_sys::datadir::DataRoot;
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
    /// The strategy `level` selected when it was set. None for entries
    /// written before fastdpi kept it, until a connection at their level
    /// succeeds or the level changes.
    #[serde(default)]
    pub strategy: Option<LearnedStrategy>,
}

/// What a learned level stands for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LearnedStrategy {
    /// The chain the level indexes: the rule's (or the profile's) `tls` or
    /// `http` one.
    pub chain: RuleKind,
    /// The strategy at that level, as fastdpi writes it.
    pub text: String,
}

impl LearnedStrategy {
    pub fn new(chain: RuleKind, strategy: &fastdpi_desync::Strategy) -> Self {
        Self { chain, text: strategy.to_string() }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    strategy: Option<LearnedStrategy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<u64>,
    #[serde(default, skip_serializing_if = "is_default")]
    streak: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proven: Option<usize>,
    #[serde(default, skip_serializing_if = "is_default")]
    was_listed: bool,
    #[serde(default, skip_serializing_if = "is_default")]
    backoff: u8,
    #[serde(default, skip_serializing_if = "is_default")]
    restarts: u8,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl StoredEntry {
    fn into_record(self, host: String) -> Record {
        Record {
            entry: LearnedEntry {
                host,
                level: self.level,
                auto_listed: self.auto_listed,
                successes: self.successes,
                failures: self.failures,
                last_success: self.last_success,
                last_failure: self.last_failure,
                updated: self.updated,
                strategy: self.strategy,
            },
            decay: DecayState {
                since: self.since,
                streak: self.streak,
                proven: self.proven,
                was_listed: self.was_listed,
                backoff: self.backoff.min(decay::MAX_BACKOFF),
                restarts: self.restarts.min(decay::MAX_BACKOFF),
            },
        }
    }

    fn from_record(r: &Record) -> Self {
        let (e, d) = (&r.entry, &r.decay);
        Self {
            level: e.level,
            auto_listed: e.auto_listed,
            successes: e.successes,
            failures: e.failures,
            last_success: e.last_success,
            last_failure: e.last_failure,
            updated: e.updated,
            strategy: e.strategy.clone(),
            since: d.since,
            streak: d.streak,
            proven: d.proven,
            was_listed: d.was_listed,
            backoff: d.backoff,
            restarts: d.restarts,
        }
    }
}

/// An entry with its decay bookkeeping.
#[derive(Debug, Clone)]
struct Record {
    entry: LearnedEntry,
    decay: DecayState,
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
    entries: HashMap<String, Record>,
    /// Namespaces of the other profiles, written back untouched on save.
    others: BTreeMap<String, Namespace>,
    dirty: bool,
    path: Option<PathBuf>,
    /// The file's folder, checked and opened without following links when
    /// the store was loaded, or at the first save when it did not exist
    /// yet: saves go there, wherever a link appears on the way later.
    folder: Option<DataRoot>,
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
            folder: None,
        }
    }

    /// Loads the namespace of `profile` from `path`. A missing file yields an
    /// empty store; a corrupt file is renamed to `learned.json.corrupt` and
    /// an empty store is returned (logged with tracing::warn).
    pub fn load(path: &Path, profile: &str) -> Result<Self, PolicyError> {
        // A folder that cannot be opened safely (a link) is reported by the
        // first save, which tries again.
        let folder = path.parent().and_then(|dir| DataRoot::open(dir, &[], false).ok());
        let mut store = Self { path: Some(path.to_path_buf()), folder, ..Self::in_memory(profile) };
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(state_error(path, e)),
        };
        let file = match serde_json::from_str::<LearnedFile>(&text) {
            Ok(file) if file.version == FILE_VERSION => file,
            Ok(file) => {
                set_aside(store.folder()?, path, &format!("unsupported version {}", file.version))?;
                return Ok(store);
            }
            Err(e) => {
                set_aside(store.folder()?, path, &e.to_string())?;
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
        self.entries.get(host).map(|r| &r.entry)
    }

    /// Decay bookkeeping of a host.
    pub fn decay(&self, host: &str) -> Option<&DecayState> {
        self.entries.get(host).map(|r| &r.decay)
    }

    /// Inserts or updates (marks dirty). An existing host keeps its decay
    /// state; a new one starts with the default.
    pub fn upsert(&mut self, entry: LearnedEntry) {
        match self.entries.get_mut(&entry.host) {
            Some(record) => record.entry = entry,
            None => {
                self.entries.insert(entry.host.clone(), Record { entry, decay: DecayState::default() });
            }
        }
        self.dirty = true;
    }

    /// Inserts or updates an entry together with its decay state.
    pub fn upsert_with(&mut self, entry: LearnedEntry, decay: DecayState) {
        self.entries.insert(entry.host.clone(), Record { entry, decay });
        self.dirty = true;
    }

    /// Applies the decay rules at `now` (Unix seconds): lowers levels,
    /// unlists and forgets entries. Returns what changed.
    pub fn maintain(&mut self, now: u64, rules: &DecayRules) -> Vec<DecayEvent> {
        let mut events = Vec::new();
        let before = self.entries.len();
        self.entries.retain(|_, r| decay::maintain(&mut r.entry, &mut r.decay, now, rules, &mut events));
        if !events.is_empty() || self.entries.len() != before {
            self.dirty = true;
        }
        events.sort_by(|a, b| a.host().cmp(b.host()));
        events
    }

    /// Lets `change` edit every entry with its decay state; it returns
    /// whether it changed anything (which marks the store dirty).
    pub fn update_each(&mut self, mut change: impl FnMut(&mut LearnedEntry, &mut DecayState) -> bool) {
        for record in self.entries.values_mut() {
            self.dirty |= change(&mut record.entry, &mut record.decay);
        }
    }

    pub fn remove(&mut self, host: &str) -> bool {
        let removed = self.entries.remove(host).is_some();
        self.dirty |= removed;
        removed
    }

    /// Removes what forgetting `target` means (see [`crate::rules::forgets`]):
    /// a host's plain entry and its entries under every rule, or the one
    /// entry of a `host#rule` key. `target` must be normalized
    /// ([`crate::rules::normalize_key`]). Returns the entries removed.
    pub fn forget(&mut self, target: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|key, _| !crate::rules::forgets(target, key));
        let removed = before - self.entries.len();
        self.dirty |= removed > 0;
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
        let mut entries: Vec<LearnedEntry> = self.entries.values().map(|r| r.entry.clone()).collect();
        entries.sort_by(|a, b| a.host.cmp(&b.host));
        entries
    }

    /// Entries with their decay state, sorted by host.
    pub fn detailed(&self) -> Vec<(LearnedEntry, DecayState)> {
        let mut entries: Vec<_> = self.entries.values().map(|r| (r.entry.clone(), r.decay)).collect();
        entries.sort_by(|a, b| a.0.host.cmp(&b.0.host));
        entries
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Atomic write (a new file with a random name renamed over the old
    /// one, through [`DataRoot::write`]: links are never followed),
    /// preserving other profiles' namespaces. No-op for in-memory stores.
    /// Clears the dirty flag.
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
        self.folder()?.write(&path, json.as_bytes()).map_err(|e| state_error(&path, e))?;
        self.dirty = false;
        Ok(())
    }

    /// The file's folder for writing (see `folder`), created and opened at
    /// the first save when it did not exist when the store was loaded.
    fn folder(&mut self) -> Result<&DataRoot, PolicyError> {
        if self.folder.is_none() {
            let path = self.path.clone().unwrap_or_default();
            let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
            if !dir.exists() {
                std::fs::create_dir_all(dir).map_err(|e| state_error(dir, e))?;
            }
            self.folder = Some(DataRoot::open(dir, &[], false).map_err(|e| state_error(dir, e))?);
        }
        Ok(self.folder.as_ref().expect("opened above"))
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
        self.entries.iter().map(|(host, r)| (host.clone(), StoredEntry::from_record(r))).collect()
    }

    /// Moves the current profile's namespace out of `others` into `entries`.
    fn take_namespace(&mut self) {
        let namespace = self.others.remove(&self.profile).unwrap_or_default();
        self.entries = namespace.into_iter().map(|(host, e)| (host.clone(), e.into_record(host))).collect();
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn state_error(path: &Path, e: std::io::Error) -> PolicyError {
    PolicyError::State { path: path.to_path_buf(), message: e.to_string() }
}

/// Renames an unreadable state file so the next save does not destroy what
/// may still be recoverable by hand: through `folder`, so a link there is
/// renamed itself, never followed.
fn set_aside(folder: &DataRoot, path: &Path, reason: &str) -> Result<(), PolicyError> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    let aside = path.with_file_name(name);
    tracing::warn!(path = %path.display(), aside = %aside.display(), "learned state is unreadable ({reason}); starting fresh");
    folder.rename(path, &aside).map_err(|e| state_error(path, e))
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
            strategy: None,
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

    /// A directory junction `link` → `target` (no elevation needed).
    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn saves_leave_no_temporary_files() {
        let path = temp_file("temp");
        let mut store = LearnedStore::load(&path, "default").unwrap();
        for n in 0..3 {
            store.upsert(entry("a.com", n));
            store.save().unwrap();
        }
        assert_eq!(names_in(path.parent().unwrap()), ["learned.json"]);
        assert_eq!(LearnedStore::load(&path, "default").unwrap().get("a.com").unwrap().level, 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn periodic_saves_never_follow_a_link_that_appears_later() {
        let path = temp_file("swap");
        let state = path.parent().unwrap().to_path_buf();
        let home = state.parent().unwrap().to_path_buf();
        let elsewhere = home.join("elsewhere");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let mut store = LearnedStore::load(&path, "default").unwrap();
        store.upsert(entry("a.com", 1));
        store.save().unwrap();

        // Between two saves of the engine, the state folder is moved away
        // and a junction put in its place.
        std::fs::rename(&state, home.join("moved")).unwrap();
        junction(&state, &elsewhere);
        store.upsert(entry("b.com", 1));
        let err = store.save().unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert!(names_in(&elsewhere).is_empty(), "nothing was written through the junction");
        std::fs::remove_dir(&state).unwrap();

        // A link where the file should be is not written through either:
        // it is replaced itself, or the save fails.
        std::fs::rename(home.join("moved"), &state).unwrap();
        std::fs::remove_file(&path).unwrap();
        junction(&path, &elsewhere);
        if store.save().is_err() {
            std::fs::remove_dir(&path).unwrap();
        }
        assert!(names_in(&elsewhere).is_empty());
        store.save().unwrap();
        assert_eq!(LearnedStore::load(&path, "default").unwrap().len(), 2);

        // A second name of a file elsewhere is replaced, not written into.
        let outside = home.join("outside.json");
        std::fs::write(&outside, "keep me").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&outside, &path).unwrap();
        store.save().unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep me");
        let _ = std::fs::remove_dir_all(&home);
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
    fn files_without_decay_state_still_load() {
        let path = temp_file("v1");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Written by a build that predates decay.
        std::fs::write(
            &path,
            r#"{ "version": 1, "profiles": { "default": {
                "discord.com": { "level": 2, "auto_listed": false, "successes": 3, "failures": 1,
                                 "last_success": 1700000000, "updated": 1700000000 },
                "blocked.test": { "level": 0, "auto_listed": true, "updated": 1700000000 }
            } } }"#,
        )
        .unwrap();
        let store = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("discord.com").unwrap().level, 2);
        assert_eq!(store.decay("discord.com"), Some(&DecayState::default()));
        assert!(store.get("blocked.test").unwrap().auto_listed);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn decay_state_round_trips_and_survives_upsert() {
        let path = temp_file("decay");
        let mut store = LearnedStore::load(&path, "default").unwrap();
        let state =
            DecayState { since: Some(20), streak: 4, proven: Some(3), was_listed: true, backoff: 2, restarts: 1 };
        store.upsert_with(entry("a.com", 2), state);
        store.upsert(entry("b.com", 1));
        // A plain upsert (as the CLI does) keeps what decay knows.
        store.upsert(LearnedEntry { successes: 9, ..entry("a.com", 2) });
        assert_eq!(store.decay("a.com"), Some(&state));
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"proven\": 3") && text.contains("\"restarts\": 1"), "{text}");

        let store = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(store.decay("a.com"), Some(&state));
        assert_eq!(store.get("a.com").unwrap().successes, 9);
        assert_eq!(store.decay("b.com"), Some(&DecayState::default()));
        assert_eq!(store.detailed().iter().map(|(e, _)| e.host.as_str()).collect::<Vec<_>>(), ["a.com", "b.com"]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn strategies_round_trip() {
        let path = temp_file("strategy");
        let mut store = LearnedStore::load(&path, "default").unwrap();
        let strategy = LearnedStrategy { chain: RuleKind::Http, text: "hostcase split(2)".into() };
        store.upsert(LearnedEntry { strategy: Some(strategy.clone()), ..entry("a.com", 1) });
        store.upsert(entry("b.com", 1));
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"chain\": \"http\"") && text.contains("\"text\": \"hostcase split(2)\""), "{text}");
        assert_eq!(text.matches("\"strategy\"").count(), 1, "none written for b.com: {text}");
        let store = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(store.get("a.com").unwrap().strategy, Some(strategy));
        assert_eq!(store.get("b.com").unwrap().strategy, None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn update_each_marks_dirty_only_on_change() {
        let mut store = LearnedStore::in_memory("p");
        store.upsert(entry("a.com", 1));
        store.upsert(entry("b.com", 2));
        store.save().unwrap();
        store.update_each(|_, _| false);
        assert!(!store.is_dirty());
        store.update_each(|e, _| {
            e.level += 1;
            e.host == "a.com"
        });
        assert!(store.is_dirty());
        assert_eq!(store.entries().iter().map(|e| e.level).collect::<Vec<_>>(), [2, 3]);
    }

    #[test]
    fn maintenance_marks_dirty_only_on_change() {
        let rules = DecayRules { decay_after: 100, decay_successes: 1, hostlist_expire: 0, forget_after: 1000 };
        let mut store = LearnedStore::in_memory("p");
        store.upsert_with(entry("a.com", 1), DecayState { streak: 1, ..DecayState::changed_at(10) });
        store.save().unwrap();
        assert!(store.maintain(50, &rules).is_empty());
        assert!(!store.is_dirty());
        let events = store.maintain(110, &rules);
        assert_eq!(events, [DecayEvent::Deescalated { host: "a.com".into(), from: 1, to: 0 }]);
        assert!(store.is_dirty());
        assert_eq!(store.get("a.com").unwrap().level, 0);
        // Unseen since 10: forgotten.
        let events = store.maintain(2000, &rules);
        assert_eq!(events, [DecayEvent::Forgotten { host: "a.com".into(), stale: true }]);
        assert!(store.is_empty());
    }

    #[test]
    fn forget_takes_a_host_under_every_rule_or_one_key() {
        let mut store = LearnedStore::in_memory("p");
        for key in ["a.com", "a.com#discord", "a.com#rules[1]", "b.a.com", "b.com#discord"] {
            store.upsert(entry(key, 1));
        }
        store.save().unwrap();
        assert_eq!(store.forget("a.com#discord"), 1);
        assert!(store.is_dirty());
        assert_eq!(store.forget("a.com#discord"), 0);
        // The plain name, and the entries under the rules left; never a
        // subdomain.
        assert_eq!(store.forget("a.com"), 2);
        let keys: Vec<String> = store.entries().into_iter().map(|e| e.host).collect();
        assert_eq!(keys, ["b.a.com", "b.com#discord"]);
        assert_eq!(store.forget("c.com"), 0);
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
