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
//!
//! Reading is lenient: unknown keys are ignored, missing counters default to
//! zero, `last_success` / `last_failure` may be `null` or absent, and a single
//! malformed host entry is skipped (with a warning) instead of discarding the
//! whole file. Only a file that is not valid JSON, does not have the shape
//! above, or has another `version` counts as corrupt.
//!
//! Writing is atomic (temporary file in the same directory, flushed to disk,
//! then renamed over the target) and always re-reads the file first, so the
//! namespaces of other profiles — possibly updated by another fastdpi process
//! since this store was loaded — are preserved.

use crate::PolicyError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Version written to and accepted from the state file.
const FORMAT_VERSION: u32 = 1;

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

impl LearnedEntry {
    /// A fresh entry at level 0 with no history.
    pub fn new(host: impl Into<String>, updated: u64) -> Self {
        Self {
            host: host.into(),
            level: 0,
            auto_listed: false,
            successes: 0,
            failures: 0,
            last_success: None,
            last_failure: None,
            updated,
        }
    }
}

/// Learned entries of one profile plus the file they persist to.
#[derive(Debug, Clone)]
pub struct LearnedStore {
    /// Backing file; `None` for in-memory stores.
    path: Option<PathBuf>,
    /// Namespace (profile name) the entries belong to.
    profile: String,
    /// Normalized host → entry (the entry's `host` equals its key).
    entries: HashMap<String, LearnedEntry>,
    /// Raw namespaces of other profiles: as read from disk, or parked here by
    /// [`LearnedStore::switch_profile`].
    others: BTreeMap<String, Value>,
    /// Namespaces in `others` holding changes that are not on disk yet.
    unsaved: BTreeSet<String>,
    /// Something (current namespace or an `unsaved` one) is not on disk.
    dirty: bool,
    /// Bumped on every modification; lets a caller that saved a snapshot
    /// know whether the live store changed meanwhile.
    generation: u64,
}

impl LearnedStore {
    /// Non-persistent store.
    pub fn in_memory(profile: &str) -> Self {
        Self::empty(None, profile)
    }

    fn empty(path: Option<PathBuf>, profile: &str) -> Self {
        Self {
            path,
            profile: profile.to_owned(),
            entries: HashMap::new(),
            others: BTreeMap::new(),
            unsaved: BTreeSet::new(),
            dirty: false,
            generation: 0,
        }
    }

    /// Loads the namespace of `profile` from `path`. A missing file yields an
    /// empty store; a corrupt file is renamed to `learned.json.corrupt` and
    /// an empty store is returned (logged with tracing::warn).
    pub fn load(path: &Path, profile: &str) -> Result<Self, PolicyError> {
        let mut store = Self::empty(Some(path.to_path_buf()), profile);
        match read_file(path) {
            Ok(Some(mut namespaces)) => {
                if let Some(ns) = namespaces.remove(profile) {
                    store.entries = entries_from_value(ns, profile);
                }
                store.others = namespaces;
            }
            Ok(None) => {}
            Err(ReadError::Io(source)) => {
                return Err(PolicyError::State {
                    path: path.to_path_buf(),
                    message: source.to_string(),
                });
            }
            Err(ReadError::Corrupt(message)) => {
                let moved = quarantine(path);
                tracing::warn!(
                    path = %path.display(),
                    error = %message,
                    moved_to = moved.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
                    "learned state is corrupt; starting with an empty store"
                );
            }
        }
        Ok(store)
    }

    /// Switches to another profile namespace (keeps the file).
    ///
    /// Unsaved changes of the namespace being left are kept in memory and
    /// written by the next [`LearnedStore::save`].
    pub fn switch_profile(&mut self, profile: &str) {
        if self.profile == profile {
            return;
        }
        let old_name = std::mem::replace(&mut self.profile, profile.to_owned());
        let old_entries = std::mem::take(&mut self.entries);
        if self.dirty || !old_entries.is_empty() || self.others.contains_key(&old_name) {
            self.others
                .insert(old_name.clone(), entries_to_value(&old_entries));
        }
        if self.dirty {
            self.unsaved.insert(old_name);
        }
        if let Some(ns) = self.others.remove(profile) {
            self.entries = entries_from_value(ns, profile);
        }
        let new_was_unsaved = self.unsaved.remove(profile);
        self.dirty = new_was_unsaved || !self.unsaved.is_empty();
        self.generation = self.generation.wrapping_add(1);
    }

    /// Name of the current namespace.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn get(&self, host: &str) -> Option<&LearnedEntry> {
        let key = normalize_key(host);
        self.entries.get(key.as_ref())
    }

    /// Inserts or updates (marks dirty).
    ///
    /// The host is normalized (lowercase, no trailing dot); entries with an
    /// empty host are ignored.
    pub fn upsert(&mut self, mut entry: LearnedEntry) {
        let key = normalize_key(&entry.host).into_owned();
        if key.is_empty() {
            return;
        }
        entry.host.clone_from(&key);
        self.entries.insert(key, entry);
        self.touch();
    }

    pub fn remove(&mut self, host: &str) -> bool {
        let key = normalize_key(host);
        let removed = self.entries.remove(key.as_ref()).is_some();
        if removed {
            self.touch();
        }
        removed
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        if n > 0 {
            self.entries.clear();
            self.touch();
        }
        n
    }

    /// Entries of the current namespace sorted by host.
    pub fn entries(&self) -> Vec<LearnedEntry> {
        let mut out: Vec<LearnedEntry> = self.entries.values().cloned().collect();
        out.sort_unstable_by(|a, b| a.host.cmp(&b.host));
        out
    }

    /// Number of hosts in the current namespace.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the current namespace has no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of auto-listed hosts in the current namespace.
    pub fn auto_listed_count(&self) -> usize {
        self.entries.values().filter(|e| e.auto_listed).count()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Atomic write (temp + rename), preserving other profiles' namespaces.
    /// No-op for in-memory stores. Clears the dirty flag.
    pub fn save(&mut self) -> Result<(), PolicyError> {
        let Some(path) = self.path.clone() else {
            self.dirty = false;
            self.unsaved.clear();
            return Ok(());
        };
        let state_err = |message: String| PolicyError::State {
            path: path.clone(),
            message,
        };

        // Start from what is on disk now, so namespaces written by another
        // process since we loaded survive; fall back to our own copy when
        // the file is missing or unusable.
        let mut namespaces = match read_file(&path) {
            Ok(Some(disk)) => disk,
            Ok(None) => self.others.clone(),
            Err(ReadError::Io(e)) => return Err(state_err(e.to_string())),
            Err(ReadError::Corrupt(message)) => {
                let moved = quarantine(&path);
                tracing::warn!(
                    path = %path.display(),
                    error = %message,
                    moved_to = moved.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
                    "learned state became corrupt; rewriting it"
                );
                self.others.clone()
            }
        };
        for name in &self.unsaved {
            if let Some(ns) = self.others.get(name) {
                namespaces.insert(name.clone(), ns.clone());
            }
        }
        namespaces.insert(self.profile.clone(), entries_to_value(&self.entries));

        let file = FileOut {
            version: FORMAT_VERSION,
            profiles: &namespaces,
        };
        let mut text = serde_json::to_string_pretty(&file)
            .map_err(|e| state_err(format!("cannot serialize: {e}")))?;
        text.push('\n');
        write_atomic(&path, text.as_bytes()).map_err(|e| state_err(e.to_string()))?;

        namespaces.remove(&self.profile);
        self.others = namespaces;
        self.unsaved.clear();
        self.dirty = false;
        Ok(())
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// After `snapshot` (a clone of `self`) was saved: adopt its post-save
    /// state when `self` was not modified since the clone was taken.
    /// Otherwise `self` stays dirty and the next save writes everything.
    pub(crate) fn mark_saved(&mut self, snapshot: LearnedStore) {
        if snapshot.generation == self.generation && snapshot.profile == self.profile {
            *self = snapshot;
        }
    }

    fn touch(&mut self) {
        self.dirty = true;
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Lowercase, without a trailing dot and surrounding whitespace. Borrows
/// when the host is already in that form (the common case on the hot path).
pub(crate) fn normalize_key(host: &str) -> Cow<'_, str> {
    let trimmed = host.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.chars().any(char::is_uppercase) {
        Cow::Owned(trimmed.to_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// On-disk representation of one entry (the host is the map key).
#[derive(Debug, Serialize, Deserialize)]
struct EntryRepr {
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

impl EntryRepr {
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
}

#[derive(Deserialize)]
struct FileIn {
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, serde_json::Map<String, Value>>,
}

#[derive(Serialize)]
struct FileOut<'a> {
    version: u32,
    profiles: &'a BTreeMap<String, Value>,
}

enum ReadError {
    Io(std::io::Error),
    Corrupt(String),
}

/// Reads the namespaces of a state file. `Ok(None)` when it does not exist.
fn read_file(path: &Path) -> Result<Option<BTreeMap<String, Value>>, ReadError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadError::Io(e)),
    };
    parse_file(&bytes).map(Some).map_err(ReadError::Corrupt)
}

/// Parses the state file format; the error describes why it is corrupt.
fn parse_file(bytes: &[u8]) -> Result<BTreeMap<String, Value>, String> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.iter().all(u8::is_ascii_whitespace) {
        // An empty file holds no knowledge; nothing worth quarantining.
        return Ok(BTreeMap::new());
    }
    let file: FileIn = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if file.version != FORMAT_VERSION {
        return Err(format!(
            "unsupported version {} (expected {FORMAT_VERSION})",
            file.version
        ));
    }
    Ok(file
        .profiles
        .into_iter()
        .map(|(name, ns)| (name, Value::Object(ns)))
        .collect())
}

/// Decodes one namespace, skipping (and logging) malformed entries.
fn entries_from_value(ns: Value, profile: &str) -> HashMap<String, LearnedEntry> {
    let Value::Object(map) = ns else {
        tracing::warn!(profile, "learned namespace is not an object; ignored");
        return HashMap::new();
    };
    let mut out = HashMap::with_capacity(map.len());
    for (host, raw) in map {
        let key = normalize_key(&host).into_owned();
        if key.is_empty() {
            continue;
        }
        match serde_json::from_value::<EntryRepr>(raw) {
            Ok(repr) => {
                out.insert(key.clone(), repr.into_entry(key));
            }
            Err(e) => {
                tracing::warn!(profile, host = %host, error = %e, "skipping malformed learned entry");
            }
        }
    }
    out
}

/// Encodes one namespace with hosts in sorted order (deterministic output).
fn entries_to_value(entries: &HashMap<String, LearnedEntry>) -> Value {
    let sorted: BTreeMap<&str, &LearnedEntry> =
        entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let map: serde_json::Map<String, Value> = sorted
        .into_iter()
        .map(|(host, e)| {
            let value = serde_json::to_value(EntryRepr::from_entry(e)).unwrap_or(Value::Null);
            (host.to_owned(), value)
        })
        .collect();
    Value::Object(map)
}

/// `<path>.corrupt` (e.g. `learned.json.corrupt`).
fn corrupt_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".corrupt");
    path.with_file_name(name)
}

/// Moves a corrupt state file aside. Returns the new path on success.
fn quarantine(path: &Path) -> Option<PathBuf> {
    let target = corrupt_path(path);
    match std::fs::rename(path, &target) {
        Ok(()) => Some(target),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot move corrupt learned state aside");
            None
        }
    }
}

/// Distinguishes temporary files of concurrent saves within one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes `data` to a temporary sibling of `path`, syncs it and renames it
/// over `path`. Creates the parent directory when needed.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp_name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    tmp_name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = path.with_file_name(tmp_name);
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// `rename`, retried briefly on Windows sharing violations (an antivirus or
/// an editor holding the target open without delete sharing).
fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 0;
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied && attempt + 1 < ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 * u64::from(attempt)));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TempDir;

    fn entry(host: &str, level: usize) -> LearnedEntry {
        LearnedEntry {
            level,
            successes: 3,
            last_success: Some(1_764_300_000),
            ..LearnedEntry::new(host, 1_764_300_000)
        }
    }

    #[test]
    fn in_memory_basics() {
        let mut s = LearnedStore::in_memory("p");
        assert!(s.path().is_none());
        assert!(!s.is_dirty());
        s.upsert(entry("B.example.", 1));
        s.upsert(entry("a.example", 0));
        assert!(s.is_dirty());
        assert_eq!(s.len(), 2);
        assert_eq!(s.get("b.example").map(|e| e.level), Some(1));
        assert_eq!(
            s.get("B.EXAMPLE.").map(|e| e.host.as_str()),
            Some("b.example")
        );
        let hosts: Vec<String> = s.entries().into_iter().map(|e| e.host).collect();
        assert_eq!(hosts, ["a.example", "b.example"]);
        s.save().unwrap();
        assert!(!s.is_dirty(), "in-memory save clears the dirty flag");
        assert!(s.remove("A.example"));
        assert!(!s.remove("a.example"));
        assert!(s.is_dirty());
        assert_eq!(s.clear(), 1);
        assert_eq!(s.clear(), 0);
        assert!(s.is_empty());
    }

    #[test]
    fn empty_hosts_are_ignored() {
        let mut s = LearnedStore::in_memory("p");
        s.upsert(entry(" . ", 0));
        s.upsert(entry("", 0));
        assert!(s.is_empty());
        assert!(!s.is_dirty());
    }

    #[test]
    fn missing_file_is_empty_and_not_created() {
        let dir = TempDir::new("learned-missing");
        let path = dir.path().join("state").join("learned.json");
        let s = LearnedStore::load(&path, "default").unwrap();
        assert!(s.is_empty());
        assert_eq!(s.path(), Some(path.as_path()));
        assert!(!path.exists());
    }

    #[test]
    fn round_trip_preserves_other_namespaces() {
        let dir = TempDir::new("learned-roundtrip");
        let path = dir.path().join("state").join("learned.json");

        let mut turkey = LearnedStore::load(&path, "turkey").unwrap();
        turkey.upsert(entry("discord.com", 2));
        turkey.save().unwrap();
        assert!(!turkey.is_dirty());

        let mut default = LearnedStore::load(&path, "default").unwrap();
        assert!(default.is_empty(), "namespaces are separate");
        default.upsert(LearnedEntry {
            auto_listed: true,
            failures: 1,
            last_failure: Some(1_764_200_000),
            ..entry("youtube.com", 0)
        });
        default.save().unwrap();

        // turkey saves again after default wrote: default's data survives
        turkey.upsert(entry("roblox.com", 1));
        turkey.save().unwrap();

        let t = LearnedStore::load(&path, "turkey").unwrap();
        assert_eq!(
            t.entries(),
            vec![entry("discord.com", 2), entry("roblox.com", 1)]
        );
        let d = LearnedStore::load(&path, "default").unwrap();
        let yt = d.get("youtube.com").unwrap();
        assert!(yt.auto_listed);
        assert_eq!(yt.failures, 1);
        assert_eq!(yt.last_failure, Some(1_764_200_000));

        // the documented format
        let text = std::fs::read_to_string(&path).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["profiles"]["turkey"]["discord.com"]["level"], 2);
        assert_eq!(v["profiles"]["turkey"]["discord.com"]["auto_listed"], false);
        assert_eq!(
            v["profiles"]["turkey"]["discord.com"]["last_failure"],
            Value::Null
        );
        assert_eq!(v["profiles"]["default"]["youtube.com"]["auto_listed"], true);
        // no stray temporary files
        let names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["learned.json"]);
    }

    #[test]
    fn switch_profile_keeps_unsaved_changes() {
        let dir = TempDir::new("learned-switch");
        let path = dir.path().join("learned.json");
        let mut s = LearnedStore::load(&path, "a").unwrap();
        s.upsert(entry("a.example", 1));
        s.switch_profile("b");
        assert_eq!(s.profile(), "b");
        assert!(s.is_empty());
        assert!(s.is_dirty(), "a's change is still unsaved");
        s.upsert(entry("b.example", 2));
        s.save().unwrap();
        assert!(!s.is_dirty());

        let a = LearnedStore::load(&path, "a").unwrap();
        assert_eq!(a.entries(), vec![entry("a.example", 1)]);
        let b = LearnedStore::load(&path, "b").unwrap();
        assert_eq!(b.entries(), vec![entry("b.example", 2)]);

        // switching back restores the namespace from memory
        s.switch_profile("a");
        assert_eq!(s.entries(), vec![entry("a.example", 1)]);
        assert!(!s.is_dirty());
        s.switch_profile("a");
        assert_eq!(s.profile(), "a");
    }

    #[test]
    fn corrupt_file_is_moved_aside() {
        let dir = TempDir::new("learned-corrupt");
        let path = dir.path().join("learned.json");
        std::fs::write(&path, b"{ this is not json").unwrap();
        let mut s = LearnedStore::load(&path, "default").unwrap();
        assert!(s.is_empty());
        assert!(!path.exists());
        let corrupt = dir.path().join("learned.json.corrupt");
        assert_eq!(std::fs::read(&corrupt).unwrap(), b"{ this is not json");

        // the store is still usable and writes a fresh file
        s.upsert(entry("x.example", 0));
        s.save().unwrap();
        let again = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(again.len(), 1);
    }

    #[test]
    fn wrong_shape_or_version_is_corrupt() {
        for text in [
            r#"[1, 2, 3]"#,
            r#"{"profiles": {}}"#,
            r#"{"version": 2, "profiles": {}}"#,
            r#"{"version": 1, "profiles": {"p": 5}}"#,
        ] {
            let dir = TempDir::new("learned-shape");
            let path = dir.path().join("learned.json");
            std::fs::write(&path, text).unwrap();
            let s = LearnedStore::load(&path, "p").unwrap();
            assert!(s.is_empty(), "{text}");
            assert!(dir.path().join("learned.json.corrupt").exists(), "{text}");
        }
    }

    #[test]
    fn lenient_entries() {
        let dir = TempDir::new("learned-lenient");
        let path = dir.path().join("learned.json");
        let text = "\u{FEFF}{\"version\":1,\"extra\":true,\"profiles\":{\"p\":{\
            \"Good.Example\":{\"level\":3},\
            \"bad.example\":{\"level\":\"high\"},\
            \"full.example\":{\"level\":1,\"auto_listed\":true,\"successes\":2,\"failures\":1,\
              \"last_success\":null,\"last_failure\":5,\"updated\":6,\"future\":1}}}}";
        std::fs::write(&path, text).unwrap();
        let s = LearnedStore::load(&path, "p").unwrap();
        assert!(path.exists(), "a bad entry does not make the file corrupt");
        assert_eq!(s.len(), 2);
        let good = s.get("good.example").unwrap();
        assert_eq!(
            (good.level, good.successes, good.last_success),
            (3, 0, None)
        );
        let full = s.get("full.example").unwrap();
        assert!(full.auto_listed);
        assert_eq!(full.last_failure, Some(5));
        assert_eq!(full.updated, 6);
    }

    #[test]
    fn empty_file_is_not_corrupt() {
        let dir = TempDir::new("learned-empty");
        let path = dir.path().join("learned.json");
        std::fs::write(&path, b"  \n").unwrap();
        let s = LearnedStore::load(&path, "p").unwrap();
        assert!(s.is_empty());
        assert!(path.exists());
    }

    #[test]
    fn unreadable_path_is_an_error() {
        let dir = TempDir::new("learned-dir");
        // a directory where the file should be
        let path = dir.path().join("learned.json");
        std::fs::create_dir_all(&path).unwrap();
        let err = LearnedStore::load(&path, "p").unwrap_err();
        assert!(matches!(err, PolicyError::State { .. }), "{err}");
    }

    #[test]
    fn mark_saved_only_when_unchanged() {
        let mut live = LearnedStore::in_memory("p");
        live.upsert(entry("a.example", 0));
        let mut snap = live.clone();
        snap.save().unwrap();
        live.mark_saved(snap);
        assert!(!live.is_dirty());

        live.upsert(entry("b.example", 0));
        let mut snap = live.clone();
        snap.save().unwrap();
        live.upsert(entry("c.example", 0)); // modified while saving
        live.mark_saved(snap);
        assert!(live.is_dirty());
        assert_eq!(live.len(), 3);
    }

    #[test]
    fn normalize_key_borrows_when_possible() {
        assert!(matches!(
            normalize_key("discord.com"),
            Cow::Borrowed("discord.com")
        ));
        assert!(matches!(
            normalize_key("discord.com."),
            Cow::Borrowed("discord.com")
        ));
        assert_eq!(normalize_key(" Discord.COM. "), "discord.com");
    }
}
