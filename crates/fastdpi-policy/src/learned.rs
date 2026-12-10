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
//!                            "proven_strategy": "fake(fooling=md5sig) split(1)",
//!                            "was_listed": false, "backoff": 1, "restarts": 1 }
//!     } } }
//! ```
//!
//! `strategy` is what the level stood for when it was set: the chain it
//! indexes and the strategy there, as fastdpi writes it. When a profile's
//! chain is reordered or edited the level follows its strategy to its new
//! place, or starts again at 0 when the strategy is gone (see
//! [`crate::Policy::swap_profile`]); the proven level follows its own
//! strategy, `proven_strategy`, likewise. `since`, `streak`, `proven`,
//! `proven_strategy`, `was_listed`, `backoff` and `restarts` are the
//! [`DecayState`] (see
//! [`crate::decay`]). All of them are optional: files written before they
//! existed load with defaults (an entry without `strategy` keeps its bare
//! level), and older readers ignore them.
//!
//! Keys are learning keys ([`crate::rules`]): TLS levels under the host
//! (or `host#rule`), plain-HTTP levels under `http:host`. Files written
//! when both protocols shared one level load with it as the TLS level,
//! except an entry whose `strategy` names the `http` chain: HTTP set that
//! level last, so it moves to its `http:` key (and is written back so).
//!
//! Each profile keeps at most [`MAX_ENTRIES`] entries, and at most
//! [`MAX_PER_SITE`] of one site (registrable domain, counting every
//! protocol and rule): beyond that the least valuable are dropped, entries
//! that never had a success before any that had one (see [`worth`]); a new
//! host of a full site drops one of that site's own entries, never another
//! site's.
//!
//! The file is read as UTF-8, with or without a byte order mark, or as
//! UTF-16 with one (what Notepad and PowerShell may save after a hand
//! edit). A file that is none of these, does not parse, has another
//! version, or is larger than [`MAX_FILE_BYTES`] (read no further) is
//! renamed to `learned.json.bad-<UTC time>` and learning starts fresh,
//! logged as a warning: a damaged file never stops the engine from
//! starting, and the next save does not destroy what may still be
//! recoverable by hand.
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

/// Entries kept per profile, at most: wildcard subdomains (`a1.cdn.x`,
/// `a2.cdn.x`...) would otherwise grow the file, which is rewritten whole
/// every 30 seconds, without bound. Beyond it the least valuable go first
/// (see [`worth`]), when an entry is added and when a file is loaded.
pub const MAX_ENTRIES: usize = 4096;

/// Entries kept per site (registrable domain, see [`site_of`]), at most.
pub const MAX_PER_SITE: usize = 64;

/// The largest state file loaded, in bytes: four profiles of
/// [`MAX_ENTRIES`] entries, as fastdpi writes them (1 to 4 MB each), and
/// more. A larger file is set aside unread; saves drop the levels of the
/// profiles used longest ago rather than write one.
pub const MAX_FILE_BYTES: usize = 16 << 20;

/// How much an entry is worth keeping, least first.
///
/// Entries that never had a success go before every entry that had one,
/// those with the fewest failures first: a page that makes the browser
/// hit thousands of failing subdomains fills the store with such entries,
/// auto-listed, escalated and newer than anything else, and they must not
/// push out the levels the user's sites were learned at. Within each
/// group, level-0 entries that are not auto-listed (they hold little more
/// than counters) go before the rest, then those seen longest ago.
type Worth = (bool, u32, bool, u64);

fn worth(level: usize, auto_listed: bool, successes: u32, failures: u32, seen: [Option<u64>; 3]) -> Worth {
    let worked = successes > 0 || seen[1].is_some();
    let failures = if worked { 0 } else { failures };
    (worked, failures, level > 0 || auto_listed, seen.into_iter().flatten().max().unwrap_or(0))
}

fn entry_worth(e: &LearnedEntry) -> Worth {
    worth(e.level, e.auto_listed, e.successes, e.failures, [Some(e.updated), e.last_success, e.last_failure])
}

/// The site the entry under `key` belongs to: the registrable domain of
/// its host (`example.co.uk` for `http:www.example.co.uk#rule`), or the
/// host itself when it has none (a public suffix, an address). Always a
/// suffix of the host without its trailing dot.
pub fn site_of(key: &str) -> &str {
    let host = crate::rules::host_of(key);
    let host = host.strip_suffix('.').unwrap_or(host);
    crate::psl::registrable_domain(host).unwrap_or(host)
}

/// Whether the entry under `key` belongs to `site`. The suffix test spares
/// the Public Suffix List lookup for nearly every other entry.
fn in_site(key: &str, site: &str) -> bool {
    let host = crate::rules::host_of(key);
    host.strip_suffix('.').unwrap_or(host).ends_with(site) && site_of(key) == site
}

fn stored_worth(e: &StoredEntry) -> Worth {
    worth(e.level, e.auto_listed, e.successes, e.failures, [Some(e.updated), e.last_success, e.last_failure])
}

/// Trims a namespace read from a file to [`MAX_PER_SITE`] entries per site,
/// then to [`MAX_ENTRIES`], least valuable first. True when it was over.
fn trim(namespace: &mut Namespace) -> bool {
    let mut sites: HashMap<&str, Vec<(Worth, &String)>> = HashMap::new();
    for (key, e) in namespace.iter() {
        sites.entry(site_of(key)).or_default().push((stored_worth(e), key));
    }
    let mut over: Vec<String> = Vec::new();
    for ranked in sites.values_mut().filter(|ranked| ranked.len() > MAX_PER_SITE) {
        ranked.sort_unstable();
        let excess = ranked.len() - MAX_PER_SITE;
        over.extend(ranked[..excess].iter().map(|(_, key)| (*key).clone()));
    }
    drop(sites);
    for key in &over {
        namespace.remove(key);
    }
    let excess = namespace.len().saturating_sub(MAX_ENTRIES);
    if excess > 0 {
        let mut ranked: Vec<(Worth, String)> =
            namespace.iter().map(|(key, e)| (stored_worth(e), key.clone())).collect();
        ranked.sort_unstable();
        for (_, key) in ranked.into_iter().take(excess) {
            namespace.remove(&key);
        }
    }
    !over.is_empty() || excess > 0
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proven_strategy: Option<String>,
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
                proven_strategy: self.proven_strategy,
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
            proven_strategy: d.proven_strategy.clone(),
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
    /// Why the file could not be used, while it could not be moved aside
    /// either: every save tries again first, so it is never overwritten.
    unusable: Option<String>,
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
            unusable: None,
        }
    }

    /// Loads the namespace of `profile` from `path`. A missing file yields an
    /// empty store. So does a file that cannot be used (not UTF-8 or UTF-16
    /// text, not valid JSON, another version, over [`MAX_FILE_BYTES`]): it
    /// is renamed to `learned.json.bad-<UTC time>` (see the module docs),
    /// logged with tracing::warn. Only a file that cannot be read at all (access
    /// denied) is an error.
    pub fn load(path: &Path, profile: &str) -> Result<Self, PolicyError> {
        // A folder that cannot be opened safely (a link) is reported by the
        // first save, which tries again.
        let folder = path.parent().and_then(|dir| DataRoot::open(dir, &[], false).ok());
        let mut store = Self { path: Some(path.to_path_buf()), folder, ..Self::in_memory(profile) };
        let bytes = match read_at_most(path, MAX_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(state_error(path, e)),
        };
        let parsed = if bytes.len() > MAX_FILE_BYTES {
            Err(format!("larger than {} MiB", MAX_FILE_BYTES >> 20))
        } else {
            parse(&bytes)
        };
        match parsed {
            Ok(mut file) => {
                for namespace in file.profiles.values_mut() {
                    store.dirty |= trim(namespace);
                }
                store.others = file.profiles;
                store.take_namespace();
            }
            Err(reason) => {
                if let Err(e) = store.set_aside(&reason) {
                    tracing::warn!(
                        path = %path.display(),
                        "learned state is unusable ({reason}) and could not be moved aside ({e}); starting \
                         fresh, and nothing learned is saved until it can be"
                    );
                    store.unusable = Some(reason);
                }
            }
        }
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
    /// state; a new one starts with the default. A new host beyond
    /// [`MAX_ENTRIES`] evicts the least valuable other entry.
    pub fn upsert(&mut self, entry: LearnedEntry) {
        match self.entries.get_mut(&entry.host) {
            Some(record) => record.entry = entry,
            None => self.insert(Record { entry, decay: DecayState::default() }),
        }
        self.dirty = true;
    }

    /// Inserts or updates an entry together with its decay state, as
    /// [`LearnedStore::upsert`] does.
    pub fn upsert_with(&mut self, entry: LearnedEntry, decay: DecayState) {
        match self.entries.get_mut(&entry.host) {
            Some(record) => *record = Record { entry, decay },
            None => self.insert(Record { entry, decay }),
        }
        self.dirty = true;
    }

    /// Adds a new entry, evicting the least valuable others (see [`worth`])
    /// of its site while the site is over [`MAX_PER_SITE`], then of any
    /// site while the store is over [`MAX_ENTRIES`]. Never the new one.
    fn insert(&mut self, record: Record) {
        let key = record.entry.host.clone();
        self.entries.insert(key.clone(), record);
        let site = site_of(&key);
        let mut same_site: Vec<(Worth, &String)> = self
            .entries
            .iter()
            .filter(|(other, _)| **other != key && in_site(other, site))
            .map(|(other, r)| (entry_worth(&r.entry), other))
            .collect();
        let excess = (same_site.len() + 1).saturating_sub(MAX_PER_SITE);
        if excess > 0 {
            same_site.sort_unstable();
            let victims: Vec<String> = same_site[..excess].iter().map(|(_, other)| (*other).clone()).collect();
            for victim in victims {
                tracing::debug!(host = %victim, site, "learned state is full for this site: least valuable dropped");
                self.entries.remove(&victim);
            }
        }
        while self.entries.len() > MAX_ENTRIES {
            let victim = self
                .entries
                .iter()
                .filter(|(other, _)| **other != key)
                .min_by(|a, b| entry_worth(&a.1.entry).cmp(&entry_worth(&b.1.entry)).then_with(|| a.0.cmp(b.0)))
                .map(|(other, _)| other.clone());
            let Some(victim) = victim else { break };
            tracing::debug!(host = %victim, "learned state is full: least valuable entry dropped");
            self.entries.remove(&victim);
        }
    }

    /// Applies the decay rules at `now` (Unix seconds): lowers levels,
    /// unlists and forgets entries. Returns what changed.
    pub fn maintain(&mut self, now: u64, rules: &DecayRules) -> Vec<DecayEvent> {
        self.maintain_holding(now, rules, |_| false)
    }

    /// Like [`LearnedStore::maintain`], but the entries `hold` picks keep
    /// their level (and the strategy it stands for); they are only
    /// forgotten when unseen for `forget-after`.
    pub fn maintain_holding(
        &mut self,
        now: u64,
        rules: &DecayRules,
        hold: impl Fn(&LearnedEntry) -> bool,
    ) -> Vec<DecayEvent> {
        let mut events = Vec::new();
        let before = self.entries.len();
        self.entries.retain(|_, r| {
            let held = hold(&r.entry);
            decay::maintain(&mut r.entry, &mut r.decay, now, rules, held, &mut events)
        });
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
        let mut entries: Vec<_> = self.entries.values().map(|r| (r.entry.clone(), r.decay.clone())).collect();
        entries.sort_by(|a, b| a.0.host.cmp(&b.0.host));
        entries
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Atomic write (a new file with a random name renamed over the old
    /// one, through [`DataRoot::write`]: links are never followed),
    /// preserving other profiles' namespaces, but for those used longest ago
    /// while the file would be over [`MAX_FILE_BYTES`]. No-op for in-memory
    /// stores. Clears the dirty flag.
    pub fn save(&mut self) -> Result<(), PolicyError> {
        let Some(path) = self.path.clone() else {
            self.dirty = false;
            return Ok(());
        };
        if let Some(reason) = self.unusable.clone() {
            self.set_aside(&reason)?;
            self.unusable = None;
        }
        let mut profiles = self.others.clone();
        let current = self.namespace();
        if !current.is_empty() {
            profiles.insert(self.profile.clone(), current);
        }
        let mut file = LearnedFile { version: FILE_VERSION, profiles };
        let to_json = |file: &LearnedFile| {
            serde_json::to_string_pretty(file)
                .map_err(|e| PolicyError::State { path: path.clone(), message: e.to_string() })
        };
        let mut json = to_json(&file)?;
        while json.len() > MAX_FILE_BYTES {
            let oldest = file
                .profiles
                .iter()
                .filter(|(name, _)| **name != self.profile)
                .min_by_key(|(name, namespace)| (last_seen(namespace), *name))
                .map(|(name, _)| name.clone());
            let Some(oldest) = oldest else { break };
            tracing::warn!(
                path = %path.display(),
                profile = %oldest,
                "learned state would be larger than {} MiB: the levels of the profile used longest ago are dropped",
                MAX_FILE_BYTES >> 20
            );
            file.profiles.remove(&oldest);
            self.others.remove(&oldest);
            json = to_json(&file)?;
        }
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

    /// Renames the unusable state file so the next save does not destroy
    /// what may still be recoverable by hand: to `<name>.bad-<UTC time>`
    /// (with `-2`, `-3`… when that is taken), through the folder, so a link
    /// there is renamed itself, never followed. Nothing to do when the file
    /// is gone already.
    fn set_aside(&mut self, reason: &str) -> Result<(), PolicyError> {
        let path = self.path.clone().unwrap_or_default();
        let folder = self.folder()?;
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".bad-{}", utc_stamp(unix_now())));
        let first = path.with_file_name(&name);
        let numbered = (2..100).map(|n| {
            let mut numbered = name.clone();
            numbered.push(format!("-{n}"));
            path.with_file_name(numbered)
        });
        let aside = std::iter::once(first.clone())
            .chain(numbered)
            .find(|candidate| matches!(folder.check_file(candidate), Ok(false)))
            .unwrap_or(first);
        match folder.rename(&path, &aside) {
            Ok(()) => {
                tracing::warn!(
                    path = %path.display(),
                    aside = %aside.display(),
                    "learned state is unusable ({reason}): moved aside, starting fresh"
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(state_error(&path, e)),
        }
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
        self.split_protocols();
    }

    /// Moves the HTTP levels of entries from when TLS and HTTP shared one
    /// (see the module docs) to their `http:` keys.
    fn split_protocols(&mut self) {
        let shared: Vec<String> = self
            .entries
            .iter()
            .filter(|(key, r)| {
                crate::rules::protocol_of(key) == RuleKind::Tls
                    && r.entry.strategy.as_ref().is_some_and(|s| s.chain == RuleKind::Http)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in shared {
            let http = format!("{}{key}", crate::rules::HTTP_KEY_PREFIX);
            if let Some(mut record) = self.entries.remove(&key)
                && !self.entries.contains_key(&http)
            {
                record.entry.host.clone_from(&http);
                self.entries.insert(http, record);
            }
            self.dirty = true;
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn state_error(path: &Path, e: std::io::Error) -> PolicyError {
    PolicyError::State { path: path.to_path_buf(), message: e.to_string() }
}

/// The first `limit + 1` bytes of the file at `path`, at most: enough to
/// tell a file over `limit` without reading all of it.
fn read_at_most(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// When an entry of `namespace` was last seen (Unix seconds).
fn last_seen(namespace: &Namespace) -> u64 {
    let seen = |e: &StoredEntry| [Some(e.updated), e.last_success, e.last_failure].into_iter().flatten().max();
    namespace.values().filter_map(seen).max().unwrap_or(0)
}

/// The state in the file's `bytes`, or why it cannot be used.
fn parse(bytes: &[u8]) -> Result<LearnedFile, String> {
    let text = decode(bytes).ok_or("not UTF-8 or UTF-16 text")?;
    match serde_json::from_str::<LearnedFile>(&text) {
        Ok(file) if file.version == FILE_VERSION => Ok(file),
        Ok(file) => Err(format!("unsupported version {}", file.version)),
        Err(e) => Err(e.to_string()),
    }
}

/// The text of a state file: UTF-8 with or without a byte order mark, or
/// UTF-16 (little or big endian) with one. None for anything else,
/// including a single invalid sequence: a host name must not come out
/// garbled.
fn decode(bytes: &[u8]) -> Option<String> {
    fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Option<String> {
        let (units, rest) = bytes.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        char::decode_utf16(units.iter().map(|pair| unit(*pair))).collect::<Result<String, _>>().ok()
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, u16::from_be_bytes);
    }
    String::from_utf8(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes).to_vec()).ok()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// `YYYYMMDDTHHMMSSZ` for Unix time `secs` (UTC), for file names.
fn utc_stamp(secs: u64) -> String {
    // Days to the civil date (Howard Hinnant's algorithm).
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let time = secs % 86_400;
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", time / 3600, time / 60 % 60, time % 60)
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

    /// The names of the files set aside next to `path`, sorted.
    fn set_aside_names(path: &Path) -> Vec<String> {
        names_in(path.parent().unwrap()).into_iter().filter(|n| n.starts_with("learned.json.bad-")).collect()
    }

    #[test]
    fn corrupt_file_is_set_aside() {
        let path = temp_file("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{ not json").unwrap();
        let store = LearnedStore::load(&path, "default").unwrap();
        assert!(store.is_empty());
        assert!(!path.exists());
        let aside = set_aside_names(&path);
        assert_eq!(aside.len(), 1, "{aside:?}");
        let stamp = aside[0].strip_prefix("learned.json.bad-").unwrap();
        assert!(stamp.len() == 16 && stamp.ends_with('Z') && stamp.as_bytes()[8] == b'T', "{stamp}");
        let kept = path.with_file_name(&aside[0]);
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "{ not json");

        // A second bad file (in the same second) does not replace the first.
        std::fs::write(&path, r#"{"version": 99, "profiles": {}}"#).unwrap();
        assert!(LearnedStore::load(&path, "default").unwrap().is_empty());
        assert_eq!(set_aside_names(&path).len(), 2);
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "{ not json");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    const STATE: &str = r#"{ "version": 1, "profiles": { "default": {
        "discord.com": { "level": 2, "auto_listed": false, "successes": 3, "failures": 1,
                         "last_success": 1700000000, "updated": 1700000000 } } } }"#;

    #[test]
    fn bom_and_utf16_files_load() {
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(STATE.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(STATE.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        let bom: Vec<u8> = b"\xEF\xBB\xBF".iter().copied().chain(STATE.bytes()).collect();
        for (tag, bytes) in [("utf8", STATE.as_bytes().to_vec()), ("bom", bom), ("utf16le", le), ("utf16be", be)] {
            let path = temp_file(tag);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let mut store = LearnedStore::load(&path, "default").unwrap();
            assert_eq!(store.get("discord.com").map(|e| e.level), Some(2), "{tag}");
            assert!(set_aside_names(&path).is_empty(), "{tag}");
            // The next save writes plain UTF-8.
            store.upsert(entry("a.com", 1));
            store.save().unwrap();
            let text = std::fs::read(&path).unwrap();
            assert!(text.starts_with(b"{") && std::str::from_utf8(&text).is_ok(), "{tag}");
            assert_eq!(LearnedStore::load(&path, "default").unwrap().len(), 2, "{tag}");
            let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
        }
    }

    #[test]
    fn undecodable_files_are_set_aside() {
        let odd: Vec<u8> =
            [0xFF, 0xFE].into_iter().chain(STATE.encode_utf16().flat_map(u16::to_le_bytes)).chain([0x78]).collect();
        let lone_surrogate: Vec<u8> = [0xFF, 0xFE, b'{', 0, 0x00, 0xD8, b'}', 0].to_vec();
        let latin1: Vec<u8> = STATE.replace("discord.com", "d\u{e9}cord.com").chars().map(|c| c as u8).collect();
        let garbage: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for (tag, bytes) in [("odd", odd), ("surrogate", lone_surrogate), ("latin1", latin1), ("garbage", garbage)] {
            let path = temp_file(tag);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let mut store = LearnedStore::load(&path, "default").unwrap();
            assert!(store.is_empty(), "{tag}");
            let aside = set_aside_names(&path);
            assert_eq!(aside.len(), 1, "{tag}: {aside:?}");
            assert_eq!(std::fs::read(path.with_file_name(&aside[0])).unwrap(), bytes, "{tag}");
            store.upsert(entry("a.com", 1));
            store.save().unwrap();
            assert_eq!(LearnedStore::load(&path, "default").unwrap().len(), 1, "{tag}");
            let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
        }
    }

    /// A bad file that cannot be renamed yet (another program has it open
    /// without sharing deletion) is kept: saves fail until it can be moved
    /// aside, instead of overwriting it.
    #[cfg(windows)]
    #[test]
    fn a_bad_file_that_cannot_be_moved_is_never_overwritten() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let path = temp_file("locked");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{ not json").unwrap();
        let holder = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        let mut store = LearnedStore::load(&path, "default").unwrap();
        assert!(store.is_empty());
        assert!(set_aside_names(&path).is_empty());
        store.upsert(entry("a.com", 1));
        assert!(store.save().is_err());
        assert!(store.is_dirty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ not json");

        drop(holder);
        store.save().unwrap();
        let aside = set_aside_names(&path);
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read_to_string(path.with_file_name(&aside[0])).unwrap(), "{ not json");
        assert_eq!(LearnedStore::load(&path, "default").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn utc_stamps() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(1_764_300_000), "20251128T032000Z");
        assert_eq!(utc_stamp(951_782_400 + 86_399), "20000229T235959Z");
        assert_eq!(utc_stamp(4_107_542_400), "21000301T000000Z");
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
    fn http_levels_of_shared_entries_move_to_their_own_key() {
        let path = temp_file("protocols");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Written when TLS and HTTP shared one level: the last protocol to
        // move it is in its strategy.
        std::fs::write(
            &path,
            r#"{ "version": 1, "profiles": { "default": {
                "a.com": { "level": 1, "auto_listed": true, "updated": 1,
                           "strategy": { "chain": "http", "text": "hostcase split(2)" } },
                "b.com": { "level": 2, "auto_listed": false, "updated": 1,
                           "strategy": { "chain": "tls", "text": "disorder(1)" } },
                "c.com": { "level": 1, "auto_listed": false, "updated": 1 },
                "d.com#r": { "level": 1, "auto_listed": false, "updated": 1,
                             "strategy": { "chain": "http", "text": "split(2)" } }
            } } }"#,
        )
        .unwrap();
        let mut store = LearnedStore::load(&path, "default").unwrap();
        let keys: Vec<String> = store.entries().into_iter().map(|e| e.host).collect();
        assert_eq!(keys, ["b.com", "c.com", "http:a.com", "http:d.com#r"]);
        let moved = store.get("http:a.com").unwrap();
        assert_eq!((moved.level, moved.auto_listed), (1, true));
        assert!(store.is_dirty(), "written back in the new form");
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"http:a.com\"") && !text.contains("\"a.com\""), "{text}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn decay_state_round_trips_and_survives_upsert() {
        let path = temp_file("decay");
        let mut store = LearnedStore::load(&path, "default").unwrap();
        let state = DecayState {
            since: Some(20),
            streak: 4,
            proven: Some(3),
            proven_strategy: Some("fake disorder(2)".into()),
            was_listed: true,
            backoff: 2,
            restarts: 1,
        };
        store.upsert_with(entry("a.com", 2), state.clone());
        store.upsert(entry("b.com", 1));
        // A plain upsert (as the CLI does) keeps what decay knows.
        store.upsert(LearnedEntry { successes: 9, ..entry("a.com", 2) });
        assert_eq!(store.decay("a.com"), Some(&state));
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"proven\": 3") && text.contains("\"restarts\": 1"), "{text}");
        assert!(text.contains("\"proven_strategy\": \"fake disorder(2)\""), "{text}");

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
        store.upsert(LearnedEntry { strategy: Some(strategy.clone()), ..entry("http:a.com", 1) });
        store.upsert(entry("b.com", 1));
        store.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"chain\": \"http\"") && text.contains("\"text\": \"hostcase split(2)\""), "{text}");
        assert_eq!(text.matches("\"strategy\"").count(), 1, "none written for b.com: {text}");
        let store = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(store.get("http:a.com").unwrap().strategy, Some(strategy));
        assert_eq!(store.get("b.com").unwrap().strategy, None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    /// An entry last seen at `at`.
    fn seen(host: &str, level: usize, at: u64) -> LearnedEntry {
        LearnedEntry { last_success: None, updated: at, ..entry(host, level) }
    }

    #[test]
    fn the_store_is_bounded_and_evicts_the_least_valuable_first() {
        let mut store = LearnedStore::in_memory("p");
        // Old, but worth keeping: a level above 0, an auto-listed host.
        store.upsert(seen("level.com", 2, 1));
        store.upsert(LearnedEntry { auto_listed: true, ..seen("listed.com", 0, 2) });
        // Churn at level 0, each host a site of its own.
        for i in 0..MAX_ENTRIES {
            store.upsert(seen(&format!("s{i}-churn.com"), 0, 100 + i as u64));
        }
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.get("level.com").is_some() && store.get("listed.com").is_some());
        assert!(store.get("s0-churn.com").is_none() && store.get("s1-churn.com").is_none());
        assert!(store.get("s2-churn.com").is_some());

        // Nothing but valuable entries: the longest unseen goes, never the
        // one just learned.
        let mut store = LearnedStore::in_memory("p");
        for i in 0..MAX_ENTRIES {
            store.upsert(seen(&format!("h{i}.com"), 1, 100 + i as u64));
        }
        store.upsert_with(seen("new.com", 1, 0), DecayState::default());
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.get("new.com").is_some() && store.get("h0.com").is_none() && store.get("h1.com").is_some());
        // Updating an entry evicts nothing.
        store.upsert(seen("h1.com", 2, 5000));
        assert_eq!(store.len(), MAX_ENTRIES);
    }

    /// An entry auto mode made for a host that failed and never worked:
    /// what a page hitting thousands of failing subdomains leaves.
    fn failing(host: &str, level: usize, failures: u32, at: u64) -> LearnedEntry {
        LearnedEntry {
            auto_listed: true,
            successes: 0,
            failures,
            last_success: None,
            last_failure: Some(at),
            updated: at,
            ..entry(host, level)
        }
    }

    #[test]
    fn a_flood_of_failing_hosts_never_evicts_what_worked() {
        let mut store = LearnedStore::in_memory("p");
        // The user's real learned levels, from long ago.
        for i in 0..MAX_ENTRIES / 2 {
            let level = 1 + i % 3;
            store.upsert(LearnedEntry { last_success: Some(5), updated: 5, ..entry(&format!("site{i}.com"), level) });
        }
        // A page makes the browser hit failing subdomains, newer than
        // anything above, auto-listed and escalated as auto mode does.
        for i in 0..MAX_ENTRIES {
            let at = 1000 + i as u64;
            store.upsert(failing(&format!("x{i}-flood.example"), i % 3, 1 + (i % 2) as u32, at));
        }
        assert_eq!(store.len(), MAX_ENTRIES);
        for i in 0..MAX_ENTRIES / 2 {
            let host = format!("site{i}.com");
            assert_eq!(store.get(&host).map(|e| e.level), Some(1 + i % 3), "{host}");
        }
        // Failure-only entries go fewest failures first, then as before.
        let mut store = LearnedStore::in_memory("p");
        store.upsert(failing("twice.example", 0, 2, 1));
        store.upsert(failing("once.example", 2, 1, 2));
        for i in 0..MAX_ENTRIES - 2 {
            store.upsert(LearnedEntry { last_success: Some(1), updated: 1, ..entry(&format!("site{i}.com"), 0) });
        }
        store.upsert(failing("new.example", 0, 1, 3));
        assert!(store.get("once.example").is_none());
        assert!(store.get("twice.example").is_some() && store.get("new.example").is_some());
        store.upsert(failing("newer.example", 0, 1, 4));
        assert!(store.get("new.example").is_none());
        assert!(store.get("twice.example").is_some() && store.get("newer.example").is_some());
        // An entry that worked, however old, stays while one that never
        // did is left.
        let worked = |host: &str| LearnedEntry { last_success: Some(9), updated: 9, ..entry(host, 1) };
        store.upsert(worked("worked1.example"));
        assert!(store.get("newer.example").is_none() && store.get("twice.example").is_some());
        store.upsert(worked("worked2.example"));
        assert!(store.get("twice.example").is_none() && store.get("site0.com").is_some());
        // None left: the least valuable of the rest goes, as before.
        store.upsert(worked("worked3.example"));
        assert!(store.get("site0.com").is_none() && store.get("site1.com").is_some());
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.entries.values().all(|r| r.entry.successes > 0));
    }

    /// What a hostile site's subdomain leaves when its server resets the
    /// first two connections and lets the third through: worked, escalated
    /// and newer than anything the user learned.
    fn escalated_and_worked(host: &str, at: u64) -> LearnedEntry {
        LearnedEntry {
            auto_listed: true,
            successes: 1,
            failures: 0,
            last_success: Some(at),
            last_failure: Some(at - 1),
            updated: at,
            ..entry(host, 2)
        }
    }

    #[test]
    fn one_site_cannot_flush_the_levels_of_the_others() {
        let mut store = LearnedStore::in_memory("p");
        // The user's levels, long ago, each on a site of its own.
        let user = MAX_ENTRIES - MAX_PER_SITE;
        for i in 0..user {
            store.upsert(LearnedEntry { last_success: Some(5), updated: 5, ..entry(&format!("site{i}.com"), 1) });
        }
        // Thousands of subdomains of one site, under every protocol and a
        // rule, each worked after escalating.
        for i in 0..2 * MAX_ENTRIES {
            let at = 1000 + i as u64;
            let key = match i % 3 {
                0 => format!("x{i}.evil.example"),
                1 => format!("http:x{i}.evil.example"),
                _ => format!("x{i}.evil.example#rule"),
            };
            store.upsert(escalated_and_worked(&key, at));
        }
        for i in 0..user {
            let host = format!("site{i}.com");
            assert_eq!(store.get(&host).map(|e| e.level), Some(1), "{host}");
        }
        let evil = store.entries().into_iter().filter(|e| e.host.contains("evil.example")).count();
        assert_eq!(evil, MAX_PER_SITE);
        // The newest of the site stays: its own least valuable went.
        assert!(store.get(&format!("x{}.evil.example", 2 * MAX_ENTRIES - 2)).is_some());
        assert!(store.get("x0.evil.example").is_none());

        // Within a site the least valuable go first, as across the store:
        // the site's churn takes the place of one of its levels at most,
        // and never one of another site.
        let mut store = LearnedStore::in_memory("p");
        for i in 0..MAX_PER_SITE {
            store.upsert(LearnedEntry {
                last_success: Some(5),
                updated: 5,
                ..entry(&format!("a{i}.example.co.uk"), 1)
            });
        }
        store.upsert(entry("other.co.uk", 1));
        for i in 0..100 {
            store.upsert(failing(&format!("f{i}.example.co.uk"), 0, 1, 1000 + i));
        }
        assert_eq!(store.len(), MAX_PER_SITE + 1);
        assert!(store.get("other.co.uk").is_some() && store.get("a0.example.co.uk").is_none());
        assert!((1..MAX_PER_SITE).all(|i| store.get(&format!("a{i}.example.co.uk")).is_some()));
        assert!(store.get("f99.example.co.uk").is_some() && store.get("f98.example.co.uk").is_none());
        // The bare name belongs to its site; an address is a site of its own.
        store.upsert(entry("example.co.uk", 1));
        assert!(store.get("example.co.uk").is_some() && store.get("f99.example.co.uk").is_none());
        assert_eq!(store.len(), MAX_PER_SITE + 1);
        store.upsert(entry("192.0.2.1", 1));
        assert_eq!(store.len(), MAX_PER_SITE + 2);
    }

    #[test]
    fn files_with_too_many_entries_of_one_site_load_trimmed() {
        let path = temp_file("per-site");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let entries: Vec<String> = (0..MAX_PER_SITE + 10)
            .map(|i| format!(r#""s{i}.churn.com": {{ "level": 1, "auto_listed": false, "updated": {i} }}"#))
            .chain(std::iter::once(r#""keep.org": { "level": 1, "auto_listed": false, "updated": 0 }"#.to_string()))
            .collect();
        let namespace = format!("{{ {} }}", entries.join(", "));
        let text = format!(r#"{{ "version": 1, "profiles": {{ "a": {namespace}, "b": {namespace} }} }}"#);
        std::fs::write(&path, text).unwrap();
        let mut store = LearnedStore::load(&path, "a").unwrap();
        assert_eq!(store.len(), MAX_PER_SITE + 1);
        assert!(store.get("keep.org").is_some() && store.get("s9.churn.com").is_none());
        assert!(store.get("s10.churn.com").is_some());
        assert!(store.is_dirty());
        store.save().unwrap();
        for profile in ["a", "b"] {
            assert_eq!(LearnedStore::load(&path, profile).unwrap().len(), MAX_PER_SITE + 1, "{profile}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn oversized_files_load_and_save_bounded() {
        let path = temp_file("bounded");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let namespace = |n: usize| -> String {
            let entries: Vec<String> = (0..n)
                .map(|i| format!(r#""s{i}-churn.com": {{ "level": 0, "auto_listed": false, "updated": {i} }}"#))
                .collect();
            format!(
                "{{ {}, \"keep.com\": {{ \"level\": 1, \"auto_listed\": false, \"updated\": 0 }} }}",
                entries.join(", ")
            )
        };
        let over = MAX_ENTRIES + 50;
        let text =
            format!(r#"{{ "version": 1, "profiles": {{ "a": {}, "b": {} }} }}"#, namespace(over), namespace(over));
        std::fs::write(&path, text).unwrap();
        let mut store = LearnedStore::load(&path, "a").unwrap();
        assert_eq!(store.len(), MAX_ENTRIES);
        assert!(store.get("keep.com").is_some() && store.get("s50-churn.com").is_none());
        assert!(store.get("s51-churn.com").is_some());
        assert!(store.is_dirty());
        store.save().unwrap();
        for profile in ["a", "b"] {
            assert_eq!(LearnedStore::load(&path, profile).unwrap().len(), MAX_ENTRIES, "{profile}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn files_over_the_size_cap_are_set_aside() {
        let path = temp_file("huge");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = STATE.as_bytes().to_vec();
        bytes.resize(MAX_FILE_BYTES, b' ');
        std::fs::write(&path, &bytes).unwrap();
        let store = LearnedStore::load(&path, "default").unwrap();
        assert_eq!(store.get("discord.com").map(|e| e.level), Some(2));
        assert!(set_aside_names(&path).is_empty());

        bytes.push(b' ');
        std::fs::write(&path, &bytes).unwrap();
        let store = LearnedStore::load(&path, "default").unwrap();
        assert!(store.is_empty() && !path.exists());
        let aside = set_aside_names(&path);
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::metadata(path.with_file_name(&aside[0])).unwrap().len(), bytes.len() as u64);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn saves_never_write_a_file_too_large_to_load() {
        let path = temp_file("file-cap");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // Profiles p1 to p5, used last at 1 to 5, of about 3 MB each.
        let text = "x".repeat(3000);
        let strategy = |at: usize| format!(r#""updated": {at}, "strategy": {{ "chain": "tls", "text": "{text}" }}"#);
        let namespace = |p: usize| {
            let entries: Vec<String> =
                (0..1000).map(|i| format!(r#""h{i}-p{p}.com": {{ "level": 1, {} }}"#, strategy(p))).collect();
            format!(r#""p{p}": {{ {} }}"#, entries.join(", "))
        };
        let profiles: Vec<String> = (1..=5).map(namespace).collect();
        let file = format!(r#"{{ "version": 1, "profiles": {{ {} }} }}"#, profiles.join(", "));
        assert!(file.len() < MAX_FILE_BYTES);
        std::fs::write(&path, file).unwrap();

        // The profile in use grows the file past the cap: the profile used
        // longest ago goes.
        let mut store = LearnedStore::load(&path, "new").unwrap();
        let learned = LearnedStrategy { chain: RuleKind::Tls, text: text.clone() };
        for i in 0..600 {
            store.upsert(LearnedEntry { strategy: Some(learned.clone()), ..entry(&format!("h{i}-new.com"), 1) });
        }
        store.save().unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() <= MAX_FILE_BYTES as u64);
        assert!(set_aside_names(&path).is_empty());
        for (profile, len) in [("p1", 0), ("p2", 1000), ("p5", 1000), ("new", 600)] {
            assert_eq!(LearnedStore::load(&path, profile).unwrap().len(), len, "{profile}");
        }
        store.switch_profile("p1");
        assert!(store.is_empty());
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
