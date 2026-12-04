//! Process information.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// One entry of a process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name, e.g. `chrome.exe`.
    pub name: String,
}

/// All running processes (CreateToolhelp32Snapshot). Empty on failure.
///
/// Always empty on non-Windows targets.
pub fn list() -> Vec<ProcessEntry> {
    imp::list()
}

/// Full image path (OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) +
/// QueryFullProcessImageNameW).
///
/// `None` when the process does not exist or cannot be opened (e.g. a
/// protected process while not elevated). Always `None` on non-Windows.
pub fn exe_path(pid: u32) -> Option<PathBuf> {
    imp::exe_path(pid)
}

/// Executable file name of `pid` (`chrome.exe`). PID 4 → `System`,
/// PID 0 → `Idle`.
pub fn exe_name(pid: u32) -> Option<String> {
    exe_path(pid)
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or(match pid {
            0 => Some("Idle".into()),
            4 => Some("System".into()),
            _ => None,
        })
}

/// How long a failed lookup is remembered.
const NEGATIVE_TTL: Duration = Duration::from_secs(1);

struct CacheEntry {
    name: Option<Arc<str>>,
    expires: Instant,
}

/// Thread-safe PID → exe-name cache with expiry (PIDs are reused).
pub struct NameCache {
    ttl: Duration,
    capacity: usize,
    resolve: fn(u32) -> Option<String>,
    entries: Mutex<HashMap<u32, CacheEntry>>,
}

impl NameCache {
    /// `ttl`: how long a resolved name is trusted. Bounded size (evicts old
    /// entries beyond `capacity`).
    ///
    /// A `capacity` of 0 is treated as 1.
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self::with_resolver(ttl, capacity, exe_name)
    }

    fn with_resolver(ttl: Duration, capacity: usize, resolve: fn(u32) -> Option<String>) -> Self {
        let capacity = capacity.max(1);
        NameCache {
            ttl,
            capacity,
            resolve,
            // Pre-size for typical desktops without committing to `capacity`.
            entries: Mutex::new(HashMap::with_capacity(capacity.min(256))),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<u32, CacheEntry>> {
        // Entries are replaced atomically; a panic elsewhere cannot leave the
        // map inconsistent, so poisoning is safe to ignore.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cached lookup; resolves with [`exe_name`] on miss/expiry. Negative
    /// results are cached briefly (1s).
    ///
    /// Resolution happens outside the lock, so a slow lookup never blocks
    /// hits for other PIDs.
    pub fn get(&self, pid: u32) -> Option<Arc<str>> {
        let now = Instant::now();
        if let Some(entry) = self.lock().get(&pid) {
            if now < entry.expires {
                return entry.name.clone();
            }
        }

        let name: Option<Arc<str>> = (self.resolve)(pid).map(Arc::from);
        let ttl = if name.is_some() {
            self.ttl
        } else {
            self.ttl.min(NEGATIVE_TTL)
        };
        let expires = expiry(now, ttl);

        let mut map = self.lock();
        if !map.contains_key(&pid) && map.len() >= self.capacity {
            evict(&mut map, now, self.capacity);
        }
        map.insert(
            pid,
            CacheEntry {
                name: name.clone(),
                expires,
            },
        );
        name
    }

    /// Forgets `pid` (call when a process exits so a reused PID is never
    /// attributed to the old executable).
    pub fn invalidate(&self, pid: u32) {
        self.lock().remove(&pid);
    }

    /// Forgets every entry.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Number of cached entries (including expired ones not yet evicted).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True when nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

impl fmt::Debug for NameCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameCache")
            .field("ttl", &self.ttl)
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

/// `now + ttl`, saturating for huge TTLs (e.g. `Duration::MAX`).
fn expiry(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 24 * 3600)))
        .unwrap_or(now)
}

/// Makes room for one insertion: drops expired entries, then the entries
/// closest to expiry (the oldest) until below `capacity`.
fn evict(map: &mut HashMap<u32, CacheEntry>, now: Instant, capacity: usize) {
    map.retain(|_, entry| entry.expires > now);
    while map.len() >= capacity {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, entry)| entry.expires)
            .map(|(&pid, _)| pid)
        else {
            break;
        };
        map.remove(&oldest);
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::ProcessEntry;
    use crate::win;

    /// Longest path the API can return (UNICODE_STRING limit).
    const MAX_LONG_PATH: usize = 32 * 1024;

    pub(super) fn list() -> Vec<ProcessEntry> {
        // SAFETY: no pointer arguments.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        // SAFETY: fresh handle (or INVALID_HANDLE_VALUE) owned by us.
        let Some(snapshot) = (unsafe { win::owned_handle(snapshot) }) else {
            return Vec::new();
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::with_capacity(256);
        // SAFETY: `entry` is a valid PROCESSENTRY32W with dwSize set.
        let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
        while ok != 0 {
            let name = &entry.szExeFile;
            let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            out.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name: String::from_utf16_lossy(&name[..len]),
            });
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
        }
        out
    }

    pub(super) fn exe_path(pid: u32) -> Option<PathBuf> {
        if pid == 0 {
            // The idle pseudo-process cannot be opened.
            return None;
        }
        // SAFETY: no pointer arguments.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        // SAFETY: fresh handle (or NULL) owned by us.
        let process = unsafe { win::owned_handle(process) }?;

        let mut stack = [0u16; 512];
        let mut heap = Vec::new();
        let mut buf: &mut [u16] = &mut stack;
        loop {
            let mut size = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `buf` has `size` writable u16s; `size` is in/out.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    process.as_raw_handle(),
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            };
            if ok != 0 {
                let path = buf.get(..size as usize)?;
                return Some(PathBuf::from(OsString::from_wide(path)));
            }
            if win::last_error() != ERROR_INSUFFICIENT_BUFFER || buf.len() >= MAX_LONG_PATH {
                return None;
            }
            heap.resize(MAX_LONG_PATH, 0);
            buf = &mut heap;
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    use super::ProcessEntry;

    pub(super) fn list() -> Vec<ProcessEntry> {
        Vec::new()
    }

    pub(super) fn exe_path(_pid: u32) -> Option<PathBuf> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn exe_name_pseudo_processes() {
        assert_eq!(exe_name(0).as_deref(), Some("Idle"));
        #[cfg(windows)]
        assert_eq!(exe_name(4).as_deref(), Some("System"));
    }

    #[test]
    fn exe_path_of_missing_process_is_none() {
        // PIDs are multiples of 4; this one is never handed out in practice.
        assert_eq!(exe_path(u32::MAX - 2), None);
    }

    #[cfg(windows)]
    #[test]
    fn list_contains_current_process() {
        let me = std::process::id();
        let processes = list();
        assert!(processes.len() > 1);
        let entry = processes
            .iter()
            .find(|p| p.pid == me)
            .expect("own pid in snapshot");
        assert!(
            entry.name.to_ascii_lowercase().ends_with(".exe"),
            "{entry:?}"
        );
        // Started by cargo / the test harness, never by the idle process.
        assert_ne!(entry.parent_pid, 0);
        assert_ne!(entry.parent_pid, me);
    }

    #[cfg(windows)]
    #[test]
    fn exe_path_and_name_of_current_process() {
        let me = std::process::id();
        let name = exe_name(me).expect("own exe name");
        assert!(name.to_ascii_lowercase().ends_with(".exe"), "{name}");

        let path = exe_path(me).expect("own exe path");
        let current = std::env::current_exe().unwrap();
        let canon = |p: &std::path::Path| {
            std::fs::canonicalize(p)
                .unwrap()
                .to_string_lossy()
                .to_lowercase()
        };
        assert_eq!(canon(&path), canon(&current));
    }

    #[cfg(not(windows))]
    #[test]
    fn list_is_empty_off_windows() {
        assert!(list().is_empty());
    }

    // Each test gets its own resolver + counter so tests can run in parallel.
    static HITS_A: AtomicUsize = AtomicUsize::new(0);
    fn resolver_a(pid: u32) -> Option<String> {
        HITS_A.fetch_add(1, Ordering::SeqCst);
        (pid % 2 == 0).then(|| format!("proc{pid}.exe"))
    }

    #[test]
    fn cache_hits_and_expires() {
        let cache = NameCache::with_resolver(Duration::from_millis(150), 16, resolver_a);
        assert_eq!(cache.get(2).as_deref(), Some("proc2.exe"));
        assert_eq!(cache.get(2).as_deref(), Some("proc2.exe"));
        assert_eq!(
            HITS_A.load(Ordering::SeqCst),
            1,
            "second lookup must be a hit"
        );

        // Same Arc is handed out on hits.
        let a = cache.get(2).unwrap();
        let b = cache.get(2).unwrap();
        assert!(Arc::ptr_eq(&a, &b));

        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(cache.get(2).as_deref(), Some("proc2.exe"));
        assert_eq!(
            HITS_A.load(Ordering::SeqCst),
            2,
            "expired entry must be resolved again"
        );

        cache.invalidate(2);
        assert_eq!(cache.get(2).as_deref(), Some("proc2.exe"));
        assert_eq!(
            HITS_A.load(Ordering::SeqCst),
            3,
            "invalidated entry must be resolved again"
        );
    }

    static HITS_B: AtomicUsize = AtomicUsize::new(0);
    fn resolver_b(_pid: u32) -> Option<String> {
        HITS_B.fetch_add(1, Ordering::SeqCst);
        None
    }

    #[test]
    fn negative_results_are_cached_briefly() {
        // Positive TTL is long, but misses must expire after ~1s.
        let cache = NameCache::with_resolver(Duration::from_secs(3600), 16, resolver_b);
        assert_eq!(cache.get(7), None);
        assert_eq!(cache.get(7), None);
        assert_eq!(HITS_B.load(Ordering::SeqCst), 1);
        std::thread::sleep(NEGATIVE_TTL + Duration::from_millis(100));
        assert_eq!(cache.get(7), None);
        assert_eq!(HITS_B.load(Ordering::SeqCst), 2);
    }

    static HITS_C: AtomicUsize = AtomicUsize::new(0);
    fn resolver_c(pid: u32) -> Option<String> {
        HITS_C.fetch_add(1, Ordering::SeqCst);
        Some(pid.to_string())
    }

    #[test]
    fn capacity_is_bounded_and_evicts_oldest() {
        let cache = NameCache::with_resolver(Duration::from_secs(3600), 3, resolver_c);
        for pid in [10, 20, 30] {
            cache.get(pid);
            // Distinct expiry instants.
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(cache.len(), 3);
        cache.get(40);
        assert_eq!(cache.len(), 3);
        let before = HITS_C.load(Ordering::SeqCst);
        // 20, 30, 40 are still cached; 10 (the oldest) was evicted.
        for pid in [20, 30, 40] {
            assert_eq!(cache.get(pid).as_deref(), Some(pid.to_string().as_str()));
        }
        assert_eq!(HITS_C.load(Ordering::SeqCst), before);
        cache.get(10);
        assert_eq!(HITS_C.load(Ordering::SeqCst), before + 1);

        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn zero_capacity_and_huge_ttl_are_safe() {
        let cache = NameCache::with_resolver(Duration::MAX, 0, resolver_c);
        assert_eq!(cache.get(1).as_deref(), Some("1"));
        assert_eq!(cache.get(2).as_deref(), Some("2"));
        assert_eq!(cache.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn real_cache_resolves_current_process() {
        let cache = NameCache::new(Duration::from_secs(30), 64);
        let name = cache.get(std::process::id()).expect("own name");
        assert!(name.to_ascii_lowercase().ends_with(".exe"));
        assert_eq!(cache.get(0).as_deref(), Some("Idle"));
    }
}
