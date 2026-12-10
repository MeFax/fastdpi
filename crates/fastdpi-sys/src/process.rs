//! Process information.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// One entry of a process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name, e.g. `chrome.exe`.
    pub name: String,
}

/// All running processes (CreateToolhelp32Snapshot). Fails when the
/// snapshot cannot be taken or read to the end, so a caller can tell "no such
/// process" from "cannot tell"; `Unsupported` off Windows.
pub fn list() -> io::Result<Vec<ProcessEntry>> {
    imp::list()
}

/// Full image path (OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) +
/// QueryFullProcessImageNameW).
pub fn exe_path(pid: u32) -> Option<PathBuf> {
    imp::exe_path(pid)
}

/// Who `pid` runs as: `(user SID, elevated)` of its token
/// (OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + OpenProcessToken +
/// TokenUser / TokenElevation). `elevated` is true for elevated
/// administrators, SYSTEM and administrators without UAC filtering; a
/// standard user cannot start a process for which it is true. Fails when
/// this process may not open `pid` or its token; `Unsupported` off Windows.
pub fn identity(pid: u32) -> io::Result<(String, bool)> {
    imp::identity(pid)
}

/// SIDs of the accounts Windows services run as: LocalSystem, LocalService
/// and NetworkService. Only the service control manager (or another process
/// already running as one of them) starts processes under these accounts.
pub const SERVICE_ACCOUNT_SIDS: &[&str] = &["S-1-5-18", "S-1-5-19", "S-1-5-20"];

/// Executable file name of `pid` (`chrome.exe`). PID 4 → `System`,
/// PID 0 → `Idle`.
pub fn exe_name(pid: u32) -> Option<String> {
    exe_path(pid).and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).or(match pid {
        0 => Some("Idle".into()),
        4 => Some("System".into()),
        _ => None,
    })
}

/// Makes every later DLL load by name search System32 only
/// (SetDefaultDllDirectories): never the executable's folder, the current
/// directory or `PATH`, where another program could have planted a DLL for
/// an elevated fastdpi to load. Loads by full path are unaffected. Call it
/// first thing in `main`; the executable's static imports are resolved
/// before that and are covered by its `/DEPENDENTLOADFLAG` link option.
/// Returns false when it could not be applied (always off Windows).
pub fn restrict_dll_search() -> bool {
    imp::restrict_dll_search()
}

/// How long a failed lookup is remembered.
const NEGATIVE_TTL: Duration = Duration::from_secs(1);

/// Thread-safe PID → exe-name cache with expiry (PIDs are reused).
pub struct NameCache {
    ttl: Duration,
    capacity: usize,
    entries: Mutex<HashMap<u32, CacheEntry>>,
}

struct CacheEntry {
    name: Option<Arc<str>>,
    inserted: Instant,
    expires: Instant,
}

impl NameCache {
    /// `ttl`: how long a resolved name is trusted. Bounded size (evicts old
    /// entries beyond `capacity`).
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self { ttl, capacity, entries: Mutex::new(HashMap::with_capacity(capacity.min(4096))) }
    }

    /// Cached lookup; resolves with [`exe_name`] on miss/expiry. Negative
    /// results are cached briefly (1s).
    pub fn get(&self, pid: u32) -> Option<Arc<str>> {
        self.get_with(pid, exe_name)
    }

    pub fn invalidate(&self, pid: u32) {
        self.lock().remove(&pid);
    }

    fn get_with(&self, pid: u32, resolve: impl FnOnce(u32) -> Option<String>) -> Option<Arc<str>> {
        let now = Instant::now();
        if let Some(entry) = self.lock().get(&pid)
            && now < entry.expires
        {
            return entry.name.clone();
        }
        // Resolve without holding the lock: it is a syscall round trip and
        // other threads should not queue behind it.
        let name: Option<Arc<str>> = resolve(pid).map(Into::into);
        if self.capacity == 0 {
            return name;
        }
        let ttl = if name.is_some() { self.ttl } else { self.ttl.min(NEGATIVE_TTL) };
        let now = Instant::now();
        let mut entries = self.lock();
        if entries.len() >= self.capacity && !entries.contains_key(&pid) {
            entries.retain(|_, e| e.expires > now);
            if entries.len() >= self.capacity
                && let Some(oldest) = entries.iter().min_by_key(|(_, e)| e.inserted).map(|(&pid, _)| pid)
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(pid, CacheEntry { name: name.clone(), inserted: now, expires: now + ttl });
        name
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, CacheEntry>> {
        // The map stays consistent even if a holder panicked.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(windows)]
mod imp {
    use super::ProcessEntry;
    use crate::win::{last_error, owned_handle};
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, FALSE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    /// Longest path QueryFullProcessImageNameW can return (in UTF-16 units).
    const MAX_PATH_WIDE: usize = 32 * 1024;

    pub(super) fn restrict_dll_search() -> bool {
        // SAFETY: plain call with a valid flag; it only changes the
        // process's default DLL search path.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
    }

    pub(super) fn list() -> std::io::Result<Vec<ProcessEntry>> {
        // SAFETY: plain call; the returned handle is taken over right away.
        let snapshot = unsafe { owned_handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) }?;
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut processes = Vec::new();
        // SAFETY: valid snapshot handle and an entry with dwSize set.
        let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
        while ok != 0 {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            processes.push(ProcessEntry {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name: String::from_utf16_lossy(&entry.szExeFile[..len]),
            });
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
        }
        // The walk ends with ERROR_NO_MORE_FILES; anything else means part
        // of the list is missing.
        match last_error() {
            ERROR_NO_MORE_FILES => Ok(processes),
            code => Err(crate::win::os_error(code)),
        }
    }

    pub(super) fn identity(pid: u32) -> std::io::Result<(String, bool)> {
        crate::win::process_identity(pid)
    }

    pub(super) fn exe_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: plain call; the returned handle is taken over right away.
        let process = unsafe { owned_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) }.ok()?;
        let mut buf = vec![0u16; 1024];
        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` holds `len` UTF-16 units; on success `len` is set
            // to the number written (without the NUL).
            let ok = unsafe {
                QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
            };
            if ok != 0 {
                return Some(OsString::from_wide(&buf[..len as usize]).into());
            }
            if last_error() != ERROR_INSUFFICIENT_BUFFER || buf.len() >= MAX_PATH_WIDE {
                return None;
            }
            buf.resize((buf.len() * 4).min(MAX_PATH_WIDE), 0);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::ProcessEntry;
    use std::path::PathBuf;

    pub(super) fn restrict_dll_search() -> bool {
        false
    }

    pub(super) fn list() -> std::io::Result<Vec<ProcessEntry>> {
        Err(crate::unsupported())
    }

    pub(super) fn exe_path(_: u32) -> Option<PathBuf> {
        None
    }

    pub(super) fn identity(_: u32) -> std::io::Result<(String, bool)> {
        Err(crate::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn idle_and_system_have_fixed_names() {
        assert_eq!(exe_name(0).as_deref(), Some("Idle"));
        assert_eq!(exe_name(4).as_deref(), Some("System"));
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_contains_this_process() {
        let me = std::process::id();
        let entry = list().expect("snapshot").into_iter().find(|p| p.pid == me).expect("own process in snapshot");
        let exe = std::env::current_exe().unwrap();
        assert!(entry.name.eq_ignore_ascii_case(&exe.file_name().unwrap().to_string_lossy()));
        assert_ne!(entry.parent_pid, 0);
    }

    #[cfg(windows)]
    #[test]
    fn resolves_own_image_path() {
        let path = exe_path(std::process::id()).expect("own image path");
        let exe = std::env::current_exe().unwrap();
        assert!(path.to_string_lossy().eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert!(exe_path(u32::MAX - 3).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn identity_of_this_process_is_the_current_user() {
        let (sid, elevated) = identity(std::process::id()).expect("own identity");
        assert_eq!(sid, crate::admin::current_user_sid().unwrap());
        assert_eq!(elevated, crate::admin::is_elevated());
        assert!(identity(u32::MAX - 3).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn identity_is_unsupported_off_windows() {
        assert_eq!(identity(std::process::id()).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    /// Off Windows there is no list, and saying so beats an empty one: the
    /// anti-cheat guard reads an empty list as "no game running".
    #[cfg(not(windows))]
    #[test]
    fn list_is_unsupported_off_windows() {
        assert_eq!(list().unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn cache_reuses_results_until_invalidated() {
        let cache = NameCache::new(Duration::from_secs(60), 8);
        let calls = Cell::new(0);
        let resolve = |_: u32| {
            calls.set(calls.get() + 1);
            Some("app.exe".to_string())
        };
        assert_eq!(cache.get_with(10, resolve).as_deref(), Some("app.exe"));
        assert_eq!(cache.get_with(10, resolve).as_deref(), Some("app.exe"));
        assert_eq!(calls.get(), 1);
        cache.invalidate(10);
        cache.get_with(10, resolve);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn cache_expires_entries() {
        let cache = NameCache::new(Duration::ZERO, 8);
        let calls = Cell::new(0);
        let resolve = |_: u32| {
            calls.set(calls.get() + 1);
            Some("app.exe".to_string())
        };
        cache.get_with(1, resolve);
        cache.get_with(1, resolve);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn cache_remembers_misses_briefly() {
        let cache = NameCache::new(Duration::from_secs(60), 8);
        let calls = Cell::new(0);
        let resolve = |_: u32| {
            calls.set(calls.get() + 1);
            None
        };
        assert_eq!(cache.get_with(7, resolve), None);
        assert_eq!(cache.get_with(7, resolve), None);
        assert_eq!(calls.get(), 1);
        let entries = cache.lock();
        let ttl = entries[&7].expires - entries[&7].inserted;
        assert_eq!(ttl, NEGATIVE_TTL);
    }

    #[test]
    fn cache_is_bounded() {
        let cache = NameCache::new(Duration::from_secs(60), 3);
        for pid in 0..10 {
            cache.get_with(pid, |pid| Some(format!("{pid}.exe")));
        }
        let entries = cache.lock();
        assert_eq!(entries.len(), 3);
        // The newest entries survive.
        assert!(entries.contains_key(&9));
    }

    #[test]
    fn zero_capacity_disables_caching() {
        let cache = NameCache::new(Duration::from_secs(60), 0);
        let calls = Cell::new(0);
        let resolve = |_: u32| {
            calls.set(calls.get() + 1);
            Some("app.exe".to_string())
        };
        cache.get_with(1, resolve);
        cache.get_with(1, resolve);
        assert_eq!(calls.get(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn cache_resolves_real_processes() {
        let cache = NameCache::new(Duration::from_secs(60), 16);
        let exe = std::env::current_exe().unwrap();
        let name = cache.get(std::process::id()).expect("own name");
        assert!(name.eq_ignore_ascii_case(&exe.file_name().unwrap().to_string_lossy()));
    }
}
