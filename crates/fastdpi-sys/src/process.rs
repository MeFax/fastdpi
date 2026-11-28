//! Process information.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// One entry of a process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name, e.g. `chrome.exe`.
    pub name: String,
}

/// All running processes (CreateToolhelp32Snapshot). Empty on failure.
pub fn list() -> Vec<ProcessEntry> {
    todo!("fastdpi-sys: process::list")
}

/// Full image path (OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) +
/// QueryFullProcessImageNameW).
pub fn exe_path(pid: u32) -> Option<PathBuf> {
    let _ = pid;
    todo!("fastdpi-sys: process::exe_path")
}

/// Executable file name of `pid` (`chrome.exe`). PID 4 → `System`,
/// PID 0 → `Idle`.
pub fn exe_name(pid: u32) -> Option<String> {
    exe_path(pid).and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).or(match pid {
        0 => Some("Idle".into()),
        4 => Some("System".into()),
        _ => None,
    })
}

/// Thread-safe PID → exe-name cache with expiry (PIDs are reused).
pub struct NameCache {
    // implementation-defined: parking-free Mutex<HashMap<u32, (Option<Arc<str>>, Instant)>>
    _private: (),
}

impl NameCache {
    /// `ttl`: how long a resolved name is trusted. Bounded size (evicts old
    /// entries beyond `capacity`).
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        let _ = (ttl, capacity);
        todo!("fastdpi-sys: NameCache::new")
    }
    /// Cached lookup; resolves with [`exe_name`] on miss/expiry. Negative
    /// results are cached briefly (1s).
    pub fn get(&self, pid: u32) -> Option<Arc<str>> {
        let _ = pid;
        todo!("fastdpi-sys: NameCache::get")
    }
    pub fn invalidate(&self, pid: u32) {
        let _ = pid;
        todo!("fastdpi-sys: NameCache::invalidate")
    }
}
