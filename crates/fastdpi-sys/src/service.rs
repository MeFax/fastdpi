//! Service Control Manager helpers (used to inspect and unload the WinDivert
//! kernel driver service and to manage fastdpi's own Windows service).

use std::io;
use std::path::Path;
use std::time::Duration;

/// State of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Other(u32),
}

/// Name of the WinDivert driver service.
pub const WINDIVERT_SERVICE: &str = "WinDivert";

/// Queries a service's current state (SC_MANAGER_CONNECT +
/// SERVICE_QUERY_STATUS; works without elevation for most services).
pub fn query(name: &str) -> io::Result<ServiceState> {
    let _ = name;
    todo!("fastdpi-sys: service::query")
}

/// Sends SERVICE_CONTROL_STOP and waits up to `timeout` for Stopped.
/// Returns Ok(false) if it was not running / not installed.
pub fn stop(name: &str, timeout: Duration) -> io::Result<bool> {
    let _ = (name, timeout);
    todo!("fastdpi-sys: service::stop")
}

/// Starts a service and waits up to `timeout` for Running.
pub fn start(name: &str, timeout: Duration) -> io::Result<()> {
    let _ = (name, timeout);
    todo!("fastdpi-sys: service::start")
}

/// Marks a service for deletion (DeleteService).
pub fn delete(name: &str) -> io::Result<()> {
    let _ = name;
    todo!("fastdpi-sys: service::delete")
}

/// Options for installing fastdpi itself as a Windows service.
#[derive(Debug, Clone)]
pub struct InstallOptions<'a> {
    pub name: &'a str,
    pub display_name: &'a str,
    pub description: &'a str,
    pub executable: &'a Path,
    /// Command-line arguments appended to the executable path.
    pub args: &'a [String],
    /// SERVICE_AUTO_START (true) or SERVICE_DEMAND_START.
    pub auto_start: bool,
}

/// Creates an own-process service running as LocalSystem, with failure
/// actions "restart after 5s" (x3). Fails with `AlreadyExists` if present.
pub fn install(opts: &InstallOptions<'_>) -> io::Result<()> {
    let _ = opts;
    todo!("fastdpi-sys: service::install")
}
