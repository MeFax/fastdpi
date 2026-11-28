//! Elevation helpers.

use std::ffi::OsString;
use std::io;

/// True when the current process token is elevated (TokenElevation).
pub fn is_elevated() -> bool {
    todo!("fastdpi-sys: admin::is_elevated")
}

/// How to start the elevated copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevatedWindow {
    /// Same console experience: new elevated console window, visible.
    Visible,
    /// Hidden window (background daemon).
    Hidden,
}

/// Relaunches the current executable with `args` through UAC
/// (ShellExecuteExW, verb "runas"). With `wait == true` blocks until it exits
/// and returns its exit code; otherwise returns `Ok(None)` right after
/// launch. `ErrorKind::PermissionDenied` when the user declines the prompt.
pub fn relaunch_elevated(args: &[OsString], window: ElevatedWindow, wait: bool) -> io::Result<Option<i32>> {
    let _ = (args, window, wait);
    todo!("fastdpi-sys: admin::relaunch_elevated")
}

/// Starts the current executable with `args` as a detached background
/// process (no console window, DETACHED_PROCESS | CREATE_NO_WINDOW,
/// CREATE_NEW_PROCESS_GROUP). Returns its PID.
pub fn spawn_detached(args: &[OsString]) -> io::Result<u32> {
    let _ = args;
    todo!("fastdpi-sys: admin::spawn_detached")
}
