//! Elevation helpers.

use std::ffi::OsString;
use std::io;

/// True when the current process token is elevated (TokenElevation).
pub fn is_elevated() -> bool {
    imp::is_elevated()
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
    imp::relaunch_elevated(args, window, wait)
}

/// Starts the current executable with `args` as a detached background
/// process (no console window, DETACHED_PROCESS | CREATE_NO_WINDOW,
/// CREATE_NEW_PROCESS_GROUP). Returns its PID.
pub fn spawn_detached(args: &[OsString]) -> io::Result<u32> {
    imp::spawn_detached(args)
}

#[cfg(windows)]
mod imp {
    use super::ElevatedWindow;
    use crate::cmdline;
    use crate::win::{last_error, os_error, wide};
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HANDLE, WAIT_FAILED};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess, GetExitCodeProcess, INFINITE,
        OpenProcessToken, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    pub(super) fn is_elevated() -> bool {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
        // closing; `token` receives a new handle on success.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        // SAFETY: OpenProcessToken succeeded, so `token` is a valid handle
        // that only we hold.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        // SAFETY: the buffer is a TOKEN_ELEVATION of exactly the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    pub(super) fn relaunch_elevated(args: &[OsString], window: ElevatedWindow, wait: bool) -> io::Result<Option<i32>> {
        let exe = wide(std::env::current_exe()?);
        let mut params = Vec::new();
        for arg in args {
            cmdline::push_arg(&mut params, &arg.encode_wide().collect::<Vec<_>>());
        }
        params.push(0);
        // An elevated child would otherwise start in System32.
        let dir = std::env::current_dir().ok().map(wide);
        let verb = wide("runas");

        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            // NOASYNC: the CLI may exit right after this call returns.
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: exe.as_ptr(),
            lpParameters: params.as_ptr(),
            lpDirectory: dir.as_ref().map_or(ptr::null(), |d| d.as_ptr()),
            nShow: match window {
                ElevatedWindow::Visible => SW_SHOWNORMAL,
                ElevatedWindow::Hidden => SW_HIDE,
            },
            ..Default::default()
        };
        // SAFETY: every string pointer in `info` refers to a NUL-terminated
        // buffer that outlives the call.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(match last_error() {
                ERROR_CANCELLED => io::Error::new(io::ErrorKind::PermissionDenied, "the elevation prompt was declined"),
                code => os_error(code),
            });
        }
        // hProcess can be null when the shell reused an existing process
        // (never for an .exe, but the API allows it).
        let process = (!info.hProcess.is_null()).then(|| {
            // SAFETY: SEE_MASK_NOCLOSEPROCESS hands us ownership of the handle.
            unsafe { OwnedHandle::from_raw_handle(info.hProcess) }
        });
        if !wait {
            return Ok(None);
        }
        let process = process.ok_or_else(|| io::Error::other("the elevated process cannot be waited for"))?;
        // SAFETY: `process` is a valid process handle owned by us.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        // SAFETY: valid process handle and out-pointer.
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Exit codes are DWORDs; NTSTATUS-style codes map to negative i32s,
        // matching `std::process::ExitStatus::code`.
        Ok(Some(code as i32))
    }

    pub(super) fn spawn_detached(args: &[OsString]) -> io::Result<u32> {
        let child = Command::new(std::env::current_exe()?)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()?;
        // Dropping `Child` only closes our handles; the process keeps running.
        Ok(child.id())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::ElevatedWindow;
    use std::ffi::OsString;
    use std::io;

    pub(super) fn is_elevated() -> bool {
        false
    }

    pub(super) fn relaunch_elevated(_: &[OsString], _: ElevatedWindow, _: bool) -> io::Result<Option<i32>> {
        Err(crate::unsupported())
    }

    pub(super) fn spawn_detached(_: &[OsString]) -> io::Result<u32> {
        Err(crate::unsupported())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn elevation_query_does_not_fail() {
        // The value depends on how the tests are run; it only must not panic.
        let _ = is_elevated();
    }

    #[test]
    fn spawn_detached_starts_the_current_executable() {
        // The test harness itself: `--list` prints the test names and exits.
        let pid = spawn_detached(&["--list".into()]).unwrap();
        assert_ne!(pid, 0);
        assert_ne!(pid, std::process::id());
    }
}
