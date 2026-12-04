//! Elevation helpers.

use std::ffi::OsString;
use std::io;

/// True when the current process token is elevated (TokenElevation).
///
/// Elevation cannot change during a process's lifetime, so the answer is
/// computed once and cached. Always `false` on non-Windows targets.
pub fn is_elevated() -> bool {
    static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ELEVATED.get_or_init(imp::is_elevated)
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
///
/// Arguments are quoted with the MSVCRT rules, so the elevated process sees
/// exactly `args` in its `argv`. The elevated copy starts in the current
/// working directory. `Unsupported` on non-Windows targets.
pub fn relaunch_elevated(
    args: &[OsString],
    window: ElevatedWindow,
    wait: bool,
) -> io::Result<Option<i32>> {
    imp::relaunch_elevated(args, window, wait)
}

/// Starts the current executable with `args` as a detached background
/// process (no console window, DETACHED_PROCESS | CREATE_NO_WINDOW,
/// CREATE_NEW_PROCESS_GROUP). Returns its PID.
///
/// Standard streams are connected to the null device. On non-Windows targets
/// the child is started in its own process group with null stdio.
pub fn spawn_detached(args: &[OsString]) -> io::Result<u32> {
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    imp::detach(&mut cmd);
    // Dropping `Child` neither waits for nor kills the process.
    Ok(cmd.spawn()?.id())
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HANDLE, WAIT_FAILED};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    use super::ElevatedWindow;
    use crate::{cmdline, win};

    pub(super) fn is_elevated() -> bool {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a
        // valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        // SAFETY: OpenProcessToken succeeded, so `token` is ours to close.
        let Some(token) = (unsafe { win::owned_handle(token) }) else {
            return false;
        };
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        // SAFETY: the buffer is a TOKEN_ELEVATION of the advertised size.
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

    pub(super) fn relaunch_elevated(
        args: &[OsString],
        window: ElevatedWindow,
        wait: bool,
    ) -> io::Result<Option<i32>> {
        let exe = std::env::current_exe()?;
        let file = win::wide(exe.as_os_str())?;
        let params = cmdline::join_os(args)?;
        let directory = std::env::current_dir()
            .ok()
            .and_then(|dir| win::wide(dir.as_os_str()).ok());
        let verb = win::wide_str("runas")?;

        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            lpDirectory: directory.as_ref().map_or(ptr::null(), |d| d.as_ptr()),
            nShow: match window {
                ElevatedWindow::Visible => SW_SHOWNORMAL,
                ElevatedWindow::Hidden => SW_HIDE,
            },
            ..Default::default()
        };

        // SAFETY: `info` is fully initialized and every string it points to
        // is NUL-terminated and outlives the call.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            let code = win::last_error();
            if code == ERROR_CANCELLED {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the elevation (UAC) prompt was declined",
                ));
            }
            return Err(win::os_error(code));
        }

        // SAFETY: with SEE_MASK_NOCLOSEPROCESS the process handle (if any) is
        // ours to close.
        let Some(process) = (unsafe { win::owned_handle(info.hProcess) }) else {
            if wait {
                tracing::warn!(
                    "elevated process started but no process handle was returned; cannot wait for it"
                );
            }
            return Ok(None);
        };
        if !wait {
            return Ok(None);
        }

        // SAFETY: `process` is a valid process handle.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        // SAFETY: `process` is valid; `code` is a valid out pointer.
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Exit codes are DWORDs; NTSTATUS-style codes map to negative i32.
        Ok(Some(code as i32))
    }

    pub(super) fn detach(cmd: &mut std::process::Command) {
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

#[cfg(not(windows))]
mod imp {
    use std::ffi::OsString;
    use std::io;

    use super::ElevatedWindow;

    pub(super) fn is_elevated() -> bool {
        false
    }

    pub(super) fn relaunch_elevated(
        _args: &[OsString],
        _window: ElevatedWindow,
        _wait: bool,
    ) -> io::Result<Option<i32>> {
        Err(crate::unsupported())
    }

    pub(super) fn detach(cmd: &mut std::process::Command) {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(not(unix))]
        let _ = cmd;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent check: an elevated token runs at High (S-1-16-12288) or
    /// System (S-1-16-16384) integrity, a filtered token at Medium or lower.
    #[cfg(windows)]
    fn integrity_is_high() -> Option<bool> {
        let out = std::process::Command::new("whoami")
            .arg("/groups")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Some(text.contains("S-1-16-12288") || text.contains("S-1-16-16384"))
    }

    #[test]
    fn is_elevated_is_stable() {
        let first = is_elevated();
        assert_eq!(first, is_elevated());
        assert_eq!(first, imp::is_elevated());
    }

    #[cfg(windows)]
    #[test]
    fn is_elevated_matches_token_integrity_level() {
        match integrity_is_high() {
            Some(high) => assert_eq!(is_elevated(), high),
            None => eprintln!("whoami unavailable; skipping cross-check"),
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn relaunch_is_unsupported_off_windows() {
        let err = relaunch_elevated(&[], ElevatedWindow::Hidden, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(windows)]
    #[test]
    fn relaunch_rejects_nul_in_arguments_before_prompting() {
        let err = relaunch_elevated(&[OsString::from("a\0b")], ElevatedWindow::Hidden, false)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn spawn_detached_starts_a_new_process() {
        // Re-run this test binary with a filter that matches no test, so the
        // child exits immediately without side effects.
        let args = [
            OsString::from("--exact"),
            OsString::from("__fastdpi_sys_no_such_test__"),
        ];
        let pid = spawn_detached(&args).expect("spawn detached copy");
        assert_ne!(pid, 0);
        assert_ne!(pid, std::process::id());
    }
}
