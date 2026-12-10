//! Elevation helpers.

use std::ffi::OsString;
use std::io;

/// True when the current process token is elevated (TokenElevation).
pub fn is_elevated() -> bool {
    imp::is_elevated()
}

/// The SID (`S-1-5-21-…`) of the account this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    imp::current_user_sid()
}

/// `DOMAIN\name` of the account with the SID `sid` (`S-1-5-21-…`), when it
/// resolves on this computer (local accounts, well-known SIDs and cached
/// domain accounts); `None` off Windows.
pub fn account_name(sid: &str) -> Option<String> {
    imp::account_name(sid)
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
///
/// It starts the image this process runs, held in place while the child
/// starts ([`crate::install::RunningImage`]), not whatever is at the path
/// this process was started from by now: an elevated caller would hand
/// its rights to a file anyone who can write that folder put there. Off
/// NTFS, where the image cannot be held in place, that path is started,
/// as before; running elevated from such a drive is flagged anyway, since
/// it lets every account change the executable.
pub fn spawn_detached(args: &[OsString]) -> io::Result<u32> {
    imp::spawn_detached(args)
}

/// Starts `program` with `args` as a detached background process, like
/// [`spawn_detached`] does the running image: for a program the caller
/// vouches for, such as a new fastdpi.exe it has just put in a folder only
/// administrators can change. Returns its PID.
pub fn spawn_detached_program(program: &std::path::Path, args: &[OsString]) -> io::Result<u32> {
    imp::spawn_program(program, args)
}

#[cfg(windows)]
mod imp {
    use super::ElevatedWindow;
    use crate::cmdline;
    use crate::install::RunningImage;
    use crate::win::{last_error, os_error, process_token, token_elevated, token_user_sid, wide};
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, WAIT_FAILED};
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS, GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    pub(super) fn is_elevated() -> bool {
        process_token().and_then(|token| token_elevated(&token)).unwrap_or(false)
    }

    pub(super) fn current_user_sid() -> io::Result<String> {
        token_user_sid(&process_token()?)
    }

    pub(super) fn account_name(sid: &str) -> Option<String> {
        crate::win::account_name_of(sid)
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
        // Kept open until the child has started.
        let image = match RunningImage::open() {
            Ok(image) => Some(image),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
            Err(e) => return Err(e),
        };
        let program = match &image {
            Some(image) => image.path().to_path_buf(),
            None => std::env::current_exe()?,
        };
        let pid = spawn_program(&program, args)?;
        drop(image);
        Ok(pid)
    }

    pub(super) fn spawn_program(program: &std::path::Path, args: &[OsString]) -> io::Result<u32> {
        let child = Command::new(program)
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

    pub(super) fn current_user_sid() -> io::Result<String> {
        Err(crate::unsupported())
    }

    pub(super) fn account_name(_: &str) -> Option<String> {
        None
    }

    pub(super) fn relaunch_elevated(_: &[OsString], _: ElevatedWindow, _: bool) -> io::Result<Option<i32>> {
        Err(crate::unsupported())
    }

    pub(super) fn spawn_detached(_: &[OsString]) -> io::Result<u32> {
        Err(crate::unsupported())
    }

    pub(super) fn spawn_program(_: &std::path::Path, _: &[OsString]) -> io::Result<u32> {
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
    fn current_user_has_an_account_sid() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        assert_eq!(current_user_sid().unwrap(), sid);
    }

    #[test]
    fn account_names_resolve() {
        let own = account_name(&current_user_sid().unwrap()).expect("own account name");
        assert!(!own.is_empty());
        // The domain part is localized.
        assert!(account_name("S-1-5-18").is_some_and(|name| name.ends_with(r"\SYSTEM")));
        assert_eq!(account_name("not a SID"), None);
        assert_eq!(account_name("S-1-5-21-1-2-3-4999"), None, "no such account");
    }

    #[test]
    fn spawn_detached_starts_the_current_executable() {
        // The test harness itself: `--list` prints the test names and exits.
        let pid = spawn_detached(&["--list".into()]).unwrap();
        assert_ne!(pid, 0);
        assert_ne!(pid, std::process::id());
    }

    /// Set for [`swap_then_spawn`] by the test that runs it.
    const SWAPPED: &str = "FASTDPI_TEST_SWAPPED";

    /// Run by [`a_replaced_executable_is_never_started`] in a copy of this
    /// test binary: moves that copy away while it runs and puts another
    /// program at its path.
    #[test]
    #[ignore = "run by a_replaced_executable_is_never_started"]
    fn swap_then_spawn() {
        if std::env::var_os(SWAPPED).is_none() {
            return;
        }
        let exe = std::env::current_exe().unwrap();
        std::fs::rename(&exe, exe.with_extension("moved")).unwrap();
        let windows = crate::install::windows_dir().unwrap();
        std::fs::copy(windows.join("System32").join("whoami.exe"), &exe).unwrap();
        let err = spawn_detached(&["/?".into()]).expect_err("started the program put in place of the running one");
        assert!(err.to_string().contains("moved or replaced"), "{err}");
    }

    /// An elevated `fastdpi on` starts the daemon from the image it runs,
    /// never from whatever has since been put at its path: from a folder
    /// other accounts can change, that would give their program its rights.
    #[test]
    fn a_replaced_executable_is_never_started() {
        let dir = std::env::temp_dir().join(format!("fastdpi-sys-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("fastdpi-sys-tests.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let output = std::process::Command::new(&copy)
            .args(["--ignored", "--exact", "admin::tests::swap_then_spawn", "--nocapture"])
            .env(SWAPPED, "1")
            .output()
            .unwrap();
        let log = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(), "{log}");
        assert!(log.contains("1 passed"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
