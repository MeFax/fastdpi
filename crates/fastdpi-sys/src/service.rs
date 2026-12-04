//! Service Control Manager helpers (used to inspect and unload the WinDivert
//! kernel driver service and to manage fastdpi's own Windows service).
//!
//! Every function returns `ErrorKind::Unsupported` on non-Windows targets.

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
    imp::query(name)
}

/// Sends SERVICE_CONTROL_STOP and waits up to `timeout` for Stopped.
/// Returns Ok(false) if it was not running / not installed.
///
/// `Ok(true)` once a service that was not stopped has reached Stopped
/// (including one that was already stopping). `TimedOut` if it is still
/// running after `timeout`. Requires SERVICE_STOP access (usually elevation).
pub fn stop(name: &str, timeout: Duration) -> io::Result<bool> {
    imp::stop(name, timeout)
}

/// Starts a service and waits up to `timeout` for Running.
///
/// Succeeds immediately if it is already running. `NotFound` if the service
/// is not installed, `TimedOut` if it does not reach Running in time, and an
/// error carrying the service's exit code if it stops during startup.
pub fn start(name: &str, timeout: Duration) -> io::Result<()> {
    imp::start(name, timeout)
}

/// Marks a service for deletion (DeleteService).
///
/// Succeeds if it is already marked; `NotFound` if it is not installed. The
/// SCM removes it once it is stopped and every handle to it is closed.
pub fn delete(name: &str) -> io::Result<()> {
    imp::delete(name)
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
///
/// The executable path must be absolute; it is always quoted in the
/// service's command line (no unquoted-path hijacking) and `args` are
/// quoted with the MSVCRT rules. Failure actions also apply when the service
/// stops with a non-zero exit code; the failure count resets after a day.
pub fn install(opts: &InstallOptions<'_>) -> io::Result<()> {
    imp::install(opts)
}

/// Builds the service command line: `"<exe>" <quoted args>` (no NUL).
#[cfg_attr(not(windows), allow(dead_code))]
fn binary_path(executable: &[u16], args: &[String]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    if executable.is_empty() || executable.contains(&QUOTE) || executable.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid service executable path",
        ));
    }
    let wide_args: Vec<Vec<u16>> = args.iter().map(|a| a.encode_utf16().collect()).collect();
    if wide_args.iter().any(|a| a.contains(&0)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service argument contains a NUL character",
        ));
    }
    // argv[0] is parsed without backslash escapes: plain quotes suffice.
    let mut line = Vec::with_capacity(executable.len() + 3);
    line.push(QUOTE);
    line.extend_from_slice(executable);
    line.push(QUOTE);
    if !wide_args.is_empty() {
        line.push(u16::from(b' '));
        line.extend(crate::cmdline::join(&wide_args));
    }
    Ok(line)
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_DUPLICATE_SERVICE_NAME, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
        ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR,
    };
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_ACTION, SC_ACTION_RESTART,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO,
        SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_STOP,
        SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
        SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS, StartServiceW,
    };

    use super::{InstallOptions, ServiceState, binary_path};
    use crate::win;

    /// Delay before each automatic restart.
    const RESTART_DELAY_MS: u32 = 5_000;
    /// Failure count reset period (seconds).
    const FAILURE_RESET_SECS: u32 = 24 * 3600;

    /// Owned SCM / service handle.
    struct ScHandle(SC_HANDLE);

    impl Drop for ScHandle {
        fn drop(&mut self) {
            // SAFETY: a valid handle owned exclusively by us.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn open_manager(access: u32) -> io::Result<ScHandle> {
        // SAFETY: NULL machine/database = local active database.
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) };
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(ScHandle(scm))
    }

    /// `Ok(None)` when the service does not exist.
    fn open_service(scm: &ScHandle, name: &str, access: u32) -> io::Result<Option<ScHandle>> {
        let name = win::wide_str(name)?;
        // SAFETY: valid SCM handle; `name` is NUL-terminated.
        let svc = unsafe { OpenServiceW(scm.0, name.as_ptr(), access) };
        if svc.is_null() {
            let code = win::last_error();
            if code == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(None);
            }
            return Err(win::os_error(code));
        }
        Ok(Some(ScHandle(svc)))
    }

    fn open_existing(scm: &ScHandle, name: &str, access: u32) -> io::Result<ScHandle> {
        open_service(scm, name, access)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("service {name} is not installed"),
            )
        })
    }

    fn status(svc: &ScHandle) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        // SAFETY: the buffer is a SERVICE_STATUS_PROCESS of the given size.
        let ok = unsafe {
            QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast::<u8>(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(status)
    }

    fn map_state(state: u32) -> ServiceState {
        match state {
            SERVICE_STOPPED => ServiceState::Stopped,
            SERVICE_START_PENDING => ServiceState::StartPending,
            SERVICE_STOP_PENDING => ServiceState::StopPending,
            SERVICE_RUNNING => ServiceState::Running,
            other => ServiceState::Other(other),
        }
    }

    /// Sleeps before the next status poll: a tenth of the service's wait
    /// hint, within 50 ms..1 s, never past the deadline. `false` when the
    /// deadline has passed.
    fn pause(deadline: Option<Instant>, wait_hint_ms: u32) -> bool {
        let mut step = Duration::from_millis(u64::from(wait_hint_ms / 10))
            .clamp(Duration::from_millis(50), Duration::from_secs(1));
        if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            step = step.min(left);
        }
        std::thread::sleep(step);
        true
    }

    fn timed_out(name: &str, what: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("service {name} did not {what} in time"),
        )
    }

    pub(super) fn query(name: &str) -> io::Result<ServiceState> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let Some(svc) = open_service(&scm, name, SERVICE_QUERY_STATUS)? else {
            return Ok(ServiceState::NotInstalled);
        };
        Ok(map_state(status(&svc)?.dwCurrentState))
    }

    pub(super) fn stop(name: &str, timeout: Duration) -> io::Result<bool> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let Some(svc) = open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
            return Ok(false);
        };
        let deadline = Instant::now().checked_add(timeout);
        let mut current = status(&svc)?;
        if current.dwCurrentState == SERVICE_STOPPED {
            return Ok(false);
        }
        let mut stop_sent = false;
        loop {
            match current.dwCurrentState {
                SERVICE_STOPPED => return Ok(true),
                SERVICE_STOP_PENDING => {}
                _ if !stop_sent => {
                    let mut reported = SERVICE_STATUS::default();
                    // SAFETY: valid service handle; `reported` is a valid out pointer.
                    if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut reported) } != 0 {
                        stop_sent = true;
                    } else {
                        match win::last_error() {
                            // Stopped between our query and the control.
                            ERROR_SERVICE_NOT_ACTIVE => return Ok(true),
                            // Busy (e.g. start pending): retry on the next poll.
                            ERROR_SERVICE_CANNOT_ACCEPT_CTRL => {}
                            code => return Err(win::os_error(code)),
                        }
                    }
                }
                _ => {}
            }
            if !pause(deadline, current.dwWaitHint) {
                return Err(timed_out(name, "stop"));
            }
            current = status(&svc)?;
        }
    }

    pub(super) fn start(name: &str, timeout: Duration) -> io::Result<()> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let svc = open_existing(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        let deadline = Instant::now().checked_add(timeout);
        // SAFETY: valid service handle; no arguments.
        if unsafe { StartServiceW(svc.0, 0, ptr::null()) } == 0 {
            let code = win::last_error();
            if code != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(win::os_error(code));
            }
        }
        loop {
            let current = status(&svc)?;
            match current.dwCurrentState {
                SERVICE_RUNNING => return Ok(()),
                SERVICE_STOPPED => {
                    let exit = if current.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR {
                        format!(
                            "service-specific exit code {}",
                            current.dwServiceSpecificExitCode
                        )
                    } else {
                        format!("{}", win::os_error(current.dwWin32ExitCode))
                    };
                    return Err(io::Error::other(format!(
                        "service {name} stopped during startup: {exit}"
                    )));
                }
                _ => {}
            }
            if !pause(deadline, current.dwWaitHint) {
                return Err(timed_out(name, "start"));
            }
        }
    }

    pub(super) fn delete(name: &str) -> io::Result<()> {
        let scm = open_manager(SC_MANAGER_CONNECT)?;
        let svc = open_existing(&scm, name, DELETE)?;
        // SAFETY: valid service handle opened with DELETE access.
        if unsafe { DeleteService(svc.0) } == 0 {
            let code = win::last_error();
            if code != ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(win::os_error(code));
            }
        }
        Ok(())
    }

    pub(super) fn install(opts: &InstallOptions<'_>) -> io::Result<()> {
        if !opts.executable.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "service executable must be an absolute path: {}",
                    opts.executable.display()
                ),
            ));
        }
        let exe: Vec<u16> = opts.executable.as_os_str().encode_wide().collect();
        let mut command = binary_path(&exe, opts.args)?;
        command.push(0);
        let name = win::wide_str(opts.name)?;
        let display = win::wide_str(opts.display_name)?;

        let scm = open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        // SAFETY: valid SCM handle; all strings are NUL-terminated; NULL
        // account = LocalSystem.
        let svc = unsafe {
            CreateServiceW(
                scm.0,
                name.as_ptr(),
                display.as_ptr(),
                // SERVICE_START is required for SC_ACTION_RESTART.
                SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS,
                SERVICE_WIN32_OWN_PROCESS,
                if opts.auto_start {
                    SERVICE_AUTO_START
                } else {
                    SERVICE_DEMAND_START
                },
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        if svc.is_null() {
            let code = win::last_error();
            return Err(match code {
                ERROR_SERVICE_EXISTS | ERROR_DUPLICATE_SERVICE_NAME => io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("service {} is already installed", opts.name),
                ),
                ERROR_SERVICE_MARKED_FOR_DELETE => io::Error::other(format!(
                    "service {} is still marked for deletion; close tools holding it open (services.msc) or reboot",
                    opts.name
                )),
                code => win::os_error(code),
            });
        }
        let svc = ScHandle(svc);

        // The service exists now; cosmetic/recovery settings are best effort.
        if !opts.description.is_empty() {
            if let Err(err) = set_description(&svc, opts.description) {
                tracing::warn!(service = opts.name, %err, "failed to set the service description");
            }
        }
        if let Err(err) = set_failure_actions(&svc) {
            tracing::warn!(service = opts.name, %err, "failed to configure service recovery actions");
        }
        Ok(())
    }

    fn change_config2(svc: &ScHandle, level: u32, info: *const c_void) -> io::Result<()> {
        // SAFETY: `info` points to the structure matching `level`.
        if unsafe { ChangeServiceConfig2W(svc.0, level, info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_description(svc: &ScHandle, description: &str) -> io::Result<()> {
        let mut text = win::wide_str(description)?;
        let info = SERVICE_DESCRIPTIONW {
            lpDescription: text.as_mut_ptr(),
        };
        change_config2(svc, SERVICE_CONFIG_DESCRIPTION, (&raw const info).cast())
    }

    fn set_failure_actions(svc: &ScHandle) -> io::Result<()> {
        let mut actions = [SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: RESTART_DELAY_MS,
        }; 3];
        let info = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: FAILURE_RESET_SECS,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        change_config2(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&raw const info).cast(),
        )?;
        // Also restart when the service stops itself with an error code.
        let flag = SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: 1,
        };
        change_config2(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&raw const flag).cast(),
        )
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::time::Duration;

    use super::{InstallOptions, ServiceState};

    pub(super) fn query(_name: &str) -> io::Result<ServiceState> {
        Err(crate::unsupported())
    }
    pub(super) fn stop(_name: &str, _timeout: Duration) -> io::Result<bool> {
        Err(crate::unsupported())
    }
    pub(super) fn start(_name: &str, _timeout: Duration) -> io::Result<()> {
        Err(crate::unsupported())
    }
    pub(super) fn delete(_name: &str) -> io::Result<()> {
        Err(crate::unsupported())
    }
    pub(super) fn install(_opts: &InstallOptions<'_>) -> io::Result<()> {
        Err(crate::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn binary_path_quotes_executable_and_args() {
        let line = binary_path(
            &wide(r"C:\Program Files\fastdpi\fastdpi.exe"),
            &["service".into(), "run".into()],
        );
        assert_eq!(
            String::from_utf16(&line.unwrap()).unwrap(),
            r#""C:\Program Files\fastdpi\fastdpi.exe" service run"#
        );
        let line = binary_path(
            &wide(r"C:\fastdpi.exe"),
            &["--profile".into(), "my profile".into()],
        );
        assert_eq!(
            String::from_utf16(&line.unwrap()).unwrap(),
            r#""C:\fastdpi.exe" --profile "my profile""#
        );
        let line = binary_path(&wide(r"C:\fastdpi.exe"), &[]);
        assert_eq!(
            String::from_utf16(&line.unwrap()).unwrap(),
            r#""C:\fastdpi.exe""#
        );
    }

    #[test]
    fn binary_path_rejects_bad_input() {
        assert!(binary_path(&[], &[]).is_err());
        assert!(binary_path(&wide("C:\\a\"b.exe"), &[]).is_err());
        assert!(binary_path(&wide("C:\\a.exe"), &["x\0y".into()]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn query_running_system_service() {
        // Base Filtering Engine: always running on a healthy Windows.
        assert_eq!(query("BFE").unwrap(), ServiceState::Running);
    }

    #[cfg(windows)]
    #[test]
    fn missing_service_is_not_installed() {
        const MISSING: &str = "fastdpi-nonexistent";
        assert_eq!(query(MISSING).unwrap(), ServiceState::NotInstalled);
        assert!(!stop(MISSING, Duration::from_millis(100)).unwrap());
        assert_eq!(
            start(MISSING, Duration::from_millis(100))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(delete(MISSING).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[cfg(windows)]
    #[test]
    fn install_rejects_relative_executable() {
        let opts = InstallOptions {
            name: "fastdpi-test-relative",
            display_name: "fastdpi test",
            description: "",
            executable: Path::new("fastdpi.exe"),
            args: &[],
            auto_start: false,
        };
        assert_eq!(
            install(&opts).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an elevated (administrator) process; creates and deletes a service"]
    fn install_and_delete_lifecycle() {
        const NAME: &str = "fastdpi-sys-test-service";
        assert!(
            crate::admin::is_elevated(),
            "run this test from an elevated shell"
        );
        let exe = std::env::current_exe().unwrap();
        let args = vec!["--exact".to_owned(), "__no_such_test__".to_owned()];
        let opts = InstallOptions {
            name: NAME,
            display_name: "fastdpi-sys test service",
            description: "Temporary service created by the fastdpi-sys test suite",
            executable: &exe,
            args: &args,
            auto_start: false,
        };
        install(&opts).expect("install");
        let again = install(&opts).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(query(NAME).unwrap(), ServiceState::Stopped);
        assert!(!stop(NAME, Duration::from_secs(1)).unwrap());
        delete(NAME).expect("delete");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while query(NAME).unwrap() != ServiceState::NotInstalled
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(query(NAME).unwrap(), ServiceState::NotInstalled);
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_off_windows() {
        assert_eq!(query("x").unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
