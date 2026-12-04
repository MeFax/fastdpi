//! Service Control Manager helpers (used to inspect and unload the WinDivert
//! kernel driver service and to manage fastdpi's own Windows service).
//!
//! Errors carry the raw Win32 code (`io::Error::raw_os_error`), except where
//! a function documents a specific `ErrorKind`. `stop` and `start` block the
//! calling thread while polling the service state.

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
pub fn stop(name: &str, timeout: Duration) -> io::Result<bool> {
    imp::stop(name, timeout)
}

/// Starts a service and waits up to `timeout` for Running.
///
/// `NotFound` when the service is not installed, `TimedOut` when it does not
/// reach Running in time.
pub fn start(name: &str, timeout: Duration) -> io::Result<()> {
    imp::start(name, timeout)
}

/// Marks a service for deletion (DeleteService).
///
/// Succeeds if it is already marked; `NotFound` when it is not installed.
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
/// The failure actions also apply when the service stops with an error
/// code, not only when it crashes.
pub fn install(opts: &InstallOptions<'_>) -> io::Result<()> {
    imp::install(opts)
}

/// The command line a service is registered with (its `ImagePath`), or
/// `None` when it is not installed. Needs no elevation.
pub fn command_line(name: &str) -> io::Result<Option<String>> {
    imp::command_line(name)
}

/// The program a service command line starts: the quoted part, or for an
/// unquoted line everything up to and including the first `.exe` (the SCM
/// tries shorter space-separated prefixes too, which is why unquoted paths
/// with spaces are unsafe), else the first word.
pub fn program_path(command_line: &str) -> std::path::PathBuf {
    let line = command_line.trim_start();
    if let Some(quoted) = line.strip_prefix('"') {
        return quoted.split('"').next().unwrap_or_default().into();
    }
    let lower = line.to_ascii_lowercase();
    match lower.find(".exe") {
        Some(end) => line[..end + 4].into(),
        None => line.split_whitespace().next().unwrap_or_default().into(),
    }
}

#[cfg(windows)]
mod imp {
    use super::{InstallOptions, ServiceState};
    use crate::cmdline;
    use crate::win::{from_wide_ptr, last_error, os_error, wide};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_DUPLICATE_SERVICE_NAME, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
        ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, TRUE,
    };
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_ACTION, SC_ACTION_RESTART,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
        SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
        SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
        SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
    };

    /// Service Control Manager handle, closed on drop.
    struct ScHandle(SC_HANDLE);

    impl ScHandle {
        fn new(handle: SC_HANDLE) -> io::Result<Self> {
            if handle.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(handle)) }
        }
    }

    impl Drop for ScHandle {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenSCManagerW / OpenServiceW /
            // CreateServiceW and is closed exactly once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn open_manager(access: u32) -> io::Result<ScHandle> {
        // SAFETY: local machine, default database.
        ScHandle::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) })
    }

    /// `Ok(None)` when the service does not exist.
    fn open_service(name: &str, access: u32) -> io::Result<Option<ScHandle>> {
        let manager = open_manager(SC_MANAGER_CONNECT)?;
        let name = wide(name);
        // SAFETY: valid manager handle and NUL-terminated name.
        match ScHandle::new(unsafe { OpenServiceW(manager.0, name.as_ptr(), access) }) {
            Ok(service) => Ok(Some(service)),
            Err(err) if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn not_installed(name: &str) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, format!("service {name} is not installed"))
    }

    fn status(service: &ScHandle) -> io::Result<SERVICE_STATUS> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: valid service handle opened with SERVICE_QUERY_STATUS.
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(status)
    }

    fn state(raw: SERVICE_STATUS_CURRENT_STATE) -> ServiceState {
        match raw {
            SERVICE_STOPPED => ServiceState::Stopped,
            SERVICE_START_PENDING => ServiceState::StartPending,
            SERVICE_STOP_PENDING => ServiceState::StopPending,
            SERVICE_RUNNING => ServiceState::Running,
            other => ServiceState::Other(other),
        }
    }

    /// Polls until the service reaches `target`, fails if it settles in
    /// Stopped while starting, or times out.
    fn wait_for(
        name: &str,
        service: &ScHandle,
        target: SERVICE_STATUS_CURRENT_STATE,
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let current = status(service)?;
            if current.dwCurrentState == target {
                return Ok(());
            }
            if target == SERVICE_RUNNING && current.dwCurrentState == SERVICE_STOPPED {
                return Err(io::Error::other(format!(
                    "service {name} stopped during startup (exit code {})",
                    current.dwWin32ExitCode
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("service {name} did not reach the expected state in time"),
                ));
            }
            // Honour the service's own hint, but keep polling responsive.
            let hint = Duration::from_millis(u64::from(current.dwWaitHint) / 10);
            thread::sleep(hint.clamp(Duration::from_millis(50), Duration::from_millis(500)).min(deadline - now));
        }
    }

    pub(super) fn query(name: &str) -> io::Result<ServiceState> {
        match open_service(name, SERVICE_QUERY_STATUS)? {
            Some(service) => Ok(state(status(&service)?.dwCurrentState)),
            None => Ok(ServiceState::NotInstalled),
        }
    }

    pub(super) fn stop(name: &str, timeout: Duration) -> io::Result<bool> {
        let Some(service) = open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
            return Ok(false);
        };
        let current = status(&service)?.dwCurrentState;
        if current == SERVICE_STOPPED {
            return Ok(false);
        }
        if current != SERVICE_STOP_PENDING {
            let mut ignored = SERVICE_STATUS::default();
            // SAFETY: valid service handle opened with SERVICE_STOP.
            if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut ignored) } == 0 {
                match last_error() {
                    ERROR_SERVICE_NOT_ACTIVE => return Ok(false),
                    // Already starting/stopping; wait for it below.
                    ERROR_SERVICE_CANNOT_ACCEPT_CTRL => {}
                    code => return Err(os_error(code)),
                }
            }
        }
        wait_for(name, &service, SERVICE_STOPPED, timeout)?;
        Ok(true)
    }

    pub(super) fn start(name: &str, timeout: Duration) -> io::Result<()> {
        let service = open_service(name, SERVICE_START | SERVICE_QUERY_STATUS)?.ok_or_else(|| not_installed(name))?;
        // SAFETY: valid service handle opened with SERVICE_START; no args.
        if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
            match last_error() {
                ERROR_SERVICE_ALREADY_RUNNING => {}
                code => return Err(os_error(code)),
            }
        }
        wait_for(name, &service, SERVICE_RUNNING, timeout)
    }

    pub(super) fn delete(name: &str) -> io::Result<()> {
        let service = open_service(name, DELETE)?.ok_or_else(|| not_installed(name))?;
        // SAFETY: valid service handle opened with DELETE.
        if unsafe { DeleteService(service.0) } == 0 {
            match last_error() {
                ERROR_SERVICE_MARKED_FOR_DELETE => {}
                code => return Err(os_error(code)),
            }
        }
        Ok(())
    }

    pub(super) fn command_line(name: &str) -> io::Result<Option<String>> {
        let Some(service) = open_service(name, SERVICE_QUERY_CONFIG)? else {
            return Ok(None);
        };
        let mut needed = 0u32;
        // SAFETY: a size query with no buffer; only `needed` is written.
        if unsafe { QueryServiceConfigW(service.0, ptr::null_mut(), 0, &mut needed) } == 0
            && last_error() != ERROR_INSUFFICIENT_BUFFER
        {
            return Err(io::Error::last_os_error());
        }
        // u64 units keep the structure (pointers first) aligned.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(size_of::<u64>()).max(1)];
        let len = (buffer.len() * size_of::<u64>()) as u32;
        // SAFETY: the buffer holds `len` bytes, at least `needed`.
        if unsafe { QueryServiceConfigW(service.0, buffer.as_mut_ptr().cast(), len, &mut needed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success the buffer starts with a QUERY_SERVICE_CONFIGW
        // whose strings point into the same buffer.
        let config = unsafe { &*buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
        if config.lpBinaryPathName.is_null() {
            return Ok(Some(String::new()));
        }
        // SAFETY: a NUL-terminated string inside `buffer`, which is alive.
        Ok(Some(unsafe { from_wide_ptr(config.lpBinaryPathName) }.to_string_lossy().into_owned()))
    }

    pub(super) fn install(opts: &InstallOptions<'_>) -> io::Result<()> {
        // The SCM resolves relative paths against System32.
        let executable = std::path::absolute(opts.executable)?;
        let mut command = Vec::new();
        cmdline::push_program(&mut command, &executable.as_os_str().encode_wide().collect::<Vec<_>>());
        for arg in opts.args {
            cmdline::push_arg(&mut command, &arg.encode_utf16().collect::<Vec<_>>());
        }
        command.push(0);
        let name = wide(opts.name);
        let display_name = wide(opts.display_name);

        let manager = open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        // SAFETY: every string is NUL-terminated and outlives the call; null
        // account and password select LocalSystem.
        let service = unsafe {
            CreateServiceW(
                manager.0,
                name.as_ptr(),
                display_name.as_ptr(),
                // Restart failure actions require SERVICE_START on the handle.
                SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
                SERVICE_WIN32_OWN_PROCESS,
                if opts.auto_start { SERVICE_AUTO_START } else { SERVICE_DEMAND_START },
                SERVICE_ERROR_NORMAL,
                command.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        let service = ScHandle::new(service).map_err(|err| match err.raw_os_error().map(|c| c as u32) {
            Some(ERROR_SERVICE_EXISTS | ERROR_DUPLICATE_SERVICE_NAME) => {
                io::Error::new(io::ErrorKind::AlreadyExists, format!("service {} already exists", opts.name))
            }
            _ => err,
        })?;

        if let Err(err) = configure(&service, opts.description) {
            // Do not leave a half-configured service behind.
            // SAFETY: valid service handle opened with DELETE.
            unsafe { DeleteService(service.0) };
            return Err(err);
        }
        Ok(())
    }

    fn configure(service: &ScHandle, description: &str) -> io::Result<()> {
        let mut description = wide(description);
        let info = SERVICE_DESCRIPTIONW { lpDescription: description.as_mut_ptr() };
        // SAFETY: `info` points at a NUL-terminated string that outlives the
        // call; the handle has SERVICE_CHANGE_CONFIG.
        if unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&raw const info).cast()) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut actions = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 }; 3];
        let failure = SERVICE_FAILURE_ACTIONSW {
            // Forget past failures after a day of uptime.
            dwResetPeriod: 24 * 60 * 60,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: `failure` and the action array outlive the call; the handle
        // has SERVICE_CHANGE_CONFIG and SERVICE_START.
        if unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const failure).cast()) } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: TRUE };
        // SAFETY: `flag` outlives the call; the handle has SERVICE_CHANGE_CONFIG.
        if unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const flag).cast()) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{InstallOptions, ServiceState};
    use std::io;
    use std::time::Duration;

    pub(super) fn query(_: &str) -> io::Result<ServiceState> {
        Err(crate::unsupported())
    }

    pub(super) fn stop(_: &str, _: Duration) -> io::Result<bool> {
        Err(crate::unsupported())
    }

    pub(super) fn start(_: &str, _: Duration) -> io::Result<()> {
        Err(crate::unsupported())
    }

    pub(super) fn delete(_: &str) -> io::Result<()> {
        Err(crate::unsupported())
    }

    pub(super) fn install(_: &InstallOptions<'_>) -> io::Result<()> {
        Err(crate::unsupported())
    }

    pub(super) fn command_line(_: &str) -> io::Result<Option<String>> {
        Err(crate::unsupported())
    }
}

#[cfg(test)]
mod portable_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn program_paths_are_taken_from_command_lines() {
        let cases = [
            (
                r#""C:\Program Files\fastdpi\fastdpi.exe" service-run --profile x"#,
                r"C:\Program Files\fastdpi\fastdpi.exe",
            ),
            (r#"  "C:\a b\x.exe""#, r"C:\a b\x.exe"),
            (r"C:\Program Files\fastdpi\fastdpi.EXE service-run", r"C:\Program Files\fastdpi\fastdpi.EXE"),
            (r"C:\Windows\system32\svchost.exe -k netsvcs", r"C:\Windows\system32\svchost.exe"),
            (r"\SystemRoot\System32\drivers\x.sys", r"\SystemRoot\System32\drivers\x.sys"),
            ("", ""),
        ];
        for (line, program) in cases {
            assert_eq!(program_path(line), Path::new(program), "{line}");
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    const MISSING: &str = "fastdpi-test-no-such-service";

    #[test]
    fn queries_a_builtin_service() {
        // The event log runs on every supported Windows installation.
        assert_eq!(query("EventLog").unwrap(), ServiceState::Running);
    }

    #[test]
    fn missing_service_is_reported() {
        assert_eq!(query(MISSING).unwrap(), ServiceState::NotInstalled);
        assert!(!stop(MISSING, Duration::from_secs(1)).unwrap());
        assert_eq!(start(MISSING, Duration::from_secs(1)).unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn windivert_query_does_not_fail() {
        query(WINDIVERT_SERVICE).unwrap();
    }

    #[test]
    fn command_lines_of_installed_services_are_readable() {
        let line = command_line("EventLog").unwrap().expect("EventLog is installed");
        assert!(program_path(&line).to_string_lossy().to_ascii_lowercase().ends_with("svchost.exe"), "{line}");
        assert_eq!(command_line(MISSING).unwrap(), None);
    }

    #[test]
    #[ignore = "requires Administrator; creates and deletes a Windows service"]
    fn install_start_stop_delete() {
        // `cmd /c exit` is not a service binary: it never reports Running,
        // so start() fails (after the SCM's ~30 s connect timeout), which
        // exercises the failure path without leaving a process behind.
        let name = "fastdpi-test-service";
        let args = ["/c".to_string(), "exit".to_string()];
        let opts = InstallOptions {
            name,
            display_name: "fastdpi test service",
            description: "Created by fastdpi-sys tests",
            executable: Path::new(r"C:\Windows\System32\cmd.exe"),
            args: &args,
            auto_start: false,
        };
        install(&opts).unwrap();
        assert_eq!(install(&opts).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(query(name).unwrap(), ServiceState::Stopped);
        assert!(start(name, Duration::from_secs(5)).is_err());
        delete(name).unwrap();
    }
}
