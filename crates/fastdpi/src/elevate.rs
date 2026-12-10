//! Elevation: checks, relaunching through UAC and spawning the daemon.

use crate::ctx::Ctx;
use crate::error::{EXIT_ERROR, Failure};
use fastdpi_sys::admin::{self, ElevatedWindow};
use std::ffi::OsString;

/// Fails with a hint unless the process is elevated.
pub fn require_admin(what: &str) -> anyhow::Result<()> {
    if admin::is_elevated() { Ok(()) } else { Err(Failure::needs_admin(what).into()) }
}

/// The current command line (without the program), plus `--home` when the
/// data directory came from the environment, which an elevated child does
/// not inherit.
pub fn own_args(ctx: &Ctx) -> Vec<OsString> {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let has_home = args.iter().any(|a| {
        let a = a.to_string_lossy();
        a == "--home" || a.starts_with("--home=")
    });
    if ctx.home_explicit && !has_home {
        args.push("--home".into());
        args.push(ctx.paths.root.clone().into_os_string());
    }
    args
}

/// Runs this same command again in a new elevated console window, waits for
/// it and returns its exit code.
pub fn relaunch_and_wait(ctx: &Ctx, what: &str) -> anyhow::Result<u8> {
    if !cfg!(windows) {
        return Err(Failure::needs_admin(what).into());
    }
    crate::ui::note(format!("{what} needs administrator rights; continuing in a new elevated window…"));
    match admin::relaunch_elevated(&own_args(ctx), ElevatedWindow::Visible, true) {
        Ok(Some(code)) => {
            let code = u8::try_from(code).unwrap_or(EXIT_ERROR);
            if code != 0 {
                crate::ui::warning(format!("the elevated window exited with code {code}"));
            }
            Ok(code)
        }
        Ok(None) => Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(Failure::new("the elevation prompt was declined").hint(crate::error::HINT_ELEVATE).into())
        }
        Err(e) => Err(anyhow::Error::from(e).context("cannot start an elevated fastdpi")),
    }
}

/// Starts the background daemon with `args` (after `daemon`). Uses a plain
/// detached process when already elevated, UAC with a hidden window
/// otherwise. Returns the PID when known.
pub fn spawn_daemon(args: Vec<OsString>) -> anyhow::Result<Option<u32>> {
    if admin::is_elevated() {
        let pid =
            admin::spawn_detached(&args).map_err(|e| anyhow::Error::from(e).context("cannot start the daemon"))?;
        return Ok(Some(pid));
    }
    match admin::relaunch_elevated(&args, ElevatedWindow::Hidden, false) {
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(Failure::new("the elevation prompt was declined; the engine needs administrator rights")
                .hint(crate::error::HINT_ELEVATE)
                .into())
        }
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            Err(Failure::new("the engine only runs on Windows").into())
        }
        Err(e) => Err(anyhow::Error::from(e).context("cannot start the elevated daemon")),
    }
}

/// True when this process was started by another fastdpi process (a UAC
/// relaunch from a non-elevated terminal: the new window closes when the
/// command ends, so the user should get a chance to read the output).
pub fn relaunched_by_self() -> bool {
    let me = std::process::id();
    let Ok(processes) = fastdpi_sys::process::list() else { return false };
    let Some(parent) = processes.iter().find(|p| p.pid == me).map(|p| p.parent_pid) else { return false };
    let Some(parent_name) = processes.iter().find(|p| p.pid == parent).map(|p| p.name.clone()) else { return false };
    let own_name = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    own_name.is_some_and(|own| own.eq_ignore_ascii_case(&parent_name))
}

/// "Press Enter to close this window" when [`relaunched_by_self`].
pub fn pause_if_relaunched() {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() && relaunched_by_self() {
        eprint!("\nPress Enter to close this window…");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_are_not_relaunched_by_fastdpi() {
        // The test harness is started by cargo, not by fastdpi.exe.
        assert!(!relaunched_by_self());
    }
}
