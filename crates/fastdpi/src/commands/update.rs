//! `fastdpi update`: installs the latest signed release (see
//! [`crate::update`]) and restarts what ran the old one.

use super::service::{SERVICE_NAME, TIMEOUT};
use crate::cli::UpdateArgs;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ui;
use crate::update::{self, Refusal, Staged, Staging};
use fastdpi::release::{self, Version};
use fastdpi_engine::EngineState;
use std::cmp::Ordering;
use std::ffi::OsString;
use std::path::Path;

pub fn update(ctx: &Ctx, args: UpdateArgs) -> anyhow::Result<u8> {
    let current = release::current();
    // Whether this process may replace its executable, before anything is
    // downloaded.
    let exe = if args.check {
        None
    } else {
        update::remove_old(ctx.privileged());
        match update::target(ctx.privileged())? {
            Ok(exe) => Some(exe),
            Err((Refusal::NeedsAdmin, _)) => return crate::elevate::relaunch_and_wait(ctx, "`fastdpi update`"),
            Err((refusal, exe)) => return Err(update::refusal_failure(&refusal, &exe).into()),
        }
    };
    let latest = update::latest().map_err(|e| {
        Failure::new(format!("cannot find out the latest release: {e:#}")).hint(format!(
            "check the connection; the releases are at https://github.com/{}/releases",
            release::REPOSITORY
        ))
    })?;
    match latest.cmp(&current) {
        Ordering::Less => {
            ui::note(format!(
                "the latest release, v{latest}, is older than this build (v{current}); fastdpi does not downgrade"
            ));
            return Ok(0);
        }
        Ordering::Equal => {
            ui::success(format!("fastdpi v{current} is up to date"));
            return Ok(0);
        }
        Ordering::Greater => {}
    }
    let Some(exe) = exe else {
        ui::note(format!("fastdpi v{latest} is available (this is v{current}); `fastdpi update` installs it"));
        return Ok(0);
    };
    if !args.yes && !ui::confirm(&format!("Install fastdpi v{latest} into {}?", exe.display())) {
        ui::note("nothing changed");
        return Ok(crate::error::EXIT_ERROR);
    }
    let program = release::extract_exe(&archive(ctx, &latest)?)?;
    let running = Running::find(ctx, &exe);
    update::replace_exe(&exe, &program)
        .map_err(|e| Failure::new(format!("cannot replace {}: {e}", exe.display())).hint("nothing was changed"))?;
    // Whatever was kept ready is not newer any more.
    if let Ok(staging) = Staging::open(&ctx.paths.root, false) {
        let _ = staging.clear();
    }
    ui::success(format!("updated fastdpi v{current} to v{latest} ({})", exe.display()));
    running.restart(ctx, &exe).map_err(|e| {
        let report = crate::error::report(&e);
        Failure::new(format!("fastdpi v{latest} is installed, but restarting it failed: {}", report.message))
            .hint("restart it yourself: `fastdpi stop`, then `fastdpi on` (or `fastdpi service start`)")
            .into()
    })
}

/// The archive of release `version`: the one the background engine kept
/// ready when it is that version, else downloaded; checked either way.
fn archive(ctx: &Ctx, version: &Version) -> anyhow::Result<Vec<u8>> {
    if let Ok(staging) = Staging::open(&ctx.paths.root, false)
        && let Staged::Ready(found) = staging.inspect(&release::current(), release::RELEASE_KEYS)
        && found.version == *version
        && let Ok(archive) = staging.archive(&found)
    {
        return Ok(archive);
    }
    let mut progress = super::Progress::new("downloading fastdpi");
    let fetched = update::fetch(version, &mut |done, total| progress.update(done, total));
    progress.finish();
    let fetched = fetched.map_err(|e| {
        Failure::new(format!("cannot download release v{version}: {e:#}"))
            .hint("nothing was changed; a release that does not verify is never installed")
    })?;
    Ok(fetched.archive)
}

/// What ran the replaced executable, to start the new one in its place.
enum Running {
    Nothing,
    /// The fastdpi service.
    Service,
    /// The background engine `fastdpi on` started, with this profile, on
    /// or off.
    Daemon {
        profile: String,
        enabled: bool,
    },
}

impl Running {
    /// What runs `exe` now: the service registered for it, or the engine
    /// serving the control pipe when its process runs it.
    fn find(ctx: &Ctx, exe: &Path) -> Running {
        use fastdpi_sys::service::{self, ServiceState};
        let same = |path: &Path| {
            fastdpi_sys::datadir::real_path(path).is_ok_and(|path| path.as_os_str().eq_ignore_ascii_case(exe))
        };
        if service::query(SERVICE_NAME).is_ok_and(|state| state != ServiceState::Stopped)
            && let Ok(Some(line)) = service::command_line(SERVICE_NAME)
            && same(&service::program_path(&line))
        {
            return Running::Service;
        }
        if let Ok(Some(mut client)) = Client::connect(&ctx.pipe)
            && fastdpi_sys::process::exe_path(client.daemon_pid).is_some_and(|path| same(&path))
            && let Ok(status) = client.status()
        {
            return Running::Daemon { profile: status.profile, enabled: status.state != EngineState::Disabled };
        }
        Running::Nothing
    }

    fn restart(self, ctx: &Ctx, exe: &Path) -> anyhow::Result<u8> {
        match self {
            Running::Nothing => Ok(0),
            Running::Service => {
                fastdpi_sys::service::stop(SERVICE_NAME, TIMEOUT)?;
                fastdpi_sys::service::start(SERVICE_NAME, TIMEOUT)?;
                ui::success("restarted the fastdpi service");
                Ok(0)
            }
            Running::Daemon { profile, enabled } => {
                super::control::stop(ctx)?;
                let with = |command: &[&str]| {
                    let mut args: Vec<OsString> = command.iter().map(OsString::from).collect();
                    args.extend(ctx.passthrough_args());
                    args
                };
                let code = update::run_new(exe, &with(&["on", "-p", &profile]))?;
                if code != 0 || enabled {
                    return Ok(code);
                }
                update::run_new(exe, &with(&["off"]))
            }
        }
    }
}
