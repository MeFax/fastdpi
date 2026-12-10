//! `fastdpi update`: installs the latest signed release (see
//! [`crate::update`]) and restarts the background engine or service that
//! ran the old one.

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
    let latest = match update::latest() {
        Ok(Some(latest)) => latest,
        Ok(None) => {
            ui::note(format!("no release of fastdpi is published yet; this is v{current}"));
            return Ok(0);
        }
        Err(e) => {
            return Err(Failure::new(format!("cannot find out the latest release: {e:#}"))
                .hint(format!(
                    "check the connection; the releases are at https://github.com/{}/releases",
                    release::REPOSITORY
                ))
                .into());
        }
    };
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
        Ordering::Greater if args.check => {
            ui::note(format!("fastdpi v{latest} is available (this is v{current}); `fastdpi update` installs it"));
            return Ok(0);
        }
        Ordering::Greater => {}
    }
    // Only now that there is something to install: whether this process may
    // replace its executable, and if rights are missing, ask for them.
    let exe = match update::target(ctx.privileged())? {
        Ok(exe) => exe,
        Err((Refusal::NeedsAdmin, _)) => return crate::elevate::relaunch_and_wait(ctx, "`fastdpi update`"),
        Err((refusal, exe)) => return Err(update::refusal_failure(&refusal, &exe).into()),
    };
    if !args.yes && !ui::confirm(&format!("Install fastdpi v{latest} into {}?", exe.display())) {
        ui::note("nothing changed");
        return Ok(crate::error::EXIT_ERROR);
    }
    // With administrator rights, the release kept in the data directory is
    // read only once that is locked down.
    ctx.prepare_for_changes()?;
    let program = release::extract_exe(&archive(ctx, &latest)?)?;
    let running = Running::find(ctx, &exe);
    update::replace_exe(&exe, &program)
        .map_err(|e| Failure::new(format!("cannot replace {}: {e}", exe.display())).hint("nothing was changed"))?;
    // Whatever was kept ready is not newer any more.
    if let Ok(staging) = Staging::open(&ctx.paths.root, ctx.protected_data()) {
        let _ = staging.clear();
    }
    ui::success(format!("updated fastdpi v{current} to v{latest} ({})", exe.display()));
    running.restart(ctx, &exe, &current).map_err(|e| {
        let report = crate::error::report(&e);
        Failure::new(format!("fastdpi v{latest} is installed, but restarting it failed: {}", report.message))
            .hint("restart it yourself: `fastdpi stop`, then `fastdpi on` (or `fastdpi service start`)")
            .into()
    })
}

/// The archive of release `version`: the one the background engine kept
/// ready when it is that version, else downloaded; checked either way.
fn archive(ctx: &Ctx, version: &Version) -> anyhow::Result<Vec<u8>> {
    if let Ok(staging) = Staging::open(&ctx.paths.root, ctx.protected_data())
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
#[derive(Debug, PartialEq, Eq)]
enum Running {
    Nothing,
    /// The fastdpi service.
    Service,
    /// The background engine `fastdpi on` started, with this profile, on
    /// or off, answering DNS over HTTPS or not (`on --doh`).
    Background {
        profile: String,
        enabled: bool,
        doh: bool,
    },
    /// A foreground `fastdpi run`, which is left alone.
    Foreground,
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
            return Running::of(status);
        }
        Running::Nothing
    }

    /// The engine that answered with `status`.
    fn of(status: fastdpi_engine::EngineStatus) -> Running {
        if !status.background {
            return Running::Foreground;
        }
        Running::Background {
            enabled: status.state != EngineState::Disabled,
            doh: status.stats.doh.is_some(),
            profile: status.profile,
        }
    }

    /// The arguments that start the background engine again as it was.
    /// `--doh` keeps an engine started with `on --doh` in doh mode; for a
    /// profile in doh mode itself it changes nothing.
    fn start_args(profile: &str, enabled: bool, doh: bool) -> Vec<OsString> {
        let mut args: Vec<OsString> = ["on", "-p", profile].iter().map(OsString::from).collect();
        if !enabled {
            args.push("--disabled".into());
        }
        if doh {
            args.push("--doh".into());
        }
        args
    }

    fn restart(self, ctx: &Ctx, exe: &Path, old: &Version) -> anyhow::Result<u8> {
        match self {
            Running::Nothing => Ok(0),
            Running::Service => {
                fastdpi_sys::service::stop(SERVICE_NAME, TIMEOUT)?;
                fastdpi_sys::service::start(SERVICE_NAME, TIMEOUT)?;
                ui::success("restarted the fastdpi service");
                Ok(0)
            }
            Running::Background { profile, enabled, doh } => {
                super::control::stop(ctx)?;
                let mut args = Running::start_args(&profile, enabled, doh);
                args.extend(ctx.passthrough_args());
                update::run_new(exe, &args)
            }
            Running::Foreground => {
                ui::note(format!(
                    "the `fastdpi run` that is running is still v{old}; end it and start it again to use the new \
                     version"
                ));
                Ok(0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_engine::EngineStatus;

    fn status(background: bool, state: EngineState) -> EngineStatus {
        EngineStatus {
            state,
            profile: "turkey".into(),
            uptime_secs: 1,
            stats: Default::default(),
            windivert: None,
            plugins: vec![],
            workers: 1,
            controllers: vec![],
            background,
        }
    }

    #[test]
    fn only_the_background_engine_is_restarted_as_it_was() {
        assert_eq!(Running::of(status(false, EngineState::Running)), Running::Foreground);
        let on = Running::of(status(true, EngineState::Running));
        assert_eq!(on, Running::Background { profile: "turkey".into(), enabled: true, doh: false });
        let off = Running::of(status(true, EngineState::Disabled));
        assert_eq!(off, Running::Background { profile: "turkey".into(), enabled: false, doh: false });
        // Off stays off from the start: never on, then off.
        assert_eq!(Running::start_args("turkey", true, false), ["on", "-p", "turkey"]);
        assert_eq!(Running::start_args("turkey", false, false), ["on", "-p", "turkey", "--disabled"]);
        // An engine answering over DoH (`on --doh`) keeps doing so.
        let mut doh = status(true, EngineState::Running);
        doh.stats.doh = Some(Default::default());
        assert_eq!(Running::of(doh), Running::Background { profile: "turkey".into(), enabled: true, doh: true });
        let parsed = <crate::cli::Cli as clap::Parser>::try_parse_from(
            std::iter::once(OsString::from("fastdpi")).chain(Running::start_args("turkey", false, true)),
        )
        .unwrap();
        assert!(matches!(
            parsed.command,
            Some(crate::cli::Command::On(crate::cli::OnArgs { disabled: true, doh: true, .. }))
        ));
    }
}
