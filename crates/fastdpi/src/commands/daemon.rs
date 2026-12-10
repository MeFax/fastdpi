//! `fastdpi daemon` (hidden): the background engine started by `fastdpi on`.

use crate::cli::DaemonArgs;
use crate::ctx::Ctx;
use crate::datadir::EngineFiles;
use crate::elevate::own_args;
use crate::host::{self, EngineHost, HostOptions, ProfileOrigin};
use crate::update::Installed;

pub fn daemon(ctx: &Ctx, args: DaemonArgs) -> anyhow::Result<u8> {
    let host = match start_background(ctx, &args, Background::Daemon) {
        Ok(Some(host)) => host,
        // A new version took over.
        Ok(None) => return Ok(0),
        Err(e) => {
            let report = crate::error::report(&e);
            tracing::error!("cannot start the engine: {}", report.message);
            host::record_start_failure(&ctx.paths.root, &report.message, args.controller.as_deref());
            return Err(e);
        }
    };
    tracing::info!(pid = std::process::id(), "fastdpi daemon running");
    let reason = host.wait();
    tracing::info!("stopping ({reason:?})");
    host.shutdown()?;
    tracing::info!("fastdpi daemon stopped");
    Ok(0)
}

/// Which background engine starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Background {
    /// The daemon `fastdpi on` starts: it registers the hotkey, and installs
    /// a release downloaded in the background before the engine starts.
    Daemon,
    /// The Windows service, which installs such a release when it stops.
    #[cfg_attr(not(windows), allow(dead_code, reason = "only the Windows service starts it"))]
    Service,
}

/// Common start-up of the daemon and the Windows service: data directory,
/// profile, engine and control pipe. The profile is recorded as the last
/// one run, for the next start without a named profile
/// ([`HostOptions::remember_profile`]).
///
/// Nothing is read from the data directory before it has been secured and
/// checked ([`EngineFiles`]); the log file is opened only then, too. The
/// daemon then installs a release kept ready ([`crate::update::install_staged`])
/// and starts the new program in its place: `None`. With `auto-update` on,
/// the engine looks for a newer release once a day
/// ([`crate::update::spawn_checker`]).
pub fn start_background(ctx: &Ctx, args: &DaemonArgs, role: Background) -> anyhow::Result<Option<EngineHost>> {
    crate::elevate::require_admin("run the engine")?;
    for warning in crate::install::elevated_location_warnings(ctx) {
        tracing::warn!("{warning}");
    }
    ctx.prepare_data_dir()?;
    let files = EngineFiles::open(ctx)?;
    crate::logging::attach_file(&files);
    if role == Background::Daemon {
        match crate::update::install_staged(ctx) {
            Ok(Installed::Done(_, exe)) => match fastdpi_sys::admin::spawn_detached_program(&exe, &own_args()) {
                Ok(_) => return Ok(None),
                Err(e) => tracing::warn!("cannot start {}: {e}; going on with this version", exe.display()),
            },
            Ok(Installed::Refused(version, refusal, exe)) => {
                let failure = crate::update::refusal_failure(&refusal, &exe);
                tracing::info!("fastdpi v{version} is downloaded but not installed: {}", failure.message);
            }
            Ok(Installed::Nothing) => {}
            Err(e) => tracing::warn!("cannot install the downloaded update: {e:#}"),
        }
    }
    let config = files.config()?;
    let store = files.store()?;
    let name = startup_profile(&files, &store, &config, args.profile.as_deref());
    let profile = crate::host::with_doh(store.load(&name)?, args.doh);
    files.check_profile(&profile)?;
    for warning in profile.validate()? {
        tracing::warn!("profile {name}: {warning}");
    }
    let host = EngineHost::start(
        ctx,
        HostOptions {
            origin: ProfileOrigin::Name(name),
            profile,
            plugins: true,
            strategy_override: None,
            enabled: !args.disabled,
            hotkey: if role == Background::Daemon { config.hotkey } else { None },
            require_pipe: true,
            controller: args.controller.clone(),
            files,
            remember_profile: true,
            doh: args.doh,
        },
    )?;
    // This version works: the one before it can go.
    crate::update::remove_old(true);
    if config.auto_update {
        crate::update::spawn_checker(ctx.paths.root.clone(), ctx.protected_data());
    }
    Ok(Some(host))
}

/// The profile a background engine starts with. A named one (`on` names
/// the one it chose, the service the one it was installed with, if any) is
/// used as it is; without one, the profile last run while it still loads
/// and passes the checks, else the default profile
/// ([`GeneralConfig::next_profile`](fastdpi_config::GeneralConfig::next_profile)).
fn startup_profile(
    files: &EngineFiles,
    store: &fastdpi_config::ProfileStore,
    config: &fastdpi_config::GeneralConfig,
    named: Option<&str>,
) -> String {
    if let Some(name) = named {
        return name.to_string();
    }
    let next = config.next_profile(|name| -> anyhow::Result<()> { files.check_profile(&store.load(name)?) });
    if let Some((last, why)) = &next.skipped {
        tracing::warn!("the last profile {last} cannot be used ({why}); starting the default profile {}", next.name);
    }
    next.name
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_config::Paths;

    #[test]
    fn the_engine_resumes_the_last_profile_while_it_loads() {
        let home = crate::server::tests::temp_home("daemon-profile");
        let paths = Paths::with_root(&home);
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let start = |named: Option<&str>| {
            let config = files.config().unwrap();
            startup_profile(&files, &files.store().unwrap(), &config, named)
        };
        assert_eq!(start(None), "universal", "nothing recorded: the default profile");
        files.record_last_profile("turkey").unwrap();
        assert_eq!(start(None), "turkey");
        assert_eq!(start(Some("minimal")), "minimal", "a named profile wins");
        // A remembered user profile that was deleted, or no longer loads.
        std::fs::write(paths.profile_file("mine"), "extends = \"minimal\"\n").unwrap();
        files.record_last_profile("mine").unwrap();
        assert_eq!(start(None), "mine");
        std::fs::write(paths.profile_file("mine"), "[tls]\nstrategy = \"frobnicate(1)\"\n").unwrap();
        assert_eq!(start(None), "universal");
        std::fs::remove_file(paths.profile_file("mine")).unwrap();
        assert_eq!(start(None), "universal");
        // ... falling back to whatever default-profile says.
        std::fs::write(paths.config_file(), "default-profile = \"discord\"\nlast-profile = \"mine\"\n").unwrap();
        assert_eq!(start(None), "discord");
        let _ = std::fs::remove_dir_all(&home);
    }
}
