//! `fastdpi daemon` (hidden): the background engine started by `fastdpi on`.

use crate::cli::DaemonArgs;
use crate::ctx::Ctx;
use crate::datadir::EngineFiles;
use crate::host::{self, EngineHost, HostOptions, ProfileOrigin};

pub fn daemon(ctx: &Ctx, args: DaemonArgs) -> anyhow::Result<u8> {
    let host = match start_background(ctx, &args, true) {
        Ok(host) => host,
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

/// Common start-up of the daemon and the Windows service: data directory,
/// profile, engine and control pipe. The profile is recorded as the last
/// one run, for the next start without a named profile
/// ([`HostOptions::remember_profile`]). `interactive` enables the hotkey
/// (not available to services).
///
/// Nothing is read from the data directory before it has been secured and
/// checked ([`EngineFiles`]); the log file is opened only then, too.
pub fn start_background(ctx: &Ctx, args: &DaemonArgs, interactive: bool) -> anyhow::Result<EngineHost> {
    crate::elevate::require_admin("run the engine")?;
    for warning in crate::install::elevated_location_warnings(ctx) {
        tracing::warn!("{warning}");
    }
    ctx.prepare_data_dir()?;
    let files = EngineFiles::open(ctx)?;
    crate::logging::attach_file(&files);
    let config = files.config()?;
    let store = files.store()?;
    let name = startup_profile(&files, &store, &config, args.profile.as_deref());
    let profile = store.load(&name)?;
    files.check_profile(&profile)?;
    for warning in profile.validate()? {
        tracing::warn!("profile {name}: {warning}");
    }
    EngineHost::start(
        ctx,
        HostOptions {
            origin: ProfileOrigin::Name(name),
            profile,
            plugins: true,
            strategy_override: None,
            hotkey: if interactive { config.hotkey } else { None },
            require_pipe: true,
            controller: args.controller.clone(),
            files,
            remember_profile: true,
        },
    )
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
