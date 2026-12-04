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
            host::record_start_failure(&ctx.paths.root, &report.message);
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
/// profile, engine and control pipe. `interactive` enables the hotkey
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
    let name = args.profile.clone().unwrap_or_else(|| config.default_profile.clone());
    let profile = files.store()?.load(&name)?;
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
        },
    )
}
