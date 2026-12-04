//! Background entry points: `fastdpi daemon` (started by `fastdpi on`) and
//! `fastdpi service-run` (started by the Service Control Manager).

use crate::cli::DaemonArgs;
use crate::ctx::Ctx;
use crate::error::Report;
use crate::logging;
use crate::runtime::{self, ProfileOrigin, Runtime, RuntimeOptions, ShutdownSignal};
use crate::signal;
use fastdpi_config::GeneralConfig;

/// Loads the profile, makes sure the driver files exist and starts the
/// runtime. Shared by the daemon and the service.
fn start(
    ctx: &Ctx,
    general: &GeneralConfig,
    profile_name: &str,
    shutdown: ShutdownSignal,
    interactive: bool,
) -> anyhow::Result<Runtime> {
    let profile = ctx.load_profile(profile_name)?;
    super::driver::ensure_installed(&ctx.paths, false)?;
    let mut opts = RuntimeOptions::new(
        ctx.paths.clone(),
        profile,
        ProfileOrigin::Named(profile_name.to_owned()),
    );
    opts.shutdown = shutdown;
    // The service runs in session 0, where hotkeys cannot be registered.
    if interactive {
        opts.hotkey = runtime::configured_hotkey(general.hotkey.as_deref());
    }
    Runtime::start(opts).map_err(runtime::start_error)
}

/// `config.toml`, or the defaults plus the reason it could not be used
/// (logged once logging is up: a background process has no console).
fn load_general(ctx: &Ctx) -> (GeneralConfig, Option<String>) {
    match ctx.general() {
        Ok(general) => (general, None),
        Err(e) => (GeneralConfig::default(), Some(format!("{e:#}"))),
    }
}

/// Records a start failure where `fastdpi on` looks for it.
fn record_start_error(ctx: &Ctx, err: &anyhow::Error) {
    let report = Report::from_error(err);
    let mut text = report.message.unwrap_or_else(|| "unknown error".into());
    if let Some(hint) = report.hint {
        text.push_str("\nhint: ");
        text.push_str(&hint);
    }
    text.push('\n');
    let path = runtime::startup_error_file(&ctx.paths);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, text) {
        tracing::warn!("cannot write {}: {e}", path.display());
    }
}

/// `fastdpi daemon`: the background engine.
pub fn daemon(ctx: &Ctx, args: &DaemonArgs) -> anyhow::Result<()> {
    if !fastdpi_sys::admin::is_elevated() {
        crate::bail_hint!(
            "start it with `fastdpi on`, which asks for administrator rights",
            "the daemon must run with administrator rights"
        );
    }
    let (general, config_problem) = load_general(ctx);
    let log = logging::init_runtime(
        &ctx.paths.logs_dir(),
        general.log_to_file,
        &general.log_level,
        ctx.global.verbose,
        ctx.global.quiet,
        false,
    );
    let _ = std::fs::remove_file(runtime::startup_error_file(&ctx.paths));
    let profile = args
        .profile
        .clone()
        .unwrap_or_else(|| general.default_profile.clone());
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        pid = std::process::id(),
        profile = %profile,
        log = ?log.file,
        "daemon starting"
    );
    if let Some(problem) = config_problem {
        tracing::warn!("{problem}; using default settings");
    }
    let shutdown = ShutdownSignal::default();
    let rt = match start(ctx, &general, &profile, shutdown.clone(), true) {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!("{e:#}");
            record_start_error(ctx, &e);
            return Err(e);
        }
    };
    if let Some(problem) = &rt.hotkey_error {
        tracing::warn!("hotkey disabled: {problem}");
    }
    tracing::info!("daemon running");
    let on_interrupt = shutdown.clone();
    signal::set_hook(move || on_interrupt.trigger());
    shutdown.wait();
    tracing::info!("daemon stopping");
    let status = rt.stop()?;
    tracing::info!(uptime_secs = status.uptime_secs, "daemon stopped");
    Ok(())
}

/// `fastdpi service-run`: the Windows service entry point.
pub fn service_run(ctx: &Ctx) -> anyhow::Result<()> {
    imp::run(ctx)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::commands::control::SERVICE_NAME;
    use crate::error::hinted;
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    /// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: not started by the SCM.
    const NOT_A_SERVICE: i32 = 1063;

    struct ServiceContext {
        global: crate::cli::GlobalArgs,
    }

    static CONTEXT: OnceLock<ServiceContext> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    pub fn run(ctx: &Ctx) -> anyhow::Result<()> {
        let _ = CONTEXT.set(ServiceContext {
            global: ctx.global.clone(),
        });
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => Ok(()),
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NOT_A_SERVICE) => {
                Err(hinted(
                    anyhow::anyhow!(
                        "service-run is the entry point of the fastdpi Windows service and is started by Windows"
                    ),
                    "install it with `fastdpi service install`, or use `fastdpi run` in a terminal",
                ))
            }
            Err(e) => Err(anyhow::Error::new(e).context("the service dispatcher failed")),
        }
    }

    fn service_main(_args: Vec<OsString>) {
        let Some(sctx) = CONTEXT.get() else {
            return;
        };
        let ctx = Ctx::new(sctx.global.clone());
        if let Err(e) = run_service(&ctx) {
            tracing::error!("service failed: {e:#}");
        }
    }

    fn status(state: ServiceState, exit: u32, wait: Duration) -> ServiceStatus {
        let controls_accepted = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn run_service(ctx: &Ctx) -> anyhow::Result<()> {
        let shutdown = ShutdownSignal::default();
        let on_control = shutdown.clone();
        let handler = move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                on_control.trigger();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(SERVICE_NAME, handler)?;
        let set = |s: ServiceStatus| {
            if let Err(e) = handle.set_service_status(s) {
                tracing::warn!("cannot report service status: {e}");
            }
        };
        set(status(
            ServiceState::StartPending,
            0,
            Duration::from_secs(60),
        ));

        let (general, config_problem) = load_general(ctx);
        let log = logging::init_runtime(
            &ctx.paths.logs_dir(),
            general.log_to_file,
            &general.log_level,
            ctx.global.verbose,
            ctx.global.quiet,
            false,
        );
        let _ = std::fs::remove_file(runtime::startup_error_file(&ctx.paths));
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            profile = %general.default_profile,
            log = ?log.file,
            "service starting"
        );
        if let Some(problem) = config_problem {
            tracing::warn!("{problem}; using default settings");
        }
        let rt = match start(
            ctx,
            &general,
            &general.default_profile,
            shutdown.clone(),
            false,
        ) {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!("{e:#}");
                record_start_error(ctx, &e);
                // A non-zero exit code lets the SCM's failure actions retry.
                set(status(ServiceState::Stopped, 1, Duration::ZERO));
                return Err(e);
            }
        };
        set(status(ServiceState::Running, 0, Duration::ZERO));
        tracing::info!("service running");
        shutdown.wait();
        set(status(
            ServiceState::StopPending,
            0,
            Duration::from_secs(20),
        ));
        let result = rt.stop();
        if let Err(e) = &result {
            tracing::error!("{e:#}");
        }
        tracing::info!("service stopped");
        set(status(ServiceState::Stopped, 0, Duration::ZERO));
        result.map(|_| ())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn run(_ctx: &Ctx) -> anyhow::Result<()> {
        anyhow::bail!("Windows services are only supported on Windows")
    }
}
