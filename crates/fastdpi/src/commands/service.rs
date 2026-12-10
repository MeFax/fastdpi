//! `fastdpi service ...`: fastdpi as a Windows service, and the hidden
//! `service-run` entry point the service control manager starts.

#[cfg(not(windows))]
use crate::cli::DaemonArgs;
use crate::cli::ServiceCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate::require_admin;
use crate::error::Failure;
use crate::install;
use crate::ui::{self, Tone};
use anyhow::Context as _;
use fastdpi_sys::service::{self, InstallOptions, ServiceState};
use std::time::Duration;

pub const SERVICE_NAME: &str = "fastdpi";
const DISPLAY_NAME: &str = "fastdpi DPI bypass";
const DESCRIPTION: &str = "Circumvents DPI-based blocking with the fastdpi engine (WinDivert).";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

pub fn dispatch(ctx: &Ctx, command: ServiceCommand) -> anyhow::Result<u8> {
    if !cfg!(windows) {
        return Err(Failure::new("Windows services are only available on Windows").into());
    }
    match command {
        ServiceCommand::Install { profile, manual } => install(ctx, profile.as_deref(), manual),
        ServiceCommand::Uninstall => uninstall(ctx),
        ServiceCommand::Start => start(),
        ServiceCommand::Stop => stop(),
        ServiceCommand::Status => status(ctx),
    }
}

/// Arguments the service is registered with. `controller` is the SID of
/// the user installing it, who may then change the engine without
/// elevation, like the user who ran `fastdpi on` for the daemon. A data
/// directory is recorded only when `--home` named it on the command line,
/// never from `FASTDPI_HOME`: the service runs as SYSTEM.
pub fn service_args(ctx: &Ctx, profile: Option<&str>, controller: Option<&str>) -> Vec<String> {
    let mut args = vec!["service-run".to_string()];
    if ctx.home == crate::ctx::HomeSource::Flag {
        args.push("--home".into());
        args.push(ctx.paths.root.display().to_string());
    }
    if let Some(profile) = profile {
        args.push("--profile".into());
        args.push(profile.to_string());
    }
    if let Some(controller) = controller {
        args.push("--controller".into());
        args.push(controller.to_string());
    }
    args
}

/// Installs the service. It runs as SYSTEM and starts at boot, so the
/// binary it runs must be one that only administrators can change: this one
/// is copied into `%ProgramFiles%\fastdpi`, which gets the same
/// administrators-only DACL as the data directory, and the copy is checked
/// from the ACLs before it is registered.
fn install(ctx: &Ctx, profile: Option<&str>, manual: bool) -> anyhow::Result<u8> {
    require_admin("install the service")?;
    if service::query(SERVICE_NAME)? != ServiceState::NotInstalled {
        return Err(Failure::new("the fastdpi service is already installed")
            .hint("reinstall with `fastdpi service uninstall` first")
            .into());
    }
    if Client::connect(&ctx.pipe)?.is_some() {
        return Err(Failure::new("fastdpi is already running in the background")
            .hint("stop it first with `fastdpi stop`; the service runs the engine from now on")
            .into());
    }
    // Secured before anything is read from it: `config.toml` and the
    // profiles come from checked files only.
    ctx.prepare_data_dir()?;
    // SYSTEM loads the profile, its plugins and lists from the data
    // directory: check them the way the service will, before it is
    // registered. A `--home` directory must be limited to administrators.
    let files = crate::datadir::EngineFiles::open_at(&ctx.paths, true)?;
    let store = files.store()?;
    // Without `-p` the service decides at each start, like `fastdpi on`.
    let name = ctx.starting_profile(profile)?.name;
    super::require_profile(&store, &name)?;
    let loaded = store.load(&name)?;
    super::show_warnings(&loaded.validate()?);
    files.check_profile(&loaded)?;
    super::ensure_driver(ctx)?;

    let dir = install::prepare_install_dir()?;
    let exe = install::place_running_binary(&dir).map_err(|e| {
        Failure::new(format!("cannot copy fastdpi to {}: {e}", dir.display()))
            .hint("put fastdpi.exe in %ProgramFiles%\\fastdpi (see Installing in the README) and run it from there")
    })?;
    // Decided from the ACLs of the copy and of every folder above it.
    if let Err(e) = install::require_protected(&exe) {
        let _ = install::remove_binary(&dir);
        return Err(e);
    }

    let controller = fastdpi_sys::admin::current_user_sid().ok();
    let args = service_args(ctx, profile, controller.as_deref());
    let opts = InstallOptions {
        name: SERVICE_NAME,
        display_name: DISPLAY_NAME,
        description: DESCRIPTION,
        executable: &exe,
        args: &args,
        auto_start: !manual,
    };
    match service::install(&opts) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Failure::new("the fastdpi service is already installed")
                .hint("reinstall with `fastdpi service uninstall` first")
                .into());
        }
        Err(e) => return Err(anyhow::Error::from(e).context("cannot install the service")),
    }
    ui::success(format!(
        "installed the {SERVICE_NAME} service ({}, profile {name})",
        if manual { "manual start" } else { "starts at boot" }
    ));
    if profile.is_none() {
        ui::tip("it starts the profile the engine ran last, else the default profile; `-p NAME` fixes one");
    }
    ui::tip(format!("it runs {}, which only administrators can change", exe.display()));
    service::start(SERVICE_NAME, TIMEOUT).map_err(|e| {
        Failure::new(format!("the service was installed but did not start: {e}"))
            .hint(format!("see the log in {}", ctx.logs_dir().display()))
    })?;
    ui::success("service started; control it with `fastdpi status`, `fastdpi off`, `fastdpi on`");
    Ok(0)
}

/// Stops and removes the service, then the binary `service install` copied
/// to `%ProgramFiles%\fastdpi`. A release downloaded in the background is
/// deleted first, so the service does not install it as it stops.
fn uninstall(ctx: &Ctx) -> anyhow::Result<u8> {
    require_admin("remove the service")?;
    if let Ok(staging) = crate::update::Staging::open(&ctx.paths.root, true) {
        let _ = staging.clear();
    }
    match service::query(SERVICE_NAME)? {
        ServiceState::NotInstalled => ui::note("the fastdpi service is not installed"),
        state => {
            if state != ServiceState::Stopped {
                service::stop(SERVICE_NAME, TIMEOUT)
                    .map_err(|e| anyhow::Error::from(e).context("cannot stop the service"))?;
            }
            service::delete(SERVICE_NAME).map_err(|e| anyhow::Error::from(e).context("cannot remove the service"))?;
            ui::success("removed the fastdpi service");
        }
    }
    let dir = install::install_dir().context("cannot locate the Program Files folder")?;
    match install::remove_binary(&dir).with_context(|| format!("cannot remove {}", dir.display()))? {
        install::Removal::Absent => {}
        install::Removal::Removed => ui::success(format!("removed {}", dir.join(install::EXE_NAME).display())),
        install::Removal::AtReboot(path) => {
            ui::note(format!("{} is in use; it is deleted at the next restart", path.display()))
        }
    }
    Ok(0)
}

fn start() -> anyhow::Result<u8> {
    require_admin("start the service")?;
    match service::start(SERVICE_NAME, TIMEOUT) {
        Ok(()) => {
            ui::success("fastdpi service started");
            Ok(0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Failure::new("the fastdpi service is not installed")
            .hint("install it with `fastdpi service install`")
            .into()),
        Err(e) => Err(anyhow::Error::from(e).context("cannot start the service")),
    }
}

fn stop() -> anyhow::Result<u8> {
    require_admin("stop the service")?;
    if service::stop(SERVICE_NAME, TIMEOUT).map_err(|e| anyhow::Error::from(e).context("cannot stop the service"))? {
        ui::success("fastdpi service stopped");
    } else {
        ui::note("the fastdpi service is not running");
    }
    Ok(0)
}

fn status(ctx: &Ctx) -> anyhow::Result<u8> {
    let state = service::query(SERVICE_NAME)?;
    let engine = match Client::connect(&ctx.pipe) {
        Ok(Some(mut client)) => client.status().ok(),
        _ => None,
    };
    if ctx.json() {
        ui::print_json(&serde_json::json!({
            "service": SERVICE_NAME,
            "state": super::driver::service_state_name(state),
            "engine": engine,
        }))?;
        return Ok(0);
    }
    let p = ui::out();
    let tone = match state {
        ServiceState::Running => Tone::Ok,
        ServiceState::NotInstalled => Tone::Dim,
        _ => Tone::Warn,
    };
    println!("{} service {SERVICE_NAME}: {}", p.mark(tone), p.tone(tone, super::driver::service_state_name(state)));
    if let Some(status) = engine {
        println!("  engine {} · profile {}", ui::state_label(p, &status.state), status.profile);
    }
    Ok(0)
}

// ----------------------------------------------------------------------
// service-run
// ----------------------------------------------------------------------

#[cfg(not(windows))]
pub fn service_run(_ctx: &Ctx, _args: DaemonArgs) -> anyhow::Result<u8> {
    Err(Failure::new("Windows services are only available on Windows").into())
}

#[cfg(windows)]
pub use imp::service_run;

#[cfg(windows)]
mod imp {
    use super::SERVICE_NAME;
    use crate::cli::DaemonArgs;
    use crate::commands::daemon::Background;
    use crate::ctx::Ctx;
    use crate::error::Failure;
    use crate::server::StopReason;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
    use windows_service::service_dispatcher;

    /// What the service main needs; set before the dispatcher starts (the
    /// SCM calls the service main on its own thread without our context).
    struct ServiceConfig {
        global: crate::cli::GlobalArgs,
        profile: Option<String>,
        controller: Option<String>,
    }

    static CONFIG: OnceLock<ServiceConfig> = OnceLock::new();

    /// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: not started by the SCM.
    const NOT_A_SERVICE: i32 = 1063;

    pub fn service_run(ctx: &Ctx, args: DaemonArgs) -> anyhow::Result<u8> {
        let _ = CONFIG.set(ServiceConfig {
            global: ctx.global.clone(),
            profile: args.profile,
            controller: args.controller,
        });
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => Ok(0),
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NOT_A_SERVICE) => {
                Err(Failure::new("`service-run` is started by the Windows service manager")
                    .hint("use `fastdpi service start`, or `fastdpi run` to run in this terminal")
                    .into())
            }
            Err(e) => Err(anyhow::Error::from(e).context("cannot connect to the service manager")),
        }
    }

    /// Service entry point called by the SCM. The arguments are ignored:
    /// everything comes from the registered command line. Written by hand
    /// rather than with `define_windows_service!`, whose expansion contains
    /// an `unsafe` block, and this crate forbids `unsafe`.
    extern "system" fn ffi_service_main(_argc: u32, _argv: *mut *mut u16) {
        // A panic must not unwind into the SCM.
        if std::panic::catch_unwind(service_main).is_err() {
            tracing::error!("the service main panicked");
        }
    }

    fn set_status(handle: &ServiceStatusHandle, state: ServiceState, exit: u32) {
        let accepted = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        let pending = matches!(state, ServiceState::StartPending | ServiceState::StopPending);
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: if exit == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(exit) },
            checkpoint: 0,
            wait_hint: if pending { Duration::from_secs(30) } else { Duration::default() },
            process_id: None,
        };
        if let Err(e) = handle.set_service_status(status) {
            tracing::warn!("cannot report the service status: {e}");
        }
    }

    fn service_main() {
        let Some(config) = CONFIG.get() else { return };
        // Whatever directory it runs from, SYSTEM only uses files that
        // administrators alone can change, and only a protected pipe.
        let ctx = Ctx::for_service(config.global.clone());
        let (control_tx, control_rx) = crossbeam_channel::bounded::<()>(4);
        let handler = move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = control_tx.try_send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = match service_control_handler::register(SERVICE_NAME, handler) {
            Ok(handle) => handle,
            Err(e) => {
                tracing::error!("cannot register the service control handler: {e}");
                return;
            }
        };
        set_status(&handle, ServiceState::StartPending, 0);

        // The service runs the profile as it says: `--doh` is for `on` and
        // `run`.
        let args = DaemonArgs {
            profile: config.profile.clone(),
            controller: config.controller.clone(),
            disabled: false,
            doh: false,
        };
        let started = crate::commands::daemon::start_background(&ctx, &args, Background::Service);
        let host = match started {
            Ok(Some(host)) => host,
            // Only the daemon hands over to a new version.
            Ok(None) => {
                set_status(&handle, ServiceState::Stopped, 0);
                return;
            }
            Err(e) => {
                let report = crate::error::report(&e);
                tracing::error!("cannot start the engine: {}", report.message);
                set_status(&handle, ServiceState::Stopped, 1);
                return;
            }
        };
        // Service stop requests join the host's own stop channel.
        let stop = host.stop_sender();
        std::thread::spawn(move || {
            if control_rx.recv().is_ok() {
                let _ = stop.try_send(StopReason::Service);
            }
        });
        set_status(&handle, ServiceState::Running, 0);
        tracing::info!("fastdpi service running");

        let reason = host.wait();
        tracing::info!("stopping ({reason:?})");
        set_status(&handle, ServiceState::StopPending, 0);
        let exit = match host.shutdown() {
            Ok(_) => 0,
            Err(e) => {
                tracing::error!("shutdown failed: {e:#}");
                1
            }
        };
        // A release downloaded in the background replaces the executable
        // now, so the next start of the service runs it.
        match crate::update::install_staged(&ctx) {
            Ok(crate::update::Installed::Refused(version, refusal, exe)) => {
                let failure = crate::update::refusal_failure(&refusal, &exe);
                tracing::warn!("fastdpi v{version} is downloaded but not installed: {}", failure.message);
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("cannot install the downloaded update: {e:#}"),
        }
        set_status(&handle, ServiceState::Stopped, exit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GlobalArgs;

    #[test]
    fn registered_arguments() {
        let global = GlobalArgs { home: None, verbose: 0, quiet: false, no_color: false, json: false };
        let ctx = Ctx::new(global);
        if !ctx.home_explicit() {
            assert_eq!(service_args(&ctx, None, None), ["service-run"]);
        }
        let global =
            GlobalArgs { home: Some("D:\\data".into()), verbose: 0, quiet: false, no_color: false, json: false };
        let ctx = Ctx::new(global);
        let args = service_args(&ctx, Some("turkey"), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(args[0], "service-run");
        assert_eq!(args[1], "--home");
        assert_eq!(&args[3..], ["--profile", "turkey", "--controller", "S-1-5-21-1-2-3-1001"]);
    }

    #[test]
    fn registered_arguments_parse_back() {
        use clap::Parser;
        let global = GlobalArgs { home: None, verbose: 0, quiet: false, no_color: false, json: false };
        let ctx = Ctx::new(global);
        let args = service_args(&ctx, Some("turkey"), Some("S-1-5-21-1-2-3-1001"));
        let cli = crate::cli::Cli::try_parse_from(std::iter::once("fastdpi".to_string()).chain(args)).unwrap();
        let Some(crate::cli::Command::ServiceRun(parsed)) = cli.command else { panic!("not service-run") };
        assert_eq!(parsed.profile.as_deref(), Some("turkey"));
        assert_eq!(parsed.controller.as_deref(), Some("S-1-5-21-1-2-3-1001"));
    }
}
