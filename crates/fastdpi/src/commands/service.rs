//! `fastdpi service …`: run fastdpi as a Windows service (starts at boot).

use super::control::{self, SERVICE_NAME};
use super::driver::state_name;
use crate::cli::ServiceCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::hinted;
use crate::ipc::Request;
use crate::progress::Spinner;
use crate::ui::{self, Glyph};
use anyhow::Context as _;
use fastdpi_sys::service::{self as svc, InstallOptions, ServiceState};
use std::time::{Duration, Instant};

const DISPLAY_NAME: &str = "fastdpi DPI bypass";
const DESCRIPTION: &str =
    "Fast, profile-driven DPI circumvention (fastdpi). Control it with `fastdpi on/off/status`.";

pub fn run(ctx: &Ctx, cmd: &ServiceCommand) -> anyhow::Result<()> {
    if !cfg!(windows) {
        crate::bail_hint!(
            "use `fastdpi run` in a terminal instead",
            "Windows services are only supported on Windows"
        );
    }
    match cmd {
        ServiceCommand::Install { profile, manual } => install(ctx, profile.as_deref(), *manual),
        ServiceCommand::Uninstall => uninstall(ctx),
        ServiceCommand::Start => start(ctx),
        ServiceCommand::Stop => stop(ctx),
        ServiceCommand::Status => status(ctx),
    }
}

/// The arguments the SCM starts fastdpi with.
pub fn service_args(home: Option<&std::path::Path>) -> Vec<String> {
    let mut args = vec!["service-run".to_owned()];
    if let Some(home) = home {
        args.push("--home".to_owned());
        args.push(home.display().to_string());
    }
    args
}

fn install(ctx: &Ctx, profile: Option<&str>, manual: bool) -> anyhow::Result<()> {
    if let Some(p) = profile {
        ctx.load_profile(p)?;
    }
    elevate::ensure(ctx, "installing the service")?;
    if !matches!(svc::query(SERVICE_NAME), Ok(ServiceState::NotInstalled)) {
        return Err(hinted(
            anyhow::anyhow!("the fastdpi service is already installed"),
            "reinstall with `fastdpi service uninstall` first, or start it with `fastdpi service start`",
        ));
    }
    let exe = std::env::current_exe().context("cannot find the fastdpi executable")?;
    // The service runs this file as SYSTEM: it must not live where a
    // standard user can replace it.
    if let Some(profile_dir) = std::env::var_os("USERPROFILE")
        && exe.starts_with(&profile_dir)
    {
        ui::warning(format!(
            "{} is inside your user profile; the service runs it as SYSTEM, so keep it in a protected folder such as C:\\Program Files\\fastdpi",
            exe.display()
        ));
    }
    if let Some(p) = profile {
        let mut general = ctx.general()?;
        general.default_profile = p.to_owned();
        general
            .save(&ctx.paths.config_file())
            .context("cannot save the default profile")?;
    }
    // A background daemon would hold the pipe the service needs.
    if let Some(mut client) = Client::connect()? {
        ui::say(ui::dim(format!(
            "Stopping the background engine (the service replaces it){}",
            ui::ellipsis()
        )));
        let _ = client.ok_request(&Request::Shutdown);
        wait_until_gone(Duration::from_secs(10));
    }
    let args = service_args(ctx.home_override());
    svc::install(&InstallOptions {
        name: SERVICE_NAME,
        display_name: DISPLAY_NAME,
        description: DESCRIPTION,
        executable: &exe,
        args: &args,
        auto_start: !manual,
    })
    .context("cannot install the service")?;
    println!(
        "{} installed the {} service ({})",
        ui::mark(Glyph::Ok),
        ui::bold(SERVICE_NAME),
        if manual {
            "manual start"
        } else {
            "starts at boot"
        }
    );
    start_and_report(ctx)
}

fn wait_until_gone(timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if matches!(
            Client::connect_to(fastdpi_sys::pipe::PIPE_NAME, Duration::from_millis(200)),
            Ok(None)
        ) {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn start_and_report(ctx: &Ctx) -> anyhow::Result<()> {
    let spinner = Spinner::start(format!("Starting the fastdpi service{}", ui::ellipsis()));
    let started = svc::start(SERVICE_NAME, Duration::from_secs(30));
    spinner.finish();
    started.map_err(|e| {
        hinted(
            anyhow::Error::new(e).context("the service did not start"),
            format!(
                "see {} or the Windows event log; `fastdpi run` shows start problems interactively",
                ctx.paths
                    .logs_dir()
                    .join(crate::logging::LOG_FILE)
                    .display()
            ),
        )
    })?;
    match Client::connect() {
        Ok(Some(mut client)) => {
            let status = client.status()?;
            println!("{}", control::status_line(&status));
        }
        _ => println!("{} service running", ui::mark(Glyph::On)),
    }
    Ok(())
}

fn uninstall(ctx: &Ctx) -> anyhow::Result<()> {
    if matches!(svc::query(SERVICE_NAME), Ok(ServiceState::NotInstalled)) {
        println!(
            "{} the fastdpi service is not installed",
            ui::mark(Glyph::Off)
        );
        return Ok(());
    }
    elevate::ensure(ctx, "removing the service")?;
    match svc::stop(SERVICE_NAME, Duration::from_secs(20)) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context("cannot stop the service")),
    }
    match svc::delete(SERVICE_NAME) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context("cannot remove the service")),
    }
    println!("{} removed the fastdpi service", ui::mark(Glyph::Ok));
    Ok(())
}

fn start(ctx: &Ctx) -> anyhow::Result<()> {
    match svc::query(SERVICE_NAME) {
        Ok(ServiceState::NotInstalled) => {
            return Err(hinted(
                anyhow::anyhow!("the fastdpi service is not installed"),
                "install it with `fastdpi service install`, or start a background engine with `fastdpi on`",
            ));
        }
        Ok(ServiceState::Running) => {
            println!(
                "{} the fastdpi service is already running",
                ui::mark(Glyph::On)
            );
            return Ok(());
        }
        _ => {}
    }
    elevate::ensure(ctx, "starting the service")?;
    start_and_report(ctx)
}

fn stop(ctx: &Ctx) -> anyhow::Result<()> {
    match svc::query(SERVICE_NAME) {
        Ok(ServiceState::NotInstalled) => {
            println!(
                "{} the fastdpi service is not installed",
                ui::mark(Glyph::Off)
            );
            return Ok(());
        }
        Ok(ServiceState::Stopped) => {
            println!(
                "{} the fastdpi service is not running",
                ui::mark(Glyph::Off)
            );
            return Ok(());
        }
        _ => {}
    }
    elevate::ensure(ctx, "stopping the service")?;
    let spinner = Spinner::start(format!("Stopping the fastdpi service{}", ui::ellipsis()));
    let stopped = svc::stop(SERVICE_NAME, Duration::from_secs(30));
    spinner.finish();
    stopped.context("cannot stop the service")?;
    println!("{} stopped the fastdpi service", ui::mark(Glyph::Stop));
    Ok(())
}

fn status(ctx: &Ctx) -> anyhow::Result<()> {
    let state = svc::query(SERVICE_NAME).context("cannot query the service")?;
    let engine = crate::client::try_status();
    if ctx.json() {
        let json = serde_json::json!({
            "service": state_name(state),
            "engine": engine.as_ref().map(|(_, s)| s),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    let glyph = match state {
        ServiceState::Running => Glyph::On,
        ServiceState::NotInstalled | ServiceState::Stopped => Glyph::Off,
        _ => Glyph::Warn,
    };
    println!(
        "{} fastdpi service: {}",
        ui::mark(glyph),
        ui::bold(state_name(state))
    );
    if let Some((_, status)) = engine {
        println!("  {}", control::status_line(&status));
    }
    if state == ServiceState::NotInstalled {
        ui::hint("install it with `fastdpi service install` to start fastdpi at boot");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_command_line() {
        assert_eq!(service_args(None), ["service-run"]);
        assert_eq!(
            service_args(Some(std::path::Path::new(r"D:\fastdpi data"))),
            ["service-run", "--home", r"D:\fastdpi data"]
        );
        // What the SCM passes back must parse.
        let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(
            std::iter::once("fastdpi".to_owned())
                .chain(service_args(Some(std::path::Path::new("D:\\x")))),
        )
        .unwrap();
        assert!(matches!(cli.command, Some(crate::cli::Command::ServiceRun)));
        assert_eq!(
            cli.global.home.as_deref(),
            Some(std::path::Path::new("D:\\x"))
        );
    }
}
