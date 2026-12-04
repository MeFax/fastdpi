//! `fastdpi driver status|install|unload|remove`: the WinDivert driver.

use super::{download_driver, driver_error};
use crate::cli::DriverCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate::require_admin;
use crate::error::Failure;
use crate::ipc::Request;
use crate::ui::{self, Tone};
use fastdpi_sys::service::{self, ServiceState, WINDIVERT_SERVICE};
use fastdpi_windivert::driver;
use serde::Serialize;
use std::path::PathBuf;
use std::time::Duration;

const SERVICE_TIMEOUT: Duration = Duration::from_secs(15);

pub fn dispatch(ctx: &Ctx, command: DriverCommand) -> anyhow::Result<u8> {
    match command {
        DriverCommand::Status => status(ctx),
        DriverCommand::Install { from_zip } => install(ctx, from_zip),
        DriverCommand::Unload => unload(ctx),
        DriverCommand::Remove => remove(ctx),
    }
}

pub fn service_state_name(state: ServiceState) -> String {
    match state {
        ServiceState::NotInstalled => "not installed".into(),
        ServiceState::Stopped => "stopped".into(),
        ServiceState::StartPending => "starting".into(),
        ServiceState::StopPending => "stopping".into(),
        ServiceState::Running => "running".into(),
        ServiceState::Other(code) => format!("state {code}"),
    }
}

#[derive(Serialize)]
struct SearchDir {
    dir: PathBuf,
    present: bool,
}

#[derive(Serialize)]
pub struct DriverStatus {
    pub pinned_version: &'static str,
    search: Vec<SearchDir>,
    /// Directory the engine would load WinDivert from.
    pub located: Option<PathBuf>,
    pub verified: Option<bool>,
    pub verify_error: Option<String>,
    pub service: String,
}

pub fn driver_status(ctx: &Ctx) -> DriverStatus {
    let driver_dir = ctx.paths.driver_dir();
    let search = fastdpi_windivert::WinDivert::search_dirs(Some(&driver_dir))
        .into_iter()
        .map(|dir| SearchDir { present: driver::files_present(&dir), dir })
        .collect();
    let located = driver::locate(Some(&driver_dir));
    let (verified, verify_error) = match &located {
        Some(dir) => match driver::verify_files(dir) {
            Ok(()) => (Some(true), None),
            Err(e) => (Some(false), Some(e.to_string())),
        },
        None => (None, None),
    };
    let service = match service::query(WINDIVERT_SERVICE) {
        Ok(state) => service_state_name(state),
        Err(e) => format!("unknown ({e})"),
    };
    DriverStatus { pinned_version: driver::WINDIVERT_VERSION, search, located, verified, verify_error, service }
}

fn status(ctx: &Ctx) -> anyhow::Result<u8> {
    let status = driver_status(ctx);
    if ctx.json() {
        ui::print_json(&status)?;
        return Ok(0);
    }
    let p = ui::out();
    println!("{} {}", p.bold("WinDivert"), status.pinned_version);
    println!("  {}", p.dim("searched (first match is used):"));
    for dir in &status.search {
        let mark = if dir.present { p.mark(Tone::Ok) } else { p.dim("·") };
        println!("    {mark} {}", dir.dir.display());
    }
    match (&status.located, status.verified) {
        (Some(dir), Some(true)) => {
            println!("{} files in {} match the pinned release", p.mark(Tone::Ok), dir.display());
        }
        (Some(dir), _) => {
            println!(
                "{} files in {} differ from the pinned release: {}",
                p.mark(Tone::Warn),
                dir.display(),
                status.verify_error.as_deref().unwrap_or("unknown")
            );
        }
        (None, _) => {
            println!("{} driver files not found", p.mark(Tone::Bad));
            ui::tip("install them with `fastdpi driver install` (elevated)");
        }
    }
    let tone = if status.service == "running" { Tone::Ok } else { Tone::Info };
    println!("{} kernel driver service: {}", p.mark(tone), p.tone(tone, &status.service));
    Ok(0)
}

fn install(ctx: &Ctx, from_zip: Option<PathBuf>) -> anyhow::Result<u8> {
    require_admin("install the WinDivert driver")?;
    ctx.prepare_data_dir()?;
    let dir = ctx.paths.driver_dir();
    match &from_zip {
        Some(zip) => {
            if !zip.is_file() {
                return Err(Failure::new(format!("{}: no such file", zip.display())).into());
            }
            driver::install_from_zip(zip, &dir, true).map_err(driver_error)?;
        }
        None => download_driver(&dir)?,
    }
    driver::verify_files(&dir).map_err(driver_error)?;
    ui::success(format!("WinDivert {} installed in {}", driver::WINDIVERT_VERSION, dir.display()));
    Ok(0)
}

/// Stops the kernel driver: through the engine when one runs (it must close
/// its handles first), else directly.
fn stop_driver(ctx: &Ctx) -> anyhow::Result<bool> {
    if let Some(mut client) = Client::connect(&ctx.pipe)? {
        client.expect_status(&Request::Disable { unload: true })?;
        ui::note("the running engine was turned off to release the driver");
        return Ok(true);
    }
    service::stop(WINDIVERT_SERVICE, SERVICE_TIMEOUT).map_err(|e| {
        Failure::new(format!("cannot stop the WinDivert driver: {e}"))
            .hint("close other programs that use WinDivert (GoodbyeDPI, zapret, ...)")
            .into()
    })
}

fn unload(ctx: &Ctx) -> anyhow::Result<u8> {
    require_admin("unload the WinDivert driver")?;
    if stop_driver(ctx)? {
        ui::success("WinDivert driver unloaded");
    } else {
        ui::note("the WinDivert driver is not loaded");
    }
    Ok(0)
}

fn remove(ctx: &Ctx) -> anyhow::Result<u8> {
    require_admin("remove the WinDivert driver")?;
    let dir = ctx.paths.driver_dir();
    if !dir.join(driver::DLL_NAME).exists() && !dir.join(driver::SYS_NAME).exists() {
        ui::note(format!("no driver files in {}", dir.display()));
        return Ok(0);
    }
    // A running engine keeps WinDivert.dll loaded, so the files cannot go.
    if Client::connect(&ctx.pipe)?.is_some() {
        return Err(Failure::new("the fastdpi engine is running and uses the driver files")
            .hint("stop it first with `fastdpi stop` (or `fastdpi service stop`)")
            .into());
    }
    service::stop(WINDIVERT_SERVICE, SERVICE_TIMEOUT)
        .map_err(|e| Failure::new(format!("cannot stop the WinDivert driver: {e}")))?;
    driver::remove_files(&dir).map_err(driver_error)?;
    ui::success(format!("removed the driver files from {}", dir.display()));
    if let Some(other) = driver::locate(Some(&dir)) {
        ui::note(format!("WinDivert is still available from {}", other.display()));
    }
    Ok(0)
}
