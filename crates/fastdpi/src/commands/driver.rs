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
    /// The engine (always elevated) would load WinDivert from here.
    usable: bool,
    /// Why the files here are not used (absent when usable or missing).
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

#[derive(Serialize)]
pub struct DriverStatus {
    pub pinned_version: &'static str,
    search: Vec<SearchDir>,
    /// Directory the engine would load WinDivert from: the first one whose
    /// files match the pinned hashes and that only administrators can
    /// change.
    pub located: Option<PathBuf>,
    /// The first directory that has files the engine would refuse.
    pub rejected: Option<Rejected>,
    pub service: String,
}

#[derive(Serialize)]
pub struct Rejected {
    pub dir: PathBuf,
    pub problem: String,
}

pub fn driver_status(ctx: &Ctx) -> DriverStatus {
    let driver_dir = ctx.paths.driver_dir();
    // What the engine does: it always runs elevated.
    let candidates = driver::candidates(Some(&driver_dir), driver::Trust::Protected);
    let located = candidates.iter().find(|(_, verdict)| verdict.is_ok()).map(|(dir, _)| dir.clone());
    let rejected = candidates.iter().find_map(|(dir, verdict)| match verdict {
        Err(driver::Rejection::Missing) | Ok(()) => None,
        Err(rejection) => Some(Rejected { dir: dir.clone(), problem: rejection.to_string() }),
    });
    let search = candidates
        .into_iter()
        .map(|(dir, verdict)| SearchDir {
            present: driver::files_present(&dir),
            usable: verdict.is_ok(),
            problem: match verdict {
                Err(driver::Rejection::Missing) | Ok(()) => None,
                Err(rejection) => Some(rejection.to_string()),
            },
            dir,
        })
        .collect();
    let service = match service::query(WINDIVERT_SERVICE) {
        Ok(state) => service_state_name(state),
        Err(e) => format!("unknown ({e})"),
    };
    DriverStatus { pinned_version: driver::WINDIVERT_VERSION, search, located, rejected, service }
}

fn status(ctx: &Ctx) -> anyhow::Result<u8> {
    let status = driver_status(ctx);
    if ctx.json() {
        ui::print_json(&status)?;
        return Ok(0);
    }
    let p = ui::out();
    println!("{} {}", p.bold("WinDivert"), status.pinned_version);
    println!("  {}", p.dim("searched (the first usable folder is used):"));
    for dir in &status.search {
        let mark = match (dir.usable, dir.present) {
            (true, _) => p.mark(Tone::Ok),
            (false, true) => p.mark(Tone::Warn),
            (false, false) => p.dim("·"),
        };
        println!("    {mark} {}", dir.dir.display());
        if let Some(problem) = &dir.problem {
            println!("      {}", p.dim(problem));
        }
    }
    match (&status.located, &status.rejected) {
        (Some(dir), _) => println!(
            "{} files in {} match the pinned release and only administrators can change them",
            p.mark(Tone::Ok),
            dir.display()
        ),
        (None, Some(rejected)) => {
            println!(
                "{} the engine will not load the files in {}: {}",
                p.mark(Tone::Warn),
                rejected.dir.display(),
                rejected.problem
            );
            ui::tip("install them into the protected data directory with `fastdpi driver install` (elevated)");
        }
        (None, None) => {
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
    ctx.prepare_data_dir()?;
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
    if let Some(other) = driver::locate(Some(&dir), driver::Trust::Protected) {
        ui::note(format!("WinDivert is still available from {}", other.display()));
    }
    Ok(0)
}
