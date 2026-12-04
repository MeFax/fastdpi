//! `fastdpi driver …`: the WinDivert driver files and service.

use crate::cli::DriverCommand;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::hinted;
use crate::ipc::Request;
use crate::progress::ProgressBar;
use crate::ui::{self, Glyph};
use fastdpi_config::Paths;
use fastdpi_sys::service::{self as svc, ServiceState, WINDIVERT_SERVICE};
use fastdpi_windivert::driver::{self, DriverError, WINDIVERT_VERSION};
use std::path::Path;
use std::time::Duration;

pub fn run(ctx: &Ctx, cmd: &DriverCommand) -> anyhow::Result<()> {
    match cmd {
        DriverCommand::Status => status(ctx),
        DriverCommand::Install { from_zip } => install(ctx, from_zip.as_deref()),
        DriverCommand::Unload => unload(ctx),
        DriverCommand::Remove => remove(ctx),
    }
}

/// Human name of a service state.
pub fn state_name(state: ServiceState) -> String {
    match state {
        ServiceState::NotInstalled => "not installed".into(),
        ServiceState::Stopped => "stopped".into(),
        ServiceState::StartPending => "starting".into(),
        ServiceState::StopPending => "stopping".into(),
        ServiceState::Running => "running".into(),
        ServiceState::Other(n) => format!("state {n}"),
    }
}

fn status(ctx: &Ctx) -> anyhow::Result<()> {
    let extra = ctx.paths.driver_dir();
    let located = driver::locate(Some(&extra));
    let searched = fastdpi_windivert::WinDivert::search_dirs(Some(&extra));
    let service = svc::query(WINDIVERT_SERVICE);
    if ctx.json() {
        let json = serde_json::json!({
            "version": WINDIVERT_VERSION,
            "files": located.as_ref().map(|p| p.display().to_string()),
            "searched": searched.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "service": service.as_ref().map(|s| state_name(*s)).unwrap_or_else(|e| format!("unknown: {e}")),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    println!("{} {}", ui::bold("WinDivert"), WINDIVERT_VERSION);
    match &located {
        Some(dir) => println!(
            "{}",
            ui::kv(
                "files",
                format!("{} {}", ui::mark(Glyph::Ok), dir.display()),
                7
            )
        ),
        None => {
            println!(
                "{}",
                ui::kv("files", format!("{} not found", ui::mark(Glyph::Fail)), 7)
            );
            for dir in &searched {
                println!(
                    "           {}",
                    ui::dim(format!("searched {}", dir.display()))
                );
            }
        }
    }
    let service_text = match service {
        Ok(ServiceState::Running) => {
            format!("{} running (kernel driver loaded)", ui::mark(Glyph::On))
        }
        Ok(ServiceState::NotInstalled | ServiceState::Stopped) => {
            format!("{} not loaded", ui::mark(Glyph::Off))
        }
        Ok(other) => format!("{} {}", ui::mark(Glyph::Warn), state_name(other)),
        Err(e) => format!("{} unknown ({e})", ui::mark(Glyph::Warn)),
    };
    println!("{}", ui::kv("service", service_text, 7));
    if located.is_none() {
        ui::hint(
            "install it with `fastdpi driver install` (downloads the official, checksum-verified release)",
        );
    }
    Ok(())
}

/// Turns a driver error into a hinted one.
fn driver_error(e: DriverError) -> anyhow::Error {
    let hint = match &e {
        DriverError::Download(_) => {
            "check the internet connection, or download WinDivert-2.2.2-A.zip yourself and run `fastdpi driver install --from-zip <file>`"
        }
        DriverError::Checksum { .. } => {
            "the file is not the official WinDivert 2.2.2 release; download it again from https://github.com/basil00/WinDivert/releases"
        }
        DriverError::Io { source, .. } if matches!(source.raw_os_error(), Some(225 | 226)) => {
            "antivirus software blocked WinDivert (it is often flagged as a hacking tool); allow it in your antivirus, then retry"
        }
        DriverError::Io { .. } => "check that no other program uses the driver files, then retry",
        DriverError::Archive(_) => "the zip is damaged or not a WinDivert release",
        DriverError::WinDivert(_) => "`fastdpi doctor` checks the driver setup",
    };
    hinted(e, hint)
}

/// Downloads the driver files into the data directory when no copy is
/// found. `interactive` shows a progress bar.
pub fn ensure_installed(paths: &Paths, interactive: bool) -> anyhow::Result<()> {
    let dir = paths.driver_dir();
    if driver::locate(Some(&dir)).is_some() {
        return Ok(());
    }
    tracing::info!("WinDivert driver files not found; downloading {WINDIVERT_VERSION}");
    if interactive {
        ui::say(format!(
            "{} WinDivert driver files not found {} downloading the official {} release{}",
            ui::mark(Glyph::Warn),
            ui::g(Glyph::Sep),
            WINDIVERT_VERSION,
            ui::ellipsis()
        ));
    }
    download(&dir, interactive)?;
    if interactive {
        ui::say(format!(
            "{} installed WinDivert {} {} {}",
            ui::mark(Glyph::Ok),
            WINDIVERT_VERSION,
            ui::g(Glyph::Arrow),
            ui::dim(dir.display())
        ));
    }
    Ok(())
}

fn download(dir: &Path, interactive: bool) -> anyhow::Result<()> {
    let mut bar = ProgressBar::new(format!("  WinDivert {WINDIVERT_VERSION}"));
    let result = driver::install(dir, &mut |done, total| {
        if interactive {
            bar.update(done, total);
        }
    });
    bar.finish();
    result.map_err(driver_error)
}

fn install(ctx: &Ctx, from_zip: Option<&Path>) -> anyhow::Result<()> {
    elevate::ensure(ctx, "fastdpi driver install")?;
    let dir = ctx.paths.driver_dir();
    match from_zip {
        Some(zip) => {
            driver::install_from_zip(zip, &dir, true).map_err(driver_error)?;
        }
        None => {
            ui::say(format!(
                "Downloading WinDivert {WINDIVERT_VERSION} {} SHA-256 pinned{}",
                ui::g(Glyph::Sep),
                ui::ellipsis()
            ));
            download(&dir, true)?;
        }
    }
    println!(
        "{} installed WinDivert {} {} {}",
        ui::mark(Glyph::Ok),
        WINDIVERT_VERSION,
        ui::g(Glyph::Arrow),
        ui::dim(dir.display())
    );
    Ok(())
}

/// Stops the WinDivert service (through the engine when it runs).
pub fn unload(ctx: &Ctx) -> anyhow::Result<()> {
    if let Some(mut client) = Client::connect()? {
        client.status_request(&Request::Disable { unload: true })?;
        println!(
            "{} bypass off and WinDivert driver unloaded",
            ui::mark(Glyph::Ok)
        );
        return Ok(());
    }
    match svc::query(WINDIVERT_SERVICE) {
        Ok(ServiceState::NotInstalled | ServiceState::Stopped) => {
            println!(
                "{} the WinDivert driver is not loaded",
                ui::mark(Glyph::Off)
            );
            return Ok(());
        }
        Ok(_) => {}
        Err(e) => tracing::debug!("cannot query the WinDivert service: {e}"),
    }
    elevate::ensure(ctx, "unloading the driver")?;
    match svc::stop(WINDIVERT_SERVICE, Duration::from_secs(10)) {
        Ok(true) => println!("{} WinDivert driver unloaded", ui::mark(Glyph::Ok)),
        Ok(false) => println!(
            "{} the WinDivert driver is not loaded",
            ui::mark(Glyph::Off)
        ),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            return Err(hinted(
                anyhow::anyhow!("the WinDivert driver did not stop within 10s"),
                "another program (GoodbyeDPI, zapret, ...) may still use it; close it and retry",
            ));
        }
        Err(e) => return Err(anyhow::Error::new(e).context("cannot stop the WinDivert service")),
    }
    Ok(())
}

fn remove(ctx: &Ctx) -> anyhow::Result<()> {
    elevate::ensure(ctx, "fastdpi driver remove")?;
    if Client::connect()?.is_some() {
        crate::bail_hint!(
            "stop it first with `fastdpi stop`",
            "the engine is running and uses the driver"
        );
    }
    if matches!(svc::query(WINDIVERT_SERVICE), Ok(ServiceState::Running)) {
        let _ = svc::stop(WINDIVERT_SERVICE, Duration::from_secs(10));
    }
    let dir = ctx.paths.driver_dir();
    driver::remove_files(&dir).map_err(driver_error)?;
    println!(
        "{} removed the driver files from {}",
        ui::mark(Glyph::Ok),
        ui::dim(dir.display())
    );
    if let Some(other) = driver::locate(None) {
        ui::warning(format!(
            "another copy remains in {} (next to the executable)",
            other.display()
        ));
    }
    Ok(())
}
