//! Controlling the background engine: on, off, toggle, status, use,
//! reload, stop.

use crate::cli::{OffArgs, OnArgs};
use crate::client::Client;
use crate::cmdline;
use crate::ctx::Ctx;
use crate::error::{HintExt as _, hinted};
use crate::ipc::Request;
use crate::progress::Spinner;
use crate::runtime;
use crate::ui::{self, Glyph, Tone};
use anyhow::Context as _;
use fastdpi_engine::{EngineState, EngineStatus};
use fastdpi_sys::admin::{self, ElevatedWindow};
use fastdpi_sys::service::{self as svc, ServiceState};
use std::time::{Duration, Instant, SystemTime};

/// Name of fastdpi's own Windows service.
pub const SERVICE_NAME: &str = "fastdpi";

/// `● on`, `○ off`, `⏸ paused`, `✗ failed`, `■ stopped`.
pub fn state_badge(state: &EngineState) -> String {
    let (glyph, text, tone) = match state {
        EngineState::Running => (Glyph::On, "on", Tone::Ok),
        EngineState::Disabled => (Glyph::Off, "off", Tone::Dim),
        EngineState::Paused { .. } => (Glyph::Paused, "paused", Tone::Warn),
        EngineState::Failed { .. } => (Glyph::Fail, "failed", Tone::Bad),
        EngineState::Stopped => (Glyph::Stop, "stopped", Tone::Dim),
    };
    format!(
        "{} {}",
        ui::paint(ui::g(glyph), tone),
        ui::paint(ui::bold(text), tone)
    )
}

/// One-line summary: `● on · profile turkey · up 2h 13m`.
pub fn status_line(status: &EngineStatus) -> String {
    let mut line = format!(
        "{}{}profile {}",
        state_badge(&status.state),
        ui::sep(),
        ui::bold(&status.profile)
    );
    match &status.state {
        EngineState::Running => {
            line.push_str(&format!(
                "{}up {}",
                ui::sep(),
                ui::duration(status.uptime_secs)
            ));
        }
        EngineState::Disabled => {
            line.push_str(&format!(
                "{}{}",
                ui::sep(),
                ui::dim("traffic flows untouched")
            ));
        }
        EngineState::Paused { reason } => {
            line.push_str(&format!("{}{}", ui::sep(), ui::warn(reason)));
        }
        EngineState::Failed { error } => {
            line.push_str(&format!("{}{}", ui::sep(), ui::bad(error)));
        }
        EngineState::Stopped => {}
    }
    line
}

/// The detailed `fastdpi status` block.
pub fn status_details(status: &EngineStatus, client: Option<&Client>) -> String {
    let s = &status.stats;
    let sep = ui::sep();
    let w = 9;
    let mut out = String::new();
    out.push_str(&status_line(status));
    out.push('\n');
    out.push_str(&ui::kv(
        "traffic",
        format!(
            "{} diverted{sep}{} desynced{sep}{} dropped{sep}{} fakes{sep}{} dns redirects",
            ui::count(s.diverted),
            ui::count(s.desynced),
            ui::count(s.dropped),
            ui::count(s.fakes),
            ui::count(s.dns_redirected)
        ),
        w,
    ));
    out.push('\n');
    out.push_str(&ui::kv(
        "protocols",
        format!(
            "{} tls{sep}{} http{sep}{} quic{sep}{} voice",
            ui::count(s.tls),
            ui::count(s.http),
            ui::count(s.quic),
            ui::count(s.voice)
        ),
        w,
    ));
    out.push('\n');
    out.push_str(&ui::kv(
        "auto mode",
        format!(
            "{} ok{sep}{} failed{sep}{}{sep}{} learned hosts{sep}{} flows",
            ui::count(s.successes),
            ui::count(s.failures),
            ui::plural(
                usize::try_from(s.escalations).unwrap_or(usize::MAX),
                "escalation",
                "escalations"
            ),
            ui::count(s.learned_hosts),
            ui::count(s.tracked_flows)
        ),
        w,
    ));
    out.push('\n');
    if s.errors > 0 || s.panics > 0 {
        out.push_str(&ui::kv(
            "problems",
            ui::warn(format!(
                "{} errors{sep}{} panics (packets were passed unchanged)",
                s.errors, s.panics
            )),
            w,
        ));
        out.push('\n');
    }
    let plugins = if status.plugins.is_empty() {
        ui::dim("none")
    } else {
        status.plugins.join(", ")
    };
    out.push_str(&ui::kv("plugins", plugins, w));
    out.push('\n');
    out.push_str(&ui::kv("workers", format!("{}", status.workers), w));
    out.push('\n');
    if let Some(dll) = &status.windivert {
        out.push_str(&ui::kv("driver", ui::dim(dll), w));
        out.push('\n');
    }
    if let Some(c) = client {
        out.push_str(&ui::kv(
            "engine",
            ui::dim(format!(
                "fastdpi {}{sep}pid {}",
                c.daemon_version, c.daemon_pid
            )),
            w,
        ));
        out.push('\n');
    }
    out
}

/// Prints the friendly "not running" message (exit code stays 0).
fn print_not_running(ctx: &Ctx) {
    if ctx.json() {
        println!("{}", serde_json::json!({ "running": false }));
        return;
    }
    println!("{} fastdpi is not running", ui::mark(Glyph::Off));
    match svc::query(SERVICE_NAME) {
        Ok(ServiceState::Stopped) => ui::hint(
            "the fastdpi service is installed but stopped: `fastdpi service start` or `fastdpi on`",
        ),
        _ => ui::hint("start it with `fastdpi on`, or `fastdpi run` for a foreground session"),
    }
}

fn not_running_error(hint: &str) -> anyhow::Error {
    hinted(anyhow::anyhow!("fastdpi is not running"), hint)
}

pub fn status(ctx: &Ctx) -> anyhow::Result<()> {
    let Some(mut client) = Client::connect()? else {
        print_not_running(ctx);
        return Ok(());
    };
    let status = client.status()?;
    if ctx.json() {
        let json = serde_json::json!({
            "running": true,
            "engine": { "version": client.daemon_version, "pid": client.daemon_pid },
            "status": status,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    print!("{}", status_details(&status, Some(&client)));
    Ok(())
}

pub fn off(ctx: &Ctx, args: &OffArgs) -> anyhow::Result<()> {
    let Some(mut client) = Client::connect()? else {
        if args.unload {
            return super::driver::unload(ctx);
        }
        print_not_running(ctx);
        return Ok(());
    };
    let status = client.status_request(&Request::Disable {
        unload: args.unload,
    })?;
    println!("{}", status_line(&status));
    if args.unload {
        ui::say(format!(
            "{} WinDivert driver unloaded {} nothing of fastdpi is left in the kernel",
            ui::mark(Glyph::Ok),
            ui::g(Glyph::Sep)
        ));
    }
    ui::say(ui::note(&format!(
        "Turn it back on with {}.",
        ui::code("fastdpi on")
    )));
    Ok(())
}

pub fn toggle(ctx: &Ctx) -> anyhow::Result<()> {
    let Some(mut client) = Client::connect()? else {
        print_not_running(ctx);
        return Ok(());
    };
    let status = client.status_request(&Request::Toggle)?;
    println!("{}", status_line(&status));
    Ok(())
}

pub fn use_profile(ctx: &Ctx, profile: &str) -> anyhow::Result<()> {
    // Fail early (and with the local hints) on a profile that cannot load.
    ctx.load_profile(profile)?;
    let Some(mut client) = Client::connect()? else {
        return Err(not_running_error(&format!(
            "start it with this profile: `fastdpi on --profile {profile}`"
        )));
    };
    let status = client
        .status_request(&Request::Use {
            profile: profile.to_owned(),
        })
        .with_context(|| format!("cannot switch to profile '{profile}'"))?;
    ui::say(format!(
        "{} switched to profile {}",
        ui::mark(Glyph::Ok),
        ui::bold(profile)
    ));
    println!("{}", status_line(&status));
    Ok(())
}

pub fn reload(_ctx: &Ctx) -> anyhow::Result<()> {
    let Some(mut client) = Client::connect()? else {
        return Err(not_running_error("start it with `fastdpi on`"));
    };
    let status = client
        .status_request(&Request::Reload)
        .context("reload failed; the previous profile stays active")?;
    ui::say(format!(
        "{} reloaded profile {} and its plugins",
        ui::mark(Glyph::Ok),
        ui::bold(&status.profile)
    ));
    println!("{}", status_line(&status));
    Ok(())
}

pub fn stop(ctx: &Ctx) -> anyhow::Result<()> {
    let Some(mut client) = Client::connect()? else {
        print_not_running(ctx);
        return Ok(());
    };
    let pid = client.daemon_pid;
    client.ok_request(&Request::Shutdown)?;
    drop(client);
    let spinner = Spinner::start(format!("Stopping fastdpi{}", ui::ellipsis()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut gone = false;
    while Instant::now() < deadline {
        match Client::connect_to(fastdpi_sys::pipe::PIPE_NAME, Duration::from_millis(200)) {
            Ok(None) => {
                gone = true;
                break;
            }
            _ => std::thread::sleep(Duration::from_millis(150)),
        }
    }
    spinner.finish();
    if gone {
        println!("{} fastdpi stopped", ui::mark(Glyph::Stop));
        Ok(())
    } else {
        Err(hinted(
            anyhow::anyhow!("the engine (pid {pid}) is still shutting down"),
            "check again with `fastdpi status`",
        ))
    }
}

/// Starts the background engine (or enables a running one).
pub fn on(ctx: &Ctx, args: &OnArgs) -> anyhow::Result<()> {
    if let Some(mut client) = Client::connect()? {
        let mut status = client.status()?;
        if let Some(profile) = &args.profile
            && *profile != status.profile
        {
            ctx.load_profile(profile)?;
            status = client
                .status_request(&Request::Use {
                    profile: profile.clone(),
                })
                .with_context(|| format!("cannot switch to profile '{profile}'"))?;
        }
        // A pause is the anti-cheat guard at work: `on` must not override it.
        if !matches!(
            status.state,
            EngineState::Running | EngineState::Paused { .. }
        ) {
            status = client.status_request(&Request::Enable)?;
        }
        println!("{}", status_line(&status));
        return Ok(());
    }

    let profile = args
        .profile
        .clone()
        .unwrap_or_else(|| ctx.default_profile_name());
    ctx.load_profile(&profile)?;

    let launched = SystemTime::now();
    let driver_missing = fastdpi_windivert::driver::locate(Some(&ctx.paths.driver_dir())).is_none();
    let service_installed = matches!(
        svc::query(SERVICE_NAME),
        Ok(ServiceState::Stopped
            | ServiceState::StopPending
            | ServiceState::StartPending
            | ServiceState::Running)
    );
    if service_installed {
        start_service(ctx)?;
    } else {
        launch_daemon(ctx, &profile)?;
    }
    // The first start also downloads the driver files: allow for that.
    let timeout = Duration::from_secs(if driver_missing { 40 } else { 10 });
    let (mut client, mut status) = wait_for_engine(ctx, launched, timeout)?;
    if service_installed && status.profile != profile && args.profile.is_some() {
        status = client.status_request(&Request::Use {
            profile: profile.clone(),
        })?;
    }
    if !matches!(
        status.state,
        EngineState::Running | EngineState::Paused { .. }
    ) {
        status = client.status_request(&Request::Enable)?;
    }
    println!("{}", status_line(&status));
    ui::say(ui::note(&format!(
        "Turn it off with {}, follow it live with {}.",
        ui::code("fastdpi off"),
        ui::code("fastdpi logs")
    )));
    Ok(())
}

/// Starts the Windows service (through UAC when needed).
fn start_service(ctx: &Ctx) -> anyhow::Result<()> {
    if admin::is_elevated() {
        return svc::start(SERVICE_NAME, Duration::from_secs(20))
            .context("cannot start the fastdpi service");
    }
    let mut args: Vec<std::ffi::OsString> = vec!["service".into(), "start".into()];
    if let Some(home) = ctx.home_override() {
        args.push("--home".into());
        args.push(home.as_os_str().to_owned());
    }
    ui::say(format!(
        "{} Requesting administrator rights to start the fastdpi service{}",
        ui::mark(Glyph::Warn),
        ui::ellipsis()
    ));
    match admin::relaunch_elevated(&args, ElevatedWindow::Hidden, true) {
        Ok(Some(0) | None) => Ok(()),
        Ok(Some(code)) => Err(hinted(
            anyhow::anyhow!("starting the fastdpi service failed (exit code {code})"),
            "`fastdpi service status` and the Windows event log show the reason",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(hinted(
            anyhow::anyhow!("administrator rights were declined"),
            "accept the UAC prompt to start fastdpi",
        )),
        Err(e) => Err(anyhow::Error::new(e).context("cannot request administrator rights")),
    }
}

/// Launches `fastdpi daemon` in the background.
fn launch_daemon(ctx: &Ctx, profile: &str) -> anyhow::Result<()> {
    let args = cmdline::daemon_args(Some(profile), ctx.home_override());
    if admin::is_elevated() {
        admin::spawn_detached(&args).context("cannot start the background engine")?;
        return Ok(());
    }
    ui::say(format!(
        "{} Requesting administrator rights{}",
        ui::mark(Glyph::Warn),
        ui::ellipsis()
    ));
    match admin::relaunch_elevated(&args, ElevatedWindow::Hidden, false) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(hinted(
            anyhow::anyhow!("administrator rights were declined"),
            "fastdpi needs them to load the WinDivert driver; accept the UAC prompt",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Err(hinted(
            anyhow::anyhow!("the packet engine is only available on Windows"),
            "`fastdpi check` works on every platform",
        )),
        Err(e) => Err(anyhow::Error::new(e).context("cannot request administrator rights")),
    }
}

/// Polls the pipe until the engine answers, showing a spinner.
fn wait_for_engine(
    ctx: &Ctx,
    launched: SystemTime,
    timeout: Duration,
) -> anyhow::Result<(Client, EngineStatus)> {
    let spinner = Spinner::start(format!("Starting fastdpi{}", ui::ellipsis()));
    let deadline = Instant::now() + timeout;
    let error_file = runtime::startup_error_file(&ctx.paths);
    let mut last_error: Option<anyhow::Error> = None;
    loop {
        match Client::connect_to(fastdpi_sys::pipe::PIPE_NAME, Duration::from_millis(500)) {
            Ok(Some(mut client)) => match client.status() {
                Ok(status) => {
                    spinner.finish();
                    return Ok((client, status));
                }
                Err(e) => last_error = Some(e),
            },
            Ok(None) => {}
            Err(e) => last_error = Some(e),
        }
        if let Some((reason, hint)) = read_startup_error(&error_file, launched) {
            spinner.finish();
            let hint = hint.unwrap_or_else(|| {
                "run `fastdpi run` to watch the engine start in the foreground, or `fastdpi doctor`"
                    .to_owned()
            });
            return Err(hinted(
                anyhow::anyhow!("{reason}").context("the background engine failed to start"),
                hint,
            ));
        }
        if Instant::now() >= deadline {
            spinner.finish();
            let log = ctx.paths.logs_dir().join(crate::logging::LOG_FILE);
            let base = anyhow::anyhow!(
                "the background engine did not answer within {}s",
                timeout.as_secs()
            );
            let err = match last_error {
                Some(e) => base.context(format!("{e:#}")),
                None => base,
            };
            return Err(err).with_hint(|| {
                format!(
                    "see the log at {}, or try `fastdpi run` to watch it start",
                    log.display()
                )
            });
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

/// The daemon's start failure (message, hint), if written after `since`.
fn read_startup_error(
    path: &std::path::Path,
    since: SystemTime,
) -> Option<(String, Option<String>)> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    // File time granularity: allow a little slack.
    if modified + Duration::from_secs(2) < since {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut message = Vec::new();
    let mut hint = None;
    for line in text.lines() {
        match line.strip_prefix("hint: ") {
            Some(h) => hint = Some(h.trim().to_owned()),
            None if !line.trim().is_empty() => message.push(line.trim()),
            None => {}
        }
    }
    (!message.is_empty()).then(|| (message.join(" "), hint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_engine::Stats;

    fn status(state: EngineState) -> EngineStatus {
        EngineStatus {
            state,
            profile: "turkey".into(),
            uptime_secs: 7980,
            stats: Stats {
                diverted: 1234,
                errors: 1,
                ..Stats::default()
            },
            windivert: Some("C:\\x\\WinDivert.dll".into()),
            plugins: vec![],
            workers: 2,
        }
    }

    #[test]
    fn status_lines_without_color() {
        // The process-wide UI is plain in tests.
        assert_eq!(
            status_line(&status(EngineState::Running)),
            "* on | profile turkey | up 2h 13m"
        );
        assert_eq!(
            status_line(&status(EngineState::Disabled)),
            "o off | profile turkey | traffic flows untouched"
        );
        assert_eq!(
            status_line(&status(EngineState::Paused {
                reason: "EasyAntiCheat.exe is running".into()
            })),
            "= paused | profile turkey | EasyAntiCheat.exe is running"
        );
        assert!(
            status_line(&status(EngineState::Failed {
                error: "boom".into()
            }))
            .starts_with("x failed")
        );
    }

    #[test]
    fn details_mention_counters_and_problems() {
        let text = status_details(&status(EngineState::Running), None);
        assert!(text.contains("1,234 diverted"), "{text}");
        assert!(text.contains("problems"), "{text}");
        assert!(text.contains("WinDivert.dll"));
        assert!(text.contains("plugins    none") || text.contains("none"));
    }

    #[test]
    fn startup_error_file_must_be_fresh() {
        let dir = std::env::temp_dir().join(format!("fastdpi-starterr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("daemon-error.txt");
        let _ = std::fs::remove_file(&file);
        assert_eq!(read_startup_error(&file, SystemTime::now()), None);
        std::fs::write(
            &file,
            "WinDivert.dll not found\nhint: run `fastdpi driver install`\n",
        )
        .unwrap();
        assert_eq!(
            read_startup_error(&file, SystemTime::now() - Duration::from_secs(5)),
            Some((
                "WinDivert.dll not found".to_owned(),
                Some("run `fastdpi driver install`".to_owned())
            ))
        );
        assert_eq!(
            read_startup_error(&file, SystemTime::now() + Duration::from_secs(60)),
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
