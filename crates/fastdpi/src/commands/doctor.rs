//! `fastdpi doctor`: one line per common problem.

use crate::client::Client;
use crate::ctx::Ctx;
use crate::ui::{self, Tone};
use fastdpi_config::GeneralConfig;
use fastdpi_engine::{EngineState, EngineStatus};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub check: &'static str,
    pub level: Level,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

fn finding(check: &'static str, level: Level, detail: impl Into<String>, hint: Option<&str>) -> Finding {
    Finding { check, level, detail: detail.into(), hint: hint.map(str::to_string) }
}

/// Executables of tools that also intercept packets with WinDivert.
pub fn is_conflicting_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "goodbyedpi.exe" || lower == "winws.exe" || lower.starts_with("zapret") || lower.starts_with("spoofdpi")
}

pub fn run_checks(ctx: &Ctx) -> Vec<Finding> {
    let mut findings = Vec::new();
    let elevated = fastdpi_sys::admin::is_elevated();

    findings.push(if elevated {
        finding("elevation", Level::Ok, "running as administrator", None)
    } else {
        finding(
            "elevation",
            Level::Warn,
            "not elevated (on/run/auto ask for administrator rights)",
            Some("fine for check and status; the engine itself needs administrator rights"),
        )
    });
    findings.push(install_location(elevated));

    let driver = super::driver::driver_status(ctx);
    findings.push(match (&driver.located, &driver.rejected) {
        (Some(dir), _) => finding(
            "windivert",
            Level::Ok,
            format!("WinDivert {} in {} (hash verified, admin-only folder)", driver.pinned_version, dir.display()),
            None,
        ),
        (None, Some(rejected)) => finding(
            "windivert",
            Level::Warn,
            format!("the engine will not load the WinDivert files in {}: {}", rejected.dir.display(), rejected.problem),
            Some("install them into the protected data directory with `fastdpi driver install` (elevated)"),
        ),
        (None, None) => finding(
            "windivert",
            Level::Fail,
            "WinDivert driver files not found",
            Some("run `fastdpi driver install` (or just `fastdpi on`)"),
        ),
    });

    findings.push(if driver.service.starts_with("unknown") {
        finding("driver service", Level::Warn, format!("WinDivert service {}", driver.service), None)
    } else {
        let detail = match driver.service.as_str() {
            "running" => "WinDivert kernel driver loaded".to_string(),
            "not installed" => "WinDivert kernel driver not installed yet (installed on first start)".to_string(),
            other => format!("WinDivert kernel driver {other}"),
        };
        match driver.service_image.as_ref().and_then(|image| image.problem.as_deref()) {
            Some(problem) => finding(
                "driver service",
                Level::Warn,
                format!("{detail}; the engine will not open WinDivert: {problem}"),
                Some(
                    "close the program that registered it (GoodbyeDPI, zapret, ...), then run `fastdpi driver remove` \
                     (elevated)",
                ),
            ),
            None => finding("driver service", Level::Ok, detail, None),
        }
    });
    findings.push(service_registration());

    let root = &ctx.paths.root;
    findings.push(if !root.is_dir() {
        finding(
            "data directory",
            Level::Warn,
            format!("{} does not exist yet", root.display()),
            Some("it is created by `fastdpi on`, `run` or `driver install`"),
        )
    } else if fastdpi_sys::fsacl::can_write(root) {
        finding("data directory", Level::Ok, format!("{} is writable", root.display()), None)
    } else if elevated {
        finding("data directory", Level::Fail, format!("{} is not writable", root.display()), None)
    } else {
        finding(
            "data directory",
            Level::Warn,
            format!("{} is read-only for this user", root.display()),
            Some("expected: it is protected; change profiles and plugins from an elevated terminal"),
        )
    });

    // What the next elevated start would have to repair (or refuse).
    // A `--home` directory may be refused outright (see `prepare_data_dir`).
    let refused = (elevated && ctx.home_explicit && root.is_dir())
        .then(|| crate::ctx::check_chosen_home(root).err())
        .flatten()
        .map(|e| crate::error::report(&e));
    if let Some(refusal) = refused {
        findings.push(finding("data security", Level::Fail, refusal.message, refusal.hint.as_deref()));
    } else if elevated && root.is_dir() {
        findings.push(match fastdpi_sys::datadir::audit(root, &crate::datadir::LAYOUT) {
            Ok(problems) if problems.is_empty() => finding(
                "data security",
                Level::Ok,
                "only administrators can change the data directory; state and logs are private to them",
                None,
            ),
            Ok(problems) => finding(
                "data security",
                Level::Warn,
                match problems.len() {
                    1 => problems[0].to_string(),
                    n => format!("{} (and {} more)", problems[0], n - 1),
                },
                Some(
                    "the next elevated start (`fastdpi on`, `run`, `service install`) repairs it, or refuses to start",
                ),
            ),
            Err(e) => finding("data security", Level::Fail, format!("cannot check {}: {e}", root.display()), None),
        });
    }

    // What a rebuild quarantined stays until an administrator reviews it.
    if let Some(warning) = crate::datadir::quarantine_warning(root) {
        findings.push(finding("quarantine", Level::Warn, warning, Some(crate::datadir::QUARANTINE_ADVICE)));
    }

    let config_path = ctx.paths.config_file();
    let config = GeneralConfig::load(&config_path);
    findings.push(match &config {
        Ok(_) if config_path.is_file() => {
            finding("config", Level::Ok, format!("{} parses", config_path.display()), None)
        }
        Ok(_) => finding("config", Level::Ok, "no config.toml (defaults in use)", None),
        Err(e) => {
            finding("config", Level::Fail, e.to_string(), Some("fix the file or delete it to go back to the defaults"))
        }
    });

    let default =
        config.as_ref().map(|c| c.default_profile.clone()).unwrap_or_else(|_| fastdpi_config::DEFAULT_PROFILE.into());
    let store = ctx.store();
    findings.push(match store.load(&default).and_then(|p| p.validate()) {
        Ok(warnings) if warnings.is_empty() => {
            finding("default profile", Level::Ok, format!("profile '{default}' loads"), None)
        }
        Ok(warnings) => finding(
            "default profile",
            Level::Warn,
            format!("profile '{default}' loads with warnings: {}", warnings.join("; ")),
            None,
        ),
        Err(e) => finding(
            "default profile",
            Level::Fail,
            format!("profile '{default}': {e}"),
            Some("fix it (`fastdpi profile validate`) or pick another (`fastdpi profile default NAME`)"),
        ),
    });
    // The profile `on` resumes, when it is not the default one.
    if let Ok(config) = &config {
        let next = config.next_profile_in(&store);
        if next.resumed {
            findings.push(finding(
                "last profile",
                Level::Ok,
                format!("profile '{}' loads; `fastdpi on` resumes it", next.name),
                None,
            ));
        } else if let Some((last, why)) = next.skipped {
            findings.push(finding(
                "last profile",
                Level::Warn,
                format!("the last used profile '{last}' does not load ({why}); `fastdpi on` starts '{default}'"),
                Some("fix it, or forget it with `fastdpi profile default NAME`"),
            ));
        }
    }

    findings.push(match Client::connect(&ctx.pipe) {
        Ok(Some(mut client)) => match client.status() {
            Ok(status) => engine_finding(client.daemon_pid, &status),
            Err(e) => finding("engine", Level::Warn, format!("running but not answering: {e:#}"), None),
        },
        Ok(None) => finding("engine", Level::Ok, "not running", None),
        Err(e) => finding("engine", Level::Warn, format!("cannot reach it: {e:#}"), None),
    });

    let conflicts: Vec<String> = fastdpi_sys::process::list()
        .into_iter()
        .filter(|p| is_conflicting_tool(&p.name))
        .map(|p| format!("{} (pid {})", p.name, p.pid))
        .collect();
    findings.push(if conflicts.is_empty() {
        finding("conflicts", Level::Ok, "no other DPI bypass tools running", None)
    } else {
        finding(
            "conflicts",
            Level::Warn,
            format!("also running: {}", conflicts.join(", ")),
            Some("two tools rewriting the same packets break each other; stop the other one"),
        )
    });

    findings
}

/// The running engine's state: a failed engine is a failure, one that
/// stopped a warning.
fn engine_finding(pid: u32, status: &EngineStatus) -> Finding {
    let what = format!("pid {}, profile {}", pid, status.profile);
    match &status.state {
        EngineState::Failed { error } => finding(
            "engine",
            Level::Fail,
            format!("failed: {error} ({what})"),
            Some("see the engine log; `fastdpi stop` then `fastdpi on` starts it again"),
        ),
        EngineState::Stopped => finding(
            "engine",
            Level::Warn,
            format!("stopped but still answering ({what})"),
            Some("start it again with `fastdpi on`"),
        ),
        state => finding("engine", Level::Ok, format!("running ({what}, {})", ui::state_name(state)), None),
    }
}

const HINT_LOCATION: &str =
    r"move fastdpi.exe to %ProgramFiles%\fastdpi (see Installing in the README), or use `fastdpi service install`";

/// Whether accounts other than administrators can change the running
/// executable, which on/run/auto (and the daemon) run with administrator
/// rights: they could take those rights over.
fn install_location(elevated: bool) -> Finding {
    let Ok(exe) = std::env::current_exe() else {
        return finding("install location", Level::Warn, "cannot locate the running executable", None);
    };
    match fastdpi_sys::fsacl::writable_by_non_admins(&exe) {
        Ok(None) => {
            finding("install location", Level::Ok, format!("only administrators can change {}", exe.display()), None)
        }
        Ok(Some(exposure)) => {
            let detail = if elevated {
                format!("running as administrator from a folder other accounts can change: {exposure}")
            } else {
                format!("on, run and auto run this file as administrator, but other accounts can change it: {exposure}")
            };
            finding("install location", Level::Warn, detail, Some(HINT_LOCATION))
        }
        Err(e) => finding(
            "install location",
            Level::Warn,
            format!("cannot check who can change {}: {e}", exe.display()),
            None,
        ),
    }
}

/// The binary an installed fastdpi service runs as SYSTEM must not be
/// changeable by other accounts (services installed by older versions ran
/// the binary wherever it was unpacked).
fn service_registration() -> Finding {
    let line = match fastdpi_sys::service::command_line(super::service::SERVICE_NAME) {
        Ok(Some(line)) => line,
        Ok(None) => return finding("fastdpi service", Level::Ok, "not installed", None),
        Err(e) => {
            return finding("fastdpi service", Level::Warn, format!("cannot read its configuration: {e}"), None);
        }
    };
    let program = fastdpi_sys::service::program_path(&line);
    match fastdpi_sys::fsacl::writable_by_non_admins(&program) {
        Ok(None) => finding(
            "fastdpi service",
            Level::Ok,
            format!("runs {}, which only administrators can change", program.display()),
            None,
        ),
        Ok(Some(exposure)) => finding(
            "fastdpi service",
            Level::Fail,
            format!("runs {} as SYSTEM, but other accounts can change it: {exposure}", program.display()),
            Some("reinstall it from an elevated terminal: `fastdpi service uninstall`, then `fastdpi service install`"),
        ),
        Err(e) => finding(
            "fastdpi service",
            Level::Warn,
            format!("cannot check who can change {}: {e}", program.display()),
            None,
        ),
    }
}

pub fn doctor(ctx: &Ctx) -> anyhow::Result<u8> {
    let findings = run_checks(ctx);
    let failed = findings.iter().any(|f| f.level == Level::Fail);
    if ctx.json() {
        ui::print_json(&findings)?;
    } else {
        let p = ui::out();
        for f in &findings {
            let tone = match f.level {
                Level::Ok => Tone::Ok,
                Level::Warn => Tone::Warn,
                Level::Fail => Tone::Bad,
            };
            println!("{} {} {}", p.mark(tone), p.bold(format!("{:<16}", f.check)), f.detail);
            if let Some(hint) = &f.hint {
                println!("  {} {}", " ".repeat(16), p.dim(hint));
            }
        }
        let log = ctx.logs_dir().join(crate::logging::LOG_FILE);
        if log.is_file() {
            println!("{}", p.dim(format!("engine log: {}", log.display())));
        }
    }
    Ok(if failed { crate::error::EXIT_ERROR } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_engine_is_a_failure() {
        let status = |state| EngineStatus {
            state,
            profile: "default".into(),
            uptime_secs: 1,
            stats: fastdpi_engine::Stats::default(),
            windivert: None,
            plugins: vec![],
            workers: 1,
        };
        let failed = engine_finding(7, &status(EngineState::Failed { error: "no handle".into() }));
        assert_eq!(failed.level, Level::Fail);
        assert!(failed.detail.contains("no handle") && failed.hint.is_some(), "{failed:?}");
        assert_eq!(engine_finding(7, &status(EngineState::Stopped)).level, Level::Warn);
        for state in [EngineState::Running, EngineState::Disabled, EngineState::Paused { reason: "x".into() }] {
            let ok = engine_finding(7, &status(state));
            assert_eq!(ok.level, Level::Ok);
            assert!(ok.detail.starts_with("running (pid 7, profile default, "), "{ok:?}");
        }
    }

    #[test]
    fn conflicting_tools() {
        for name in ["goodbyedpi.exe", "GoodbyeDPI.exe", "winws.exe", "zapret-discord.exe", "SpoofDPI.exe", "spoofdpi"]
        {
            assert!(is_conflicting_tool(name), "{name}");
        }
        for name in ["fastdpi.exe", "chrome.exe", "winword.exe"] {
            assert!(!is_conflicting_tool(name), "{name}");
        }
    }
}
