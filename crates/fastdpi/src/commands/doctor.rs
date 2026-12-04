//! `fastdpi doctor`: one line per common problem.

use crate::client::Client;
use crate::ctx::Ctx;
use crate::ui::{self, Tone};
use fastdpi_config::GeneralConfig;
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

    let driver = super::driver::driver_status(ctx);
    findings.push(match (&driver.located, driver.verified) {
        (Some(dir), Some(true)) => finding(
            "windivert",
            Level::Ok,
            format!("WinDivert {} in {} (hash verified)", driver.pinned_version, dir.display()),
            None,
        ),
        (Some(dir), _) => finding(
            "windivert",
            Level::Warn,
            format!(
                "WinDivert files in {} are not the pinned {} release: {}",
                dir.display(),
                driver.pinned_version,
                driver.verify_error.as_deref().unwrap_or("unknown")
            ),
            Some("replace them with `fastdpi driver install`"),
        ),
        (None, _) => finding(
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
        finding("driver service", Level::Ok, detail, None)
    });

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

    let default = config.as_ref().map(|c| c.default_profile.clone()).unwrap_or_else(|_| "default".into());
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

    findings.push(match Client::connect(&ctx.pipe) {
        Ok(Some(mut client)) => match client.status() {
            Ok(status) => finding(
                "engine",
                Level::Ok,
                format!(
                    "running (pid {}, profile {}, {})",
                    client.daemon_pid,
                    status.profile,
                    ui::state_name(&status.state)
                ),
                None,
            ),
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
