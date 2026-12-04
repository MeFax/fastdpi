//! `fastdpi doctor`: a checklist of everything that commonly goes wrong.

use super::control::SERVICE_NAME;
use super::driver::state_name;
use crate::client;
use crate::ctx::Ctx;
use crate::error::Exit;
use crate::sysinfo;
use crate::ui::{self, Glyph, Tone};
use fastdpi_sys::service::{self as svc, ServiceState, WINDIVERT_SERVICE};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Ok,
    /// Neutral fact.
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub level: Level,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl Check {
    fn new(name: &'static str, level: Level, detail: impl Into<String>) -> Check {
        Check {
            name,
            level,
            detail: detail.into(),
            hint: None,
        }
    }
    fn hint(mut self, hint: impl Into<String>) -> Check {
        self.hint = Some(hint.into());
        self
    }
}

/// DPI tools that also divert packets and fight with fastdpi.
const CONFLICTING: &[(&str, &str)] = &[
    ("goodbyedpi", "GoodbyeDPI"),
    ("winws", "zapret (winws)"),
    ("zapret", "zapret"),
    ("ciadpi", "ByeDPI"),
    ("byedpi", "ByeDPI"),
    ("nfqws", "zapret (nfqws)"),
    ("tpws", "zapret (tpws)"),
    ("spoofdpi", "SpoofDPI"),
    ("powertunnel", "PowerTunnel"),
    ("green-tunnel", "GreenTunnel"),
];

/// VPN clients: their traffic is encrypted before fastdpi sees it.
const VPNS: &[(&str, &str)] = &[
    ("warp-svc", "Cloudflare WARP"),
    ("openvpn", "OpenVPN"),
    ("wireguard", "WireGuard"),
    ("nordvpn", "NordVPN"),
    ("protonvpn", "Proton VPN"),
    ("expressvpn", "ExpressVPN"),
    ("outline", "Outline"),
    ("v2rayn", "v2rayN"),
    ("xray", "Xray"),
    ("sing-box", "sing-box"),
    ("hiddify", "Hiddify"),
    ("amneziavpn", "AmneziaVPN"),
];

/// Matches a process name against prefix rules (`zapret` matches
/// `zapret-gui.exe`); returns the product name.
pub fn classify(process: &str, rules: &[(&str, &'static str)]) -> Option<&'static str> {
    let name = process.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    rules
        .iter()
        .find(|(prefix, _)| stem.starts_with(prefix))
        .map(|(_, product)| *product)
}

fn check_windows() -> Check {
    match sysinfo::windows_version() {
        Some(v) if v.build >= 7601 => Check::new("windows", Level::Ok, v.label()),
        Some(v) => Check::new("windows", Level::Fail, v.label())
            .hint("WinDivert needs Windows 7 SP1 or newer (x64)"),
        None if cfg!(windows) => Check::new("windows", Level::Warn, "version unknown"),
        None => Check::new("windows", Level::Fail, "not Windows")
            .hint("the packet engine needs Windows; `fastdpi check` works everywhere"),
    }
}

fn check_elevation() -> Check {
    if fastdpi_sys::admin::is_elevated() {
        Check::new("elevation", Level::Ok, "administrator")
    } else {
        Check::new(
            "elevation",
            Level::Info,
            "standard user (fastdpi asks for administrator rights when needed)",
        )
    }
}

fn check_data_dir(ctx: &Ctx) -> Check {
    let root = ctx.paths.root();
    if !root.is_dir() {
        return Check::new(
            "data dir",
            Level::Info,
            format!("{} (created on first start)", root.display()),
        );
    }
    let writable = fastdpi_sys::fsacl::can_write(root);
    let detail = if writable {
        format!("{} (writable)", root.display())
    } else {
        format!(
            "{} (protected: changes need administrator rights)",
            root.display()
        )
    };
    Check::new("data dir", Level::Ok, detail)
}

fn check_config(ctx: &Ctx) -> (Check, fastdpi_config::GeneralConfig) {
    let path = ctx.paths.config_file();
    match fastdpi_config::GeneralConfig::load(&path) {
        Ok(c) => {
            let detail = if path.is_file() {
                format!("{} (default profile {})", path.display(), c.default_profile)
            } else {
                format!("defaults (default profile {})", c.default_profile)
            };
            (Check::new("config", Level::Ok, detail), c)
        }
        Err(e) => (
            Check::new("config", Level::Fail, e.to_string())
                .hint(format!("fix or delete {}", path.display())),
            fastdpi_config::GeneralConfig::default(),
        ),
    }
}

fn check_driver_files(ctx: &Ctx) -> Check {
    let Some(dir) = fastdpi_windivert::driver::locate(Some(&ctx.paths.driver_dir())) else {
        return Check::new(
            "driver files",
            Level::Fail,
            "WinDivert.dll / WinDivert64.sys not found",
        )
        .hint("`fastdpi driver install` (also done automatically on first start)");
    };
    let dll = dir.join(fastdpi_windivert::driver::DLL_NAME);
    match std::fs::File::open(&dll) {
        Ok(_) => Check::new("driver files", Level::Ok, dir.display().to_string()),
        Err(e) if matches!(e.raw_os_error(), Some(225 | 226)) => Check::new(
            "driver files",
            Level::Fail,
            format!("{} is blocked by antivirus", dll.display()),
        )
        .hint("WinDivert is often flagged as a hacking tool; allow it in your antivirus"),
        Err(e) => Check::new(
            "driver files",
            Level::Warn,
            format!("{}: {e}", dll.display()),
        ),
    }
}

fn check_service(name: &'static str, service: &str, required: bool) -> Check {
    match svc::query(service) {
        Ok(ServiceState::Running) => Check::new(name, Level::Ok, "running"),
        Ok(state) if required => Check::new(name, Level::Fail, state_name(state)).hint(format!(
            "start it: `sc start {service}` (WinDivert needs the Base Filtering Engine)"
        )),
        Ok(ServiceState::NotInstalled | ServiceState::Stopped) => {
            Check::new(name, Level::Info, "not loaded")
        }
        Ok(state) => Check::new(name, Level::Warn, state_name(state)),
        Err(e) => Check::new(name, Level::Warn, format!("cannot query: {e}")),
    }
}

fn check_processes() -> (Check, Check) {
    let procs = fastdpi_sys::process::list();
    let mut conflicts: Vec<String> = Vec::new();
    let mut vpns: Vec<String> = Vec::new();
    for p in &procs {
        if let Some(product) = classify(&p.name, CONFLICTING) {
            let item = format!("{product} ({})", p.name);
            if !conflicts.contains(&item) {
                conflicts.push(item);
            }
        } else if let Some(product) = classify(&p.name, VPNS) {
            let item = format!("{product} ({})", p.name);
            if !vpns.contains(&item) {
                vpns.push(item);
            }
        }
    }
    let conflict = if conflicts.is_empty() {
        Check::new("other DPI tools", Level::Ok, "none running")
    } else {
        Check::new(
            "other DPI tools",
            Level::Fail,
            format!("running: {}", conflicts.join(", ")),
        )
        .hint("close them; two DPI tools on the same traffic break each other")
    };
    let vpn = if vpns.is_empty() {
        Check::new("vpn", Level::Ok, "none detected")
    } else {
        Check::new("vpn", Level::Warn, format!("running: {}", vpns.join(", ")))
            .hint("traffic inside a VPN tunnel is encrypted before fastdpi sees it; turn the VPN off to use fastdpi")
    };
    (conflict, vpn)
}

fn check_profile(ctx: &Ctx, name: &str) -> Check {
    let label = "default profile";
    match ctx.store().load(name) {
        Err(e) => Check::new(label, Level::Fail, format!("{name}: {e}"))
            .hint("pick another with `fastdpi profile default <name>`"),
        Ok(profile) => match super::profile::full_validation(&profile, &ctx.paths) {
            Ok(w) if w.is_empty() => Check::new(label, Level::Ok, format!("{name} is valid")),
            Ok(w) => Check::new(label, Level::Warn, format!("{name}: {}", w.join("; "))),
            Err(e) => Check::new(label, Level::Fail, format!("{name}: {e:#}"))
                .hint(format!("`fastdpi profile validate {name}` shows details")),
        },
    }
}

fn check_engine() -> Check {
    match client::try_status() {
        Some((c, s)) => Check::new(
            "engine",
            Level::Ok,
            format!(
                "running (pid {}){}{}",
                c.daemon_pid,
                ui::sep(),
                super::control::status_line(&s)
            ),
        ),
        None => Check::new("engine", Level::Info, "not running").hint("start it with `fastdpi on`"),
    }
}

fn check_hotkey(general: &fastdpi_config::GeneralConfig) -> Check {
    match general.hotkey.as_deref() {
        None => Check::new(
            "hotkey",
            Level::Info,
            "not configured (set `hotkey = \"ctrl+alt+f12\"` in config.toml)",
        ),
        Some(spec) => match fastdpi_sys::hotkey::parse(spec) {
            Ok(h) => Check::new("hotkey", Level::Ok, format!("{h} toggles bypass")),
            Err(e) => Check::new("hotkey", Level::Fail, format!("'{spec}': {e}"))
                .hint("examples: ctrl+alt+f12, ctrl+shift+d, win+alt+0"),
        },
    }
}

fn check_plugins(ctx: &Ctx) -> Check {
    let dir = ctx.paths.plugins_dir();
    let files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lua")))
                .collect()
        })
        .unwrap_or_default();
    if files.is_empty() {
        return Check::new("plugins", Level::Info, "none installed");
    }
    let broken: Vec<String> = files
        .iter()
        .filter_map(|p| {
            fastdpi_plugin::inspect_file(p).err().map(|e| {
                format!(
                    "{}: {}",
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    ui::truncate(&e.to_string(), 80)
                )
            })
        })
        .collect();
    if broken.is_empty() {
        Check::new(
            "plugins",
            Level::Ok,
            format!("{} load", ui::plural(files.len(), "plugin", "plugins")),
        )
    } else {
        Check::new("plugins", Level::Fail, broken.join("; "))
            .hint("`fastdpi plugin test <name>` shows the error")
    }
}

fn check_fastdpi_service() -> Check {
    match svc::query(SERVICE_NAME) {
        Ok(ServiceState::NotInstalled) => Check::new("service", Level::Info, "not installed"),
        Ok(state) => Check::new(
            "service",
            Level::Info,
            format!("installed, {}", state_name(state)),
        ),
        Err(e) => Check::new("service", Level::Info, format!("unknown ({e})")),
    }
}

/// Runs every check.
pub fn checks(ctx: &Ctx) -> Vec<Check> {
    let (config, general) = check_config(ctx);
    let (conflicts, vpn) = check_processes();
    vec![
        check_windows(),
        check_elevation(),
        check_data_dir(ctx),
        config,
        check_driver_files(ctx),
        check_service("driver service", WINDIVERT_SERVICE, false),
        check_service("BFE service", "BFE", true),
        conflicts,
        vpn,
        check_profile(ctx, &general.default_profile),
        check_engine(),
        check_fastdpi_service(),
        check_hotkey(&general),
        check_plugins(ctx),
    ]
}

pub fn run(ctx: &Ctx) -> anyhow::Result<()> {
    let checks = checks(ctx);
    let failures = checks.iter().filter(|c| c.level == Level::Fail).count();
    let warnings = checks.iter().filter(|c| c.level == Level::Warn).count();
    if ctx.json() {
        let json =
            serde_json::json!({ "checks": checks, "failures": failures, "warnings": warnings });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        print!("{}", render(&checks));
        println!();
        match (failures, warnings) {
            (0, 0) => println!("{} no problems found", ui::mark(Glyph::Ok)),
            (0, w) => println!(
                "{} {}",
                ui::mark(Glyph::Warn),
                ui::plural(w, "warning", "warnings")
            ),
            (f, w) => println!(
                "{} {}{}",
                ui::mark(Glyph::Fail),
                ui::plural(f, "problem", "problems"),
                if w > 0 {
                    format!(", {}", ui::plural(w, "warning", "warnings"))
                } else {
                    String::new()
                }
            ),
        }
    }
    if failures > 0 {
        return Err(anyhow::Error::new(Exit(1)));
    }
    Ok(())
}

/// The checklist block.
pub fn render(checks: &[Check]) -> String {
    let width = checks.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for c in checks {
        let (glyph, tone) = match c.level {
            Level::Ok => (Glyph::Ok, Tone::Ok),
            Level::Info => (Glyph::Off, Tone::Dim),
            Level::Warn => (Glyph::Warn, Tone::Warn),
            Level::Fail => (Glyph::Fail, Tone::Bad),
        };
        out.push_str(&format!(
            "  {} {}  {}\n",
            ui::paint(ui::g(glyph), tone),
            ui::pad(c.name, width),
            c.detail
        ));
        if let Some(hint) = &c.hint
            && c.level != Level::Ok
        {
            out.push_str(&format!(
                "  {}  {}\n",
                " ".repeat(width + 2),
                ui::dim(format!("{} {}", ui::g(Glyph::Arrow), ui::render_code(hint)))
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_classification() {
        assert_eq!(classify("goodbyedpi.exe", CONFLICTING), Some("GoodbyeDPI"));
        assert_eq!(classify("WinWS.EXE", CONFLICTING), Some("zapret (winws)"));
        assert_eq!(classify("zapret-gui.exe", CONFLICTING), Some("zapret"));
        assert_eq!(classify("ciadpi.exe", CONFLICTING), Some("ByeDPI"));
        assert_eq!(classify("chrome.exe", CONFLICTING), None);
        assert_eq!(classify("warp-svc.exe", VPNS), Some("Cloudflare WARP"));
        assert_eq!(classify("explorer.exe", VPNS), None);
    }

    #[test]
    fn render_aligns_and_shows_hints_for_problems() {
        let checks = vec![
            Check::new("windows", Level::Ok, "Windows 11").hint("never shown"),
            Check::new("driver files", Level::Fail, "not found").hint("`fastdpi driver install`"),
        ];
        let text = render(&checks);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("  + windows     "));
        assert!(lines[1].starts_with("  x driver files"));
        assert!(lines[2].contains("-> `fastdpi driver install`"));
        // The hint starts under the detail column.
        assert_eq!(lines[2].find("->"), lines[1].find("not found"));
        assert!(!text.contains("never shown"));
    }

    #[test]
    fn hotkey_check() {
        let mut g = fastdpi_config::GeneralConfig::default();
        assert_eq!(check_hotkey(&g).level, Level::Info);
        g.hotkey = Some("ctrl+alt+f12".into());
        assert_eq!(check_hotkey(&g).level, Level::Ok);
        g.hotkey = Some("banana".into());
        assert_eq!(check_hotkey(&g).level, Level::Fail);
    }
}
