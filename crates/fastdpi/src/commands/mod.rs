//! Command implementations. Each returns the process exit code.

use crate::cli::Command;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::ui::{self, Tone};
use fastdpi_config::{ProfileStore, is_valid_name};
use fastdpi_engine::EngineStatus;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

pub mod auto;
pub mod check;
pub mod control;
pub mod daemon;
pub mod doctor;
pub mod driver;
pub mod learned;
pub mod list;
pub mod plugin;
pub mod profile;
pub mod run;
pub mod service;
pub mod summary;
pub mod update;

pub fn dispatch(ctx: &Ctx, command: Command) -> anyhow::Result<u8> {
    // With administrator rights the data directory must be on a local
    // drive, for every command, before anything there is opened. A
    // quarantine folder is never a data directory, for any command;
    // `doctor` reports it as a finding.
    if !matches!(command, Command::Completions { .. }) {
        crate::datadir::refuse_remote_root(&ctx.paths.root, ctx.privileged())?;
    }
    if !matches!(command, Command::Doctor | Command::Completions { .. }) {
        crate::datadir::refuse_quarantine(&ctx.paths.root)?;
    }
    match command {
        Command::On(args) => control::on(ctx, args),
        Command::Off(args) => control::off(ctx, args),
        Command::Toggle => control::toggle(ctx),
        Command::Status => control::status(ctx),
        Command::Use { profile } => control::use_profile(ctx, &profile),
        Command::Reload => control::reload(ctx),
        Command::Stop => control::stop(ctx),
        Command::Logs(args) => control::logs(ctx, args),
        Command::Run(args) => run::run(ctx, args),
        Command::Check(args) => check::check(ctx, args),
        Command::Auto(args) => auto::auto(ctx, args),
        Command::Profile(cmd) => profile::dispatch(ctx, cmd),
        Command::Plugin(cmd) => plugin::dispatch(ctx, cmd),
        Command::List(cmd) => list::dispatch(ctx, cmd),
        Command::Learned(args) => learned::learned(ctx, args),
        Command::Driver(cmd) => driver::dispatch(ctx, cmd),
        Command::Service(cmd) => service::dispatch(ctx, cmd),
        Command::Doctor => doctor::doctor(ctx),
        Command::Update(args) => update::update(ctx, args),
        Command::Completions { shell } => completions(shell),
        Command::Daemon(args) => daemon::daemon(ctx, args),
        Command::ServiceRun(args) => service::service_run(ctx, args),
    }
}

fn completions(shell: clap_complete::Shell) -> anyhow::Result<u8> {
    let mut command = <crate::cli::Cli as clap::CommandFactory>::command();
    // Into a buffer first: clap_complete panics when stdout goes away.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut command, "fastdpi", &mut script);
    match std::io::stdout().lock().write_all(&script) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(0),
    }
}

/// Fails unless `name` is a valid, existing profile.
pub fn require_profile(store: &ProfileStore, name: &str) -> anyhow::Result<()> {
    if !is_valid_name(name) {
        return Err(Failure::usage(format!("invalid profile name '{name}' ({})", fastdpi_config::NAME_RULE)).into());
    }
    if !store.exists(name) {
        return Err(Failure::new(format!("profile '{name}' not found"))
            .hint("list the available profiles with `fastdpi profile list`")
            .into());
    }
    Ok(())
}

/// Prints a profile's validation warnings on stderr.
pub fn show_warnings(warnings: &[String]) {
    for warning in warnings {
        ui::warning(warning);
    }
}

/// Makes sure the engine will find WinDivert's files, downloading them into
/// the data directory when needed. Returns the directory they are in.
///
/// The engine runs elevated, so it only loads files that match the pinned
/// hashes from folders only administrators can change: copies next to the
/// executable in a user folder do not count.
pub fn ensure_driver(ctx: &Ctx) -> anyhow::Result<PathBuf> {
    use fastdpi_windivert::driver::{self, Trust};
    let driver_dir = ctx.paths.driver_dir();
    if let Some(dir) = driver::locate(Some(&driver_dir), Trust::Protected) {
        return Ok(dir);
    }
    // The default data directory is secured by the engine before it loads
    // anything (and the files are checked again then), so genuine files
    // there need no new download.
    if !ctx.home_explicit() && driver::check_dir(&driver_dir, Trust::Verified).is_ok() {
        return Ok(driver_dir);
    }
    ui::note(format!(
        "WinDivert {} is not installed; downloading it into {}",
        fastdpi_windivert::driver::WINDIVERT_VERSION,
        driver_dir.display()
    ));
    download_driver(&driver_dir)?;
    Ok(driver_dir)
}

/// Downloads and installs the driver files with a progress line.
pub fn download_driver(dir: &std::path::Path) -> anyhow::Result<()> {
    let mut progress = Progress::new("downloading WinDivert");
    let result = fastdpi_windivert::driver::install(dir, &mut |done, total| progress.update(done, total));
    progress.finish();
    result.map_err(driver_error)
}

/// Driver errors with the right hint.
pub fn driver_error(e: fastdpi_windivert::driver::DriverError) -> anyhow::Error {
    use fastdpi_windivert::driver::DriverError;
    let hint = match &e {
        DriverError::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::error::HINT_ELEVATE.to_string()
        }
        DriverError::Download(_) => format!(
            "check the connection, or download {} yourself and run `fastdpi driver install --from-zip <file>`",
            fastdpi_windivert::driver::DOWNLOAD_URL
        ),
        DriverError::Checksum { .. } => format!(
            "the file is not the official WinDivert {} release; get it from {}",
            fastdpi_windivert::driver::WINDIVERT_VERSION,
            fastdpi_windivert::driver::DOWNLOAD_URL
        ),
        _ => "run `fastdpi driver install` to install it again".to_string(),
    };
    Failure::new(format!("WinDivert driver: {e}")).hint(hint).into()
}

/// One-line download progress on stderr (only on a terminal).
pub struct Progress {
    label: &'static str,
    live: bool,
    last_percent: Option<u64>,
    done: u64,
    /// Width of the previous line, to blank it out without ANSI codes.
    width: usize,
}

impl Progress {
    pub fn new(label: &'static str) -> Self {
        Self { label, live: std::io::stderr().is_terminal() && !ui::quiet(), last_percent: None, done: 0, width: 0 }
    }

    pub fn update(&mut self, done: u64, total: Option<u64>) {
        self.done = done;
        if !self.live {
            return;
        }
        let text = match total {
            Some(total) if total > 0 => {
                let percent = done.saturating_mul(100) / total;
                if self.last_percent == Some(percent) {
                    return;
                }
                self.last_percent = Some(percent);
                format!("{}… {} / {} ({percent}%)", self.label, ui::bytes(done), ui::bytes(total))
            }
            _ => format!("{}… {}", self.label, ui::bytes(done)),
        };
        let width = self.width.max(text.chars().count());
        self.width = width;
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "\r{text:<width$}");
        let _ = stderr.flush();
    }

    pub fn finish(&mut self) {
        if self.live && self.done > 0 {
            eprintln!();
        }
    }
}

/// Status block shared by `status`, `on` and friends.
pub fn print_status(status: &EngineStatus, pid: Option<u32>) {
    let p = ui::out();
    let mut head = format!(
        "{} {}   profile {}   uptime {}",
        p.bold("fastdpi"),
        ui::state_label(p, &status.state),
        p.bold(&status.profile),
        ui::duration(status.uptime_secs)
    );
    if let Some(pid) = pid {
        head.push_str(&format!("   {}", p.dim(format!("pid {pid}"))));
    }
    println!("{head}");
    for (label, value) in status_rows(p, status) {
        println!("  {}  {value}", p.dim(format!("{label:<11}")));
    }
}

/// The counter rows of [`print_status`], label first. Rows and counters
/// that only matter when something went wrong appear when non-zero.
fn status_rows(p: ui::Painter, status: &EngineStatus) -> Vec<(&'static str, String)> {
    let s = &status.stats;
    let c = ui::count;
    let dot = p.dim(" · ");
    // Counters that are bad news when they are not zero.
    let warn = |label: &str, n: u64| p.tone(if n > 0 { Tone::Warn } else { Tone::Plain }, format!("{label} {}", c(n)));
    let mut rows = Vec::new();
    let mut traffic = vec![
        format!("diverted {}", c(s.diverted)),
        format!("desynced {}", c(s.desynced)),
        format!("passed {}", c(s.passed)),
        format!("dropped {}", c(s.dropped)),
        format!("injected {}", c(s.injected)),
    ];
    if s.passive_dropped > 0 {
        traffic.push(format!("passive DPI dropped {}", c(s.passive_dropped)));
    }
    if s.queue_full > 0 {
        // The workers fell behind: packets went on without being looked at.
        traffic.push(warn("unprocessed (workers behind)", s.queue_full));
    }
    rows.push(("traffic", traffic.join(&dot)));
    // A fake that reached the server got past its TTL or its fooling.
    rows.push(("fakes", [format!("sent {}", c(s.fakes)), warn("reached the server", s.fakes_reached)].join(&dot)));
    rows.push((
        "protocols",
        [
            format!("tls {}", c(s.tls)),
            format!("http {}", c(s.http)),
            format!("quic {}", c(s.quic)),
            format!("voice {}", c(s.voice)),
            format!("dns redirected {}", c(s.dns_redirected)),
            // Left to the system's resolver: local names, dns.exclude-*.
            format!("dns skipped {}", c(s.dns_skipped)),
        ]
        .join(&dot),
    ));
    if !s.dns_paused.is_empty() || s.dns_pauses > 0 {
        // An upstream that stopped answering (UDP to it blocked on this
        // network): its queries go to the system's resolver meanwhile.
        let state = if s.dns_paused.is_empty() {
            "upstream answering".to_string()
        } else {
            let paused: Vec<String> = s.dns_paused.iter().map(ToString::to_string).collect();
            p.tone(
                Tone::Warn,
                format!("upstream {} not answering: its queries go to the system's resolver", paused.join(", ")),
            )
        };
        rows.push(("dns", [state, warn("paused", s.dns_pauses)].join(&dot)));
    }
    if let Some(doh) = &s.doh {
        // DNS over HTTPS: the server queries go to, and how many went to
        // the fallback (the redirect upstream or the system's resolver).
        let server = match &doh.server {
            Some(url) => url.clone(),
            None => p.tone(Tone::Warn, "no server answering: queries go to the fallback"),
        };
        let counts =
            [format!("answered {}", c(doh.answered)), warn("failed", doh.failed), warn("fallback", doh.fallback)];
        rows.push(("doh", [server].into_iter().chain(counts).collect::<Vec<_>>().join(&dot)));
    }
    if s.reassembled > 0 || s.hold_timeouts > 0 {
        // First flights split over several packets, and those whose rest
        // never came (sent on unchanged).
        rows.push((
            "reassembly",
            [format!("reassembled {}", c(s.reassembled)), warn("timed out", s.hold_timeouts)].join(&dot),
        ));
    }
    let mut auto = vec![
        p.green(format!("successes {}", c(s.successes))),
        warn("failures", s.failures),
        warn("stalls", s.stalls),
        format!("escalations {}", c(s.escalations)),
        format!("de-escalations {}", c(s.deescalations)),
    ];
    // Many sites failing at once (a captive portal, a dead uplink): learning
    // holds until sites work again.
    if s.outages > 0 || s.learning_held {
        auto.push(warn("outages", s.outages));
    }
    if s.learning_held {
        auto.push(p.tone(Tone::Warn, "learning held: sites fail everywhere (captive portal or outage?)"));
    }
    rows.push(("auto", auto.join(&dot)));
    rows.push((
        "learned",
        [
            format!("hosts {}", c(s.learned_hosts)),
            format!("unlisted {}", c(s.unlisted)),
            format!("tracked flows {}", c(s.tracked_flows)),
        ]
        .join(&dot),
    ));
    if s.errors > 0 || s.panics > 0 {
        rows.push(("errors", p.red(format!("{} errors · {} panics", c(s.errors), c(s.panics)))));
    }
    let mut plugins = if status.plugins.is_empty() { p.dim("none") } else { status.plugins.join(", ") };
    if s.plugin_busy > 0 || s.plugin_results_dropped > 0 {
        // Plugins too slow for the traffic: decisions made without them,
        // outcomes they were not told about.
        plugins = [plugins, warn("busy", s.plugin_busy), warn("results dropped", s.plugin_results_dropped)].join(&dot);
    }
    rows.push(("plugins", plugins));
    if let Some(dll) = &status.windivert {
        rows.push(("driver", format!("{dll}{}{} workers", dot, status.workers)));
    }
    // Shown to the accounts in it and to administrators only.
    if !status.controllers.is_empty() {
        rows.push(("control", format!("without elevation: {}", account_names(&status.controllers))));
    }
    rows
}

/// The accounts with these SIDs, by name where it resolves (`PC\bob`).
pub(crate) fn account_names(sids: &[impl AsRef<str>]) -> String {
    let name = |sid: &str| fastdpi_sys::admin::account_name(sid).unwrap_or_else(|| sid.to_string());
    sids.iter().map(|sid| name(sid.as_ref())).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_shows_every_counter() {
        let mut status = EngineStatus {
            state: fastdpi_engine::EngineState::Running,
            profile: "default".into(),
            uptime_secs: 5,
            stats: fastdpi_engine::Stats::default(),
            windivert: None,
            plugins: vec![],
            workers: 2,
            controllers: vec![],
            background: false,
        };
        let text = |status: &EngineStatus| {
            status_rows(ui::out(), status)
                .into_iter()
                .map(|(l, v)| {
                    format!(
                        "{l}: {v}
"
                    )
                })
                .collect::<String>()
        };
        let quiet = text(&status);
        assert!(quiet.contains("fakes: sent 0 · reached the server 0"), "{quiet}");
        assert!(quiet.contains("stalls 0") && quiet.contains("de-escalations 0") && quiet.contains("unlisted 0"));
        assert!(quiet.contains("injected 0"));
        assert!(quiet.contains("dns redirected 0 · dns skipped 0"), "{quiet}");
        assert!(!quiet.contains("reassembly") && !quiet.contains("passive") && !quiet.contains("errors"));
        assert!(!quiet.contains("dns:") && !quiet.contains("upstream"), "{quiet}");
        assert!(!quiet.contains("unprocessed"), "{quiet}");

        let s = &mut status.stats;
        (s.fakes_reached, s.stalls, s.reassembled, s.hold_timeouts, s.passive_dropped) = (3, 4, 5, 6, 7);
        let busy = text(&status);
        assert!(busy.contains("reached the server 3") && busy.contains("stalls 4"), "{busy}");
        assert!(busy.contains("reassembly: reassembled 5 · timed out 6"), "{busy}");
        assert!(busy.contains("passive DPI dropped 7"), "{busy}");
        assert!(!busy.contains("results dropped"), "{busy}");
        (status.stats.plugin_busy, status.stats.plugin_results_dropped) = (8, 9);
        let slow = text(&status);
        assert!(slow.contains("plugins: none · busy 8 · results dropped 9"), "{slow}");
        assert!(!slow.contains("outages") && !slow.contains("learning held"), "{slow}");
        (status.stats.outages, status.stats.learning_held) = (1, true);
        let portal = text(&status);
        assert!(portal.contains("outages 1") && portal.contains("learning held"), "{portal}");

        // A DNS upstream that stopped answering, and one that answers again.
        status.stats.dns_paused = vec!["208.67.222.222:5353".parse().unwrap()];
        status.stats.dns_pauses = 1;
        let blocked = text(&status);
        assert!(
            blocked.contains(
                "dns: upstream 208.67.222.222:5353 not answering: its queries go to the system's resolver · paused 1"
            ),
            "{blocked}"
        );
        status.stats.dns_paused.clear();
        let back = text(&status);
        assert!(back.contains("dns: upstream answering · paused 1"), "{back}");
        assert!(!back.contains("doh"), "{back}");

        // DNS over HTTPS, its server in use or none.
        let doh = fastdpi_engine::dns::doh::DohStats {
            server: Some("https://1.1.1.1/dns-query".into()),
            answered: 12,
            failed: 1,
            fallback: 2,
        };
        status.stats.doh = Some(doh.clone());
        let over_https = text(&status);
        assert!(
            over_https.contains("doh: https://1.1.1.1/dns-query · answered 12 · failed 1 · fallback 2"),
            "{over_https}"
        );
        status.stats.doh = Some(fastdpi_engine::dns::doh::DohStats { server: None, ..doh });
        let down = text(&status);
        assert!(down.contains("doh: no server answering: queries go to the fallback · answered 12"), "{down}");
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["stats"]["doh"]["fallback"], 2, "{json}");
        assert_eq!(json["stats"]["doh"]["server"], serde_json::Value::Null, "{json}");
        status.stats.doh = None;
        assert!(serde_json::to_value(&status).unwrap()["stats"].get("doh").is_none(), "left out in the other modes");

        // `status --json` prints the status as it is: every counter, by name.
        status.stats.dns_skipped = 10;
        assert!(text(&status).contains("dns skipped 10"));
        status.stats.queue_full = 11;
        assert!(text(&status).contains("unprocessed (workers behind) 11"));
        assert!(!text(&status).contains("control"), "only shown when the server names them");
        status.controllers = vec!["S-1-5-21-1-2-3-4999".into(), "S-1-5-18".into()];
        let control = text(&status);
        assert!(control.contains("control: without elevation: S-1-5-21-1-2-3-4999, "), "{control}");
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["controllers"][0], "S-1-5-21-1-2-3-4999");
        for (key, value) in [
            ("fakes_reached", 3),
            ("stalls", 4),
            ("hold_timeouts", 6),
            ("deescalations", 0),
            ("dns_skipped", 10),
            ("dns_pauses", 1),
            ("queue_full", 11),
        ] {
            assert_eq!(json["stats"][key], value, "{key}: {json}");
        }
    }

    #[test]
    fn require_profile_checks_names_and_existence() {
        let dir = std::env::temp_dir().join(format!("fastdpi-cmd-test-{}", std::process::id()));
        let store = ProfileStore::new(fastdpi_config::Paths::with_root(&dir));
        assert!(require_profile(&store, "default").is_ok());
        let err = require_profile(&store, "nope").unwrap_err();
        assert!(crate::error::report(&err).hint.unwrap().contains("profile list"));
        let err = require_profile(&store, "../x").unwrap_err();
        assert_eq!(crate::error::report(&err).code, crate::error::EXIT_USAGE);
    }
}
