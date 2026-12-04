//! `fastdpi run`: the engine in the foreground with a live event log.

use super::events::{self, EventFilter};
use crate::cli::RunArgs;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::usage;
use crate::logging;
use crate::runtime::{self, ProfileOrigin, Runtime, RuntimeOptions};
use crate::signal;
use crate::ui::{self, Glyph};
use anyhow::Context as _;
use crossbeam_channel::RecvTimeoutError;
use fastdpi_config::{AntiCheatMode, DnsMode, Profile, QuicAction, ScopeMode, TcpRule};
use fastdpi_engine::{EngineStatus, Stats};
use std::time::Duration;

/// Parses a `--strategy` value, as a usage error when invalid.
pub fn parse_strategy_arg(text: &str) -> anyhow::Result<String> {
    let text = text.trim();
    match crate::guard::catch(|| text.parse::<fastdpi_desync::Strategy>()) {
        Ok(Ok(_)) => Ok(text.to_owned()),
        Ok(Err(e)) => Err(usage(
            format!("invalid --strategy '{text}': {e}"),
            "examples: \"fake(ttl=auto) disorder(2)\", \"split(1)\", \"fakedsplit(midsni, fooling=md5sig)\"",
        )),
        Err(e) => Err(e),
    }
}

pub fn run(ctx: &Ctx, args: &RunArgs) -> anyhow::Result<()> {
    elevate::ensure(ctx, "fastdpi run")?;
    let general = ctx.general_or_default();
    let log = logging::init_runtime(
        &ctx.paths.logs_dir(),
        general.log_to_file,
        &general.log_level,
        ctx.global.verbose,
        ctx.global.quiet,
        true,
    );

    let store = ctx.store();
    let (mut profile, origin) = match (&args.profile_file, &args.profile) {
        (Some(path), _) => {
            let path = std::path::absolute(path).unwrap_or_else(|_| path.clone());
            let profile = store
                .load_file(&path)
                .with_context(|| format!("cannot load profile file {}", path.display()))?;
            (profile, ProfileOrigin::File(path))
        }
        (None, name) => {
            let name = name
                .clone()
                .unwrap_or_else(|| general.default_profile.clone());
            (ctx.load_profile(&name)?, ProfileOrigin::Named(name))
        }
    };
    let strategy = match &args.strategy {
        Some(text) => {
            let strategy = parse_strategy_arg(text)?;
            profile.tls.strategy = strategy.as_str().into();
            Some(strategy)
        }
        None => None,
    };

    super::driver::ensure_installed(&ctx.paths, true)?;

    let mut opts = RuntimeOptions::new(ctx.paths.clone(), profile.clone(), origin);
    opts.strategy = strategy.clone();
    opts.plugins = !args.no_plugins;
    opts.hotkey = runtime::configured_hotkey(general.hotkey.as_deref());
    let rt = Runtime::start(opts).map_err(runtime::start_error)?;

    if !ctx.json() {
        print_header(
            &profile,
            &rt,
            strategy.is_some(),
            args.no_plugins,
            log.file.as_deref(),
        );
    }
    let shutdown = rt.shutdown.clone();
    signal::set_hook(move || shutdown.trigger());

    let events = rt.engine().subscribe();
    let ui = ui::get();
    let mut filter = EventFilter::new(Vec::new(), args.compact);
    loop {
        if rt.shutdown.is_set() {
            break;
        }
        match events.recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                if !filter.accept(&event) {
                    continue;
                }
                if ctx.json() {
                    println!("{}", serde_json::to_string(&event)?);
                } else {
                    println!("{}", events::format_event(&event, ui.color_out, ui.unicode));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    signal::clear_hook();
    let status = rt.stop()?;
    if !ctx.json() {
        print!("{}", summary(&status));
    }
    Ok(())
}

/// One-line description of a TCP rule: `fake(ttl=auto) disorder(2)  +4 fallbacks`.
pub fn rule_summary(rule: &TcpRule) -> String {
    if !rule.enabled {
        return ui::dim("off");
    }
    let mut text = rule.strategy.to_string();
    if !rule.fallback.is_empty() {
        text.push_str(&format!(
            "  {}",
            ui::dim(format!(
                "+{} fallback{}",
                rule.fallback.len(),
                if rule.fallback.len() == 1 { "" } else { "s" }
            ))
        ));
    }
    text
}

/// The `label  value` lines describing a profile.
pub fn profile_summary(profile: &Profile) -> Vec<(&'static str, String)> {
    let sep = ui::sep();
    let mut lines = Vec::new();
    let scope = match profile.scope.mode {
        ScopeMode::Global => "all apps".to_owned(),
        ScopeMode::Apps => {
            let apps = &profile.scope.apps;
            let shown: Vec<&str> = apps.iter().take(4).map(String::as_str).collect();
            let more = apps.len().saturating_sub(shown.len());
            if more > 0 {
                format!("only {} and {more} more", shown.join(", "))
            } else {
                format!("only {}", shown.join(", "))
            }
        }
    };
    let scope = if profile.scope.exclude_apps.is_empty() {
        scope
    } else {
        format!("{scope}{sep}{} excluded", profile.scope.exclude_apps.len())
    };
    lines.push(("scope", scope));

    let t = &profile.targets;
    let mut targets = Vec::new();
    if t.all {
        targets.push("every host".to_owned());
    }
    if !t.lists.is_empty() {
        targets.push(format!("lists {}", t.lists.join(", ")));
    }
    if !t.domains.is_empty() {
        targets.push(ui::plural(t.domains.len(), "domain", "domains"));
    }
    if !t.exclude.is_empty() {
        targets.push(format!("{} excluded", t.exclude.len()));
    }
    targets.push(format!(
        "auto-hostlist {}",
        if t.auto_hostlist { "on" } else { "off" }
    ));
    lines.push(("targets", targets.join(&sep)));
    lines.push(("tls", rule_summary(&profile.tls)));
    lines.push(("http", rule_summary(&profile.http)));
    let quic = if !profile.quic.enabled {
        ui::dim("off")
    } else {
        match profile.quic.action {
            QuicAction::Pass => "pass".to_owned(),
            QuicAction::Block => "block (browsers fall back to TLS)".to_owned(),
            QuicAction::Desync => format!("desync {}", profile.quic.strategy),
        }
    };
    lines.push(("quic", quic));
    let v = &profile.voice;
    let voice = if v.enabled {
        let mut kinds = Vec::new();
        if v.discord {
            kinds.push("discord");
        }
        if v.stun {
            kinds.push("stun");
        }
        format!("{} ({})", v.strategy, kinds.join(", "))
    } else {
        ui::dim("off")
    };
    lines.push(("voice", voice));
    let dns = match profile.dns.mode {
        DnsMode::Off => ui::dim("off"),
        DnsMode::Redirect => format!(
            "redirect {} {}{}",
            ui::g(Glyph::Arrow),
            profile.dns.upstream,
            if profile.dns.only_targets {
                format!("{sep}targets only")
            } else {
                String::new()
            }
        ),
    };
    lines.push(("dns", dns));
    lines.push((
        "auto mode",
        if profile.auto.enabled {
            format!(
                "on{sep}escalate after {} failures in {}s{}",
                profile.auto.fail_threshold,
                profile.auto.window,
                if profile.auto.learn {
                    format!("{sep}learning")
                } else {
                    String::new()
                }
            )
        } else {
            ui::dim("off")
        },
    ));
    let ac = &profile.anticheat;
    lines.push((
        "anti-cheat",
        match ac.mode {
            AntiCheatMode::Off => ui::warn("off"),
            AntiCheatMode::Pause => format!(
                "pause{}{sep}{} games",
                if ac.unload_driver {
                    " + unload driver"
                } else {
                    ""
                },
                ac.processes.len()
            ),
        },
    ));
    lines
}

fn print_header(
    profile: &Profile,
    rt: &Runtime,
    strategy_override: bool,
    no_plugins: bool,
    log: Option<&std::path::Path>,
) {
    let status = rt.engine().status();
    let mut title = format!(
        "{} {}{}profile {}",
        ui::bold("fastdpi"),
        env!("CARGO_PKG_VERSION"),
        ui::sep(),
        ui::bold(&profile.name)
    );
    if !profile.description.is_empty() {
        title.push_str(&format!("  {}", ui::dim(&profile.description)));
    }
    println!("{title}");
    let width = 10;
    for (label, value) in profile_summary(profile) {
        let value = if label == "tls" && strategy_override {
            format!("{value}  {}", ui::warn("(--strategy)"))
        } else {
            value
        };
        println!("{}", ui::kv(label, value, width));
    }
    let plugins = if no_plugins {
        ui::dim("disabled (--no-plugins)")
    } else if status.plugins.is_empty() {
        ui::dim("none")
    } else {
        status.plugins.join(", ")
    };
    println!("{}", ui::kv("plugins", plugins, width));
    match (&rt.hotkey, &rt.hotkey_error) {
        (Some(h), _) => println!("{}", ui::kv("hotkey", format!("{h} toggles bypass"), width)),
        (None, Some(e)) => println!("{}", ui::kv("hotkey", ui::warn(e), width)),
        (None, None) => {}
    }
    if let Some(log) = log {
        println!("{}", ui::kv("log", ui::dim(log.display()), width));
    }
    println!();
    println!(
        "{} {}{}press Ctrl+C to stop",
        ui::mark(Glyph::On),
        ui::ok(ui::bold("running")),
        ui::sep()
    );
}

/// The exit summary.
pub fn summary(status: &EngineStatus) -> String {
    let s: &Stats = &status.stats;
    let sep = ui::sep();
    format!(
        "\n{} stopped after {}\n  {} diverted{sep}{} desynced{sep}{} dropped{sep}{} fakes\n  {} ok{sep}{} failed{sep}{}{sep}{} learned hosts\n",
        ui::mark(Glyph::Stop),
        ui::duration(status.uptime_secs),
        ui::count(s.diverted),
        ui::count(s.desynced),
        ui::count(s.dropped),
        ui::count(s.fakes),
        ui::count(s.successes),
        ui::count(s.failures),
        ui::plural(
            usize::try_from(s.escalations).unwrap_or(usize::MAX),
            "escalation",
            "escalations"
        ),
        ui::count(s.learned_hosts),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_of_default_profile() {
        let lines = profile_summary(&Profile::default());
        let get = |label: &str| {
            lines
                .iter()
                .find(|(l, _)| *l == label)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(get("scope"), "all apps");
        assert!(get("targets").contains("lists discord, youtube, common"));
        assert!(get("targets").contains("auto-hostlist on"));
        assert!(get("tls").starts_with("fake(ttl=auto) disorder(2)"));
        assert!(get("tls").contains("+4 fallbacks"));
        assert!(get("quic").starts_with("block"));
        assert_eq!(get("voice"), "off");
        assert_eq!(get("dns"), "off");
        assert!(get("anti-cheat").starts_with("pause + unload driver"));
    }

    #[test]
    fn summary_of_apps_scope() {
        let mut p = Profile::default();
        p.scope.mode = ScopeMode::Apps;
        p.scope.apps = (1..=6).map(|i| format!("app{i}.exe")).collect();
        p.dns.mode = DnsMode::Redirect;
        p.http.enabled = false;
        let lines = profile_summary(&p);
        assert_eq!(
            lines[0].1,
            "only app1.exe, app2.exe, app3.exe, app4.exe and 2 more"
        );
        let dns = &lines.iter().find(|(l, _)| *l == "dns").unwrap().1;
        assert!(dns.starts_with("redirect -> 77.88.8.8:1253"), "{dns}");
        let http = &lines.iter().find(|(l, _)| *l == "http").unwrap().1;
        assert_eq!(http, "off");
    }

    #[test]
    fn exit_summary() {
        let status = EngineStatus {
            state: fastdpi_engine::EngineState::Stopped,
            profile: "x".into(),
            uptime_secs: 65,
            stats: Stats {
                diverted: 2000,
                escalations: 1,
                ..Stats::default()
            },
            windivert: None,
            plugins: vec![],
            workers: 2,
        };
        let text = summary(&status);
        assert!(text.contains("stopped after 1m 5s"));
        assert!(text.contains("2,000 diverted"));
        assert!(text.contains("1 escalation"));
    }
}
