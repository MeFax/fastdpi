//! `fastdpi run`: the engine in the foreground with a live event log.

use super::{ensure_driver, show_warnings};
use crate::cli::RunArgs;
use crate::client::Client;
use crate::ctx::Ctx;
use crate::datadir::EngineFiles;
use crate::error::Failure;
use crate::host::{EngineHost, HostOptions, ProfileOrigin};
use crate::server::StopReason;
use crate::ui;
use fastdpi_config::{Profile, QuicAction, ScopeMode};
use fastdpi_engine::{EngineStatus, EventKind};

pub fn run(ctx: &Ctx, args: RunArgs) -> anyhow::Result<u8> {
    // Validate everything that can be checked without rights first, so
    // mistakes are reported in this terminal rather than in a new window.
    let store = ctx.store();
    let origin = match &args.profile_file {
        Some(path) => {
            store.load_file(path).map_err(|e| {
                Failure::new(format!("cannot load {}: {e}", path.display()))
                    .hint("check it with `fastdpi profile validate <file>`")
            })?;
            ProfileOrigin::File(std::path::absolute(path).unwrap_or_else(|_| path.clone()))
        }
        None => {
            let name = ctx.profile_or_default(args.profile.as_deref())?;
            super::require_profile(&store, &name)?;
            store.load(&name)?;
            ProfileOrigin::Name(name)
        }
    };
    if let Some(strategy) = &args.strategy {
        strategy
            .parse::<fastdpi_desync::Strategy>()
            .map_err(|e| Failure::usage(format!("invalid --strategy '{strategy}': {e}")))?;
    }

    crate::install::warn_if_unsafe_location(ctx);
    if !fastdpi_sys::admin::is_elevated() {
        return crate::elevate::relaunch_and_wait(ctx, "`fastdpi run`");
    }
    if Client::connect(&ctx.pipe)?.is_some() {
        return Err(Failure::new("fastdpi is already running in the background")
            .hint("watch it with `fastdpi logs`, or stop it with `fastdpi stop` first")
            .into());
    }
    ctx.prepare_data_dir()?;
    // Loaded again from checked files: the load above, made before the data
    // directory was secured, only reported mistakes early.
    let files = EngineFiles::open(ctx)?;
    crate::logging::attach_file(&files);
    let profile = origin.load(&files.store()?)?;
    files.check_profile(&profile)?;
    show_warnings(&profile.validate()?);
    ensure_driver(ctx)?;
    let config = files.config()?;

    let host = EngineHost::start(
        ctx,
        HostOptions {
            origin,
            profile: profile.clone(),
            plugins: !args.no_plugins,
            strategy_override: args.strategy.clone(),
            hotkey: config.hotkey,
            require_pipe: false,
            controller: None,
            files,
        },
    )?;
    let events = host.engine.subscribe();
    {
        let stop = host.stop_sender();
        ctrlc::set_handler(move || {
            let _ = stop.try_send(StopReason::CtrlC);
        })
        .map_err(|e| anyhow::anyhow!("cannot install the Ctrl+C handler: {e}"))?;
    }
    if !ctx.json() {
        print_header(&profile, &host, &args);
    }

    let p = ui::out();
    let reason = loop {
        crossbeam_channel::select! {
            recv(events) -> event => match event {
                Ok(event) => {
                    if args.compact && event.kind == EventKind::Success {
                        continue;
                    }
                    if ctx.json() {
                        println!("{}", serde_json::to_string(&event)?);
                    } else {
                        println!("{}", ui::event_line(p, &event));
                    }
                }
                Err(_) => break StopReason::Ipc,
            },
            recv(host.stop_receiver()) -> reason => break reason.unwrap_or(StopReason::Ipc),
        }
    };
    if !ctx.json() {
        ui::note(match reason {
            StopReason::CtrlC => "\nstopping…",
            _ => "\nstop requested; stopping…",
        });
    }
    let status = host.shutdown()?;
    if ctx.json() {
        // One line, like the events before it (JSON Lines).
        println!("{}", serde_json::to_string(&status)?);
    } else {
        print_summary(&status);
    }
    Ok(0)
}

fn print_header(profile: &Profile, host: &EngineHost, args: &RunArgs) {
    let p = ui::out();
    let row = |label: &str, value: String| println!("  {}  {value}", p.dim(format!("{label:<9}")));
    let mut title = format!("{} {} — profile {}", p.bold("fastdpi"), env!("CARGO_PKG_VERSION"), p.bold(&profile.name));
    if !profile.description.is_empty() {
        title.push_str(&format!(" {}", p.dim(format!("({})", profile.description))));
    }
    println!("{title}");

    let scope = match profile.scope.mode {
        ScopeMode::Global => "all programs".to_string(),
        ScopeMode::Apps => format!("only {}", profile.scope.apps.join(", ")),
    };
    let scope = if profile.scope.exclude_apps.is_empty() {
        scope
    } else {
        format!("{scope} (except {})", profile.scope.exclude_apps.join(", "))
    };
    row("scope", scope);

    let t = &profile.targets;
    let mut targets = Vec::new();
    if t.all {
        targets.push("every host".to_string());
    }
    if !t.lists.is_empty() {
        targets.push(format!("lists {}", t.lists.join(", ")));
    }
    if !t.domains.is_empty() {
        targets.push(format!("{} domain(s)", t.domains.len()));
    }
    if !t.exclude.is_empty() {
        targets.push(format!("{} excluded", t.exclude.len()));
    }
    targets.push(format!("auto-hostlist {}", if t.auto_hostlist { "on" } else { "off" }));
    row("targets", targets.join(" · "));

    let chain = |strategy: &str, fallbacks: usize| {
        let mut text = p.cyan(strategy);
        if fallbacks > 0 {
            text.push_str(&p.dim(format!(" (+{fallbacks} fallbacks)")));
        }
        text
    };
    match &args.strategy {
        Some(strategy) => row("tls", format!("{} {}", p.cyan(strategy), p.yellow("(--strategy override)"))),
        None if profile.tls.enabled => row("tls", chain(profile.tls.strategy.as_str(), profile.tls.fallback.len())),
        None => row("tls", p.dim("off")),
    }
    if profile.http.enabled {
        row("http", chain(profile.http.strategy.as_str(), profile.http.fallback.len()));
    }
    if profile.quic.enabled {
        let quic = match profile.quic.action {
            QuicAction::Pass => "pass".to_string(),
            QuicAction::Block => "block (browsers fall back to TCP)".to_string(),
            QuicAction::Desync => format!("desync {}", p.cyan(profile.quic.strategy.as_str())),
        };
        row("quic", quic);
    }
    if profile.voice.enabled {
        row("voice", p.cyan(profile.voice.strategy.as_str()));
    }
    if profile.dns.mode == fastdpi_config::DnsMode::Redirect {
        row("dns", format!("redirect → {}", profile.dns.upstream));
    }
    let status = host.engine.status();
    row("plugins", if status.plugins.is_empty() { p.dim("none") } else { status.plugins.join(", ") });
    if let Some(dll) = &status.windivert {
        row("driver", dll.clone());
    }
    if let Some(hotkey) = &host.hotkey {
        row("hotkey", format!("{hotkey} toggles bypass"));
    }
    if !host.serving() {
        row("control", p.yellow("not reachable by `fastdpi status/off` (pipe in use)"));
    }
    println!("{}", p.dim("Press Ctrl+C to stop."));
    println!();
}

fn print_summary(status: &EngineStatus) {
    let p = ui::out();
    let s = &status.stats;
    let c = ui::count;
    println!("{} after {}", p.bold("Stopped"), ui::duration(status.uptime_secs));
    println!(
        "  diverted {} · desynced {} · passed {} · dropped {} · fakes {} ({} reached the server)",
        c(s.diverted),
        c(s.desynced),
        c(s.passed),
        c(s.dropped),
        c(s.fakes),
        c(s.fakes_reached)
    );
    println!(
        "  successes {} · failures {} · stalls {} · escalations {} · learned hosts {}",
        p.green(c(s.successes)),
        c(s.failures),
        c(s.stalls),
        c(s.escalations),
        c(s.learned_hosts)
    );
    if s.errors > 0 || s.panics > 0 {
        println!("  {}", p.red(format!("{} errors · {} panics", c(s.errors), c(s.panics))));
    }
}
