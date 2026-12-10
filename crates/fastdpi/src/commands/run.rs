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
use fastdpi_config::Profile;
use fastdpi_engine::{EngineStatus, EventKind};

pub fn run(ctx: &Ctx, args: RunArgs) -> anyhow::Result<u8> {
    let elevated = fastdpi_sys::admin::is_elevated();
    let profile_file = match &args.profile_file {
        Some(path) => {
            // The elevated engine refuses such a path without opening it
            // (`EngineFiles::check_profile_file`); this process, elevated
            // too after the relaunch, must not open it either.
            if let Some(why) = fastdpi_sys::datadir::why_not_local(path) {
                return Err(Failure::new(format!("refusing to load the profile file {}: it {why}", path.display()))
                    .hint("copy it to a local drive, or save it as a profile with `fastdpi profile new NAME`")
                    .into());
            }
            Some(std::path::absolute(path).unwrap_or_else(|_| path.clone()))
        }
        None => None,
    };
    if !elevated {
        // Validate everything that can be checked without rights first, so
        // mistakes are reported in this terminal rather than in a new
        // window. With them, nothing is read before the data directory is
        // secured below.
        let store = ctx.store();
        match &args.profile_file {
            Some(path) => {
                store.load_file(path).map_err(|e| {
                    Failure::new(format!("cannot load {}: {e}", path.display()))
                        .hint("check it with `fastdpi profile validate <file>`")
                })?;
            }
            None => {
                let name = ctx.starting_profile(args.profile.as_deref())?.name;
                super::require_profile(&store, &name)?;
                store.load(&name)?;
            }
        }
    }
    if let Some(strategy) = &args.strategy {
        let parsed = strategy
            .parse::<fastdpi_desync::Strategy>()
            .map_err(|e| Failure::usage(format!("invalid --strategy '{strategy}': {e}")))?;
        if let Some(warning) = override_warning(&parsed) {
            ui::warning(warning);
        }
    }

    crate::install::warn_if_unsafe_location(ctx);
    if !elevated {
        return crate::elevate::relaunch_and_wait(ctx, "`fastdpi run`");
    }
    if Client::connect(&ctx.pipe)?.is_some() {
        return Err(Failure::new("fastdpi is already running in the background")
            .hint("watch it with `fastdpi logs`, or stop it with `fastdpi stop` first")
            .into());
    }
    // Secured first: the profile, `config.toml` and everything they name
    // are read only afterwards, from checked files (no link followed, and
    // only what administrators control), the profile file named by path
    // too (`ProfileOrigin::load_checked`).
    ctx.prepare_data_dir()?;
    let origin = match profile_file {
        Some(path) => ProfileOrigin::File(path),
        None => {
            let name = ctx.starting_profile(args.profile.as_deref())?.name;
            super::require_profile(&ctx.store(), &name)?;
            ProfileOrigin::Name(name)
        }
    };
    let files = EngineFiles::open(ctx)?;
    crate::logging::attach_file(&files);
    let profile = crate::host::with_doh(origin.load_checked(&files)?, args.doh);
    show_warnings(&profile.validate()?);
    ensure_driver(ctx)?;
    let config = files.config()?;

    let host = EngineHost::start(
        ctx,
        HostOptions {
            enabled: true,
            origin,
            profile: profile.clone(),
            plugins: !args.no_plugins,
            strategy_override: args.strategy.clone(),
            hotkey: config.hotkey,
            require_pipe: false,
            controller: None,
            files,
            // A foreground run is a session of its own: the background
            // engine's next start does not change.
            remember_profile: false,
            doh: args.doh,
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

/// The warning a forced `--strategy` deserves. It goes to every server,
/// without the check auto mode makes (see `fastdpi_policy::server_os`), so
/// a fake only an MD5 option protects reaches Windows servers too, which
/// take it as stream data.
fn override_warning(strategy: &fastdpi_desync::Strategy) -> Option<String> {
    strategy.md5_only_fakes().then(|| {
        "--strategy is forced on every server: its fakes protected only by md5sig break connections to Windows \
         servers, which take them as data (add ttl or badseq to the fooling to make them safe there)"
            .to_string()
    })
}

fn print_header(profile: &Profile, host: &EngineHost, args: &RunArgs) {
    let p = ui::out();
    let row = |label: &str, value: String| println!("  {}  {value}", p.dim(format!("{label:<9}")));
    let mut title = format!("{} {} — profile {}", p.bold("fastdpi"), env!("CARGO_PKG_VERSION"), p.bold(&profile.name));
    if !profile.description.is_empty() {
        title.push_str(&format!(" {}", p.dim(format!("({})", profile.description))));
    }
    println!("{title}");
    if let Some(note) = super::summary::system_wide(profile, args.strategy.is_some()) {
        ui::note(note);
    }

    for (label, value) in super::summary::rows(p, profile, args.strategy.as_deref()) {
        row(label, value);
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

#[cfg(test)]
mod tests {
    use super::override_warning;

    fn warning(strategy: &str) -> Option<String> {
        override_warning(&strategy.parse().unwrap())
    }

    #[test]
    fn a_forced_md5_only_fake_comes_with_a_warning() {
        for strategy in [
            "fake(fooling=md5sig) split(1)",
            "fakedsplit(midsld, fooling=md5sig)",
            "fake(fooling=md5sig|ts) disorder(2)",
        ] {
            let warning = warning(strategy).unwrap_or_else(|| panic!("{strategy}"));
            assert!(warning.contains("Windows"), "{warning}");
        }
        for strategy in [
            "fake(ttl=auto, fooling=md5sig) split(1)",
            "fake(fooling=md5sig|badseq) split(1)",
            "fake(fooling=badseq) disorder(1, midsld)",
            "split(1)",
        ] {
            assert_eq!(warning(strategy), None, "{strategy}");
        }
    }
}
