//! Control commands: on, off, toggle, status, use, reload, stop, logs.

use super::doctor::{DNS_PROBE_TIMEOUT, Level, dns_upstream_finding};
use super::{ensure_driver, print_status, require_profile, show_warnings};
use crate::cli::{LogsArgs, OffArgs, OnArgs};
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::Failure;
use crate::host;
use crate::ipc::{Request, Response};
use crate::ui;
use crate::update::{Installed, Refusal};
use fastdpi_config::DnsMode;
use fastdpi_engine::{EngineState, EngineStatus, EventKind};
use std::time::{Duration, Instant};

/// How long `on` waits for a freshly started daemon.
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// How long `stop` waits for the daemon to go away.
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(250);

pub fn on(ctx: &Ctx, args: OnArgs) -> anyhow::Result<u8> {
    if let Some(name) = &args.profile {
        // Elevated, before the data directory is locked down: through
        // paths that follow no link (`Ctx::read_paths`).
        require_profile(&ctx.store(), name)?;
    }
    if let Some(mut client) = Client::connect(&ctx.pipe)? {
        if args.doh {
            // `--doh` is a setting of the engine's run, checked before
            // anything changes: the engine answers over DoH afterwards when
            // the profile it runs then is in doh mode, or it was started
            // with `--doh` (it answers over DoH while its profile is not).
            let status = client.status()?;
            let store = ctx.store();
            let in_doh_mode = |name: &str| store.load(name).is_ok_and(|p| p.dns.mode == DnsMode::Doh);
            let started_with_doh = status.stats.doh.is_some() && !in_doh_mode(&status.profile);
            if !started_with_doh && !in_doh_mode(args.profile.as_deref().unwrap_or(&status.profile)) {
                return Err(doh_needs_a_start().into());
            }
        }
        if let Some(name) = &args.profile {
            client.expect_status(&Request::Use { profile: name.clone() })?;
        }
        let status = if args.disabled { client.status()? } else { client.expect_status(&Request::Enable)? };
        return report_state(ctx, &status).inspect(|_| {
            note_system_wide(ctx, &status);
            warn_silent_upstream(ctx, &status);
        });
    }

    // Nothing is running: start the background daemon, with the profile it
    // ran last unless one is named. The daemon records it again.
    //
    // Elevated, the data directory is secured before anything more is read
    // from it (`Ctx::read_paths` then reads only what administrators
    // control) and before the driver is downloaded into it (the daemon
    // secures it again before it starts).
    if ctx.elevated {
        crate::install::warn_if_unsafe_location(ctx);
        ctx.prepare_for_changes()?;
    }
    // A release the engine downloaded in the background is installed first,
    // when this process may replace the executable, and the new one carries
    // on with this command; otherwise the daemon started below installs it,
    // or it waits.
    match crate::update::install_staged(ctx) {
        Ok(Installed::Done(version, exe)) => {
            if !ctx.json() {
                ui::success(format!("installed fastdpi v{version} (downloaded and verified in the background)"));
            }
            return crate::update::run_new(&exe, &crate::elevate::own_args());
        }
        Ok(Installed::Refused(version, refusal, exe)) if ctx.elevated || refusal != Refusal::NeedsAdmin => {
            if !ctx.json() {
                let failure = crate::update::refusal_failure(&refusal, &exe);
                ui::note(format!("fastdpi v{version} is downloaded but not installed: {}", failure.message));
                if let Some(hint) = failure.hint {
                    ui::tip(hint);
                }
            }
        }
        Ok(_) => {}
        Err(e) => ui::warning(format!("cannot install the downloaded update: {e:#}")),
    }

    let next = ctx.starting_profile(args.profile.as_deref())?;
    let name = next.name;
    let profile = crate::host::with_doh(ctx.store().load(&name)?, args.doh);
    show_warnings(&profile.validate()?);
    // The daemon runs this same executable with administrator rights, and
    // takes its data directory from `--home` only.
    ctx.check_home_for_elevated("`fastdpi on`")?;
    if !ctx.elevated {
        crate::install::warn_if_unsafe_location(ctx);
        // Locks nothing down without rights (the daemon does); a
        // quarantine folder is refused all the same.
        ctx.prepare_for_changes()?;
    }
    ensure_driver(ctx)?;

    let mut daemon_args = vec!["daemon".into()];
    daemon_args.extend(ctx.passthrough_args());
    daemon_args.push("--profile".into());
    daemon_args.push(name.clone().into());
    if args.disabled {
        daemon_args.push("--disabled".into());
    }
    if args.doh {
        daemon_args.push("--doh".into());
    }
    // Whoever turns the engine on may turn it off without elevation, even
    // when the elevation prompt switched to another (administrator) account.
    if let Ok(sid) = fastdpi_sys::admin::current_user_sid() {
        daemon_args.push("--controller".into());
        daemon_args.push(sid.into());
    }
    let since = host::now_ms().saturating_sub(1000);
    let pid = crate::elevate::spawn_daemon(daemon_args)?;
    if !ctx.json() {
        let resumed = if next.resumed { " (the last used one)" } else { "" };
        ui::note(format!("starting fastdpi with profile {}{resumed}…", ui::out().bold(&name)));
    }

    let deadline = Instant::now() + START_TIMEOUT;
    let log_hint = format!("see the log in {}", ctx.logs_dir().display());
    loop {
        if let Ok(Some(mut client)) = Client::connect(&ctx.pipe)
            && let Ok(status) = client.status()
        {
            return report_state(ctx, &status).inspect(|_| {
                note_system_wide(ctx, &status);
                note_controller(ctx, &status);
                warn_silent_upstream(ctx, &status);
                // An engine started: the version before this one can go.
                crate::update::remove_old(ctx.privileged());
            });
        }
        if let Some(error) = host::read_start_failure(&ctx.paths.root, since, pid) {
            return Err(Failure::new(format!("the engine failed to start: {error}")).hint(log_hint).into());
        }
        if let Some(pid) = pid
            // A failed snapshot proves nothing: keep waiting.
            && fastdpi_sys::process::list().is_ok_and(|list| !list.iter().any(|p| p.pid == pid))
        {
            return Err(Failure::new("the engine exited while starting").hint(log_hint).into());
        }
        if Instant::now() >= deadline {
            return Err(Failure::new(format!("the engine did not answer within {}s", START_TIMEOUT.as_secs()))
                .hint(format!("{log_hint}, or run `fastdpi run` to see errors directly"))
                .into());
        }
        std::thread::sleep(POLL);
    }
}

/// The profile the engine runs as it runs it: in doh mode when the engine
/// answers over DoH (`--doh` may have put it there).
fn running_profile(ctx: &Ctx, status: &EngineStatus) -> Option<fastdpi_config::Profile> {
    let profile = ctx.store().load(&status.profile).ok()?;
    Some(crate::host::with_doh(profile, status.stats.doh.is_some()))
}

/// `on --doh` while the engine runs without DNS over HTTPS.
fn doh_needs_a_start() -> Failure {
    Failure::new(
        "the running engine would not answer DNS over HTTPS with that profile, and --doh only applies when it starts",
    )
    .hint("run `fastdpi stop`, then `fastdpi on --doh`; or set mode = \"doh\" in the profile's [dns] section")
}

/// After `on` started the engine: when the elevation prompt ran it as
/// another account (an administrator approving for a standard user), says
/// that this account may still control it without elevation, which is what
/// lets a standard user turn their own bypass off.
fn note_controller(ctx: &Ctx, status: &EngineStatus) {
    if ctx.json() {
        return;
    }
    let Ok(me) = fastdpi_sys::admin::current_user_sid() else { return };
    if let Some((note, tip)) = controller_note(&me, &status.controllers) {
        ui::note(note);
        ui::tip(tip);
    }
}

/// [`note_controller`]'s text, when `controllers` (the engine's own account
/// first) name this account `me` and another one.
fn controller_note(me: &str, controllers: &[String]) -> Option<(String, &'static str)> {
    let is_me = |sid: &String| sid.eq_ignore_ascii_case(me);
    let others: Vec<&String> = controllers.iter().filter(|sid| !is_me(sid)).collect();
    if others.is_empty() || !controllers.iter().any(is_me) {
        return None;
    }
    let note = format!(
        "the engine runs as {}, the account that approved the elevation prompt; this account ({}) may turn it on \
         and off, stop it and see the hosts it handles without elevation",
        super::account_names(&others),
        super::account_names(&[me]),
    );
    let tip = "`fastdpi status` from an administrator terminal shows the accounts; to start it without that grant, \
               run `fastdpi stop`, then `fastdpi on` from an administrator terminal";
    Some((note, tip))
}

/// Prints the state after a control command; a failed engine is an error.
fn report_state(ctx: &Ctx, status: &EngineStatus) -> anyhow::Result<u8> {
    if ctx.json() {
        ui::print_json(status)?;
    } else {
        let p = ui::out();
        match &status.state {
            EngineState::Running => ui::success(format!("fastdpi is on (profile {})", p.bold(&status.profile))),
            EngineState::Disabled => ui::note(format!(
                "{} fastdpi is off (profile {}); traffic flows untouched",
                p.yellow("○"),
                status.profile
            )),
            EngineState::Paused { reason } if reason == crate::ipc::PAUSED_BY_AUTO => {
                ui::note(format!("{} fastdpi is paused {reason}", p.yellow("◐")));
                ui::tip("it comes back on when `fastdpi auto` ends or its window closes");
            }
            EngineState::Paused { reason } => {
                ui::note(format!("{} fastdpi is paused: {reason}", p.yellow("◐")));
                ui::tip("it resumes automatically when the game or anti-cheat exits");
            }
            EngineState::Failed { .. } | EngineState::Stopped => {}
        }
    }
    match &status.state {
        EngineState::Failed { error } => Err(Failure::new(format!("the engine failed: {error}"))
            .hint("run `fastdpi doctor` to look for the cause")
            .into()),
        EngineState::Stopped => Err(Failure::new("the engine has stopped").into()),
        _ => {
            warn_quarantine(ctx);
            Ok(0)
        }
    }
}

/// Says what the running profile does beyond the hosts it lists (every
/// site, DNS for every name, QUIC blocked), once `on` turned it on.
fn note_system_wide(ctx: &Ctx, status: &EngineStatus) {
    if ctx.json() || ui::quiet() || status.state != EngineState::Running {
        return;
    }
    let Some(profile) = running_profile(ctx, status) else { return };
    if let Some(note) = super::summary::system_wide(&profile, false) {
        ui::note(note);
    }
}

/// Warns when the running profile redirects DNS to an upstream that does
/// not answer a test query from this network (UDP to it blocked: a hotel or
/// captive-portal Wi-Fi). The engine sends one too, and passes queries to
/// the system's resolver while the upstream does not answer.
fn warn_silent_upstream(ctx: &Ctx, status: &EngineStatus) {
    if ctx.json() || status.state != EngineState::Running {
        return;
    }
    let Some(profile) = running_profile(ctx, status) else { return };
    if profile.dns.mode != DnsMode::Redirect {
        return;
    }
    let check = dns_upstream_finding(&status.profile, &profile.dns, DNS_PROBE_TIMEOUT);
    if check.level != Level::Ok {
        ui::warning(format!("DNS upstream {}", check.detail));
        if let Some(hint) = check.hint {
            ui::tip(hint);
        }
    }
}

/// Points at what a rebuild of the data directory quarantined (the daemon
/// that did it has no console).
fn warn_quarantine(ctx: &Ctx) {
    if !ctx.json()
        && let Some(warning) = crate::datadir::quarantine_warning(&ctx.paths.root)
    {
        ui::warning(warning);
        ui::tip(crate::datadir::QUARANTINE_ADVICE);
    }
}

pub fn off(ctx: &Ctx, args: OffArgs) -> anyhow::Result<u8> {
    let mut client = Client::connect_running(&ctx.pipe)?;
    let status = client.expect_status(&Request::Disable { unload: args.unload })?;
    if ctx.json() {
        return ui::print_json(&status).map(|()| 0);
    }
    ui::success("bypass is off; traffic flows untouched");
    if args.unload {
        ui::note("the WinDivert driver is unloaded; `fastdpi on` loads it again");
    } else {
        ui::tip("`fastdpi on` turns it back on instantly; `fastdpi stop` ends the engine");
    }
    Ok(0)
}

pub fn toggle(ctx: &Ctx) -> anyhow::Result<u8> {
    let mut client = Client::connect_running(&ctx.pipe)?;
    let status = client.expect_status(&Request::Toggle)?;
    report_state(ctx, &status)
}

pub fn status(ctx: &Ctx) -> anyhow::Result<u8> {
    let Some(mut client) = Client::connect(&ctx.pipe)? else {
        // Which profile `on` would start, when config.toml says.
        let mut failure = Failure::not_running();
        if let Ok(next) = ctx.next_profile() {
            let why = if next.resumed { "the last used one" } else { "the default profile" };
            failure = failure.hint(format!("start it with `fastdpi on` (profile {}, {why})", next.name));
        }
        return Err(failure.into());
    };
    let status = client.status()?;
    if ctx.json() {
        ui::print_json(&status)?;
    } else {
        print_status(&status, Some(client.daemon_pid));
        warn_quarantine(ctx);
        if let Some(note) = crate::update::ready_note(ctx) {
            ui::note(note);
        }
    }
    Ok(0)
}

pub fn use_profile(ctx: &Ctx, name: &str) -> anyhow::Result<u8> {
    require_profile(&ctx.store(), name)?;
    let mut client = Client::connect_running(&ctx.pipe)?;
    let status = client.expect_status(&Request::Use { profile: name.to_string() })?;
    if ctx.json() {
        return ui::print_json(&status).map(|()| 0);
    }
    ui::success(format!("switched to profile {}", ui::out().bold(&status.profile)));
    Ok(0)
}

pub fn reload(ctx: &Ctx) -> anyhow::Result<u8> {
    let mut client = Client::connect_running(&ctx.pipe)?;
    let status = client.expect_status(&Request::Reload)?;
    if ctx.json() {
        return ui::print_json(&status).map(|()| 0);
    }
    ui::success(format!("reloaded profile {} and its plugins", ui::out().bold(&status.profile)));
    Ok(0)
}

pub fn stop(ctx: &Ctx) -> anyhow::Result<u8> {
    let mut client = Client::connect_running(&ctx.pipe)?;
    match client.request(&Request::Shutdown)? {
        Response::Ok { .. } => {}
        Response::Error { message } => return Err(crate::client::refusal(message)),
        other => return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into()),
    }
    drop(client);
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Client::connect(&ctx.pipe).ok().flatten().is_some() {
        if Instant::now() >= deadline {
            return Err(Failure::new("the engine is still running after the stop request")
                .hint("check it with `fastdpi status`")
                .into());
        }
        std::thread::sleep(POLL);
    }
    ui::success("fastdpi stopped");
    Ok(0)
}

/// Parses `--kind` values (kebab-case event kinds).
pub fn parse_kinds(kinds: &[String]) -> anyhow::Result<Vec<EventKind>> {
    kinds
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .map(|k| {
            serde_json::from_value::<EventKind>(serde_json::Value::String(k.to_ascii_lowercase())).map_err(|_| {
                let valid: Vec<String> = ui::EVENT_KINDS.iter().map(|k| ui::kind_name(*k)).collect();
                Failure::usage(format!("unknown event kind '{k}'"))
                    .hint(format!("valid kinds: {}", valid.join(", ")))
                    .into()
            })
        })
        .collect()
}

pub fn logs(ctx: &Ctx, args: LogsArgs) -> anyhow::Result<u8> {
    let kinds = parse_kinds(&args.kind)?;
    let client = Client::connect_running(&ctx.pipe)?;
    let events = client.subscribe()?;
    if !ctx.json() {
        ui::tip("streaming live events; press Ctrl+C to stop");
    }
    let p = ui::out();
    for event in events {
        let event = event?;
        if !kinds.is_empty() && !kinds.contains(&event.kind) {
            continue;
        }
        if ctx.json() {
            println!("{}", serde_json::to_string(&event)?);
        } else {
            println!("{}", ui::event_line(p, &event));
        }
    }
    if !ctx.json() {
        ui::note("the engine stopped");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::{FakeBackend, fake_state, temp_home, test_ctx, unique_pipe};
    use crate::server::{ControlServer, StopReason};

    #[test]
    fn on_says_when_another_account_approved_the_elevation() {
        const ME: &str = "S-1-5-21-1-2-3-1001";
        const ADMIN: &str = "S-1-5-21-1-2-3-500";
        let sids = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Elevated as this same account, or nothing known: nothing to say.
        assert_eq!(controller_note(ME, &sids(&[ME])), None);
        assert_eq!(controller_note(ME, &[]), None);
        // Not a controller (cannot happen after `on`): not this account's grant.
        assert_eq!(controller_note(ME, &sids(&[ADMIN])), None);
        let (note, tip) = controller_note(&ME.to_ascii_lowercase(), &sids(&[ADMIN, ME])).expect("a note");
        assert!(note.starts_with(&format!("the engine runs as {ADMIN}, ")), "{note}");
        assert!(note.contains("this account (s-1-5-21-1-2-3-1001) may turn it on and off"), "{note}");
        assert!(tip.contains("fastdpi status"), "{tip}");
    }

    #[test]
    fn control_commands_against_a_fake_daemon() {
        let pipe = unique_pipe();
        let home = temp_home("control");
        let ctx = test_ctx(&home, &pipe);
        let fake = FakeBackend::new();
        let (stop_tx, stop_rx) = crossbeam_channel::bounded(4);
        let mut server = ControlServer::bind(&pipe, fake.clone(), stop_tx).unwrap();

        assert_eq!(status(&ctx).unwrap(), 0);
        assert_eq!(off(&ctx, OffArgs { unload: false }).unwrap(), 0);
        assert_eq!(fake_state(&fake), ("default".into(), false));
        assert_eq!(toggle(&ctx).unwrap(), 0);
        assert!(fake_state(&fake).1);
        assert_eq!(use_profile(&ctx, "turkey").unwrap(), 0);
        assert_eq!(fake_state(&fake).0, "turkey");
        // Unknown profiles are refused locally, before the daemon is asked.
        assert!(use_profile(&ctx, "no-such-profile").is_err());
        assert_eq!(reload(&ctx).unwrap(), 0);
        // `on` with a running daemon: switch profile, then enable.
        off(&ctx, OffArgs { unload: true }).unwrap();
        assert_eq!(on(&ctx, OnArgs { profile: Some("minimal".into()), disabled: false, doh: false }).unwrap(), 0);
        assert_eq!(fake_state(&fake), ("minimal".into(), true));
        // `--doh` does not apply to an engine started without it, and
        // nothing changes.
        off(&ctx, OffArgs { unload: false }).unwrap();
        let err = on(&ctx, OnArgs { profile: Some("turkey".into()), disabled: false, doh: true }).unwrap_err();
        assert!(crate::error::report(&err).hint.unwrap().contains("fastdpi on --doh"));
        assert_eq!(fake_state(&fake), ("minimal".into(), false));
        // A profile in doh mode itself is fine.
        std::fs::create_dir_all(ctx.paths.profiles_dir()).unwrap();
        std::fs::write(ctx.paths.profile_file("own-doh"), "[dns]\nmode = \"doh\"\n").unwrap();
        assert_eq!(on(&ctx, OnArgs { profile: Some("own-doh".into()), disabled: false, doh: true }).unwrap(), 0);
        assert_eq!(fake_state(&fake), ("own-doh".into(), true));

        // `stop` asks for a shutdown and waits until the pipe is gone.
        let closer = std::thread::spawn(move || {
            assert_eq!(stop_rx.recv_timeout(Duration::from_secs(10)).unwrap(), StopReason::Ipc);
            server.close();
        });
        assert_eq!(stop(&ctx).unwrap(), 0);
        closer.join().unwrap();

        let err = status(&ctx).unwrap_err();
        assert_eq!(crate::error::report(&err).code, crate::error::EXIT_NOT_RUNNING);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn kinds_are_validated() {
        let kinds = parse_kinds(&["desync".into(), "DNS-redirect".into(), " ".into()]).unwrap();
        assert_eq!(kinds, [EventKind::Desync, EventKind::DnsRedirect]);
        let err = parse_kinds(&["bogus".into()]).unwrap_err();
        let report = crate::error::report(&err);
        assert_eq!(report.code, crate::error::EXIT_USAGE);
        assert!(report.hint.unwrap().contains("plugin-error"));
    }
}
