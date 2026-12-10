//! `fastdpi auto`: find the strategy that unblocks the given domains.

use super::{ensure_driver, require_profile};
use crate::cli::{AutoArgs, TuneProto};
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::{EXIT_INTERRUPTED, Failure};
use crate::ipc::{self, Request, Response};
use crate::ui::{self, Tone};
use fastdpi_check::tune::{BypassController, TuneOptions, TuneProgress, TuneProtocol, TuneReport};
use fastdpi_check::{CheckOptions, ProbeOutcome};
use fastdpi_config::{Paths, Profile, StrategyChain, StrategySpec, builtin, is_valid_name};
use fastdpi_engine::{Engine, EngineOptions, EngineState};
use fastdpi_policy::OverrideMode;
use serde::Serialize;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const DEFAULT_DOMAINS: [&str; 2] = ["discord.com", "youtube.com"];

pub fn auto(ctx: &Ctx, args: AutoArgs) -> anyhow::Result<u8> {
    // Everything that can fail without rights is checked here, before a
    // new elevated window opens.
    let domains = target_domains(&args.domains)?;
    let controls = control_hosts(&args)?;
    let elevated = fastdpi_sys::admin::is_elevated();
    if !elevated {
        // With administrator rights the base is read only once the data
        // directory is secured, below.
        let store = ctx.store();
        require_profile(&store, &args.base)?;
        store.load(&args.base)?;
    }
    if !args.dry_run {
        check_save_name(&args.save_as)?;
    }
    if args.apply && args.dry_run {
        ui::warning("--apply does nothing with --dry-run (no profile is saved)");
    }
    crate::install::warn_if_unsafe_location(ctx);
    if !elevated {
        return crate::elevate::relaunch_and_wait(ctx, "`fastdpi auto`");
    }
    // Secured first, then read from checked files: the engine compiles its
    // lists.
    ctx.prepare_data_dir()?;
    let files = crate::datadir::EngineFiles::open(ctx)?;
    let store = files.store()?;
    require_profile(&store, &args.base)?;
    let base = store.load(&args.base)?;
    files.check_profile(&base)?;
    ensure_driver(ctx)?;

    // A running engine would interfere with the measurements. It comes
    // back on when this process ends, however it ends (see DaemonPause):
    // closing the window or killing the process needs no handler here.
    let pause = Arc::new(DaemonPause::begin(&ctx.pipe)?);
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let cancel = cancel.clone();
        let pause = pause.clone();
        let presses = AtomicU8::new(0);
        let _ = ctrlc::set_handler(move || {
            if presses.fetch_add(1, Ordering::SeqCst) == 0 {
                cancel.store(true, Ordering::SeqCst);
                eprintln!("\nstopping after the current probe… (Ctrl+C again to quit now)");
            } else {
                pause.resume();
                std::process::exit(i32::from(EXIT_INTERRUPTED));
            }
        });
    }

    let result = tune(ctx, &args, &base, &domains, controls, &cancel);
    pause.resume();
    let report = result?;
    if cancel.load(Ordering::SeqCst) {
        ui::warning("tuning was interrupted; nothing saved");
        return Ok(EXIT_INTERRUPTED);
    }
    finish(ctx, &args, &base, &domains, &report)
}

/// Normalized domains, or the defaults.
fn target_domains(inputs: &[String]) -> anyhow::Result<Vec<String>> {
    if inputs.is_empty() {
        return Ok(DEFAULT_DOMAINS.iter().map(|d| d.to_string()).collect());
    }
    let mut domains = Vec::new();
    for input in inputs {
        let host = fastdpi_hostlist::normalize_host_input(input)
            .ok_or_else(|| Failure::usage(format!("'{input}' is not a domain name or URL")))?;
        if !domains.contains(&host) {
            domains.push(host);
        }
    }
    Ok(domains)
}

/// The control sites a winner is tried on (see
/// [`fastdpi_check::tune::CONTROL_HOSTS`]): `--control` ones, normalized,
/// or the built-in ones; None with `--no-controls`.
fn control_hosts(args: &AutoArgs) -> anyhow::Result<Option<Vec<String>>> {
    if args.no_controls {
        return Ok(None);
    }
    if args.controls.is_empty() {
        return Ok(Some(fastdpi_check::tune::CONTROL_HOSTS.iter().map(ToString::to_string).collect()));
    }
    let mut hosts = Vec::new();
    for input in &args.controls {
        let host = fastdpi_hostlist::normalize_host_input(input)
            .ok_or_else(|| Failure::usage(format!("'{input}' (--control) is not a domain name or URL")))?;
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(Some(hosts))
}

fn check_save_name(name: &str) -> anyhow::Result<()> {
    if !is_valid_name(name) {
        return Err(Failure::usage(format!("invalid profile name '{name}' for --save-as")).into());
    }
    if builtin::get(name).is_some() {
        return Err(Failure::new(format!("cannot save over the built-in profile '{name}'"))
            .hint("choose another name with --save-as, e.g. `--save-as my-auto`")
            .into());
    }
    Ok(())
}

/// Keeps a running background engine off while tuning.
///
/// The engine is paused through a connection that stays open meanwhile
/// (`Request::Pause`, see "Pauses" in [`crate::ipc`]): the engine turns
/// itself back on when that connection closes, also when this window is
/// closed or the process killed, which no handler here would survive.
/// [`resume`](Self::resume) ends it early, to report how the engine is.
///
/// An engine older than pauses is switched off and on instead (the Ctrl+C
/// handler, the end of the run and drop turn it back on); a closed window
/// leaves it off then, which the user is told.
struct DaemonPause {
    pipe: String,
    hold: Mutex<Hold>,
}

enum Hold {
    Nothing,
    /// The connection holding the pause.
    Lease(Box<Client>),
    /// An older engine, switched off with `Disable`.
    Switched,
}

impl DaemonPause {
    fn begin(pipe: &str) -> anyhow::Result<DaemonPause> {
        let mut hold = Hold::Nothing;
        if let Some(mut client) = Client::connect(pipe)? {
            let status = client.status()?;
            if matches!(status.state, EngineState::Running | EngineState::Paused { .. }) {
                hold = match client.request(&Request::Pause)? {
                    Response::Status { .. } => {
                        ui::note(
                            "the background engine is off while tuning; it comes back on when tuning ends or this \
                             window closes",
                        );
                        Hold::Lease(Box::new(client))
                    }
                    Response::Error { message } if message.starts_with(ipc::MALFORMED_PREFIX) => {
                        // The older engine hung up on the request it did
                        // not know.
                        let version = client.daemon_version.clone();
                        drop(client);
                        Client::connect_running(pipe)?.expect_status(&Request::Disable { unload: false })?;
                        ui::note("the background engine is off while tuning; it is turned back on afterwards");
                        ui::warning(format!(
                            "the running engine (fastdpi {version}) is older than this command: if this window is \
                             closed before tuning ends, it stays off until `fastdpi on`"
                        ));
                        Hold::Switched
                    }
                    Response::Error { message } => return Err(crate::client::refusal(message)),
                    other => {
                        return Err(Failure::new(format!("unexpected answer from the engine: {other:?}")).into());
                    }
                };
            }
        }
        Ok(DaemonPause { pipe: pipe.to_string(), hold: Mutex::new(hold) })
    }

    /// Ends the pause now (also from the Ctrl+C handler, hence the lock).
    fn resume(&self) {
        let hold = std::mem::replace(&mut *self.hold.lock().unwrap_or_else(PoisonError::into_inner), Hold::Nothing);
        match hold {
            Hold::Nothing => {}
            Hold::Lease(mut client) => match client.expect_status(&Request::Resume) {
                Ok(status) => match status.state {
                    EngineState::Running => ui::note("the background engine is on again"),
                    EngineState::Paused { reason } => {
                        ui::note(format!("the background engine is still paused ({reason})"));
                    }
                    // `fastdpi off` (or `on`, then the engine failed)
                    // meanwhile: a manual change ends the pause.
                    _ => ui::note(format!(
                        "the background engine stays as it was left meanwhile ({})",
                        ui::state_name(&status.state)
                    )),
                },
                // Dropping the connection ends the pause all the same.
                Err(e) => tracing::debug!("resuming the background engine: {e:#}"),
            },
            Hold::Switched => {
                let result = Client::connect(&self.pipe).and_then(|client| match client {
                    Some(mut client) => client.expect_status(&Request::Enable).map(drop),
                    None => Ok(()),
                });
                match result {
                    Ok(()) => ui::note("the background engine is on again"),
                    Err(e) => {
                        ui::warning(format!("could not turn the background engine back on: {e:#}; run `fastdpi on`"));
                    }
                }
            }
        }
    }
}

impl Drop for DaemonPause {
    fn drop(&mut self) {
        self.resume();
    }
}

/// Applies candidate strategies to the tuner's own connections.
struct EngineController<'a> {
    engine: &'a Engine,
    cancel: &'a AtomicBool,
    /// First engine error: the tuner only counts it as a failed candidate,
    /// but when nothing works it is the real cause.
    apply_error: Option<String>,
}

impl BypassController for EngineController<'_> {
    fn apply(&mut self, strategy: &str) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            anyhow::bail!("cancelled");
        }
        // Gated: MD5-only fakes reach only the servers auto mode would send
        // them to, so a Windows control site is judged as it would be used.
        let result = self
            .engine
            .set_strategy_override(Some(strategy), OverrideMode::Gated)
            .and_then(|()| self.engine.set_enabled(true));
        if let Err(e) = &result {
            tracing::warn!("cannot apply {strategy}: {e}");
            self.apply_error.get_or_insert_with(|| e.to_string());
        }
        Ok(result?)
    }

    fn clear(&mut self) -> anyhow::Result<()> {
        self.engine.set_enabled(false)?;
        self.engine.set_strategy_override(None, OverrideMode::Gated)?;
        Ok(())
    }

    fn server_os(&mut self, ip: std::net::IpAddr) -> Option<fastdpi_policy::ServerOs> {
        self.engine.server_os(ip)
    }
}

fn candidates(protocol: TuneProto) -> Vec<String> {
    let strategies = match protocol {
        TuneProto::Tls => fastdpi_desync::presets::tls_candidates(),
        TuneProto::Http => fastdpi_desync::presets::http_candidates(),
    };
    strategies.iter().map(ToString::to_string).collect()
}

fn tune(
    ctx: &Ctx,
    args: &AutoArgs,
    base: &Profile,
    domains: &[String],
    controls: Option<Vec<String>>,
    cancel: &AtomicBool,
) -> anyhow::Result<TuneReport> {
    // Lists are read through checked handles, as by the engine of `on`.
    let paths = crate::datadir::EngineFiles::open(ctx)?.engine_paths();
    let mut options = EngineOptions::new(base.clone(), paths);
    options.pid_scope = Some(std::process::id());
    options.plugins = false;
    options.enabled = false;
    let engine = Engine::start(options).map_err(|e| anyhow::Error::from(e).context("cannot start the engine"))?;

    let timeout = Duration::from_secs(args.timeout.max(1));
    let opts = TuneOptions {
        domains: domains.to_vec(),
        candidates: candidates(args.protocol),
        protocol: match args.protocol {
            TuneProto::Tls => TuneProtocol::Tls,
            TuneProto::Http => TuneProtocol::Http,
        },
        attempts: args.attempts.max(1),
        timeout,
        stop_at_first: !args.full,
        check: CheckOptions { timeout, ..CheckOptions::default() },
        // Accept what auto mode accepts: a candidate that lets the
        // handshake through but freezes the connection does not work.
        success_bytes: base.auto.success_bytes,
        controls,
    };
    let json = ctx.json();
    if !json {
        let p = ui::out();
        println!(
            "Tuning {} for {} ({} candidates, {} attempt(s) each{})",
            p.bold(match args.protocol {
                TuneProto::Tls => "HTTPS",
                TuneProto::Http => "HTTP",
            }),
            p.bold(domains.join(", ")),
            opts.candidates.len(),
            opts.attempts,
            if opts.stop_at_first { ", stopping at the first that works" } else { "" }
        );
        if opts.controls.is_some() {
            println!(
                "{}",
                p.dim(
                    "A candidate that works is also tried on sites that work without bypass, and refused if it \
                     breaks one"
                )
            );
        }
    }
    let mut controller = EngineController { engine: &engine, cancel, apply_error: None };
    let mut printer = ProgressPrinter::new(json);
    let report = fastdpi_check::tune::tune(&mut controller, &opts, &mut |event| printer.event(event));
    printer.end_line();
    if let Err(e) = engine.shutdown() {
        tracing::warn!("tuner engine shutdown: {e}");
    }
    if let Some(error) = controller.apply_error
        && report.best.is_none()
        && !cancel.load(Ordering::SeqCst)
    {
        return Err(Failure::new(format!("the engine could not apply the candidate strategies: {error}"))
            .hint("run `fastdpi doctor` to look for the cause")
            .into());
    }
    Ok(report)
}

/// Live progress: one line per candidate with a mark per probe.
struct ProgressPrinter {
    quiet: bool,
    open_line: bool,
    baseline_header: bool,
}

impl ProgressPrinter {
    fn new(json: bool) -> Self {
        Self { quiet: json || ui::quiet(), open_line: false, baseline_header: false }
    }

    fn end_line(&mut self) {
        if self.open_line {
            println!();
            self.open_line = false;
        }
    }

    fn event(&mut self, event: TuneProgress) {
        if self.quiet {
            return;
        }
        let p = ui::out();
        match event {
            TuneProgress::Resolving { .. } => {}
            TuneProgress::Baseline { domain, outcome } => {
                if !self.baseline_header {
                    println!("{}", p.dim("Without bypass:"));
                    self.baseline_header = true;
                }
                let tone = if outcome.is_ok() { Tone::Ok } else { Tone::Bad };
                println!("  {} {domain:<24} {}", p.mark(tone), outcome_text(&outcome));
            }
            TuneProgress::Candidate { index, total, strategy } => {
                self.end_line();
                let width = total.to_string().len();
                print!("{} {:<52} ", p.dim(format!("[{:>width$}/{total}]", index + 1)), strategy);
                self.open_line = true;
            }
            TuneProgress::ControlBaseline { domain, outcome } => {
                let tone = if outcome.is_ok() { Tone::Ok } else { Tone::Dim };
                let note = if outcome.is_ok() { "control" } else { "control, not used" };
                println!("  {} {domain:<24} {} {}", p.mark(tone), outcome_text(&outcome), p.dim(format!("({note})")));
            }
            TuneProgress::Probe { outcome, .. } | TuneProgress::ControlProbe { outcome, .. } => {
                print!("{}", p.mark(if outcome.is_ok() { Tone::Ok } else { Tone::Bad }));
            }
            TuneProgress::CandidateDone { successes, total, broke, .. } => {
                let unblocked = total > 0 && successes == total;
                let tone = if unblocked && broke.is_empty() { Tone::Ok } else { Tone::Dim };
                let mut text = format!("{successes}/{total}");
                if !broke.is_empty() {
                    text.push_str(&format!(", refused: breaks {}", broke.join(", ")));
                }
                println!(" {}", p.tone(tone, text));
                self.open_line = false;
            }
            TuneProgress::Skipped { index, total, strategy, reason } => {
                self.end_line();
                let width = total.to_string().len();
                println!(
                    "{} {:<52} {}",
                    p.dim(format!("[{:>width$}/{total}]", index + 1)),
                    strategy,
                    p.dim(format!("skipped: {reason}"))
                );
            }
        }
        let _ = std::io::stdout().flush();
    }
}

fn outcome_text(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Ok { latency_ms, detail } => format!("ok ({detail}, {latency_ms} ms)"),
        ProbeOutcome::Reset => "connection reset".into(),
        ProbeOutcome::Timeout => "timed out".into(),
        ProbeOutcome::Refused => "connection refused".into(),
        ProbeOutcome::ConnectFailed(e) => format!("connect failed: {e}"),
        ProbeOutcome::Alert(a) => format!("TLS alert: {a}"),
        ProbeOutcome::CertError(e) => format!("certificate error: {e}"),
        ProbeOutcome::BlockPage(url) => format!("block page: {url}"),
        ProbeOutcome::Other(e) => e.clone(),
    }
}

/// What to try when no candidate passed. Every candidate has been tried by
/// then (the tuner only stops early at a winner); `--full` would only run
/// the probes a candidate skips after its first failure, so it cannot find
/// a winner either.
fn no_winner_hint(report: &TuneReport) -> String {
    let tuned = report.targets.iter().filter(|(d, ip)| ip.is_some() && !report.already_ok.contains(d)).count();
    let partial = report.results.iter().any(|r| r.successes > 0);
    let mut hint = String::new();
    let refused: Vec<&str> =
        report.results.iter().filter(|r| r.unblocked() && !r.broke.is_empty()).map(|r| r.strategy.as_str()).collect();
    if !refused.is_empty() {
        hint.push_str(&format!(
            "{} unblocked every domain but broke sites that work without bypass, so {} refused; `--no-controls` \
             accepts such a candidate, at the risk of breaking those sites wherever its chain applies; ",
            refused.join(" | "),
            if refused.len() == 1 { "it was" } else { "they were" }
        ));
    }
    if tuned > 1 && partial {
        hint.push_str(
            "a candidate must unblock every domain at once, and some got part of the way: tune the domains one \
             at a time (`fastdpi auto DOMAIN`, then `--base auto` for the next so the first result is kept); ",
        );
    }
    hint.push_str("if `fastdpi check DOMAIN` reports an IP block, no DPI strategy can help");
    hint
}

/// Where the winning strategy goes for one tuned domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placement {
    pub domain: String,
    /// Position of the `[[rules]]` entry whose hosts include the domain;
    /// None for the profile-level chain.
    #[serde(skip)]
    pub index: Option<usize>,
    /// That rule's label (`discord`, `rules[2]`).
    pub rule: Option<String>,
    /// The base's `targets.exclude` names the domain, so no chain applies.
    pub excluded: bool,
}

/// Which chain each tuned domain uses in `base`: the first rule matching it
/// by name, else by its tuned address, else the profile-level chain, as the
/// policy decides. Only the domains the candidates were tried on (blocked
/// ones) count; all of them when there are none.
pub fn placements(base: &Profile, paths: &Paths, report: &TuneReport) -> anyhow::Result<Vec<Placement>> {
    let compiled = fastdpi_policy::CompiledProfile::compile(base, paths)
        .map_err(|e| anyhow::Error::from(e).context(format!("cannot compile profile '{}'", base.name)))?;
    let tuned: Vec<&(String, Option<std::net::IpAddr>)> =
        report.targets.iter().filter(|(d, ip)| ip.is_some() && !report.already_ok.contains(d)).collect();
    let targets = if tuned.is_empty() { report.targets.iter().collect() } else { tuned };
    Ok(targets
        .into_iter()
        .map(|(domain, ip)| {
            let rule = match ip {
                Some(ip) => compiled.rules.find(Some(domain), *ip),
                None => compiled.rules.by_name(domain),
            };
            Placement {
                domain: domain.clone(),
                index: rule.map(|r| r.index),
                rule: rule.map(|r| r.label.to_string()),
                excluded: compiled.hosts.exclude.matches(domain),
            }
        })
        .collect())
}

/// `[best, runners-up..., previous...]` without repeats.
fn new_chain(best: &str, alternatives: &[String], previous: &[&StrategySpec]) -> StrategyChain {
    let mut fallback: Vec<String> = Vec::new();
    for strategy in alternatives.iter().map(String::as_str).chain(previous.iter().map(|s| s.as_str())) {
        if strategy != best && !fallback.iter().any(|s| s == strategy) {
            fallback.push(strategy.to_string());
        }
    }
    StrategyChain { strategy: StrategySpec::new(best), fallback: fallback.into_iter().map(StrategySpec::new).collect() }
}

/// The profile to save: the base with the winning strategy first, the
/// runners-up next and the old chain after them, so auto mode still has
/// somewhere to escalate to when the winner stops working.
///
/// The chain is the one the tuned domains use (see [`placements`]): that
/// of the rule covering them, which gets a chain of its own if it had none
/// (starting from the profile-level one), or the profile-level chain. With
/// domains under several rules, each of those chains is changed.
pub fn tuned_profile(
    base: &Profile,
    name: &str,
    protocol: TuneProto,
    report: &TuneReport,
    domains: &[String],
    placements: &[Placement],
) -> Option<Profile> {
    let best = report.best.clone()?;
    let mut profile = base.clone();
    profile.name = name.to_string();
    profile.extends = None;
    profile.description = format!("Auto-tuned for {} (base: {})", domains.join(", "), base.name);
    let mut chains: Vec<Option<usize>> = Vec::new();
    for placement in placements.iter().filter(|p| !p.excluded) {
        if !chains.contains(&placement.index) {
            chains.push(placement.index);
        }
    }
    if chains.is_empty() {
        chains.push(None);
    }
    let level = |p: &Profile| match protocol {
        TuneProto::Tls => p.tls.clone(),
        TuneProto::Http => p.http.clone(),
    };
    let base_level = level(base);
    let profile_chain: Vec<&StrategySpec> = std::iter::once(&base_level.strategy).chain(&base_level.fallback).collect();
    for target in chains {
        match target.and_then(|i| profile.rules.get_mut(i)) {
            Some(rule) => {
                let own = match protocol {
                    TuneProto::Tls => &mut rule.tls,
                    TuneProto::Http => &mut rule.http,
                };
                let previous: Vec<&StrategySpec> = match &*own {
                    Some(chain) => std::iter::once(&chain.strategy).chain(&chain.fallback).collect(),
                    None => profile_chain.clone(),
                };
                let chain = new_chain(&best, &report.alternatives, &previous);
                *own = Some(chain);
            }
            None => {
                let chain = new_chain(&best, &report.alternatives, &profile_chain);
                let rule = match protocol {
                    TuneProto::Tls => &mut profile.tls,
                    TuneProto::Http => &mut profile.http,
                };
                rule.strategy = chain.strategy;
                rule.fallback = chain.fallback;
            }
        }
    }
    // Rules only choose chains; whether the protocol is handled at all is
    // the profile-level switch.
    match protocol {
        TuneProto::Tls => profile.tls.enabled = true,
        TuneProto::Http => profile.http.enabled = true,
    }
    Some(profile)
}

/// `rule discord's tls chain`, `the profile-level tls chain`.
fn chain_name(rule: Option<&str>, protocol: TuneProto) -> String {
    let proto = match protocol {
        TuneProto::Tls => "tls",
        TuneProto::Http => "http",
    };
    match rule {
        Some(rule) => format!("rule {rule}'s {proto} chain"),
        None => format!("the profile-level {proto} chain"),
    }
}

/// One line per chain the strategy goes into, with the domains using it
/// (`rule discord's tls chain for discord.com`), and the domains no chain
/// applies to because the base excludes them.
fn placement_lines(placements: &[Placement], protocol: TuneProto) -> (Vec<String>, Vec<&str>) {
    let mut groups: Vec<(Option<&str>, Vec<&str>)> = Vec::new();
    let mut excluded = Vec::new();
    for p in placements {
        if p.excluded {
            excluded.push(p.domain.as_str());
            continue;
        }
        match groups.iter_mut().find(|(rule, _)| *rule == p.rule.as_deref()) {
            Some((_, domains)) => domains.push(&p.domain),
            None => groups.push((p.rule.as_deref(), vec![&p.domain])),
        }
    }
    let lines = groups
        .iter()
        .map(|(rule, domains)| format!("{} for {}", chain_name(*rule, protocol), domains.join(", ")))
        .collect();
    (lines, excluded)
}

/// With a base that targets every site (`targets.all`, as `universal`
/// does), the profile-level chain is every site's: a winner placed there
/// becomes level 0 for all of them, not only for the tuned domains. Says
/// so, with the control sites it was tried on.
fn every_site_warning(base: &Profile, placements: &[Placement], best: &str, report: &TuneReport) -> Option<String> {
    if !base.targets.all || !placements.iter().any(|p| p.index.is_none() && !p.excluded) {
        return None;
    }
    let tried = if report.controls.is_empty() {
        "it was not tried on any site that works without bypass".to_string()
    } else {
        format!("of the sites that work without bypass it was tried on {}", report.controls.join(", "))
    };
    Some(format!(
        "profile {} targets every site, so {best} becomes level 0 for every site, not only for the tuned domains; \
         {tried}",
        base.name
    ))
}

fn finish(ctx: &Ctx, args: &AutoArgs, base: &Profile, domains: &[String], report: &TuneReport) -> anyhow::Result<u8> {
    let unresolved: Vec<&str> = report.targets.iter().filter(|(_, ip)| ip.is_none()).map(|(d, _)| d.as_str()).collect();
    let nothing_blocked = report.results.is_empty() && unresolved.len() < report.targets.len();
    let placements = if report.best.is_some() {
        placements(base, &crate::datadir::EngineFiles::open(ctx)?.engine_paths(), report)?
    } else {
        Vec::new()
    };
    let profile = tuned_profile(base, &args.save_as, args.protocol, report, domains, &placements);

    let mut saved = None;
    if let Some(profile) = &profile
        && !args.dry_run
    {
        saved = Some(ctx.store().save(profile)?);
    }
    let mut applied = false;
    if saved.is_some() && args.apply {
        match Client::connect(&ctx.pipe)? {
            Some(mut client) => {
                client.expect_status(&Request::Use { profile: args.save_as.clone() })?;
                applied = true;
            }
            None => ui::note(format!("no engine is running; start it with `fastdpi on -p {}`", args.save_as)),
        }
    }

    if ctx.json() {
        ui::print_json(&serde_json::json!({
            "report": report,
            "saved": saved,
            "profile": saved.as_ref().map(|_| args.save_as.clone()),
            "placements": placements,
            "every_site": report.best.as_deref().and_then(|best| every_site_warning(base, &placements, best, report)),
            "applied": applied,
        }))?;
        return Ok(if report.best.is_some() || nothing_blocked { 0 } else { crate::error::EXIT_ERROR });
    }

    let p = ui::out();
    println!();
    for domain in &unresolved {
        println!("{} could not resolve {domain}; skipped", p.mark(Tone::Warn));
    }
    if nothing_blocked {
        ui::success("every domain is reachable without bypass; nothing to tune");
        return Ok(0);
    }
    if !report.results.is_empty() {
        let mut table = ui::table(["#", "Strategy", "Passed", "Avg latency"]);
        for (i, result) in report.results.iter().enumerate() {
            let is_best = report.best.as_deref() == Some(result.strategy.as_str());
            let tone = if is_best {
                Tone::Ok
            } else if result.passed() {
                Tone::Info
            } else {
                Tone::Dim
            };
            table.add_row(vec![
                ui::cell(i + 1, Tone::Dim),
                ui::cell(&result.strategy, tone),
                ui::cell(
                    if result.broke.is_empty() {
                        format!("{}/{}", result.successes, result.total)
                    } else {
                        format!("{}/{}, breaks {}", result.successes, result.total, result.broke.join(", "))
                    },
                    tone,
                ),
                ui::cell(result.avg_latency_ms.map_or("-".to_string(), |ms| format!("{ms} ms")), Tone::Plain),
            ]);
        }
        println!("{table}");
    }
    let Some(best) = &report.best else {
        return Err(Failure::new("no candidate unblocked every domain").hint(no_winner_hint(report)).into());
    };
    ui::success(format!("best strategy: {}", p.cyan(best)));
    if !report.alternatives.is_empty() {
        ui::note(format!("  also working: {}", report.alternatives.join(" | ")));
    }
    if !report.skipped.is_empty() {
        ui::note(format!(
            "  not tried for the Windows server of {}: {}",
            report.windows_servers.join(", "),
            report.skipped.join(" | ")
        ));
    }
    for warning in &report.warnings {
        ui::warning(warning);
    }
    let (lines, excluded) = placement_lines(&placements, args.protocol);
    let lead = if saved.is_some() { "leads" } else { "would lead" };
    for line in lines {
        ui::note(format!("  it {lead} {line}"));
    }
    if let Some(warning) = every_site_warning(base, &placements, best, report) {
        ui::warning(warning);
    }
    if !excluded.is_empty() {
        ui::warning(format!(
            "{} {} excluded by targets.exclude of profile {}, so no strategy applies to {}",
            excluded.join(", "),
            if excluded.len() == 1 { "is" } else { "are" },
            base.name,
            if excluded.len() == 1 { "it" } else { "them" }
        ));
    }
    match &saved {
        Some(path) => {
            ui::success(format!("saved as profile {} ({})", p.bold(&args.save_as), path.display()));
            if applied {
                ui::success(format!("the running engine now uses {}", args.save_as));
            } else if !args.apply {
                ui::tip(format!("use it with `fastdpi on -p {0}` or `fastdpi use {0}`", args.save_as));
            }
        }
        None => ui::tip("dry run: nothing saved"),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_check::tune::CandidateResult;

    fn report(best: Option<&str>, alternatives: &[&str]) -> TuneReport {
        TuneReport {
            targets: vec![("discord.com".into(), Some([1, 2, 3, 4].into()))],
            already_ok: vec![],
            results: vec![CandidateResult {
                strategy: "split(1)".into(),
                successes: 2,
                total: 2,
                avg_latency_ms: Some(5),
                broke: vec![],
            }],
            best: best.map(str::to_string),
            alternatives: alternatives.iter().map(|s| s.to_string()).collect(),
            ..TuneReport::default()
        }
    }

    #[test]
    fn default_domains_and_normalization() {
        assert_eq!(target_domains(&[]).unwrap(), ["discord.com", "youtube.com"]);
        assert_eq!(target_domains(&["https://Discord.com/app".into(), "discord.com".into()]).unwrap(), ["discord.com"]);
        assert!(target_domains(&["not a domain".into()]).is_err());
    }

    #[test]
    fn save_names() {
        assert!(check_save_name("auto").is_ok());
        assert!(check_save_name("default").is_err());
        assert!(check_save_name("../x").is_err());
    }

    #[test]
    fn candidates_parse() {
        for protocol in [TuneProto::Tls, TuneProto::Http] {
            let list = candidates(protocol);
            assert!(!list.is_empty());
            for c in list {
                c.parse::<fastdpi_desync::Strategy>().unwrap();
            }
        }
    }

    fn at_profile_level(domain: &str) -> Placement {
        Placement { domain: domain.into(), index: None, rule: None, excluded: false }
    }

    #[test]
    fn tuned_profile_puts_the_winner_first() {
        let base = Profile::default();
        let domains = vec!["discord.com".to_string()];
        let here = [at_profile_level("discord.com")];
        let profile =
            tuned_profile(&base, "auto", TuneProto::Tls, &report(Some("split(1)"), &["disorder(1)"]), &domains, &here)
                .unwrap();
        assert_eq!(profile.name, "auto");
        assert_eq!(profile.extends, None);
        assert_eq!(profile.tls.strategy.as_str(), "split(1)");
        assert_eq!(profile.tls.fallback[0].as_str(), "disorder(1)");
        assert_eq!(profile.tls.fallback[1].as_str(), base.tls.strategy.as_str());
        assert_eq!(profile.tls.fallback.len(), 2 + base.tls.fallback.len());
        assert_eq!(profile.http, base.http);
        profile.validate().unwrap();

        let http = tuned_profile(
            &base,
            "auto",
            TuneProto::Http,
            &report(Some("hostcase split(host+1)"), &[]),
            &domains,
            &here,
        )
        .unwrap();
        assert_eq!(http.http.strategy.as_str(), "hostcase split(host+1)");
        assert!(
            http.http.fallback.iter().all(|s| s.as_str() != "hostcase split(host+1)"),
            "no duplicate of the winner"
        );
        assert_eq!(http.tls, base.tls);

        assert!(tuned_profile(&base, "auto", TuneProto::Tls, &report(None, &[]), &domains, &here).is_none());
        // Nothing to place (no domain resolved): the profile level.
        let none = tuned_profile(&base, "auto", TuneProto::Tls, &report(Some("split(1)"), &[]), &domains, &[]).unwrap();
        assert_eq!(none.tls.strategy.as_str(), "split(1)");
    }

    fn paths() -> Paths {
        Paths::with_root(std::env::temp_dir().join("fastdpi-auto-tests-unused"))
    }

    fn turkey() -> Profile {
        let text = builtin::get("turkey").unwrap();
        let mut profile = fastdpi_config::parse_profile(text, "turkey").unwrap();
        // As the store resolves `extends = "default"`: the default profile's
        // other sections stay in place.
        profile.extends = None;
        profile
    }

    fn report_for(targets: &[(&str, Option<[u8; 4]>)], already_ok: &[&str]) -> TuneReport {
        TuneReport {
            targets: targets.iter().map(|(d, ip)| (d.to_string(), ip.map(std::net::IpAddr::from))).collect(),
            already_ok: already_ok.iter().map(|d| d.to_string()).collect(),
            results: vec![],
            best: Some("split(1)".into()),
            alternatives: vec!["disorder(1)".into()],
            ..TuneReport::default()
        }
    }

    #[test]
    fn the_hint_without_a_winner_never_suggests_full() {
        let mut report = report_for(&[("a.example", Some([192, 0, 2, 1])), ("b.example", Some([192, 0, 2, 2]))], &[]);
        report.best = None;
        report.alternatives.clear();
        report.results = vec![CandidateResult {
            strategy: "split(1)".into(),
            successes: 0,
            total: 4,
            avg_latency_ms: None,
            broke: vec![],
        }];
        let hint = no_winner_hint(&report);
        assert!(!hint.contains("--full") && hint.contains("IP block") && !hint.contains("one at a time"), "{hint}");
        assert!(!hint.contains("--no-controls"), "{hint}");
        report.results[0].successes = 2;
        assert!(no_winner_hint(&report).contains("one at a time"));
        // A single tuned domain: nothing to split.
        report.already_ok = vec!["b.example".into()];
        assert!(!no_winner_hint(&report).contains("one at a time"));
        // One unblocked it but broke a site that works.
        report.results[0].successes = 4;
        report.results[0].broke = vec!["b.example".into()];
        let hint = no_winner_hint(&report);
        assert!(hint.starts_with("split(1) unblocked every domain but broke sites") && hint.contains("--no-controls"));
    }

    #[test]
    fn control_sites_from_the_arguments() {
        let args = |extra: &[&str]| {
            let mut argv = vec!["fastdpi", "auto"];
            argv.extend_from_slice(extra);
            let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(argv).unwrap();
            let Some(crate::cli::Command::Auto(auto)) = cli.command else { panic!() };
            auto
        };
        let builtin: Vec<String> = fastdpi_check::tune::CONTROL_HOSTS.iter().map(ToString::to_string).collect();
        assert_eq!(control_hosts(&args(&[])).unwrap(), Some(builtin));
        assert_eq!(control_hosts(&args(&["--no-controls"])).unwrap(), None);
        let given = control_hosts(&args(&["--control", "https://Example.org/x", "--control", "example.org"])).unwrap();
        assert_eq!(given, Some(vec!["example.org".to_string()]));
        assert!(control_hosts(&args(&["--control", "not a domain"])).is_err());
    }

    #[test]
    fn a_winner_for_every_site_says_so() {
        let universal = fastdpi_config::parse_profile(builtin::get("universal").unwrap(), "universal").unwrap();
        assert!(universal.targets.all);
        let mut report = report_for(&[("blocked.example", Some([192, 0, 2, 1]))], &[]);
        report.controls = vec!["www.wikipedia.org".into(), "www.office.com".into()];
        let placed = placements(&universal, &paths(), &report).unwrap();
        let warning = every_site_warning(&universal, &placed, "split(1)", &report).unwrap();
        assert!(warning.contains("split(1) becomes level 0 for every site"), "{warning}");
        assert!(warning.contains("tried on www.wikipedia.org, www.office.com"), "{warning}");
        report.controls.clear();
        let warning = every_site_warning(&universal, &placed, "split(1)", &report).unwrap();
        assert!(warning.contains("not tried on any site"), "{warning}");

        // A base that targets listed sites, or a winner that goes into a
        // rule's chain: only the sites using that chain get it.
        let turkey = turkey();
        let placed = placements(&turkey, &paths(), &report).unwrap();
        assert!(every_site_warning(&turkey, &placed, "split(1)", &report).is_none());
        let in_rule =
            [Placement { domain: "discord.com".into(), index: Some(0), rule: Some("x".into()), excluded: false }];
        assert!(every_site_warning(&universal, &in_rule, "split(1)", &report).is_none());
    }

    #[test]
    fn placements_follow_the_rules() {
        let mut base = turkey();
        base.targets.exclude = vec!["blocked.example".into()];
        base.rules.push(fastdpi_config::HostRule { ips: vec!["198.51.100.0/24".into()], ..Default::default() });
        let report = report_for(
            &[
                ("discord.com", Some([162, 159, 135, 232])),
                ("roblox.com", Some([128, 116, 0, 1])),
                ("youtube.com", Some([142, 250, 0, 1])),
                ("by-address.example", Some([198, 51, 100, 7])),
                ("blocked.example", Some([192, 0, 2, 1])),
                ("fine.example", Some([192, 0, 2, 2])),
                ("unresolved.example", None),
            ],
            &["fine.example"],
        );
        let placed = placements(&base, &paths(), &report).unwrap();
        let summary: Vec<(&str, Option<&str>, Option<usize>, bool)> =
            placed.iter().map(|p| (p.domain.as_str(), p.rule.as_deref(), p.index, p.excluded)).collect();
        assert_eq!(
            summary,
            [
                ("discord.com", Some("discord"), Some(0), false),
                ("roblox.com", Some("roblox"), Some(1), false),
                ("youtube.com", None, None, false),
                ("by-address.example", Some("rules[3]"), Some(3), false),
                ("blocked.example", None, None, true),
            ],
            "already reachable and unresolved domains were not tuned"
        );

        // Nothing was blocked: every domain counts, unresolved ones by name.
        let report = report_for(&[("discord.com", None), ("fine.example", Some([192, 0, 2, 2]))], &["fine.example"]);
        let placed = placements(&base, &paths(), &report).unwrap();
        assert_eq!(placed.iter().map(|p| p.rule.as_deref()).collect::<Vec<_>>(), [Some("discord"), None]);
    }

    #[test]
    fn the_winner_goes_into_the_rule_of_the_tuned_domains() {
        let base = turkey();
        let domains = vec!["discord.com".to_string()];
        let report = report_for(&[("discord.com", Some([162, 159, 135, 232]))], &[]);
        let placed = placements(&base, &paths(), &report).unwrap();
        let profile = tuned_profile(&base, "auto", TuneProto::Tls, &report, &domains, &placed).unwrap();
        profile.validate().unwrap();
        // The profile level is untouched; the discord rule leads with the
        // winner and keeps its old chain behind the runners-up.
        assert_eq!(profile.tls, base.tls);
        let old = base.rules[0].tls.as_ref().unwrap();
        let new = profile.rules[0].tls.as_ref().unwrap();
        assert_eq!(new.strategy.as_str(), "split(1)");
        assert_eq!(new.fallback[0].as_str(), "disorder(1)");
        assert_eq!(new.fallback[1], old.strategy);
        assert_eq!(new.fallback[2..], old.fallback[..]);
        assert_eq!(profile.rules[1], base.rules[1], "roblox is not touched");

        let (lines, excluded) = placement_lines(&placed, TuneProto::Tls);
        assert_eq!(lines, ["rule discord's tls chain for discord.com"]);
        assert!(excluded.is_empty());
    }

    #[test]
    fn domains_under_several_chains_change_each() {
        let mut base = turkey();
        // A rule without an http chain gets one, built on the profile's.
        base.rules[0].http = None;
        let domains = vec!["discord.com".to_string(), "youtube.com".to_string()];
        let placed = vec![
            Placement { domain: "discord.com".into(), index: Some(0), rule: Some("discord".into()), excluded: false },
            at_profile_level("youtube.com"),
            Placement { domain: "x.example".into(), index: None, rule: None, excluded: true },
        ];
        let report = report_for(&[], &[]);
        let profile = tuned_profile(&base, "auto", TuneProto::Http, &report, &domains, &placed).unwrap();
        profile.validate().unwrap();
        assert_eq!(profile.http.strategy.as_str(), "split(1)");
        let rule = profile.rules[0].http.as_ref().unwrap();
        assert_eq!(rule.strategy.as_str(), "split(1)");
        assert_eq!(rule.fallback[0].as_str(), "disorder(1)");
        assert_eq!(rule.fallback[1], base.http.strategy, "the profile-level chain follows");
        assert_eq!(profile.rules[0].tls, base.rules[0].tls);

        let (lines, excluded) = placement_lines(&placed, TuneProto::Http);
        assert_eq!(
            lines,
            ["rule discord's http chain for discord.com", "the profile-level http chain for youtube.com"]
        );
        assert_eq!(excluded, ["x.example"]);
    }
}
