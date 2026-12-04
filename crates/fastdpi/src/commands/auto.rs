//! `fastdpi auto`: find the strategy that unblocks the given domains.

use super::{ensure_driver, require_profile};
use crate::cli::{AutoArgs, TuneProto};
use crate::client::Client;
use crate::ctx::Ctx;
use crate::error::{EXIT_INTERRUPTED, Failure};
use crate::ipc::Request;
use crate::ui::{self, Tone};
use fastdpi_check::tune::{BypassController, TuneOptions, TuneProgress, TuneProtocol, TuneReport};
use fastdpi_check::{CheckOptions, ProbeOutcome};
use fastdpi_config::{Profile, StrategySpec, builtin, is_valid_name};
use fastdpi_engine::{Engine, EngineOptions, EngineState};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

const DEFAULT_DOMAINS: [&str; 2] = ["discord.com", "youtube.com"];

pub fn auto(ctx: &Ctx, args: AutoArgs) -> anyhow::Result<u8> {
    // Everything that can fail without rights is checked here, before a
    // new elevated window opens.
    let domains = target_domains(&args.domains)?;
    let store = ctx.store();
    require_profile(&store, &args.base)?;
    store.load(&args.base)?;
    if !args.dry_run {
        check_save_name(&args.save_as)?;
    }
    if args.apply && args.dry_run {
        ui::warning("--apply does nothing with --dry-run (no profile is saved)");
    }
    crate::install::warn_if_unsafe_location(ctx);
    if !fastdpi_sys::admin::is_elevated() {
        return crate::elevate::relaunch_and_wait(ctx, "`fastdpi auto`");
    }
    ctx.prepare_data_dir()?;
    // Again from checked files: the engine compiles its lists.
    let files = crate::datadir::EngineFiles::open(ctx)?;
    let base = files.store()?.load(&args.base)?;
    files.check_profile(&base)?;
    ensure_driver(ctx)?;

    // A running engine would interfere with the measurements.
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

    let result = tune(ctx, &args, &base, &domains, &cancel);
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

/// Turns a running daemon off for the duration of the tuning and back on
/// afterwards (also from the Ctrl+C handler, hence the atomic).
struct DaemonPause {
    pipe: String,
    active: AtomicBool,
}

impl DaemonPause {
    fn begin(pipe: &str) -> anyhow::Result<DaemonPause> {
        let pause = DaemonPause { pipe: pipe.to_string(), active: AtomicBool::new(false) };
        if let Some(mut client) = Client::connect(pipe)? {
            let status = client.status()?;
            if matches!(status.state, EngineState::Running | EngineState::Paused { .. }) {
                client.expect_status(&Request::Disable { unload: false })?;
                pause.active.store(true, Ordering::SeqCst);
                ui::note("the background engine is off while tuning; it is turned back on afterwards");
            }
        }
        Ok(pause)
    }

    fn resume(&self) {
        if !self.active.swap(false, Ordering::SeqCst) {
            return;
        }
        let result = Client::connect(&self.pipe).and_then(|client| match client {
            Some(mut client) => client.expect_status(&Request::Enable).map(drop),
            None => Ok(()),
        });
        match result {
            Ok(()) => ui::note("the background engine is on again"),
            Err(e) => ui::warning(format!("could not turn the background engine back on: {e:#}; run `fastdpi on`")),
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
        let result = self.engine.set_strategy_override(Some(strategy)).and_then(|()| self.engine.set_enabled(true));
        if let Err(e) = &result {
            tracing::warn!("cannot apply {strategy}: {e}");
            self.apply_error.get_or_insert_with(|| e.to_string());
        }
        Ok(result?)
    }

    fn clear(&mut self) -> anyhow::Result<()> {
        self.engine.set_enabled(false)?;
        self.engine.set_strategy_override(None)?;
        Ok(())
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
    cancel: &AtomicBool,
) -> anyhow::Result<TuneReport> {
    let mut options = EngineOptions::new(base.clone(), ctx.paths.clone());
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
            TuneProgress::Probe { outcome, .. } => {
                print!("{}", p.mark(if outcome.is_ok() { Tone::Ok } else { Tone::Bad }));
            }
            TuneProgress::CandidateDone { successes, total, .. } => {
                let tone = if total > 0 && successes == total { Tone::Ok } else { Tone::Dim };
                println!(" {}", p.tone(tone, format!("{successes}/{total}")));
                self.open_line = false;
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

/// The profile to save: the base with the winning strategy first, the
/// runners-up next and the base's own chain after them, so auto mode still
/// has somewhere to escalate to when the winner stops working.
pub fn tuned_profile(
    base: &Profile,
    name: &str,
    protocol: TuneProto,
    report: &TuneReport,
    domains: &[String],
) -> Option<Profile> {
    let best = report.best.clone()?;
    let mut profile = base.clone();
    profile.name = name.to_string();
    profile.extends = None;
    profile.description = format!("Auto-tuned for {} (base: {})", domains.join(", "), base.name);
    let rule = match protocol {
        TuneProto::Tls => &mut profile.tls,
        TuneProto::Http => &mut profile.http,
    };
    let previous: Vec<String> =
        std::iter::once(&rule.strategy).chain(&rule.fallback).map(|s| s.as_str().to_string()).collect();
    let mut fallback: Vec<String> = Vec::new();
    for strategy in report.alternatives.iter().chain(&previous) {
        if *strategy != best && !fallback.contains(strategy) {
            fallback.push(strategy.clone());
        }
    }
    rule.enabled = true;
    rule.strategy = StrategySpec::new(best);
    rule.fallback = fallback.into_iter().map(StrategySpec::new).collect();
    Some(profile)
}

fn finish(ctx: &Ctx, args: &AutoArgs, base: &Profile, domains: &[String], report: &TuneReport) -> anyhow::Result<u8> {
    let unresolved: Vec<&str> = report.targets.iter().filter(|(_, ip)| ip.is_none()).map(|(d, _)| d.as_str()).collect();
    let nothing_blocked = report.results.is_empty() && unresolved.len() < report.targets.len();
    let profile = tuned_profile(base, &args.save_as, args.protocol, report, domains);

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
                ui::cell(format!("{}/{}", result.successes, result.total), tone),
                ui::cell(result.avg_latency_ms.map_or("-".to_string(), |ms| format!("{ms} ms")), Tone::Plain),
            ]);
        }
        println!("{table}");
    }
    let Some(best) = &report.best else {
        let mut hint = String::new();
        if !args.full {
            hint.push_str("try every candidate with --full; ");
        }
        hint.push_str("if `fastdpi check DOMAIN` reports an IP block, no DPI strategy can help");
        return Err(Failure::new("no candidate unblocked every domain").hint(hint).into());
    };
    ui::success(format!("best strategy: {}", p.cyan(best)));
    if !report.alternatives.is_empty() {
        ui::note(format!("  also working: {}", report.alternatives.join(" | ")));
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
            }],
            best: best.map(str::to_string),
            alternatives: alternatives.iter().map(|s| s.to_string()).collect(),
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

    #[test]
    fn tuned_profile_puts_the_winner_first() {
        let base = Profile::default();
        let domains = vec!["discord.com".to_string()];
        let profile =
            tuned_profile(&base, "auto", TuneProto::Tls, &report(Some("split(1)"), &["disorder(1)"]), &domains)
                .unwrap();
        assert_eq!(profile.name, "auto");
        assert_eq!(profile.extends, None);
        assert_eq!(profile.tls.strategy.as_str(), "split(1)");
        assert_eq!(profile.tls.fallback[0].as_str(), "disorder(1)");
        assert_eq!(profile.tls.fallback[1].as_str(), base.tls.strategy.as_str());
        assert_eq!(profile.tls.fallback.len(), 2 + base.tls.fallback.len());
        assert_eq!(profile.http, base.http);
        profile.validate().unwrap();

        let http =
            tuned_profile(&base, "auto", TuneProto::Http, &report(Some("hostcase split(host+1)"), &[]), &domains)
                .unwrap();
        assert_eq!(http.http.strategy.as_str(), "hostcase split(host+1)");
        assert!(
            http.http.fallback.iter().all(|s| s.as_str() != "hostcase split(host+1)"),
            "no duplicate of the winner"
        );
        assert_eq!(http.tls, base.tls);

        assert!(tuned_profile(&base, "auto", TuneProto::Tls, &report(None, &[]), &domains).is_none());
    }
}
