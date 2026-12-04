//! `fastdpi auto`: find the strategy that unblocks the given domains on this
//! network and save it as a profile.
//!
//! The tuner starts a private engine whose scope is this process only, so
//! the rest of the system is untouched while candidates are tried. A
//! running background engine is disabled for the duration (its own desync
//! would skew the measurements) and re-enabled afterwards, also on errors
//! and Ctrl+C.

use crate::cli::{AutoArgs, TuneProto};
use crate::client::Client;
use crate::ctx::Ctx;
use crate::elevate;
use crate::error::{HintExt as _, hinted, usage};
use crate::guard;
use crate::ipc::Request;
use crate::progress::Spinner;
use crate::runtime::{self, StartError};
use crate::signal;
use crate::timefmt;
use crate::ui::{self, Glyph, Tone};
use anyhow::Context as _;
use fastdpi_check::tune::{self, BypassController, TuneOptions, TuneProgress, TuneProtocol};
use fastdpi_check::{CheckOptions, ProbeOutcome};
use fastdpi_config::{Profile, ProfileStore};
use fastdpi_engine::{Engine, EngineOptions, EngineState};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Domains tuned when none are given.
pub const DEFAULT_DOMAINS: &[&str] = &["discord.com", "youtube.com"];

/// Strategy that leaves packets alone (baseline measurement).
const PASS: &str = "pass";

/// Drives the private engine for the tuner.
struct EngineController {
    engine: Engine,
}

impl BypassController for EngineController {
    fn apply(&mut self, strategy: &str) -> anyhow::Result<()> {
        self.engine
            .set_strategy_override(Some(strategy))
            .map_err(anyhow::Error::from)
    }

    fn clear(&mut self) -> anyhow::Result<()> {
        self.engine
            .set_strategy_override(Some(PASS))
            .map_err(anyhow::Error::from)
    }
}

/// A background engine disabled for the duration of tuning.
#[derive(Clone)]
struct DaemonPause {
    pending: Arc<AtomicBool>,
}

impl DaemonPause {
    /// Disables a running, enabled background engine.
    fn begin() -> anyhow::Result<DaemonPause> {
        let pending = Arc::new(AtomicBool::new(false));
        if let Some(mut client) = Client::connect()? {
            let status = client.status()?;
            if matches!(status.state, EngineState::Running) {
                client
                    .status_request(&Request::Disable { unload: false })
                    .context("cannot pause the background engine for tuning")?;
                pending.store(true, Ordering::SeqCst);
                ui::say(ui::dim(
                    "The background engine is paused while tuning and resumes afterwards.",
                ));
            }
        }
        Ok(DaemonPause { pending })
    }

    /// Re-enables it (once).
    fn resume(&self) {
        if !self.pending.swap(false, Ordering::SeqCst) {
            return;
        }
        let resumed = Client::connect()
            .ok()
            .flatten()
            .map(|mut c| c.status_request(&Request::Enable));
        match resumed {
            Some(Ok(_)) => {}
            Some(Err(e)) => ui::warning(format!("could not resume the background engine: {e:#}")),
            None => ui::warning("the background engine is gone; start it again with `fastdpi on`"),
        }
    }
}

impl Drop for DaemonPause {
    fn drop(&mut self) {
        // Only the last clone resumes (the signal hook holds another).
        if Arc::strong_count(&self.pending) == 1 {
            self.resume();
        }
    }
}

/// Normalized, deduplicated domains (defaults when empty).
pub fn tune_domains(inputs: &[String]) -> anyhow::Result<Vec<String>> {
    if inputs.is_empty() {
        return Ok(DEFAULT_DOMAINS.iter().map(|d| (*d).to_owned()).collect());
    }
    let mut out: Vec<String> = Vec::new();
    for input in inputs {
        let Some(host) = fastdpi_hostlist::normalize_host_input(input) else {
            return Err(usage(
                format!("'{input}' is not a domain name or URL"),
                "example: `fastdpi auto discord.com youtube.com`",
            ));
        };
        if !out.contains(&host) {
            out.push(host);
        }
    }
    Ok(out)
}

/// Checks `--save-as` / `--base` before any work is done.
fn check_names(store: &ProfileStore, save_as: &str, base: &str) -> anyhow::Result<()> {
    if !fastdpi_config::is_valid_name(save_as) {
        return Err(usage(
            format!("invalid profile name '{save_as}'"),
            "use letters, digits, '-' and '_', e.g. `--save-as my-isp`",
        ));
    }
    if fastdpi_config::builtin::get(save_as).is_some() && !store.is_user(save_as) {
        return Err(usage(
            format!("'{save_as}' is a built-in profile and cannot be overwritten"),
            "save under another name, e.g. `--save-as my-isp`",
        ));
    }
    if save_as == base && fastdpi_config::builtin::get(base).is_none() {
        return Err(usage(
            "--save-as and --base name the same profile",
            "tune on top of a built-in, e.g. `--base default`",
        ));
    }
    Ok(())
}

/// The fallback chain of the saved profile: the runners-up, then the base
/// profile's own chain, without the winner and without duplicates.
pub fn compose_fallback(best: &str, alternatives: &[String], base_chain: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in alternatives.iter().chain(base_chain) {
        let s = s.trim();
        if s.is_empty() || s == best || s == PASS || out.iter().any(|x| x == s) {
            continue;
        }
        out.push(s.to_owned());
    }
    out
}

/// Everything that goes into a generated profile.
pub struct AutoProfile<'a> {
    pub name: &'a str,
    pub base: &'a str,
    pub protocol: TuneProto,
    pub domains: &'a [String],
    pub best: &'a str,
    pub fallback: &'a [String],
    /// `2026-11-28`.
    pub date: &'a str,
}

fn quote(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// `a.com, b.com and 3 more`.
fn domain_summary(domains: &[String]) -> String {
    match domains.len() {
        0 => "no domains".to_owned(),
        1..=3 => ui::join_and(domains),
        n => format!("{} and {} more", domains[..3].join(", "), n - 3),
    }
}

/// Readable TOML for the tuned profile.
pub fn render_profile(p: &AutoProfile<'_>) -> String {
    let section = match p.protocol {
        TuneProto::Tls => "tls",
        TuneProto::Http => "http",
    };
    let mut out = String::new();
    out.push_str(&format!(
        "# fastdpi profile \"{}\", generated by `fastdpi auto` on {}.\n",
        p.name, p.date
    ));
    out.push_str(&format!("# Tested domains: {}\n", p.domains.join(", ")));
    out.push_str(
        "#\n\
         # Auto mode starts every host with `strategy` and moves along `fallback`\n\
         # when it sees the connection being blocked. Everything else comes from\n",
    );
    out.push_str(&format!(
        "# the \"{}\" profile. Re-run `fastdpi auto` when your ISP changes its\n\
         # filtering; edit with `fastdpi profile edit {}`.\n\n",
        p.base, p.name
    ));
    out.push_str(&format!("extends = {}\n", quote(p.base)));
    out.push_str(&format!(
        "description = {}\n\n",
        quote(&format!(
            "Auto-tuned on {} for {}",
            p.date,
            domain_summary(p.domains)
        ))
    ));
    out.push_str(&format!("[{section}]\n"));
    out.push_str(&format!("strategy = {}\n", quote(p.best)));
    if p.fallback.is_empty() {
        out.push_str("fallback = []\n");
    } else {
        out.push_str("fallback = [\n");
        for s in p.fallback {
            out.push_str(&format!("  {},\n", quote(s)));
        }
        out.push_str("]\n");
    }
    out
}

/// Writes `text` as profile `name`, but only after it loads and validates.
fn save_profile(store: &ProfileStore, name: &str, text: &str) -> anyhow::Result<PathBuf> {
    let path = store.user_path(name)?;
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| store.paths().profiles_dir());
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = dir.join(format!(".{name}.toml.{}.tmp", std::process::id()));
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    let checked = store
        .load_file(&tmp)
        .map_err(anyhow::Error::from)
        .and_then(|p| guard::catch(|| p.validate())?.map_err(anyhow::Error::from));
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.context("the generated profile does not validate (this is a bug)"));
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow::Error::new(e).context(format!("cannot write {}", path.display())));
    }
    store
        .load(name)
        .with_context(|| format!("cannot load the saved profile {}", path.display()))?;
    Ok(path)
}

fn base_chain(base: &Profile, protocol: TuneProto) -> Vec<String> {
    let rule = match protocol {
        TuneProto::Tls => &base.tls,
        TuneProto::Http => &base.http,
    };
    rule.chain().map(|s| s.as_str().to_owned()).collect()
}

fn candidates(protocol: TuneProto) -> anyhow::Result<Vec<String>> {
    let list = guard::catch(|| match protocol {
        TuneProto::Tls => fastdpi_desync::presets::tls_candidates(),
        TuneProto::Http => fastdpi_desync::presets::http_candidates(),
    })?;
    let list: Vec<String> = guard::catch(|| list.iter().map(ToString::to_string).collect())?;
    if list.is_empty() {
        anyhow::bail!("no candidate strategies are available");
    }
    Ok(list)
}

/// Live progress printer.
struct Progress {
    spinner: Spinner,
    latency_sum: u64,
    latency_count: u64,
    index: usize,
    total: usize,
    width: usize,
    baseline_shown: bool,
}

impl Progress {
    fn on(&mut self, event: TuneProgress) {
        match event {
            TuneProgress::Resolving { domain } => {
                self.spinner
                    .set_message(format!("Resolving {domain}{}", ui::ellipsis()));
            }
            TuneProgress::Baseline { domain, outcome } => {
                let label = if self.baseline_shown {
                    ""
                } else {
                    "without bypass"
                };
                self.baseline_shown = true;
                let (glyph, tone) = if outcome.is_ok() {
                    (Glyph::Ok, Tone::Ok)
                } else {
                    (Glyph::Fail, Tone::Bad)
                };
                self.spinner.println(format!(
                    "  {}  {} {}  {}",
                    ui::dim(ui::pad(label, 14)),
                    ui::paint(ui::g(glyph), tone),
                    ui::pad(&domain, 24),
                    ui::dim(super::check::outcome_label(&outcome))
                ));
            }
            TuneProgress::Candidate {
                index,
                total,
                strategy,
            } => {
                if index == 0 {
                    self.spinner.println(String::new());
                }
                self.index = index;
                self.total = total;
                self.width = total.to_string().len();
                self.latency_sum = 0;
                self.latency_count = 0;
                self.spinner.set_message(format!(
                    "[{}/{total}] {strategy}{}",
                    index + 1,
                    ui::ellipsis()
                ));
            }
            TuneProgress::Probe { outcome, .. } => {
                if let ProbeOutcome::Ok { latency_ms, .. } = outcome {
                    self.latency_sum = self.latency_sum.saturating_add(latency_ms);
                    self.latency_count += 1;
                }
            }
            TuneProgress::CandidateDone {
                strategy,
                successes,
                total,
            } => {
                let passed = total > 0 && successes == total;
                let (glyph, tone) = match (passed, successes) {
                    (true, _) => (Glyph::Ok, Tone::Ok),
                    (false, 0) => (Glyph::Fail, Tone::Bad),
                    (false, _) => (Glyph::Warn, Tone::Warn),
                };
                let latency = self
                    .latency_sum
                    .checked_div(self.latency_count)
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_default();
                let counter = format!("[{:>w$}/{}]", self.index + 1, self.total, w = self.width);
                self.spinner.println(format!(
                    "  {} {} {}  {}  {}",
                    ui::dim(counter),
                    ui::paint(ui::g(glyph), tone),
                    ui::pad(&strategy, 52),
                    ui::paint(format!("{successes}/{total}"), tone),
                    ui::dim(latency)
                ));
            }
        }
    }
}

pub fn run(ctx: &Ctx, args: &AutoArgs) -> anyhow::Result<()> {
    let domains = tune_domains(&args.domains)?;
    let store = ctx.store();
    if !args.dry_run {
        check_names(&store, &args.save_as, &args.base)?;
    }
    let base = ctx.load_profile(&args.base)?;
    let candidates = candidates(args.protocol)?;

    elevate::ensure(ctx, "fastdpi auto")?;
    super::driver::ensure_installed(&ctx.paths, true)?;

    let pause = DaemonPause::begin()?;
    let mut opts = EngineOptions::new(base.clone(), ctx.paths.clone());
    opts.pid_scope = Some(std::process::id());
    opts.plugins = false;
    opts.strategy_override = Some(PASS.to_owned());
    let engine = Engine::start(opts).map_err(|e| runtime::start_error(StartError::Engine(e)))?;

    {
        let engine = engine.clone();
        let pause = pause.clone();
        signal::set_hook(move || {
            let _ = engine.shutdown();
            pause.resume();
            eprintln!("\n{}", ui::paint_err("interrupted", Tone::Warn));
            std::process::exit(130);
        });
    }

    let protocol = match args.protocol {
        TuneProto::Tls => TuneProtocol::Tls,
        TuneProto::Http => TuneProtocol::Http,
    };
    let topts = TuneOptions {
        domains: domains.clone(),
        candidates: candidates.clone(),
        protocol,
        attempts: args.attempts.clamp(1, 10),
        timeout: Duration::from_secs(args.timeout.clamp(1, 30)),
        stop_at_first: !args.full,
        check: CheckOptions {
            timeout: Duration::from_secs(args.timeout.clamp(1, 30)),
            ..CheckOptions::default()
        },
    };
    if !ctx.json() {
        println!(
            "Tuning {} for {} {} {} {} {}",
            ui::bold(match args.protocol {
                TuneProto::Tls => "TLS",
                TuneProto::Http => "HTTP",
            }),
            ui::bold(domains.join(", ")),
            ui::g(Glyph::Sep),
            ui::plural(candidates.len(), "candidate", "candidates"),
            ui::g(Glyph::Sep),
            ui::plural(topts.attempts as usize, "probe", "probes") + " each"
        );
        println!();
    }
    let mut progress = Progress {
        spinner: Spinner::start(format!("Resolving{}", ui::ellipsis())),
        latency_sum: 0,
        latency_count: 0,
        index: 0,
        total: candidates.len(),
        width: 1,
        baseline_shown: false,
    };
    let quiet_progress = ctx.json();
    let mut controller = EngineController {
        engine: engine.clone(),
    };
    let report = guard::catch(|| {
        tune::tune(&mut controller, &topts, &mut |event| {
            if !quiet_progress {
                progress.on(event);
            }
        })
    });
    progress.spinner.finish();
    signal::clear_hook();
    if let Err(e) = engine.shutdown() {
        ui::warning(format!("the tuning engine did not stop cleanly: {e}"));
    }
    pause.resume();
    let report = report?;

    if ctx.json() {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }

    let resolved: Vec<&String> = report
        .targets
        .iter()
        .filter(|(_, a)| a.is_some())
        .map(|(d, _)| d)
        .collect();
    if resolved.is_empty() {
        return Err(hinted(
            anyhow::anyhow!("none of the domains could be resolved"),
            "check your internet connection (`fastdpi check discord.com` diagnoses DNS)",
        ));
    }
    let Some(best) = report.best.clone() else {
        if report.already_ok.len() == resolved.len() {
            if !ctx.json() {
                println!();
                println!(
                    "{} every domain is reachable without bypass {} nothing to tune",
                    ui::mark(Glyph::Ok),
                    ui::g(Glyph::Sep)
                );
            }
            return Ok(());
        }
        return Err(hinted(
            anyhow::anyhow!("no strategy made {} reachable", domain_summary(&domains)),
            "this usually means an IP-level block or a network problem, which DPI tricks cannot bypass; a VPN or proxy is needed (`fastdpi check` shows details). `--full` tries every candidate.",
        ));
    };

    if !ctx.json() {
        println!();
        let latency = report
            .results
            .iter()
            .find(|r| r.strategy == best)
            .and_then(|r| r.avg_latency_ms)
            .map(|ms| ui::dim(format!("  {ms} ms")))
            .unwrap_or_default();
        println!(
            "{} best strategy: {}{latency}",
            ui::mark(Glyph::Ok),
            ui::bold(&best)
        );
        if !report.alternatives.is_empty() {
            println!(
                "  {} {}",
                ui::dim("alternatives:"),
                report.alternatives.join(&ui::sep())
            );
        }
    }

    if args.dry_run {
        if !ctx.json() {
            ui::say(ui::note(&format!(
                "--dry-run: nothing saved. Try it with {}.",
                ui::code(format!("fastdpi run --strategy \"{best}\""))
            )));
        }
        return Ok(());
    }

    let fallback = compose_fallback(
        &best,
        &report.alternatives,
        &base_chain(&base, args.protocol),
    );
    let tested: Vec<String> = resolved.iter().map(|d| (*d).clone()).collect();
    let text = render_profile(&AutoProfile {
        name: &args.save_as,
        base: &args.base,
        protocol: args.protocol,
        domains: &tested,
        best: &best,
        fallback: &fallback,
        date: &timefmt::date(timefmt::now_ms()),
    });
    elevate::ensure_writable(ctx, &ctx.paths.profiles_dir(), "saving the profile")?;
    let path = save_profile(&store, &args.save_as, &text)?;
    if !ctx.json() {
        println!(
            "{} saved profile {} {} {}",
            ui::mark(Glyph::Ok),
            ui::bold(&args.save_as),
            ui::g(Glyph::Arrow),
            ui::dim(path.display())
        );
    }

    if args.apply {
        match Client::connect()? {
            Some(mut client) => {
                let status = client
                    .status_request(&Request::Use {
                        profile: args.save_as.clone(),
                    })
                    .with_hint(|| format!("switch manually with `fastdpi use {}`", args.save_as))?;
                if !ctx.json() {
                    println!("{}", super::control::status_line(&status));
                }
            }
            None => {
                if !ctx.json() {
                    ui::say(format!(
                        "{} fastdpi is not running; start it with {}",
                        ui::mark(Glyph::Off),
                        ui::code(format!("fastdpi on --profile {}", args.save_as))
                    ));
                }
            }
        }
    } else if !ctx.json() {
        ui::say(format!(
            "  use it: {}{}make it the default: {}",
            ui::code(format!("fastdpi on --profile {}", args.save_as)),
            ui::sep(),
            ui::code(format!("fastdpi profile default {}", args.save_as))
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn default_and_normalized_domains() {
        assert_eq!(tune_domains(&[]).unwrap(), ["discord.com", "youtube.com"]);
        assert_eq!(
            tune_domains(&strings(&[
                "https://Discord.com/app",
                "discord.com",
                "youtube.com:443"
            ]))
            .unwrap(),
            ["discord.com", "youtube.com"]
        );
        let err = tune_domains(&strings(&["not a domain"])).unwrap_err();
        assert_eq!(crate::error::Report::from_error(&err).code, 2);
    }

    #[test]
    fn fallback_composition() {
        let base = strings(&[
            "fake(ttl=auto) disorder(2)",
            "split(1)",
            "fakedsplit(midsni)",
        ]);
        let alts = strings(&["split(1)", "disorder(1)"]);
        assert_eq!(
            compose_fallback("fake(ttl=auto) disorder(2)", &alts, &base),
            ["split(1)", "disorder(1)", "fakedsplit(midsni)"]
        );
        assert!(compose_fallback("x", &[], &strings(&["x", "pass", " "])).is_empty());
    }

    #[test]
    fn generated_profile_is_readable_valid_toml() {
        let domains = strings(&["discord.com", "youtube.com"]);
        let fallback = strings(&["split(1)", "fake(fooling=badseq|badsum) disorder(2)"]);
        let text = render_profile(&AutoProfile {
            name: "auto",
            base: "turkey",
            protocol: TuneProto::Tls,
            domains: &domains,
            best: "fake(ttl=auto) disorder(2)",
            fallback: &fallback,
            date: "2026-11-28",
        });
        assert!(
            text.starts_with(
                "# fastdpi profile \"auto\", generated by `fastdpi auto` on 2026-11-28."
            )
        );
        assert!(text.contains("# Tested domains: discord.com, youtube.com\n"));
        assert!(text.contains("\n[tls]\nstrategy = \"fake(ttl=auto) disorder(2)\"\n"));
        assert!(text.contains("  \"split(1)\",\n"));

        // It parses as a profile document with exactly these values.
        let profile = fastdpi_config::parse_profile(&text, "auto.toml").unwrap();
        assert_eq!(profile.extends.as_deref(), Some("turkey"));
        assert_eq!(profile.tls.strategy.as_str(), "fake(ttl=auto) disorder(2)");
        let fb: Vec<&str> = profile.tls.fallback.iter().map(|s| s.as_str()).collect();
        assert_eq!(fb, ["split(1)", "fake(fooling=badseq|badsum) disorder(2)"]);
        assert_eq!(
            profile.description,
            "Auto-tuned on 2026-11-28 for discord.com and youtube.com"
        );
    }

    #[test]
    fn generated_http_profile_and_quoting() {
        let domains = strings(&["a.com", "b.com", "c.com", "d.com", "e.com"]);
        let text = render_profile(&AutoProfile {
            name: "isp",
            base: "default",
            protocol: TuneProto::Http,
            domains: &domains,
            best: r#"fake(payload=hex:"00") split(host+1)"#,
            fallback: &[],
            date: "2026-01-02",
        });
        let profile = fastdpi_config::parse_profile(&text, "isp.toml").unwrap();
        assert_eq!(
            profile.http.strategy.as_str(),
            r#"fake(payload=hex:"00") split(host+1)"#
        );
        assert!(profile.http.fallback.is_empty());
        assert!(
            profile
                .description
                .ends_with("a.com, b.com, c.com and 2 more")
        );
        // HTTP keeps its port from the defaults.
        assert!(profile.http.ports.contains(80));
    }

    #[test]
    fn saved_profile_round_trips_through_the_store() {
        let root = std::env::temp_dir().join(format!("fastdpi-auto-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = ProfileStore::new(fastdpi_config::Paths::with_root(&root));
        let domains = strings(&["discord.com"]);
        let text = render_profile(&AutoProfile {
            name: "auto",
            base: "default",
            protocol: TuneProto::Tls,
            domains: &domains,
            best: "split(1)",
            fallback: &[],
            date: "2026-11-28",
        });
        // Strategy validation needs fastdpi-desync; the TOML and the
        // inheritance are checked either way.
        match save_profile(&store, "auto", &text) {
            Ok(path) => {
                assert!(path.ends_with("auto.toml"));
                let p = store.load("auto").unwrap();
                assert_eq!(p.tls.strategy.as_str(), "split(1)");
                assert_eq!(p.name, "auto");
                // Inherited from default.
                assert!(p.targets.lists.contains(&"discord".to_owned()));
            }
            Err(e) => assert!(format!("{e:#}").contains("internal error"), "{e:#}"),
        }
        // No temp files are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(root.join("profiles"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn name_checks() {
        let root = std::env::temp_dir().join(format!("fastdpi-auto-names-{}", std::process::id()));
        let store = ProfileStore::new(fastdpi_config::Paths::with_root(&root));
        assert!(check_names(&store, "auto", "default").is_ok());
        assert!(check_names(&store, "turkey", "default").is_err());
        assert!(check_names(&store, "bad name", "default").is_err());
        assert!(check_names(&store, "mine", "mine").is_err());
    }
}
