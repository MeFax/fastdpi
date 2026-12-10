//! `fastdpi doctor`: one line per common problem.

use crate::client::Client;
use crate::ctx::Ctx;
use crate::ui::{self, Tone};
use fastdpi_config::{DnsConfig, DnsMode, GeneralConfig, PrivateResolvers};
use fastdpi_engine::dns::scope::{Gateways, private_resolver};
use fastdpi_engine::{EngineState, EngineStatus};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// How long a test query to a DNS upstream waits for its answer.
pub const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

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
    findings.push(install_location(elevated));

    let driver = super::driver::driver_status(ctx);
    findings.push(match (&driver.located, &driver.rejected) {
        (Some(dir), _) => finding(
            "windivert",
            Level::Ok,
            format!("WinDivert {} in {} (hash verified, admin-only folder)", driver.pinned_version, dir.display()),
            None,
        ),
        (None, Some(rejected)) => finding(
            "windivert",
            Level::Warn,
            format!("the engine will not load the WinDivert files in {}: {}", rejected.dir.display(), rejected.problem),
            Some("install them into the protected data directory with `fastdpi driver install` (elevated)"),
        ),
        (None, None) => finding(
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
        match driver.service_image.as_ref().and_then(|image| image.problem.as_deref()) {
            Some(problem) => finding(
                "driver service",
                Level::Warn,
                format!("{detail}; the engine will not open WinDivert: {problem}"),
                Some(
                    "close the program that registered it (GoodbyeDPI, zapret, ...), then run `fastdpi driver remove` \
                     (elevated)",
                ),
            ),
            None => finding("driver service", Level::Ok, detail, None),
        }
    });
    findings.push(service_registration());

    let root = &ctx.paths.root;
    let quarantine = crate::datadir::refuse_quarantine(root).err().map(|e| crate::error::report(&e));
    // With administrator rights nothing is looked at through a link: a data
    // directory that is one, or is reached through one, is only reported
    // (it could lead to another computer, which would get this account's
    // credentials).
    let linked_root = ctx.privileged() && !crate::datadir::plain_root(root);
    // Whether it is a folder: with administrator rights from a handle
    // opened from the volume root down without following anything, never
    // by its path (a link swapped in since the look above is not
    // followed either).
    let root_is_dir =
        if ctx.privileged() { matches!(fastdpi_sys::datadir::list_dir(root), Ok(Some(_))) } else { root.is_dir() };
    findings.push(if let Some(refusal) = quarantine {
        finding("data directory", Level::Fail, refusal.message, refusal.hint.as_deref())
    } else if linked_root {
        finding(
            "data directory",
            Level::Fail,
            format!(
                "{} is a junction, symbolic link or other reparse point, or is reached through one; fastdpi does not follow it",
                root.display()
            ),
            Some("the next elevated start moves a link that another account made aside, or refuses to start"),
        )
    } else if !root_is_dir {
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

    // What the next elevated start would have to repair (or refuse).
    // A `--home` directory may be refused outright (see `prepare_data_dir`).
    let refused = (elevated && ctx.home_explicit() && !linked_root && root_is_dir)
        .then(|| crate::ctx::check_chosen_home(root).err())
        .flatten()
        .map(|e| crate::error::report(&e));
    if let Some(refusal) = refused {
        findings.push(finding("data security", Level::Fail, refusal.message, refusal.hint.as_deref()));
    } else if elevated && !linked_root && root_is_dir {
        findings.push(match fastdpi_sys::datadir::audit(root, &crate::datadir::LAYOUT) {
            Ok(problems) if problems.is_empty() => finding(
                "data security",
                Level::Ok,
                "only administrators can change the data directory; state and logs are private to them",
                None,
            ),
            Ok(problems) => finding(
                "data security",
                Level::Warn,
                match problems.len() {
                    1 => problems[0].to_string(),
                    n => format!("{} (and {} more)", problems[0], n - 1),
                },
                Some(
                    "the next elevated start (`fastdpi on`, `run`, `service install`) repairs it, or refuses to start",
                ),
            ),
            Err(e) => finding("data security", Level::Fail, format!("cannot check {}: {e}", root.display()), None),
        });
    }

    // What a rebuild quarantined stays until an administrator reviews it.
    if let Some(warning) = crate::datadir::quarantine_warning(root) {
        findings.push(finding("quarantine", Level::Warn, warning, Some(crate::datadir::QUARANTINE_ADVICE)));
    }

    let config_path = ctx.paths.config_file();
    // Read as this process reads the data directory (`Ctx::read_paths`).
    let read_paths = ctx.read_paths();
    let config = GeneralConfig::load_in(&read_paths);
    findings.push(match &config {
        Ok(_) if read_paths.file_exists(&config_path) => {
            finding("config", Level::Ok, format!("{} parses", config_path.display()), None)
        }
        Ok(_) => finding("config", Level::Ok, "no config.toml (defaults in use)", None),
        Err(e) => {
            finding("config", Level::Fail, e.to_string(), Some("fix the file or delete it to go back to the defaults"))
        }
    });

    let default =
        config.as_ref().map(|c| c.default_profile.clone()).unwrap_or_else(|_| fastdpi_config::DEFAULT_PROFILE.into());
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
    // The profile `on` resumes, when it is not the default one.
    let mut started = default.clone();
    if let Ok(config) = &config {
        let next = config.next_profile_in(&store);
        started.clone_from(&next.name);
        if next.resumed {
            findings.push(finding(
                "last profile",
                Level::Ok,
                format!("profile '{}' loads; `fastdpi on` resumes it", next.name),
                None,
            ));
        } else if let Some((last, why)) = next.skipped {
            findings.push(finding(
                "last profile",
                Level::Warn,
                format!("the last used profile '{last}' does not load ({why}); `fastdpi on` starts '{default}'"),
                Some("fix it, or forget it with `fastdpi profile default NAME`"),
            ));
        }
    }

    if let Ok(profile) = store.load(&started)
        && profile.dns.mode == DnsMode::Redirect
    {
        // As the engine decides it: IPv6 queries are redirected only while
        // this machine has a route to the IPv6 upstream.
        let v6 = profile.dns.upstream_v6.is_some_and(fastdpi_engine::dns::route_exists);
        let resolvers = system_resolvers();
        findings.extend(private_resolvers_finding(&started, &profile.dns, v6, &resolvers));
        // Looks the route up only; nothing is sent.
        let global_v6 = profile.dns.upstream_v6.is_none() && fastdpi_engine::dns::route_exists(example_upstream_v6());
        findings.extend(ipv6_resolvers_finding(&started, &profile.dns, global_v6, &resolvers));
        findings.push(dns_upstream_finding(&started, &profile.dns, DNS_PROBE_TIMEOUT));
    }

    let mut control = None;
    findings.push(match Client::connect(&ctx.pipe) {
        Ok(Some(mut client)) => match client.status() {
            Ok(status) => {
                control = control_finding(&status);
                engine_finding(client.daemon_pid, &status)
            }
            Err(e) => finding("engine", Level::Warn, format!("running but not answering: {e:#}"), None),
        },
        Ok(None) => finding("engine", Level::Ok, "not running", None),
        Err(e) => finding("engine", Level::Warn, format!("cannot reach it: {e:#}"), None),
    });
    findings.extend(control);

    let conflicts: Result<Vec<String>, _> = fastdpi_sys::process::list().map(|list| {
        list.into_iter()
            .filter(|p| is_conflicting_tool(&p.name))
            .map(|p| format!("{} (pid {})", p.name, p.pid))
            .collect()
    });
    findings.push(match conflicts {
        Err(e) => finding("conflicts", Level::Warn, format!("cannot list running processes: {e}"), None),
        Ok(conflicts) if conflicts.is_empty() => {
            finding("conflicts", Level::Ok, "no other DPI bypass tools running", None)
        }
        Ok(conflicts) => finding(
            "conflicts",
            Level::Warn,
            format!("also running: {}", conflicts.join(", ")),
            Some("two tools rewriting the same packets break each other; stop the other one"),
        ),
    });

    findings
}

/// Which accounts may control the running engine without elevation, when
/// the engine tells this client (one of them, or an administrator).
fn control_finding(status: &EngineStatus) -> Option<Finding> {
    (!status.controllers.is_empty()).then(|| {
        let accounts = super::account_names(&status.controllers);
        finding("control", Level::Ok, format!("without elevation: {accounts}"), None)
    })
}

/// The running engine's state: a failed engine is a failure, one that
/// stopped a warning.
fn engine_finding(pid: u32, status: &EngineStatus) -> Finding {
    let what = format!("pid {}, profile {}", pid, status.profile);
    match &status.state {
        EngineState::Failed { error } => finding(
            "engine",
            Level::Fail,
            format!("failed: {error} ({what})"),
            Some("see the engine log; `fastdpi stop` then `fastdpi on` starts it again"),
        ),
        EngineState::Stopped => finding(
            "engine",
            Level::Warn,
            format!("stopped but still answering ({what})"),
            Some("start it again with `fastdpi on`"),
        ),
        state => finding("engine", Level::Ok, format!("running ({what}, {})", ui::state_name(state)), None),
    }
}

/// A DNS server Windows asks through an adapter that is up.
#[derive(Debug, Clone)]
struct SystemResolver {
    adapter: String,
    server: IpAddr,
    /// The adapter's gateways; None when they cannot be looked up.
    gateways: Option<Gateways>,
    tunnel: bool,
}

fn system_resolvers() -> Vec<SystemResolver> {
    let mut out = Vec::new();
    for adapter in fastdpi_sys::netif::adapters() {
        let gateways = fastdpi_sys::netif::gateways(adapter.index);
        let tunnel = fastdpi_sys::netif::is_tunnel_type(adapter.if_type);
        for server in adapter.dns_servers {
            out.push(SystemResolver { adapter: adapter.name.clone(), server, gateways: gateways.clone(), tunnel });
        }
    }
    out
}

/// With `private-resolvers = "gateway"`, the redirect of profile `name`
/// leaves queries to a private resolver that is not the gateway of its
/// network ([`Gateways::contains`]) alone: right for a company DNS server or a Pi-hole, but a second
/// router that only passes them on to the ISP keeps getting hijacked
/// answers. IPv6 resolvers count only with `v6`, while IPv6 queries are
/// redirected. None when the profile does not redirect DNS that way.
fn private_resolvers_finding(name: &str, dns: &DnsConfig, v6: bool, resolvers: &[SystemResolver]) -> Option<Finding> {
    if dns.mode != DnsMode::Redirect || dns.private_resolvers != PrivateResolvers::Gateway {
        return None;
    }
    let excluded = dns.servers();
    let mut left: Vec<String> = Vec::new();
    for r in resolvers {
        let Some(gateways) = &r.gateways else { continue };
        let redirected_family = r.server.is_ipv4() || v6;
        let alone = redirected_family
            && !(r.tunnel && dns.exclude_tunnels)
            && private_resolver(r.server)
            && !gateways.contains(r.server)
            && !excluded.iter().any(|range| range.contains(r.server));
        let entry = format!("{} ({})", r.server, r.adapter);
        if alone && !left.contains(&entry) {
            left.push(entry);
        }
    }
    Some(if left.is_empty() {
        finding(
            "dns resolvers",
            Level::Ok,
            format!("profile '{name}' redirects queries to the system's resolvers (public, or the network's gateway)"),
            None,
        )
    } else {
        finding(
            "dns resolvers",
            Level::Warn,
            format!(
                "profile '{name}' leaves queries to {} alone: a private resolver that is not the network's gateway",
                left.join(", ")
            ),
            Some(
                "right for a company DNS server or a Pi-hole; if it only passes queries on to the ISP (a second \
                 router, a mesh node), set [dns] private-resolvers = \"all\" in your own profile",
            ),
        )
    })
}

/// The IPv6 resolver the `turkey` profile redirects to (Yandex, on a port
/// other than 53), suggested for `upstream-v6`.
const EXAMPLE_UPSTREAM_V6: &str = "[2a02:6b8::feed:ff]:1253";

fn example_upstream_v6() -> SocketAddr {
    EXAMPLE_UPSTREAM_V6.parse().expect("literal")
}

/// Without `upstream-v6`, the redirect of profile `name` leaves every IPv6
/// query alone. On a dual-stack line Windows also asks its IPv6 resolvers,
/// and those queries reach the ISP's network unredirected, where their
/// answers can be hijacked. Warns when `global_v6` (this machine has a
/// route to the IPv6 Internet from a global address) and one of the
/// system's resolvers is an IPv6 address on an adapter with an IPv6
/// default route. None otherwise.
fn ipv6_resolvers_finding(
    name: &str,
    dns: &DnsConfig,
    global_v6: bool,
    resolvers: &[SystemResolver],
) -> Option<Finding> {
    if dns.mode != DnsMode::Redirect || dns.upstream_v6.is_some() || !global_v6 {
        return None;
    }
    let excluded = dns.servers();
    let mut left: Vec<String> = Vec::new();
    for r in resolvers {
        let routed = r.gateways.as_ref().is_some_and(|gateways| gateways.default_routes.iter().any(IpAddr::is_ipv6));
        let asked = r.server.is_ipv6()
            && routed
            && !(r.tunnel && dns.exclude_tunnels)
            && !excluded.iter().any(|range| range.contains(r.server));
        let entry = format!("{} ({})", r.server, r.adapter);
        if asked && !left.contains(&entry) {
            left.push(entry);
        }
    }
    if left.is_empty() {
        return None;
    }
    Some(Finding {
        check: "dns ipv6",
        level: Level::Warn,
        detail: format!(
            "profile '{name}' has no [dns] upstream-v6, so queries Windows sends over IPv6 to {} are not \
             redirected: the ISP can hijack their answers",
            left.join(", ")
        ),
        hint: Some(format!(
            "set an IPv6 resolver on a port other than 53 in your own profile, e.g. [dns] upstream-v6 = \
             \"{EXAMPLE_UPSTREAM_V6}\" (Yandex, as in the turkey profile); `fastdpi doctor` then checks that it \
             answers"
        )),
    })
}

/// Sends a test query to each DNS upstream the engine would redirect to
/// with profile `name` (the IPv6 one only with a route to it), as the
/// engine does when it starts, and waits up to `timeout` for the answers.
/// Needs no rights. An upstream that does not answer would lose every
/// lookup until the engine pauses its redirect.
pub fn dns_upstream_finding(name: &str, dns: &DnsConfig, timeout: Duration) -> Finding {
    let mut upstreams = vec![dns.upstream];
    upstreams.extend(dns.upstream_v6.filter(|&upstream| fastdpi_engine::dns::route_exists(upstream)));
    let answered: Vec<(SocketAddr, bool)> = std::thread::scope(|scope| {
        let probes: Vec<_> = upstreams
            .iter()
            .map(|&upstream| scope.spawn(move || fastdpi_engine::dns::probe(upstream, timeout).is_ok()))
            .collect();
        upstreams.iter().zip(probes).map(|(&upstream, probe)| (upstream, probe.join().unwrap_or(false))).collect()
    });
    let list = |answers: bool| {
        let list: Vec<String> = answered.iter().filter(|(_, a)| *a == answers).map(|(u, _)| u.to_string()).collect();
        list.join(", ")
    };
    let silent = list(false);
    if silent.is_empty() {
        return finding(
            "dns upstream",
            Level::Ok,
            format!("{} (profile '{name}') answers a test query", list(true)),
            None,
        );
    }
    finding(
        "dns upstream",
        Level::Warn,
        format!(
            "{silent} (profile '{name}') does not answer a test query from this network: redirected, lookups would \
             fail"
        ),
        Some(
            "UDP to it may be blocked here (a hotel, captive-portal or company network, or a filtering ISP); the \
             engine notices and sends queries to the system's resolver until it answers. To keep DNS away from it, \
             set dns.mode = \"off\" or another dns.upstream in your own profile",
        ),
    )
}

const HINT_LOCATION: &str =
    r"move fastdpi.exe to %ProgramFiles%\fastdpi (see Installing in the README), or use `fastdpi service install`";

/// Whether accounts other than administrators can change the running
/// executable, which on/run/auto (and the daemon) run with administrator
/// rights: they could take those rights over.
fn install_location(elevated: bool) -> Finding {
    let Ok(exe) = std::env::current_exe() else {
        return finding("install location", Level::Warn, "cannot locate the running executable", None);
    };
    match fastdpi_sys::fsacl::writable_by_non_admins(&exe) {
        Ok(None) => {
            finding("install location", Level::Ok, format!("only administrators can change {}", exe.display()), None)
        }
        Ok(Some(exposure)) => {
            let detail = if elevated {
                format!("running as administrator from a folder other accounts can change: {exposure}")
            } else {
                format!("on, run and auto run this file as administrator, but other accounts can change it: {exposure}")
            };
            finding("install location", Level::Warn, detail, Some(HINT_LOCATION))
        }
        Err(e) => finding(
            "install location",
            Level::Warn,
            format!("cannot check who can change {}: {e}", exe.display()),
            None,
        ),
    }
}

/// The binary an installed fastdpi service runs as SYSTEM must not be
/// changeable by other accounts (services installed by older versions ran
/// the binary wherever it was unpacked).
fn service_registration() -> Finding {
    let line = match fastdpi_sys::service::command_line(super::service::SERVICE_NAME) {
        Ok(Some(line)) => line,
        Ok(None) => return finding("fastdpi service", Level::Ok, "not installed", None),
        Err(e) => {
            return finding("fastdpi service", Level::Warn, format!("cannot read its configuration: {e}"), None);
        }
    };
    let program = fastdpi_sys::service::program_path(&line);
    match fastdpi_sys::fsacl::writable_by_non_admins(&program) {
        Ok(None) => finding(
            "fastdpi service",
            Level::Ok,
            format!("runs {}, which only administrators can change", program.display()),
            None,
        ),
        Ok(Some(exposure)) => finding(
            "fastdpi service",
            Level::Fail,
            format!("runs {} as SYSTEM, but other accounts can change it: {exposure}", program.display()),
            Some("reinstall it from an elevated terminal: `fastdpi service uninstall`, then `fastdpi service install`"),
        ),
        Err(e) => finding(
            "fastdpi service",
            Level::Warn,
            format!("cannot check who can change {}: {e}", program.display()),
            None,
        ),
    }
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
        // Listed, not opened: with administrator rights without following
        // links (`Ctx::read_paths`).
        let logged = if ctx.privileged() {
            ctx.read_paths().list_files(&ctx.logs_dir(), "log").contains(&log)
        } else {
            log.is_file()
        };
        if logged {
            println!("{}", p.dim(format!("engine log: {}", log.display())));
        }
    }
    Ok(if failed { crate::error::EXIT_ERROR } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_engine_is_a_failure() {
        let status = |state| EngineStatus {
            state,
            profile: "default".into(),
            uptime_secs: 1,
            stats: fastdpi_engine::Stats::default(),
            windivert: None,
            plugins: vec![],
            workers: 1,
            controllers: vec![],
            background: false,
        };
        let failed = engine_finding(7, &status(EngineState::Failed { error: "no handle".into() }));
        assert_eq!(failed.level, Level::Fail);
        assert!(failed.detail.contains("no handle") && failed.hint.is_some(), "{failed:?}");
        assert_eq!(engine_finding(7, &status(EngineState::Stopped)).level, Level::Warn);
        for state in [EngineState::Running, EngineState::Disabled, EngineState::Paused { reason: "x".into() }] {
            let ok = engine_finding(7, &status(state));
            assert_eq!(ok.level, Level::Ok);
            assert!(ok.detail.starts_with("running (pid 7, profile default, "), "{ok:?}");
        }
        assert!(control_finding(&status(EngineState::Running)).is_none(), "not told");
        let mut told = status(EngineState::Running);
        told.controllers = vec!["S-1-5-21-1-2-3-4999".into()];
        let control = control_finding(&told).expect("a finding");
        assert_eq!((control.check, control.level), ("control", Level::Ok));
        assert_eq!(control.detail, "without elevation: S-1-5-21-1-2-3-4999");
    }

    #[test]
    fn private_resolvers_other_than_the_gateway_are_reported() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let resolver = |adapter: &str, server: &str, gateways: Option<&[&str]>, tunnel: bool| SystemResolver {
            adapter: adapter.into(),
            server: ip(server),
            gateways: gateways.map(|list| Gateways {
                default_routes: list.iter().map(|g| ip(g)).collect(),
                link_local_routers: vec![],
            }),
            tunnel,
        };
        let home = [
            resolver("Wi-Fi", "192.168.1.1", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Wi-Fi", "fe80::1", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Wi-Fi", "195.175.39.39", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Tailscale", "100.100.100.100", Some(&[]), true),
            resolver("WireGuard", "10.64.0.1", Some(&[]), true),
            resolver("Unknown", "10.1.1.1", None, false),
        ];
        // A home router without IPv6 from the ISP: no IPv6 default route,
        // but it announces itself at fe80::1, the adapter's IPv6 DNS server.
        let no_v6_route = |server: &str| SystemResolver {
            adapter: "Ethernet".into(),
            server: ip(server),
            gateways: Some(Gateways {
                default_routes: vec![ip("192.168.1.1")],
                link_local_routers: vec![ip("fe80::1")],
            }),
            tunnel: false,
        };
        let mut home = home.to_vec();
        home.extend([no_v6_route("192.168.1.1"), no_v6_route("fe80::1")]);
        let mut dns = DnsConfig { mode: DnsMode::Redirect, ..DnsConfig::default() };
        for v6 in [false, true] {
            let ok = private_resolvers_finding("turkey", &dns, v6, &home).unwrap();
            assert_eq!(ok.level, Level::Ok, "{ok:?}");
            assert_eq!(
                ok.detail,
                "profile 'turkey' redirects queries to the system's resolvers (public, or the network's gateway)"
            );
        }
        // Another host on that link, such as a Pi-hole, is not its gateway.
        let mut pihole = home.clone();
        pihole.push(no_v6_route("fe80::2"));
        let warn = private_resolvers_finding("turkey", &dns, true, &pihole).unwrap();
        assert!(warn.detail.contains("leaves queries to fe80::2 (Ethernet) alone"), "{warn:?}");

        let mut office = home.clone();
        office.push(resolver("Ethernet", "10.0.0.5", Some(&["10.0.0.1"]), false));
        office.push(resolver("Ethernet", "10.0.0.5", Some(&["10.0.0.1"]), false));
        office.push(resolver("Ethernet", "fd00::53", Some(&["fe80::1"]), false));
        let warn = private_resolvers_finding("turkey", &dns, false, &office).unwrap();
        assert_eq!(warn.level, Level::Warn);
        assert!(warn.detail.contains("leaves queries to 10.0.0.5 (Ethernet) alone"), "{warn:?}");
        assert!(warn.hint.as_deref().unwrap().contains("private-resolvers = \"all\""), "{warn:?}");
        // IPv6 queries are redirected only with a usable IPv6 upstream.
        let warn = private_resolvers_finding("turkey", &dns, true, &office).unwrap();
        assert!(warn.detail.contains("10.0.0.5 (Ethernet), fd00::53 (Ethernet) alone"), "{warn:?}");
        // Excluded on purpose, or a tunnel's resolver the redirect leaves
        // alone anyway: nothing to say.
        dns.exclude_servers = vec!["10.0.0.0/24".into(), "fd00::/8".into()];
        assert_eq!(private_resolvers_finding("turkey", &dns, true, &office).unwrap().level, Level::Ok);
        dns.exclude_tunnels = false;
        let warn = private_resolvers_finding("turkey", &dns, true, &office).unwrap();
        assert!(warn.detail.contains("leaves queries to 10.64.0.1 (WireGuard) alone"), "{warn:?}");

        // Only for a redirect that tells gateways apart.
        for private in [PrivateResolvers::All, PrivateResolvers::Never] {
            let other = DnsConfig { private_resolvers: private, ..dns.clone() };
            assert!(private_resolvers_finding("turkey", &other, true, &office).is_none());
        }
        assert!(private_resolvers_finding("default", &DnsConfig::default(), true, &office).is_none());
    }

    #[test]
    fn ipv6_resolvers_left_alone_are_reported() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let resolver = |adapter: &str, server: &str, gateways: Option<&[&str]>, tunnel: bool| SystemResolver {
            adapter: adapter.into(),
            server: ip(server),
            gateways: gateways.map(|list| Gateways {
                default_routes: list.iter().map(|g| ip(g)).collect(),
                link_local_routers: vec![],
            }),
            tunnel,
        };
        let dual_stack = [
            resolver("Wi-Fi", "192.168.1.1", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Wi-Fi", "fe80::1", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Wi-Fi", "2001:db8::53", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Wi-Fi", "2001:db8::53", Some(&["192.168.1.1", "fe80::1"]), false),
            resolver("Ethernet", "fd00::53", Some(&["10.0.0.1"]), false),
            resolver("Unknown", "2001:db8::1", None, false),
            resolver("WireGuard", "fd00:64::1", Some(&["fe80::64"]), true),
        ];
        let mut dns = DnsConfig { mode: DnsMode::Redirect, ..DnsConfig::default() };
        let warn = ipv6_resolvers_finding("universal", &dns, true, &dual_stack).unwrap();
        assert_eq!((warn.check, warn.level), ("dns ipv6", Level::Warn));
        // Only adapters with an IPv6 default route; a tunnel's resolver is
        // left alone anyway.
        assert!(warn.detail.contains("to fe80::1 (Wi-Fi), 2001:db8::53 (Wi-Fi) are not redirected"), "{warn:?}");
        let hint = warn.hint.unwrap();
        assert!(hint.contains("upstream-v6 = \"[2a02:6b8::feed:ff]:1253\""), "{hint}");
        let turkey = fastdpi_config::builtin::get("turkey").unwrap();
        assert!(turkey.contains(&format!("upstream-v6 = \"{EXAMPLE_UPSTREAM_V6}\"")), "the turkey profile's");

        // No global IPv6 route, no IPv6 resolver on a routed adapter, an
        // IPv6 upstream, or no redirect: nothing to say.
        assert!(ipv6_resolvers_finding("universal", &dns, false, &dual_stack).is_none());
        assert!(ipv6_resolvers_finding("universal", &dns, true, &dual_stack[..1]).is_none());
        assert!(ipv6_resolvers_finding("universal", &dns, true, &dual_stack[4..]).is_none());
        dns.exclude_servers = vec!["fe80::/10".into(), "2001:db8::/32".into()];
        assert!(ipv6_resolvers_finding("universal", &dns, true, &dual_stack).is_none());
        dns.exclude_servers.clear();
        dns.upstream_v6 = Some(example_upstream_v6());
        assert!(ipv6_resolvers_finding("turkey", &dns, true, &dual_stack).is_none());
        assert!(ipv6_resolvers_finding("default", &DnsConfig::default(), true, &dual_stack).is_none());
    }

    /// A UDP socket on the loopback that answers every DNS query with
    /// "no such name", or never.
    fn loopback_upstream(answers: bool) -> std::net::SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                if answers {
                    buf[2] |= 0x80;
                    buf[3] |= 3;
                    socket.send_to(&buf[..n], from).unwrap();
                }
            }
        });
        addr
    }

    #[test]
    fn dns_upstreams_that_do_not_answer_are_reported() {
        let timeout = std::time::Duration::from_millis(400);
        let answering = loopback_upstream(true);
        let mut dns = DnsConfig { mode: DnsMode::Redirect, upstream: answering, ..DnsConfig::default() };
        let ok = dns_upstream_finding("universal", &dns, timeout);
        assert_eq!(ok.level, Level::Ok, "{ok:?}");
        assert!(ok.detail.contains(&format!("{answering}")) && ok.detail.contains("answers"), "{ok:?}");

        // A hotel Wi-Fi that lets UDP out to port 53 only.
        let silent = loopback_upstream(false);
        dns.upstream = silent;
        let warn = dns_upstream_finding("universal", &dns, timeout);
        assert_eq!(warn.level, Level::Warn, "{warn:?}");
        assert!(warn.detail.contains(&format!("{silent} (profile 'universal') does not answer")), "{warn:?}");
        let hint = warn.hint.unwrap();
        assert!(hint.contains("system's resolver") && hint.contains("dns.mode"), "{hint}");

        // An IPv6 upstream without a route is not asked: the engine does
        // not use it either.
        dns.upstream = answering;
        dns.upstream_v6 = Some("[::1]:5353".parse().unwrap());
        assert_eq!(dns_upstream_finding("universal", &dns, timeout).level, Level::Ok);
    }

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
