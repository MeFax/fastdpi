//! Semantic validation behind [`crate::Profile::validate`].

use crate::{
    ConfigError, DnsMode, DohFallback, DohServer, IpRange, MAX_DOH_ADDRS, MAX_DOH_SERVERS, Profile, QuicAction,
    ScopeMode, is_valid_label, is_valid_name,
};
use fastdpi_hostlist::HostPattern;
use std::ops::RangeInclusive;

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid { field: field.into(), message: message.into() }
}

/// WinDivert limits for queue length / time and handle priority
/// (windivert.h: WINDIVERT_PARAM_QUEUE_LENGTH_MIN..MAX and so on).
const QUEUE_LENGTH: RangeInclusive<u64> = 32..=16384;
const QUEUE_TIME_MS: RangeInclusive<u64> = 100..=16000;
const PRIORITY: RangeInclusive<i16> = -30000..=30000;
const WORKERS: RangeInclusive<usize> = 1..=16;
const MAX_FLOWS: RangeInclusive<usize> = 256..=4_194_304;
const AUTO_WINDOW_S: RangeInclusive<u64> = 1..=86_400;
const FAIL_THRESHOLD: RangeInclusive<u32> = 1..=100;
/// `auto.dwell`: up to ten minutes (doubled up to 16 times after restarts).
const DWELL_S: RangeInclusive<u64> = 0..=600;
const RESUME_DELAY_S: RangeInclusive<u64> = 0..=3600;
/// Learning periods: from a minute to a year, or 0 to turn the rule off.
const LEARNING_PERIOD_S: RangeInclusive<u64> = 60..=31_536_000;
const DECAY_SUCCESSES: RangeInclusive<u32> = 1..=1000;
/// `auto.success-bytes`: 0 turns it off; otherwise at least a few segments.
const SUCCESS_BYTES: RangeInclusive<u32> = 1024..=16 * 1024 * 1024;

fn in_range<T: PartialOrd + std::fmt::Display>(
    field: &str,
    value: T,
    range: RangeInclusive<T>,
) -> Result<(), ConfigError> {
    if range.contains(&value) {
        Ok(())
    } else {
        Err(invalid(field, format!("{value} is out of range ({}..={})", range.start(), range.end())))
    }
}

/// An executable name as matched against running processes: a bare file
/// name, optionally ending in a `*` prefix wildcard.
fn check_executable(field: &str, name: &str, warnings: &mut Vec<String>) -> Result<(), ConfigError> {
    if name.trim().is_empty() {
        return Err(invalid(field, "empty executable name"));
    }
    if name.contains(['/', '\\', ':']) {
        return Err(invalid(field, format!("'{name}' must be an executable name such as chrome.exe, not a path")));
    }
    if name.trim_end_matches('*').contains('*') {
        return Err(invalid(field, format!("'{name}': '*' is only allowed at the end")));
    }
    if !name.ends_with('*') && !name.contains('.') {
        warnings.push(format!("{field}: '{name}' has no extension; did you mean '{name}.exe'?"));
    }
    Ok(())
}

/// Host and address selectors shared by `targets` and `[[rules]]`.
///
/// Host patterns go through the parser the engine matches with, so a
/// pattern that validates is one the engine uses: a pattern it could not
/// use (a URL, a port, `*example.com`) must never pass, least of all in
/// `exclude`, where dropping it would modify the very hosts it protects.
fn check_selectors(
    prefix: &str,
    lists: &[String],
    domains: &[String],
    exclude: &[String],
    ips: &[String],
    ip_lists: &[String],
) -> Result<(), ConfigError> {
    for (field, patterns) in [("domains", domains), ("exclude", exclude)] {
        for (i, pattern) in patterns.iter().enumerate() {
            HostPattern::parse(pattern).map_err(|e| invalid(format!("{prefix}.{field}[{i}]"), e.to_string()))?;
        }
    }
    for (field, names) in [("lists", lists), ("ip-lists", ip_lists)] {
        for (i, name) in names.iter().enumerate() {
            if name.trim().is_empty() {
                return Err(invalid(format!("{prefix}.{field}[{i}]"), "empty list name"));
            }
            if let Err(problem) = crate::check_list_reference(name) {
                return Err(invalid(format!("{prefix}.{field}[{i}]"), format!("'{name}': {problem}")));
            }
        }
    }
    for (i, entry) in ips.iter().enumerate() {
        entry.parse::<IpRange>().map_err(|e| invalid(format!("{prefix}.ips[{i}]"), e))?;
    }
    Ok(())
}

/// `[[rules]]`: names, selectors and chains. Strategies themselves are
/// parsed with the rest in [`profile`].
fn rules(p: &Profile, warnings: &mut Vec<String>) -> Result<(), ConfigError> {
    for (i, rule) in p.rules.iter().enumerate() {
        let at = format!("rules[{i}]");
        if !rule.name.is_empty() {
            if !is_valid_label(&rule.name) {
                return Err(invalid(
                    format!("{at}.name"),
                    format!("'{}' is not a valid rule name (use letters, digits, '-' and '_')", rule.name),
                ));
            }
            if let Some(first) = p.rules[..i].iter().position(|r| r.name == rule.name) {
                return Err(invalid(
                    format!("{at}.name"),
                    format!("'{}' is already used by rules[{first}]", rule.name),
                ));
            }
        }
        if rule.is_empty() {
            return Err(invalid(at, "the rule matches nothing: give it lists, domains, ips or ip-lists"));
        }
        check_selectors(&at, &rule.lists, &rule.domains, &rule.exclude, &rule.ips, &rule.ip_lists)?;
        for (proto, chain) in [("tls", &rule.tls), ("http", &rule.http)] {
            if chain.as_ref().is_some_and(|c| c.strategy.as_str().trim().is_empty()) {
                return Err(invalid(
                    format!("{at}.{proto}.strategy"),
                    "missing: a rule's chain needs a primary strategy (\"pass\" leaves these hosts alone)",
                ));
            }
        }

        let label = rule.label(i);
        if rule.tls.is_none() && rule.http.is_none() && rule.quic.is_none() {
            warnings.push(format!(
                "{at} ({label}) sets no tls, http or quic strategies, so its hosts use the profile-level ones"
            ));
        }
        for (proto, set, enabled) in
            [("tls", rule.tls.is_some(), p.tls.enabled), ("http", rule.http.is_some(), p.http.enabled)]
        {
            if set && !enabled {
                warnings.push(format!("{at}.{proto} has no effect while {proto}.enabled is false"));
            }
        }
        if let Some(quic) = &rule.quic {
            let action = quic.action.unwrap_or(p.quic.action);
            if !p.quic.enabled {
                warnings.push(format!("{at}.quic has no effect while quic.enabled is false"));
            }
            if quic.strategy.is_some() && action != QuicAction::Desync {
                warnings.push(format!("{at}.quic.strategy is only used with action \"desync\""));
            }
        }
    }
    Ok(())
}

pub(crate) fn profile(p: &Profile) -> Result<Vec<String>, ConfigError> {
    let mut warnings = Vec::new();

    if !p.name.is_empty() && !is_valid_name(&p.name) {
        return Err(ConfigError::InvalidName(p.name.clone()));
    }
    if let Some(base) = &p.extends
        && !is_valid_name(base)
    {
        return Err(invalid("extends", format!("'{base}' is not a valid profile name")));
    }

    for (field, spec) in p.strategies() {
        spec.parse().map_err(|e| invalid(field, e.to_string()))?;
    }

    for (rule, enabled, ports) in [
        ("tls", p.tls.enabled, &p.tls.ports),
        ("http", p.http.enabled, &p.http.ports),
        ("quic", p.quic.enabled, &p.quic.ports),
        ("voice", p.voice.enabled, &p.voice.ports),
    ] {
        if enabled && ports.is_empty() {
            return Err(invalid(format!("{rule}.ports"), "an enabled rule needs at least one port"));
        }
    }

    for (i, app) in p.scope.apps.iter().enumerate() {
        check_executable(&format!("scope.apps[{i}]"), app, &mut warnings)?;
    }
    for (i, app) in p.scope.exclude_apps.iter().enumerate() {
        check_executable(&format!("scope.exclude-apps[{i}]"), app, &mut warnings)?;
    }
    for (i, process) in p.anticheat.processes.iter().enumerate() {
        check_executable(&format!("anticheat.processes[{i}]"), process, &mut warnings)?;
    }
    if p.scope.mode == ScopeMode::Apps && p.scope.apps.is_empty() {
        return Err(invalid("scope.apps", "scope mode 'apps' needs at least one application"));
    }

    let t = &p.targets;
    check_selectors("targets", &t.lists, &t.domains, &t.exclude, &t.ips, &t.ip_lists)?;
    rules(p, &mut warnings)?;

    // doh mode redirects to it while no DoH server answers, unless it
    // leaves those queries to the system's resolver.
    if p.dns.mode == DnsMode::Redirect || (p.dns.mode == DnsMode::Doh && p.dns.doh_fallback == DohFallback::Upstream) {
        let upstream = p.dns.upstream;
        if upstream.ip().is_unspecified() || upstream.port() == 0 {
            return Err(invalid(
                "dns.upstream",
                "redirect mode, and doh mode with doh-fallback = \"upstream\", need a real upstream address and port",
            ));
        }
        if !upstream.is_ipv4() {
            return Err(invalid("dns.upstream", "must be an IPv4 address; use upstream-v6 for IPv6"));
        }
    }
    if let Some(v6) = p.dns.upstream_v6
        && (!v6.is_ipv6() || v6.port() == 0)
    {
        return Err(invalid(
            "dns.upstream-v6",
            "must be an IPv6 address with a port, e.g. \"[2a02:6b8::feed:ff]:1253\"",
        ));
    }
    for (i, entry) in p.dns.exclude_suffixes.iter().enumerate() {
        crate::dns_suffix(entry).map_err(|e| invalid(format!("dns.exclude-suffixes[{i}]"), e))?;
    }
    for (i, entry) in p.dns.exclude_servers.iter().enumerate() {
        entry.parse::<IpRange>().map_err(|e| invalid(format!("dns.exclude-servers[{i}]"), e))?;
    }
    if p.dns.mode == DnsMode::Doh && p.dns.doh.is_empty() {
        return Err(invalid("dns.doh", "doh mode needs a DNS-over-HTTPS server, e.g. \"https://1.1.1.1/dns-query\""));
    }
    if p.dns.doh.len() > MAX_DOH_SERVERS {
        return Err(invalid("dns.doh", format!("at most {MAX_DOH_SERVERS} servers")));
    }
    let mut servers: Vec<DohServer> = Vec::new();
    for (i, entry) in p.dns.doh.iter().enumerate() {
        let server = entry.parse::<DohServer>().map_err(|e| invalid(format!("dns.doh[{i}]"), e))?;
        if let Some(j) = servers.iter().position(|s| (&s.host, s.port) == (&server.host, server.port)) {
            return Err(invalid(format!("dns.doh[{i}]"), format!("the same server as dns.doh[{j}]; list each once")));
        }
        servers.push(server);
    }
    let mut addrs: Vec<_> = servers.iter().flat_map(|s| s.addrs.iter().map(move |ip| (*ip, s.port))).collect();
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.len() > MAX_DOH_ADDRS {
        return Err(invalid("dns.doh", format!("at most {MAX_DOH_ADDRS} server addresses in all")));
    }

    in_range("auto.fail-threshold", p.auto.fail_threshold, FAIL_THRESHOLD)?;
    in_range("auto.window", p.auto.window, AUTO_WINDOW_S)?;
    in_range("auto.dwell", p.auto.dwell, DWELL_S)?;
    for (field, seconds) in [
        ("auto.decay-after", p.auto.decay_after),
        ("auto.hostlist-expire", p.auto.hostlist_expire),
        ("auto.forget-after", p.auto.forget_after),
    ] {
        if seconds != 0 {
            in_range(field, seconds, LEARNING_PERIOD_S).map_err(|_| {
                invalid(field, format!("{seconds} is out of range (0 to turn it off, or 60..=31536000 seconds)"))
            })?;
        }
    }
    in_range("auto.decay-successes", p.auto.decay_successes, DECAY_SUCCESSES)?;
    if p.auto.success_bytes != 0 {
        in_range("auto.success-bytes", p.auto.success_bytes, SUCCESS_BYTES).map_err(|_| {
            invalid(
                "auto.success-bytes",
                format!("{} is out of range (0 to turn it off, or 1024..=16777216 bytes)", p.auto.success_bytes),
            )
        })?;
    }
    in_range("anticheat.resume-delay", p.anticheat.resume_delay, RESUME_DELAY_S)?;
    in_range("advanced.workers", p.advanced.workers, WORKERS)?;
    in_range("advanced.queue-length", p.advanced.queue_length, QUEUE_LENGTH)?;
    in_range("advanced.queue-time", p.advanced.queue_time, QUEUE_TIME_MS)?;
    in_range("advanced.max-flows", p.advanced.max_flows, MAX_FLOWS)?;
    in_range("advanced.priority", p.advanced.priority, PRIORITY)?;
    if p.advanced.fallback_ttl == 0 {
        return Err(invalid("advanced.fallback-ttl", "must be between 1 and 255"));
    }

    for (i, name) in p.plugins.enabled.iter().enumerate() {
        if !is_valid_name(name) {
            return Err(invalid(
                format!("plugins.enabled[{i}]"),
                format!("'{name}' is not a valid plugin name ({})", crate::NAME_RULE),
            ));
        }
    }
    for name in p.plugins.settings.keys() {
        if !p.plugins.enabled.contains(name) {
            warnings.push(format!("plugins.settings.{name}: plugin '{name}' is not enabled"));
        }
    }

    // Combinations that are allowed but probably not what the user wants.
    if p.tls.enabled && p.http.enabled {
        let shared = p.tls.ports.intersection(&p.http.ports);
        if !shared.is_empty() {
            warnings.push(format!(
                "tls.ports and http.ports share {shared}; is that intended? Connections to a shared port \
                 are taken for TLS or HTTP by their first bytes"
            ));
        }
    }
    if p.targets.all && !p.targets.all_intended && p.scope.mode == ScopeMode::Global {
        warnings.push(
            "targets.all with global scope modifies every connection of every application; \
             consider scope mode \"apps\" or host lists, or set targets.all-intended = true if that is the plan"
                .into(),
        );
    }
    let has_targets = t.all
        || !t.lists.is_empty()
        || !t.domains.is_empty()
        || !t.ips.is_empty()
        || !t.ip_lists.is_empty()
        || t.auto_hostlist
        || !p.rules.is_empty();
    if !has_targets {
        warnings.push("no targets: no lists, domains, IPs or auto-hostlist, so nothing will be modified".into());
    }
    if !p.tls.enabled && !p.http.enabled && !p.quic.enabled && !p.voice.enabled {
        warnings.push("every rule is disabled; fastdpi will not modify any traffic".into());
    }
    if p.voice.enabled && !p.voice.discord && !p.voice.stun {
        warnings.push("voice is enabled but neither discord nor stun is selected".into());
    }
    if p.quic.enabled && p.quic.action == QuicAction::Desync && p.quic.strategy.as_str().trim() == "drop" {
        warnings.push("quic.strategy 'drop' with action 'desync' is the same as action 'block'".into());
    }
    let rule_fallbacks = p.rules.iter().flat_map(|r| [&r.tls, &r.http]).flatten().any(|c| !c.fallback.is_empty());
    if p.auto.enabled && p.tls.fallback.is_empty() && p.http.fallback.is_empty() && !rule_fallbacks {
        warnings.push("auto mode is enabled but no rule has a fallback chain to escalate along".into());
    }
    if p.advanced.drop_passive_dpi && !p.tls.enabled && !p.http.enabled {
        warnings.push("advanced.drop-passive-dpi has no effect while both tls and http are disabled".into());
    }
    if p.anticheat.mode == crate::AntiCheatMode::Pause && p.anticheat.processes.is_empty() {
        warnings.push("anti-cheat pause is on but the process list is empty".into());
    }

    Ok(warnings)
}
