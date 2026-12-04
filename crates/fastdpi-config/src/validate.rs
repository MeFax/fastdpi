//! Semantic profile validation.
//!
//! [`structure`] performs every check that does not need the strategy
//! parser; [`strategies`] parses each strategy text. Errors stop at the first
//! problem and name the offending field (`tls.fallback[1]`); warnings flag
//! valid but suspicious combinations.

use crate::{
    AntiCheatConfig, AntiCheatMode, AutoConfig, ConfigError, DnsConfig, DnsMode, PluginsConfig,
    Profile, QuicAction, QuicRule, Scope, ScopeMode, StrategySpec, Targets, TcpRule, VoiceRule,
    is_valid_name,
};

/// Longest accepted strategy text.
const MAX_STRATEGY_LEN: usize = 1024;
/// Longest accepted fallback chain.
const MAX_FALLBACK: usize = 32;

type Res = Result<(), ConfigError>;

fn invalid(field: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::invalid(field, message)
}

fn ends_with_ignore_case(s: &str, suffix: &str) -> bool {
    let (s, suffix) = (s.as_bytes(), suffix.as_bytes());
    s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Characters that cannot appear in a Windows file name (path separators are
/// reported separately).
const BAD_FILE_CHARS: &[char] = &['<', '>', ':', '"', '|', '?'];

/// Shared checks for process names: not empty, no surrounding whitespace,
/// a file name rather than a path, at most a trailing `*` wildcard.
/// Returns whether the name is a wildcard.
fn check_process_name(field: &str, name: &str) -> Result<bool, ConfigError> {
    if name.trim().is_empty() {
        return Err(invalid(field, "empty executable name"));
    }
    if name.trim() != name {
        return Err(invalid(
            field,
            format!("'{name}' has leading or trailing whitespace"),
        ));
    }
    if name.contains(['/', '\\']) {
        return Err(invalid(
            field,
            format!("'{name}' is a path; use the executable file name only (e.g. 'chrome.exe')"),
        ));
    }
    if name.contains(BAD_FILE_CHARS) {
        return Err(invalid(
            field,
            format!("'{name}' contains characters that cannot appear in a file name"),
        ));
    }
    match name.strip_suffix('*') {
        Some(prefix) if prefix.contains('*') => Err(invalid(
            field,
            format!("'{name}': only a single trailing '*' wildcard is supported"),
        )),
        Some(_) => Ok(true),
        None if name.contains('*') => Err(invalid(
            field,
            format!("'{name}': only a trailing '*' wildcard is supported (e.g. 'Discord*')"),
        )),
        None => Ok(false),
    }
}

/// Scope app names must be executables (`*.exe`) or prefix wildcards.
fn check_app_name(field: &str, name: &str) -> Res {
    if check_process_name(field, name)? {
        return Ok(());
    }
    if name.len() <= 4 || !ends_with_ignore_case(name, ".exe") {
        return Err(invalid(
            field,
            format!(
                "'{name}' does not look like an executable name; use e.g. '{name}.exe' or a prefix wildcard '{name}*'"
            ),
        ));
    }
    Ok(())
}

fn check_identity(p: &Profile) -> Res {
    if !p.name.is_empty() && !is_valid_name(&p.name) {
        return Err(ConfigError::InvalidName(p.name.clone()));
    }
    if let Some(base) = &p.extends {
        if !is_valid_name(base) {
            return Err(invalid(
                "extends",
                format!("'{base}' is not a valid profile name (use letters, digits, '-' and '_')"),
            ));
        }
    }
    if p.description.contains(['\n', '\r']) {
        return Err(invalid("description", "must be a single line"));
    }
    Ok(())
}

fn check_scope(scope: &Scope, warnings: &mut Vec<String>) -> Res {
    for (i, app) in scope.apps.iter().enumerate() {
        check_app_name(&format!("scope.apps[{i}]"), app)?;
    }
    for (i, app) in scope.exclude_apps.iter().enumerate() {
        check_app_name(&format!("scope.exclude-apps[{i}]"), app)?;
    }
    match scope.mode {
        ScopeMode::Apps if scope.apps.is_empty() => {
            return Err(invalid(
                "scope.apps",
                "must list at least one executable when scope.mode = \"apps\"",
            ));
        }
        ScopeMode::Apps if scope.apps.iter().any(|a| a == "*") => {
            warnings.push("scope.apps contains '*', which matches every process (same as scope.mode = \"global\")".into());
        }
        ScopeMode::Global if !scope.apps.is_empty() => {
            warnings.push("scope.apps is ignored while scope.mode = \"global\"; set mode = \"apps\" to use it".into());
        }
        _ => {}
    }
    if scope.exclude_apps.iter().any(|a| a == "*") {
        warnings.push("scope.exclude-apps contains '*': every process is excluded and the profile does nothing".into());
    }
    if scope.mode == ScopeMode::Apps {
        for app in &scope.apps {
            if scope
                .exclude_apps
                .iter()
                .any(|e| e.eq_ignore_ascii_case(app))
            {
                warnings.push(format!("'{app}' is listed in both scope.apps and scope.exclude-apps; the exclusion wins"));
            }
        }
    }
    Ok(())
}

fn check_patterns(field: &str, patterns: &[String]) -> Res {
    for (i, pattern) in patterns.iter().enumerate() {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err(invalid(format!("{field}[{i}]"), "empty entry"));
        }
        if trimmed.contains(char::is_whitespace) {
            return Err(invalid(
                format!("{field}[{i}]"),
                format!("'{pattern}' contains whitespace"),
            ));
        }
    }
    Ok(())
}

/// True when the profile names any target besides auto-listing.
fn has_explicit_targets(t: &Targets) -> bool {
    t.all || !t.lists.is_empty() || !t.domains.is_empty()
}

fn check_targets(targets: &Targets, warnings: &mut Vec<String>) -> Res {
    for (i, list) in targets.lists.iter().enumerate() {
        if list.trim().is_empty() {
            return Err(invalid(format!("targets.lists[{i}]"), "empty list name"));
        }
    }
    check_patterns("targets.domains", &targets.domains)?;
    check_patterns("targets.exclude", &targets.exclude)?;
    if !has_explicit_targets(targets) && !targets.auto_hostlist {
        warnings.push(
            "no targets: targets.all is false, no lists or domains are set and auto-hostlist is off, \
             so no traffic will be modified"
                .into(),
        );
    }
    Ok(())
}

fn check_strategy_text(field: &str, spec: &StrategySpec) -> Res {
    if spec.as_str().len() > MAX_STRATEGY_LEN {
        return Err(invalid(
            field,
            format!("strategy is longer than {MAX_STRATEGY_LEN} characters"),
        ));
    }
    Ok(())
}

fn check_tcp_rule(
    section: &str,
    rule: &TcpRule,
    auto: &AutoConfig,
    warnings: &mut Vec<String>,
) -> Res {
    if rule.enabled && rule.ports.is_empty() {
        return Err(invalid(
            format!("{section}.ports"),
            format!("must not be empty while {section} is enabled"),
        ));
    }
    check_strategy_text(&format!("{section}.strategy"), &rule.strategy)?;
    if rule.fallback.len() > MAX_FALLBACK {
        return Err(invalid(
            format!("{section}.fallback"),
            format!(
                "at most {MAX_FALLBACK} fallback strategies are supported (got {})",
                rule.fallback.len()
            ),
        ));
    }
    for (i, spec) in rule.fallback.iter().enumerate() {
        let field = format!("{section}.fallback[{i}]");
        check_strategy_text(&field, spec)?;
        if spec.as_str().trim().is_empty() {
            return Err(invalid(field, "empty fallback strategy"));
        }
    }
    if rule.enabled {
        if rule.strategy.as_str().trim().is_empty() {
            warnings.push(format!(
                "{section}.strategy is empty: {section} connections are only observed, not modified"
            ));
        }
        if !auto.enabled && !rule.fallback.is_empty() {
            warnings.push(format!(
                "{section}.fallback is unused while auto.enabled = false"
            ));
        }
    }
    Ok(())
}

fn check_quic(quic: &QuicRule) -> Res {
    if quic.enabled && quic.ports.is_empty() {
        return Err(invalid(
            "quic.ports",
            "must not be empty while quic is enabled",
        ));
    }
    check_strategy_text("quic.strategy", &quic.strategy)?;
    if quic.enabled && quic.action == QuicAction::Desync && quic.strategy.as_str().trim().is_empty()
    {
        return Err(invalid(
            "quic.strategy",
            "must be set when quic.action = \"desync\"",
        ));
    }
    Ok(())
}

fn check_voice(voice: &VoiceRule, warnings: &mut Vec<String>) -> Res {
    if voice.enabled && voice.ports.is_empty() {
        return Err(invalid(
            "voice.ports",
            "must not be empty while voice is enabled",
        ));
    }
    check_strategy_text("voice.strategy", &voice.strategy)?;
    if voice.enabled && !voice.discord && !voice.stun {
        warnings.push(
            "voice is enabled but voice.discord and voice.stun are both off, so nothing is matched"
                .into(),
        );
    }
    Ok(())
}

fn check_dns(dns: &DnsConfig, targets: &Targets, warnings: &mut Vec<String>) -> Res {
    if !dns.upstream.is_ipv4() {
        return Err(invalid(
            "dns.upstream",
            "must be an IPv4 address (use dns.upstream-v6 for IPv6)",
        ));
    }
    if dns.upstream.port() == 0 {
        return Err(invalid("dns.upstream", "port must not be 0"));
    }
    if dns.upstream.ip().is_unspecified() {
        return Err(invalid(
            "dns.upstream",
            format!("{} is not a usable resolver address", dns.upstream.ip()),
        ));
    }
    if let Some(v6) = dns.upstream_v6 {
        if !v6.is_ipv6() {
            return Err(invalid(
                "dns.upstream-v6",
                "must be an IPv6 address such as \"[2a02:6b8::feed:0ff]:1253\"",
            ));
        }
        if v6.port() == 0 {
            return Err(invalid("dns.upstream-v6", "port must not be 0"));
        }
        if v6.ip().is_unspecified() {
            return Err(invalid(
                "dns.upstream-v6",
                format!("{} is not a usable resolver address", v6.ip()),
            ));
        }
    }
    if dns.mode == DnsMode::Redirect {
        if dns.only_targets && !has_explicit_targets(targets) {
            warnings.push(
                "dns.mode = \"redirect\" with only-targets = true but the profile has no target lists or \
                 domains: only auto-listed hosts will be redirected"
                    .into(),
            );
        }
        if dns.upstream.port() == 53 {
            warnings.push(
                "dns.upstream uses port 53, which ISP DNS interception usually catches as well; prefer a \
                 resolver on a non-standard port (e.g. 77.88.8.8:1253)"
                    .into(),
            );
        }
    }
    Ok(())
}

fn check_auto(p: &Profile, warnings: &mut Vec<String>) -> Res {
    let auto = &p.auto;
    if !(1..=100).contains(&auto.fail_threshold) {
        return Err(invalid(
            "auto.fail-threshold",
            format!("must be between 1 and 100 (got {})", auto.fail_threshold),
        ));
    }
    if !(10..=86_400).contains(&auto.window) {
        return Err(invalid(
            "auto.window",
            format!("must be between 10 and 86400 seconds (got {})", auto.window),
        ));
    }
    if auto.enabled {
        let tls_chain = p.tls.enabled && !p.tls.fallback.is_empty();
        let http_chain = p.http.enabled && !p.http.fallback.is_empty();
        if (p.tls.enabled || p.http.enabled) && !tls_chain && !http_chain {
            warnings.push(
                "auto.enabled = true but no enabled rule has a fallback chain: auto mode cannot escalate".into(),
            );
        }
        if !auto.reset_is_failure && !auto.retransmit_is_failure {
            warnings.push(
                "auto.reset-is-failure and auto.retransmit-is-failure are both off: only timeouts are detected".into(),
            );
        }
    } else if auto.learn {
        warnings.push("auto.learn has no effect while auto.enabled = false".into());
    }
    Ok(())
}

fn check_anticheat(ac: &AntiCheatConfig, warnings: &mut Vec<String>) -> Res {
    for (i, name) in ac.processes.iter().enumerate() {
        check_process_name(&format!("anticheat.processes[{i}]"), name)?;
    }
    if ac.resume_delay > 3600 {
        return Err(invalid(
            "anticheat.resume-delay",
            format!("must be at most 3600 seconds (got {})", ac.resume_delay),
        ));
    }
    if ac.mode == AntiCheatMode::Pause && ac.processes.is_empty() {
        warnings.push(
            "anticheat.mode = \"pause\" but anticheat.processes is empty, so it never pauses"
                .into(),
        );
    }
    Ok(())
}

fn check_plugins(plugins: &PluginsConfig) -> Res {
    for (i, name) in plugins.enabled.iter().enumerate() {
        let field = format!("plugins.enabled[{i}]");
        if !is_valid_name(name) {
            return Err(invalid(
                field,
                format!("'{name}' is not a valid plugin name (use letters, digits, '-' and '_')"),
            ));
        }
        // Plugin files live on a case-insensitive file system on Windows.
        if plugins.enabled[..i]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
        {
            return Err(invalid(
                field,
                format!("plugin '{name}' is listed more than once"),
            ));
        }
    }
    for (name, value) in &plugins.settings {
        let field = format!("plugins.settings.{name}");
        if !is_valid_name(name) {
            return Err(invalid(
                field,
                format!("'{name}' is not a valid plugin name"),
            ));
        }
        if !value.is_table() {
            return Err(invalid(
                field,
                format!(
                    "must be a table ([plugins.settings.{name}]), not a {}",
                    value.type_str()
                ),
            ));
        }
    }
    Ok(())
}

fn check_range<T: PartialOrd + std::fmt::Display>(
    field: &str,
    value: T,
    min: T,
    max: T,
    unit: &str,
) -> Res {
    if value < min || value > max {
        return Err(invalid(
            field,
            format!("must be between {min} and {max}{unit} (got {value})"),
        ));
    }
    Ok(())
}

fn check_advanced(p: &Profile) -> Res {
    let a = &p.advanced;
    check_range("advanced.workers", a.workers, 1, 16, "")?;
    // WinDivert's documented limits for WINDIVERT_PARAM_QUEUE_LENGTH/TIME.
    check_range(
        "advanced.queue-length",
        a.queue_length,
        32,
        16_384,
        " packets",
    )?;
    check_range("advanced.queue-time", a.queue_time, 100, 16_000, " ms")?;
    check_range("advanced.fallback-ttl", a.fallback_ttl, 1, 64, "")?;
    check_range("advanced.max-flows", a.max_flows, 1024, 4_194_304, "")?;
    // WINDIVERT_PRIORITY_LOWEST..=WINDIVERT_PRIORITY_HIGHEST.
    check_range("advanced.priority", a.priority, -30_000, 30_000, "")?;
    Ok(())
}

/// Every check except strategy parsing. Returns the warnings.
pub(crate) fn structure(p: &Profile) -> Result<Vec<String>, ConfigError> {
    let mut warnings = Vec::new();
    check_identity(p)?;
    check_scope(&p.scope, &mut warnings)?;
    check_targets(&p.targets, &mut warnings)?;
    check_tcp_rule("tls", &p.tls, &p.auto, &mut warnings)?;
    check_tcp_rule("http", &p.http, &p.auto, &mut warnings)?;
    check_quic(&p.quic)?;
    check_voice(&p.voice, &mut warnings)?;
    check_dns(&p.dns, &p.targets, &mut warnings)?;
    check_auto(p, &mut warnings)?;
    check_anticheat(&p.anticheat, &mut warnings)?;
    check_plugins(&p.plugins)?;
    check_advanced(p)?;

    if p.scope.mode == ScopeMode::Global && p.targets.all {
        warnings.push(
            "targets.all = true with scope.mode = \"global\" desyncs every connection of every process; \
             consider scope.mode = \"apps\" or target lists"
                .into(),
        );
    }
    let quic_active = p.quic.enabled && p.quic.action != QuicAction::Pass;
    if !p.tls.enabled
        && !p.http.enabled
        && !quic_active
        && !p.voice.enabled
        && p.dns.mode == DnsMode::Off
    {
        warnings.push(
            "every rule is disabled (tls, http, quic, voice, dns): the profile does nothing".into(),
        );
    }
    Ok(warnings)
}

/// Every strategy text of the profile with its field name.
pub(crate) fn strategy_fields(p: &Profile) -> Vec<(String, &StrategySpec)> {
    let mut fields = Vec::with_capacity(4 + p.tls.fallback.len() + p.http.fallback.len());
    for (section, rule) in [("tls", &p.tls), ("http", &p.http)] {
        fields.push((format!("{section}.strategy"), &rule.strategy));
        fields.extend(
            rule.fallback
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("{section}.fallback[{i}]"), s)),
        );
    }
    fields.push(("quic.strategy".to_owned(), &p.quic.strategy));
    fields.push(("voice.strategy".to_owned(), &p.voice.strategy));
    fields
}

/// Parses every strategy; adds warnings for primaries that block or do
/// nothing.
pub(crate) fn strategies(p: &Profile, warnings: &mut Vec<String>) -> Res {
    for (field, spec) in strategy_fields(p) {
        let strategy = spec.parse().map_err(|e| {
            invalid(
                field.as_str(),
                format!("invalid strategy '{}': {e}", spec.as_str()),
            )
        })?;
        let primary_of_enabled = match field.as_str() {
            "tls.strategy" => p.tls.enabled,
            "http.strategy" => p.http.enabled,
            _ => false,
        };
        if primary_of_enabled && strategy.is_drop() {
            warnings.push(format!(
                "{field} is `drop`: every targeted connection is blocked"
            ));
        } else if primary_of_enabled && strategy.is_noop() && !spec.as_str().trim().is_empty() {
            warnings.push(format!("{field} does nothing (`{}`)", spec.as_str()));
        }
    }
    Ok(())
}
