//! Compiling a [`Profile`] for fast decisions.

use crate::{KernelFilters, PolicyError, RuleKind, apps, filter, ipset, rules};
use fastdpi_config::{Paths, Profile, StrategySpec};
use fastdpi_desync::Strategy;
use fastdpi_hostlist::{HostFilter, HostList};
use ipset::IpSet;
use std::sync::Arc;

/// A strategy chain for one protocol rule: `chain[0]` is the primary
/// strategy, the rest are fallbacks in escalation order.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub enabled: bool,
    pub ports: fastdpi_config::PortSet,
    pub chain: Vec<Arc<Strategy>>,
}

/// A profile compiled for fast decisions: host lists loaded, strategies
/// parsed, app names normalized.
#[derive(Debug)]
pub struct CompiledProfile {
    pub profile: Profile,
    pub hosts: fastdpi_hostlist::HostFilter,
    /// `targets.ips` and `targets.ip-lists`.
    pub ips: IpSet,
    pub tls: CompiledRule,
    pub http: CompiledRule,
    /// QUIC strategy (only meaningful when action = desync).
    pub quic_strategy: Arc<Strategy>,
    pub voice_strategy: Arc<Strategy>,
    /// `[[rules]]`, checked before the profile-level chains.
    pub rules: rules::CompiledRules,
    scope: apps::AppScope,
}

impl CompiledProfile {
    /// Compiles `profile`: loads `targets.lists` (built-in names via
    /// fastdpi-hostlist, otherwise files via `paths.resolve_list`), inline
    /// `domains` and `exclude`, `ips` and `ip-lists` (files via
    /// `paths.resolve_list`); parses every strategy (errors name the field,
    /// e.g. `tls.fallback[1]`).
    ///
    /// An inline pattern the engine cannot use is an error, never skipped:
    /// a dropped `exclude` would modify the very hosts it protects. Invalid
    /// lines of list files are skipped with a warning that names them.
    pub fn compile(profile: &Profile, paths: &Paths) -> Result<CompiledProfile, PolicyError> {
        let targets = &profile.targets;
        let mut include = HostList::new();
        for name in &targets.lists {
            load_list(&mut include, name, paths, "targets.lists")?;
        }
        add_patterns(&mut include, "targets.domains", &targets.domains)?;
        let mut exclude = HostList::new();
        add_patterns(&mut exclude, "targets.exclude", &targets.exclude)?;
        Ok(CompiledProfile {
            hosts: HostFilter { all: targets.all, include, exclude },
            ips: compile_ips(targets, paths)?,
            tls: compile_rule("tls", &profile.tls)?,
            http: compile_rule("http", &profile.http)?,
            quic_strategy: parse_strategy("quic.strategy", &profile.quic.strategy)?,
            voice_strategy: parse_strategy("voice.strategy", &profile.voice.strategy)?,
            rules: rules::CompiledRules::compile(&profile.rules, paths)?,
            scope: apps::AppScope::new(&profile.scope),
            profile: profile.clone(),
        })
    }

    pub fn name(&self) -> &str {
        &self.profile.name
    }

    /// WinDivert filters required by this profile (see [`filter`]).
    pub fn filters(&self) -> KernelFilters {
        filter::build(self)
    }

    /// True when decisions depend on the sending process (apps scope or
    /// exclude-apps non-empty) and the engine must track socket owners.
    pub fn needs_process_info(&self) -> bool {
        self.scope.needs_process_info()
    }

    /// Case-insensitive match of an exe name against scope rules.
    ///
    /// An unknown sender (`None`) is in scope only in global mode.
    pub fn app_in_scope(&self, app: Option<&str>) -> bool {
        self.scope.contains(app)
    }

    pub(crate) fn rule(&self, kind: RuleKind) -> &CompiledRule {
        match kind {
            RuleKind::Tls => &self.tls,
            RuleKind::Http => &self.http,
        }
    }
}

/// Loads host list `name` (named by `field`) into `list`. Lines that hold
/// no valid pattern are skipped, since community lists can be large and
/// one bad line should not stop the engine, but never silently: the
/// warning counts them and quotes the first few.
pub(crate) fn load_list(list: &mut HostList, name: &str, paths: &Paths, field: &str) -> Result<(), PolicyError> {
    let result = if fastdpi_hostlist::builtin::get(name).is_some() {
        list.load_builtin(name)
    } else {
        // Through the reader of `paths`: the engine's opens the file once,
        // checks that handle and reads from it.
        let path = paths.resolve_list(name);
        paths
            .read_list(&path)
            .map(|bytes| list.load_bytes(&bytes))
            .map_err(|source| fastdpi_hostlist::HostListError::Io { path: path.display().to_string(), source })
    };
    let stats = result.map_err(|e| PolicyError::HostList { name: name.to_string(), message: e.to_string() })?;
    if let Some(summary) = stats.rejected_summary() {
        tracing::warn!(list = %name, field, rejected = stats.rejected, "host list '{name}': {summary}");
    }
    Ok(())
}

/// Adds the inline patterns of `field` (`targets.domains`, `rules[1].exclude`)
/// to `list`. An invalid one is an error naming it: validation rejects
/// them, and a profile that got past it must not lose one silently.
pub(crate) fn add_patterns(list: &mut HostList, field: &str, patterns: &[String]) -> Result<(), PolicyError> {
    for (i, pattern) in patterns.iter().enumerate() {
        list.try_insert(pattern).map_err(|e| PolicyError::Invalid(format!("{field}[{i}]: {e}")))?;
    }
    Ok(())
}

fn compile_ips(targets: &fastdpi_config::Targets, paths: &Paths) -> Result<IpSet, PolicyError> {
    let mut ranges = Vec::new();
    for (i, entry) in targets.ips.iter().enumerate() {
        let range = entry.parse().map_err(|e| PolicyError::Invalid(format!("targets.ips[{i}]: {e}")))?;
        ranges.push(range);
    }
    for name in &targets.ip_lists {
        let path = paths.resolve_list(name);
        let (list, stats) = paths
            .read_list(&path)
            .map(|bytes| ipset::parse_bytes(&bytes))
            .map_err(|e| PolicyError::IpList { name: name.clone(), message: format!("{}: {e}", path.display()) })?;
        if stats.rejected > 0 {
            tracing::warn!(list = %name, rejected = stats.rejected, "IP list has lines that are not addresses; skipped");
        }
        ranges.extend(list);
    }
    Ok(IpSet::from_ranges(ranges))
}

pub(crate) fn parse_strategy(field: &str, spec: &StrategySpec) -> Result<Arc<Strategy>, PolicyError> {
    spec.parse().map(Arc::new).map_err(|source| PolicyError::Strategy {
        field: field.to_string(),
        text: spec.as_str().to_string(),
        source,
    })
}

fn compile_rule(name: &str, rule: &fastdpi_config::TcpRule) -> Result<CompiledRule, PolicyError> {
    let mut chain = vec![parse_strategy(&format!("{name}.strategy"), &rule.strategy)?];
    for (i, spec) in rule.fallback.iter().enumerate() {
        chain.push(parse_strategy(&format!("{name}.fallback[{i}]"), spec)?);
    }
    Ok(CompiledRule { enabled: rule.enabled, ports: rule.ports.clone(), chain })
}
