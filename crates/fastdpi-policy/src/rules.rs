//! Host rules (`[[rules]]`): several strategy chains per profile, like
//! zapret's `--new` profiles.
//!
//! A connection is matched against the rules by host name first, in order;
//! when no rule matches its name, or it has none, by destination address,
//! again in order. The first match decides. A rule's `exclude` makes a host
//! skip that rule, and the profile-level `targets.exclude` is checked before
//! any rule. What a rule leaves out (say, `http`), and every connection no
//! rule matches, uses the profile-level sections.
//!
//! # Learned state
//!
//! Auto mode's levels index into a chain, so a level learned under one rule
//! must never be read under another. A host matched by a rule is learned
//! under the key `host#label` (`discord.com#discord`, or
//! `cdn.example#rules[2]` for an unnamed rule); hosts on the profile-level
//! chains keep the plain host name. State files written before rules existed
//! therefore load and apply as before, a host that a profile edit moves to
//! another rule starts again at level 0 there, and the stale entry fades out
//! through `auto.forget-after`. Host names cannot contain `#`, so the two
//! kinds of key never collide.
//!
//! TLS and plain HTTP learn separately, each on its own chain: the keys
//! above are the TLS ones, and plain HTTP uses them behind `http:`
//! (`http:discord.com`, `http:discord.com#discord`). Entries written when
//! both shared one level load as TLS levels, except those whose level was
//! last set by HTTP (see [`crate::learned`]). A slow plain-HTTP request,
//! a long poll for one, never moves a host's TLS connections up their
//! chain.
//!
//! Tracked flows carry their learning key as their host while waiting for
//! feedback, so success and failure land on the right entry; outcomes and
//! block-page checks see the plain name again through [`host_of`].

use crate::flows::RuleKind;
use crate::{CompiledProfile, IpSet, PolicyError, add_patterns, ipset, load_list, parse_strategy};
use fastdpi_config::{HostRule, IpRange, Paths, QuicAction, StrategyChain};
use fastdpi_desync::Strategy;
use fastdpi_hostlist::{HostFilter, HostList};
use std::net::IpAddr;
use std::sync::Arc;

/// Separates a host from the rule label in a learning key.
pub const KEY_SEPARATOR: char = '#';

/// Starts the learning key of plain-HTTP connections.
pub const HTTP_KEY_PREFIX: &str = "http:";

/// One `[[rules]]` entry, ready for matching.
#[derive(Debug)]
pub struct CompiledHostRule {
    /// Position in the profile's `rules`.
    pub index: usize,
    /// `name`, or `rules[<index>]` when the rule has none.
    pub label: Arc<str>,
    /// `lists` + `domains`, minus `exclude`.
    pub hosts: HostFilter,
    /// `ips` + `ip-lists`.
    pub ips: IpSet,
    /// `[strategy, fallback...]` of the rule's `tls`, if set.
    pub tls: Option<Vec<Arc<Strategy>>>,
    /// Same for `http`.
    pub http: Option<Vec<Arc<Strategy>>>,
    pub quic_action: Option<QuicAction>,
    pub quic_strategy: Option<Arc<Strategy>>,
}

impl CompiledHostRule {
    /// The rule's own chain for `kind`, if it has one.
    pub(crate) fn chain(&self, kind: RuleKind) -> Option<&[Arc<Strategy>]> {
        match kind {
            RuleKind::Tls => self.tls.as_deref(),
            RuleKind::Http => self.http.as_deref(),
        }
    }
}

/// Every rule of a profile, in order.
#[derive(Debug, Default)]
pub struct CompiledRules {
    rules: Vec<CompiledHostRule>,
}

impl CompiledRules {
    /// Loads each rule's lists (built-in names, else files through
    /// `paths.resolve_list`) and parses its strategies. Errors name the
    /// field: `rules[1].tls.fallback[0]`, `rules[0].ips[2]`, `rules[0].exclude[1]`.
    pub fn compile(rules: &[HostRule], paths: &Paths) -> Result<CompiledRules, PolicyError> {
        let rules = rules.iter().enumerate().map(|(i, rule)| compile_rule(i, rule, paths)).collect::<Result<_, _>>()?;
        Ok(CompiledRules { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &CompiledHostRule> {
        self.rules.iter()
    }

    /// The rule labelled `label`.
    pub fn get(&self, label: &str) -> Option<&CompiledHostRule> {
        self.rules.iter().find(|r| &*r.label == label)
    }

    /// The first rule whose lists or domains contain `host` (and whose
    /// `exclude` does not).
    pub fn by_name(&self, host: &str) -> Option<&CompiledHostRule> {
        self.rules.iter().find(|r| r.hosts.matches(host))
    }

    /// The rule a connection falls under: by name first, then by address.
    /// A name in a rule's `exclude` skips that rule's addresses as well.
    pub fn find(&self, host: Option<&str>, ip: IpAddr) -> Option<&CompiledHostRule> {
        if let Some(rule) = host.and_then(|h| self.by_name(h)) {
            return Some(rule);
        }
        self.rules.iter().find(|r| r.ips.contains(ip) && !host.is_some_and(|h| r.hosts.exclude.matches(h)))
    }
}

fn compile_rule(index: usize, rule: &HostRule, paths: &Paths) -> Result<CompiledHostRule, PolicyError> {
    let at = format!("rules[{index}]");
    let mut include = HostList::new();
    for name in &rule.lists {
        load_list(&mut include, name, paths, &format!("{at}.lists"))?;
    }
    add_patterns(&mut include, &format!("{at}.domains"), &rule.domains)?;
    let mut exclude = HostList::new();
    add_patterns(&mut exclude, &format!("{at}.exclude"), &rule.exclude)?;
    let chain = |proto: &str, chain: &Option<StrategyChain>| -> Result<_, PolicyError> {
        let Some(chain) = chain else { return Ok(None) };
        let field = |name: String| format!("{at}.{proto}.{name}");
        chain.specs().map(|(name, spec)| parse_strategy(&field(name), spec)).collect::<Result<Vec<_>, _>>().map(Some)
    };
    let quic = rule.quic.as_ref();
    let quic_strategy = match quic.and_then(|q| q.strategy.as_ref()) {
        Some(spec) => Some(parse_strategy(&format!("{at}.quic.strategy"), spec)?),
        None => None,
    };
    Ok(CompiledHostRule {
        index,
        label: Arc::from(rule.label(index)),
        hosts: HostFilter { all: false, include, exclude },
        ips: compile_ips(&at, rule, paths)?,
        tls: chain("tls", &rule.tls)?,
        http: chain("http", &rule.http)?,
        quic_action: quic.and_then(|q| q.action),
        quic_strategy,
    })
}

fn compile_ips(at: &str, rule: &HostRule, paths: &Paths) -> Result<IpSet, PolicyError> {
    let mut ranges = Vec::new();
    for (i, entry) in rule.ips.iter().enumerate() {
        let range: IpRange = entry.parse().map_err(|e| PolicyError::Invalid(format!("{at}.ips[{i}]: {e}")))?;
        ranges.push(range);
    }
    for name in &rule.ip_lists {
        let path = paths.resolve_list(name);
        let (list, stats) = paths
            .read_list(&path)
            .map(|bytes| ipset::parse_bytes(&bytes))
            .map_err(|e| PolicyError::IpList { name: name.clone(), message: format!("{}: {e}", path.display()) })?;
        if stats.rejected > 0 {
            let rejected = stats.rejected;
            tracing::warn!(rule = %at, list = %name, rejected, "IP list has lines that are not addresses; skipped");
        }
        ranges.extend(list);
    }
    Ok(IpSet::from_ranges(ranges))
}

/// The key auto mode learns `host` under: the host itself on the
/// profile-level chains, `host#label` under a rule.
pub fn learning_key(host: &Arc<str>, rule: Option<&CompiledHostRule>) -> Arc<str> {
    match rule {
        Some(rule) => Arc::from(format!("{host}{KEY_SEPARATOR}{}", rule.label)),
        None => host.clone(),
    }
}

/// The key `kind` connections learn under, from the TLS one that
/// [`learning_key`] gives: itself for TLS, behind [`HTTP_KEY_PREFIX`] for
/// plain HTTP.
pub fn protocol_key(key: Arc<str>, kind: RuleKind) -> Arc<str> {
    match kind {
        RuleKind::Tls => key,
        RuleKind::Http => Arc::from(format!("{HTTP_KEY_PREFIX}{key}")),
    }
}

/// The protocol whose connections learn under `key`.
pub fn protocol_of(key: &str) -> RuleKind {
    if key.starts_with(HTTP_KEY_PREFIX) { RuleKind::Http } else { RuleKind::Tls }
}

/// A learning key without its protocol: `http:discord.com#discord` →
/// `discord.com#discord`.
pub fn without_protocol(key: &str) -> &str {
    key.strip_prefix(HTTP_KEY_PREFIX).unwrap_or(key)
}

/// The host of a learning key (`discord.com#discord` → `discord.com`).
pub fn host_of(key: &str) -> &str {
    let key = without_protocol(key);
    key.split_once(KEY_SEPARATOR).map_or(key, |(host, _)| host)
}

/// The rule label of a learning key, None for the profile-level chains.
pub fn rule_of(key: &str) -> Option<&str> {
    without_protocol(key).split_once(KEY_SEPARATOR).map(|(_, rule)| rule)
}

/// Whether forgetting `target` removes the entry learned under `key`. A
/// plain host name takes the host's entries under every rule; a learning
/// key (`discord.com#discord`) takes only that rule's. Both take the TLS
/// and the plain-HTTP entry.
pub fn forgets(target: &str, key: &str) -> bool {
    if target.contains(KEY_SEPARATOR) { without_protocol(key) == target } else { host_of(key) == target }
}

/// A host name or learning key as the user typed it, in the form keys are
/// stored in: the host lowercase without a trailing dot, the rule label as
/// given (labels are case-sensitive).
pub fn normalize_key(input: &str) -> String {
    let (host, rule) = match input.split_once(KEY_SEPARATOR) {
        Some((host, rule)) => (host, Some(rule)),
        None => (input, None),
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    match rule {
        Some(rule) => format!("{host}{KEY_SEPARATOR}{}", rule.trim()),
        None => host,
    }
}

impl CompiledProfile {
    /// The rule a TLS/HTTP connection falls under, if any, and the chain
    /// its levels index: the rule's own chain for `kind`, else the
    /// profile-level one.
    pub(crate) fn select(
        &self,
        kind: RuleKind,
        host: Option<&str>,
        ip: IpAddr,
    ) -> (Option<&CompiledHostRule>, &[Arc<Strategy>]) {
        let rule = self.rules.find(host, ip);
        let chain = rule.and_then(|r| r.chain(kind)).unwrap_or(&self.rule(kind).chain);
        (rule, chain)
    }

    /// The chain that the levels learned under `key` index. A key whose
    /// rule no longer exists counts against the profile level.
    pub(crate) fn chain_for(&self, kind: RuleKind, key: &str) -> &[Arc<Strategy>] {
        let rule = rule_of(key).and_then(|label| self.rules.get(label));
        rule.and_then(|r| r.chain(kind)).unwrap_or(&self.rule(kind).chain)
    }

    /// Like [`CompiledProfile::chain_for`], but None when the key names a
    /// rule this profile does not have: its levels index nothing here.
    pub(crate) fn learned_chain(&self, kind: RuleKind, key: &str) -> Option<&[Arc<Strategy>]> {
        match rule_of(key) {
            Some(label) => {
                let rule = self.rules.get(label)?;
                Some(rule.chain(kind).unwrap_or(&self.rule(kind).chain))
            }
            None => Some(&self.rule(kind).chain),
        }
    }

    /// QUIC action and desync strategy for a connection under `rule`.
    pub(crate) fn quic_for(&self, rule: Option<&CompiledHostRule>) -> (QuicAction, Arc<Strategy>) {
        let action = rule.and_then(|r| r.quic_action).unwrap_or(self.profile.quic.action);
        let strategy = rule.and_then(|r| r.quic_strategy.clone()).unwrap_or_else(|| self.quic_strategy.clone());
        (action, strategy)
    }

    /// True when `host` is targeted by name through a rule (DNS redirect
    /// with `only-targets`). The profile-level exclusions still win.
    pub(crate) fn rule_targets_name(&self, host: &str) -> bool {
        !self.hosts.exclude.matches(host) && self.rules.by_name(host).is_some()
    }
}

#[cfg(test)]
mod tests;
