//! A profile at a glance: what it targets and which strategy chain each
//! group of hosts uses. Shown in the `run` header and atop `profile show`.

use crate::ui::{self, Painter};
use fastdpi_config::{DnsMode, HostRule, PrivateResolvers, Profile, QuicAction, ScopeMode, StrategySpec};

/// `strategy (+N fallbacks)`.
pub fn chain(p: Painter, strategy: &StrategySpec, fallbacks: usize) -> String {
    let mut text = p.cyan(strategy.as_str());
    if fallbacks > 0 {
        text.push_str(&p.dim(format!(" (+{fallbacks} fallbacks)")));
    }
    text
}

/// What a QUIC action does, in words.
pub fn quic_action(p: Painter, action: QuicAction, strategy: &StrategySpec) -> String {
    match action {
        QuicAction::Pass => "pass".to_string(),
        QuicAction::Block => "block (browsers fall back to TCP)".to_string(),
        QuicAction::Desync => format!("desync {}", p.cyan(strategy.as_str())),
    }
}

/// The hosts and addresses a rule names: `lists discord · 2 domains`.
pub fn selectors(rule: &HostRule) -> String {
    let mut parts = Vec::new();
    if !rule.lists.is_empty() {
        parts.push(format!("lists {}", rule.lists.join(", ")));
    }
    if !rule.domains.is_empty() {
        parts.push(count(rule.domains.len(), "domain", "domains"));
    }
    if !rule.ips.is_empty() {
        parts.push(count(rule.ips.len(), "address range", "address ranges"));
    }
    if !rule.ip_lists.is_empty() {
        parts.push(format!("ip-lists {}", rule.ip_lists.join(", ")));
    }
    if !rule.exclude.is_empty() {
        parts.push(format!("{} excluded", rule.exclude.len()));
    }
    parts.join(" · ")
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One line per rule: its label, what it matches and the chains it sets
/// itself (the others come from the profile level).
pub fn rule_lines(p: Painter, profile: &Profile) -> Vec<String> {
    profile
        .rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let mut own = Vec::new();
            for (proto, chain_) in [("tls", &rule.tls), ("http", &rule.http)] {
                if let Some(c) = chain_ {
                    own.push(format!("{proto} {}", chain(p, &c.strategy, c.fallback.len())));
                }
            }
            if let Some(quic) = &rule.quic {
                let action = quic.action.unwrap_or(profile.quic.action);
                let strategy = quic.strategy.as_ref().unwrap_or(&profile.quic.strategy);
                own.push(format!("quic {}", quic_action(p, action, strategy)));
            }
            let chains = if own.is_empty() { p.dim("profile-level chains") } else { own.join(" · ") };
            format!("{} {} → {chains}", p.bold(rule.label(i)), p.dim(format!("({})", selectors(rule))))
        })
        .collect()
}

/// Label and value rows describing `profile`; rows with an empty label
/// continue the one before. `strategy_override` is `run --strategy`.
pub fn rows(p: Painter, profile: &Profile, strategy_override: Option<&str>) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();

    let scope = match profile.scope.mode {
        ScopeMode::Global => "all programs".to_string(),
        ScopeMode::Apps => format!("only {}", profile.scope.apps.join(", ")),
    };
    let scope = if profile.scope.exclude_apps.is_empty() {
        scope
    } else {
        format!("{scope} (except {})", profile.scope.exclude_apps.join(", "))
    };
    rows.push(("scope", scope));

    let t = &profile.targets;
    let mut targets = Vec::new();
    if t.all {
        targets.push("every host".to_string());
    }
    if !t.lists.is_empty() {
        targets.push(format!("lists {}", t.lists.join(", ")));
    }
    if !t.domains.is_empty() {
        targets.push(format!("{} domain(s)", t.domains.len()));
    }
    if !t.ips.is_empty() {
        targets.push(count(t.ips.len(), "address range", "address ranges"));
    }
    if !t.ip_lists.is_empty() {
        targets.push(format!("ip-lists {}", t.ip_lists.join(", ")));
    }
    if !t.exclude.is_empty() {
        targets.push(format!("{} excluded", t.exclude.len()));
    }
    targets.push(format!("auto-hostlist {}", if t.auto_hostlist { "on" } else { "off" }));
    rows.push(("targets", targets.join(" · ")));

    match strategy_override {
        Some(strategy) => {
            // `run --strategy`: one strategy for everything in scope that
            // the profile diverts at all.
            let forced = |enabled: bool| {
                if enabled {
                    format!("{} {}", p.cyan(strategy), p.yellow("(--strategy override)"))
                } else {
                    p.dim("off")
                }
            };
            rows.push(("tls", forced(profile.tls.enabled)));
            rows.push(("http", forced(profile.http.enabled)));
            let quic =
                if profile.intercepts_quic() { p.yellow("dropped (--strategy override)") } else { p.dim("pass") };
            rows.push(("quic", quic));
            if !profile.rules.is_empty() {
                rows.push(("rules", p.dim("not used while --strategy is set")));
            }
        }
        None => {
            let tcp = |rule: &fastdpi_config::TcpRule| {
                if rule.enabled { chain(p, &rule.strategy, rule.fallback.len()) } else { p.dim("off") }
            };
            rows.push(("tls", tcp(&profile.tls)));
            rows.push(("http", tcp(&profile.http)));
            if profile.quic.enabled {
                rows.push(("quic", quic_action(p, profile.quic.action, &profile.quic.strategy)));
            } else {
                rows.push(("quic", p.dim("off")));
            }
            for (i, line) in rule_lines(p, profile).into_iter().enumerate() {
                rows.push((if i == 0 { "rules" } else { "" }, line));
            }
        }
    }
    if profile.voice.enabled {
        rows.push(("voice", p.cyan(profile.voice.strategy.as_str())));
    }
    let dns = &profile.dns;
    if dns.mode == DnsMode::Redirect {
        let mut upstreams = dns.upstream.to_string();
        if let Some(v6) = dns.upstream_v6 {
            upstreams.push_str(&format!(", {v6}"));
        }
        let which = if dns.only_targets { "targeted names" } else { "every query" };
        rows.push(("dns", format!("redirect {which} → {upstreams}")));
        rows.push(("", p.dim(dns_exclusions(dns))));
    } else if dns.mode == DnsMode::Doh {
        let servers: Vec<String> = dns.doh_servers().into_iter().map(|s| s.url).collect();
        let which = if dns.only_targets { "targeted names" } else { "every query" };
        rows.push(("dns", format!("DNS over HTTPS for {which} → {}", servers.join(", "))));
        rows.push(("", p.dim(format!("{}; fallback {}", dns_exclusions(dns), fallback(dns)))));
    }
    let auto = &profile.auto;
    let auto_text = if auto.enabled {
        let mut parts = vec![format!("escalate after {} failures", auto.fail_threshold)];
        parts.push(if auto.learn { "learn levels".to_string() } else { "no learning".to_string() });
        parts.push(if auto.success_bytes > 0 {
            format!("success after {} from the server", ui::bytes(u64::from(auto.success_bytes)))
        } else {
            "success at the ServerHello".to_string()
        });
        parts.join(" · ")
    } else {
        p.dim("off")
    };
    rows.push(("auto", auto_text));
    rows
}

/// What `profile` does beyond the hosts it lists, in one line for `on` and
/// `run` to say at start: `universal: every site is handled, DNS goes to
/// 208.67.222.222:5353, QUIC is blocked so browsers use TCP`. `None` for a
/// profile that handles listed hosts only and leaves other names' DNS
/// alone. `strategy_override` is `run --strategy`, which drops the QUIC a
/// profile would desync.
pub fn system_wide(profile: &Profile, strategy_override: bool) -> Option<String> {
    let mut parts = Vec::new();
    let every_site = profile.targets.all && (profile.tls.enabled || profile.http.enabled);
    if every_site {
        parts.push(match profile.scope.mode {
            ScopeMode::Global => "every site is handled".to_string(),
            ScopeMode::Apps => match profile.scope.apps.as_slice() {
                [app] => format!("every site is handled in {app}"),
                apps => format!("every site is handled in {} programs", apps.len()),
            },
        });
    }
    let dns = &profile.dns;
    if dns.mode == DnsMode::Redirect && !dns.only_targets {
        let mut to = dns.upstream.to_string();
        if let Some(v6) = dns.upstream_v6 {
            to.push_str(&format!(" and {v6}"));
        }
        parts.push(format!("DNS goes to {to}"));
    }
    if dns.mode == DnsMode::Doh && !dns.only_targets {
        let first = dns.doh_servers().into_iter().next().map(|s| s.host).unwrap_or_default();
        parts.push(format!("DNS goes over HTTPS to {first}"));
    }
    if parts.is_empty() {
        return None;
    }
    if every_site && profile.quic.enabled {
        match profile.quic.action {
            QuicAction::Pass => {}
            QuicAction::Desync if !strategy_override => parts.push("QUIC is desynced as well".to_string()),
            QuicAction::Block | QuicAction::Desync => parts.push("QUIC is blocked so browsers use TCP".to_string()),
        }
    }
    Some(format!("{}: {}", profile.name, parts.join(", ")))
}

/// Where doh mode sends the queries no DoH server answers.
fn fallback(dns: &fastdpi_config::DnsConfig) -> String {
    if dns.doh_fallback == fastdpi_config::DohFallback::System {
        return "the system's resolver".into();
    }
    match dns.upstream_v6 {
        Some(v6) => format!("{} and {v6}, then the system's resolver", dns.upstream),
        None => format!("{}, then the system's resolver", dns.upstream),
    }
}

/// What the redirect leaves to the system's resolver.
fn dns_exclusions(dns: &fastdpi_config::DnsConfig) -> String {
    let mut kept = vec!["local names".to_string()];
    let count = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    if !dns.exclude_suffixes.is_empty() {
        kept.push(count(dns.exclude_suffixes.len(), "suffix", "suffixes"));
    }
    if !dns.exclude_servers.is_empty() {
        kept.push(count(dns.exclude_servers.len(), "server", "servers"));
    }
    if dns.exclude_tunnels {
        kept.push("tunnel adapters".into());
    }
    match dns.private_resolvers {
        PrivateResolvers::Gateway => kept.push("private resolvers but the gateway".into()),
        PrivateResolvers::Never => kept.push("private resolvers".into()),
        PrivateResolvers::All => {}
    }
    format!("except {}", kept.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_config::{RuleQuic, StrategyChain};

    fn plain() -> Painter {
        ui::out()
    }

    fn text(rows: &[(&str, String)]) -> String {
        rows.iter().map(|(l, v)| format!("{l:<8}|{v}\n")).collect()
    }

    #[test]
    fn rules_appear_with_their_own_chains() {
        let mut profile = Profile {
            rules: vec![
                HostRule {
                    name: "discord".into(),
                    lists: vec!["discord".into()],
                    tls: Some(StrategyChain { strategy: "split(2)".into(), fallback: vec!["disorder(1)".into()] }),
                    ..HostRule::default()
                },
                HostRule {
                    ips: vec!["198.51.100.0/24".into()],
                    exclude: vec!["x.example".into()],
                    quic: Some(RuleQuic { action: Some(QuicAction::Pass), strategy: None }),
                    ..HostRule::default()
                },
                HostRule { domains: vec!["a.example".into()], ..HostRule::default() },
            ],
            ..Profile::default()
        };
        let out = text(&rows(plain(), &profile, None));
        assert!(out.contains("rules   |discord (lists discord) → tls split(2) (+1 fallbacks)\n"), "{out}");
        assert!(out.contains("        |rules[1] (1 address range · 1 excluded) → quic pass\n"), "{out}");
        assert!(out.contains("        |rules[2] (1 domain) → profile-level chains\n"), "{out}");
        assert!(
            out.contains("auto    |escalate after 2 failures · learn levels · success after 32.0 KiB from the server")
        );

        profile.auto.success_bytes = 0;
        profile.auto.learn = false;
        let out = text(&rows(plain(), &profile, None));
        assert!(out.contains("auto    |escalate after 2 failures · no learning · success at the ServerHello"), "{out}");
        profile.auto.enabled = false;
        assert!(text(&rows(plain(), &profile, None)).contains("auto    |off"));
    }

    #[test]
    fn a_strategy_override_replaces_every_chain() {
        let profile = Profile {
            rules: vec![HostRule { domains: vec!["a.example".into()], ..HostRule::default() }],
            ..Profile::default()
        };
        let out = text(&rows(plain(), &profile, Some("split(1)")));
        assert!(out.contains("tls     |split(1) (--strategy override)"), "{out}");
        assert!(out.contains("http    |split(1) (--strategy override)"), "{out}");
        assert!(out.contains("quic    |dropped (--strategy override)"), "{out}");
        assert!(out.contains("rules   |not used while --strategy is set"), "{out}");

        // What the profile does not divert, the override does not reach.
        let mut off = profile;
        off.http.enabled = false;
        off.quic.action = QuicAction::Pass;
        let out = text(&rows(plain(), &off, Some("split(1)")));
        assert!(out.contains("http    |off\n") && out.contains("quic    |pass\n"), "{out}");
    }

    #[test]
    fn built_in_profiles_say_what_they_do_system_wide() {
        // An empty data directory: the store serves the built-in profiles.
        let dir = std::env::temp_dir().join(format!("fastdpi-summary-test-{}", std::process::id()));
        let store = fastdpi_config::ProfileStore::new(fastdpi_config::Paths::with_root(&dir));
        let note = |name: &str| system_wide(&store.load(name).unwrap(), false);
        assert_eq!(
            note("universal").as_deref(),
            Some(
                "universal: every site is handled, DNS goes to 208.67.222.222:5353, QUIC is blocked so browsers use TCP"
            )
        );
        assert_eq!(
            note("aggressive").as_deref(),
            Some("aggressive: every site is handled, QUIC is blocked so browsers use TCP")
        );
        let browsers = note("browsers").unwrap();
        assert!(browsers.starts_with("browsers: every site is handled in "), "{browsers}");
        assert!(browsers.ends_with(" programs, QUIC is blocked so browsers use TCP"), "{browsers}");
        // Every name's DNS, but only listed sites: QUIC is only blocked for them.
        let turkey = note("turkey").unwrap();
        assert!(turkey.starts_with("turkey: DNS goes to ") && !turkey.contains("QUIC"), "{turkey}");
        // Listed hosts only, DNS of targeted names only: nothing to say.
        assert_eq!(note("default"), None);
    }

    #[test]
    fn the_system_wide_note_follows_the_profile() {
        let mut profile = Profile { name: "mine".into(), ..Profile::default() };
        profile.targets.all = true;
        profile.quic.action = QuicAction::Desync;
        assert_eq!(system_wide(&profile, false).unwrap(), "mine: every site is handled, QUIC is desynced as well");
        // `run --strategy` drops the QUIC the profile would desync.
        assert_eq!(
            system_wide(&profile, true).unwrap(),
            "mine: every site is handled, QUIC is blocked so browsers use TCP"
        );
        profile.quic.action = QuicAction::Pass;
        assert_eq!(system_wide(&profile, false).unwrap(), "mine: every site is handled");

        profile.scope.mode = ScopeMode::Apps;
        profile.scope.apps = vec!["firefox.exe".into()];
        assert_eq!(system_wide(&profile, false).unwrap(), "mine: every site is handled in firefox.exe");

        // No TCP desync at all: every site is not handled, whatever the targets.
        profile.tls.enabled = false;
        profile.http.enabled = false;
        assert_eq!(system_wide(&profile, false), None);

        profile.dns.mode = DnsMode::Redirect;
        profile.dns.only_targets = false;
        profile.dns.upstream_v6 = Some("[2a02:6b8::feed:ff]:1253".parse().unwrap());
        assert_eq!(
            system_wide(&profile, false).unwrap(),
            "mine: DNS goes to 77.88.8.8:1253 and [2a02:6b8::feed:ff]:1253"
        );
        profile.dns.only_targets = true;
        assert_eq!(system_wide(&profile, false), None);
        profile.dns.mode = DnsMode::Doh;
        assert_eq!(system_wide(&profile, false), None);
        profile.dns.only_targets = false;
        assert_eq!(system_wide(&profile, false).unwrap(), "mine: DNS goes over HTTPS to 1.1.1.1");
    }

    #[test]
    fn targets_and_dns() {
        let mut profile = Profile::default();
        profile.targets.ips = vec!["192.0.2.1".into()];
        profile.targets.ip_lists = vec!["cidrs".into()];
        profile.dns.mode = DnsMode::Redirect;
        profile.dns.upstream_v6 = Some("[2a02:6b8::feed:ff]:1253".parse().unwrap());
        profile.dns.only_targets = false;
        let out = text(&rows(plain(), &profile, None));
        assert!(out.contains("1 address range · ip-lists cidrs · auto-hostlist on"), "{out}");
        assert!(out.contains("dns     |redirect every query → 77.88.8.8:1253, [2a02:6b8::feed:ff]:1253"), "{out}");
        assert!(
            out.contains(
                "        |except local names, tunnel adapters, private resolvers but the gateway
"
            ),
            "{out}"
        );
        profile.dns.exclude_suffixes = vec!["corp.example".into(), "vpn".into()];
        profile.dns.exclude_servers = vec!["10.8.0.1".into()];
        profile.dns.exclude_tunnels = false;
        profile.dns.private_resolvers = PrivateResolvers::All;
        let out = text(&rows(plain(), &profile, None));
        assert!(
            out.contains(
                "        |except local names, 2 suffixes, 1 server
"
            ),
            "{out}"
        );
        profile.dns.private_resolvers = PrivateResolvers::Never;
        let out = text(&rows(plain(), &profile, None));
        assert!(out.contains("|except local names, 2 suffixes, 1 server, private resolvers\n"), "{out}");

        profile.dns.mode = DnsMode::Doh;
        let out = text(&rows(plain(), &profile, None));
        assert!(
            out.contains(
                "dns     |DNS over HTTPS for every query → https://1.1.1.1/dns-query, https://8.8.8.8/dns-query\n"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "|except local names, 2 suffixes, 1 server, private resolvers; fallback 77.88.8.8:1253 and \
                 [2a02:6b8::feed:ff]:1253, then the system's resolver\n"
            ),
            "{out}"
        );
        profile.dns.doh_fallback = fastdpi_config::DohFallback::System;
        let out = text(&rows(plain(), &profile, None));
        assert!(out.contains("private resolvers; fallback the system's resolver\n"), "{out}");
    }
}
