//! Formatting of live engine events (`fastdpi run`, `fastdpi logs`).

use crate::timefmt;
use crate::ui::{self, Tone};
use fastdpi_engine::{EngineEvent, EventKind};
use std::collections::HashMap;

/// Every kind with its CLI name (the JSON name).
pub const KINDS: &[(EventKind, &str)] = &[
    (EventKind::Desync, "desync"),
    (EventKind::Drop, "drop"),
    (EventKind::DnsRedirect, "dns-redirect"),
    (EventKind::Success, "success"),
    (EventKind::Failure, "failure"),
    (EventKind::Escalated, "escalated"),
    (EventKind::AutoListed, "auto-listed"),
    (EventKind::Enabled, "enabled"),
    (EventKind::Disabled, "disabled"),
    (EventKind::Paused, "paused"),
    (EventKind::Resumed, "resumed"),
    (EventKind::Reloaded, "reloaded"),
    (EventKind::PluginError, "plugin-error"),
    (EventKind::Error, "error"),
];

pub fn kind_name(kind: EventKind) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("event", |(_, n)| n)
}

/// Parses `--kind` values (case-insensitive; `dns` and `autolisted` are
/// accepted aliases).
pub fn parse_kinds(values: &[String]) -> Result<Vec<EventKind>, String> {
    let mut kinds = Vec::new();
    for raw in values {
        let v = raw.trim().to_ascii_lowercase();
        if v.is_empty() {
            continue;
        }
        let v = match v.as_str() {
            "dns" | "dns_redirect" | "dnsredirect" => "dns-redirect",
            "autolisted" | "auto_listed" | "auto-list" => "auto-listed",
            "plugin" | "plugin_error" => "plugin-error",
            "fail" | "failed" => "failure",
            "ok" => "success",
            other => other,
        };
        match KINDS.iter().find(|(_, n)| *n == v) {
            Some((k, _)) => {
                if !kinds.contains(k) {
                    kinds.push(*k);
                }
            }
            None => {
                let valid: Vec<&str> = KINDS.iter().map(|(_, n)| *n).collect();
                return Err(format!(
                    "unknown event kind '{raw}' (valid: {})",
                    valid.join(", ")
                ));
            }
        }
    }
    Ok(kinds)
}

fn tone(kind: EventKind) -> Tone {
    match kind {
        EventKind::Desync => Tone::Info,
        EventKind::Drop | EventKind::DnsRedirect => Tone::Accent,
        EventKind::Success | EventKind::Enabled | EventKind::Resumed => Tone::Ok,
        EventKind::Failure | EventKind::PluginError | EventKind::Error => Tone::Bad,
        EventKind::Escalated | EventKind::AutoListed | EventKind::Paused => Tone::Warn,
        EventKind::Disabled => Tone::Dim,
        EventKind::Reloaded => Tone::Info,
    }
}

/// True for events about a single connection (vs. engine lifecycle).
fn is_traffic(kind: EventKind) -> bool {
    matches!(
        kind,
        EventKind::Desync
            | EventKind::Drop
            | EventKind::DnsRedirect
            | EventKind::Success
            | EventKind::Failure
            | EventKind::Escalated
            | EventKind::AutoListed
    )
}

const HOST_WIDTH: usize = 32;
const APP_WIDTH: usize = 18;

/// One aligned line:
/// `14:03:21.123  desync        tls   discord.com   Discord.exe   fake(ttl=auto) disorder(2)  L0`.
pub fn format_event(ev: &EngineEvent, color: bool, unicode: bool) -> String {
    let ellipsis = if unicode { "…" } else { "..." };
    let time = ui::paint_with(color, timefmt::clock_ms(ev.ts_ms), Tone::Dim);
    let kind = ui::paint_with(color, ui::pad(kind_name(ev.kind), 12), tone(ev.kind));
    let mut line = format!("{time}  {kind}");
    if is_traffic(ev.kind) || ev.host.is_some() {
        let proto = ev.protocol.as_deref().unwrap_or("-");
        let host = ui::truncate_with(ev.host.as_deref().unwrap_or("-"), HOST_WIDTH, ellipsis);
        let app = ui::truncate_with(ev.app.as_deref().unwrap_or("-"), APP_WIDTH, ellipsis);
        line.push_str(&format!(
            "  {}  {}  {}",
            ui::pad(proto, 7),
            ui::paint_with(color, ui::pad(&host, HOST_WIDTH), Tone::Bold),
            ui::paint_with(color, ui::pad(&app, APP_WIDTH), Tone::Dim),
        ));
        if let Some(strategy) = &ev.strategy {
            line.push_str("  ");
            line.push_str(strategy);
        }
        if let Some(level) = ev.level {
            line.push_str(&format!(
                "  {}",
                ui::paint_with(color, format!("L{level}"), Tone::Dim)
            ));
        }
        if !ev.detail.is_empty() {
            line.push_str(&format!(
                "  {}",
                ui::paint_with(color, &ev.detail, Tone::Dim)
            ));
        }
    } else {
        if !ev.detail.is_empty() {
            line.push_str("  ");
            line.push_str(&ev.detail);
        }
        if let Some(strategy) = &ev.strategy {
            line.push_str(&format!("  {}", ui::paint_with(color, strategy, Tone::Dim)));
        }
    }
    line.trim_end().to_owned()
}

/// Which events to show.
pub struct EventFilter {
    kinds: Vec<EventKind>,
    compact: bool,
    /// (kind, host, strategy) → last time shown, for compact mode.
    recent: HashMap<(EventKind, String, String), u64>,
}

/// Repeats of the same action on the same host within this window are
/// folded in compact mode.
const COMPACT_WINDOW_MS: u64 = 30_000;
const RECENT_CAP: usize = 4096;

impl EventFilter {
    pub fn new(kinds: Vec<EventKind>, compact: bool) -> Self {
        Self {
            kinds,
            compact,
            recent: HashMap::new(),
        }
    }

    /// True when `ev` should be printed.
    pub fn accept(&mut self, ev: &EngineEvent) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&ev.kind) {
            return false;
        }
        if !self.compact {
            return true;
        }
        match ev.kind {
            // Low-signal: observations of traffic that is fine.
            EventKind::Success | EventKind::DnsRedirect => false,
            EventKind::Desync | EventKind::Drop => {
                let key = (
                    ev.kind,
                    ev.host.clone().unwrap_or_default(),
                    ev.strategy.clone().unwrap_or_default(),
                );
                if let Some(&last) = self.recent.get(&key)
                    && ev.ts_ms.saturating_sub(last) < COMPACT_WINDOW_MS
                {
                    return false;
                }
                if self.recent.len() >= RECENT_CAP {
                    self.recent.clear();
                }
                self.recent.insert(key, ev.ts_ms);
                true
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: EventKind, host: Option<&str>, ts_ms: u64) -> EngineEvent {
        EngineEvent {
            ts_ms,
            kind,
            protocol: host.map(|_| "tls".to_owned()),
            host: host.map(str::to_owned),
            app: Some("Discord.exe".into()),
            strategy: Some("fake(ttl=auto) disorder(2)".into()),
            level: Some(1),
            detail: String::new(),
        }
    }

    #[test]
    fn kind_names_match_json() {
        for (kind, name) in KINDS {
            let json = serde_json::to_value(kind).unwrap();
            assert_eq!(json, *name, "{kind:?}");
            assert_eq!(kind_name(*kind), *name);
        }
    }

    #[test]
    fn kinds_parse_with_aliases() {
        let kinds = parse_kinds(&["Desync".into(), " dns ".into(), "desync".into()]).unwrap();
        assert_eq!(kinds, [EventKind::Desync, EventKind::DnsRedirect]);
        assert_eq!(parse_kinds(&[]).unwrap(), []);
        let err = parse_kinds(&["bogus".into()]).unwrap_err();
        assert!(err.contains("bogus") && err.contains("desync"), "{err}");
    }

    #[test]
    fn traffic_line_is_aligned_and_plain_without_color() {
        let line = format_event(&ev(EventKind::Desync, Some("discord.com"), 0), false, true);
        assert!(!line.contains('\x1b'));
        let cols: Vec<&str> = line.split("  ").filter(|s| !s.trim().is_empty()).collect();
        assert_eq!(cols[1].trim(), "desync");
        assert_eq!(cols[2].trim(), "tls");
        assert_eq!(cols[3].trim(), "discord.com");
        assert!(line.contains("Discord.exe"));
        assert!(line.contains("fake(ttl=auto) disorder(2)"));
        assert!(line.ends_with("L1"));
        // Same columns for another host.
        let other = format_event(&ev(EventKind::Failure, Some("youtube.com"), 0), false, true);
        assert_eq!(line.find("Discord.exe"), other.find("Discord.exe"));
    }

    #[test]
    fn long_hosts_are_truncated() {
        let host = "a-very-long-subdomain.of.some.content-delivery-network.example.com";
        let line = format_event(&ev(EventKind::Desync, Some(host), 0), false, false);
        assert!(!line.contains(host));
        assert!(line.contains("..."));
    }

    #[test]
    fn lifecycle_line_shows_detail() {
        let mut e = ev(EventKind::Paused, None, 0);
        e.app = None;
        e.strategy = None;
        e.level = None;
        e.detail = "EasyAntiCheat.exe is running".into();
        let line = format_event(&e, false, true);
        assert!(line.contains("paused"));
        assert!(line.ends_with("EasyAntiCheat.exe is running"));
        let colored = format_event(&e, true, true);
        assert!(colored.contains('\x1b'));
    }

    #[test]
    fn filter_by_kind_and_compact() {
        let mut all = EventFilter::new(vec![], false);
        assert!(all.accept(&ev(EventKind::Success, Some("a.com"), 0)));

        let mut only = EventFilter::new(vec![EventKind::Failure], false);
        assert!(!only.accept(&ev(EventKind::Desync, Some("a.com"), 0)));
        assert!(only.accept(&ev(EventKind::Failure, Some("a.com"), 0)));

        let mut compact = EventFilter::new(vec![], true);
        assert!(!compact.accept(&ev(EventKind::Success, Some("a.com"), 0)));
        assert!(compact.accept(&ev(EventKind::Desync, Some("a.com"), 1_000)));
        assert!(!compact.accept(&ev(EventKind::Desync, Some("a.com"), 5_000)));
        assert!(compact.accept(&ev(EventKind::Desync, Some("b.com"), 5_000)));
        assert!(compact.accept(&ev(EventKind::Desync, Some("a.com"), 40_000)));
        assert!(compact.accept(&ev(EventKind::Escalated, Some("a.com"), 40_001)));
    }
}
