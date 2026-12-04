//! Terminal output: colours, status marks, tables and formatting helpers.
//!
//! Colours honour `--no-color`, `NO_COLOR` and non-terminal outputs; stdout
//! and stderr are decided separately.

use comfy_table::{Cell, Color, ContentArrangement, Table, presets};
use fastdpi_engine::{EngineEvent, EngineState, EventKind};
use owo_colors::OwoColorize;
use std::fmt::Display;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COLOR_OUT: AtomicBool = AtomicBool::new(false);
static COLOR_ERR: AtomicBool = AtomicBool::new(false);
static QUIET: AtomicBool = AtomicBool::new(false);

/// Sets up the console (UTF-8, ANSI) and decides whether to use colours.
pub fn init(no_color: bool, quiet: bool) {
    let ansi = fastdpi_sys::console::init();
    let env_off = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let allowed = !no_color && !env_off;
    COLOR_OUT.store(allowed && ansi && fastdpi_sys::console::stdout_is_terminal(), Ordering::Relaxed);
    COLOR_ERR.store(allowed && std::io::stderr().is_terminal(), Ordering::Relaxed);
    QUIET.store(quiet, Ordering::Relaxed);
}

pub fn quiet() -> bool {
    QUIET.load(Ordering::Relaxed)
}

pub fn stderr_color() -> bool {
    COLOR_ERR.load(Ordering::Relaxed)
}

/// Applies colours for one output stream (or not).
#[derive(Debug, Clone, Copy)]
pub struct Painter {
    on: bool,
}

/// Painter for stdout.
pub fn out() -> Painter {
    Painter { on: COLOR_OUT.load(Ordering::Relaxed) }
}

/// Painter for stderr.
pub fn err() -> Painter {
    Painter { on: COLOR_ERR.load(Ordering::Relaxed) }
}

macro_rules! paint_fn {
    ($($name:ident => $method:ident),* $(,)?) => {
        $(
            pub fn $name(self, text: impl Display) -> String {
                if self.on { text.$method().to_string() } else { text.to_string() }
            }
        )*
    };
}

impl Painter {
    paint_fn! {
        green => green,
        yellow => yellow,
        red => red,
        cyan => cyan,
        magenta => magenta,
        dim => dimmed,
        bold => bold,
    }

    pub fn enabled(self) -> bool {
        self.on
    }

    pub fn tone(self, tone: Tone, text: impl Display) -> String {
        match tone {
            Tone::Ok => self.green(text),
            Tone::Warn => self.yellow(text),
            Tone::Bad => self.red(text),
            Tone::Info => self.cyan(text),
            Tone::Dim => self.dim(text),
            Tone::Plain => text.to_string(),
        }
    }

    /// `✓`, `!` or `✗` in its colour.
    pub fn mark(self, tone: Tone) -> String {
        self.tone(tone, mark_symbol(tone))
    }
}

/// Semantic colour of a piece of output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Bad,
    Info,
    Dim,
    Plain,
}

pub fn mark_symbol(tone: Tone) -> &'static str {
    match tone {
        Tone::Ok => "✓",
        Tone::Warn => "!",
        Tone::Bad => "✗",
        Tone::Info | Tone::Dim | Tone::Plain => "·",
    }
}

/// `✓ message` on stdout (suppressed by `--quiet`).
pub fn success(message: impl Display) {
    if !quiet() {
        println!("{} {message}", out().mark(Tone::Ok));
    }
}

/// Informational line on stdout (suppressed by `--quiet`).
pub fn note(message: impl Display) {
    if !quiet() {
        println!("{message}");
    }
}

/// Dimmed hint line on stdout (suppressed by `--quiet`).
pub fn tip(message: impl Display) {
    if !quiet() {
        println!("{}", out().dim(message));
    }
}

/// `warning: message` on stderr (suppressed by `--quiet`).
pub fn warning(message: impl Display) {
    if !quiet() {
        eprintln!("{} {message}", err().yellow("warning:"));
    }
}

/// Prints an error and its hint on stderr (never suppressed).
pub fn error(message: &str, hint: Option<&str>) {
    let p = err();
    eprintln!("{} {message}", p.red(p.bold("error:")));
    if let Some(hint) = hint {
        eprintln!("{} {hint}", p.cyan("hint:"));
    }
}

/// Pretty JSON on stdout.
pub fn print_json<T: serde::Serialize + ?Sized>(value: &T) -> anyhow::Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{text}")?;
    Ok(())
}

/// A table in the common style, with header.
pub fn table<I, T>(header: I) -> Table
where
    I: IntoIterator<Item = T>,
    T: Into<Cell>,
{
    let mut table = Table::new();
    table.load_preset(presets::UTF8_FULL_CONDENSED).apply_modifier(comfy_table::modifiers::UTF8_ROUND_CORNERS);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    if out().enabled() {
        table.enforce_styling();
    } else {
        table.force_no_tty();
    }
    table.set_header(header.into_iter().map(Into::into).map(|c: Cell| c.add_attribute(comfy_table::Attribute::Bold)));
    table
}

/// A table cell coloured by tone.
pub fn cell(text: impl Display, tone: Tone) -> Cell {
    let cell = Cell::new(text.to_string());
    match tone {
        Tone::Ok => cell.fg(Color::Green),
        Tone::Warn => cell.fg(Color::Yellow),
        Tone::Bad => cell.fg(Color::Red),
        Tone::Info => cell.fg(Color::Cyan),
        Tone::Dim => cell.fg(Color::DarkGrey),
        Tone::Plain => cell,
    }
}

// ----------------------------------------------------------------------
// Formatting.
// ----------------------------------------------------------------------

/// `1h 02m`, `3m 07s`, `12s`, `2d 4h`.
pub fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// `12,345,678`.
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `512 B`, `1.5 KiB`, `3.2 MiB`.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// `just now`, `5m ago`, `3h ago`, `2d ago`, `-` for None.
pub fn ago(unix_secs: Option<u64>) -> String {
    ago_from(unix_secs, now_unix())
}

pub fn ago_from(unix_secs: Option<u64>, now: u64) -> String {
    let Some(t) = unix_secs else { return "-".into() };
    if t == 0 {
        return "-".into();
    }
    let delta = now.saturating_sub(t);
    match delta {
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", delta / 60),
        3600..86_400 => format!("{}h ago", delta / 3600),
        _ => format!("{}d ago", delta / 86_400),
    }
}

/// Local time of day `HH:MM:SS` for a Unix timestamp in milliseconds (UTC
/// with a `Z` suffix when the local offset is unknown).
pub fn clock(ts_ms: u64) -> String {
    let (offset, suffix) = match utc_offset_secs() {
        Some(offset) => (offset, ""),
        None => (0, "Z"),
    };
    let secs = (ts_ms / 1000) as i64 + offset;
    let day = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}{suffix}", day / 3600, day / 60 % 60, day % 60)
}

/// The local UTC offset in seconds, determined once.
///
/// The standard library has no time-zone support and this crate does not
/// use `unsafe`, so the offset is read from the system: the current bias
/// in the registry on Windows (locale-independent), `date +%z` elsewhere.
fn utc_offset_secs() -> Option<i64> {
    static OFFSET: OnceLock<Option<i64>> = OnceLock::new();
    *OFFSET.get_or_init(read_utc_offset)
}

#[cfg(windows)]
fn read_utc_offset() -> Option<i64> {
    let reg = std::env::var_os("SystemRoot")
        .map(|root| std::path::PathBuf::from(root).join("System32").join("reg.exe"))
        .unwrap_or_else(|| r"C:\Windows\System32\reg.exe".into());
    let output = std::process::Command::new(reg)
        .args(["query", r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "/v", "ActiveTimeBias"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    parse_active_time_bias(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(windows))]
fn read_utc_offset() -> Option<i64> {
    let output = std::process::Command::new("date").arg("+%z").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.trim();
    let (sign, digits) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    if digits.len() != 4 {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = digits[2..].parse().ok()?;
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Parses `ActiveTimeBias    REG_DWORD    0xffffff4c` (minutes, UTC = local
/// + bias) into an offset in seconds.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_active_time_bias(text: &str) -> Option<i64> {
    let line = text.lines().find(|l| l.contains("ActiveTimeBias"))?;
    let hex = line.split_whitespace().last()?.strip_prefix("0x")?;
    let bias = u32::from_str_radix(hex, 16).ok()? as i32;
    Some(-i64::from(bias) * 60)
}

/// Engine state as a short coloured label.
pub fn state_label(p: Painter, state: &EngineState) -> String {
    match state {
        EngineState::Running => p.green("● on"),
        EngineState::Disabled => p.yellow("○ off"),
        EngineState::Paused { reason } => p.yellow(format!("◐ paused ({reason})")),
        EngineState::Failed { error } => p.red(format!("✗ failed: {error}")),
        EngineState::Stopped => p.dim("■ stopped"),
    }
}

/// Plain name of a state (`running`, `disabled`, ...).
pub fn state_name(state: &EngineState) -> &'static str {
    match state {
        EngineState::Running => "running",
        EngineState::Disabled => "disabled",
        EngineState::Paused { .. } => "paused",
        EngineState::Failed { .. } => "failed",
        EngineState::Stopped => "stopped",
    }
}

/// kebab-case name of an event kind (as in JSON and `--kind`).
pub fn kind_name(kind: EventKind) -> String {
    serde_json::to_value(kind).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Every event kind, for `--kind` validation and help.
pub const EVENT_KINDS: &[EventKind] = &[
    EventKind::Desync,
    EventKind::Drop,
    EventKind::DnsRedirect,
    EventKind::Success,
    EventKind::Failure,
    EventKind::Escalated,
    EventKind::AutoListed,
    EventKind::Deescalated,
    EventKind::Unlisted,
    EventKind::Enabled,
    EventKind::Disabled,
    EventKind::Paused,
    EventKind::Resumed,
    EventKind::Reloaded,
    EventKind::PluginError,
    EventKind::Error,
];

fn kind_tone(kind: EventKind) -> Tone {
    match kind {
        EventKind::Success | EventKind::Enabled | EventKind::Resumed => Tone::Ok,
        EventKind::Failure | EventKind::Error | EventKind::PluginError => Tone::Bad,
        EventKind::Escalated | EventKind::AutoListed | EventKind::Paused | EventKind::Disabled => Tone::Warn,
        EventKind::Desync
        | EventKind::DnsRedirect
        | EventKind::Reloaded
        | EventKind::Deescalated
        | EventKind::Unlisted => Tone::Info,
        EventKind::Drop => Tone::Dim,
    }
}

/// One line per event: time, kind, protocol, host, app, strategy/level,
/// detail.
pub fn event_line(p: Painter, ev: &EngineEvent) -> String {
    let kind = kind_name(ev.kind);
    let mut line = format!("{} {}", p.dim(clock(ev.ts_ms)), p.tone(kind_tone(ev.kind), format!("{kind:<12}")));
    if let Some(protocol) = &ev.protocol {
        line.push_str(&format!(" {}", p.magenta(format!("{protocol:<5}"))));
    }
    if let Some(host) = &ev.host {
        line.push_str(&format!(" {}", p.bold(host)));
    }
    if let Some(app) = &ev.app {
        line.push_str(&format!(" {}", p.dim(format!("[{app}]"))));
    }
    match (&ev.strategy, ev.level) {
        (Some(strategy), Some(level)) => {
            line.push_str(&format!(" {} {}", p.cyan(strategy), p.dim(format!("(L{level})"))))
        }
        (Some(strategy), None) => line.push_str(&format!(" {}", p.cyan(strategy))),
        (None, Some(level)) => line.push_str(&format!(" {}", p.dim(format!("level {level}")))),
        (None, None) => {}
    }
    if !ev.detail.is_empty() {
        line.push_str(&format!(" {} {}", p.dim("—"), ev.detail));
    }
    line
}

/// Reads one line from stdin and returns true for `y` / `yes`.
pub fn confirm(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(duration(5), "5s");
        assert_eq!(duration(65), "1m 05s");
        assert_eq!(duration(3 * 3600 + 120), "3h 02m");
        assert_eq!(duration(2 * 86_400 + 3600 * 5), "2d 5h");
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1000), "1,000");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(ago_from(None, 1000), "-");
        assert_eq!(ago_from(Some(990), 1000), "just now");
        assert_eq!(ago_from(Some(1000 - 300), 1000), "5m ago");
        assert_eq!(ago_from(Some(100_000 - 7200), 100_000), "2h ago");
        assert_eq!(ago_from(Some(1), 1 + 3 * 86_400), "3d ago");
    }

    #[test]
    fn registry_bias() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\...\r\n    ActiveTimeBias    REG_DWORD    0xffffff4c\r\n\r\n";
        assert_eq!(parse_active_time_bias(text), Some(3 * 3600));
        assert_eq!(parse_active_time_bias("    ActiveTimeBias    REG_DWORD    0x12c"), Some(-5 * 3600));
        assert_eq!(parse_active_time_bias("nothing"), None);
    }

    #[test]
    fn event_lines_are_plain_without_colour() {
        let ev = EngineEvent {
            ts_ms: 0,
            kind: EventKind::Desync,
            protocol: Some("tls".into()),
            host: Some("discord.com".into()),
            app: Some("Discord.exe".into()),
            strategy: Some("split(1)".into()),
            level: Some(1),
            detail: "fake x2".into(),
        };
        let line = event_line(Painter { on: false }, &ev);
        assert!(line.contains("desync"));
        assert!(line.contains("tls"));
        assert!(line.contains("discord.com [Discord.exe] split(1) (L1) — fake x2"), "{line}");
        assert!(!line.contains('\x1b'));
    }

    #[test]
    fn every_kind_has_a_name() {
        for kind in EVENT_KINDS {
            assert!(!kind_name(*kind).is_empty());
        }
        assert_eq!(kind_name(EventKind::DnsRedirect), "dns-redirect");
    }
}
