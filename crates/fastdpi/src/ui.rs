//! Terminal output: colors, status glyphs, tables and number formatting.
//!
//! Colors are used only when the stream is an ANSI-capable terminal and
//! neither `--no-color` nor `NO_COLOR` asked otherwise (`CLICOLOR_FORCE`
//! forces them on). Unicode glyphs are used when stdout is a terminal (the
//! console is switched to UTF-8 by [`fastdpi_sys::console::init`]); output
//! redirected to a file or a pipe gets plain ASCII.

use comfy_table::{Attribute, Cell, Color, ContentArrangement, Table};
use owo_colors::{OwoColorize, Style};
use std::fmt::{Display, Write as _};
use std::io::IsTerminal;
use std::sync::OnceLock;

/// Output settings, decided once at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ui {
    /// Colors on stdout.
    pub color_out: bool,
    /// Colors on stderr.
    pub color_err: bool,
    /// Unicode glyphs (✓ ✗ ● …) instead of ASCII.
    pub unicode: bool,
    /// The console interprets ANSI escape sequences.
    pub ansi: bool,
    pub stdout_tty: bool,
    pub stderr_tty: bool,
    /// `-q`: only errors and requested data.
    pub quiet: bool,
}

impl Ui {
    /// No colors, ASCII, not a terminal (tests, early errors).
    pub const PLAIN: Ui = Ui {
        color_out: false,
        color_err: false,
        unicode: false,
        ansi: false,
        stdout_tty: false,
        stderr_tty: false,
        quiet: false,
    };

    /// Decides the settings from the environment. `NO_COLOR` with any
    /// non-empty value disables colors (<https://no-color.org>).
    pub fn detect(no_color_flag: bool, quiet: bool) -> Ui {
        let ansi = fastdpi_sys::console::init();
        let stdout_tty = std::io::stdout().is_terminal();
        let stderr_tty = std::io::stderr().is_terminal();
        let env_set = |key: &str| std::env::var_os(key).is_some_and(|v| !v.is_empty() && v != "0");
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        let no_color = no_color_flag || env_set("NO_COLOR") || dumb;
        let force = env_set("CLICOLOR_FORCE");
        Ui {
            color_out: !no_color && (force || (ansi && stdout_tty)),
            color_err: !no_color && (force || (ansi && stderr_tty)),
            unicode: stdout_tty,
            ansi,
            stdout_tty,
            stderr_tty,
            quiet,
        }
    }
}

static UI: OnceLock<Ui> = OnceLock::new();

/// Installs the process-wide settings (first call wins).
pub fn install(ui: Ui) {
    let _ = UI.set(ui);
}

/// The process-wide settings ([`Ui::PLAIN`] before [`install`]).
pub fn get() -> Ui {
    UI.get().copied().unwrap_or(Ui::PLAIN)
}

/// Semantic color of a piece of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Ok,
    Bad,
    Warn,
    Info,
    Accent,
    Dim,
    Bold,
    /// Commands and code in hints.
    Code,
}

impl Tone {
    fn style(self) -> Style {
        let s = Style::new();
        match self {
            Tone::Plain => s,
            Tone::Ok => s.green(),
            Tone::Bad => s.red(),
            Tone::Warn => s.yellow(),
            Tone::Info => s.cyan(),
            Tone::Accent => s.magenta(),
            Tone::Dim => s.dimmed(),
            Tone::Bold => s.bold(),
            Tone::Code => s.cyan(),
        }
    }

    fn table_color(self) -> Option<Color> {
        match self {
            Tone::Ok => Some(Color::Green),
            Tone::Bad => Some(Color::Red),
            Tone::Warn => Some(Color::Yellow),
            Tone::Info | Tone::Code => Some(Color::Cyan),
            Tone::Accent => Some(Color::Magenta),
            Tone::Dim => Some(Color::DarkGrey),
            Tone::Plain | Tone::Bold => None,
        }
    }
}

/// Paints `text` for stdout.
pub fn paint(text: impl Display, tone: Tone) -> String {
    paint_with(get().color_out, text, tone)
}

/// Paints `text` for stderr.
pub fn paint_err(text: impl Display, tone: Tone) -> String {
    paint_with(get().color_err, text, tone)
}

/// Paints `text` when `color` is set.
pub fn paint_with(color: bool, text: impl Display, tone: Tone) -> String {
    if color && tone != Tone::Plain {
        text.style(tone.style()).to_string()
    } else {
        text.to_string()
    }
}

pub fn ok(text: impl Display) -> String {
    paint(text, Tone::Ok)
}
pub fn bad(text: impl Display) -> String {
    paint(text, Tone::Bad)
}
pub fn warn(text: impl Display) -> String {
    paint(text, Tone::Warn)
}
pub fn dim(text: impl Display) -> String {
    paint(text, Tone::Dim)
}
pub fn bold(text: impl Display) -> String {
    paint(text, Tone::Bold)
}
pub fn code(text: impl Display) -> String {
    paint(text, Tone::Code)
}

/// Status glyphs with an ASCII fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Ok,
    Fail,
    On,
    Off,
    Paused,
    Warn,
    Arrow,
    Bullet,
    Sep,
    Ellipsis,
    Stop,
}

impl Glyph {
    pub fn text(self, unicode: bool) -> &'static str {
        match (self, unicode) {
            (Glyph::Ok, true) => "✓",
            (Glyph::Ok, false) => "+",
            (Glyph::Fail, true) => "✗",
            (Glyph::Fail, false) => "x",
            (Glyph::On, true) => "●",
            (Glyph::On, false) => "*",
            (Glyph::Off, true) => "○",
            (Glyph::Off, false) => "o",
            (Glyph::Paused, true) => "⏸",
            (Glyph::Paused, false) => "=",
            (Glyph::Warn, true) => "⚠",
            (Glyph::Warn, false) => "!",
            (Glyph::Arrow, true) => "→",
            (Glyph::Arrow, false) => "->",
            (Glyph::Bullet, true) => "•",
            (Glyph::Bullet, false) => "-",
            (Glyph::Sep, true) => "·",
            (Glyph::Sep, false) => "|",
            (Glyph::Ellipsis, true) => "…",
            (Glyph::Ellipsis, false) => "...",
            (Glyph::Stop, true) => "■",
            (Glyph::Stop, false) => "#",
        }
    }

    /// The natural color of the glyph.
    pub fn tone(self) -> Tone {
        match self {
            Glyph::Ok | Glyph::On => Tone::Ok,
            Glyph::Fail => Tone::Bad,
            Glyph::Paused | Glyph::Warn => Tone::Warn,
            Glyph::Off | Glyph::Sep | Glyph::Stop => Tone::Dim,
            Glyph::Arrow | Glyph::Bullet | Glyph::Ellipsis => Tone::Plain,
        }
    }
}

/// Glyph text for stdout (unicode or ASCII, uncolored).
pub fn g(glyph: Glyph) -> &'static str {
    glyph.text(get().unicode)
}

/// Glyph in its natural color, for stdout.
pub fn mark(glyph: Glyph) -> String {
    paint(g(glyph), glyph.tone())
}

/// ` · ` separator, dimmed.
pub fn sep() -> String {
    format!(" {} ", paint(g(Glyph::Sep), Tone::Dim))
}

/// `…` or `...`.
pub fn ellipsis() -> &'static str {
    g(Glyph::Ellipsis)
}

/// Prints an informational line to stdout unless `-q` was given.
pub fn say(line: impl Display) {
    if !get().quiet {
        println!("{line}");
    }
}

/// Prints a `warning:` line to stderr (hidden by `-q`).
pub fn warning(line: impl Display) {
    if !get().quiet {
        eprintln!("{} {line}", paint_err("warning:", Tone::Warn));
    }
}

/// A secondary line for stdout: dimmed, with `` `code` `` spans highlighted
/// (unchanged without colors).
pub fn note(text: &str) -> String {
    let color = get().color_out;
    if !color {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 32);
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        out.push_str(&paint_with(true, &rest[..start], Tone::Dim));
        out.push_str(&paint_with(true, &after[..end], Tone::Code));
        rest = &after[end + 1..];
    }
    out.push_str(&paint_with(true, rest, Tone::Dim));
    out
}

/// Prints a `hint:` line to stderr.
pub fn hint(line: impl Display) {
    eprintln!(
        "{} {}",
        paint_err("hint:", Tone::Info),
        render_code_err(&line.to_string())
    );
}

/// Highlights `` `code` `` spans for stdout: colored without the backticks
/// when colors are on, unchanged otherwise.
pub fn render_code(text: &str) -> String {
    render_code_with(get().color_out, text)
}

/// [`render_code`] for stderr.
pub fn render_code_err(text: &str) -> String {
    render_code_with(get().color_err, text)
}

fn render_code_with(color: bool, text: &str) -> String {
    if !color || !text.contains('`') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        out.push_str(&rest[..start]);
        out.push_str(&paint_with(true, &after[..end], Tone::Code));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/// A borderless table with an upper-case header, two spaces between columns.
pub struct TableBuilder {
    table: Table,
    columns: usize,
    color: bool,
}

impl TableBuilder {
    pub fn new(headers: &[&str]) -> Self {
        let ui = get();
        let mut table = Table::new();
        table.load_preset(comfy_table::presets::NOTHING);
        table.set_content_arrangement(ContentArrangement::Dynamic);
        if !ui.stdout_tty {
            // Width detection only makes sense on a terminal.
            table.force_no_tty();
        } else if let Some(width) = table.width() {
            table.set_width(width.saturating_sub(2).max(40));
        }
        let header: Vec<Cell> = headers
            .iter()
            .map(|h| {
                let cell = Cell::new(h.to_uppercase());
                if ui.color_out {
                    cell.add_attribute(Attribute::Bold).fg(Color::DarkGrey)
                } else {
                    cell
                }
            })
            .collect();
        table.set_header(header);
        let columns = headers.len();
        for i in 0..columns {
            if let Some(col) = table.column_mut(i) {
                let right = if i + 1 == columns { 0 } else { 2 };
                col.set_padding((0, right));
            }
        }
        Self {
            table,
            columns,
            color: ui.color_out,
        }
    }

    /// A cell in the given tone.
    pub fn cell(&self, text: impl Into<String>, tone: Tone) -> Cell {
        let cell = Cell::new(text.into());
        if !self.color {
            return cell;
        }
        let cell = match tone.table_color() {
            Some(c) => cell.fg(c),
            None => cell,
        };
        if tone == Tone::Bold {
            cell.add_attribute(Attribute::Bold)
        } else {
            cell
        }
    }

    pub fn row(&mut self, cells: Vec<Cell>) {
        debug_assert!(cells.len() <= self.columns);
        self.table.add_row(cells);
    }

    /// Plain-text row.
    #[cfg(test)]
    pub fn text_row<I, S>(&mut self, cells: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let cells: Vec<Cell> = cells.into_iter().map(|c| Cell::new(c.into())).collect();
        self.row(cells);
    }

    /// Renders with every line indented by `indent` spaces and trailing
    /// padding removed.
    pub fn render(&self, indent: usize) -> String {
        let pad = " ".repeat(indent);
        let mut out = String::new();
        for line in self.table.to_string().lines() {
            let line = line.trim_end();
            let _ = writeln!(out, "{pad}{line}");
        }
        out
    }

    pub fn print(&self) {
        print!("{}", self.render(0));
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// `1234567` → `1,234,567`.
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Compact duration: `45s`, `3m 12s`, `2h 13m`, `4d 2h`.
pub fn duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) if s == 0 => format!("{m}m"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) if m == 0 => format!("{h}h"),
        (0, _, _) => format!("{h}h {m}m"),
        _ if h == 0 => format!("{d}d"),
        _ => format!("{d}d {h}h"),
    }
}

/// `"3m ago"`, `"just now"`, `"2d ago"`; future times read `"in 5m"`.
pub fn ago(then_secs: u64, now_secs: u64) -> String {
    if then_secs > now_secs {
        let delta = then_secs - now_secs;
        return if delta < 5 {
            "just now".into()
        } else {
            format!("in {}", coarse(delta))
        };
    }
    let delta = now_secs - then_secs;
    if delta < 5 {
        "just now".into()
    } else {
        format!("{} ago", coarse(delta))
    }
}

/// Largest unit only: `45s`, `3m`, `2h`, `4d`, `7w`.
fn coarse(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        86_400..1_209_600 => format!("{}d", secs / 86_400),
        _ => format!("{}w", secs / 604_800),
    }
}

/// Byte size: `512 B`, `405 KB`, `5.2 MB`.
pub fn bytes(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    match n {
        0..KB => format!("{n} B"),
        KB..MB => format!("{} KB", n.div_ceil(KB)),
        MB..GB => format!("{:.1} MB", n as f64 / MB as f64),
        _ => format!("{:.1} GB", n as f64 / GB as f64),
    }
}

/// Truncates to at most `max` characters, ending with an ellipsis.
pub fn truncate(text: &str, max: usize) -> String {
    truncate_with(text, max, ellipsis())
}

pub fn truncate_with(text: &str, max: usize, ellipsis: &str) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let keep = max.saturating_sub(ellipsis.chars().count());
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(ellipsis);
    out
}

/// Pads `text` with spaces to `width` characters (no truncation).
pub fn pad(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        text.to_owned()
    } else {
        format!("{text}{}", " ".repeat(width - len))
    }
}

/// `1 domain` / `3 domains`.
pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Joins with `, ` and `and` for the last item.
pub fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// A two-column `label  value` line with the label padded to `width`.
pub fn kv(label: &str, value: impl Display, width: usize) -> String {
    format!("  {}  {value}", dim(pad(label, width)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_get_thousands_separators() {
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(1000), "1,000");
        assert_eq!(count(1_234_567), "1,234,567");
        assert_eq!(count(u64::MAX), "18,446,744,073,709,551,615");
    }

    #[test]
    fn durations_are_compact() {
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(45), "45s");
        assert_eq!(duration(60), "1m");
        assert_eq!(duration(192), "3m 12s");
        assert_eq!(duration(3600), "1h");
        assert_eq!(duration(7980), "2h 13m");
        assert_eq!(duration(86_400), "1d");
        assert_eq!(duration(4 * 86_400 + 7200 + 59), "4d 2h");
    }

    #[test]
    fn relative_times() {
        assert_eq!(ago(100, 100), "just now");
        assert_eq!(ago(100, 103), "just now");
        assert_eq!(ago(100, 145), "45s ago");
        assert_eq!(ago(0, 180), "3m ago");
        assert_eq!(ago(0, 7200), "2h ago");
        assert_eq!(ago(0, 3 * 86_400), "3d ago");
        assert_eq!(ago(0, 30 * 86_400), "4w ago");
        assert_eq!(ago(400, 100), "in 5m");
        assert_eq!(ago(102, 100), "just now");
    }

    #[test]
    fn byte_sizes() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1024), "1 KB");
        assert_eq!(bytes(405_137), "396 KB");
        assert_eq!(bytes(5 * 1024 * 1024 + 300_000), "5.3 MB");
    }

    #[test]
    fn truncation_is_char_aware() {
        assert_eq!(truncate_with("discord.com", 20, "…"), "discord.com");
        assert_eq!(truncate_with("gateway.discord.gg", 10, "…"), "gateway.d…");
        assert_eq!(truncate_with("gateway.discord.gg", 10, "..."), "gateway...");
        assert_eq!(truncate_with("çğüşöıçğüş", 5, "…"), "çğüş…");
        assert_eq!(truncate_with("abc", 0, "…"), "…");
    }

    #[test]
    fn padding_and_joining() {
        assert_eq!(pad("ab", 4), "ab  ");
        assert_eq!(pad("abcdef", 4), "abcdef");
        assert_eq!(plural(1, "domain", "domains"), "1 domain");
        assert_eq!(plural(3, "domain", "domains"), "3 domains");
        let items: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        assert_eq!(join_and(&items), "a, b and c");
        assert_eq!(join_and(&items[..1]), "a");
        assert_eq!(join_and(&[]), "");
    }

    #[test]
    fn glyphs_have_ascii_fallbacks() {
        let all = [
            Glyph::Ok,
            Glyph::Fail,
            Glyph::On,
            Glyph::Off,
            Glyph::Paused,
            Glyph::Warn,
            Glyph::Arrow,
            Glyph::Bullet,
            Glyph::Sep,
            Glyph::Ellipsis,
            Glyph::Stop,
        ];
        for glyph in all {
            assert!(glyph.text(false).is_ascii(), "{glyph:?}");
            assert!(!glyph.text(true).is_empty());
        }
        assert_eq!(Glyph::Ok.text(true), "✓");
        assert_eq!(Glyph::Fail.text(false), "x");
    }

    #[test]
    fn painting_respects_the_color_switch() {
        assert_eq!(paint_with(false, "x", Tone::Bad), "x");
        let red = paint_with(true, "x", Tone::Bad);
        assert!(red.contains("\x1b[") && red.contains('x'));
        assert_eq!(paint_with(true, "x", Tone::Plain), "x");
    }

    #[test]
    fn inline_code_spans() {
        let text = "run `fastdpi on` or `fastdpi run`";
        assert_eq!(render_code_with(false, text), text);
        let colored = render_code_with(true, text);
        assert!(!colored.contains('`'));
        assert!(colored.contains("fastdpi on"));
        // An unbalanced backtick is kept verbatim.
        assert_eq!(render_code_with(true, "a `b"), "a `b");
    }

    #[test]
    fn tables_render_without_trailing_spaces() {
        let mut t = TableBuilder::new(&["name", "value"]);
        t.text_row(["alpha", "1"]);
        t.text_row(["b", "22"]);
        let out = t.render(2);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("  NAME"));
        assert!(lines.iter().all(|l| !l.ends_with(' ')));
        assert!(lines[1].contains("alpha") && lines[1].contains('1'));
        // Columns line up.
        let col = lines[0].find("VALUE").unwrap();
        assert_eq!(lines[1].find('1'), Some(col));
        assert_eq!(lines[2].find("22"), Some(col));
    }
}
