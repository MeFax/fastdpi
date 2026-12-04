//! `tracing` setup.
//!
//! * CLI commands: warnings and errors to stderr as `warning: …` lines
//!   (`-v` adds debug, `-vv` trace; `-q` only errors).
//! * Daemon / `run` / service: `<root>/logs/fastdpi.log` at the configured
//!   `log-level` (rotated to `fastdpi.log.1` at startup when larger than
//!   5 MB), plus stderr in `run` mode.

use crate::ui::{self, Tone};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _};

/// Log file name inside `<root>/logs`.
pub const LOG_FILE: &str = "fastdpi.log";
/// Size above which the log is rotated at startup.
pub const ROTATE_BYTES: u64 = 5 * 1024 * 1024;

/// Stderr filter for `-v`/`-q`.
pub fn cli_filter(verbose: u8, quiet: bool) -> &'static str {
    match (quiet, verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "debug",
        (false, _) => "trace",
    }
}

/// Filter for the log file: `-v` flags win over the configured level.
pub fn file_filter(configured: &str, verbose: u8) -> String {
    match verbose {
        0 => configured.trim().to_owned(),
        1 => "debug".to_owned(),
        _ => "trace".to_owned(),
    }
}

fn env_filter(spec: &str) -> EnvFilter {
    EnvFilter::try_new(spec).unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Logging for ordinary CLI commands. `plugin_logs` also shows what Lua
/// plugins log (for `fastdpi plugin test`).
pub fn init_cli(verbose: u8, quiet: bool, plugin_logs: bool) {
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(io::stderr)
        .with_ansi(ui::get().color_err)
        .event_format(CliFormat {
            color: ui::get().color_err,
            verbose,
        });
    let mut spec = cli_filter(verbose, quiet).to_owned();
    if plugin_logs && !quiet && verbose == 0 {
        spec.push_str(",fastdpi::plugin=info");
    }
    let _ = tracing_subscriber::registry()
        .with(layer.with_filter(env_filter(&spec)))
        .try_init();
}

/// Where long-running modes log.
pub struct RuntimeLogging {
    /// The log file, when one could be opened.
    pub file: Option<PathBuf>,
}

/// Logging for the daemon, the service and `run` (`stderr` = also log to
/// stderr at the CLI verbosity).
pub fn init_runtime(
    logs_dir: &Path,
    to_file: bool,
    level: &str,
    verbose: u8,
    quiet: bool,
    stderr: bool,
) -> RuntimeLogging {
    let mut problem: Option<String> = None;
    let file = if to_file {
        match open_log(logs_dir) {
            Ok(f) => Some(f),
            Err(e) => {
                problem = Some(format!(
                    "cannot open the log file in {}: {e}",
                    logs_dir.display()
                ));
                None
            }
        }
    } else {
        None
    };
    let file_path = file.as_ref().map(|_| logs_dir.join(LOG_FILE));

    let file_layer = file.map(|f| {
        tracing_subscriber::fmt::layer()
            .with_writer(Mutex::new(f))
            .with_ansi(false)
            .with_target(true)
            .with_thread_names(false)
            .with_filter(env_filter(&file_filter(level, verbose)))
    });
    let stderr_layer = stderr.then(|| {
        tracing_subscriber::fmt::layer()
            .with_writer(io::stderr)
            .with_ansi(ui::get().color_err)
            .event_format(CliFormat {
                color: ui::get().color_err,
                verbose,
            })
            .with_filter(env_filter(cli_filter(verbose, quiet)))
    });
    let _ = tracing_subscriber::registry()
        .with(file_layer)
        .with(stderr_layer)
        .try_init();
    if let Some(problem) = problem {
        tracing::warn!("{problem}");
    }
    RuntimeLogging { file: file_path }
}

/// Opens `<dir>/fastdpi.log` for appending, rotating it first when large.
fn open_log(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(LOG_FILE);
    rotate_if_large(&path, ROTATE_BYTES)?;
    OpenOptions::new().create(true).append(true).open(&path)
}

/// Renames `path` to `path.1` (replacing it) when larger than `limit`.
pub fn rotate_if_large(path: &Path, limit: u64) -> io::Result<bool> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > limit => {
            let mut rotated = path.as_os_str().to_owned();
            rotated.push(".1");
            let rotated = PathBuf::from(rotated);
            let _ = std::fs::remove_file(&rotated);
            std::fs::rename(path, &rotated)?;
            Ok(true)
        }
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// `warning: message key=value` style for stderr.
struct CliFormat {
    color: bool,
    verbose: u8,
}

impl<S, N> FormatEvent<S, N> for CliFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        let (label, tone) = match *meta.level() {
            Level::ERROR => ("error:", Tone::Bad),
            Level::WARN => ("warning:", Tone::Warn),
            Level::INFO => ("info:", Tone::Info),
            Level::DEBUG => ("debug:", Tone::Dim),
            Level::TRACE => ("trace:", Tone::Dim),
        };
        write!(writer, "{} ", ui::paint_with(self.color, label, tone))?;
        if self.verbose >= 2 {
            write!(
                writer,
                "{} ",
                ui::paint_with(self.color, meta.target(), Tone::Dim)
            )?;
        }
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbosity_levels() {
        assert_eq!(cli_filter(0, false), "warn");
        assert_eq!(cli_filter(1, false), "debug");
        assert_eq!(cli_filter(2, false), "trace");
        assert_eq!(cli_filter(9, false), "trace");
        assert_eq!(cli_filter(3, true), "error");
        assert_eq!(file_filter(" info ", 0), "info");
        assert_eq!(
            file_filter("fastdpi_engine=debug", 0),
            "fastdpi_engine=debug"
        );
        assert_eq!(file_filter("info", 1), "debug");
        assert_eq!(file_filter("info", 2), "trace");
    }

    #[test]
    fn bad_filter_falls_back() {
        // Must not panic on garbage from config.toml.
        let _ = env_filter("=[[[");
    }

    #[test]
    fn rotation() {
        let dir = std::env::temp_dir().join(format!("fastdpi-log-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join(LOG_FILE);
        assert!(!rotate_if_large(&log, 10).unwrap(), "missing file");
        std::fs::write(&log, b"small").unwrap();
        assert!(!rotate_if_large(&log, 10).unwrap());
        std::fs::write(&log, b"this is more than ten bytes").unwrap();
        std::fs::write(dir.join("fastdpi.log.1"), b"old").unwrap();
        assert!(rotate_if_large(&log, 10).unwrap());
        assert!(!log.exists());
        assert_eq!(
            std::fs::read(dir.join("fastdpi.log.1")).unwrap(),
            b"this is more than ten bytes"
        );
        let f = open_log(&dir).unwrap();
        drop(f);
        assert!(log.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
