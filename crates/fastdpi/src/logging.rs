//! tracing setup: a terse console layer on stderr and, for the engine
//! processes, a size-rotated log file under `<root>/logs`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer, Registry, fmt};

/// Rotate once the file is larger than this.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// Rotated files kept (`fastdpi.log.1` .. `fastdpi.log.3`).
const KEEP_LOGS: usize = 3;
pub const LOG_FILE: &str = "fastdpi.log";

pub struct LogOptions<'a> {
    pub verbose: u8,
    pub quiet: bool,
    /// Extra console directives (e.g. plugin logs for `plugin test`).
    pub console_extra: Option<&'a str>,
    /// `(logs dir, level filter)` to also log to a file.
    pub file: Option<(PathBuf, String)>,
}

/// Console filter for the verbosity flags.
pub fn console_directive(verbose: u8, quiet: bool) -> String {
    match (quiet, verbose) {
        (true, _) => "error".into(),
        (false, 0) => "warn".into(),
        (false, 1) => "warn,fastdpi=debug".into(),
        (false, 2) => "warn,fastdpi=trace".into(),
        (false, _) => "trace".into(),
    }
}

/// Installs the global subscriber. Returns the log file path when file
/// logging is active. Never fails hard: logging problems are reported once
/// and the program goes on.
pub fn init(opts: LogOptions<'_>) -> Option<PathBuf> {
    let mut directive = console_directive(opts.verbose, opts.quiet);
    if let Some(extra) = opts.console_extra
        && !opts.quiet
    {
        directive.push(',');
        directive.push_str(extra);
    }
    let console = fmt::layer()
        .with_writer(io::stderr)
        .with_ansi(crate::ui::stderr_color())
        .with_target(opts.verbose > 0)
        .without_time()
        .with_filter(EnvFilter::new(directive))
        .boxed();
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = vec![console];

    let mut file_path = None;
    if let Some((dir, level)) = opts.file {
        let level = match opts.verbose {
            0 => level,
            1 => "debug".into(),
            _ => "trace".into(),
        };
        match RotatingFile::open(&dir, LOG_FILE, MAX_LOG_BYTES, KEEP_LOGS) {
            Ok(file) => {
                file_path = Some(dir.join(LOG_FILE));
                let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));
                layers.push(fmt::layer().with_writer(file).with_ansi(false).with_filter(filter).boxed());
            }
            Err(e) => eprintln!("warning: cannot open the log file in {}: {e}", dir.display()),
        }
    }
    let _ = tracing_subscriber::registry().with(layers).try_init();
    file_path
}

/// Append-only log file that rotates by size. Cheap to clone; every clone
/// writes through the same handle.
#[derive(Clone)]
pub struct RotatingFile {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    path: PathBuf,
    file: File,
    written: u64,
    max: u64,
    keep: usize,
}

impl RotatingFile {
    pub fn open(dir: &Path, name: &str, max: u64, keep: usize) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(name);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut inner = Inner { path, file, written, max, keep };
        if inner.written >= inner.max {
            inner.rotate()?;
        }
        Ok(Self { inner: Arc::new(Mutex::new(inner)) })
    }
}

impl Inner {
    fn rotate(&mut self) -> io::Result<()> {
        let numbered = |n: usize| {
            let mut name = self.path.file_name().unwrap_or_default().to_os_string();
            name.push(format!(".{n}"));
            self.path.with_file_name(name)
        };
        let _ = std::fs::remove_file(numbered(self.keep));
        for n in (1..self.keep).rev() {
            let _ = std::fs::rename(numbered(n), numbered(n + 1));
        }
        // Windows cannot rename an open file; reopen with truncation instead
        // when the rename fails.
        let renamed = std::fs::rename(&self.path, numbered(1)).is_ok();
        self.file = if renamed {
            OpenOptions::new().create(true).append(true).open(&self.path)?
        } else {
            OpenOptions::new().create(true).write(true).truncate(true).open(&self.path)?
        };
        self.written = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.written >= inner.max {
            let _ = inner.rotate();
        }
        let n = inner.file.write(buf)?;
        inner.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).file.flush()
    }
}

impl<'a> MakeWriter<'a> for RotatingFile {
    type Writer = RotatingFile;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives() {
        assert_eq!(console_directive(0, true), "error");
        assert_eq!(console_directive(0, false), "warn");
        assert_eq!(console_directive(1, false), "warn,fastdpi=debug");
        assert_eq!(console_directive(5, false), "trace");
    }

    #[test]
    fn rotates_by_size() {
        let dir = std::env::temp_dir().join(format!("fastdpi-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut file = RotatingFile::open(&dir, "t.log", 10, 2).unwrap();
        for _ in 0..5 {
            file.write_all(b"0123456789AB").unwrap();
        }
        assert!(dir.join("t.log").is_file());
        assert!(dir.join("t.log.1").is_file());
        assert!(dir.join("t.log.2").is_file());
        assert!(!dir.join("t.log.3").exists());
        let current = std::fs::metadata(dir.join("t.log")).unwrap().len();
        assert_eq!(current, 12);
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
