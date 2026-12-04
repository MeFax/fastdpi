//! tracing setup: a terse console layer on stderr and, for the engine
//! processes, a size-rotated log file under `<root>/logs`.
//!
//! The engine runs with administrator rights, so the log file is opened only
//! once the data directory has been secured and checked ([`attach_file`]);
//! until then the file layer keeps what is logged in memory.

use crate::datadir::EngineFiles;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer, Registry, fmt};

/// Rotate once the file is larger than this.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// Rotated files kept (`fastdpi.log.1` .. `fastdpi.log.3`).
const KEEP_LOGS: usize = 3;
/// What the file layer keeps until the file is open; more is dropped.
const MAX_PENDING: usize = 256 * 1024;
pub const LOG_FILE: &str = "fastdpi.log";

/// The file layer's writer, once [`init`] has installed one.
static FILE: OnceLock<DeferredFile> = OnceLock::new();

pub struct LogOptions<'a> {
    pub verbose: u8,
    pub quiet: bool,
    /// Extra console directives (e.g. plugin logs for `plugin test`).
    pub console_extra: Option<&'a str>,
    /// Level filter of a log file, opened later by [`attach_file`].
    pub file_level: Option<String>,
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

/// Installs the global subscriber. Never fails hard: logging problems are
/// reported once and the program goes on.
pub fn init(opts: LogOptions<'_>) {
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

    if let Some(level) = opts.file_level {
        let level = match opts.verbose {
            0 => level,
            1 => "debug".into(),
            _ => "trace".into(),
        };
        let file = FILE.get_or_init(DeferredFile::default).clone();
        let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));
        layers.push(fmt::layer().with_writer(file).with_ansi(false).with_filter(filter).boxed());
    }
    let _ = tracing_subscriber::registry().with(layers).try_init();
}

/// Opens the log file of the layer [`init`] installed, in the logs folder of
/// `files` once that is checked; what was logged before is written first.
/// Problems are logged and the program goes on without the file. Returns
/// the file's path when it is open.
pub fn attach_file(files: &EngineFiles) -> Option<PathBuf> {
    let deferred = FILE.get()?;
    let dir = match files.logs_dir() {
        Ok(dir) => dir,
        Err(e) => {
            deferred.discard();
            tracing::warn!("not writing a log file: {}", crate::error::report(&e).message);
            return None;
        }
    };
    match RotatingFile::open(&dir, LOG_FILE, MAX_LOG_BYTES, KEEP_LOGS) {
        Ok(file) => {
            deferred.attach(file);
            Some(dir.join(LOG_FILE))
        }
        Err(e) => {
            deferred.discard();
            tracing::warn!("cannot open the log file in {}: {e}", dir.display());
            None
        }
    }
}

/// Writer of the file layer: memory (bounded) until the file is attached.
#[derive(Clone, Default)]
struct DeferredFile {
    inner: Arc<Mutex<Deferred>>,
}

#[derive(Default)]
struct Deferred {
    file: Option<RotatingFile>,
    pending: Vec<u8>,
    /// No file will come: drop everything.
    discarded: bool,
}

impl DeferredFile {
    fn lock(&self) -> std::sync::MutexGuard<'_, Deferred> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn attach(&self, mut file: RotatingFile) {
        let mut inner = self.lock();
        let pending = std::mem::take(&mut inner.pending);
        let _ = file.write_all(&pending);
        inner.file = Some(file);
    }

    fn discard(&self) {
        let mut inner = self.lock();
        inner.pending = Vec::new();
        inner.discarded = true;
    }
}

impl Write for DeferredFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut inner = self.lock();
        if let Some(file) = inner.file.as_mut() {
            return file.write(buf);
        }
        if !inner.discarded && inner.pending.len() + buf.len() <= MAX_PENDING {
            inner.pending.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.lock().file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

impl<'a> MakeWriter<'a> for DeferredFile {
    type Writer = DeferredFile;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Opening a log file never follows a link in its place (Windows; the
/// folder itself was checked).
fn log_file_options() -> OpenOptions {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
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
        let file = log_file_options().create(true).append(true).open(&path)?;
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
            log_file_options().create(true).append(true).open(&self.path)?
        } else {
            log_file_options().create(true).write(true).truncate(true).open(&self.path)?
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
    fn the_file_layer_waits_for_the_file() {
        let dir = std::env::temp_dir().join(format!("fastdpi-log-deferred-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut deferred = DeferredFile::default();
        deferred.write_all(b"before\n").unwrap();
        assert!(!dir.exists(), "nothing touches the disk before the file is attached");
        deferred.attach(RotatingFile::open(&dir, "t.log", 1024, 1).unwrap());
        deferred.write_all(b"after\n").unwrap();
        deferred.flush().unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("t.log")).unwrap(), "before\nafter\n");

        let mut dropped = DeferredFile::default();
        dropped.write_all(b"x").unwrap();
        dropped.discard();
        assert!(dropped.lock().pending.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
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
