//! Crash-safe file writes.

use crate::ConfigError;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Distinguishes temp files of concurrent writers inside one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn io_err(path: &Path, source: io::Error) -> ConfigError {
    ConfigError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Reads a UTF-8 text file.
pub(crate) fn read_text(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|e| io_err(path, e))
}

/// Hidden temp file next to `path`. It never ends in `.toml`, so a stale one
/// is never listed as a profile.
fn temp_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    path.with_file_name(format!(".{file_name}.{}.{n}.tmp", std::process::id()))
}

/// `rename`, retried briefly on Windows sharing violations (an editor, the
/// indexer or an antivirus scanner holding the destination open).
fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 1;
    loop {
        match fs::rename(from, to) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && attempt < ATTEMPTS => {
                std::thread::sleep(Duration::from_millis(20 * u64::from(attempt)));
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Writes `contents` to `path` atomically: the data goes to a temp file in
/// the same directory, is flushed to disk, then renamed over `path`. Readers
/// see either the old or the new file, never a partial one. Parent
/// directories are created as needed.
pub(crate) fn write_atomic(path: &Path, contents: &str) -> Result<(), ConfigError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
    }
    let tmp = temp_path(path);
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path, e));
    }
    Ok(())
}

/// Like [`write_atomic`] but fails with `AlreadyExists` if `path` exists.
/// The name is claimed with an exclusive create first, so two concurrent
/// creators cannot both succeed.
pub(crate) fn create_new_atomic(path: &Path, contents: &str) -> Result<(), ConfigError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| io_err(path, e))?;
    write_atomic(path, contents).inspect_err(|_| {
        // Do not leave the empty placeholder behind.
        let _ = fs::remove_file(path);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fastdpi-config-fsutil-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn write_atomic_creates_and_replaces() {
        let dir = temp_dir("write");
        let file = dir.join("sub").join("a.toml");
        write_atomic(&file, "one").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "one");
        write_atomic(&file, "two").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "two");
        // No temp files are left behind.
        let entries: Vec<_> = fs::read_dir(dir.join("sub"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("a.toml")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_new_atomic_refuses_existing() {
        let dir = temp_dir("create");
        let file = dir.join("b.toml");
        create_new_atomic(&file, "first").unwrap();
        let err = create_new_atomic(&file, "second").unwrap_err();
        assert!(
            matches!(&err, ConfigError::Io { source, .. } if source.kind() == io::ErrorKind::AlreadyExists),
            "{err}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "first");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_text_reports_path() {
        let missing = temp_dir("read").join("missing.toml");
        let err = read_text(&missing).unwrap_err();
        assert!(err.to_string().contains("missing.toml"), "{err}");
    }
}
