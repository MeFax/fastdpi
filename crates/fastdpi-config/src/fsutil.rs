//! Small filesystem helpers with [`ConfigError`] mapping.
//!
//! Every write goes through [`DataRoot`]: the CLI runs these with
//! administrator rights, and a folder on the way that another account
//! could change must not redirect the write (see
//! [`fastdpi_sys::datadir`]). Reads go through the reader of the
//! [`Paths`] given ([`Paths::read_file`]): an elevated process passes one
//! that follows no link, so a link planted where a file belongs cannot
//! lead it anywhere (to another computer, say, which would hand that
//! server the administrator's credentials).

use crate::{ConfigError, Paths};
use fastdpi_sys::datadir::DataRoot;
use std::path::Path;

pub(crate) fn io_error(path: &Path, source: std::io::Error) -> ConfigError {
    ConfigError::Io { path: path.to_path_buf(), source }
}

/// Reads the UTF-8 text file `path` through the reader of `paths`;
/// `Ok(None)` when it does not exist.
pub(crate) fn read_optional(paths: &Paths, path: &Path) -> Result<Option<String>, ConfigError> {
    match paths.read_file(path) {
        Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| {
            io_error(path, std::io::Error::new(std::io::ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error(path, e)),
    }
}

/// `root` (created when it does not exist yet), opened for checked writes.
fn data_root(root: &Path) -> Result<DataRoot, ConfigError> {
    if let Err(e) = std::fs::symlink_metadata(root) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(io_error(root, e));
        }
        std::fs::create_dir_all(root).map_err(|e| io_error(root, e))?;
    }
    DataRoot::open(root, &[], false).map_err(|e| io_error(root, e))
}

/// Writes `contents` to `path`, a file inside `root`, so readers see either
/// the old or the new file, never a half-written one, and without following
/// or being redirected by links ([`DataRoot::write`]): a new file with a
/// random name, flushed to disk, renamed over the target.
pub(crate) fn write_atomic(root: &Path, path: &Path, contents: &str) -> Result<(), ConfigError> {
    data_root(root)?.write(path, contents.as_bytes()).map_err(|e| io_error(path, e))
}

/// Creates `path`, a file inside `root`, with `contents`; fails (with
/// `AlreadyExists`) when anything is there already ([`DataRoot::create`]).
pub(crate) fn create_new(root: &Path, path: &Path, contents: &str) -> Result<(), ConfigError> {
    data_root(root)?.create(path, contents.as_bytes()).map_err(|e| io_error(path, e))
}

/// Deletes `path`, a file inside `root` ([`DataRoot::remove`]); `Ok(false)`
/// when it does not exist.
pub(crate) fn remove(root: &Path, path: &Path) -> Result<bool, ConfigError> {
    if std::fs::symlink_metadata(root).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(false);
    }
    data_root(root)?.remove(path).map_err(|e| io_error(path, e))
}
