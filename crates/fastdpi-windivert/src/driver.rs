//! Driver file management: download, verification and presence checks.
//!
//! The official WinDivert release zip is downloaded over HTTPS, verified
//! against a pinned SHA-256 and the x64 `WinDivert.dll` + `WinDivert64.sys`
//! are extracted. The pinned hash must be computed from the official asset.

use crate::Error;
use std::path::{Path, PathBuf};

pub const WINDIVERT_VERSION: &str = "2.2.2";
pub const DOWNLOAD_URL: &str = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";
/// SHA-256 of the zip above (lowercase hex).
pub const ZIP_SHA256: &str = "TODO-PIN-SHA256";

pub const DLL_NAME: &str = "WinDivert.dll";
pub const SYS_NAME: &str = "WinDivert64.sys";

/// Driver-related failures.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("download failed: {0}")]
    Download(String),
    #[error("checksum mismatch: expected {expected}, got {actual}")]
    Checksum { expected: String, actual: String },
    #[error("archive error: {0}")]
    Archive(String),
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error(transparent)]
    WinDivert(#[from] Error),
}

/// True when both driver files exist in `dir`.
pub fn files_present(dir: &Path) -> bool {
    dir.join(DLL_NAME).is_file() && dir.join(SYS_NAME).is_file()
}

/// First directory of [`crate::WinDivert::search_dirs`] that has both files.
pub fn locate(extra: Option<&Path>) -> Option<PathBuf> {
    crate::WinDivert::search_dirs(extra).into_iter().find(|d| files_present(d))
}

/// Downloads, verifies and extracts the driver files into `dir` (created if
/// needed). Writes to temporary names first and renames, so a failed
/// download never leaves partial files. `progress(downloaded, total)`.
pub fn install(dir: &Path, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<(), DriverError> {
    let _ = (dir, progress);
    todo!("fastdpi-windivert: driver::install")
}

/// Extracts the x64 DLL and SYS from an already downloaded zip (offline
/// install), verifying the pinned hash unless `verify == false`.
pub fn install_from_zip(zip_path: &Path, dir: &Path, verify: bool) -> Result<(), DriverError> {
    let _ = (zip_path, dir, verify);
    todo!("fastdpi-windivert: driver::install_from_zip")
}

/// Removes the driver files from `dir` (the service must be stopped).
pub fn remove_files(dir: &Path) -> Result<(), DriverError> {
    let _ = dir;
    todo!("fastdpi-windivert: driver::remove_files")
}
