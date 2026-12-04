//! Driver file management: download, verification and presence checks.
//!
//! The official WinDivert release zip is downloaded over HTTPS, verified
//! against a pinned SHA-256 and the x64 `WinDivert.dll` + `WinDivert64.sys`
//! are extracted. The pinned hash must be computed from the official asset.
//!
//! The zip is kept in memory and never written to disk: antivirus products
//! commonly quarantine WinDivert archives as "potentially unwanted", which
//! would break the install halfway. Downloads honour the usual proxy
//! environment variables (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`).

use crate::Error;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WINDIVERT_VERSION: &str = "2.2.2";
pub const DOWNLOAD_URL: &str = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";
/// SHA-256 of the zip above (lowercase hex).
pub const ZIP_SHA256: &str = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";
/// SHA-256 of `x64/WinDivert.dll` inside the pinned zip.
pub const DLL_SHA256: &str = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
/// SHA-256 of `x64/WinDivert64.sys` inside the pinned zip.
pub const SYS_SHA256: &str = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

pub const DLL_NAME: &str = "WinDivert.dll";
pub const SYS_NAME: &str = "WinDivert64.sys";

/// Upper bound for the downloaded archive (the real one is ~400 KiB).
const MAX_ZIP_SIZE: u64 = 16 * 1024 * 1024;
/// Upper bound for one extracted file, against decompression bombs.
const MAX_ENTRY_SIZE: u64 = 8 * 1024 * 1024;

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
///
/// Blocks the calling thread for the whole download.
pub fn install(dir: &Path, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<(), DriverError> {
    let zip = download(progress)?;
    check(ZIP_SHA256, &zip)?;
    extract(&zip, dir)
}

/// Extracts the x64 DLL and SYS from an already downloaded zip (offline
/// install), verifying the pinned hash unless `verify == false`.
pub fn install_from_zip(zip_path: &Path, dir: &Path, verify: bool) -> Result<(), DriverError> {
    let zip = fs::read(zip_path).map_err(|source| DriverError::Io { path: zip_path.to_path_buf(), source })?;
    if verify {
        check(ZIP_SHA256, &zip)?;
    }
    extract(&zip, dir)
}

/// Checks that the driver files in `dir` are byte-for-byte the ones from the
/// pinned release (the expected hash in the error tells which file differs).
pub fn verify_files(dir: &Path) -> Result<(), DriverError> {
    for (name, expected) in [(DLL_NAME, DLL_SHA256), (SYS_NAME, SYS_SHA256)] {
        let path = dir.join(name);
        let data = fs::read(&path).map_err(|source| DriverError::Io { path, source })?;
        check(expected, &data)?;
    }
    Ok(())
}

/// Removes the driver files from `dir` (the service must be stopped).
pub fn remove_files(dir: &Path) -> Result<(), DriverError> {
    for name in [DLL_NAME, SYS_NAME] {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(DriverError::Io { path, source }),
        }
    }
    Ok(())
}

fn download(progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<Vec<u8>, DriverError> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(30)))
        // Generous: censored networks often throttle GitHub downloads.
        .timeout_global(Some(Duration::from_secs(600)))
        .build()
        .into();
    let mut response = agent.get(DOWNLOAD_URL).call().map_err(|err| DriverError::Download(err.to_string()))?;
    let total = response.body().content_length();
    let mut body = response.body_mut().with_config().limit(MAX_ZIP_SIZE).reader();
    read_with_progress(&mut body, total, progress).map_err(|err| DriverError::Download(err.to_string()))
}

fn read_with_progress(
    reader: &mut dyn Read,
    total: Option<u64>,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(total.unwrap_or(0).min(MAX_ZIP_SIZE) as usize);
    let mut chunk = vec![0u8; 64 * 1024];
    progress(0, total);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(data),
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                progress(data.len() as u64, total);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn check(expected: &str, data: &[u8]) -> Result<(), DriverError> {
    let actual = sha256_hex(data);
    if actual != expected {
        return Err(DriverError::Checksum { expected: expected.to_owned(), actual });
    }
    Ok(())
}

/// Extracts the x64 driver files from `zip` into `dir`. Output names are
/// fixed, never taken from the archive, so entry paths cannot escape `dir`.
fn extract(zip: &[u8], dir: &Path) -> Result<(), DriverError> {
    let mut archive =
        zip::ZipArchive::new(io::Cursor::new(zip)).map_err(|err| DriverError::Archive(err.to_string()))?;
    let dll = read_x64_entry(&mut archive, DLL_NAME)?;
    let sys = read_x64_entry(&mut archive, SYS_NAME)?;
    fs::create_dir_all(dir).map_err(|source| DriverError::Io { path: dir.to_path_buf(), source })?;
    write_files(dir, &[(DLL_NAME, &dll), (SYS_NAME, &sys)])
}

/// Reads `<anything>/x64/<name>` (releases nest everything under
/// `WinDivert-<version>-A/`).
fn read_x64_entry(archive: &mut zip::ZipArchive<io::Cursor<&[u8]>>, name: &str) -> Result<Vec<u8>, DriverError> {
    let entry_name = archive
        .file_names()
        .find(|entry| {
            let mut parts = entry.rsplit('/');
            parts.next().is_some_and(|file| file.eq_ignore_ascii_case(name))
                && parts.next().is_some_and(|parent| parent.eq_ignore_ascii_case("x64"))
        })
        .map(str::to_owned)
        .ok_or_else(|| DriverError::Archive(format!("x64/{name} is missing from the archive")))?;
    let mut entry = archive.by_name(&entry_name).map_err(|err| DriverError::Archive(err.to_string()))?;
    let mut data = Vec::with_capacity(entry.size().min(MAX_ENTRY_SIZE) as usize);
    // The zip reader verifies the entry's CRC-32 when it reaches the end.
    (&mut entry)
        .take(MAX_ENTRY_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(|err| DriverError::Archive(format!("{entry_name}: {err}")))?;
    if data.len() as u64 > MAX_ENTRY_SIZE {
        return Err(DriverError::Archive(format!("{entry_name} is implausibly large")));
    }
    Ok(data)
}

/// Writes every file under a temporary name first and renames afterwards,
/// so a failure while writing never leaves a truncated driver file behind.
fn write_files(dir: &Path, files: &[(&str, &[u8])]) -> Result<(), DriverError> {
    let temp_path = |name: &str| dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let cleanup = || {
        for (name, _) in files {
            let _ = fs::remove_file(temp_path(name));
        }
    };
    for (name, data) in files {
        let path = temp_path(name);
        if let Err(source) = fs::write(&path, data) {
            cleanup();
            return Err(DriverError::Io { path, source });
        }
    }
    for (name, _) in files {
        let path = dir.join(name);
        if let Err(source) = fs::rename(temp_path(name), &path) {
            cleanup();
            return Err(DriverError::Io { path, source });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("fastdpi-windivert-test-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A zip laid out like a release, with stand-in file contents.
    fn fake_release(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn standard_release() -> Vec<u8> {
        fake_release(&[
            ("WinDivert-9.9.9-A/VERSION", b"9.9.9"),
            ("WinDivert-9.9.9-A/x86/WinDivert.dll", b"x86 dll"),
            ("WinDivert-9.9.9-A/x86/WinDivert64.sys", b"x86 sys"),
            ("WinDivert-9.9.9-A/x64/WinDivert.dll", b"x64 dll"),
            ("WinDivert-9.9.9-A/x64/WinDivert64.sys", b"x64 sys"),
        ])
    }

    fn no_temp_files_left(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().all(|entry| !entry.unwrap().file_name().to_string_lossy().ends_with(".tmp"))
    }

    #[test]
    fn pinned_hashes_are_lowercase_sha256() {
        for hash in [ZIP_SHA256, DLL_SHA256, SYS_SHA256] {
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{hash}");
        }
        assert!(DOWNLOAD_URL.contains(&format!("v{WINDIVERT_VERSION}/WinDivert-{WINDIVERT_VERSION}-A.zip")));
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn extracts_the_x64_files_only() {
        let dir = TempDir::new();
        let zip_path = dir.0.join("release.zip");
        fs::write(&zip_path, standard_release()).unwrap();
        let target = dir.0.join("driver");

        install_from_zip(&zip_path, &target, false).unwrap();

        assert!(files_present(&target));
        assert_eq!(fs::read(target.join(DLL_NAME)).unwrap(), b"x64 dll");
        assert_eq!(fs::read(target.join(SYS_NAME)).unwrap(), b"x64 sys");
        assert!(no_temp_files_left(&target));
    }

    #[test]
    fn verification_rejects_other_archives_before_writing() {
        let dir = TempDir::new();
        let zip_path = dir.0.join("release.zip");
        let zip = standard_release();
        fs::write(&zip_path, &zip).unwrap();
        let target = dir.0.join("driver");

        match install_from_zip(&zip_path, &target, true) {
            Err(DriverError::Checksum { expected, actual }) => {
                assert_eq!(expected, ZIP_SHA256);
                assert_eq!(actual, sha256_hex(&zip));
            }
            other => panic!("expected a checksum error, got {other:?}"),
        }
        assert!(!target.exists());
    }

    #[test]
    fn missing_entries_are_reported() {
        let dir = TempDir::new();
        let zip_path = dir.0.join("release.zip");
        fs::write(&zip_path, fake_release(&[("WinDivert-9.9.9-A/x64/WinDivert.dll", b"x64 dll")])).unwrap();
        let target = dir.0.join("driver");
        let err = install_from_zip(&zip_path, &target, false).unwrap_err();
        assert!(matches!(&err, DriverError::Archive(msg) if msg.contains(SYS_NAME)), "{err}");
        assert!(!target.exists());
    }

    #[test]
    fn garbage_is_not_an_archive() {
        let dir = TempDir::new();
        let zip_path = dir.0.join("release.zip");
        fs::write(&zip_path, b"not a zip").unwrap();
        assert!(matches!(install_from_zip(&zip_path, &dir.0, false), Err(DriverError::Archive(_))));
        let missing = dir.0.join("missing.zip");
        assert!(
            matches!(install_from_zip(&missing, &dir.0, false), Err(DriverError::Io { path, .. }) if path == missing)
        );
    }

    #[test]
    fn reinstall_replaces_existing_files() {
        let dir = TempDir::new();
        fs::write(dir.0.join(DLL_NAME), b"old dll").unwrap();
        fs::write(dir.0.join(SYS_NAME), b"old sys").unwrap();
        extract(&standard_release(), &dir.0).unwrap();
        assert_eq!(fs::read(dir.0.join(DLL_NAME)).unwrap(), b"x64 dll");
        assert_eq!(fs::read(dir.0.join(SYS_NAME)).unwrap(), b"x64 sys");
        assert!(no_temp_files_left(&dir.0));
    }

    #[test]
    fn remove_files_is_idempotent() {
        let dir = TempDir::new();
        extract(&standard_release(), &dir.0).unwrap();
        remove_files(&dir.0).unwrap();
        assert!(!dir.0.join(DLL_NAME).exists() && !dir.0.join(SYS_NAME).exists());
        remove_files(&dir.0).unwrap();
    }

    #[test]
    fn verify_files_compares_against_the_pinned_release() {
        let dir = TempDir::new();
        extract(&standard_release(), &dir.0).unwrap();
        match verify_files(&dir.0) {
            Err(DriverError::Checksum { expected, .. }) => assert_eq!(expected, DLL_SHA256),
            other => panic!("expected a checksum error, got {other:?}"),
        }
        assert!(matches!(verify_files(&dir.0.join("nowhere")), Err(DriverError::Io { .. })));
    }

    #[test]
    fn progress_is_reported_per_chunk() {
        let data = vec![7u8; 200 * 1024];
        let mut reports = Vec::new();
        let read = read_with_progress(&mut io::Cursor::new(&data), Some(data.len() as u64), &mut |done, total| {
            reports.push((done, total))
        })
        .unwrap();
        assert_eq!(read, data);
        assert_eq!(reports.first(), Some(&(0, Some(data.len() as u64))));
        assert_eq!(reports.last(), Some(&(data.len() as u64, Some(data.len() as u64))));
        assert!(reports.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    #[ignore = "downloads the release from GitHub"]
    fn download_matches_the_pinned_hash() {
        // Verifies in memory only: writing the real files to disk may
        // trigger antivirus quarantine on the test machine.
        let mut last = 0;
        let zip = download(&mut |done, _| last = done).unwrap();
        assert_eq!(last, zip.len() as u64);
        check(ZIP_SHA256, &zip).unwrap();
        let mut archive = zip::ZipArchive::new(io::Cursor::new(zip.as_slice())).unwrap();
        check(DLL_SHA256, &read_x64_entry(&mut archive, DLL_NAME).unwrap()).unwrap();
        check(SYS_SHA256, &read_x64_entry(&mut archive, SYS_NAME).unwrap()).unwrap();
    }
}
