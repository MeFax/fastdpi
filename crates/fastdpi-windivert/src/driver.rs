//! Driver file management: download, verification and presence checks.
//!
//! The official WinDivert release zip is downloaded over HTTPS, verified
//! against a pinned SHA-256 and the x64 `WinDivert.dll` + `WinDivert64.sys`
//! are extracted. The pinned hash must be computed from the official asset.
//!
//! The archive (about 400 KB) is processed in memory with hard size caps.
//! Both files are fully decompressed and CRC-checked before anything is
//! written, then written to temporary names and renamed into place, so a
//! failed download or a corrupt archive never leaves partial files behind.

use crate::Error;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WINDIVERT_VERSION: &str = "2.2.2";
pub const DOWNLOAD_URL: &str =
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip";
/// SHA-256 of the zip above (lowercase hex).
pub const ZIP_SHA256: &str = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15";

pub const DLL_NAME: &str = "WinDivert.dll";
pub const SYS_NAME: &str = "WinDivert64.sys";

/// Directory of the x64 binaries inside the official release zip.
pub const ZIP_X64_DIR: &str = "WinDivert-2.2.2-A/x64";

/// Upper bound for the release archive (the real one is ~400 KB).
const MAX_ZIP_BYTES: u64 = 16 * 1024 * 1024;
/// Upper bound for one extracted file (guards against zip bombs).
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Read chunk size for the download stream.
const CHUNK: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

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
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    WinDivert(#[from] Error),
}

/// True when both driver files exist in `dir`.
pub fn files_present(dir: &Path) -> bool {
    dir.join(DLL_NAME).is_file() && dir.join(SYS_NAME).is_file()
}

/// First directory of [`crate::WinDivert::search_dirs`] that has both files.
pub fn locate(extra: Option<&Path>) -> Option<PathBuf> {
    crate::WinDivert::search_dirs(extra)
        .into_iter()
        .find(|d| files_present(d))
}

/// Downloads, verifies and extracts the driver files into `dir` (created if
/// needed). Writes to temporary names first and renames, so a failed
/// download never leaves partial files. `progress(downloaded, total)`.
///
/// `total` is the announced `Content-Length` when the server sends one.
/// Files already present with identical content are left untouched, so
/// re-installing while the driver is loaded succeeds.
pub fn install(dir: &Path, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<(), DriverError> {
    tracing::info!(url = DOWNLOAD_URL, dir = %dir.display(), "downloading WinDivert {WINDIVERT_VERSION}");
    let (zip, digest) = download(DOWNLOAD_URL, progress)?;
    check_digest(&digest)?;
    extract(Cursor::new(zip.as_slice()), dir)?;
    tracing::info!(dir = %dir.display(), "installed WinDivert {WINDIVERT_VERSION}");
    Ok(())
}

/// Extracts the x64 DLL and SYS from an already downloaded zip (offline
/// install), verifying the pinned hash unless `verify == false`.
///
/// With `verify == false` any zip containing `x64/WinDivert.dll` and
/// `x64/WinDivert64.sys` (in any top-level folder) is accepted; both must
/// still be PE images.
pub fn install_from_zip(zip_path: &Path, dir: &Path, verify: bool) -> Result<(), DriverError> {
    let file = File::open(zip_path).map_err(io_error(zip_path))?;
    let mut zip = Vec::new();
    file.take(MAX_ZIP_BYTES + 1)
        .read_to_end(&mut zip)
        .map_err(io_error(zip_path))?;
    if zip.len() as u64 > MAX_ZIP_BYTES {
        return Err(DriverError::Archive(format!(
            "{} is larger than {MAX_ZIP_BYTES} bytes; not a WinDivert release",
            zip_path.display()
        )));
    }
    if verify {
        check_digest(&Sha256::digest(&zip))?;
    } else {
        tracing::warn!(zip = %zip_path.display(), "installing WinDivert from an unverified archive");
    }
    extract(Cursor::new(zip.as_slice()), dir)?;
    tracing::info!(zip = %zip_path.display(), dir = %dir.display(), "installed WinDivert from archive");
    Ok(())
}

/// Removes the driver files from `dir` (the service must be stopped).
///
/// Missing files are not an error. Both removals are attempted; the first
/// failure is returned. The directory itself is kept.
pub fn remove_files(dir: &Path) -> Result<(), DriverError> {
    let mut first_error = None;
    for name in [DLL_NAME, SYS_NAME] {
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => tracing::debug!(path = %path.display(), "removed driver file"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                first_error.get_or_insert(DriverError::Io { path, source });
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Lowercase hex SHA-256 of `data` (as pinned in [`ZIP_SHA256`]).
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> DriverError + '_ {
    move |source| DriverError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn archive_error(err: impl std::fmt::Display) -> DriverError {
    DriverError::Archive(err.to_string())
}

/// Compares a SHA-256 digest with the pinned [`ZIP_SHA256`].
fn check_digest(digest: &[u8]) -> Result<(), DriverError> {
    let actual = hex::encode(digest);
    if actual.eq_ignore_ascii_case(ZIP_SHA256) {
        Ok(())
    } else {
        Err(DriverError::Checksum {
            expected: ZIP_SHA256.to_owned(),
            actual,
        })
    }
}

/// Streams `url` into memory (capped at [`MAX_ZIP_BYTES`]) while hashing it.
fn download(
    url: &str,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<(Vec<u8>, [u8; 32]), DriverError> {
    let agent = ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(DOWNLOAD_TIMEOUT))
        .user_agent(concat!("fastdpi/", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent();
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| DriverError::Download(e.to_string()))?;
    let total = response.body().content_length();
    if let Some(total) = total.filter(|&t| t > MAX_ZIP_BYTES) {
        return Err(DriverError::Download(format!(
            "server announced {total} bytes, more than the {MAX_ZIP_BYTES} byte limit"
        )));
    }
    let capacity = total.map_or(512 * 1024, |t| t as usize);
    let mut data = Vec::with_capacity(capacity);
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; CHUNK];
    let mut reader = response
        .body_mut()
        .with_config()
        .limit(MAX_ZIP_BYTES)
        .reader();
    progress(0, total);
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(DriverError::Download(err.to_string())),
        };
        let part = chunk
            .get(..n)
            .ok_or_else(|| DriverError::Download("reader overran its buffer".into()))?;
        hasher.update(part);
        data.extend_from_slice(part);
        progress(data.len() as u64, total);
    }
    // A short body (connection closed early) is reported by the reader
    // itself; anything else wrong is caught by the pinned hash.
    Ok((data, hasher.finalize().into()))
}

/// Extracts both driver files from a zip into `dir`.
fn extract<R: Read + Seek>(reader: R, dir: &Path) -> Result<(), DriverError> {
    let mut archive = zip::ZipArchive::new(reader).map_err(archive_error)?;
    let dll_entry = find_entry(&archive, DLL_NAME)?;
    let sys_entry = find_entry(&archive, SYS_NAME)?;
    let dll = read_entry(&mut archive, &dll_entry)?;
    let sys = read_entry(&mut archive, &sys_entry)?;
    write_atomically(dir, &[(DLL_NAME, &dll), (SYS_NAME, &sys)])
}

/// Name of the x64 entry for `file`: the official path when present,
/// otherwise any `x64/<file>` (case-insensitive) for repackaged archives.
fn find_entry<R: Read + Seek>(
    archive: &zip::ZipArchive<R>,
    file: &str,
) -> Result<String, DriverError> {
    let official = format!("{ZIP_X64_DIR}/{file}");
    if archive.index_for_name(&official).is_some() {
        return Ok(official);
    }
    let wanted = format!("x64/{file}").to_ascii_lowercase();
    archive
        .file_names()
        .filter(|name| {
            let lower = name.replace('\\', "/").to_ascii_lowercase();
            lower == wanted || lower.ends_with(&format!("/{wanted}"))
        })
        .min_by_key(|name| name.len())
        .map(str::to_owned)
        .ok_or_else(|| DriverError::Archive(format!("x64/{file} not found in archive")))
}

/// Decompresses one entry (size-capped, CRC-checked) and sanity-checks it is
/// a PE image.
fn read_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
) -> Result<Vec<u8>, DriverError> {
    let mut entry = archive.by_name(name).map_err(archive_error)?;
    if entry.is_dir() {
        return Err(DriverError::Archive(format!("{name} is a directory")));
    }
    if entry.size() > MAX_ENTRY_BYTES {
        return Err(DriverError::Archive(format!(
            "{name} is larger than {MAX_ENTRY_BYTES} bytes"
        )));
    }
    let mut data = Vec::with_capacity(entry.size() as usize);
    Read::by_ref(&mut entry)
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| DriverError::Archive(format!("failed to extract {name}: {e}")))?;
    if data.len() as u64 > MAX_ENTRY_BYTES {
        return Err(DriverError::Archive(format!(
            "{name} is larger than {MAX_ENTRY_BYTES} bytes"
        )));
    }
    if !data.starts_with(b"MZ") {
        return Err(DriverError::Archive(format!(
            "{name} is not a Windows PE image"
        )));
    }
    Ok(data)
}

/// Temporary files that are deleted unless they were renamed into place.
struct Staged(Vec<(PathBuf, PathBuf)>);

impl Drop for Staged {
    fn drop(&mut self) {
        for (tmp, _) in &self.0 {
            let _ = fs::remove_file(tmp);
        }
    }
}

/// Writes all `files` into `dir` via temp files + rename. Files that already
/// exist with identical content are skipped (they may be in use).
fn write_atomically(dir: &Path, files: &[(&str, &[u8])]) -> Result<(), DriverError> {
    fs::create_dir_all(dir).map_err(io_error(dir))?;
    let mut staged = Staged(Vec::with_capacity(files.len()));
    for &(name, data) in files {
        let target = dir.join(name);
        if same_content(&target, data) {
            tracing::debug!(path = %target.display(), "driver file already up to date");
            continue;
        }
        let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
        // Register first so a failed write still removes the temp file.
        staged.0.push((tmp.clone(), target));
        write_file(&tmp, data)?;
    }
    while let Some((tmp, target)) = staged.0.first().cloned() {
        fs::rename(&tmp, &target).map_err(io_error(&target))?;
        staged.0.remove(0);
    }
    Ok(())
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), DriverError> {
    let mut file = File::create(path).map_err(io_error(path))?;
    file.write_all(data).map_err(io_error(path))?;
    file.sync_all().map_err(io_error(path))
}

/// True when `path` is a file whose bytes equal `data`.
fn same_content(path: &Path, data: &[u8]) -> bool {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() == data.len() as u64 => {
            fs::read(path).is_ok_and(|current| current == data)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zip::write::SimpleFileOptions;

    /// Self-deleting unique temp directory.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "fastdpi-windivert-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const FAKE_DLL: &[u8] = b"MZ fake WinDivert.dll x64 payload";
    const FAKE_SYS: &[u8] = b"MZ fake WinDivert64.sys x64 payload";

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (i, (name, data)) in entries.iter().enumerate() {
            let method = if i % 2 == 0 {
                zip::CompressionMethod::Deflated
            } else {
                zip::CompressionMethod::Stored
            };
            writer
                .start_file(
                    *name,
                    SimpleFileOptions::default().compression_method(method),
                )
                .unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn official_like_zip() -> Vec<u8> {
        make_zip(&[
            ("WinDivert-2.2.2-A/x86/WinDivert.dll", b"MZ x86 dll"),
            ("WinDivert-2.2.2-A/x86/WinDivert32.sys", b"MZ x86 sys"),
            ("WinDivert-2.2.2-A/x86/WinDivert64.sys", b"MZ wrong arch"),
            ("WinDivert-2.2.2-A/x64/WinDivert.dll", FAKE_DLL),
            ("WinDivert-2.2.2-A/x64/WinDivert64.sys", FAKE_SYS),
            ("WinDivert-2.2.2-A/include/windivert.h", b"/* header */"),
        ])
    }

    fn write_zip(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn leftover_temps(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.ends_with(".tmp"))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn pinned_hash_is_lowercase_sha256_hex() {
        assert_eq!(ZIP_SHA256.len(), 64);
        assert!(
            ZIP_SHA256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(DOWNLOAD_URL.ends_with(&format!(
            "v{WINDIVERT_VERSION}/WinDivert-{WINDIVERT_VERSION}-A.zip"
        )));
        assert!(ZIP_X64_DIR.starts_with(&format!("WinDivert-{WINDIVERT_VERSION}-A/")));
    }

    #[test]
    fn sha256_hex_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn check_digest_reports_both_hashes() {
        let digest = Sha256::digest(b"not the release");
        match check_digest(&digest) {
            Err(DriverError::Checksum { expected, actual }) => {
                assert_eq!(expected, ZIP_SHA256);
                assert_eq!(actual, hex::encode(digest));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn install_from_zip_extracts_x64_files() {
        let tmp = TempDir::new("extract");
        let zip = write_zip(tmp.path(), "release.zip", &official_like_zip());
        let out = tmp.path().join("nested").join("driver");
        assert!(!files_present(&out));
        install_from_zip(&zip, &out, false).unwrap();
        assert!(files_present(&out));
        assert_eq!(fs::read(out.join(DLL_NAME)).unwrap(), FAKE_DLL);
        assert_eq!(fs::read(out.join(SYS_NAME)).unwrap(), FAKE_SYS);
        assert!(leftover_temps(&out).is_empty());
        // Only the two driver files are written.
        assert_eq!(fs::read_dir(&out).unwrap().count(), 2);
    }

    #[test]
    fn install_from_zip_verify_rejects_unpinned_archive_without_writing() {
        let tmp = TempDir::new("verify");
        let zip = write_zip(tmp.path(), "release.zip", &official_like_zip());
        let out = tmp.path().join("driver");
        match install_from_zip(&zip, &out, true) {
            Err(DriverError::Checksum { expected, actual }) => {
                assert_eq!(expected, ZIP_SHA256);
                assert_eq!(actual, sha256_hex(&fs::read(&zip).unwrap()));
            }
            other => panic!("expected checksum error, got {other:?}"),
        }
        assert!(
            !out.exists(),
            "nothing may be created when verification fails"
        );
    }

    #[test]
    fn install_from_zip_accepts_repackaged_layout() {
        let tmp = TempDir::new("repack");
        let zip = write_zip(
            tmp.path(),
            "custom.zip",
            &make_zip(&[
                ("x86/WinDivert.dll", b"MZ x86"),
                ("X64/winDIVERT.dll", FAKE_DLL),
                ("pkg/x64/WinDivert64.sys", FAKE_SYS),
            ]),
        );
        install_from_zip(&zip, tmp.path(), false).unwrap();
        assert_eq!(fs::read(tmp.path().join(DLL_NAME)).unwrap(), FAKE_DLL);
        assert_eq!(fs::read(tmp.path().join(SYS_NAME)).unwrap(), FAKE_SYS);
    }

    #[test]
    fn missing_entry_is_an_archive_error_and_writes_nothing() {
        let tmp = TempDir::new("missing");
        let zip = write_zip(
            tmp.path(),
            "a.zip",
            &make_zip(&[("WinDivert-2.2.2-A/x64/WinDivert.dll", FAKE_DLL)]),
        );
        let out = tmp.path().join("out");
        let err = install_from_zip(&zip, &out, false).unwrap_err();
        assert!(
            matches!(&err, DriverError::Archive(m) if m.contains(SYS_NAME)),
            "{err}"
        );
        assert!(!out.exists());
    }

    #[test]
    fn non_pe_entry_is_rejected() {
        let tmp = TempDir::new("nonpe");
        let zip = write_zip(
            tmp.path(),
            "a.zip",
            &make_zip(&[
                ("WinDivert-2.2.2-A/x64/WinDivert.dll", FAKE_DLL),
                ("WinDivert-2.2.2-A/x64/WinDivert64.sys", b"#!/bin/sh"),
            ]),
        );
        let out = tmp.path().join("out");
        let err = install_from_zip(&zip, &out, false).unwrap_err();
        assert!(
            matches!(&err, DriverError::Archive(m) if m.contains("PE")),
            "{err}"
        );
        assert!(!files_present(&out));
    }

    #[test]
    fn garbage_and_missing_zip_files_fail_cleanly() {
        let tmp = TempDir::new("garbage");
        let garbage = write_zip(
            tmp.path(),
            "garbage.zip",
            b"PK\x03\x04 definitely not a zip",
        );
        assert!(matches!(
            install_from_zip(&garbage, tmp.path(), false),
            Err(DriverError::Archive(_))
        ));
        let missing = tmp.path().join("missing.zip");
        match install_from_zip(&missing, tmp.path(), false) {
            Err(DriverError::Io { path, source }) => {
                assert_eq!(path, missing);
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(!files_present(tmp.path()));
    }

    #[test]
    fn corrupt_entry_fails_crc_and_writes_nothing() {
        let tmp = TempDir::new("crc");
        let mut bytes = make_zip(&[
            ("WinDivert-2.2.2-A/x64/WinDivert.dll", FAKE_DLL),
            // Stored (odd index), so the payload is visible verbatim.
            ("WinDivert-2.2.2-A/x64/WinDivert64.sys", FAKE_SYS),
        ]);
        let pos = bytes
            .windows(FAKE_SYS.len())
            .position(|w| w == FAKE_SYS)
            .unwrap();
        bytes[pos + 5] ^= 0xff;
        let zip = write_zip(tmp.path(), "crc.zip", &bytes);
        let out = tmp.path().join("out");
        let err = install_from_zip(&zip, &out, false).unwrap_err();
        assert!(matches!(err, DriverError::Archive(_)), "{err}");
        assert!(!files_present(&out));
    }

    #[test]
    fn reinstall_replaces_changed_files_and_keeps_identical_ones() {
        let tmp = TempDir::new("reinstall");
        let zip = write_zip(tmp.path(), "release.zip", &official_like_zip());
        let out = tmp.path().join("driver");
        install_from_zip(&zip, &out, false).unwrap();
        fs::write(out.join(DLL_NAME), b"MZ stale").unwrap();
        install_from_zip(&zip, &out, false).unwrap();
        assert_eq!(fs::read(out.join(DLL_NAME)).unwrap(), FAKE_DLL);
        assert_eq!(fs::read(out.join(SYS_NAME)).unwrap(), FAKE_SYS);
        // Identical content: works even when the files cannot be replaced
        // (e.g. loaded); emulate with a read-only file.
        let sys = out.join(SYS_NAME);
        let mut perms = fs::metadata(&sys).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&sys, perms.clone()).unwrap();
        install_from_zip(&zip, &out, false).unwrap();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&sys, perms).unwrap();
        assert!(leftover_temps(&out).is_empty());
    }

    #[test]
    fn write_atomically_cleans_up_on_failure() {
        let tmp = TempDir::new("atomic");
        // The target path of the second file is a directory, so the rename fails.
        fs::create_dir_all(tmp.path().join(SYS_NAME).join("blocker")).unwrap();
        let err = write_atomically(tmp.path(), &[(DLL_NAME, FAKE_DLL), (SYS_NAME, FAKE_SYS)])
            .unwrap_err();
        assert!(matches!(err, DriverError::Io { .. }), "{err}");
        assert!(leftover_temps(tmp.path()).is_empty());
    }

    #[test]
    fn remove_files_is_idempotent() {
        let tmp = TempDir::new("remove");
        fs::write(tmp.path().join(DLL_NAME), FAKE_DLL).unwrap();
        fs::write(tmp.path().join(SYS_NAME), FAKE_SYS).unwrap();
        fs::write(tmp.path().join("keep.txt"), b"x").unwrap();
        assert!(files_present(tmp.path()));
        remove_files(tmp.path()).unwrap();
        assert!(!tmp.path().join(DLL_NAME).exists());
        assert!(!tmp.path().join(SYS_NAME).exists());
        assert!(tmp.path().join("keep.txt").exists());
        remove_files(tmp.path()).unwrap();
        remove_files(&tmp.path().join("does-not-exist")).unwrap();
    }

    #[test]
    fn files_present_needs_both_files() {
        let tmp = TempDir::new("present");
        assert!(!files_present(tmp.path()));
        fs::write(tmp.path().join(DLL_NAME), FAKE_DLL).unwrap();
        assert!(!files_present(tmp.path()));
        fs::write(tmp.path().join(SYS_NAME), FAKE_SYS).unwrap();
        assert!(files_present(tmp.path()));
        // `extra` is searched last; an earlier hit (e.g. $FASTDPI_WINDIVERT_DIR) also has both files.
        assert!(locate(Some(tmp.path())).is_some_and(|dir| files_present(&dir)));
    }

    /// Path of the official zip downloaded for this crate's tests.
    fn official_zip() -> PathBuf {
        std::env::var_os("FASTDPI_WINDIVERT_ZIP")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target-fastdpi-windivert/WinDivert-2.2.2-A.zip")
            })
    }

    /// Antivirus products commonly flag WinDivert as a "hack tool"; Windows
    /// then refuses to open the file (ERROR_VIRUS_INFECTED / _DELETED).
    fn blocked_by_antivirus(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(225 | 226))
    }

    #[test]
    fn install_from_official_zip_with_verification() {
        let zip = official_zip();
        if let Err(err) = fs::read(&zip) {
            eprintln!(
                "skipping: official zip {} unavailable ({err})",
                zip.display()
            );
            return;
        }
        let tmp = TempDir::new("official");
        match install_from_zip(&zip, tmp.path(), true) {
            Ok(()) => {}
            Err(DriverError::Io { source, path }) if blocked_by_antivirus(&source) => {
                eprintln!("skipping: antivirus blocked {} ({source})", path.display());
                return;
            }
            Err(err) => panic!("install_from_zip failed: {err}"),
        }
        assert!(files_present(tmp.path()));
        assert!(
            fs::read(tmp.path().join(DLL_NAME))
                .unwrap()
                .starts_with(b"MZ")
        );
    }

    #[test]
    #[ignore = "downloads the WinDivert release (~400 KB) from GitHub"]
    fn install_downloads_verifies_and_extracts() {
        let tmp = TempDir::new("download");
        let out = tmp.path().join("driver");
        let mut calls = 0u32;
        let mut last = (0, None);
        let result = install(&out, &mut |done, total| {
            calls += 1;
            last = (done, total);
        });
        match result {
            Ok(()) => {}
            Err(DriverError::Io { source, path }) if blocked_by_antivirus(&source) => {
                eprintln!("skipping: antivirus blocked {} ({source})", path.display());
                return;
            }
            Err(err) => panic!("install failed: {err}"),
        }
        assert!(calls >= 2);
        assert_eq!(last.0, 405_137);
        assert!(last.1.is_none_or(|t| t == last.0));
        assert!(files_present(&out));
        // The real DLL compiles filters without Administrator rights.
        #[cfg(windows)]
        {
            use crate::{Error, Layer, WinDivert};
            let wd = WinDivert::load_from(&out).expect("load downloaded DLL");
            assert!(wd.supports_batch());
            wd.check_filter(
                "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16",
                Layer::Network,
            )
            .unwrap();
            wd.check_filter(
                "!loopback and (event == CONNECT or event == BIND) and (tcp or udp)",
                Layer::Socket,
            )
            .unwrap();
            for (bad, layer) in [
                ("outbound and tcp.DstPort ==", Layer::Network),
                ("tcp.Payload[0] == 1", Layer::Socket),
            ] {
                match wd.check_filter(bad, layer) {
                    Err(Error::Filter { message, pos }) => {
                        assert!(
                            !message.is_empty() && pos as usize <= bad.len(),
                            "{bad:?}: {message} @ {pos}"
                        );
                    }
                    other => panic!("{bad:?} should be rejected, got {other:?}"),
                }
            }
        }
    }
}
