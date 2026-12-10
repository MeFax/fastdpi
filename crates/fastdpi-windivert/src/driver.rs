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
//!
//! Before [`crate::WinDivert::load`] maps the DLL, the files are checked
//! again ([`check_dir`]): both must match the pinned hashes, and for an
//! elevated process ([`Trust::Protected`]) neither they nor any folder above
//! them may be changeable by non-administrators. The checked files stay open
//! without write or delete sharing for as long as the DLL is loaded, so what
//! was verified is what the loader and the kernel get.
//!
//! The folder must be on a local drive: a network (UNC) or device path, or a
//! network drive, is refused before anything there is opened, since even
//! looking would hand an elevated process's credentials to that computer,
//! and its server could give the hash check one file and the loader another.
//! The files are opened through [`fastdpi_sys::datadir::open_outside`]
//! (elevated) or [`open_local`](fastdpi_sys::datadir::open_local): folder by
//! folder from the drive down, each by name inside the one opened before it,
//! none followed, each judged by its handle. The DLL is then loaded by the
//! path the hashed file really has, through folders only administrators can
//! change, while that file is held: no other file can be at that path.
//!
//! Neither the folder nor the files may be junctions, symbolic links or other
//! reparse points, nor may any folder above them: whoever made the link
//! could point it elsewhere. The same goes for the folder the files are
//! installed into or removed from, so an elevated `driver install` never
//! writes, and `driver remove` never deletes, through a link planted in the
//! data directory, nor on another computer.
//!
//! The DLL starts the `WinDivert` driver service that is already registered,
//! whatever file it names (another program's WinDivert, another version),
//! and only registers one for the `.sys` next to it when there is none. So
//! before every `WinDivertOpen`, [`check_service`] requires the registered
//! service to name the verified file next to the DLL, or another file that
//! passes the same checks.

use crate::Error;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File};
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

/// True when both driver files exist in `dir` as plain files; false,
/// without looking, for a folder that is not on a local drive
/// ([`fastdpi_sys::datadir::why_not_local`]). The folder is listed from a
/// handle opened from the volume root down without following anything
/// ([`fastdpi_sys::datadir::list_dir`]): `doctor` and `status` may ask
/// with administrator rights before the data directory is locked down,
/// and a link there could lead to another computer, which would get their
/// credentials. A folder that is, or lies behind, a link holds nothing.
pub fn files_present(dir: &Path) -> bool {
    if fastdpi_sys::datadir::why_not_local(dir).is_some() {
        return false;
    }
    let Ok(Some(entries)) = fastdpi_sys::datadir::list_dir(dir) else { return false };
    [DLL_NAME, SYS_NAME]
        .iter()
        .all(|name| entries.iter().any(|e| e.name.eq_ignore_ascii_case(name) && !e.dir && !e.reparse))
}

/// How far a directory must be trusted before WinDivert is loaded from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Both files must match the pinned hashes.
    Verified,
    /// As [`Verified`](Trust::Verified), and no account other than SYSTEM,
    /// Administrators and TrustedInstaller may be able to change the files,
    /// their folder or any folder above
    /// ([`fastdpi_sys::fsacl::writable_by_non_admins`]). Required in
    /// elevated processes: whoever can swap the DLL runs code as
    /// administrator, and whoever can swap the driver file picks the kernel
    /// driver that is loaded.
    Protected,
}

impl Trust {
    /// [`Protected`](Trust::Protected) in an elevated process,
    /// [`Verified`](Trust::Verified) otherwise.
    pub fn current() -> Trust {
        if fastdpi_sys::admin::is_elevated() { Trust::Protected } else { Trust::Verified }
    }
}

/// Why a directory is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// `WinDivert.dll` or `WinDivert64.sys` is missing.
    Missing,
    /// Non-administrators could change the files (only checked with
    /// [`Trust::Protected`]).
    Exposed(String),
    /// The file differs from the pinned release.
    Mismatch { file: &'static str },
    /// The files or their permissions could not be read.
    Unreadable(String),
    /// The folder, a folder above it or a file is a junction, symbolic
    /// link or other reparse point.
    Link(PathBuf),
    /// The folder is not on a local drive, but a network (UNC) or device
    /// path, or on a network drive: nothing there is looked at. Says why
    /// ([`fastdpi_sys::datadir::why_not_local`]).
    NotLocal(&'static str),
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Missing => write!(f, "{DLL_NAME} or {SYS_NAME} is missing"),
            Rejection::Exposed(how) => write!(f, "not limited to administrators: {how}"),
            Rejection::Mismatch { file } => write!(f, "{file} is not the pinned WinDivert {WINDIVERT_VERSION} release"),
            Rejection::Unreadable(why) => write!(f, "cannot be checked: {why}"),
            Rejection::Link(path) => write!(f, "{} is a link or other reparse point", path.display()),
            Rejection::NotLocal(why) => write!(f, "the folder {why}"),
        }
    }
}

/// The driver files of a checked directory, held open without write or
/// delete sharing, so they cannot be modified, renamed or deleted while the
/// DLL is in use.
pub(crate) struct Pinned {
    /// Where the DLL that was hashed really is (its handle's final path).
    pub(crate) dll: PathBuf,
    /// Where the driver file next to it really is.
    pub(crate) sys: PathBuf,
    pub(crate) files: Vec<File>,
}

/// The WinDivert driver service as Windows has it registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceImage {
    /// The image path the service control manager reports
    /// (`\??\C:\…\WinDivert64.sys`).
    pub registered: String,
    /// The file that path names, when it can be told ([`image_file`]).
    pub file: Option<PathBuf>,
}

/// The registered WinDivert driver service, `None` when there is none.
pub fn service_image() -> io::Result<Option<ServiceImage>> {
    #[cfg(windows)]
    {
        let Some(registered) = fastdpi_sys::service::command_line(fastdpi_sys::service::WINDIVERT_SERVICE)? else {
            return Ok(None);
        };
        let file = image_file(&registered, &fastdpi_sys::install::windows_dir()?);
        Ok(Some(ServiceImage { registered, file }))
    }
    #[cfg(not(windows))]
    Ok(None)
}

/// The file a kernel driver service's image path names: `\??\C:\…` (and
/// `\\?\`, `\DosDevices\`, `\GLOBAL??\`) as the drive path, `\SystemRoot\…`
/// and relative paths (`System32\drivers\…`) below `windows`, the folder
/// Windows runs from, as the kernel resolves them; quotes are removed.
/// `None` for anything else, such as a device path
/// (`\Device\HarddiskVolume3\…`).
pub fn image_file(registered: &str, windows: &Path) -> Option<PathBuf> {
    let text = registered.trim().trim_matches('"');
    let strip = |prefix: &str| {
        text.get(..prefix.len()).filter(|head| head.eq_ignore_ascii_case(prefix)).map(|_| &text[prefix.len()..])
    };
    let on_a_drive = |path: &str| {
        let bytes = path.as_bytes();
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
    };
    for prefix in [r"\??\", r"\\?\", r"\DosDevices\", r"\GLOBAL??\"] {
        if let Some(rest) = strip(prefix) {
            return on_a_drive(rest).then(|| PathBuf::from(rest));
        }
    }
    if let Some(rest) = strip(r"\SystemRoot\") {
        return (!rest.is_empty()).then(|| windows.join(rest));
    }
    if on_a_drive(text) {
        return Some(PathBuf::from(text));
    }
    let relative = !text.is_empty() && !text.starts_with(['\\', '/']) && !text.contains(':');
    relative.then(|| windows.join(text))
}

/// Why the registered WinDivert driver service is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProblem {
    /// The service's image path, as registered.
    pub image: String,
    /// What is wrong with it.
    pub reason: String,
}

impl fmt::Display for ServiceProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the WinDivert driver service is registered for {}, {}", self.image, self.reason)
    }
}

/// Decides whether WinDivert may be opened while the driver service is
/// registered as it is. `WinDivertOpen` starts an existing `WinDivert`
/// service whatever file it names, a driver another program installed
/// included; only a missing service is created from the verified
/// `pinned_sys` next to the DLL. So the service must name `pinned_sys`
/// itself, or a file that passes the same checks under `trust`: the pinned
/// release's hash, no link on the way, and, with [`Trust::Protected`],
/// nobody but administrators able to change it (a driver that is already
/// loaded included: it was loaded from that file).
///
/// Returns that other file held open without write or delete sharing, to
/// be kept until WinDivert is open, so the file the service loads is the
/// one checked.
pub fn check_service(pinned_sys: &Path, trust: Trust) -> Result<Option<File>, ServiceProblem> {
    match service_image() {
        Ok(None) => Ok(None),
        Ok(Some(image)) => judge_service(&image, pinned_sys, trust, SYS_SHA256),
        Err(e) => Err(ServiceProblem {
            image: fastdpi_sys::service::WINDIVERT_SERVICE.into(),
            reason: format!("whose configuration cannot be read ({e})"),
        }),
    }
}

/// [`check_service`] for `image`, with the expected hash as a parameter.
fn judge_service(
    image: &ServiceImage,
    pinned_sys: &Path,
    trust: Trust,
    expected: &str,
) -> Result<Option<File>, ServiceProblem> {
    let problem = |reason: String| ServiceProblem { image: image.registered.clone(), reason };
    let Some(file) = &image.file else {
        return Err(problem("a path fastdpi cannot check".into()));
    };
    let same = |a: &Path, b: &Path| {
        let text =
            |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().to_lowercase();
        text(a) == text(b)
    };
    if same(file, pinned_sys) {
        return Ok(None); // Checked, and held open, with the DLL.
    }
    verify_driver_file(file, trust, expected).map(Some).map_err(|rejection| {
        problem(match rejection {
            Rejection::Missing => "a file that does not exist".into(),
            Rejection::Mismatch { .. } => {
                format!("which is not the WinDivert {WINDIVERT_VERSION} driver fastdpi verifies (another program's?)")
            }
            other => format!("which fastdpi will not use: {other}"),
        })
    })
}

/// Checks one driver file the way [`pin`] checks the files of a directory.
fn verify_driver_file(path: &Path, trust: Trust, expected: &str) -> Result<File, Rejection> {
    if let Some(why) = fastdpi_sys::datadir::why_not_local(path) {
        return Err(Rejection::NotLocal(why));
    }
    let held = open_checked(path, trust)?;
    if !matches_hash(&held, expected)? {
        return Err(Rejection::Mismatch { file: SYS_NAME });
    }
    Ok(held.file)
}

/// Checks `dir` for `trust` and keeps the files open (see [`Pinned`]).
pub(crate) fn pin(dir: &Path, trust: Trust) -> Result<Pinned, Rejection> {
    pin_against(dir, trust, &[(DLL_NAME, DLL_SHA256), (SYS_NAME, SYS_SHA256)])
}

/// [`pin`] with the expected `(file, sha256)` pairs as a parameter.
fn pin_against(dir: &Path, trust: Trust, expected: &[(&'static str, &str)]) -> Result<Pinned, Rejection> {
    // Nothing on another computer is looked at, not even whether it is a
    // link: that alone would give it the credentials of this process.
    if let Some(why) = fastdpi_sys::datadir::why_not_local(dir) {
        return Err(Rejection::NotLocal(why));
    }
    let mut files = Vec::with_capacity(expected.len());
    let mut folder: Option<PathBuf> = None;
    for &(name, hash) in expected {
        // The permissions and contents checked are those of the file that
        // stays open, at the path it really has.
        let held = open_checked(&dir.join(name), trust)?;
        let real = held.path.parent().map(Path::to_path_buf);
        if real.is_none() || folder.as_ref().is_some_and(|folder| Some(folder) != real.as_ref()) {
            return Err(Rejection::Unreadable(format!("{} moved while it was checked", dir.display())));
        }
        folder = real;
        if !matches_hash(&held, hash)? {
            return Err(Rejection::Mismatch { file: name });
        }
        files.push(held.file);
    }
    let folder = folder.ok_or(Rejection::Missing)?;
    Ok(Pinned { dll: folder.join(DLL_NAME), sys: folder.join(SYS_NAME), files })
}

/// Opens `path` for reading while sharing read access only (nobody can
/// write, rename or delete it while the handle is open, and the image
/// loader's own opens still succeed), from the drive down without following
/// anything: [`fastdpi_sys::datadir::open_outside`] for
/// [`Trust::Protected`], which also requires that only administrators can
/// change the file and the folders above it, otherwise
/// [`open_local`](fastdpi_sys::datadir::open_local).
fn open_checked(path: &Path, trust: Trust) -> Result<fastdpi_sys::datadir::LocalFile, Rejection> {
    use fastdpi_sys::datadir::{open_local, open_outside, refused_exposure, refused_link};
    let opened = match trust {
        Trust::Protected => open_outside(path),
        Trust::Verified => open_local(path),
    };
    opened.map_err(|e| {
        if let Some(link) = refused_link(&e) {
            Rejection::Link(link.to_path_buf())
        } else if let Some(exposure) = refused_exposure(&e) {
            Rejection::Exposed(exposure.to_string())
        } else if e.kind() == io::ErrorKind::NotFound {
            Rejection::Missing
        } else {
            Rejection::Unreadable(e.to_string())
        }
    })
}

/// Whether the contents of `held` have the SHA-256 `expected`.
fn matches_hash(held: &fastdpi_sys::datadir::LocalFile, expected: &str) -> Result<bool, Rejection> {
    let mut data = Vec::new();
    (&held.file)
        .take(MAX_ENTRY_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(|e| Rejection::Unreadable(format!("{}: {e}", held.path.display())))?;
    Ok(sha256_hex(&data) == expected)
}

/// Checks `dir` the way [`crate::WinDivert::load`] does under `trust`.
pub fn check_dir(dir: &Path, trust: Trust) -> Result<(), Rejection> {
    pin(dir, trust).map(drop)
}

/// Every directory of [`crate::WinDivert::search_dirs_for`] `trust`, in
/// search order, with the verdict [`crate::WinDivert::load`] reaches under
/// `trust`.
pub fn candidates(extra: Option<&Path>, trust: Trust) -> Vec<(PathBuf, Result<(), Rejection>)> {
    crate::WinDivert::search_dirs_for(extra, trust)
        .into_iter()
        .map(|dir| {
            let verdict = check_dir(&dir, trust);
            (dir, verdict)
        })
        .collect()
}

/// First directory of [`crate::WinDivert::search_dirs_for`] `trust` that
/// [`crate::WinDivert::load`] accepts under `trust`. The engine always runs
/// elevated, so callers preparing it pass [`Trust::Protected`].
pub fn locate(extra: Option<&Path>, trust: Trust) -> Option<PathBuf> {
    crate::WinDivert::search_dirs_for(extra, trust).into_iter().find(|dir| check_dir(dir, trust).is_ok())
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
    refuse_link(dir)?;
    let folder = match fastdpi_sys::datadir::DataRoot::open(dir, &[], false) {
        Ok(folder) => folder,
        Err(_) if !dir.exists() => return Ok(()),
        Err(source) => return Err(DriverError::Io { path: dir.to_path_buf(), source }),
    };
    for name in [DLL_NAME, SYS_NAME] {
        let path = dir.join(name);
        // Through a checked handle: a link put there is deleted itself.
        folder.remove(&path).map_err(|source| DriverError::Io { path, source })?;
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
    refuse_link(dir)?;
    fs::create_dir_all(dir).map_err(|source| DriverError::Io { path: dir.to_path_buf(), source })?;
    write_files(dir, &[(DLL_NAME, &dll), (SYS_NAME, &sys)])
}

/// Fails when `dir` is not on a local drive (nothing there is looked at),
/// or exists and is a junction, symbolic link or other reparse point:
/// files are never written or deleted through one.
fn refuse_link(dir: &Path) -> Result<(), DriverError> {
    let io = |source| DriverError::Io { path: dir.to_path_buf(), source };
    if let Some(why) = fastdpi_sys::datadir::why_not_local(dir) {
        return Err(io(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {why}", dir.display()))));
    }
    match fastdpi_sys::fsacl::is_reparse_point(dir) {
        Ok(false) => Ok(()),
        Ok(true) => Err(io(io::Error::other(
            "the folder is a junction, symbolic link or other reparse point; fastdpi does not follow it",
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(e)),
    }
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

/// Writes every file atomically, so a failure never leaves a truncated
/// driver file behind, and without following links: through
/// [`fastdpi_sys::datadir::DataRoot::write`] (a new file with a random
/// name, renamed over the old one through checked handles), since an
/// elevated install may write into a folder that another account could
/// still change.
fn write_files(dir: &Path, files: &[(&str, &[u8])]) -> Result<(), DriverError> {
    let folder = fastdpi_sys::datadir::DataRoot::open(dir, &[], false)
        .map_err(|source| DriverError::Io { path: dir.to_path_buf(), source })?;
    for (name, data) in files {
        let path = dir.join(name);
        folder.write(&path, data).map_err(|source| DriverError::Io { path, source })?;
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

    /// The stand-in release's files with their real hashes.
    fn standard_hashes() -> [(&'static str, String); 2] {
        [(DLL_NAME, sha256_hex(b"x64 dll")), (SYS_NAME, sha256_hex(b"x64 sys"))]
    }

    fn pin_standard(dir: &Path, trust: Trust) -> Result<Pinned, Rejection> {
        let hashes = standard_hashes();
        pin_against(dir, trust, &[(hashes[0].0, &hashes[0].1), (hashes[1].0, &hashes[1].1)])
    }

    #[test]
    fn matching_files_are_pinned_and_locked() {
        let dir = TempDir::new();
        extract(&standard_release(), &dir.0).unwrap();
        let pinned = pin_standard(&dir.0, Trust::Verified).unwrap();
        assert_eq!(pinned.dll, fastdpi_sys::fsacl::canonical(&dir.0).unwrap().join(DLL_NAME));
        assert_eq!(pinned.files.len(), 2);
        if cfg!(windows) {
            // Held without write or delete sharing.
            assert!(fs::write(dir.0.join(DLL_NAME), b"swapped").is_err());
            assert!(fs::remove_file(dir.0.join(SYS_NAME)).is_err());
            assert!(fs::rename(dir.0.join(DLL_NAME), dir.0.join("moved.dll")).is_err());
            // Reading stays possible (the image loader needs it).
            assert_eq!(fs::read(dir.0.join(DLL_NAME)).unwrap(), b"x64 dll");
        }
        drop(pinned);
        fs::write(dir.0.join(DLL_NAME), b"swapped").unwrap();
    }

    #[test]
    fn changed_or_missing_files_are_rejected() {
        let dir = TempDir::new();
        assert_eq!(pin_standard(&dir.0, Trust::Verified).err(), Some(Rejection::Missing));
        extract(&standard_release(), &dir.0).unwrap();
        fs::write(dir.0.join(SYS_NAME), b"another driver").unwrap();
        assert_eq!(pin_standard(&dir.0, Trust::Verified).err(), Some(Rejection::Mismatch { file: SYS_NAME }));
        // The real pins never match the stand-ins.
        assert_eq!(check_dir(&dir.0, Trust::Verified), Err(Rejection::Mismatch { file: DLL_NAME }));
        let text = Rejection::Mismatch { file: DLL_NAME }.to_string();
        assert!(text.contains(DLL_NAME) && text.contains(WINDIVERT_VERSION), "{text}");
    }

    #[cfg(windows)]
    #[test]
    fn protected_trust_refuses_folders_users_can_write() {
        // The temp folder belongs to the user running the tests. The first
        // folder from the drive down that the user can change is named.
        let dir = TempDir::new();
        extract(&standard_release(), &dir.0).unwrap();
        match pin_standard(&dir.0, Trust::Protected) {
            Err(Rejection::Exposed(how)) => {
                let dll = dir.0.join(DLL_NAME);
                assert!(dll.ancestors().any(|on_the_way| how.ends_with(&*on_the_way.to_string_lossy())), "{how}");
            }
            other => panic!("expected an exposure, got {:?}", other.err()),
        }
        assert!(pin_standard(&dir.0, Trust::Verified).is_ok());
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(windows)]
    #[test]
    fn links_are_neither_loaded_from_nor_written_through() {
        let dir = TempDir::new();
        let real = dir.0.join("real");
        extract(&standard_release(), &real).unwrap();
        let link = dir.0.join("driver");
        junction(&link, &real);
        // Genuine files behind a link are still refused.
        assert_eq!(pin_standard(&link, Trust::Verified).err(), Some(Rejection::Link(link.clone())));
        assert!(Rejection::Link(link.clone()).to_string().contains("link"));
        // Nothing is installed into, or removed from, what the link points to.
        fs::remove_file(real.join(SYS_NAME)).unwrap();
        assert!(matches!(extract(&standard_release(), &link), Err(DriverError::Io { .. })));
        assert!(!real.join(SYS_NAME).exists());
        assert!(matches!(remove_files(&link), Err(DriverError::Io { .. })));
        assert!(real.join(DLL_NAME).exists());
        let _ = fs::remove_dir(&link);
    }

    /// A folder on another computer (or a device path) is refused before
    /// anything is opened: looking at it, a link check included, would hand
    /// an elevated process's credentials to that computer, and its server
    /// could hand the hash check one file and the loader another.
    #[cfg(windows)]
    #[test]
    fn network_and_device_folders_are_refused_before_anything_is_opened() {
        for dir in [
            r"\\attacker.invalid\share\driver",
            r"\\?\UNC\attacker.invalid\share\driver",
            r"\\.\C:\driver",
            r"\\?\GLOBALROOT\Device\Mup\attacker.invalid\share\driver",
        ] {
            let dir = Path::new(dir);
            for trust in [Trust::Verified, Trust::Protected] {
                match pin_standard(dir, trust) {
                    Err(Rejection::NotLocal(why)) => assert!(why.contains("network or device path"), "{why}"),
                    other => panic!("{}: expected a refusal, got {:?}", dir.display(), other.err()),
                }
                let sys = dir.join(SYS_NAME);
                assert!(matches!(verify_driver_file(&sys, trust, SYS_SHA256), Err(Rejection::NotLocal(_))));
            }
            let text = Rejection::NotLocal("is a network or device path").to_string();
            assert!(text.contains("network"), "{text}");
            assert!(!files_present(dir));
            for result in [remove_files(dir), extract(&standard_release(), dir)] {
                match result {
                    Err(DriverError::Io { source, .. }) => {
                        assert!(source.to_string().contains("network or device path"), "{source}")
                    }
                    other => panic!("{}: expected a refusal, got {other:?}", dir.display()),
                }
            }
        }
    }

    /// The files are opened folder by folder from the drive down, each
    /// inside the one before: a link above the folder is refused too, and
    /// the DLL is loaded by the path the opened file really has.
    #[cfg(windows)]
    #[test]
    fn links_above_the_folder_are_refused_and_the_real_path_is_loaded() {
        let dir = TempDir::new();
        let real = dir.0.join("real");
        extract(&standard_release(), &real.join("driver")).unwrap();
        let link = dir.0.join("link");
        junction(&link, &real);
        assert_eq!(pin_standard(&link.join("driver"), Trust::Verified).err(), Some(Rejection::Link(link.clone())));
        let pinned = pin_standard(&real.join("driver"), Trust::Verified).unwrap();
        assert_eq!(pinned.dll, fastdpi_sys::fsacl::canonical(&real.join("driver")).unwrap().join(DLL_NAME));
        assert_eq!(pinned.sys, pinned.dll.with_file_name(SYS_NAME));
        drop(pinned);
        let _ = fs::remove_dir(&link);
    }

    #[test]
    fn service_image_paths_are_resolved_as_the_kernel_does() {
        let windows = Path::new(r"C:\Windows");
        let file = |registered: &str| image_file(registered, windows);
        for (registered, expected) in [
            (r"\??\C:\ProgramData\fastdpi\driver\WinDivert64.sys", r"C:\ProgramData\fastdpi\driver\WinDivert64.sys"),
            (r#""\??\D:\Tools\x64\WinDivert64.sys""#, r"D:\Tools\x64\WinDivert64.sys"),
            (r"\\?\C:\a\WinDivert64.sys", r"C:\a\WinDivert64.sys"),
            (r"\DosDevices\C:\a\WinDivert64.sys", r"C:\a\WinDivert64.sys"),
            (r"\systemroot\System32\drivers\WinDivert64.sys", r"C:\Windows\System32\drivers\WinDivert64.sys"),
            (r"System32\drivers\WinDivert64.sys", r"C:\Windows\System32\drivers\WinDivert64.sys"),
            (r"C:\a\WinDivert64.sys", r"C:\a\WinDivert64.sys"),
        ] {
            assert_eq!(file(registered).as_deref(), Some(Path::new(expected)), "{registered}");
        }
        for registered in [
            r"\Device\HarddiskVolume3\a\WinDivert64.sys",
            r"\??\UNC\server\share\WinDivert64.sys",
            r"\??\",
            r"\SystemRoot\",
            r"\\server\share\WinDivert64.sys",
            "",
        ] {
            assert_eq!(file(registered), None, "{registered}");
        }
    }

    #[test]
    fn a_driver_service_for_another_file_is_only_used_when_that_file_checks_out() {
        let dir = TempDir::new();
        let pinned = dir.0.join("pinned").join(SYS_NAME);
        let other = dir.0.join("other").join(SYS_NAME);
        for (path, data) in [(&pinned, &b"x64 sys"[..]), (&other, b"x64 sys")] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        }
        let expected = sha256_hex(b"x64 sys");
        let image = |path: &Path| {
            let registered = format!(r"\??\{}", path.display());
            ServiceImage { file: image_file(&registered, Path::new(r"C:\Windows")), registered }
        };
        let judge = |path: &Path, trust| judge_service(&image(path), &pinned, trust, &expected);

        // The verified file next to the DLL: nothing more to check.
        assert!(judge(&pinned, Trust::Verified).unwrap().is_none());
        // A genuine copy elsewhere is fine, and stays as checked while held.
        let held = judge(&other, Trust::Verified).unwrap().expect("held open");
        assert!(fs::write(&other, b"swapped").is_err(), "nobody can change it while it is held");
        drop(held);
        // Not for an elevated engine when other accounts could change it
        // (the temp folder belongs to the user running the tests).
        let err = judge(&other, Trust::Protected).unwrap_err();
        assert!(err.reason.contains("not limited to administrators"), "{err}");
        // Another driver, or none at all, is never started.
        fs::write(&other, b"another WinDivert version").unwrap();
        let err = judge(&other, Trust::Verified).unwrap_err();
        assert!(err.to_string().contains(&format!("not the WinDivert {WINDIVERT_VERSION} driver")), "{err}");
        assert!(err.to_string().contains(&other.display().to_string()), "{err}");
        let err = judge(&dir.0.join("missing").join(SYS_NAME), Trust::Verified).unwrap_err();
        assert!(err.reason.contains("does not exist"), "{err}");
        let device = ServiceImage { registered: r"\Device\HarddiskVolume9\WinDivert64.sys".into(), file: None };
        let err = judge_service(&device, &pinned, Trust::Verified, &expected).unwrap_err();
        assert!(err.reason.contains("cannot check"), "{err}");
        // The message tells the user what to do.
        let text = crate::Error::ForeignDriver { problem: err }.to_string();
        assert!(text.contains("fastdpi driver remove"), "{text}");
    }

    #[cfg(windows)]
    #[test]
    fn a_driver_service_reached_through_a_link_is_refused() {
        let dir = TempDir::new();
        let real = dir.0.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join(SYS_NAME), b"x64 sys").unwrap();
        let link = dir.0.join("link");
        junction(&link, &real);
        let registered = format!(r"\??\{}", link.join(SYS_NAME).display());
        let image = ServiceImage { file: image_file(&registered, Path::new(r"C:\Windows")), registered };
        let err = judge_service(&image, &dir.0.join(SYS_NAME), Trust::Verified, &sha256_hex(b"x64 sys")).unwrap_err();
        assert!(err.reason.contains("link"), "{err}");
        let _ = fs::remove_dir(&link);
    }

    #[cfg(windows)]
    #[test]
    fn the_registered_driver_service_can_be_read() {
        // Whatever this machine has registered, reading it works and a
        // registered image resolves to a file path.
        if let Some(image) = service_image().unwrap() {
            assert!(image.file.is_some(), "{image:?}");
        }
    }

    #[test]
    fn candidates_report_every_search_dir() {
        let dir = TempDir::new();
        let listed = candidates(Some(&dir.0), Trust::Verified);
        assert_eq!(listed.last().map(|(d, v)| (d.clone(), v.clone())), Some((dir.0.clone(), Err(Rejection::Missing))));
        assert_eq!(listed.len(), crate::WinDivert::search_dirs_for(Some(&dir.0), Trust::Verified).len());
        assert_eq!(locate(Some(&dir.0), Trust::Verified).filter(|found| *found == dir.0), None);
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
