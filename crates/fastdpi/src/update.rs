//! Self-update: fetching signed releases ([`fastdpi::release`]), keeping one
//! ready in the data directory, and putting a new `fastdpi.exe` in place.
//!
//! The background engine (daemon or service) asks GitHub at most once a
//! day whether there is a newer release ([`spawn_checker`]; `auto-update =
//! false` in `config.toml` turns it off). It downloads one, checks its
//! signature and checksum, and keeps it in `<data>\update` ([`Staging`]).
//! The next `fastdpi on` (or the daemon it starts), and the service when it
//! stops, install it after locking the data directory down and checking it
//! again ([`install_staged`]); `fastdpi update` installs one at once.
//!
//! Who may replace the executable ([`judge`]): a process with administrator
//! rights only `%ProgramFiles%\fastdpi\fastdpi.exe`, which only
//! administrators can change, and never a file in a folder other accounts
//! can change (whoever controls that folder could swap what it writes, or
//! have it delete something else); a process without them only a file in
//! such a folder, its own; and only while the file there is still the
//! program that runs, whose version decides what is newer. The running
//! program is renamed to `fastdpi.exe.old` and the new one takes its name
//! ([`replace_exe`]). The old one stays until the new one has started an
//! engine ([`remove_old`]), and is put back if the new one is missing
//! ([`restore_missing`]).

use crate::ctx::Ctx;
use crate::error::Failure;
use fastdpi::release::{self, Release, Version};
use fastdpi_sys::datadir::DataRoot;
use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The folder of the data directory that holds a release ready to install.
pub const UPDATE_DIR: &str = "update";
/// When the last check found out what the latest release is (Unix seconds).
const LAST_CHECK: &str = "last-check";
/// How often the background engine asks for the latest release.
const CHECK_INTERVAL: u64 = 24 * 60 * 60;
/// After the engine starts, before its first check: the network may not be
/// up yet at boot.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(120);
/// How often the background check wakes to see whether a check is due (a
/// failed one is tried again then).
const WAKE_INTERVAL: Duration = Duration::from_secs(60 * 60);

// ----------------------------------------------------------------------
// GitHub
// ----------------------------------------------------------------------

/// An agent with the timeouts of `global`, HTTPS only, that names fastdpi
/// and its version and nothing else.
fn agent(global: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_global(Some(global))
        .https_only(true)
        .user_agent(format!("fastdpi/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// The body at `url`, at most `limit` bytes, with `progress(done, total)`.
fn get(
    agent: &ureq::Agent,
    url: &str,
    limit: u64,
    progress: &mut dyn FnMut(u64, Option<u64>),
) -> anyhow::Result<Vec<u8>> {
    let mut response = agent.get(url).header("Accept", "application/octet-stream").call()?;
    let total = response.body().content_length();
    let mut reader = response.body_mut().with_config().limit(limit).reader();
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    progress(0, total);
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(data),
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                progress(data.len() as u64, total);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// The latest release on GitHub, from its tag; `None` when none is
/// published. The API request is all that is sent, with nothing but
/// fastdpi's version in it.
pub fn latest() -> anyhow::Result<Option<Version>> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", release::REPOSITORY);
    let mut response =
        match agent(Duration::from_secs(60)).get(&url).header("Accept", "application/vnd.github+json").call() {
            Err(ureq::Error::StatusCode(404)) => return Ok(None),
            response => response?,
        };
    let body: serde_json::Value =
        serde_json::from_reader(response.body_mut().with_config().limit(1024 * 1024).reader())?;
    let tag = body["tag_name"].as_str().unwrap_or_default();
    let version =
        Version::from_tag(tag).ok_or_else(|| anyhow::anyhow!("the latest release has an unexpected tag {tag:?}"))?;
    Ok(Some(version))
}

/// A release downloaded and verified: its signed checksums, and an archive
/// that matches them.
pub struct Fetched {
    pub release: Release,
    pub sums: Vec<u8>,
    pub signature: Vec<u8>,
    pub archive: Vec<u8>,
}

/// Downloads release `version` and checks it: `SHA256SUMS` must be signed
/// with one of [`release::RELEASE_KEYS`] and describe that very version,
/// and the archive must match it.
pub fn fetch(version: &Version, progress: &mut dyn FnMut(u64, Option<u64>)) -> anyhow::Result<Fetched> {
    let base = format!("https://github.com/{}/releases/download/v{version}", release::REPOSITORY);
    let agent = agent(Duration::from_secs(600));
    let sums = get(&agent, &format!("{base}/{}", release::SUMS), release::MAX_SUMS, &mut |_, _| {})?;
    let signature = get(&agent, &format!("{base}/{}", release::SIGNATURE), release::MAX_SIGNATURE, &mut |_, _| {})?;
    let found = release::verified_release(&sums, &signature, release::RELEASE_KEYS)?;
    if found.version != *version {
        anyhow::bail!("the signed {} of release v{version} is for version {}", release::SUMS, found.version);
    }
    let archive = get(&agent, &format!("{base}/{}", found.archive), release::MAX_ARCHIVE, progress)?;
    release::check_archive(&found, &archive)?;
    Ok(Fetched { release: found, sums, signature, archive })
}

// ----------------------------------------------------------------------
// The release kept in the data directory
// ----------------------------------------------------------------------

/// `<data>\update`: a release ready to install (its archive, `SHA256SUMS`
/// and signature as downloaded) and the time of the last check. Read and
/// written through [`DataRoot`], never through a link. What is read from
/// it is believed only after its signature and checksum check out, so a
/// file another account put there (before the data directory was locked
/// down) cannot install anything that was not released, nor an older
/// release.
pub struct Staging {
    data: DataRoot,
    dir: PathBuf,
}

/// What [`Staging::inspect`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Staged {
    Nothing,
    /// A signed release newer than this build.
    Ready(Release),
    /// Something that is not, and why: to be deleted.
    Stale(String),
}

impl Staging {
    /// The staging folder of the data directory `root`; with `protected`,
    /// everything read must be changeable by administrators only.
    pub fn open(root: &Path, protected: bool) -> io::Result<Staging> {
        let data = DataRoot::open(root, crate::datadir::LAYOUT.private, protected)?;
        Ok(Staging { dir: root.join(UPDATE_DIR), data })
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.data.read(&self.dir.join(name))
    }

    /// Keeps `fetched` for [`install_staged`], and nothing else: the
    /// signature goes last, so a release is complete once it is there.
    pub fn store(&self, fetched: &Fetched) -> io::Result<()> {
        self.clear()?;
        self.data.write(&self.dir.join(&fetched.release.archive), &fetched.archive)?;
        self.data.write(&self.dir.join(release::SUMS), &fetched.sums)?;
        self.data.write(&self.dir.join(release::SIGNATURE), &fetched.signature)
    }

    /// Whether a signed release newer than `current` is ready, checking
    /// its signature with `keys` and that its archive is there (not its
    /// checksum: [`archive`](Self::archive) does that).
    pub fn inspect(&self, current: &Version, keys: &[&str]) -> Staged {
        let (sums, signature) = match (self.read(release::SUMS), self.read(release::SIGNATURE)) {
            (Ok(Some(sums)), Ok(Some(signature))) => (sums, signature),
            (Ok(None), _) | (_, Ok(None)) => return Staged::Nothing,
            (Err(e), _) | (_, Err(e)) => return Staged::Stale(e.to_string()),
        };
        let found = match release::verified_release(&sums, &signature, keys) {
            Ok(found) => found,
            Err(e) => return Staged::Stale(e.to_string()),
        };
        if found.version <= *current {
            return Staged::Stale(format!("v{} is not newer than this build", found.version));
        }
        match self.data.check_file(&self.dir.join(&found.archive)) {
            Ok(true) => Staged::Ready(found),
            Ok(false) => Staged::Stale(format!("{} is missing", found.archive)),
            Err(e) => Staged::Stale(e.to_string()),
        }
    }

    /// The archive of `found`, read once and checked against its checksum.
    pub fn archive(&self, found: &Release) -> anyhow::Result<Vec<u8>> {
        let archive = self.read(&found.archive)?.ok_or_else(|| anyhow::anyhow!("{} is missing", found.archive))?;
        release::check_archive(found, &archive)?;
        Ok(archive)
    }

    /// Deletes everything kept but the time of the last check.
    pub fn clear(&self) -> io::Result<()> {
        for file in self.data.list(&self.dir)? {
            if !file.file_name().is_some_and(|name| name == LAST_CHECK) {
                self.data.remove(&file)?;
            }
        }
        Ok(())
    }

    pub fn last_check(&self) -> Option<u64> {
        let text = self.read(LAST_CHECK).ok()??;
        std::str::from_utf8(&text).ok()?.trim().parse().ok()
    }

    pub fn record_check(&self, now: u64) -> io::Result<()> {
        self.data.write(&self.dir.join(LAST_CHECK), now.to_string().as_bytes())
    }
}

/// Whether a check is due at `now`, the last one having been at `last`:
/// once a day, and at once when the clock went back.
pub fn check_due(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|last| now < last || now - last >= CHECK_INTERVAL)
}

/// Starts the daily check of the background engine in a thread of its own
/// (see the module docs). `root` is its (locked down) data directory.
pub fn spawn_checker(root: PathBuf, protected: bool) {
    let spawned = std::thread::Builder::new().name("update-check".into()).spawn(move || {
        std::thread::sleep(FIRST_CHECK_DELAY);
        loop {
            if let Err(e) = check_once(&root, protected) {
                tracing::info!("update check: {e:#}");
            }
            std::thread::sleep(WAKE_INTERVAL);
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("cannot start the update check: {e}");
    }
}

/// One round of [`spawn_checker`]: when a check is due, asks for the latest
/// release and keeps it when it is newer. The check counts as done (for a
/// day) once it is known that there is nothing newer, or no release at all,
/// or a newer one is kept; a failed request or download is tried again at
/// the next wake.
fn check_once(root: &Path, protected: bool) -> anyhow::Result<()> {
    let staging = Staging::open(root, protected)?;
    let now = crate::ui::now_unix();
    if !check_due(staging.last_check(), now) {
        return Ok(());
    }
    let current = release::current();
    match staging.inspect(&current, release::RELEASE_KEYS) {
        Staged::Stale(why) => {
            tracing::info!("deleting the downloaded update: {why}");
            staging.clear()?;
        }
        Staged::Ready(_) | Staged::Nothing => {}
    }
    let Some(latest) = latest()? else { return staging.record_check(now).map_err(Into::into) };
    let kept =
        matches!(staging.inspect(&current, release::RELEASE_KEYS), Staged::Ready(found) if found.version == latest);
    if latest > current && !kept {
        let fetched = fetch(&latest, &mut |_, _| {})?;
        staging.store(&fetched)?;
        tracing::info!("fastdpi v{latest} is downloaded and verified; it is installed at the next start");
    }
    staging.record_check(now)?;
    Ok(())
}

/// What `fastdpi status` says about a release kept ready, if there is one
/// and `auto-update` is on.
pub fn ready_note(ctx: &Ctx) -> Option<String> {
    if !ctx.config().ok()?.auto_update {
        return None;
    }
    let staging = Staging::open(&ctx.paths.root, false).ok()?;
    match staging.inspect(&release::current(), release::RELEASE_KEYS) {
        Staged::Ready(found) => Some(format!(
            "fastdpi v{} is downloaded and verified: `fastdpi update` installs it now, otherwise it is installed \
             the next time fastdpi starts",
            found.version
        )),
        _ => None,
    }
}

// ----------------------------------------------------------------------
// Replacing the executable
// ----------------------------------------------------------------------

/// Why this process may not replace its executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It has administrator rights and runs from a folder other accounts
    /// can change.
    ElevatedInUserFolder,
    /// Only administrators can change it, but it is not where fastdpi
    /// installs itself.
    NotInstallDir,
    /// It is fastdpi's own installation, and this process lacks the rights.
    NeedsAdmin,
    /// The file is no longer the program that runs (another update replaced
    /// it): what is newer than this build may be older than that file.
    Replaced,
}

/// Whether a process may replace its executable (see the module docs):
/// `running` when the file is the program this process runs, `exposed` when
/// accounts other than administrators can change it, `in_install_dir` when
/// it is `%ProgramFiles%\fastdpi\fastdpi.exe`, `privileged` when the
/// process has administrator rights.
pub fn judge(running: bool, exposed: bool, in_install_dir: bool, privileged: bool) -> Result<(), Refusal> {
    if !running {
        return Err(Refusal::Replaced);
    }
    match (exposed, in_install_dir, privileged) {
        (true, _, true) => Err(Refusal::ElevatedInUserFolder),
        (true, _, false) => Ok(()),
        (false, false, _) => Err(Refusal::NotInstallDir),
        (false, true, true) => Ok(()),
        (false, true, false) => Err(Refusal::NeedsAdmin),
    }
}

/// The executable this process may replace ([`judge`]), as the system
/// names it (no link on the way).
pub fn target(privileged: bool) -> anyhow::Result<Result<PathBuf, (Refusal, PathBuf)>> {
    use fastdpi_sys::datadir::real_path;
    let exe = real_path(&std::env::current_exe()?)?;
    // Opened and closed at once: it keeps the file from being renamed.
    let running = fastdpi_sys::install::RunningImage::open().is_ok();
    let exposed = fastdpi_sys::fsacl::writable_by_non_admins(&exe)?.is_some();
    let install_dir = crate::install::install_dir().and_then(|dir| real_path(&dir));
    let in_install_dir = match (exe.parent(), install_dir) {
        (Some(dir), Ok(install_dir)) => dir.as_os_str().eq_ignore_ascii_case(install_dir.as_os_str()),
        _ => false,
    };
    Ok(judge(running, exposed, in_install_dir, privileged).map(|()| exe.clone()).map_err(|refusal| (refusal, exe)))
}

/// The failure that explains a [`Refusal`] for `exe`.
pub fn refusal_failure(refusal: &Refusal, exe: &Path) -> Failure {
    let dir = exe.parent().unwrap_or(exe).display();
    match refusal {
        Refusal::ElevatedInUserFolder => Failure::new(format!(
            "fastdpi runs with administrator rights from {dir}, a folder other accounts can change, and does not \
             write there with these rights"
        ))
        .hint(
            "run `fastdpi update` from a terminal without elevation, or install fastdpi into \
             %ProgramFiles%\\fastdpi (see Installing in the README)",
        ),
        Refusal::NotInstallDir => Failure::new(format!(
            "{} is in a folder only administrators can change, but fastdpi updates itself only in \
             %ProgramFiles%\\fastdpi",
            exe.display()
        ))
        .hint("install it with the installer (see Installing in the README), or replace it yourself"),
        Refusal::NeedsAdmin => Failure::needs_admin(format!("update {}", exe.display()).as_str()),
        Refusal::Replaced => Failure::new(format!(
            "{} is no longer the program that is running (another update replaced it?)",
            exe.display()
        ))
        .hint("run the command again: the program there decides what is newer"),
    }
}

/// `fastdpi.exe.old` next to `exe`.
fn old_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    exe.with_file_name(name)
}

/// Replaces the program `exe` (which may be running) with `contents`: they
/// go to a new file next to it, the program is renamed to
/// `fastdpi.exe.old` (a running program cannot be overwritten, but it can
/// be renamed) and the new file takes its name. A failure puts the old
/// program back.
pub fn replace_exe(exe: &Path, contents: &[u8]) -> io::Result<()> {
    let old = old_path(exe);
    match std::fs::remove_file(&old) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(io::Error::new(
                e.kind(),
                format!("{} (an earlier version) is still in use; stop fastdpi and try again", old.display()),
            ));
        }
        _ => {}
    }
    let new = exe.with_file_name(format!(".{}.{}.new", release::EXE, std::process::id()));
    let written = std::fs::File::create_new(&new).and_then(|mut file| {
        io::Write::write_all(&mut file, contents)?;
        file.sync_all()
    });
    let swapped = written.and_then(|()| std::fs::rename(exe, &old)).and_then(|()| {
        std::fs::rename(&new, exe).inspect_err(|_| {
            let _ = std::fs::rename(&old, exe);
        })
    });
    if swapped.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    swapped
}

/// Deletes the `fastdpi.exe.old` an update left next to the running
/// program, once that program, the new one, has started an engine: until
/// then it is the way back. Not from the old program (it may still run from
/// that file), and with administrator rights only from a folder that only
/// administrators can change.
pub fn remove_old(privileged: bool) {
    let Ok(exe) = std::env::current_exe() else { return };
    let old = old_path(&exe);
    if std::fs::symlink_metadata(&old).is_err() || fastdpi_sys::install::RunningImage::open().is_err() {
        return;
    }
    if privileged && !matches!(fastdpi_sys::fsacl::writable_by_non_admins(&exe), Ok(None)) {
        return;
    }
    match std::fs::remove_file(&old) {
        Ok(()) => tracing::info!("deleted {}, the version before this one", old.display()),
        Err(e) => tracing::debug!("cannot delete {}: {e}", old.display()),
    }
}

/// Puts `fastdpi.exe.old` back when there is no `fastdpi.exe` next to it:
/// an update stopped between its two renames (the process was killed)
/// leaves no program under the name. Run at every start, by any copy of the
/// program in that folder (`fastdpi.exe.old` itself included); with
/// administrator rights only in a folder that only administrators can
/// change.
pub fn restore_missing(privileged: bool) {
    let Ok(running) = std::env::current_exe() else { return };
    let name = running.file_name().unwrap_or_default().to_string_lossy();
    let exe = match name.strip_suffix(".old") {
        Some(exe) => running.with_file_name(exe),
        None => running.clone(),
    };
    if let Err(e) = restore(&exe, privileged) {
        tracing::warn!("cannot put {} back: {e}", exe.display());
    }
}

/// [`restore_missing`] for the program `exe`: whether it was put back.
fn restore(exe: &Path, privileged: bool) -> io::Result<bool> {
    let old = old_path(exe);
    if std::fs::symlink_metadata(exe).is_ok() || std::fs::symlink_metadata(&old).is_err() {
        return Ok(false);
    }
    if privileged && !matches!(fastdpi_sys::fsacl::writable_by_non_admins(&old), Ok(None)) {
        return Ok(false);
    }
    std::fs::rename(&old, exe)?;
    tracing::warn!("put {} back: an update did not finish", exe.display());
    Ok(true)
}

/// What [`install_staged`] did.
#[derive(Debug)]
pub enum Installed {
    /// Nothing is ready, or `auto-update` is off.
    Nothing,
    /// This version was installed at this path.
    Done(Version, PathBuf),
    /// A version is ready, but this process may not install it.
    Refused(Version, Refusal, PathBuf),
}

/// Installs the release kept ready, when `auto-update` is on and this
/// process may replace its executable, after checking its signature and
/// checksum again. A release that no longer checks out, or is not newer
/// than this build, is deleted when this process may.
///
/// With administrator rights the data directory must be locked down first
/// ([`Ctx::prepare_data_dir`]): `config.toml` and the release are read only
/// then, and only what administrators alone can change
/// ([`Ctx::protected_data`]). Without them, a data directory that is not
/// (yet) limited to administrators holds nothing to install.
pub fn install_staged(ctx: &Ctx) -> anyhow::Result<Installed> {
    if !ctx.config()?.auto_update {
        return Ok(Installed::Nothing);
    }
    // Looked at only through checked handles, which follow no link.
    let staging = match Staging::open(&ctx.paths.root, ctx.protected_data()) {
        Ok(staging) => staging,
        Err(e) if e.kind() == io::ErrorKind::NotFound || !ctx.privileged() => return Ok(Installed::Nothing),
        Err(e) => return Err(e.into()),
    };
    let found = match staging.inspect(&release::current(), release::RELEASE_KEYS) {
        Staged::Nothing => return Ok(Installed::Nothing),
        Staged::Stale(why) => {
            tracing::info!("deleting the downloaded update: {why}");
            let _ = staging.clear();
            return Ok(Installed::Nothing);
        }
        Staged::Ready(found) => found,
    };
    let exe = match target(ctx.privileged())? {
        Ok(exe) => exe,
        Err((refusal, exe)) => return Ok(Installed::Refused(found.version, refusal, exe)),
    };
    let archive = staging.archive(&found).inspect_err(|_| {
        let _ = staging.clear();
    })?;
    replace_exe(&exe, &release::extract_exe(&archive)?)?;
    let _ = staging.clear();
    tracing::info!("installed fastdpi v{} into {}", found.version, exe.display());
    Ok(Installed::Done(found.version, exe))
}

/// Runs `exe` (a new version just put in place) with `args` in this
/// console and waits for it: its exit code.
pub fn run_new(exe: &Path, args: &[OsString]) -> anyhow::Result<u8> {
    let status = std::process::Command::new(exe)
        .args(args)
        .status()
        .map_err(|e| anyhow::Error::from(e).context(format!("cannot start {}", exe.display())))?;
    Ok(status.code().and_then(|code| u8::try_from(code).ok()).unwrap_or(crate::error::EXIT_ERROR))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::temp_home;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use sha2::{Digest as _, Sha256};
    use std::fs;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    /// A release of `version` signed with `key`, its archive holding `exe`.
    fn fetched(key: &Ed25519KeyPair, version: &str, exe: &[u8]) -> Fetched {
        let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        writer.start_file(release::EXE, zip::write::SimpleFileOptions::default()).unwrap();
        io::Write::write_all(&mut writer, exe).unwrap();
        let archive = writer.finish().unwrap().into_inner();
        let name = release::archive_name(&v(version));
        let sums = format!("{}  {name}\n", hex::encode(Sha256::digest(&archive))).into_bytes();
        let signature = release::sign(key, &sums).into_bytes();
        let found = release::verified_release(&sums, &signature, &[&hex::encode(key.public_key())]).unwrap();
        Fetched { release: found, sums, signature, archive }
    }

    fn key() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn checks_are_daily() {
        assert!(check_due(None, 1_000));
        assert!(!check_due(Some(1_000), 1_000));
        assert!(!check_due(Some(1_000), 1_000 + CHECK_INTERVAL - 1));
        assert!(check_due(Some(1_000), 1_000 + CHECK_INTERVAL));
        // The clock went back: do not wait a day longer.
        assert!(check_due(Some(1_000), 999));
    }

    #[test]
    fn only_the_protected_installation_is_replaced_with_administrator_rights() {
        // Administrator rights: never in a folder others can change.
        assert_eq!(judge(true, true, false, true), Err(Refusal::ElevatedInUserFolder));
        assert_eq!(judge(true, true, true, true), Err(Refusal::ElevatedInUserFolder));
        assert_eq!(judge(true, false, true, true), Ok(()));
        assert_eq!(judge(true, false, false, true), Err(Refusal::NotInstallDir));
        // Without them: a program in a folder of the user's own, not the
        // protected installation (nor another protected folder).
        assert_eq!(judge(true, true, false, false), Ok(()));
        assert_eq!(judge(true, false, true, false), Err(Refusal::NeedsAdmin));
        assert_eq!(judge(true, false, false, false), Err(Refusal::NotInstallDir));
        // A file that is no longer the running program (a newer one, maybe)
        // is never replaced, whoever asks.
        for (exposed, in_install_dir, privileged) in [(false, true, true), (true, false, false)] {
            assert_eq!(judge(false, exposed, in_install_dir, privileged), Err(Refusal::Replaced));
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_test_binary_is_in_a_user_folder() {
        // `target/` is the user's: refused with administrator rights, fine
        // without them.
        let (refusal, exe) = target(true).unwrap().unwrap_err();
        assert_eq!(refusal, Refusal::ElevatedInUserFolder);
        assert!(target(false).unwrap().is_ok_and(|path| path == exe));
        let report = crate::error::report(&refusal_failure(&refusal, &exe).into());
        assert!(report.hint.unwrap().contains("without elevation"), "{}", report.message);
    }

    #[test]
    fn the_running_program_is_renamed_and_replaced() {
        let home = temp_home("update-replace");
        let exe = home.join("fastdpi.exe");
        fs::write(&exe, b"v1").unwrap();
        replace_exe(&exe, b"v2").unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"v2");
        assert_eq!(fs::read(home.join("fastdpi.exe.old")).unwrap(), b"v1");
        // The next update replaces the leftover.
        replace_exe(&exe, b"v3").unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"v3");
        assert_eq!(fs::read(home.join("fastdpi.exe.old")).unwrap(), b"v2");
        assert_eq!(fs::read_dir(&home).unwrap().count(), 2, "no temporary files are left");

        // A leftover that cannot be deleted (still running) stops it first.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            // FILE_SHARE_READ only, as a running program is mapped.
            let held = fs::OpenOptions::new().read(true).share_mode(1).open(home.join("fastdpi.exe.old")).unwrap();
            let err = replace_exe(&exe, b"v4").unwrap_err();
            assert!(err.to_string().contains("still in use"), "{err}");
            assert_eq!(fs::read(&exe).unwrap(), b"v3");
            drop(held);
        }
        // A missing program is an error, and nothing is left behind.
        fs::remove_file(&exe).unwrap();
        assert!(replace_exe(&exe, b"v5").is_err());
        assert!(!exe.exists());
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn an_interrupted_swap_is_undone() {
        let home = temp_home("update-restore");
        let exe = home.join("fastdpi.exe");
        let old = home.join("fastdpi.exe.old");
        // Nothing to do while the program is there, or nothing to put back.
        assert!(!restore(&exe, false).unwrap());
        fs::write(&exe, b"v2").unwrap();
        fs::write(&old, b"v1").unwrap();
        assert!(!restore(&exe, false).unwrap());
        assert_eq!(fs::read(&exe).unwrap(), b"v2");
        // Killed between the renames: the old program takes its name back.
        fs::remove_file(&exe).unwrap();
        assert!(restore(&exe, false).unwrap());
        assert_eq!(fs::read(&exe).unwrap(), b"v1");
        assert!(!old.exists());
        // With administrator rights, not in a folder others can change.
        fs::rename(&exe, &old).unwrap();
        #[cfg(windows)]
        assert!(!restore(&exe, true).unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_staged_release_goes_from_ready_to_installed() {
        let home = temp_home("update-staging");
        let key = key();
        let public = hex::encode(key.public_key());
        let keys = [public.as_str()];
        // No data directory yet: nothing kept ([`install_staged`]).
        let missing = Staging::open(&home.join("missing"), false).err().map(|e| e.kind());
        assert_eq!(missing, Some(io::ErrorKind::NotFound));
        let staging = Staging::open(&home, false).unwrap();
        let current = v("0.1.0");
        assert_eq!(staging.inspect(&current, &keys), Staged::Nothing);
        assert_eq!(staging.last_check(), None);
        staging.record_check(42).unwrap();
        assert_eq!(staging.last_check(), Some(42));

        let release = fetched(&key, "0.2.0", b"MZ new");
        staging.store(&release).unwrap();
        let Staged::Ready(found) = staging.inspect(&current, &keys) else { panic!("not ready") };
        assert_eq!(found.version, v("0.2.0"));
        assert_eq!(release::extract_exe(&staging.archive(&found).unwrap()).unwrap(), b"MZ new");
        // Once that version runs, it is stale; so is it for a newer build.
        assert!(matches!(staging.inspect(&v("0.2.0"), &keys), Staged::Stale(why) if why.contains("not newer")));
        assert!(matches!(staging.inspect(&v("0.3.0"), &keys), Staged::Stale(_)));

        // A newer release replaces it, keeping only the time of the check.
        staging.store(&fetched(&key, "0.3.0", b"MZ newer")).unwrap();
        let Staged::Ready(found) = staging.inspect(&current, &keys) else { panic!("not ready") };
        assert_eq!(found.version, v("0.3.0"));
        assert_eq!(fs::read_dir(home.join(UPDATE_DIR)).unwrap().count(), 4);
        assert_eq!(staging.last_check(), Some(42));

        // Installed: cleared.
        staging.clear().unwrap();
        assert_eq!(staging.inspect(&current, &keys), Staged::Nothing);
        assert_eq!(staging.last_check(), Some(42));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_staged_release_is_believed_only_while_it_checks_out() {
        let home = temp_home("update-stale");
        let key = key();
        let public = hex::encode(key.public_key());
        let keys = [public.as_str()];
        let staging = Staging::open(&home, false).unwrap();
        let current = v("0.1.0");
        let dir = home.join(UPDATE_DIR);
        let release = fetched(&key, "0.2.0", b"MZ new");

        // Signed with a key this build does not know.
        staging.store(&release).unwrap();
        assert!(matches!(staging.inspect(&current, &[]), Staged::Stale(why) if why.contains("does not know")));
        // A changed SHA256SUMS.
        fs::write(dir.join(release::SUMS), [release.sums.as_slice(), b"\n"].concat()).unwrap();
        assert!(matches!(staging.inspect(&current, &keys), Staged::Stale(why) if why.contains("does not verify")));
        // A changed archive passes the cheap look, not the install.
        staging.store(&release).unwrap();
        fs::write(dir.join(&release.release.archive), b"other").unwrap();
        let Staged::Ready(found) = staging.inspect(&current, &keys) else { panic!("not ready") };
        assert!(staging.archive(&found).unwrap_err().to_string().contains("checksum"));
        // A missing archive; a missing signature is no release at all.
        fs::remove_file(dir.join(&release.release.archive)).unwrap();
        assert!(matches!(staging.inspect(&current, &keys), Staged::Stale(why) if why.contains("missing")));
        fs::remove_file(dir.join(release::SIGNATURE)).unwrap();
        assert_eq!(staging.inspect(&current, &keys), Staged::Nothing);
        let _ = fs::remove_dir_all(&home);
    }

    /// Asks GitHub for real (`cargo test -- --ignored`).
    #[test]
    #[ignore = "needs the network"]
    fn the_latest_release_is_signed_and_complete() {
        let latest = latest().unwrap().expect("a published release");
        let fetched = fetch(&latest, &mut |_, _| {}).unwrap();
        assert_eq!(fetched.release.version, latest);
        assert!(release::extract_exe(&fetched.archive).unwrap().starts_with(b"MZ"));
    }
}
