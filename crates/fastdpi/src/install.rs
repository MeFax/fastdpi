//! Where the service binary lives, and the checks behind the warnings about
//! running elevated from a folder that other accounts can change.
//!
//! An elevated or SYSTEM process whose executable (or a DLL next to it)
//! can be replaced by a standard user hands that user its rights. The
//! service therefore runs a copy in `%ProgramFiles%\fastdpi`, which only
//! administrators can change, and every check here reads the ACLs
//! ([`fastdpi_sys::fsacl::writable_by_non_admins`]) instead of trusting a
//! path's name.

use crate::ctx::Ctx;
use crate::error::Failure;
use fastdpi_sys::fsacl::{self, Exposure};
use fastdpi_sys::install::RunningImage;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Folder under `%ProgramFiles%` that the service binary is copied into.
pub const INSTALL_DIR_NAME: &str = "fastdpi";
/// File name of the installed binary.
pub const EXE_NAME: &str = "fastdpi.exe";

/// How often removing a binary that is still mapped is retried, and how
/// long apart (a service that just stopped can hold its image a moment).
const REMOVE_RETRIES: u32 = 10;
const REMOVE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// `%ProgramFiles%\fastdpi`.
pub fn install_dir() -> io::Result<PathBuf> {
    Ok(fastdpi_sys::install::program_files()?.join(INSTALL_DIR_NAME))
}

/// Copies the file at `source`, as `read` reads it, to `dir\fastdpi.exe`,
/// creating `dir`. The bytes go to a temporary file that is then renamed,
/// so a failure never leaves a truncated binary; alternate streams (the
/// downloaded-from-the-internet mark) are not copied. Nothing is copied
/// when `source` already is that file. Returns the installed path.
pub fn place_binary(source: &Path, read: impl FnOnce() -> io::Result<Vec<u8>>, dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let target = dir.join(EXE_NAME);
    if same_file(source, &target) {
        return Ok(target);
    }
    let data = read()?;
    let temp = dir.join(format!(".{EXE_NAME}.{}.tmp", std::process::id()));
    if let Err(e) = fs::write(&temp, &data).and_then(|()| fs::rename(&temp, &target)) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok(target)
}

/// Copies the running executable to `dir\fastdpi.exe` (see
/// [`place_binary`]): the image this process runs, which the administrator
/// agreed to run, read from a handle that keeps it in place
/// ([`RunningImage`]). Whatever is at the path it was started from may be
/// another file by now, put there by any account that can write the folder.
pub fn place_running_binary(dir: &Path) -> io::Result<PathBuf> {
    let image = RunningImage::open()?;
    let read = || {
        let mut data = Vec::new();
        image.file().read_to_end(&mut data)?;
        Ok(data)
    };
    place_binary(image.path(), read, dir)
}

/// True when both paths name the same file, as the system resolves them
/// without following any link ([`fastdpi_sys::datadir::real_path`]): this
/// runs elevated, and the running binary may lie in a folder another
/// account controls. A path through a link is not the same file (the
/// removal then finds out by trying).
fn same_file(a: &Path, b: &Path) -> bool {
    use fastdpi_sys::datadir::real_path;
    matches!((real_path(a), real_path(b)), (Ok(a), Ok(b)) if a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
}

/// What [`remove_binary`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// There was no installed binary.
    Absent,
    Removed,
    /// The binary is in use (it is this very process, for example): it was
    /// renamed out of the way and is deleted at the next reboot.
    AtReboot(PathBuf),
}

/// Removes `dir\fastdpi.exe` and the `fastdpi.exe.old` an update left next
/// to it, then `dir` if that leaves it empty.
pub fn remove_binary(dir: &Path) -> io::Result<Removal> {
    let target = dir.join(EXE_NAME);
    // What an update left behind ([`crate::update::replace_exe`]).
    let old = dir.join(format!("{EXE_NAME}.old"));
    if !target.exists() && !old.exists() {
        return Ok(Removal::Absent);
    }
    let running = std::env::current_exe().is_ok_and(|exe| same_file(&exe, &target));
    let mut parked = None;
    for (index, path) in [&target, &old].into_iter().enumerate() {
        if !path.exists() || (!(running && path == &target) && remove_retrying(path)?) {
            continue;
        }
        // A mapped image cannot be deleted, but it can be renamed: the name
        // is free for a reinstall at once, and the reboot deletes only the
        // old copy, never a newer binary installed under the same name.
        let park = dir.join(format!(".{EXE_NAME}.{}.{index}.old", std::process::id()));
        fs::rename(path, &park)?;
        fastdpi_sys::install::delete_at_reboot(&park)?;
        parked = Some(park);
    }
    match parked {
        None => {
            let _ = fs::remove_dir(dir);
            Ok(Removal::Removed)
        }
        Some(park) => {
            // Deleted at the reboot as well if nothing else is in it by then.
            let _ = fastdpi_sys::install::delete_at_reboot(dir);
            Ok(Removal::AtReboot(park))
        }
    }
}

/// Deletes `path`, trying again for a while when it is in use (a service
/// that just stopped can hold its image a moment): `false` when it still is.
fn remove_retrying(path: &Path) -> io::Result<bool> {
    let mut attempts = 0;
    loop {
        match fs::remove_file(path) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && attempts < REMOVE_RETRIES => {
                attempts += 1;
                std::thread::sleep(REMOVE_RETRY_DELAY);
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

/// Creates `%ProgramFiles%\fastdpi` with the administrators-only DACL of the
/// data directory, and returns it. Nothing may have been planted in it:
/// Program Files must not let other accounts create entries (or one could
/// have created the folder first, with a DLL inside), and a folder that
/// already exists must already be limited to administrators. Requires
/// elevation.
pub fn prepare_install_dir() -> anyhow::Result<PathBuf> {
    let program_files = fastdpi_sys::install::program_files()
        .map_err(|e| Failure::new(format!("cannot locate the Program Files folder: {e}")))?;
    require_protected(&program_files)?;
    let dir = program_files.join(INSTALL_DIR_NAME);
    if dir.exists() {
        require_protected(&dir)?;
    }
    fs::create_dir_all(&dir).map_err(|e| Failure::new(format!("cannot create {}: {e}", dir.display())))?;
    fsacl::secure_dir(&dir)
        .map_err(|e| Failure::new(format!("cannot restrict {} to administrators: {e}", dir.display())))?;
    Ok(dir)
}

/// Fails unless only administrators can change `path`, its folder and the
/// folders above (and, for a folder, create entries in it).
pub fn require_protected(path: &Path) -> anyhow::Result<()> {
    match fsacl::writable_by_non_admins(path) {
        Ok(None) => Ok(()),
        Ok(Some(exposure)) => Err(Failure::new(format!(
            "refusing to install the service: {} is not limited to administrators ({exposure})",
            path.display()
        ))
        .hint("a service running as SYSTEM may only run files that administrators alone can change")
        .into()),
        Err(e) => Err(Failure::new(format!("cannot check who can change {}: {e}", path.display())).into()),
    }
}

/// How the running executable could be changed by non-administrators, if
/// it can (`None` also when that cannot be determined, e.g. off Windows).
pub fn exe_exposure() -> Option<Exposure> {
    let exe = std::env::current_exe().ok()?;
    fsacl::writable_by_non_admins(&exe).ok().flatten()
}

/// What makes running this binary with administrator rights unsafe: the
/// executable can be changed by other accounts, whose programs could then
/// take over those rights; or a `--home` data directory (profiles and
/// plugins) can, which the elevated process locks down first, or refuses
/// when a folder above it lets other accounts replace it
/// ([`Ctx::prepare_data_dir`]).
pub fn elevated_location_warnings(ctx: &Ctx) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(exposure) = exe_exposure() {
        warnings.push(format!(
            "fastdpi runs with administrator rights from a folder other accounts can change ({exposure}); \
             move it to %ProgramFiles%\\fastdpi (see Installing in the README) or use `fastdpi service install`"
        ));
    }
    // Before the data directory is locked down: judged without following
    // anything (a missing root, or one reached through a link, is an
    // error here, and refused by the lockdown).
    if ctx.home_explicit()
        && let Ok(Some(exposure)) = fsacl::writable_by_non_admins(&ctx.paths.root)
    {
        let next = if matches!(fsacl::ancestors_writable_by_non_admins(&ctx.paths.root), Ok(None)) {
            "fastdpi restricts it to administrators before it runs with their rights (change it from an elevated \
             terminal afterwards)"
        } else {
            "fastdpi refuses to run with administrator rights from it, because other accounts could put another \
             folder in its place"
        };
        warnings.push(format!(
            "the data directory {} can be changed by other accounts ({exposure}); {next}",
            ctx.paths.root.display()
        ));
    }
    warnings
}

/// Prints [`elevated_location_warnings`] before something runs elevated.
pub fn warn_if_unsafe_location(ctx: &Ctx) {
    for warning in elevated_location_warnings(ctx) {
        crate::ui::warning(warning);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::temp_home;

    #[test]
    fn binaries_are_copied_atomically_and_only_once() {
        let home = temp_home("install");
        let source = home.join("downloaded.exe");
        fs::write(&source, b"binary v1").unwrap();
        let dir = home.join("Program Files").join(INSTALL_DIR_NAME);

        let installed = place_binary(&source, || fs::read(&source), &dir).unwrap();
        assert_eq!(installed, dir.join(EXE_NAME));
        assert_eq!(fs::read(&installed).unwrap(), b"binary v1");
        // An existing copy is replaced; no temporary files stay behind.
        fs::write(&source, b"binary v2").unwrap();
        place_binary(&source, || fs::read(&source), &dir).unwrap();
        assert_eq!(fs::read(&installed).unwrap(), b"binary v2");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // Installing the installed copy is a no-op.
        assert_eq!(place_binary(&installed, || fs::read(&installed), &dir).unwrap(), installed);
        assert_eq!(fs::read(&installed).unwrap(), b"binary v2");

        // With what an update left next to it.
        fs::write(dir.join("fastdpi.exe.old"), b"binary v1").unwrap();
        assert_eq!(remove_binary(&dir).unwrap(), Removal::Removed);
        assert!(!dir.exists(), "the empty folder goes too");
        assert_eq!(remove_binary(&dir).unwrap(), Removal::Absent);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn removal_keeps_a_folder_with_other_files() {
        let home = temp_home("uninstall");
        let dir = home.join(INSTALL_DIR_NAME);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(EXE_NAME), b"binary").unwrap();
        fs::write(dir.join("notes.txt"), b"mine").unwrap();
        assert_eq!(remove_binary(&dir).unwrap(), Removal::Removed);
        assert!(dir.join("notes.txt").is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_sources_fail_without_leftovers() {
        let home = temp_home("install-missing");
        let dir = home.join(INSTALL_DIR_NAME);
        let missing = home.join("nope.exe");
        assert!(place_binary(&missing, || fs::read(&missing), &dir).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(windows)]
    #[test]
    fn user_writable_locations_are_refused() {
        // A copy in the temp folder belongs to the user running the tests:
        // exactly the layout that must never become a SYSTEM service.
        let home = temp_home("install-exposed");
        let installed = place_running_binary(&home.join(INSTALL_DIR_NAME)).unwrap();
        let err = require_protected(&installed).unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.starts_with("refusing to install the service"), "{}", report.message);
        assert!(
            report.message.contains(&home.file_name().unwrap().to_string_lossy().into_owned()),
            "{}",
            report.message
        );
        assert!(require_protected(&home.join("missing.exe")).is_err());

        // System binaries pass, and Program Files admits no planted folders.
        let windows = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        require_protected(&windows.join("System32").join("svchost.exe")).unwrap();
        require_protected(&fastdpi_sys::install::program_files().unwrap()).unwrap();
        let _ = fs::remove_dir_all(&home);
    }

    /// The environment variable that makes [`swap_then_install`] run, and
    /// names the folder it installs to.
    #[cfg(windows)]
    const SWAP_DIR: &str = "FASTDPI_TEST_SWAP_DIR";
    #[cfg(windows)]
    const DECOY: &[u8] = b"not the program that is running";

    /// Run by [`a_replaced_executable_is_never_installed`] in a copy of this
    /// test binary: moves that copy away while it runs, puts another file at
    /// its path, then installs "the running binary".
    #[cfg(windows)]
    #[test]
    #[ignore = "run by a_replaced_executable_is_never_installed"]
    fn swap_then_install() {
        let Some(dir) = std::env::var_os(SWAP_DIR) else { return };
        let exe = std::env::current_exe().unwrap();
        let size = fs::metadata(&exe).unwrap().len();
        fs::rename(&exe, exe.with_extension("moved")).unwrap();
        fs::write(&exe, DECOY).unwrap();
        // Refusing is fine; installing anything but the running image is not.
        if let Ok(installed) = place_running_binary(Path::new(&dir)) {
            let copy = fs::read(installed).unwrap();
            assert_ne!(copy, DECOY, "the file put in place of the running binary was installed");
            assert_eq!(copy.len() as u64, size);
        }
    }

    /// `service install` copies the binary that is running, which the
    /// administrator agreed to run, never whatever has since been put at
    /// its path: from a folder other accounts can change, that would make
    /// their program a SYSTEM service.
    #[cfg(windows)]
    #[test]
    fn a_replaced_executable_is_never_installed() {
        let home = temp_home("install-swap");
        let copy = home.join("fastdpi-tests.exe");
        fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let output = std::process::Command::new(&copy)
            .args(["--ignored", "--exact", "install::tests::swap_then_install", "--nocapture"])
            .env(SWAP_DIR, home.join("installed"))
            .output()
            .unwrap();
        let log = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(), "{log}");
        assert!(log.contains("1 passed"), "{log}");
        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(windows)]
    #[test]
    fn running_from_the_build_folder_is_flagged() {
        // The test binary lives in the user's target folder.
        assert!(exe_exposure().is_some());
        let home = temp_home("warnings");
        let ctx = crate::server::tests::test_ctx(&home, "unused");
        let warnings = elevated_location_warnings(&ctx);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("%ProgramFiles%\\fastdpi"), "{}", warnings[0]);
        assert!(warnings[1].contains("data directory"), "{}", warnings[1]);
        let _ = fs::remove_dir_all(&home);
    }
}
