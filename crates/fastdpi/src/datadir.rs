//! The data directory as the elevated engine uses it.
//!
//! [`Ctx::prepare_data_dir`](crate::ctx::Ctx::prepare_data_dir) locks the
//! data directory down before anything elevated uses it
//! ([`fastdpi_sys::datadir::secure`]): links planted in it are removed,
//! other accounts may only read its public part, and `state` and `logs`
//! (which name the hosts users connect to) are readable by SYSTEM and
//! administrators only. That includes a directory chosen with `--home`
//! (or, without administrator rights, `FASTDPI_HOME`), which is refused
//! instead when a folder above it lets other accounts replace it, or when
//! it holds anything but a data directory's files ([`foreign_entries`]). A
//! quarantine folder, or anything below one, is never a data directory
//! ([`refuse_quarantine`]).
//!
//! [`EngineFiles`] then checks every file before the engine gets it: the
//! configuration, every user profile, a profile file given with
//! `--profile-file` (outside the data directory: only administrators may be
//! able to change it, its folder or any folder above), the plugins and host
//! lists the profile names, the learned state and the folders for logs and
//! the driver. The engine reads list files, profiles (their `extends` bases
//! and a `--profile-file` included) and plugins through
//! [`EngineFiles::engine_paths`] and [`EngineFiles::store`], which open each
//! file once, check that handle and read from it
//! ([`EngineFiles::read_file`]): nothing swapped in after a check is read
//! or run, and a file outside the data directory must be on a local drive
//! (no network path, which would hand the engine's credentials to that
//! server).
//! Nothing may be reached through a link or another reparse point, and in
//! an elevated process (or the service) nothing may be changeable by other
//! accounts either.
//!
//! An elevated process (or the service) reads nothing from the data
//! directory plainly, not even before it is locked down: its
//! configuration, profiles, plugins and lists come through
//! [`checked_paths`] ([`Ctx::store`](crate::ctx::Ctx::store),
//! [`Ctx::config`](crate::ctx::Ctx::config)), which opens no file and
//! lists no folder through a link, so a link a standard user planted in a
//! directory they created first (`%ProgramData%` lets them) cannot lead it
//! to another computer, which would hand that server the administrator's
//! (or the machine's) credentials. Commands that start an engine lock the
//! directory down first and read only then.

use crate::ctx::Ctx;
use crate::error::Failure;
use fastdpi_config::{GeneralConfig, Paths, Profile, ProfileStore};
use fastdpi_sys::datadir::{DataRoot, Layout};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The data directory's subdirectories, and those only administrators may
/// read.
pub const LAYOUT: Layout<'static> =
    Layout { dirs: &["profiles", "plugins", "lists", "state", "logs", "driver"], private: &["state", "logs"] };

/// True for a name that belongs at the top of a data directory: the
/// [`LAYOUT`] folders, `config.toml`, the daemon's start-failure record,
/// the folder of a downloaded update ([`crate::update::UPDATE_DIR`]),
/// the quarantine folders of a rebuild ([`fastdpi_sys::datadir::is_quarantine`])
/// and the temporary files of a write that was interrupted
/// (`.<name>.<…>.tmp`).
pub fn is_data_dir_entry(name: &std::ffi::OsStr) -> bool {
    let text = name.to_string_lossy();
    let known =
        LAYOUT.dirs.iter().copied().chain(["config.toml", crate::host::START_ERROR_FILE, crate::update::UPDATE_DIR]);
    known.into_iter().any(|known| text.eq_ignore_ascii_case(known))
        || fastdpi_sys::datadir::is_quarantine(name)
        || (text.starts_with('.') && text.to_ascii_lowercase().ends_with(".tmp"))
}

/// True when neither `root` nor any folder above it is a junction, symbolic
/// link or other reparse point, looked at from the top down without
/// following any, each folder opened by its name inside the one before it
/// ([`fastdpi_sys::fsacl::link_above`]); a missing root is plain, one off a
/// local drive is not. A link a standard user planted there could lead a
/// process with administrator rights to another computer, which would get
/// its credentials; what such a process then does with `root` goes through
/// handles too ([`quarantine_folders`], the checked reads, the lockdown),
/// which refuse a link that appears meanwhile.
pub fn plain_root(root: &Path) -> bool {
    matches!(fastdpi_sys::fsacl::link_above(root), Ok(None))
        && !matches!(fastdpi_sys::fsacl::is_reparse_point(root), Ok(true))
}

/// [`refuse_remote_root`], then [`refuse_quarantine`]: the first thing
/// every command, the daemon and the service do with the data directory.
pub fn refuse_root(root: &Path, privileged: bool) -> anyhow::Result<()> {
    refuse_remote_root(root, privileged)?;
    refuse_quarantine(root)
}

/// Refuses `root` as the data directory of a process with administrator
/// rights (`privileged`: elevated, or the service) unless it is a full
/// path on a local drive ([`fastdpi_sys::datadir::why_not_local`], decided
/// from the path alone): opening anything on another computer, even to
/// look for links, would sign in to it with the administrator's (or the
/// machine's) credentials.
pub fn refuse_remote_root(root: &Path, privileged: bool) -> anyhow::Result<()> {
    if privileged && let Some(why) = fastdpi_sys::datadir::why_not_local(root) {
        return Err(Failure::new(format!(
            "refusing to use {} as the data directory with administrator rights: it {why}",
            root.display()
        ))
        .hint(
            "fastdpi with administrator rights only uses a data directory on a local drive: opening one on another \
             computer would sign in to it with this account's (or, for the service, the machine's) credentials; \
             point --home at a local folder, or leave it out to use %ProgramData%\\fastdpi",
        )
        .into());
    }
    Ok(())
}

/// Refuses `root` as the data directory when it is a quarantine folder or
/// lies in one ([`fastdpi_sys::datadir::quarantine_on_path`]), named so
/// either as given or as the system resolves it (a short 8.3 name on the
/// way may hide the name): fastdpi never loads what a rebuild left out
/// because another account could have planted it.
///
/// This runs first in every command, elevated ones and the service
/// included, before the data directory is locked down, so the path is
/// resolved without following anything
/// ([`fastdpi_sys::datadir::real_path`]): folder by folder from the volume
/// root, each opened by name inside the one before it, never through a
/// path, and the long names taken from those handles. A link swapped in
/// meanwhile is not followed (one through `\RPC Control` could lead to
/// another computer, which would get the credentials of whoever
/// resolves it). A root that is or lies behind a link, or is not on a
/// local drive, is not resolved at all: everything that reads or locks
/// down the data directory refuses it anyway.
pub fn refuse_quarantine(root: &Path) -> anyhow::Result<()> {
    use fastdpi_sys::datadir::quarantine_on_path;
    let resolved = fastdpi_sys::datadir::real_path(root).ok();
    let Some(folder) = quarantine_on_path(root).or_else(|| resolved.as_deref().and_then(quarantine_on_path)) else {
        return Ok(());
    };
    Err(Failure::new(format!(
        "refusing to use {} as the data directory: {} is a quarantine folder, which holds files fastdpi left out \
         of a data directory because another account could have planted them, and fastdpi never loads anything \
         from one",
        root.display(),
        folder.display()
    ))
    .hint(
        "point --home at a data directory of its own, or leave it out to use %ProgramData%\\fastdpi; review what \
         the quarantine folder holds from an elevated terminal, copy back (do not move) only files you recognize, \
         then delete it",
    )
    .into())
}

/// What to do about a quarantine folder (see [`quarantine_folders`]).
pub const QUARANTINE_ADVICE: &str = "Review what is in it from an elevated terminal; copy back (do not move) only \
     files you recognize, then delete the folder";

/// The quarantine folders at the top of `root`, sorted: what rebuilding
/// the data directory left out because another account could have planted
/// it ([`fastdpi_sys::datadir::Secured::quarantined`]). Listing the root
/// needs no elevation; what is inside is for administrators only.
pub fn quarantine_folders(root: &Path) -> Vec<PathBuf> {
    // Listed from a handle of the root, opened from the volume root down
    // without following anything ([`fastdpi_sys::datadir::list_dir`]): a
    // root that is, or lies behind, a link holds no quarantine of
    // fastdpi's, and one swapped in meanwhile is not followed.
    let Ok(Some(entries)) = fastdpi_sys::datadir::list_dir(root) else { return Vec::new() };
    let mut folders: Vec<PathBuf> = entries
        .into_iter()
        .filter(|e| fastdpi_sys::datadir::is_quarantine(&e.name) && e.dir && !e.reparse)
        .map(|e| root.join(e.name))
        .collect();
    folders.sort();
    folders
}

/// A warning about the quarantine folders of `root`, if there are any.
pub fn quarantine_warning(root: &Path) -> Option<String> {
    let folders = quarantine_folders(root);
    let first = folders.first()?;
    let more = match folders.len() {
        1 => String::new(),
        n => format!(" (and {} more)", n - 1),
    };
    Some(format!(
        "{}{more} holds files that fastdpi quarantined when it rebuilt the data directory: another account \
         could have planted them, and fastdpi does not use them",
        first.display()
    ))
}

/// Says that locking the data directory down moved aside what stood where
/// it belongs, a file or link another account owns
/// ([`fastdpi_sys::datadir::Secured::moved_aside`]): on the console and, at
/// error level, in the log, which is all a daemon or the service leaves
/// behind.
pub fn report_moved_root(moved: &fastdpi_sys::datadir::Quarantined) {
    tracing::error!(
        "moved {} aside to {} ({}): another account put it where the data directory belongs, so fastdpi made a \
         new data directory in its place",
        moved.path.display(),
        moved.moved_to.display(),
        moved.reason
    );
    crate::ui::warning(format!(
        "moved {} aside to {}: {}, not a data directory, and would have stopped fastdpi from starting; a new \
         one took its place. Review it from an elevated terminal, then delete it (deleting a link does not touch \
         what it points to)",
        moved.path.display(),
        moved.moved_to.display(),
        moved.reason
    ));
}

/// The entries at the top of `root` that are not part of a data directory
/// ([`is_data_dir_entry`]), sorted; none when `root` does not exist.
/// Listed from a handle of the root opened from the volume root down
/// without following anything ([`fastdpi_sys::datadir::list_dir`]): a root
/// that is, or lies behind, a link is an error, never listed.
pub fn foreign_entries(root: &Path) -> std::io::Result<Vec<String>> {
    let Some(entries) = fastdpi_sys::datadir::list_dir(root)? else { return Ok(Vec::new()) };
    let mut foreign: Vec<String> = entries
        .into_iter()
        .filter(|entry| !is_data_dir_entry(&entry.name))
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .collect();
    foreign.sort();
    Ok(foreign)
}

/// Checked access to what the engine loads from the data directory.
#[derive(Debug, Clone)]
pub struct EngineFiles {
    data: Arc<DataRoot>,
    paths: Paths,
}

impl EngineFiles {
    /// Checks the data root of `ctx`: no link on its path, and, when
    /// [`Ctx::protected_data`], limited to administrators.
    pub fn open(ctx: &Ctx) -> anyhow::Result<EngineFiles> {
        Self::open_at(&ctx.paths, ctx.protected_data())
    }

    pub fn open_at(paths: &Paths, protected: bool) -> anyhow::Result<EngineFiles> {
        refuse_root(&paths.root, protected)?;
        let data = DataRoot::open(&paths.root, LAYOUT.private, protected).map_err(|e| unusable(&paths.root, &e))?;
        Ok(EngineFiles { data: Arc::new(data), paths: paths.clone() })
    }

    /// `config.toml`, checked (defaults when it does not exist).
    pub fn config(&self) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        match self.data.read(&path).map_err(|e| unusable(&path, &e))? {
            None => Ok(GeneralConfig::default()),
            Some(bytes) => {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Failure::new(format!("{} is not UTF-8 text", path.display())))?;
                toml::from_str(&text).map_err(|e| {
                    Failure::new(format!("invalid TOML in {}: {}", path.display(), e.message()))
                        .hint(format!("fix or delete {} to use the defaults", path.display()))
                        .into()
                })
            }
        }
    }

    /// Records `name` as the profile the engine runs, for the next start
    /// without a named profile: `last-profile` in `config.toml`, removed
    /// when `name` is `default-profile` anyway
    /// ([`GeneralConfig::last_profile_for`]). Only that key changes
    /// ([`GeneralConfig::edit_text`]); the file is read and replaced through
    /// the checked data root, never through a link
    /// ([`DataRoot::write`]). Nothing is written when the file already
    /// says so, and a broken file is left alone (an error). Returns whether
    /// the file changed.
    pub fn record_last_profile(&self, name: &str) -> anyhow::Result<bool> {
        let path = self.paths.config_file();
        let text = match self.data.read(&path).map_err(|e| unusable(&path, &e))? {
            Some(bytes) => {
                String::from_utf8(bytes).map_err(|_| Failure::new(format!("{} is not UTF-8 text", path.display())))?
            }
            None => String::new(),
        };
        let origin = path.display().to_string();
        let config = GeneralConfig::parse(&text, &origin)?;
        let last = config.last_profile_for(name);
        if config.last_profile.as_deref() == last {
            return Ok(false);
        }
        let edited = GeneralConfig::edit_text(&text, &origin, &[(fastdpi_config::LAST_PROFILE_KEY, last)])?;
        self.data.write(&path, edited.as_bytes()).map_err(|e| unusable(&path, &e))?;
        Ok(true)
    }

    /// The profile store, after checking the profiles folder and every
    /// profile in it (any of them may be a base of the one loaded). It
    /// reads every profile file, `extends` bases and a profile file named
    /// by path included, through [`read_file`](Self::read_file)
    /// ([`engine_paths`](Self::engine_paths)), so one swapped in after
    /// these checks is refused, not loaded.
    pub fn store(&self) -> anyhow::Result<ProfileStore> {
        let dir = self.paths.profiles_dir();
        if self.data.check_dir(&dir).map_err(|e| unusable(&dir, &e))? {
            let entries = std::fs::read_dir(&dir).map_err(|e| unusable(&dir, &e))?;
            for entry in entries {
                let path = entry.map_err(|e| unusable(&dir, &e))?.path();
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("toml")) {
                    self.check_file(&path)?;
                }
            }
        }
        Ok(ProfileStore::new(self.engine_paths()))
    }

    /// Checks what `profile` makes the engine read or write: its plugins,
    /// host and IP list files (of `[targets]` and of every `[[rules]]`
    /// entry), the learned state and the driver folder.
    pub fn check_profile(&self, profile: &Profile) -> anyhow::Result<()> {
        self.check_state()?;
        self.check_dir(&self.paths.driver_dir())?;
        if !profile.plugins.enabled.is_empty() {
            self.check_dir(&self.paths.plugins_dir())?;
            for name in &profile.plugins.enabled {
                if fastdpi_config::is_valid_name(name) {
                    self.check_file(&self.paths.plugin_file(name))?;
                }
            }
        }
        let host_lists = profile.targets.lists.iter().chain(profile.rules.iter().flat_map(|r| &r.lists));
        let ip_lists = profile.targets.ip_lists.iter().chain(profile.rules.iter().flat_map(|r| &r.ip_lists));
        let files = host_lists.filter(|name| fastdpi_hostlist::builtin::get(name).is_none()).chain(ip_lists);
        for name in files {
            self.check_list(&self.paths.resolve_list(name))?;
        }
        Ok(())
    }

    /// The state folder and the learned state, which the engine reads and
    /// rewrites.
    pub fn check_state(&self) -> anyhow::Result<()> {
        self.check_dir(&self.paths.state_dir())?;
        self.check_file(&self.paths.learned_file())?;
        Ok(())
    }

    /// The logs folder, checked.
    pub fn logs_dir(&self) -> anyhow::Result<PathBuf> {
        let dir = self.paths.logs_dir();
        self.check_dir(&dir)?;
        Ok(dir)
    }

    fn check_file(&self, path: &Path) -> anyhow::Result<bool> {
        self.data.check_file(path).map_err(|e| unusable(path, &e))
    }

    fn check_dir(&self, path: &Path) -> anyhow::Result<bool> {
        self.data.check_dir(path).map_err(|e| unusable(path, &e))
    }

    /// A profile file named by path (`run --profile-file`), checked before
    /// it is read: inside the data directory like any other file there;
    /// outside it, when the data directory is protected (always for an
    /// elevated engine and the service), it must exist, nothing on its path
    /// may be a link, and only SYSTEM, Administrators and TrustedInstaller
    /// may be able to change it, its folder or any folder above
    /// ([`outside_file_is_admin_only`]). Unprotected (a non-elevated run on
    /// a directory of its own) it is not checked, as the store is not.
    pub fn check_profile_file(&self, path: &Path) -> anyhow::Result<()> {
        if self.data.relative(path).is_some() {
            self.check_file(path)?;
            return Ok(());
        }
        if !self.data.protected() {
            return Ok(());
        }
        outside_file_is_admin_only(path).map_err(|problem| {
            Failure::new(format!("refusing to load the profile file {}: {problem}", path.display()))
                .hint(
                    "fastdpi runs with administrator rights and only loads files that other accounts cannot change: \
                     save it as a profile in the data directory (`fastdpi profile new NAME`, then paste it in with \
                     `fastdpi profile edit NAME`) and run it with `-p NAME`, or move it to a folder only \
                     administrators can change",
                )
                .into()
        })
    }

    /// A list file, checked before the engine starts, as
    /// [`read_file`](Self::read_file) reads it then.
    fn check_list(&self, path: &Path) -> anyhow::Result<()> {
        if self.data.relative(path).is_some() {
            // A missing list is the engine's error to report, by its name.
            self.check_file(path)?;
            return Ok(());
        }
        if !self.data.protected() {
            return Ok(());
        }
        fastdpi_sys::datadir::read_outside(path).map(drop).map_err(|e| outside_list(path, &e))
    }

    /// The contents of `path`, a list file (resolved from a profile), a
    /// profile (a `--profile-file` too) or a plugin, read from a handle that
    /// was checked first: inside the data directory like any other file
    /// there ([`DataRoot::read`]); outside it, when the data directory is
    /// protected (always for the elevated engine and the service), only a
    /// file on a local drive that exists, is reached without links and
    /// that only administrators can change
    /// ([`fastdpi_sys::datadir::read_outside`]). Unprotected (a run without
    /// elevation on a directory of its own) a plain read. `NotFound` when
    /// it does not exist.
    pub fn read_file(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        if self.data.relative(path).is_some() {
            return self.data.read(path)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} does not exist", path.display()))
            });
        }
        if !self.data.protected() {
            return std::fs::read(path);
        }
        fastdpi_sys::datadir::read_outside(path)
    }

    /// The data directory's paths, with list files, profiles and plugins
    /// read through [`read_file`](Self::read_file): what the engine
    /// compiles profiles and loads plugins with, at start and on every
    /// reload, and what [`store`](Self::store) reads profiles with. Its
    /// folders are listed without following links
    /// ([`DataRoot::list`]).
    pub fn engine_paths(&self) -> Paths {
        let files = self.clone();
        let data = self.data.clone();
        self.paths
            .clone()
            .with_reader(Arc::new(move |path: &Path| files.read_file(path)))
            .with_lister(Arc::new(move |dir: &Path| data.list(dir)))
    }
}

/// `paths` as a process with administrator rights (elevated, or the
/// service) reads them, whether or not the data directory has been locked
/// down: every file is read from a handle that was checked first, and
/// nothing is opened or listed through a link. Inside the data directory
/// as [`DataRoot::read`] and [`DataRoot::list`] do it (with `protected`,
/// once the directory is locked down, only what other accounts cannot
/// change is read); outside it only a file on a local drive reached
/// without links ([`fastdpi_sys::datadir::read_local`], or, with
/// `protected`, [`fastdpi_sys::datadir::read_outside`], which also refuses
/// files other accounts could change). The data root is opened again for
/// every read: a missing one holds nothing.
pub fn checked_paths(paths: &Paths, protected: bool) -> Paths {
    let (root, list_root) = (paths.root.clone(), paths.root.clone());
    paths.clone().with_reader(Arc::new(move |path: &Path| read_checked(&root, path, protected))).with_lister(Arc::new(
        move |dir: &Path| match checked_root(&list_root, protected)? {
            Some(data) => data.list(dir),
            None => Ok(Vec::new()),
        },
    ))
}

/// The data root `root`, checked; `None` when it does not exist.
fn checked_root(root: &Path, protected: bool) -> std::io::Result<Option<DataRoot>> {
    match DataRoot::open(root, LAYOUT.private, protected) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// A read of [`checked_paths`].
fn read_checked(root: &Path, path: &Path, protected: bool) -> std::io::Result<Vec<u8>> {
    let missing = || std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} does not exist", path.display()));
    if !path.starts_with(root) {
        // Spelled otherwise (another case, `..`): read as a file outside,
        // which follows no link either.
        return if protected {
            fastdpi_sys::datadir::read_outside(path)
        } else {
            fastdpi_sys::datadir::read_local(path)
        };
    }
    match checked_root(root, protected)? {
        Some(data) => data.read(path)?.ok_or_else(missing),
        None => Err(missing()),
    }
}

/// The refusal of a list file outside the data directory.
fn outside_list(path: &Path, error: &std::io::Error) -> anyhow::Error {
    let message = if error.to_string().contains(&path.display().to_string()) {
        error.to_string()
    } else {
        format!("{}: {error}", path.display())
    };
    Failure::new(format!("refusing to load the list {message}"))
        .hint(
            "fastdpi runs with administrator rights and only reads lists outside its data directory that are on a \
             local drive, reached without links, and that other accounts cannot change: move the file into the \
             lists folder of the data directory and name it there",
        )
        .into()
}

/// Why a file outside the data directory may not be trusted by elevated
/// code, if it may not: it is a network or device path, which is not even
/// opened ([`fastdpi_sys::datadir::why_not_local`]), it is missing, it or a
/// folder above it is a link (whoever controls the link decides what is
/// read), or an account other than SYSTEM, Administrators and
/// TrustedInstaller could change it or put another file in its place
/// ([`fastdpi_sys::fsacl::writable_by_non_admins`]).
pub fn outside_file_is_admin_only(path: &Path) -> Result<(), String> {
    if let Some(why) = fastdpi_sys::datadir::why_not_local(path) {
        return Err(format!("it {why}"));
    }
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    // The folders above first, from the top: looking at the file itself
    // goes through them, and must not follow a link among them.
    match fastdpi_sys::fsacl::link_above(&path) {
        Ok(None) => {}
        Ok(Some(link)) => return Err(format!("{} on its path is a junction or symbolic link", link.display())),
        Err(e) => return Err(e.to_string()),
    }
    match fastdpi_sys::fsacl::is_reparse_point(&path) {
        Ok(false) => {}
        Ok(true) => return Err("it is a junction, symbolic link or other reparse point".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("it does not exist".into()),
        Err(e) => return Err(e.to_string()),
    }
    match fastdpi_sys::fsacl::writable_by_non_admins(&path) {
        Ok(None) => Ok(()),
        Ok(Some(exposure)) => Err(format!("it can be changed by other accounts: {exposure}")),
        Err(e) => Err(format!("cannot check who may change it: {e}")),
    }
}

/// Why a path of the data directory is not used.
fn unusable(path: &Path, error: &std::io::Error) -> anyhow::Error {
    // The error names the path already when it comes from the checks.
    let message = if error.to_string().contains(&path.display().to_string()) {
        error.to_string()
    } else {
        format!("{}: {error}", path.display())
    };
    Failure::new(format!("refusing to use the data directory: {message}"))
        .hint(
            "fastdpi runs with administrator rights and only uses files that other accounts cannot change or \
             redirect; remove the link or fix the permissions (`fastdpi doctor`)",
        )
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::temp_home;

    #[test]
    fn the_layout_matches_the_paths() {
        let paths = Paths::with_root("root");
        let dirs = [
            paths.profiles_dir(),
            paths.plugins_dir(),
            paths.lists_dir(),
            paths.state_dir(),
            paths.logs_dir(),
            paths.driver_dir(),
        ];
        let names: Vec<String> =
            dirs.iter().map(|d| d.strip_prefix("root").unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, LAYOUT.dirs);
        assert!(LAYOUT.private.iter().all(|p| LAYOUT.dirs.contains(p)));
        assert_eq!(paths.learned_file().parent(), Some(paths.state_dir().as_path()));
    }

    #[test]
    fn only_data_directory_entries_belong_at_the_top() {
        for name in [
            "profiles",
            "Plugins",
            "state",
            "config.toml",
            "daemon-error.json",
            ".config.toml.0123.tmp",
            "quarantine-20261209-120000",
        ] {
            assert!(is_data_dir_entry(std::ffi::OsStr::new(name)), "{name}");
        }
        for name in ["notes.txt", "Documents", ".git", "config.toml.bak", "desktop.ini"] {
            assert!(!is_data_dir_entry(std::ffi::OsStr::new(name)), "{name}");
        }
        let home = temp_home("foreign");
        assert_eq!(foreign_entries(&home.join("missing")).unwrap(), Vec::<String>::new());
        Paths::with_root(&home).ensure().unwrap();
        std::fs::write(home.join("config.toml"), "").unwrap();
        assert_eq!(foreign_entries(&home).unwrap(), Vec::<String>::new());
        std::fs::write(home.join("notes.txt"), "").unwrap();
        std::fs::create_dir(home.join("Photos")).unwrap();
        assert_eq!(foreign_entries(&home).unwrap(), ["Photos", "notes.txt"]);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn quarantine_folders_are_found_and_named_in_a_warning() {
        let home = temp_home("quarantine-list");
        assert_eq!(quarantine_warning(&home), None);
        std::fs::create_dir(home.join("profiles")).unwrap();
        std::fs::write(home.join("quarantine-20261209-120000"), "a file is not one").unwrap();
        assert_eq!(quarantine_warning(&home), None);
        std::fs::create_dir(home.join("quarantine-20261210-090000")).unwrap();
        std::fs::create_dir(home.join("Quarantine-20261211-090000")).unwrap();
        assert_eq!(quarantine_folders(&home).len(), 2);
        let warning = quarantine_warning(&home).unwrap();
        assert!(warning.contains("(and 1 more)"), "{warning}");
        assert!(warning.contains("quarantined"), "{warning}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `path` with its short 8.3 names, as `cmd` spells it (the same path
    /// when the volume makes none).
    #[cfg(windows)]
    fn short_name(path: &Path) -> PathBuf {
        use std::os::windows::process::CommandExt;
        let output = std::process::Command::new("cmd")
            .raw_arg(format!("/C for %I in (\"{}\") do @echo %~sI", path.display()))
            .output()
            .unwrap();
        PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
    }

    /// A short 8.3 name hides a quarantine folder's long name: the path is
    /// resolved (from handles, following nothing) and refused all the same.
    #[cfg(windows)]
    #[test]
    fn quarantine_folders_are_refused_by_their_short_names_too() {
        let home = temp_home("quarantine-short");
        let folder = home.join("quarantine-20261210-120000");
        std::fs::create_dir_all(folder.join("profiles")).unwrap();
        // A link on the way is not resolved to find out: it is not
        // followed, and refused by what reads the directory.
        let link = home.join("link");
        junction(&link, &folder);
        refuse_quarantine(&link.join("profiles")).unwrap();
        std::fs::remove_dir(&link).unwrap();
        let short = short_name(&folder);
        if fastdpi_sys::datadir::quarantine_on_path(&short).is_some() {
            eprintln!("skipped: the volume makes no short names");
        } else {
            let err = refuse_quarantine(&short.join("profiles")).unwrap_err();
            let report = crate::error::report(&err);
            assert!(report.message.contains("is a quarantine folder"), "{}", report.message);
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn plain_directories_pass() {
        let home = temp_home("engine-files");
        let paths = Paths::with_root(&home);
        paths.ensure().unwrap();
        std::fs::write(paths.config_file(), "default-profile = \"minimal\"\n").unwrap();
        std::fs::write(paths.profile_file("mine"), "extends = \"minimal\"\n").unwrap();
        std::fs::write(paths.lists_dir().join("mine.txt"), "example.com\n").unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        assert_eq!(files.config().unwrap().default_profile, "minimal");
        let mut profile = files.store().unwrap().load("mine").unwrap();
        profile.targets.lists.push("mine".into());
        files.check_profile(&profile).unwrap();
        assert_eq!(files.logs_dir().unwrap(), paths.logs_dir());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_last_profile_is_recorded_in_config_toml() {
        let home = temp_home("record-last");
        let paths = Paths::with_root(&home);
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let read = || std::fs::read_to_string(paths.config_file()).unwrap_or_default();
        // The default profile needs no record: no config.toml appears.
        assert!(!files.record_last_profile(fastdpi_config::DEFAULT_PROFILE).unwrap());
        assert!(!paths.config_file().exists());
        assert!(files.record_last_profile("turkey").unwrap());
        assert_eq!(read(), "last-profile = \"turkey\"\n");
        assert_eq!(files.config().unwrap().last_profile.as_deref(), Some("turkey"));
        assert!(!files.record_last_profile("turkey").unwrap(), "already recorded");
        // The user's own lines stay.
        std::fs::write(paths.config_file(), "# mine\nhotkey = \"ctrl+alt+f12\"\nlast-profile = \"turkey\"\n").unwrap();
        assert!(files.record_last_profile("discord").unwrap());
        assert_eq!(read(), "# mine\nhotkey = \"ctrl+alt+f12\"\nlast-profile = \"discord\"\n");
        // Back to the default profile: the record goes.
        assert!(files.record_last_profile("universal").unwrap());
        assert_eq!(read(), "# mine\nhotkey = \"ctrl+alt+f12\"\n");
        // A broken file is reported, never replaced.
        std::fs::write(paths.config_file(), "not toml").unwrap();
        assert!(files.record_last_profile("turkey").is_err());
        assert_eq!(read(), "not toml");
        let _ = std::fs::remove_dir_all(&home);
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
    fn planted_junctions_are_refused_wherever_they_are() {
        let home = temp_home("engine-junctions");
        let attacker = home.join("attacker");
        std::fs::create_dir_all(&attacker).unwrap();
        std::fs::write(attacker.join("default.toml"), "[dns]\nmode = \"redirect\"\n").unwrap();
        std::fs::write(attacker.join("evil.lua"), "-- planted").unwrap();
        std::fs::write(attacker.join("mine.txt"), "*\n").unwrap();
        let root = home.join("fastdpi");
        let paths = Paths::with_root(&root);
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let refused = |result: anyhow::Result<()>| {
            let report = crate::error::report(&result.expect_err("a junction was followed"));
            assert!(report.message.contains("junction"), "{}", report.message);
        };

        for (dir, check) in [("profiles", 0), ("plugins", 1), ("lists", 2), ("state", 3), ("logs", 4), ("driver", 5)] {
            let path = root.join(dir);
            std::fs::remove_dir(&path).unwrap();
            junction(&path, &attacker);
            let mut profile = ProfileStore::new(Paths::with_root(home.join("none"))).load("minimal").unwrap();
            match check {
                0 => refused(files.store().map(drop)),
                1 => {
                    profile.plugins.enabled = vec!["evil".into()];
                    refused(files.check_profile(&profile));
                }
                2 => {
                    profile.targets.lists = vec!["mine".into()];
                    refused(files.check_profile(&profile));
                    // The lists of [[rules]] are read the same way.
                    let mut by_rule = profile.clone();
                    by_rule.targets.lists.clear();
                    by_rule.rules = vec![fastdpi_config::HostRule { lists: vec!["mine".into()], ..Default::default() }];
                    refused(files.check_profile(&by_rule));
                    by_rule.rules[0] = fastdpi_config::HostRule { ip_lists: vec!["mine".into()], ..Default::default() };
                    refused(files.check_profile(&by_rule));
                    // Built-in names are not files.
                    by_rule.rules[0] = fastdpi_config::HostRule { lists: vec!["discord".into()], ..Default::default() };
                    files.check_profile(&by_rule).unwrap();
                }
                4 => refused(files.logs_dir().map(drop)),
                _ => refused(files.check_profile(&profile)),
            }
            std::fs::remove_dir(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The engine compiles profiles with [`EngineFiles::engine_paths`]: list
    /// files come from checked handles, so a link swapped in after
    /// `check_profile` is refused when the list is read, not followed.
    #[cfg(windows)]
    #[test]
    fn the_engine_reads_lists_through_checked_handles() {
        let home = temp_home("engine-lists");
        let root = home.join("fastdpi");
        let paths = Paths::with_root(&root);
        paths.ensure().unwrap();
        std::fs::write(paths.lists_dir().join("mine.txt"), "example.com\n").unwrap();
        std::fs::write(paths.lists_dir().join("cidrs.txt"), "203.0.113.0/24\n").unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let engine_paths = files.engine_paths();
        assert_eq!(engine_paths, paths, "the same layout");
        let mut profile = ProfileStore::new(Paths::with_root(home.join("none"))).load("minimal").unwrap();
        profile.targets.lists = vec!["mine".into()];
        profile.targets.ip_lists = vec!["cidrs".into()];
        files.check_profile(&profile).unwrap();
        let compiled = fastdpi_policy::CompiledProfile::compile(&profile, &engine_paths).unwrap();
        assert!(compiled.hosts.include.matches("example.com"));

        // Swapped for a link after the check: the engine's read refuses it.
        let attacker = home.join("attacker");
        std::fs::create_dir_all(&attacker).unwrap();
        std::fs::write(attacker.join("mine.txt"), "*\n").unwrap();
        std::fs::write(attacker.join("cidrs.txt"), "0.0.0.0/0\n").unwrap();
        std::fs::remove_dir_all(paths.lists_dir()).unwrap();
        junction(&paths.lists_dir(), &attacker);
        let err = fastdpi_policy::CompiledProfile::compile(&profile, &engine_paths).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        profile.targets.lists.clear();
        let err = fastdpi_policy::CompiledProfile::compile(&profile, &engine_paths).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        // Plain paths still read what the link leads to: that is the point.
        assert!(fastdpi_policy::CompiledProfile::compile(&profile, &paths).is_ok());
        std::fs::remove_dir(paths.lists_dir()).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The engine loads profiles (bases and a profile file named by path
    /// included) through [`EngineFiles::store`] and plugins through
    /// [`EngineFiles::engine_paths`]: from checked handles, so a file
    /// swapped in after the checks is refused when it is read, not loaded
    /// or run. A second name (hard link) slips past a check by path (it is
    /// no link), and a junction swapped in after the check would be
    /// followed by a plain read; the handle refuses both.
    #[cfg(windows)]
    #[test]
    fn the_engine_reads_profiles_and_plugins_through_checked_handles() {
        let home = temp_home("engine-profiles");
        let root = home.join("fastdpi");
        let paths = Paths::with_root(&root);
        paths.ensure().unwrap();
        std::fs::write(paths.profile_file("base"), "extends = \"minimal\"\n[quic]\naction = \"desync\"\n").unwrap();
        std::fs::write(paths.profile_file("mine"), "extends = \"base\"\n[plugins]\nenabled = [\"mine\"]\n").unwrap();
        std::fs::write(paths.plugin_file("mine"), "return { name = 'mine', version = '1' }").unwrap();
        let outside = home.join("outside.toml");
        std::fs::write(&outside, "extends = \"mine\"\n").unwrap();
        let attacker = home.join("attacker");
        std::fs::create_dir_all(&attacker).unwrap();
        std::fs::write(attacker.join("base.toml"), "extends = \"minimal\"\n[dns]\nmode = \"redirect\"\n").unwrap();
        std::fs::write(attacker.join("mine.lua"), "return { name = 'mine', version = 'planted' }").unwrap();

        let files = EngineFiles::open_at(&paths, false).unwrap();
        let store = files.store().unwrap();
        let profile = store.load("mine").unwrap();
        files.check_profile(&profile).unwrap();
        assert_eq!(store.load_file(&outside).unwrap().quic.action, fastdpi_config::QuicAction::Desync);
        let engine_paths = files.engine_paths();
        let load_plugins = |paths: &Paths| {
            let mut host = fastdpi_plugin::PluginHost::new(fastdpi_plugin::PluginLimits::default());
            host.load_named_with(&paths.plugins_dir(), &profile.plugins.enabled, &|_| None, &|p| paths.read_file(p))
                .map(|infos| infos[0].version.clone())
        };
        assert_eq!(load_plugins(&engine_paths).unwrap(), "1");

        // A base swapped for a second name of another file after the
        // checks: refused for the profile and for a file extending it.
        std::fs::remove_file(paths.profile_file("base")).unwrap();
        std::fs::hard_link(attacker.join("base.toml"), paths.profile_file("base")).unwrap();
        let hard_linked = |err: fastdpi_config::ConfigError| {
            let text = err.to_string();
            assert!(text.contains("hard links"), "{text}");
        };
        hard_linked(store.load("mine").unwrap_err());
        hard_linked(store.load_file(&outside).unwrap_err());
        hard_linked(store.load("base").unwrap_err());
        // A store without the reader (the CLI's) reads it: that is the point.
        let plain = ProfileStore::new(paths.clone()).load("mine").unwrap();
        assert_eq!(plain.dns.mode, fastdpi_config::DnsMode::Redirect);
        std::fs::remove_file(paths.profile_file("base")).unwrap();

        // The plugins folder swapped for a junction after the checks.
        std::fs::remove_dir_all(paths.plugins_dir()).unwrap();
        junction(&paths.plugins_dir(), &attacker);
        let err = load_plugins(&engine_paths).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert_eq!(load_plugins(&paths).unwrap(), "planted", "a plain read follows the junction");
        std::fs::remove_dir(paths.plugins_dir()).unwrap();

        // So is the profiles folder.
        std::fs::remove_dir_all(paths.profiles_dir()).unwrap();
        junction(&paths.profiles_dir(), &attacker);
        assert!(store.load("base").unwrap_err().to_string().contains("junction"));
        std::fs::remove_dir(paths.profiles_dir()).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Elevated, a list outside the data directory must be a local file
    /// only administrators can change; a missing one is refused too, rather
    /// than read once someone creates it. Needs a protected data directory,
    /// so only when the tests run elevated.
    #[cfg(windows)]
    #[test]
    fn protected_engines_refuse_lists_outside_they_cannot_trust() {
        if !fastdpi_sys::admin::is_elevated() {
            eprintln!("skipped: needs elevation");
            return;
        }
        let base = fastdpi_sys::install::program_data().unwrap().join("fastdpi-tests");
        let root = base.join(format!("engine-lists-{}", std::process::id()));
        let paths = Paths::with_root(&root);
        std::fs::create_dir_all(&base).unwrap();
        fastdpi_sys::datadir::secure(&root, &LAYOUT).unwrap();
        let files = EngineFiles::open_at(&paths, true).unwrap();
        let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let missing = system32.join("fastdpi-no-such-list.txt");
        let err = crate::error::report(&files.check_list(&missing).unwrap_err());
        assert!(err.message.contains("does not exist"), "{}", err.message);
        assert!(files.read_file(&missing).is_err());
        let user_file = std::env::temp_dir().join(format!("fastdpi-user-list-{}.txt", std::process::id()));
        std::fs::write(&user_file, "*\n").unwrap();
        let err = crate::error::report(&files.check_list(&user_file).unwrap_err());
        assert!(err.message.contains("can be changed by other accounts"), "{}", err.message);
        // A profile file the store reads is held to the same rules, even
        // without the check before it (`check_profile_file`).
        let user_profile = user_file.with_extension("toml");
        std::fs::write(&user_profile, "extends = \"minimal\"\n").unwrap();
        let err = files.store().unwrap().load_file(&user_profile).unwrap_err().to_string();
        assert!(err.contains("can be changed by other accounts"), "{err}");
        assert!(files.store().unwrap().load_file(&missing.with_extension("toml")).is_err());
        assert_eq!(files.store().unwrap().load("minimal").unwrap().name, "minimal");
        let _ = std::fs::remove_file(&user_profile);
        let err = crate::error::report(&files.check_list(Path::new(r"\\attacker.invalid\share\x.txt")).unwrap_err());
        assert!(err.message.contains("network"), "{}", err.message);
        files.check_list(&system32.join("drivers").join("etc").join("hosts")).unwrap_or_else(|e| {
            // Some systems let other accounts change the hosts file.
            eprintln!("{}", crate::error::report(&e).message);
        });
        let _ = std::fs::remove_file(&user_file);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unprotected_runs_take_any_profile_file() {
        let home = temp_home("profile-file-open");
        let paths = Paths::with_root(home.join("data"));
        paths.ensure().unwrap();
        let files = EngineFiles::open_at(&paths, false).unwrap();
        let outside = home.join("mine.toml");
        std::fs::write(&outside, "extends = \"minimal\"\n").unwrap();
        files.check_profile_file(&outside).unwrap();
        let inside = paths.profile_file("mine");
        std::fs::write(&inside, "extends = \"minimal\"\n").unwrap();
        files.check_profile_file(&inside).unwrap();
        // The engine's store reads both, and the built-in bases, as before.
        let store = files.store().unwrap();
        assert_eq!(store.load_file(&outside).unwrap().name, "mine");
        assert_eq!(store.load_file(&inside).unwrap().name, "mine");
        assert_eq!(store.load("minimal").unwrap().name, "minimal");
        assert!(store.load("absent").is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// `run --profile-file`: elevated code refuses a profile file other
    /// accounts could change (the temp folder belongs to the user running
    /// the tests), a missing one, and one reached through a link.
    #[cfg(windows)]
    #[test]
    fn profile_files_outside_must_be_limited_to_administrators() {
        let home = temp_home("profile-file-acl");
        let file = home.join("mine.toml");
        std::fs::write(&file, "extends = \"minimal\"\n").unwrap();
        let problem = outside_file_is_admin_only(&file).unwrap_err();
        assert!(problem.contains("can be changed by other accounts"), "{problem}");
        let problem = outside_file_is_admin_only(&home.join("missing.toml")).unwrap_err();
        assert!(problem.contains("does not exist"), "{problem}");
        // Network and device paths are refused without being opened: that
        // would hand the engine's credentials to whoever runs the server.
        for path in
            [r"\\attacker.invalid\share\mine.toml", r"\\?\UNC\attacker.invalid\share\mine.toml", r"\\.\pipe\mine"]
        {
            let problem = outside_file_is_admin_only(Path::new(path)).unwrap_err();
            assert!(problem.contains("network or device path"), "{path}: {problem}");
        }

        // Only administrators can change System32; the link to it cannot be
        // trusted, since whoever owns the link's folder can repoint it.
        let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        assert_eq!(outside_file_is_admin_only(&system32.join("svchost.exe")), Ok(()));
        let link = home.join("link");
        junction(&link, &system32);
        let problem = outside_file_is_admin_only(&link.join("svchost.exe")).unwrap_err();
        assert!(problem.contains("junction"), "{problem}");
        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(windows)]
    #[test]
    fn protected_directories_must_be_limited_to_administrators() {
        // The temp folder belongs to the user running the tests.
        let home = temp_home("engine-protected");
        let err = EngineFiles::open_at(&Paths::with_root(&home), true).unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.contains("not limited to administrators"), "{}", report.message);
        assert!(report.hint.unwrap().contains("administrator rights"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
