//! Per-invocation context: global flags, the data directory and the
//! configuration stores.

use crate::cli::GlobalArgs;
use crate::error::Failure;
use anyhow::Context as _;
use fastdpi_config::{GeneralConfig, NextProfile, Paths, ProfileStore};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Overrides the control pipe name (tests and side-by-side installs);
/// with administrator rights only by a name under
/// [`fastdpi_sys::pipe::PROTECTED_PREFIX`] ([`control_pipe`]).
pub const PIPE_ENV: &str = "FASTDPI_PIPE";

/// Chooses the data directory without administrator rights; ignored with
/// them, where only `--home` counts ([`chosen_home`]).
pub const HOME_ENV: &str = "FASTDPI_HOME";

/// Where the data directory comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeSource {
    /// The default, `%ProgramData%\fastdpi`.
    Default,
    /// `--home` on the command line.
    Flag,
    /// [`HOME_ENV`], in a process without administrator rights.
    Env,
}

pub struct Ctx {
    pub global: GlobalArgs,
    pub paths: Paths,
    /// Where the data directory came from.
    pub home: HomeSource,
    /// Control pipe name.
    pub pipe: String,
    /// This process is the Windows service.
    pub service: bool,
    /// This process runs with administrator rights, read once at start
    /// (tests build contexts that are not, whoever runs them).
    pub elevated: bool,
    /// [`prepare_data_dir`](Self::prepare_data_dir) locked the data
    /// directory down: from then on this (privileged) process reads only
    /// what other accounts cannot change ([`read_paths`](Self::read_paths)).
    pub secured: std::sync::atomic::AtomicBool,
}

impl Ctx {
    pub fn new(global: GlobalArgs) -> Ctx {
        Ctx::with(global, false)
    }

    /// The context of the Windows service (SYSTEM).
    #[cfg(windows)]
    pub fn for_service(global: GlobalArgs) -> Ctx {
        Ctx::with(global, true)
    }

    fn with(global: GlobalArgs, service: bool) -> Ctx {
        let elevated = fastdpi_sys::admin::is_elevated();
        let (ctx, mut warnings) =
            Ctx::build(global, service, elevated, std::env::var_os(HOME_ENV), std::env::var(PIPE_ENV).ok());
        warnings.extend(ignored_driver_dir(std::env::var_os(fastdpi_windivert::DIR_ENV), ctx.privileged()));
        for warning in warnings {
            crate::ui::warning(&warning);
            tracing::warn!("{warning}");
        }
        ctx
    }

    /// The context from the command line and the environment
    /// (`home_env`, `pipe_env`), and warnings about variables ignored.
    fn build(
        global: GlobalArgs,
        service: bool,
        elevated: bool,
        home_env: Option<OsString>,
        pipe_env: Option<String>,
    ) -> (Ctx, Vec<String>) {
        let privileged = elevated || service;
        let (home, root, ignored_home) = chosen_home(global.home.clone(), home_env, privileged);
        let paths = match root {
            Some(root) => Paths::with_root(std::path::absolute(&root).unwrap_or(root)),
            // Not `Paths::detect`, which reads the variable itself.
            None => Paths::with_root(Paths::default_root()),
        };
        let (pipe, ignored_pipe) = control_pipe(pipe_env, privileged);
        let warnings = ignored_home.into_iter().chain(ignored_pipe).collect();
        let secured = std::sync::atomic::AtomicBool::new(false);
        (Ctx { global, paths, home, pipe, service, elevated, secured }, warnings)
    }

    /// The data directory was chosen, with `--home` or (without
    /// administrator rights) [`HOME_ENV`], rather than the default.
    pub fn home_explicit(&self) -> bool {
        self.home != HomeSource::Default
    }

    /// Before this command starts a process with administrator rights (a
    /// UAC relaunch, the daemon) that should use this data directory: fails
    /// when it came from [`HOME_ENV`], which that process ignores. It is
    /// not passed on as `--home` either: any program of the user can set
    /// the variable, and only the command line the user typed decides what
    /// an elevated engine loads. `what` names the command, e.g.
    /// "`fastdpi on`".
    pub fn check_home_for_elevated(&self, what: &str) -> anyhow::Result<()> {
        if self.home != HomeSource::Env {
            return Ok(());
        }
        let root = self.paths.root.display();
        Err(Failure::new(format!(
            "{what} runs with administrator rights, which do not take the data directory from {HOME_ENV} \
             ({root}): any program of yours can set that variable"
        ))
        .hint(format!(
            "to use {root} with administrator rights, name it on the command line with --home (only if you chose \
             it yourself); otherwise remove {HOME_ENV} to use %ProgramData%\\fastdpi"
        ))
        .into())
    }

    pub fn json(&self) -> bool {
        self.global.json
    }

    /// This process has administrator rights: it is elevated, or the
    /// service.
    pub fn privileged(&self) -> bool {
        self.elevated || self.service
    }

    /// The data directory's paths as this process reads them. Without
    /// administrator rights plainly, as before. With them through
    /// [`crate::datadir::checked_paths`], from the first read on: nothing
    /// is opened or listed through a link, even before the directory is
    /// locked down (a standard user may have created it, and planted a
    /// link that leads to another computer, which would then get the
    /// administrator's credentials); once [`prepare_data_dir`](Self::prepare_data_dir)
    /// has locked it down, only what other accounts cannot change is read.
    pub fn read_paths(&self) -> Paths {
        if !self.privileged() {
            return self.paths.clone();
        }
        let secured = self.secured.load(std::sync::atomic::Ordering::SeqCst);
        crate::datadir::checked_paths(&self.paths, secured)
    }

    /// The profile store, read as [`read_paths`](Self::read_paths) says.
    pub fn store(&self) -> ProfileStore {
        ProfileStore::new(self.read_paths())
    }

    /// `config.toml` (defaults when missing), read as
    /// [`read_paths`](Self::read_paths) says.
    pub fn config(&self) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        GeneralConfig::load_in(&self.read_paths()).map_err(|e| {
            Failure::new(e.to_string()).hint(format!("fix or delete {} to use the defaults", path.display())).into()
        })
    }

    /// Changes keys of `config.toml` ([`GeneralConfig::update`]: the rest
    /// of the file stays as it is), never through a link: read as
    /// [`read_paths`](Self::read_paths) says, written through the checked
    /// data root.
    pub fn update_config(&self, changes: &[(&str, Option<&str>)]) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        self.paths.check_no_links(&path)?;
        GeneralConfig::update_in(&self.read_paths(), changes).with_context(|| format!("cannot save {}", path.display()))
    }

    /// The profile an engine starts with when none is named: the last one
    /// the background engine ran while it still loads, else the default
    /// profile ([`GeneralConfig::next_profile`]).
    pub fn next_profile(&self) -> anyhow::Result<NextProfile> {
        Ok(self.config()?.next_profile_in(&self.store()))
    }

    /// `-p NAME` if given, else [`next_profile`](Self::next_profile).
    pub fn profile_or_next(&self, profile: Option<&str>) -> anyhow::Result<String> {
        match profile {
            Some(name) => Ok(name.to_string()),
            None => Ok(self.next_profile()?.name),
        }
    }

    /// Like [`profile_or_next`](Self::profile_or_next) for a command that
    /// starts an engine: says when the last profile is passed over.
    pub fn starting_profile(&self, profile: Option<&str>) -> anyhow::Result<NextProfile> {
        if let Some(name) = profile {
            return Ok(NextProfile { name: name.to_string(), resumed: false, skipped: None });
        }
        let next = self.next_profile()?;
        if let Some((last, why)) = &next.skipped {
            crate::ui::warning(format!(
                "the last used profile '{last}' does not load ({why}); starting the default profile '{}'",
                next.name
            ));
        }
        Ok(next)
    }

    /// True when everything the engine loads from the data directory must
    /// be changeable by administrators only: the default directory, any
    /// directory an elevated process uses (which
    /// [`prepare_data_dir`](Self::prepare_data_dir) locks down, `--home`
    /// included) and any directory the service runs from.
    pub fn protected_data(&self) -> bool {
        !self.home_explicit() || self.service || self.elevated
    }

    /// Creates the data directory layout. When elevated, also locks it down
    /// ([`fastdpi_sys::datadir::secure`]): links planted in it are removed,
    /// only administrators may change anything, and only they may read the
    /// learned state and the logs. Failing that, nothing elevated may use
    /// it.
    ///
    /// A data directory not on a local drive is refused first, when
    /// elevated or the service, and a quarantine folder, or anything below
    /// one, with or without elevation ([`crate::datadir::refuse_root`]).
    ///
    /// A directory chosen with `--home` gets the same,
    /// since an administrator's engine loads its profiles and plugins and
    /// rewrites its learned state: it is refused instead, before anything
    /// changes, when a folder above it lets another account move it away
    /// and put its own in its place, or does not exist yet, or when it
    /// holds anything but a data directory's files (fastdpi does not lock
    /// down a folder with other contents).
    pub fn prepare_data_dir(&self) -> anyhow::Result<()> {
        let root = &self.paths.root;
        crate::datadir::refuse_root(root, self.privileged())?;
        if !self.elevated {
            return self.paths.ensure().with_context(|| format!("cannot create the data directory {}", root.display()));
        }
        if self.home_explicit() {
            check_chosen_home(root)?;
        }
        // A record of an earlier failed start (readable by the account that
        // started that engine only) goes before the lockdown, which would
        // give it the permissions of the rest of the root.
        crate::host::clear_start_failure(root);
        // `secure` creates a missing root itself, with its final permissions
        // from the start: one created here would inherit what
        // %ProgramData% passes on, which lets every user add to it.
        // Whatever is there already (a link, say) is for `secure` to judge.
        let secured = fastdpi_sys::datadir::secure(root, &crate::datadir::LAYOUT).map_err(|e| {
            Failure::new(format!("cannot secure the data directory {}: {e}", root.display())).hint(
                "fastdpi runs with administrator rights and does not use a data directory that other accounts \
                 could have changed; fix what is named above (`fastdpi doctor` lists it), but leave permissions \
                 and owners to fastdpi: changing them by hand does not take back access a program already has",
            )
        })?;
        if let Some(moved) = &secured.moved_aside {
            crate::datadir::report_moved_root(moved);
        }
        if secured.rebuilt {
            crate::ui::warning(format!(
                "rebuilt the data directory {} from new folders and files: another account owned part of it or \
                 could change it, and handles opened there before no longer reach it",
                root.display()
            ));
        }
        for link in &secured.removed_links {
            crate::ui::warning(format!(
                "removed {} from the data directory: it was a link to somewhere else (what it pointed to was \
                 not touched)",
                link.display()
            ));
        }
        for link in &secured.removed_hard_links {
            crate::ui::warning(format!(
                "removed {} from the data directory: it was a second name of a file elsewhere",
                link.display()
            ));
        }
        for item in &secured.left_out {
            tracing::error!(
                "deleted {} from the data directory ({}): a file that large, or sparse, is not copied",
                item.path.display(),
                item.reason
            );
            crate::ui::warning(format!(
                "deleted {} from the data directory: {}, so it was not copied into the rebuilt directory or the \
                 quarantine",
                item.path.display(),
                item.reason
            ));
        }
        if let Some(folder) = &secured.quarantine {
            report_quarantine(folder, &secured.quarantined);
        }
        if secured.changed {
            tracing::info!("secured the data directory {} ({} files rewritten)", root.display(), secured.refreshed);
        }
        if self.home_explicit() {
            // Folders `secure` created above it inherit what their parent
            // passes on: the whole path is judged once more.
            match fastdpi_sys::fsacl::writable_by_non_admins(root) {
                Ok(None) => {}
                Ok(Some(exposure)) => return Err(exposed_home(root, &exposure)),
                Err(e) => {
                    return Err(Failure::new(format!("cannot check who can change {}: {e}", root.display())).into());
                }
            }
        }
        self.secured.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Before a command changes the data directory (profiles, plugins,
    /// `config.toml`): when this process is elevated, the directory is
    /// secured first ([`prepare_data_dir`](Self::prepare_data_dir)), like
    /// for the engine. Until then another account could still change its
    /// folders, and an administrator's write or delete there must not be
    /// redirected by a link swapped in at the right moment. The writes
    /// themselves never follow links either ([`Self::writable_root`]). A
    /// quarantine folder is refused, with or without elevation.
    pub fn prepare_for_changes(&self) -> anyhow::Result<()> {
        crate::datadir::refuse_root(&self.paths.root, self.privileged())?;
        if self.elevated { self.prepare_data_dir() } else { Ok(()) }
    }

    /// The data directory (created when missing) for checked writes:
    /// nothing written, created or deleted through it follows a link
    /// ([`fastdpi_sys::datadir::DataRoot::write`]).
    pub fn writable_root(&self) -> anyhow::Result<fastdpi_sys::datadir::DataRoot> {
        let root = &self.paths.root;
        crate::datadir::refuse_root(root, self.privileged())?;
        if !root.exists() {
            std::fs::create_dir_all(root).with_context(|| format!("cannot create {}", root.display()))?;
        }
        fastdpi_sys::datadir::DataRoot::open(root, &[], false).map_err(|e| {
            Failure::new(format!("cannot use the data directory {}: {e}", root.display()))
                .hint("fastdpi does not follow links in its data directory; use its real location")
                .into()
        })
    }

    /// Arguments that make a child process use the same data directory and
    /// verbosity (`--home DIR -v`). Only a `--home` from the command line
    /// is passed on: the child runs with administrator rights, and a
    /// directory from [`HOME_ENV`] must not become its `--home`
    /// ([`check_home_for_elevated`](Self::check_home_for_elevated)).
    pub fn passthrough_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if self.home == HomeSource::Flag {
            args.push("--home".into());
            args.push(self.paths.root.clone().into_os_string());
        }
        for _ in 0..self.global.verbose.min(3) {
            args.push("-v".into());
        }
        args
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.paths.logs_dir()
    }
}

/// The control pipe name from `FASTDPI_PIPE` (`value`), or
/// [`PIPE_NAME`](fastdpi_sys::pipe::PIPE_NAME), and a warning when the
/// variable was ignored. A process with administrator rights (`privileged`:
/// elevated, or the service) takes only a name under
/// [`PROTECTED_PREFIX`](fastdpi_sys::pipe::PROTECTED_PREFIX) from it: the
/// variable may come from a user's environment (an elevated program gets
/// it from HKCU), and any other name a standard user could create first,
/// which keeps the engine from serving its pipe.
fn control_pipe(value: Option<String>, privileged: bool) -> (String, Option<String>) {
    use fastdpi_sys::pipe::{PIPE_NAME, PROTECTED_PREFIX, is_protected_name};
    let Some(name) = value.filter(|p| !p.trim().is_empty()) else { return (PIPE_NAME.to_string(), None) };
    if !privileged || is_protected_name(&name) {
        return (name, None);
    }
    let warning = format!(
        "ignoring {PIPE_ENV}={name}: with administrator rights fastdpi only uses a control pipe in \
         {PROTECTED_PREFIX}, where other accounts cannot create one first; using {PIPE_NAME}"
    );
    (PIPE_NAME.to_string(), Some(warning))
}

/// A warning when `FASTDPI_WINDIVERT_DIR` (`value`) is set in a process
/// with administrator rights (`privileged`: elevated, or the service),
/// which ignores it ([`fastdpi_windivert::DIR_ENV`]): the variable may come
/// from a user's environment (an elevated program gets it from HKCU), and
/// it would decide where the elevated engine loads WinDivert from, or send
/// it to a folder on another computer, which would get its credentials.
fn ignored_driver_dir(value: Option<OsString>, privileged: bool) -> Option<String> {
    use fastdpi_windivert::DIR_ENV;
    let value = value.filter(|v| !v.is_empty())?;
    privileged.then(|| {
        format!(
            "ignoring {DIR_ENV}={}: with administrator rights fastdpi only loads WinDivert from the folder of \
             fastdpi.exe, its driver folder and the data directory's, since any program of yours can set the \
             variable",
            value.display()
        )
    })
}

/// The data directory from `--home` (`flag`) and [`HOME_ENV`] (`env`):
/// where it comes from, the folder unless it is the default, and a warning
/// when the variable was ignored. An empty value counts as none, and an
/// empty `--home` asks for the default. A process with administrator
/// rights (`privileged`: elevated, or the service) only takes `--home`: the
/// variable may come from a user's environment (an elevated program gets
/// it from HKCU), which any program of the user can change, and the
/// elevated engine loads profiles and plugins from the data directory.
fn chosen_home(
    flag: Option<PathBuf>,
    env: Option<OsString>,
    privileged: bool,
) -> (HomeSource, Option<PathBuf>, Option<String>) {
    match flag {
        Some(flag) if flag.as_os_str().is_empty() => return (HomeSource::Default, None, None),
        Some(flag) => return (HomeSource::Flag, Some(flag), None),
        None => {}
    }
    let Some(env) = env.filter(|v| !v.is_empty()) else { return (HomeSource::Default, None, None) };
    if !privileged {
        return (HomeSource::Env, Some(PathBuf::from(env)), None);
    }
    let warning = format!(
        "ignoring {HOME_ENV}={}: with administrator rights fastdpi only takes the data directory from --home on \
         its command line, since any program of yours can set the variable; using the default data directory",
        env.display()
    );
    (HomeSource::Default, None, Some(warning))
}

/// Says what a rebuild of the data directory quarantined
/// ([`fastdpi_sys::datadir::Secured::quarantined`]): on the console and, at
/// error level, in the log, which is all a daemon or the service leaves
/// behind (the engine starts without those files; `status` and `doctor`
/// point at the folder for as long as it exists).
fn report_quarantine(folder: &Path, items: &[fastdpi_sys::datadir::Quarantined]) {
    for item in items {
        tracing::error!(
            "quarantined {} ({}): another account could have planted it, so fastdpi does not use it; the copy \
             is {}",
            item.path.display(),
            item.reason,
            item.moved_to.display()
        );
        crate::ui::warning(format!(
            "quarantined {}: {}, so it may have been planted; fastdpi runs without it",
            item.path.display(),
            item.reason
        ));
    }
    crate::ui::warning(format!(
        "{} file(s) quarantined in {}, readable by administrators only. {}",
        items.len(),
        folder.display(),
        crate::datadir::QUARANTINE_ADVICE
    ));
}

/// Refuses a data directory chosen with `--home` that an elevated process
/// must not lock down and use: one not on a local drive (nothing there is
/// opened, [`crate::datadir::refuse_root`]), one reached through a link, one in a folder
/// that lets another account move it away and put its own in its place (no
/// permissions on the directory itself can prevent that), one in a folder
/// that does not exist yet (it would be created with what its parent
/// passes on, judged only afterwards), one that holds anything but a data
/// directory's files, or a quarantine folder or anything below one.
/// Changes nothing.
///
/// This runs with administrator rights before the directory is locked
/// down, on a path another account may control, so nothing on it is
/// followed: links are looked for first, from the volume root down, and
/// every check opens each folder by its name inside the one opened before
/// it, never through a path ([`fastdpi_sys::fsacl::link_above`],
/// [`fastdpi_sys::fsacl::ancestors_writable_by_non_admins`],
/// [`crate::datadir::foreign_entries`]). A link on the way could lead to
/// another computer, which would get the administrator's credentials.
pub fn check_chosen_home(root: &Path) -> anyhow::Result<()> {
    // Only ever asked with administrator rights.
    crate::datadir::refuse_root(root, true)?;
    let cannot_check = |e: std::io::Error| -> anyhow::Error {
        Failure::new(format!("cannot check who can change {}: {e}", root.display())).into()
    };
    if let Some(link) = fastdpi_sys::fsacl::link_above(root).map_err(cannot_check)? {
        return Err(Failure::new(format!(
            "refusing to use {} as the data directory: it is reached through {}, a junction or symbolic link, \
             which fastdpi does not follow",
            root.display(),
            link.display()
        ))
        .hint("point --home at the folder's real location, in a folder only administrators can change")
        .into());
    }
    match fastdpi_sys::fsacl::ancestors_writable_by_non_admins(root) {
        Ok(None) => {}
        Ok(Some(exposure)) => return Err(exposed_home(root, &exposure)),
        Err(e) => return Err(cannot_check(e)),
    }
    // Folders made above it would take whatever the nearest existing one
    // passes on (`C:\` lets every user change its subfolders' contents),
    // and could only be judged once made.
    if let Some(parent) = root.parent()
        && matches!(fastdpi_sys::fsacl::is_reparse_point(parent), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(Failure::new(format!(
            "refusing to use {} as the data directory with administrator rights: the folder it would be in, {}, \
             does not exist, and folders created for it would take whatever permissions the folder above passes \
             on",
            root.display(),
            parent.display()
        ))
        .hint(format!(
            "create {} from an elevated terminal first (fastdpi then checks who can change it), or choose a \
             --home in a folder that exists",
            parent.display()
        ))
        .into());
    }
    // A link in place of the directory is for `secure` to refuse, without
    // listing what it points to.
    if fastdpi_sys::fsacl::is_reparse_point(root).unwrap_or(false) {
        return Ok(());
    }
    let foreign = crate::datadir::foreign_entries(root)
        .map_err(|e| Failure::new(format!("cannot list the data directory {}: {e}", root.display())))?;
    if let Some(first) = foreign.first() {
        let more = match foreign.len() {
            1 => String::new(),
            n => format!(" and {} more", n - 1),
        };
        return Err(Failure::new(format!(
            "refusing to use {} as the data directory: it holds {first}{more}, which is not part of one, and \
             fastdpi restricts its data directory to administrators before it runs with their rights",
            root.display()
        ))
        .hint(
            "point --home at a folder of its own, empty or missing, or leave it out to use \
             %ProgramData%\\fastdpi",
        )
        .into());
    }
    Ok(())
}

/// The refusal of a `--home` directory that another account could replace
/// or change.
fn exposed_home(root: &Path, exposure: &fastdpi_sys::fsacl::Exposure) -> anyhow::Error {
    Failure::new(format!(
        "refusing to use the data directory {} with administrator rights: {exposure}, so another account could \
         put a folder of its choice in its place",
        root.display()
    ))
    .hint(
        "choose a --home in a folder only administrators can change, such as one created from \
         an elevated terminal under %ProgramData%, or leave it out to use %ProgramData%\\fastdpi",
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global(home: Option<&str>) -> GlobalArgs {
        GlobalArgs { home: home.map(PathBuf::from), verbose: 1, quiet: false, no_color: true, json: false }
    }

    #[test]
    fn explicit_home_is_absolute_and_passed_through() {
        let ctx = Ctx::new(global(Some("some-dir")));
        assert!(ctx.home_explicit());
        assert!(ctx.paths.root.is_absolute());
        let args = ctx.passthrough_args();
        assert_eq!(args[0], "--home");
        assert_eq!(PathBuf::from(&args[1]), ctx.paths.root);
        assert_eq!(args[2], "-v");
    }

    #[test]
    fn chosen_homes_that_others_could_replace_are_refused_untouched() {
        // The temp folder belongs to the user running the tests, who could
        // move a data directory there away and put another in its place.
        let home = crate::server::tests::temp_home("chosen-home");
        std::fs::write(home.join("notes.txt"), "mine").unwrap();
        let err = check_chosen_home(&home.join("fastdpi")).unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.starts_with("refusing to use the data directory"), "{}", report.message);
        assert!(report.message.contains("put a folder of its choice in its place"), "{}", report.message);
        assert!(report.hint.unwrap().contains("--home"));
        assert!(!home.join("fastdpi").exists(), "nothing was created");
        assert!(Ctx::new(global(None)).protected_data(), "the default directory is always protected");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn administrators_ignore_the_driver_folder_variable() {
        let set = || Some(OsString::from(r"\\attacker.invalid\share\driver"));
        let warning = ignored_driver_dir(set(), true).expect("a warning");
        assert!(warning.starts_with(r"ignoring FASTDPI_WINDIVERT_DIR=\\attacker.invalid\share\driver"), "{warning}");
        assert_eq!(ignored_driver_dir(set(), false), None);
        assert_eq!(ignored_driver_dir(Some(OsString::new()), true), None);
        assert_eq!(ignored_driver_dir(None, true), None);
    }

    #[test]
    fn administrators_only_take_pipe_names_users_cannot_create_first() {
        use fastdpi_sys::pipe::PIPE_NAME;
        // Without administrator rights: any name (tests, side-by-side
        // installs); a client still checks who serves it.
        assert_eq!(control_pipe(Some("fastdpi-dev".into()), false), ("fastdpi-dev".to_string(), None));
        assert_eq!(control_pipe(None, false), (PIPE_NAME.to_string(), None));
        assert_eq!(control_pipe(Some(" ".into()), true), (PIPE_NAME.to_string(), None));
        // With them (elevated, or the service), a name a standard user may
        // create first, which would keep the engine from serving, is
        // ignored, and said to be.
        for squattable in [
            "fastdpi-dev",
            r"\\.\pipe\fastdpi",
            r"ProtectedPrefix\Administrators\..\..\fastdpi",
            r"ProtectedPrefix\Administrators\sub\fastdpi",
            r"ProtectedPrefix\Administrators\...",
            r"ProtectedPrefix\Administrators\",
            r"\\?\pipe\ProtectedPrefix\Administrators\fastdpi",
            r"\\server\pipe\ProtectedPrefix\Administrators\fastdpi",
        ] {
            let (pipe, warning) = control_pipe(Some(squattable.into()), true);
            assert_eq!(pipe, PIPE_NAME, "{squattable}");
            let warning = warning.unwrap_or_default();
            assert!(warning.contains(PIPE_ENV) && warning.contains(squattable), "{warning}");
        }
        for protected in [r"ProtectedPrefix\Administrators\fastdpi-it-1", r"\\.\PIPE\protectedprefix\administrators\x"]
        {
            assert_eq!(control_pipe(Some(protected.into()), true), (protected.to_string(), None));
        }
    }

    #[cfg(windows)]
    #[test]
    fn chosen_homes_whose_folder_is_missing_are_refused_before_it_is_made() {
        // Only administrators can change the Windows folder: the folders
        // above pass. What `secure` would create below it would take the
        // permissions it passes on, and be judged only once made.
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
        let missing = windows.join(format!("fastdpi-missing-{}", std::process::id()));
        let root = missing.join("deeper").join("fastdpi");
        assert!(matches!(fastdpi_sys::fsacl::ancestors_writable_by_non_admins(&root), Ok(None)));
        let err = check_chosen_home(&root).unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.contains("does not exist"), "{}", report.message);
        assert!(report.message.contains(&missing.join("deeper").display().to_string()), "{}", report.message);
        assert!(report.hint.unwrap().contains("elevated terminal"));
        assert!(!missing.exists(), "nothing was created");
        // A missing data directory in a folder that exists is fine: it is
        // what `secure` creates, with its final permissions.
        check_chosen_home(&windows.join(format!("fastdpi-missing-{}", std::process::id()))).unwrap();
    }

    /// A `--home` reached through a link is refused before anything below
    /// the link is looked at: following it (to judge the folders it leads
    /// to, or to list the directory) could lead to another computer. Here
    /// it leads to the Windows folder, which only administrators can
    /// change, so judging what it leads to would pass.
    #[cfg(windows)]
    #[test]
    fn chosen_homes_reached_through_a_link_are_refused_without_following_it() {
        let home = crate::server::tests::temp_home("chosen-link");
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
        let link = home.join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&windows)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let root = link.join(format!("fastdpi-missing-{}", std::process::id()));
        let report = crate::error::report(&check_chosen_home(&root).unwrap_err());
        assert!(report.message.contains("reached through"), "{}", report.message);
        assert!(report.message.contains(&link.display().to_string()), "{}", report.message);
        assert!(report.hint.unwrap().contains("real location"));
        // The link itself as the data directory is the lockdown's to refuse
        // (it moves aside a link another account made); nothing is listed
        // through it here.
        check_chosen_home(&link).unwrap_or_else(|e| {
            let message = crate::error::report(&e).message;
            assert!(!message.contains("holds"), "listed through the link: {message}");
        });
        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    /// With administrator rights (elevated, or the service) a data
    /// directory on another computer is refused before anything there is
    /// opened: even looking for links in it would sign in to that computer
    /// with the administrator's, or the machine's, credentials.
    #[cfg(windows)]
    #[test]
    fn privileged_processes_refuse_a_data_directory_off_local_drives() {
        for root in
            [r"\\attacker.invalid\share\fastdpi", r"\\?\UNC\attacker.invalid\share\fastdpi", r"\\.\pipe\fastdpi"]
        {
            let root = Path::new(root);
            let refused = |err: anyhow::Error| {
                let report = crate::error::report(&err);
                assert!(report.message.starts_with("refusing to use"), "{}", report.message);
                assert!(report.message.contains("network or device path"), "{}", report.message);
                assert!(report.hint.unwrap().contains("local drive"));
            };
            refused(crate::datadir::refuse_root(root, true).unwrap_err());
            refused(check_chosen_home(root).unwrap_err());
            refused(crate::datadir::EngineFiles::open_at(&Paths::with_root(root), true).unwrap_err());
            let mut ctx = crate::server::tests::test_ctx(root, "unused");
            for service in [false, true] {
                (ctx.elevated, ctx.service) = (!service, service);
                refused(ctx.prepare_data_dir().unwrap_err());
                refused(ctx.prepare_for_changes().unwrap_err());
                refused(ctx.writable_root().unwrap_err());
            }
            // Without them it is the user's own choice, and their own
            // credentials; the quarantine check still opens nothing there.
            crate::datadir::refuse_root(root, false).unwrap();
        }
    }

    #[test]
    fn only_unprivileged_processes_take_the_home_from_the_environment() {
        let flag = || Some(PathBuf::from("from-flag"));
        let env = || Some(OsString::from("from-env"));
        // Without administrator rights the variable still chooses it; the
        // command line wins over it.
        assert_eq!(chosen_home(None, env(), false), (HomeSource::Env, Some(PathBuf::from("from-env")), None));
        assert_eq!(chosen_home(flag(), env(), false), (HomeSource::Flag, flag(), None));
        assert_eq!(chosen_home(None, None, false), (HomeSource::Default, None, None));
        assert_eq!(chosen_home(None, Some(OsString::new()), true), (HomeSource::Default, None, None));
        // An empty --home is the default, whatever the environment says.
        assert_eq!(chosen_home(Some(PathBuf::new()), env(), false), (HomeSource::Default, None, None));
        // With them (elevated, or the service) only --home counts: the
        // variable may come from a user's environment (HKCU), which any
        // program of theirs can set. It is ignored, and said to be.
        assert_eq!(chosen_home(flag(), env(), true), (HomeSource::Flag, flag(), None));
        let (source, home, warning) = chosen_home(None, env(), true);
        assert_eq!((source, home), (HomeSource::Default, None));
        let warning = warning.unwrap_or_default();
        assert!(warning.contains(HOME_ENV) && warning.contains("from-env") && warning.contains("--home"), "{warning}");
    }

    #[test]
    fn only_a_home_from_the_command_line_reaches_elevated_processes() {
        let env = Some(OsString::from("from-env"));
        // Elevated: the variable is ignored, the default directory used.
        let (ctx, warnings) = Ctx::build(global(None), false, true, env.clone(), None);
        assert_eq!(ctx.home, HomeSource::Default);
        assert!(!ctx.home_explicit() && ctx.protected_data());
        assert_eq!(ctx.paths.root, Paths::default_root());
        assert!(warnings.iter().any(|w| w.contains(HOME_ENV)), "{warnings:?}");
        assert_eq!(ctx.passthrough_args(), vec![OsString::from("-v")]);
        assert_eq!(crate::commands::service::service_args(&ctx, None, None), ["service-run"]);
        ctx.check_home_for_elevated("`fastdpi on`").unwrap();
        // The service too.
        let (ctx, warnings) = Ctx::build(global(None), true, false, env.clone(), None);
        assert_eq!(ctx.home, HomeSource::Default);
        assert!(!warnings.is_empty());
        // Unelevated, the variable chooses the directory, but is neither
        // handed to an elevated child as `--home` nor relied on there: such
        // a start is refused, with how to choose it explicitly.
        let (ctx, warnings) = Ctx::build(global(None), false, false, env.clone(), None);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(ctx.home, HomeSource::Env);
        assert!(ctx.home_explicit() && ctx.paths.root.is_absolute() && ctx.paths.root.ends_with("from-env"));
        assert_eq!(ctx.passthrough_args(), vec![OsString::from("-v")]);
        assert_eq!(crate::commands::service::service_args(&ctx, None, None), ["service-run"]);
        let err = ctx.check_home_for_elevated("`fastdpi on`").unwrap_err();
        let report = crate::error::report(&err);
        assert!(report.message.contains(HOME_ENV) && report.message.contains("`fastdpi on`"), "{}", report.message);
        assert!(report.hint.unwrap().contains("--home"));
        // A --home on the command line is passed on, elevated or not.
        for elevated in [false, true] {
            let (ctx, _) = Ctx::build(global(Some("from-flag")), false, elevated, env.clone(), None);
            assert_eq!(ctx.home, HomeSource::Flag);
            assert!(ctx.paths.root.ends_with("from-flag"));
            assert_eq!(ctx.passthrough_args()[0], "--home");
            ctx.check_home_for_elevated("`fastdpi on`").unwrap();
        }
    }

    #[test]
    fn quarantine_folders_are_never_data_directories() {
        let home = crate::server::tests::temp_home("quarantine-root");
        for root in [
            home.join("quarantine-20261210-120000"),
            home.join("quarantine-20261210-120000").join("profiles"),
            home.join("fastdpi.quarantine-20261210-120000"),
        ] {
            std::fs::create_dir_all(root.join("profiles")).unwrap();
            std::fs::write(root.join("profiles").join("default.toml"), "planted").unwrap();
            let refused = |err: anyhow::Error| {
                let report = crate::error::report(&err);
                assert!(report.message.starts_with("refusing to use"), "{}", report.message);
                assert!(report.message.contains("quarantine folder"), "{}", report.message);
                assert!(report.hint.unwrap().contains("--home"));
            };
            // Whoever runs it, before anything else is judged or changed.
            refused(check_chosen_home(&root).unwrap_err());
            let ctx = crate::server::tests::test_ctx(&root, "unused");
            refused(ctx.prepare_data_dir().unwrap_err());
            refused(ctx.prepare_for_changes().unwrap_err());
            refused(ctx.writable_root().unwrap_err());
            refused(crate::datadir::EngineFiles::open_at(&ctx.paths, false).unwrap_err());
            assert_eq!(std::fs::read(root.join("profiles").join("default.toml")).unwrap(), b"planted");
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The data directory a standard user created first, as a junction
    /// (to `\RPC Control`, say, whose object-manager links can lead to
    /// another computer): an elevated process reads nothing through it,
    /// not even before it is locked down: not `config.toml`, no profile,
    /// list or plugin, no listing of their folders. Without elevation it is
    /// read plainly, as before.
    #[cfg(windows)]
    #[test]
    fn privileged_processes_read_nothing_through_a_planted_link() {
        let home = crate::server::tests::temp_home("privileged-links");
        let attacker = home.join("attacker");
        for dir in ["profiles", "lists", "plugins"] {
            std::fs::create_dir_all(attacker.join(dir)).unwrap();
        }
        std::fs::write(attacker.join("config.toml"), "default-profile = \"planted\"\n").unwrap();
        std::fs::write(attacker.join("profiles").join("planted.toml"), "extends = \"minimal\"\n").unwrap();
        std::fs::write(attacker.join("lists").join("planted.txt"), "*\n").unwrap();
        std::fs::write(attacker.join("plugins").join("planted.lua"), "return {}").unwrap();
        let root = home.join("fastdpi");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&root)
            .arg(&attacker)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let mut ctx = crate::server::tests::test_ctx(&root, "unused");

        // Without administrator rights: plain reads, as before (profiles
        // were refused behind links already, but looked for through them).
        assert_eq!(ctx.config().unwrap().default_profile, "planted");
        assert!(ctx.store().list().iter().any(|e| e.name == "planted"));

        ctx.elevated = true;
        let refused = |text: String| assert!(text.contains("junction"), "{text}");
        refused(crate::error::report(&ctx.config().unwrap_err()).message);
        refused(ctx.store().load("planted").unwrap_err().to_string());
        refused(ctx.store().load("minimal").unwrap_err().to_string());
        assert!(!ctx.store().list().iter().any(|e| e.name == "planted"), "the folder is not listed");
        let paths = ctx.read_paths();
        refused(paths.read_file(&paths.config_file()).unwrap_err().to_string());
        assert!(paths.list_files(&paths.lists_dir(), "txt").is_empty());
        assert!(paths.list_files(&paths.plugins_dir(), "lua").is_empty());
        refused(crate::error::report(&crate::commands::list::load_list(&paths, "planted").unwrap_err()).message);
        refused(crate::error::report(&ctx.update_config(&[("default-profile", Some("x"))]).unwrap_err()).message);
        assert_eq!(std::fs::read_to_string(attacker.join("config.toml")).unwrap(), "default-profile = \"planted\"\n");
        // Nor is the link resolved to look for a quarantine folder.
        crate::datadir::refuse_quarantine(&root).unwrap();
        assert!(crate::datadir::quarantine_folders(&root).is_empty());

        // A file outside the data directory: no link on its way either, and
        // never a network path.
        let outside = home.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("mine.toml"), "extends = \"minimal\"\n").unwrap();
        let linked = home.join("linked");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&linked)
            .arg(&outside)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        // (A data directory not made yet: the base is the built-in.)
        let mut plain = crate::server::tests::test_ctx(&home.join("not-yet"), "unused");
        plain.elevated = true;
        let store = plain.store();
        assert_eq!(store.load_file(&outside.join("mine.toml")).unwrap().name, "mine");
        refused(store.load_file(&linked.join("mine.toml")).unwrap_err().to_string());
        let unc = store.load_file(Path::new(r"\\attacker.invalid\share\mine.toml")).unwrap_err().to_string();
        assert!(unc.contains("network or device path"), "{unc}");

        let _ = std::fs::remove_dir(&linked);
        let _ = std::fs::remove_dir(&root);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Once `prepare_data_dir` has locked the data directory down, a
    /// privileged process only reads what administrators control: a
    /// directory others can change (the temp folder, here) is refused.
    #[cfg(windows)]
    #[test]
    fn secured_processes_read_only_what_administrators_control() {
        let home = crate::server::tests::temp_home("secured-reads");
        Paths::with_root(&home).ensure().unwrap();
        std::fs::write(home.join("config.toml"), "default-profile = \"minimal\"\n").unwrap();
        let mut ctx = crate::server::tests::test_ctx(&home, "unused");
        ctx.elevated = true;
        assert_eq!(ctx.config().unwrap().default_profile, "minimal", "not locked down yet: no link, so read");
        ctx.secured.store(true, std::sync::atomic::Ordering::SeqCst);
        let report = crate::error::report(&ctx.config().unwrap_err());
        assert!(report.message.contains("not limited to administrators"), "{}", report.message);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_home_means_default() {
        let ctx = Ctx::new(global(Some("")));
        assert!(!ctx.home_explicit());
        assert_eq!(ctx.passthrough_args(), vec![OsString::from("-v")]);
    }
}
