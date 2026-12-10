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

pub struct Ctx {
    pub global: GlobalArgs,
    pub paths: Paths,
    /// The data directory came from `--home` / `FASTDPI_HOME`.
    pub home_explicit: bool,
    /// Control pipe name.
    pub pipe: String,
    /// This process is the Windows service.
    pub service: bool,
    /// This process runs with administrator rights, read once at start
    /// (tests build contexts that are not, whoever runs them).
    pub elevated: bool,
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
        let home = global.home.clone().filter(|h| !h.as_os_str().is_empty());
        let home_explicit = home.is_some();
        let paths = match home {
            Some(home) => Paths::with_root(std::path::absolute(&home).unwrap_or(home)),
            None => Paths::detect(),
        };
        let elevated = fastdpi_sys::admin::is_elevated();
        let (pipe, ignored) = control_pipe(std::env::var(PIPE_ENV).ok(), elevated || service);
        if let Some(warning) = ignored {
            crate::ui::warning(&warning);
            tracing::warn!("{warning}");
        }
        Ctx { global, paths, home_explicit, pipe, service, elevated }
    }

    pub fn json(&self) -> bool {
        self.global.json
    }

    pub fn store(&self) -> ProfileStore {
        ProfileStore::new(self.paths.clone())
    }

    /// `config.toml` (defaults when missing).
    pub fn config(&self) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        GeneralConfig::load(&path).map_err(|e| {
            Failure::new(e.to_string()).hint(format!("fix or delete {} to use the defaults", path.display())).into()
        })
    }

    /// Changes keys of `config.toml` ([`GeneralConfig::update`]: the rest
    /// of the file stays as it is), never through a link.
    pub fn update_config(&self, changes: &[(&str, Option<&str>)]) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        self.paths.check_no_links(&path)?;
        GeneralConfig::update(&path, changes).with_context(|| format!("cannot save {}", path.display()))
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
        !self.home_explicit || self.service || self.elevated
    }

    /// Creates the data directory layout. When elevated, also locks it down
    /// ([`fastdpi_sys::datadir::secure`]): links planted in it are removed,
    /// only administrators may change anything, and only they may read the
    /// learned state and the logs. Failing that, nothing elevated may use
    /// it.
    ///
    /// A directory chosen with `--home` or `FASTDPI_HOME` gets the same,
    /// since an administrator's engine loads its profiles and plugins and
    /// rewrites its learned state: it is refused instead, before anything
    /// changes, when a folder above it lets another account move it away
    /// and put its own in its place, or does not exist yet, or when it
    /// holds anything but a data directory's files (fastdpi does not lock
    /// down a folder with other contents).
    pub fn prepare_data_dir(&self) -> anyhow::Result<()> {
        let root = &self.paths.root;
        if !self.elevated {
            return self.paths.ensure().with_context(|| format!("cannot create the data directory {}", root.display()));
        }
        if self.home_explicit {
            check_chosen_home(root)?;
        }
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
        if self.home_explicit {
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
        Ok(())
    }

    /// Before a command changes the data directory (profiles, plugins,
    /// `config.toml`): when this process is elevated, the directory is
    /// secured first ([`prepare_data_dir`](Self::prepare_data_dir)), like
    /// for the engine. Until then another account could still change its
    /// folders, and an administrator's write or delete there must not be
    /// redirected by a link swapped in at the right moment. The writes
    /// themselves never follow links either ([`Self::writable_root`]).
    pub fn prepare_for_changes(&self) -> anyhow::Result<()> {
        if self.elevated { self.prepare_data_dir() } else { Ok(()) }
    }

    /// The data directory (created when missing) for checked writes:
    /// nothing written, created or deleted through it follows a link
    /// ([`fastdpi_sys::datadir::DataRoot::write`]).
    pub fn writable_root(&self) -> anyhow::Result<fastdpi_sys::datadir::DataRoot> {
        let root = &self.paths.root;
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
    /// verbosity (`--home DIR -v`). Elevated children do not inherit the
    /// environment, so `FASTDPI_HOME` is passed explicitly too.
    pub fn passthrough_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        if self.home_explicit {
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
/// must not lock down and use: one in a folder that lets another account
/// move it away and put its own in its place (no permissions on the
/// directory itself can prevent that), one in a folder that does not exist
/// yet (it would be created with what its parent passes on, judged only
/// afterwards), or one that holds anything but a data directory's files.
/// Changes nothing.
pub fn check_chosen_home(root: &Path) -> anyhow::Result<()> {
    match fastdpi_sys::fsacl::ancestors_writable_by_non_admins(root) {
        Ok(None) => {}
        Ok(Some(exposure)) => return Err(exposed_home(root, &exposure)),
        Err(e) => return Err(Failure::new(format!("cannot check who can change {}: {e}", root.display())).into()),
    }
    // Folders made above it would take whatever the nearest existing one
    // passes on (`C:\` lets every user change its subfolders' contents),
    // and could only be judged once made.
    if let Some(parent) = root.parent()
        && matches!(std::fs::symlink_metadata(parent), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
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
             --home (or FASTDPI_HOME) in a folder that exists",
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
            "point --home (or FASTDPI_HOME) at a folder of its own, empty or missing, or leave it out to use \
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
        "choose a --home (or FASTDPI_HOME) in a folder only administrators can change, such as one created from \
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
        assert!(ctx.home_explicit);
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

    #[test]
    fn empty_home_means_default() {
        let ctx = Ctx::new(global(Some("")));
        assert!(!ctx.home_explicit);
        assert_eq!(ctx.passthrough_args(), vec![OsString::from("-v")]);
    }
}
