//! Per-invocation context: global flags, the data directory and the
//! configuration stores.

use crate::cli::GlobalArgs;
use crate::error::Failure;
use anyhow::Context as _;
use fastdpi_config::{GeneralConfig, Paths, ProfileStore};
use std::ffi::OsString;
use std::path::PathBuf;

/// Overrides the control pipe name (tests and side-by-side installs).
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
}

impl Ctx {
    pub fn new(global: GlobalArgs) -> Ctx {
        let home = global.home.clone().filter(|h| !h.as_os_str().is_empty());
        let home_explicit = home.is_some();
        let paths = match home {
            Some(home) => Paths::with_root(std::path::absolute(&home).unwrap_or(home)),
            None => Paths::detect(),
        };
        let pipe = std::env::var(PIPE_ENV)
            .ok()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| fastdpi_sys::pipe::PIPE_NAME.to_string());
        Ctx { global, paths, home_explicit, pipe, service: false }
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

    pub fn save_config(&self, config: &GeneralConfig) -> anyhow::Result<()> {
        let path = self.paths.config_file();
        self.paths.check_no_links(&path)?;
        config.save(&path).with_context(|| format!("cannot save {}", path.display()))
    }

    /// The configured default profile name.
    pub fn default_profile(&self) -> anyhow::Result<String> {
        Ok(self.config()?.default_profile)
    }

    /// `-p NAME` if given, else the default profile.
    pub fn profile_or_default(&self, profile: Option<&str>) -> anyhow::Result<String> {
        match profile {
            Some(name) => Ok(name.to_string()),
            None => self.default_profile(),
        }
    }

    /// True when everything the engine loads from the data directory must
    /// be changeable by administrators only: the default directory, which
    /// [`prepare_data_dir`](Self::prepare_data_dir) locks down, and any
    /// directory the service runs from.
    pub fn protected_data(&self) -> bool {
        !self.home_explicit || self.service
    }

    /// Creates the data directory layout. When elevated and using the
    /// default location (`%ProgramData%\fastdpi`), also locks it down
    /// ([`fastdpi_sys::datadir::secure`]): links planted in it are removed,
    /// only administrators may change anything, and only they may read the
    /// learned state and the logs. Failing that, nothing elevated may use
    /// it. A directory chosen with `--home` is left as the user set it up,
    /// apart from links, which are refused everywhere.
    pub fn prepare_data_dir(&self) -> anyhow::Result<()> {
        let root = &self.paths.root;
        if !fastdpi_sys::admin::is_elevated() || self.home_explicit {
            return self.paths.ensure().with_context(|| format!("cannot create the data directory {}", root.display()));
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
        if secured.changed {
            tracing::info!("secured the data directory {} ({} files rewritten)", root.display(), secured.refreshed);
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
        if fastdpi_sys::admin::is_elevated() { self.prepare_data_dir() } else { Ok(()) }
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
    fn empty_home_means_default() {
        let ctx = Ctx::new(global(Some("")));
        assert!(!ctx.home_explicit);
        assert_eq!(ctx.passthrough_args(), vec![OsString::from("-v")]);
    }
}
