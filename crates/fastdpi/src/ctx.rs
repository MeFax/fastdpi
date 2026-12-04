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
        Ctx { global, paths, home_explicit, pipe }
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

    /// Creates the data directory layout. When elevated and using the
    /// default location (`%ProgramData%\fastdpi`), also applies the
    /// protected DACL so standard users cannot plant profiles or plugins
    /// that the elevated engine would load. A directory chosen with
    /// `--home` is left as the user set it up.
    pub fn prepare_data_dir(&self) -> anyhow::Result<()> {
        self.paths
            .ensure()
            .with_context(|| format!("cannot create the data directory {}", self.paths.root.display()))?;
        if fastdpi_sys::admin::is_elevated()
            && !self.home_explicit
            && let Err(e) = fastdpi_sys::fsacl::secure_dir(&self.paths.root)
        {
            tracing::warn!("cannot secure {}: {e}", self.paths.root.display());
        }
        Ok(())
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
