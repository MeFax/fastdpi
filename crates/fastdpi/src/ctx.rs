//! Per-invocation context: global flags, data directory, output settings.

use crate::cli::GlobalArgs;
use crate::error::HintExt as _;
use crate::ui;
use anyhow::Context as _;
use fastdpi_config::{GeneralConfig, Paths, Profile, ProfileStore};
use std::path::Path;

pub struct Ctx {
    pub global: GlobalArgs,
    pub paths: Paths,
}

impl Ctx {
    pub fn new(global: GlobalArgs) -> Ctx {
        let paths = match &global.home {
            Some(home) => Paths::with_root(home),
            None => Paths::detect(),
        };
        Ctx { global, paths }
    }

    pub fn json(&self) -> bool {
        self.global.json
    }

    pub fn store(&self) -> ProfileStore {
        ProfileStore::new(self.paths.clone())
    }

    /// `config.toml` (defaults when missing).
    pub fn general(&self) -> anyhow::Result<GeneralConfig> {
        let path = self.paths.config_file();
        GeneralConfig::load(&path).with_hint(|| {
            format!(
                "fix or delete {} (it is recreated with defaults)",
                path.display()
            )
        })
    }

    /// `config.toml`, or defaults with a warning when it is broken. For
    /// commands that only need the default profile name.
    pub fn general_or_default(&self) -> GeneralConfig {
        match self.general() {
            Ok(config) => config,
            Err(e) => {
                ui::warning(format!("{e:#}; using defaults"));
                GeneralConfig::default()
            }
        }
    }

    /// The default profile name from `config.toml`.
    pub fn default_profile_name(&self) -> String {
        self.general_or_default().default_profile
    }

    /// Loads a profile by name with a helpful error.
    pub fn load_profile(&self, name: &str) -> anyhow::Result<Profile> {
        load_profile(&self.store(), name)
    }

    /// Root given explicitly (`--home` / `FASTDPI_HOME`), to forward to
    /// child processes that do not inherit the environment.
    pub fn home_override(&self) -> Option<&Path> {
        self.global.home.as_deref()
    }

    /// Creates the data directory (when elevated) and applies the protected
    /// DACL, warning when that fails.
    ///
    /// The DACL replaces inherited permissions on the whole tree, so it is
    /// only applied to the default root, to a directory fastdpi just
    /// created, or to one holding nothing but fastdpi's own layout; never
    /// to an arbitrary existing folder given with `--home`.
    pub fn prepare_data_dir(&self) {
        if !fastdpi_sys::admin::is_elevated() {
            return;
        }
        let root = self.paths.root();
        let existed = root.exists();
        if let Err(e) = self.paths.ensure() {
            ui::warning(format!(
                "cannot create the data directory {}: {e}",
                root.display()
            ));
            return;
        }
        let safe = self.global.home.is_none() || !existed || only_fastdpi_layout(root);
        if !safe {
            tracing::warn!(
                "not changing the permissions of {}: it contains other files; keep it writable only by administrators, because the engine runs its plugins and profiles with administrator rights",
                root.display()
            );
            return;
        }
        if let Err(e) = fastdpi_sys::fsacl::secure_dir(root) {
            ui::warning(format!(
                "cannot secure the data directory {}: {e}",
                root.display()
            ));
        }
    }
}

/// Entries fastdpi itself creates in its data directory.
const LAYOUT: &[&str] = &[
    "config.toml",
    "profiles",
    "plugins",
    "lists",
    "state",
    "logs",
    "driver",
];

/// True when `dir` contains nothing but fastdpi's own files and folders
/// (and the temporary files of its atomic writes).
pub fn only_fastdpi_layout(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().all(|e| {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        LAYOUT.contains(&name.as_str())
            || (name.starts_with("config.toml") && name.ends_with(".tmp"))
    })
}

/// Loads `name` from `store`, turning "not found" into a hinted error.
pub fn load_profile(store: &ProfileStore, name: &str) -> anyhow::Result<Profile> {
    match store.load(name) {
        Ok(p) => Ok(p),
        Err(e @ fastdpi_config::ConfigError::NotFound(_)) => {
            Err(e).hint("list the available profiles with `fastdpi profile list`")
        }
        Err(e) => Err(e).with_context(|| format!("cannot load profile '{name}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_detection() {
        let dir = std::env::temp_dir().join(format!("fastdpi-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Empty: nothing foreign.
        assert!(only_fastdpi_layout(&dir));
        Paths::with_root(&dir).ensure().unwrap();
        std::fs::write(dir.join("config.toml"), "").unwrap();
        assert!(only_fastdpi_layout(&dir));
        std::fs::write(dir.join("photos.zip"), "").unwrap();
        assert!(!only_fastdpi_layout(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!only_fastdpi_layout(&dir), "missing directory");
    }
}
