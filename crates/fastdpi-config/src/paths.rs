//! On-disk layout.
//!
//! ```text
//! <root>/                    %ProgramData%\fastdpi  (or $FASTDPI_HOME)
//!   config.toml              GeneralConfig
//!   profiles/<name>.toml     user profiles
//!   plugins/<name>.lua       plugins
//!   lists/<name>.txt         user host lists
//!   state/learned.json       auto-mode knowledge
//!   logs/                    log files
//!   driver/                  WinDivert.dll + WinDivert64.sys (if not next to the exe)
//! ```
//!
//! On non-Windows systems the default root is `$XDG_CONFIG_HOME/fastdpi`
//! (or `~/.config/fastdpi`).
//!
//! On Windows the engine reads (and writes) this directory with
//! administrator rights, so nothing below the root, the root included, may
//! be a junction, symbolic link, mount point or other reparse point: whoever
//! made the link would choose what the engine loads.
//! [`Paths::check_no_links`] refuses such paths before they are used.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub root: PathBuf,
}

impl Paths {
    /// `$FASTDPI_HOME` if set, else the platform default described above.
    pub fn detect() -> Self {
        let env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from);
        if let Some(home) = env("FASTDPI_HOME") {
            return Self::with_root(home);
        }
        // %ProgramData% rather than %APPDATA%: the engine runs elevated or as
        // a service, and every account must see the same configuration.
        #[cfg(windows)]
        let root = env("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("fastdpi");
        #[cfg(not(windows))]
        let root = env("XDG_CONFIG_HOME")
            .or_else(|| env("HOME").map(|home| home.join(".config")))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("fastdpi");
        Self::with_root(root)
    }
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.toml")
    }
    pub fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }
    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }
    pub fn lists_dir(&self) -> PathBuf {
        self.root.join("lists")
    }
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }
    pub fn learned_file(&self) -> PathBuf {
        self.state_dir().join("learned.json")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
    pub fn driver_dir(&self) -> PathBuf {
        self.root.join("driver")
    }
    pub fn profile_file(&self, name: &str) -> PathBuf {
        self.profiles_dir().join(format!("{name}.toml"))
    }
    pub fn plugin_file(&self, name: &str) -> PathBuf {
        self.plugins_dir().join(format!("{name}.lua"))
    }
    /// Resolves a list reference from a profile: absolute paths as-is,
    /// otherwise `<root>/lists/<ref>` (adding `.txt` if it has no extension).
    pub fn resolve_list(&self, reference: &str) -> PathBuf {
        let path = Path::new(reference);
        if path.is_absolute() {
            return path.to_path_buf();
        }
        let mut resolved = self.lists_dir().join(path);
        if resolved.extension().is_none() {
            resolved.set_extension("txt");
        }
        resolved
    }
    /// Creates root and every sub-directory (idempotent), refusing links
    /// ([`check_no_links`](Self::check_no_links)). Access control is
    /// applied separately by the caller (fastdpi-sys).
    pub fn ensure(&self) -> std::io::Result<()> {
        for dir in [
            self.root.clone(),
            self.profiles_dir(),
            self.plugins_dir(),
            self.lists_dir(),
            self.state_dir(),
            self.logs_dir(),
            self.driver_dir(),
        ] {
            self.check_no_links(&dir)?;
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// Fails when the root, or anything between the root and `path` (`path`
    /// included), is a reparse point (see the module docs); what does not
    /// exist yet passes. Paths outside the root are not checked. Always Ok
    /// off Windows, where no elevated engine reads the directory.
    pub fn check_no_links(&self, path: &Path) -> std::io::Result<()> {
        let Ok(relative) = path.strip_prefix(&self.root) else { return Ok(()) };
        let mut current = self.root.clone();
        if !is_link_free(&current)? {
            return Err(link_error(&current));
        }
        for component in relative.components() {
            current.push(component);
            if !is_link_free(&current)? {
                return Err(link_error(&current));
            }
        }
        Ok(())
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// False when `path` exists and is a reparse point (Windows); true when it
/// does not exist.
fn is_link_free(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        #[cfg(windows)]
        Ok(meta) => {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            Ok(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        }
        #[cfg(not(windows))]
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

fn link_error(path: &Path) -> std::io::Error {
    std::io::Error::other(format!(
        "{} is a junction, symbolic link or other reparse point; fastdpi does not follow those in its data \
         directory (replace it with a plain file or folder)",
        path.display()
    ))
}
