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

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Environment variable that overrides the root directory.
pub const HOME_ENV: &str = "FASTDPI_HOME";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub root: PathBuf,
}

impl Paths {
    /// `$FASTDPI_HOME` if set, else the platform default described above.
    pub fn detect() -> Self {
        Self::detect_with(|key| std::env::var_os(key))
    }

    /// [`Paths::detect`] with an injectable environment lookup (empty values
    /// count as unset).
    fn detect_with(env: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |key: &str| env(key).filter(|v| !v.is_empty()).map(PathBuf::from);
        match var(HOME_ENV) {
            Some(home) => Self::with_root(home),
            None => Self::with_root(platform_default_root(&var)),
        }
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
        let path = Path::new(reference.trim());
        // `has_root` also covers drive-less rooted Windows paths such as
        // `\lists\x.txt`, which are not relative to the lists directory.
        if path.is_absolute() || path.has_root() {
            return path.to_path_buf();
        }
        let joined = self.lists_dir().join(path);
        if joined.extension().is_some() {
            return joined;
        }
        let mut with_ext = joined.into_os_string();
        with_ext.push(".txt");
        PathBuf::from(with_ext)
    }

    /// Creates root and every sub-directory (idempotent). Access control is
    /// applied separately by the caller (fastdpi-sys).
    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        for dir in [
            self.profiles_dir(),
            self.plugins_dir(),
            self.lists_dir(),
            self.state_dir(),
            self.logs_dir(),
            self.driver_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// `%ProgramData%\fastdpi`, falling back to `C:\ProgramData\fastdpi`.
#[cfg(windows)]
fn platform_default_root(var: &dyn Fn(&str) -> Option<PathBuf>) -> PathBuf {
    var("ProgramData")
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("fastdpi")
}

/// `$XDG_CONFIG_HOME/fastdpi`, else `~/.config/fastdpi`, else `/etc/fastdpi`.
#[cfg(not(windows))]
fn platform_default_root(var: &dyn Fn(&str) -> Option<PathBuf>) -> PathBuf {
    // The XDG base directory spec says relative values must be ignored.
    if let Some(xdg) = var("XDG_CONFIG_HOME").filter(|p| p.is_absolute()) {
        return xdg.join("fastdpi");
    }
    match var("HOME") {
        Some(home) => home.join(".config").join("fastdpi"),
        None => PathBuf::from("/etc/fastdpi"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn detect(vars: &[(&str, &str)]) -> Paths {
        let map: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        Paths::detect_with(|k| map.get(k).cloned())
    }

    #[test]
    fn fastdpi_home_wins() {
        let home = if cfg!(windows) { r"D:\fd" } else { "/opt/fd" };
        let paths = detect(&[
            (HOME_ENV, home),
            ("ProgramData", r"C:\PD"),
            ("XDG_CONFIG_HOME", "/x"),
            ("HOME", "/h"),
        ]);
        assert_eq!(paths.root(), Path::new(home));
    }

    #[test]
    fn empty_fastdpi_home_is_ignored() {
        let paths = detect(&[(HOME_ENV, ""), ("ProgramData", r"C:\PD"), ("HOME", "/h")]);
        if cfg!(windows) {
            assert_eq!(paths.root(), Path::new(r"C:\PD\fastdpi"));
        } else {
            assert_eq!(paths.root(), Path::new("/h/.config/fastdpi"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_defaults() {
        assert_eq!(
            detect(&[("ProgramData", r"E:\Data")]).root(),
            Path::new(r"E:\Data\fastdpi")
        );
        assert_eq!(
            detect(&[("ProgramData", "")]).root(),
            Path::new(r"C:\ProgramData\fastdpi")
        );
        assert_eq!(detect(&[]).root(), Path::new(r"C:\ProgramData\fastdpi"));
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_defaults() {
        assert_eq!(
            detect(&[("XDG_CONFIG_HOME", "/xdg"), ("HOME", "/h")]).root(),
            Path::new("/xdg/fastdpi")
        );
        assert_eq!(
            detect(&[("XDG_CONFIG_HOME", "rel"), ("HOME", "/h")]).root(),
            Path::new("/h/.config/fastdpi")
        );
        assert_eq!(
            detect(&[("HOME", "/h")]).root(),
            Path::new("/h/.config/fastdpi")
        );
        assert_eq!(detect(&[]).root(), Path::new("/etc/fastdpi"));
    }

    #[test]
    fn detect_real_env_does_not_panic() {
        assert!(!Paths::detect().root().as_os_str().is_empty());
    }

    #[test]
    fn layout() {
        let p = Paths::with_root("root");
        let root = Path::new("root");
        assert_eq!(p.config_file(), root.join("config.toml"));
        assert_eq!(
            p.profile_file("turkey"),
            root.join("profiles").join("turkey.toml")
        );
        assert_eq!(p.plugin_file("x"), root.join("plugins").join("x.lua"));
        assert_eq!(p.learned_file(), root.join("state").join("learned.json"));
        assert_eq!(p.logs_dir(), root.join("logs"));
        assert_eq!(p.driver_dir(), root.join("driver"));
    }

    #[test]
    fn resolve_list_relative_and_absolute() {
        let p = Paths::with_root("root");
        let lists = Path::new("root").join("lists");
        assert_eq!(p.resolve_list("my"), lists.join("my.txt"));
        assert_eq!(p.resolve_list(" my "), lists.join("my.txt"));
        assert_eq!(p.resolve_list("my.list"), lists.join("my.list"));
        assert_eq!(p.resolve_list("sub/extra"), lists.join("sub/extra.txt"));
        let abs = if cfg!(windows) {
            r"C:\lists\x"
        } else {
            "/srv/lists/x"
        };
        assert_eq!(p.resolve_list(abs), Path::new(abs));
    }

    #[test]
    fn ensure_creates_everything_idempotently() {
        let dir = std::env::temp_dir().join(format!("fastdpi-config-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = Paths::with_root(dir.join("nested"));
        p.ensure().unwrap();
        p.ensure().unwrap();
        for d in [
            p.profiles_dir(),
            p.plugins_dir(),
            p.lists_dir(),
            p.state_dir(),
            p.logs_dir(),
            p.driver_dir(),
        ] {
            assert!(d.is_dir(), "{} missing", d.display());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
