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
//!   update/                  a downloaded fastdpi release waiting to be installed
//! ```
//!
//! `%ProgramData%` is the folder the system defines, not the environment
//! variable of that name (see [`Paths::default_root`]). On non-Windows
//! systems the default root is `$XDG_CONFIG_HOME/fastdpi` (or
//! `~/.config/fastdpi`).
//!
//! On Windows the engine reads (and writes) this directory with
//! administrator rights, so nothing below the root, the root included, may
//! be a junction, symbolic link, mount point or other reparse point: whoever
//! made the link would choose what the engine loads.
//! [`Paths::check_no_links`] refuses such paths before they are used.

use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Reads a file the engine loads: a list, profile or plugin (see
/// [`Paths::read_file`]). A file that does not exist is an error of kind
/// `NotFound`.
pub type FileReader = Arc<dyn Fn(&Path) -> std::io::Result<Vec<u8>> + Send + Sync>;

/// Lists the plain files of a folder of the data directory (see
/// [`Paths::list_files`]): none when it does not exist.
pub type DirLister = Arc<dyn Fn(&Path) -> std::io::Result<Vec<PathBuf>> + Send + Sync>;

#[derive(Clone)]
pub struct Paths {
    pub root: PathBuf,
    /// How lists, profiles, plugins and `config.toml` are read; plain
    /// reads when `None`.
    reader: Option<FileReader>,
    /// How the folders of profiles, plugins and lists are listed; plainly
    /// when `None`.
    lister: Option<DirLister>,
}

/// Two layouts are equal when their roots are: the reader is how files are
/// read, not where they are.
impl PartialEq for Paths {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
    }
}

impl Eq for Paths {}

impl std::fmt::Debug for Paths {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paths")
            .field("root", &self.root)
            .field("checked_reads", &self.reader.is_some())
            .field("checked_lists", &self.lister.is_some())
            .finish()
    }
}

impl Paths {
    /// `$FASTDPI_HOME` if set, else the platform default described above.
    /// (The `fastdpi` binary does not use this: with administrator rights
    /// it ignores the variable and takes only `--home`.)
    pub fn detect() -> Self {
        let env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from);
        if let Some(home) = env("FASTDPI_HOME") {
            return Self::with_root(home);
        }
        Self::with_root(Self::default_root())
    }

    /// The platform default described above, ignoring `$FASTDPI_HOME`.
    ///
    /// On Windows `%ProgramData%` rather than `%APPDATA%`: the engine runs
    /// elevated or as a service, and every account must see the same
    /// configuration. The folder comes from the system's own definition,
    /// never from the `ProgramData` environment variable
    /// ([`fastdpi_sys::install::program_data`]): a user's environment reaches
    /// the processes they elevate, and the elevated engine locks this
    /// directory down and trusts it.
    pub fn default_root() -> PathBuf {
        #[cfg(windows)]
        let base = fastdpi_sys::install::program_data().unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"));
        #[cfg(not(windows))]
        let base = {
            let env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from);
            env("XDG_CONFIG_HOME")
                .or_else(|| env("HOME").map(|home| home.join(".config")))
                .unwrap_or_else(|| ".".into())
        };
        base.join("fastdpi")
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), reader: None, lister: None }
    }

    /// These paths, with list files, profiles (`extends` bases and a profile
    /// file named by path included) and plugins read by `reader`
    /// ([`read_file`](Self::read_file)): the engine passes one that opens
    /// each file once, checks that handle (no link, inside the data
    /// directory or, elevated, only changeable by administrators) and reads
    /// from it, so nothing can be swapped in between the check and the
    /// read.
    pub fn with_reader(mut self, reader: FileReader) -> Self {
        self.reader = Some(reader);
        self
    }

    /// These paths, with the folders of profiles, plugins and lists listed
    /// by `lister` ([`list_files`](Self::list_files)): elevated code passes
    /// one that follows no link to the folder and none in it.
    pub fn with_lister(mut self, lister: DirLister) -> Self {
        self.lister = Some(lister);
        self
    }

    /// True when files are read through a reader
    /// ([`with_reader`](Self::with_reader)): the paths of an elevated
    /// process, which must not follow links to see whether a file exists
    /// either ([`file_exists`](Self::file_exists)).
    pub fn checked(&self) -> bool {
        self.reader.is_some()
    }

    /// The contents of `path`, a list, profile, plugin or configuration
    /// file, through the reader given with [`with_reader`](Self::with_reader),
    /// else read plainly. `NotFound` when it does not exist.
    pub fn read_file(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        match &self.reader {
            Some(reader) => reader(path),
            None => std::fs::read(path),
        }
    }

    /// Whether there is a file at `path`. With a reader it is asked (a file
    /// it refuses is there, and says why when it is loaded); a link is
    /// never followed to find out. Otherwise [`Path::is_file`].
    pub fn file_exists(&self, path: &Path) -> bool {
        if self.reader.is_none() {
            return path.is_file();
        }
        !matches!(self.read_file(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    }

    /// The plain files in the folder `dir` (of profiles, plugins or lists)
    /// whose extension is `extension` (any case), sorted; none when it
    /// cannot be listed. Through the lister given with
    /// [`with_lister`](Self::with_lister), else listed plainly (links to
    /// files count as files there).
    pub fn list_files(&self, dir: &Path, extension: &str) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = match &self.lister {
            Some(lister) => lister(dir).unwrap_or_default(),
            None => match std::fs::read_dir(dir) {
                Ok(entries) => entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect(),
                Err(_) => Vec::new(),
            },
        };
        files.retain(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(extension)));
        files.sort();
        files
    }

    /// The contents of the list file `path` (from [`resolve_list`](Self::resolve_list)),
    /// read like [`read_file`](Self::read_file).
    pub fn read_list(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.read_file(path)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_root_is_named_fastdpi() {
        let root = Paths::default_root();
        assert_eq!(root.file_name().and_then(|n| n.to_str()), Some("fastdpi"));
        #[cfg(windows)]
        assert_eq!(root, fastdpi_sys::install::program_data().unwrap().join("fastdpi"));
    }

    /// Runs again in a child process whose environment points `ProgramData`
    /// (and `SystemDrive`, which even the known-folder API expands from the
    /// environment) somewhere else, as a user-level override would for the
    /// processes the user elevates.
    #[cfg(windows)]
    #[test]
    fn the_environment_does_not_move_the_default_root() {
        const CHILD: &str = "FASTDPI_PATHS_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            println!("default-root={}", Paths::default_root().display());
            return;
        }
        let elsewhere = std::env::temp_dir().join("fastdpi-not-programdata");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "paths::tests::the_environment_does_not_move_the_default_root", "--nocapture"])
            .env(CHILD, "1")
            .env("ProgramData", &elsewhere)
            .env("ALLUSERSPROFILE", &elsewhere)
            .env("SystemDrive", "Q:")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let reported = stdout.lines().find_map(|l| l.strip_prefix("default-root=")).unwrap_or_else(|| {
            panic!("the child printed no root: {stdout}{}", String::from_utf8_lossy(&output.stderr))
        });
        assert_eq!(Path::new(reported), Paths::default_root());
        assert!(!Path::new(reported).starts_with(&elsewhere) && !reported.starts_with("Q:"), "{reported}");
    }
}
