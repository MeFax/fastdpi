//! [`DataRoot`]: checked access to the files of a data directory.

use super::imp;
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Checked access to the files of a data directory (see the module docs).
#[derive(Debug, Clone)]
pub struct DataRoot {
    pub(super) root: PathBuf,
    pub(super) private: Vec<String>,
    pub(super) protected: bool,
    /// The root's final path, lower-cased (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) final_root: String,
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    File,
    Dir,
}

impl DataRoot {
    /// Opens `root`: it must be a directory that is not a reparse point, and
    /// no folder above it may be a link. With `protected`, the root and
    /// every folder above must also be changeable by administrators only,
    /// and so must every file checked later; `private` names the
    /// subdirectories whose contents others may not even read.
    pub fn open(root: &Path, private: &[&str], protected: bool) -> io::Result<DataRoot> {
        let root = std::path::absolute(root)?;
        let final_root = imp::open_root(&root, protected)?;
        Ok(DataRoot { root, private: private.iter().map(|p| p.to_ascii_lowercase()).collect(), protected, final_root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether permissions are checked (see [`open`](Self::open)).
    pub fn protected(&self) -> bool {
        self.protected
    }

    /// `path` relative to the root, when it lies inside it (after making it
    /// absolute and resolving `.` and `..` by name).
    pub fn relative(&self, path: &Path) -> Option<PathBuf> {
        relative(&self.root, path)
    }

    /// The contents of the file `path` inside the root, checked as described
    /// in the module docs; `Ok(None)` when it, or a folder on the way, does
    /// not exist.
    pub fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        imp::read(self, path)
    }

    /// [`read`](Self::read), only of a file that SYSTEM, Administrators,
    /// TrustedInstaller or `also_trusted` (a SID) own (Windows):
    /// `PermissionDenied` otherwise, read from the very handle whose owner
    /// was checked. Another account may have created the file in a
    /// directory it could write before the lockdown, and its owner is what
    /// shows who did: nobody can give a file to an administrator without
    /// administrator rights. Off Windows a plain [`read`](Self::read).
    pub fn read_owned(&self, path: &Path, also_trusted: Option<&str>) -> io::Result<Option<Vec<u8>>> {
        imp::read_owned(self, path, also_trusted)
    }

    /// Checks the file `path` inside the root like [`read`](Self::read)
    /// does, without reading it. `Ok(false)` when it does not exist.
    pub fn check_file(&self, path: &Path) -> io::Result<bool> {
        imp::check(self, path, Want::File)
    }

    /// Checks the directory `path` inside the root (every folder on the way
    /// and the directory itself). `Ok(false)` when it does not exist.
    pub fn check_dir(&self, path: &Path) -> io::Result<bool> {
        imp::check(self, path, Want::Dir)
    }

    /// Replaces the file `path` inside the root with `contents`, so that
    /// readers see the old file or the new one, never part of it. Missing
    /// folders on the way are created.
    ///
    /// Nothing is followed or written by a path that could have been
    /// redirected meanwhile: every folder from the root down is opened
    /// without following links, shown to be a plain directory at its place
    /// in the tree and kept open without sharing deletion, so none can be
    /// renamed and replaced while it is used; the new contents go to a new
    /// file with a random name (`CREATE_NEW`, the name itself not
    /// followed) that must turn out to be where it was asked for, and that
    /// file is then renamed over `path` through its handle, relative to the
    /// folder's handle. A link at `path` is replaced, never followed.
    pub fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        imp::write(self, path, contents)
    }

    /// Replaces the file `path` inside the root with `contents` like
    /// [`write`](Self::write) does, the new file created (Windows) with a
    /// DACL of its own that nothing is inherited into: SYSTEM and
    /// Administrators full control, `reader` (a SID, such as the account
    /// that started the engine) read access, nobody else any. It never
    /// exists with what its folder passes on, so nobody else could have
    /// opened it meanwhile. Off Windows a plain [`write`](Self::write).
    pub fn write_restricted(&self, path: &Path, contents: &[u8], reader: Option<&str>) -> io::Result<()> {
        imp::write_restricted(self, path, contents, reader)
    }

    /// The plain files in the folder `dir` inside the root, sorted; none
    /// when it, or the root, does not exist. Listed (Windows) while every
    /// folder from the root down is held open, after showing each is a
    /// plain directory at its place in the tree, without sharing deletion:
    /// nothing on the way is a link, or can be swapped for one meanwhile.
    /// Links in the folder are not plain files and are left out, never
    /// followed to see what they are.
    pub fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        imp::list(self, dir)
    }

    /// Creates the file `path` inside the root with `contents`, checked
    /// like [`write`](Self::write); fails with `AlreadyExists` when
    /// anything (a link included) is there already.
    pub fn create(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        imp::create(self, path, contents)
    }

    /// Deletes the file `path` inside the root through a handle shown to be
    /// at its place in the tree; a link there is deleted itself, never what
    /// it points to. `Ok(false)` when there is nothing to delete.
    pub fn remove(&self, path: &Path) -> io::Result<bool> {
        imp::remove(self, path)
    }

    /// Renames the file `from` inside the root to `to`, which must be in
    /// the same folder, replacing what is there; through handles, like
    /// [`remove`](Self::remove).
    pub fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        imp::rename(self, from, to)
    }

    /// The folders of `path` (relative to the root, the file's name
    /// excluded) and its name; fails for a path outside the root.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn split<'a>(&self, path: &Path, relative: &'a Path) -> io::Result<(Vec<&'a OsStr>, &'a OsStr)> {
        let mut names: Vec<&OsStr> = relative.iter().collect();
        let name = names.pop().ok_or_else(|| outside(&self.root, path))?;
        Ok((names, name))
    }

    /// True when `relative` (from [`relative`](Self::relative)) lies in a
    /// private subdirectory.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn is_private(&self, relative: &Path) -> bool {
        relative
            .components()
            .next()
            .is_some_and(|first| self.private.iter().any(|p| first.as_os_str().eq_ignore_ascii_case(p)))
    }
}

/// `path` relative to `root` (both made absolute; `.` and `..` resolved by
/// name), compared without regard to ASCII case; `None` outside `root` and
/// for `root` itself.
fn relative(root: &Path, path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    let mut rest = path.components().peekable();
    for wanted in root.components() {
        let got = rest.next()?;
        if !got.as_os_str().eq_ignore_ascii_case(wanted.as_os_str()) {
            return None;
        }
    }
    let relative: PathBuf = rest.collect();
    let plain = relative.components().all(|c| matches!(c, Component::Normal(_)));
    (plain && relative.components().next().is_some()).then_some(relative)
}

pub(super) fn outside(root: &Path, path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not inside the data directory {}", path.display(), root.display()),
    )
}

/// `.<name>.<16 random hex digits>.tmp`: a name for the new file that
/// replaces `name`, which nobody can guess ahead (the random keys of
/// [`std::collections::hash_map::RandomState`] come from the system).
pub(crate) fn temp_name(name: &OsStr) -> std::ffi::OsString {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    hasher.write_u128(nanos);
    let mut temp = std::ffi::OsString::from(".");
    temp.push(name);
    temp.push(format!(".{:016x}.tmp", hasher.finish()));
    temp
}

/// How many random names [`DataRoot::write`] tries before giving up.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) const TEMP_ATTEMPTS: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_stay_inside_the_root() {
        let root = std::env::temp_dir().join("fastdpi-relative-root");
        let rel = |p: &Path| relative(&root, p);
        assert_eq!(rel(&root.join("profiles").join("x.toml")), Some(PathBuf::from("profiles").join("x.toml")));
        assert_eq!(rel(&root.join("lists").join("..").join("state")), Some(PathBuf::from("state")));
        assert_eq!(rel(&root), None, "the root itself");
        assert_eq!(rel(&root.join("..").join("other")), None);
        assert_eq!(rel(&std::env::temp_dir().join("fastdpi-relative-root-2").join("x")), None);
        #[cfg(windows)]
        {
            let upper = PathBuf::from(root.to_string_lossy().to_uppercase());
            assert_eq!(rel(&upper.join("Lists").join("A.txt")), Some(PathBuf::from("Lists").join("A.txt")));
        }
    }
}
