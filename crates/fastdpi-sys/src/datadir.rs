//! fastdpi's data directory as elevated code may trust it.
//!
//! The engine runs as SYSTEM or as an elevated administrator and loads
//! profiles, plugins, host lists, learned state and driver files from the
//! data directory (`%ProgramData%\fastdpi`), and writes logs and state into
//! it. `%ProgramData%` lets every user create folders, so before the first
//! elevated run the directory, or anything in it, may have been made by a
//! standard user. Two things keep that user out afterwards:
//!
//! * [`secure`] locks the tree down. Every entry ends up with Administrators
//!   as owner and an explicit DACL: SYSTEM and Administrators full control,
//!   Users read for the public part, nobody else at all for the private
//!   subdirectories (`state` and `logs`, which name the hosts users connect
//!   to). Junctions, symbolic links and mount points go (only the link:
//!   what it points to is never touched), and so do extra names of
//!   hard-linked files; any other reparse point (a cloud placeholder, say,
//!   whose contents a program supplies) is refused.
//!
//!   Access is checked when a handle is opened, so a handle opened while
//!   the user still had access keeps it after any change of permissions.
//!   Every file is therefore rewritten as a new file, and when the tree
//!   shows that another account could have held such a handle to a
//!   *folder* (it owns an entry, a folder lets it change the folder, or an
//!   entry cannot be checked at all), the whole tree is rebuilt instead of
//!   repaired: new folders that nobody else could open from the moment they
//!   exist, new files with the contents copied through handles that are
//!   checked to lie inside the tree, then the old tree is renamed away, the
//!   new one takes its name, and the old one is deleted. Windows refuses to
//!   rename a folder while anything inside it is open, so that either
//!   fails, and the lockdown with it, or leaves the old handles on the
//!   renamed tree. Until it is in place, only administrators may open
//!   anything in the new tree (a handle opened there would block the
//!   rename in turn); if it cannot be put in place, the old tree is put
//!   back. A missing root is created with its final permissions. The tree
//!   is audited again afterwards. A directory that is already secure is
//!   left alone.
//!
//!   A rebuild only carries over files that SYSTEM, Administrators or
//!   TrustedInstaller own and that no other account could have written
//!   (their data or their permissions). The others were possibly planted:
//!   a standard user may create `profiles\default.toml` before the first
//!   elevated run, and the elevated engine must not adopt it. They are
//!   copied into a quarantine folder at the top of the tree
//!   (`quarantine-<date>-<time>`, [`is_quarantine`]) that only SYSTEM and
//!   administrators may open, and that nothing loads, for an administrator
//!   to review ([`Secured::quarantined`]). A file that other accounts could
//!   write also makes the tree count as one to rebuild, so it never keeps
//!   its contents through an in-place repair either.
//!
//!   Whether repaired or rebuilt, every entry is changed, deleted or read
//!   only through a handle shown to be at its place in the tree, and the
//!   folders being walked stay open (the root without sharing deletion), so
//!   nothing swapped in meanwhile leads the privileged walk outside the
//!   tree.
//!
//! * [`DataRoot`] checks each file before it is used: inside the root by
//!   its path, no link or other reparse point on the way, a single name,
//!   opened while denying writers, actually located where its path says
//!   (the final path of the handle), and, for a protected root, owned by
//!   and changeable by administrators only (readable too, when private).
//!   [`DataRoot::read`] returns the contents of the very handle that was
//!   checked.
//!
//! * [`DataRoot::write`], [`create`](DataRoot::create),
//!   [`remove`](DataRoot::remove) and [`rename`](DataRoot::rename) change
//!   files without trusting a path either: the folders on the way are held
//!   open (so none can be renamed and replaced by a link) after showing they
//!   are plain directories at their places, new contents go to a new file
//!   with a random name created with `CREATE_NEW` without following the
//!   name, and renames and deletions go through handles whose final path is
//!   checked, the new name looked up from the folder's handle. A link in the
//!   way is refused, or, where the file itself should be, replaced or
//!   deleted itself. That keeps an elevated write in a folder other
//!   accounts could change from landing anywhere else.
//!
//! Off Windows there is no elevated engine: [`secure`] and [`audit`] do
//! nothing and [`DataRoot`] reads and writes plain files.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

/// What the data directory contains, as [`secure`] needs to know it.
#[derive(Debug, Clone, Copy)]
pub struct Layout<'a> {
    /// Subdirectories created when missing.
    pub dirs: &'a [&'a str],
    /// Subdirectories that only SYSTEM and administrators may read.
    pub private: &'a [&'a str],
}

impl Layout<'_> {
    /// The private subdirectories of the layout, and the quarantine
    /// folders ([`is_quarantine`]).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_private(&self, name: &OsStr) -> bool {
        self.private.iter().any(|p| name.eq_ignore_ascii_case(p)) || is_quarantine(name)
    }
}

/// How the folders that hold what a rebuild left out start
/// (`quarantine-<date>-<time>`).
pub const QUARANTINE_PREFIX: &str = "quarantine-";

/// True for the name of a quarantine folder at the top of the data
/// directory: what [`secure`] left out of a rebuilt tree because another
/// account could have written it. Only SYSTEM and administrators may open
/// them, and nothing in them is ever loaded.
pub fn is_quarantine(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.len() > QUARANTINE_PREFIX.len()
        && name.get(..QUARANTINE_PREFIX.len()).is_some_and(|start| start.eq_ignore_ascii_case(QUARANTINE_PREFIX))
}

/// `quarantine-YYYYMMDD-HHMMSS` for the moment `secs` (seconds since the
/// Unix epoch, already shifted to local time when known).
#[cfg_attr(not(windows), allow(dead_code))]
fn quarantine_name(secs: i64) -> String {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rest / 3_600, rest % 3_600 / 60, rest % 60);
    format!("{QUARANTINE_PREFIX}{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// What [`secure`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Secured {
    /// False when the directory was already secure and nothing changed.
    pub changed: bool,
    /// Junctions, symbolic links and mount points removed (the links only).
    pub removed_links: Vec<PathBuf>,
    /// Names of hard-linked files removed (the other names stay).
    pub removed_hard_links: Vec<PathBuf>,
    /// Files rewritten (or copied into a rebuilt tree) so that older handles
    /// no longer reach them.
    pub refreshed: usize,
    /// The whole tree was rebuilt as new folders and files (see the module
    /// docs): another account owned part of it or could change a folder in
    /// it.
    pub rebuilt: bool,
    /// Files a rebuild left out because another account owned them or could
    /// change what they hold: copied, for review, into the quarantine
    /// folder ([`quarantine`](Self::quarantine)) instead of their places.
    pub quarantined: Vec<Quarantined>,
    /// The quarantine folder those went to (`<root>\quarantine-<date>-<time>`),
    /// when there are any.
    pub quarantine: Option<PathBuf>,
}

/// A file that a rebuild did not carry over (see [`Secured::quarantined`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined {
    /// Where it was.
    pub path: PathBuf,
    /// Where its copy is now, in the quarantine folder.
    pub moved_to: PathBuf,
    /// Why, e.g. `PC\bob owns it` or `BUILTIN\Users can modify it`.
    pub reason: String,
}

/// Something that keeps the data directory from being trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    /// What is wrong, e.g. "is a junction or symbolic link".
    pub problem: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.path.display(), self.problem)
    }
}

/// Locks `root` (a real directory, reached without links; created when
/// missing) down for elevated use, as described in the module docs,
/// creating the missing `layout.dirs`. Requires elevation; returns quickly,
/// changing nothing, when [`audit`] finds nothing. A rebuild renames the
/// root within its parent, which must allow that.
///
/// Files another account owns or could have written are not carried over
/// by a rebuild but quarantined ([`Secured::quarantined`]).
///
/// Fails rather than leave a directory that may not be trusted: when the
/// root or a folder above it is a link, when an entry is a reparse point
/// other than a link, when a file is held open by another program (or,
/// for a rebuild, anything in the tree is), or when the audit afterwards
/// still finds a problem. No-op off Windows.
pub fn secure(root: &Path, layout: &Layout<'_>) -> io::Result<Secured> {
    imp::secure(root, layout, &imp::Principals::administrators())
}

/// Everything under `root` (included) that [`secure`] would have to repair:
/// links and other reparse points, hard-linked files, missing `layout.dirs`,
/// owners other than SYSTEM, Administrators and TrustedInstaller, and
/// entries that let other accounts change (or, in a private directory,
/// read) something now or in files created later. Empty off Windows.
pub fn audit(root: &Path, layout: &Layout<'_>) -> io::Result<Vec<Finding>> {
    imp::audit(root, layout, &imp::Principals::administrators())
}

/// The contents of the file `path` outside the data directory (a list a
/// profile names by its full path), for elevated code: read from a handle
/// that is checked first, so nothing swapped in after the check is read.
///
/// Refused, before anything is opened, unless `path` is a full path on a
/// local drive: a network (UNC) or device path, or a drive that is a
/// network share, would hand the credentials of the account running the
/// engine (the machine's, for the service) to whoever runs that server.
/// Then every folder from the volume root down is opened without
/// following it and judged by its handle, like the file: nothing on the
/// way may be a link or other reparse point (so none is ever followed),
/// and only SYSTEM, Administrators and TrustedInstaller may be able to
/// change the file, add to its folder, or rename, delete or re-permission
/// any folder above (the rules of [`crate::fsacl::writable_by_non_admins`]).
/// The file must exist (`NotFound` otherwise), be a plain file, opened
/// while denying writers, and be found where its path says. Off Windows a
/// plain read.
pub fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
    imp::read_outside(path)
}

/// Why elevated code must not open `path` at all, if it must not: it is
/// not a full path on a local drive, but a network (UNC) or device path, or
/// on a drive that is a network share, so opening it would hand the
/// credentials of the account running the engine to whoever runs that
/// server. Decided from the path alone, as [`read_outside`] decides it;
/// nothing is opened. Completes "`path` ...". `None` off Windows.
pub fn why_not_local(path: &Path) -> Option<&'static str> {
    imp::why_not_local(path)
}

/// Checked access to the files of a data directory (see the module docs).
#[derive(Debug, Clone)]
pub struct DataRoot {
    root: PathBuf,
    private: Vec<String>,
    protected: bool,
    /// The root's final path, lower-cased (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    final_root: String,
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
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
    fn split<'a>(&self, path: &Path, relative: &'a Path) -> io::Result<(Vec<&'a OsStr>, &'a OsStr)> {
        let mut names: Vec<&OsStr> = relative.iter().collect();
        let name = names.pop().ok_or_else(|| outside(&self.root, path))?;
        Ok((names, name))
    }

    /// True when `relative` (from [`relative`](Self::relative)) lies in a
    /// private subdirectory.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_private(&self, relative: &Path) -> bool {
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

fn outside(root: &Path, path: &Path) -> io::Error {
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
const TEMP_ATTEMPTS: usize = 16;

#[cfg(windows)]
mod imp {
    use super::{
        DataRoot, Finding, Layout, Quarantined, Secured, TEMP_ATTEMPTS, Want, outside, quarantine_name, temp_name,
    };
    use crate::fsacl::{
        Exposure, Role, Rules, Security, evaluate_with, link_above, untrusted_owner, writable_by_non_admins,
    };
    use crate::win::{SecurityDescriptor, enable_privileges, wide};
    use std::ffi::OsStr;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_BACKUP_NAME,
        SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME, SetKernelObjectSecurity, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileDispositionInfo, FileRenameInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER,
    };

    /// Open the object a path names, never what it may point to; directories
    /// too.
    const NO_FOLLOW: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    /// Rounds of lockdown before giving up on a tree someone keeps changing.
    const ATTEMPTS: usize = 3;
    /// How often, and how far apart, renaming a tree is retried while
    /// something in it is open.
    const IN_USE_RETRIES: usize = 10;
    const IN_USE_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

    /// Who [`secure`] makes the owner, and who besides the administrators
    /// counts as trusted (tests running without elevation).
    pub(super) struct Principals {
        owner: String,
        also_trusted: Option<String>,
    }

    impl Principals {
        pub(super) fn administrators() -> Self {
            Self { owner: "BA".into(), also_trusted: None }
        }

        /// The account running the tests owns and may do everything.
        #[cfg(test)]
        pub(super) fn current_user() -> Self {
            let sid = crate::admin::current_user_sid().expect("the current account");
            Self { owner: sid.clone(), also_trusted: Some(sid) }
        }

        fn rules(&self, private: bool, inheritable: bool) -> Rules<'_> {
            Rules { private, inheritable, also_trusted: self.also_trusted.as_deref() }
        }
    }

    /// Where an entry sits in the tree, which decides its descriptor.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Node {
        Root,
        /// A private subdirectory of the root.
        PrivateTop,
        Dir {
            private: bool,
        },
        File {
            private: bool,
        },
    }

    impl Node {
        /// The node of an entry called `name` in a directory of this node.
        fn child(self, name: &OsStr, is_dir: bool, layout: &Layout<'_>) -> Node {
            let private = match self {
                Node::Root if is_dir && layout.is_private(name) => return Node::PrivateTop,
                Node::Root => false,
                Node::PrivateTop => true,
                Node::Dir { private } | Node::File { private } => private,
            };
            if is_dir { Node::Dir { private } } else { Node::File { private } }
        }

        fn private(self) -> bool {
            match self {
                Node::Root => false,
                Node::PrivateTop => true,
                Node::Dir { private } | Node::File { private } => private,
            }
        }

        fn role(self) -> Role {
            if matches!(self, Node::File { .. }) { Role::File } else { Role::Dir }
        }

        /// Owner and DACL: protected at the root and the private
        /// subdirectories, below them exactly what inheritance from those
        /// yields (`ID` entries), so the tree reads as a normal one.
        fn sddl(self, who: &Principals) -> String {
            let owner = &who.owner;
            let entries = |flags: &str, users: bool| {
                let mut dacl = format!("(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
                if let Some(sid) = &who.also_trusted {
                    dacl.push_str(&format!("(A;{flags};FA;;;{sid})"));
                }
                if users {
                    dacl.push_str(&format!("(A;{flags};0x1200a9;;;BU)"));
                }
                dacl
            };
            match self {
                Node::Root => format!("O:{owner}D:PAI{}", entries("OICI", true)),
                Node::PrivateTop => format!("O:{owner}D:PAI{}", entries("OICI", false)),
                Node::Dir { private } => format!("O:{owner}D:AI{}", entries("OICIID", !private)),
                Node::File { private } => format!("O:{owner}D:AI{}", entries("ID", !private)),
            }
        }

        fn protected(self) -> bool {
            matches!(self, Node::Root | Node::PrivateTop)
        }

        /// The same place in the tree for administrators only: what a
        /// rebuilt tree has until it is in place.
        fn staged(self) -> Node {
            match self {
                Node::Root | Node::PrivateTop => Node::PrivateTop,
                Node::Dir { .. } => Node::Dir { private: true },
                Node::File { .. } => Node::File { private: true },
            }
        }
    }

    fn open_no_follow(path: &Path, access: u32, share: u32) -> io::Result<File> {
        OpenOptions::new().access_mode(access).share_mode(share).custom_flags(NO_FOLLOW).open(path)
    }

    fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut info = BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: 0,
            ftCreationTime: Default::default(),
            ftLastAccessTime: Default::default(),
            ftLastWriteTime: Default::default(),
            dwVolumeSerialNumber: 0,
            nFileSizeHigh: 0,
            nFileSizeLow: 0,
            nNumberOfLinks: 0,
            nFileIndexHigh: 0,
            nFileIndexLow: 0,
        };
        // SAFETY: valid file handle and a writable structure of the right type.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }

    fn is_reparse(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    fn is_dir(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
        info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// True for a junction, symbolic link or mount point (a name-surrogate
    /// reparse point): something that only points elsewhere.
    fn is_link(file: &File) -> io::Result<bool> {
        Ok(file.metadata()?.file_type().is_symlink())
    }

    /// Deletes the object behind `file` (opened with DELETE): for a link,
    /// the link itself.
    fn delete(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: valid handle; the structure matches the information class
        // and its size is passed.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Writes the owner and DACL of `node` (no inheritance is propagated:
    /// each entry is set on its own).
    fn set_security(file: &File, node: Node, who: &Principals) -> io::Result<()> {
        let descriptor = SecurityDescriptor::from_sddl(&node.sddl(who))?;
        let protection =
            if node.protected() { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
        // SAFETY: valid handle opened with WRITE_DAC and WRITE_OWNER; the
        // descriptor outlives the call.
        let ok = unsafe {
            SetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | protection,
                descriptor.as_ptr(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The handle's path as the system resolved it (`\\?\C:\…`).
    fn final_path(file: &File) -> io::Result<String> {
        let mut buffer = vec![0u16; 512];
        loop {
            let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: valid handle; the buffer holds `capacity` units.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    capacity,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < buffer.len() {
                return Ok(String::from_utf16_lossy(&buffer[..len]));
            }
            // Too small: `len` is the size needed, terminator included.
            buffer.resize(len + 1, 0);
        }
    }

    fn with_path(path: &Path, what: &str, err: io::Error) -> io::Error {
        if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
            return io::Error::new(
                err.kind(),
                format!(
                    "{} is in use by another program (close it, or restart Windows, and try again)",
                    path.display()
                ),
            );
        }
        io::Error::new(err.kind(), format!("{what} {}: {err}", path.display()))
    }

    fn link_error(path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a junction or symbolic link; fastdpi does not follow links in its data directory",
                path.display()
            ),
        )
    }

    fn reparse_error(path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a reparse point (a placeholder or link of some kind) whose contents fastdpi cannot vouch for; \
                 replace it with a plain file or folder",
                path.display()
            ),
        )
    }

    /// Refuses a root that is reached through a link, or is not a plain
    /// directory.
    fn check_root_path(root: &Path) -> io::Result<()> {
        if let Some(link) = link_above(root)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the data directory {} is reached through the link {}; use its real location",
                    root.display(),
                    link.display()
                ),
            ));
        }
        Ok(())
    }

    /// The entries of `dir`, listed before any of them is changed.
    fn entries(dir: &Path) -> io::Result<Vec<(PathBuf, std::ffi::OsString)>> {
        let list = || -> io::Result<Vec<_>> {
            fs::read_dir(dir)?.map(|entry| entry.map(|e| (e.path(), e.file_name()))).collect()
        };
        list().map_err(|e| with_path(dir, "cannot list", e))
    }

    // ------------------------------------------------------------------
    // Lockdown
    // ------------------------------------------------------------------

    pub(super) fn secure(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Secured> {
        let root = std::path::absolute(root)?;
        check_root_path(&root)?;
        // Owner changes, and access to whatever another account locked us
        // out of (so the audit sees everything too); skipped silently when
        // the token lacks them (tests).
        let _privileges = enable_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME])?;
        let mut report = Secured { changed: create_root(&root, who)?, ..Secured::default() };
        let mut survey = survey(&root, layout, who)?;
        if survey.findings.is_empty() {
            return Ok(report);
        }
        for finding in &survey.findings {
            tracing::debug!("data directory: {finding}");
        }
        report.changed = true;
        for _ in 0..ATTEMPTS {
            if survey.compromised {
                rebuild(&root, layout, who, &mut report)?;
            } else {
                repair(&root, layout, who, &mut report, true)?;
            }
            survey = self::survey(&root, layout, who)?;
            if survey.findings.is_empty() {
                return Ok(report);
            }
        }
        let findings = &survey.findings;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot secure {}: {} (and {} more)", root.display(), findings[0], findings.len() - 1),
        ))
    }

    /// Creates `root` with its final descriptor when nothing is there yet
    /// (true), so that it never exists with permissions inherited from its
    /// parent (`%ProgramData%` lets every user add to what is created in it).
    fn create_root(root: &Path, who: &Principals) -> io::Result<bool> {
        match fs::symlink_metadata(root) {
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(with_path(root, "cannot inspect", e)),
        }
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent).map_err(|e| with_path(parent, "cannot create", e))?;
        }
        match create_dir_with(root, Node::Root, who) {
            Ok(()) => Ok(true),
            // Someone else was quicker: judged like any existing root.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(with_path(root, "cannot create", e)),
        }
    }

    /// Creates the directory `path` with the descriptor of `node`: given at
    /// creation for the protected nodes, inherited from the (already
    /// secure) parent for the others, then written exactly.
    fn create_dir_with(path: &Path, node: Node, who: &Principals) -> io::Result<()> {
        let descriptor = SecurityDescriptor::from_sddl(&node.sddl(who))?;
        let attributes = descriptor.attributes();
        let given = if node.protected() { &raw const attributes } else { ptr::null() };
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated; `given` is null or points at
        // attributes whose descriptor outlives the call.
        if unsafe { CreateDirectoryW(name.as_ptr(), given) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let dir = open_no_follow(path, access, SHARE_ALL)?;
        set_security(&dir, node, who)
    }

    // ------------------------------------------------------------------
    // Rebuild
    // ------------------------------------------------------------------

    /// Replaces the tree at `root` with a copy made of new folders and files
    /// (see the module docs). The copy is made next to the root, in its
    /// parent, then swapped in by renaming.
    fn rebuild(root: &Path, layout: &Layout<'_>, who: &Principals, report: &mut Secured) -> io::Result<()> {
        let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot rebuild {}: it has no parent folder", root.display()),
            ));
        };
        let root_final = {
            let file = open_no_follow(root, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
                .map_err(|e| with_path(root, "cannot open", e))?;
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                return Err(if is_link(&file)? { link_error(root) } else { reparse_error(root) });
            }
            if !is_dir(&info) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a directory", root.display()),
                ));
            }
            final_path(&file)?.to_lowercase()
        };
        tracing::info!(
            "rebuilding the data directory {}: another account owns part of it or could change it",
            root.display()
        );

        // Built for administrators only (see `Node::staged`): a handle that
        // anyone else opened in it would keep it from being renamed.
        let fresh = new_sibling(parent, name, "new", |path| create_dir_with(path, Node::Root.staged(), who))
            .map_err(|e| with_path(root, "cannot make a new folder next to", e))?;
        let mut copy = Secured::default();
        let mut quarantine = Quarantine::new(root, &fresh);
        let copied = copy_entries(root, &root_final, &fresh, Node::Root, layout, who, &mut copy, &mut quarantine)
            .and_then(|()| {
                for dir in layout.dirs {
                    let path = fresh.join(dir);
                    if fs::symlink_metadata(&path).is_err() {
                        let node = Node::Root.child(OsStr::new(dir), true, layout);
                        create_dir_with(&path, node.staged(), who).map_err(|e| with_path(&path, "cannot create", e))?;
                    }
                }
                Ok(())
            });
        if let Err(e) = copied {
            let _ = fs::remove_dir_all(&fresh);
            return Err(e);
        }

        let old = swap(&fresh, root, parent, name)?;
        if let Err(e) = fs::remove_dir_all(&old) {
            tracing::warn!("cannot delete the old data directory, now {}: {e}", old.display());
        }
        // In place, nobody else has anything open in it: now the public
        // part may become readable. Only descriptors are written, through
        // handles without data or delete access, which nothing can refuse.
        repair(root, layout, who, &mut copy, false)?;
        report.rebuilt = true;
        report.removed_links.append(&mut copy.removed_links);
        report.removed_hard_links.append(&mut copy.removed_hard_links);
        report.refreshed += copy.refreshed;
        if !quarantine.items.is_empty() {
            report.quarantine = Some(root.join(&quarantine.name));
            report.quarantined.append(&mut quarantine.items);
        }
        Ok(())
    }

    /// Where a rebuild puts the files it does not carry over: the folder
    /// `quarantine-<date>-<time>` of the new tree (private, see
    /// [`Layout::is_private`]), created with the first of them, each file
    /// below it at its old place relative to the root.
    struct Quarantine {
        /// The old root (the paths reported are where things are once the
        /// new tree has its name).
        root: PathBuf,
        /// The folder in the new tree.
        dir: PathBuf,
        name: String,
        created: bool,
        items: Vec<Quarantined>,
    }

    impl Quarantine {
        fn new(root: &Path, fresh: &Path) -> Quarantine {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let local = i64::try_from(now).unwrap_or(0) + crate::localtime::utc_offset_secs().unwrap_or(0);
            let base = quarantine_name(local);
            // A name the old tree does not use (it is copied next to it).
            let name = (1..)
                .map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") })
                .find(|name| fs::symlink_metadata(root.join(name)).is_err())
                .unwrap_or(base);
            Quarantine { root: root.to_path_buf(), dir: fresh.join(&name), name, created: false, items: Vec::new() }
        }

        /// Copies what is left to read of `src`, the file `relative` (to the
        /// root) found at `path`, into the quarantine folder.
        fn put(&mut self, src: File, path: &Path, relative: &Path, reason: String, who: &Principals) -> io::Result<()> {
            if !self.created {
                match create_dir_with(&self.dir, Node::PrivateTop, who) {
                    // Copied from the old tree, which used the name meanwhile:
                    // a folder of the new tree, like any other, so nobody but
                    // administrators made it.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    result => result.map_err(|e| with_path(&self.dir, "cannot create", e))?,
                }
                self.created = true;
            }
            let mut target = self.dir.clone();
            if let Some(folders) = relative.parent() {
                for folder in folders {
                    target.push(folder);
                    if fs::symlink_metadata(&target).is_err() {
                        create_dir_with(&target, Node::Dir { private: true }, who)
                            .map_err(|e| with_path(&target, "cannot create", e))?;
                    }
                }
            }
            target.push(relative.file_name().unwrap_or_default());
            copy_file(src, &target, Node::File { private: true }, who)
                .map_err(|e| with_path(path, "cannot copy into the quarantine", e))?;
            let moved_to = self.root.join(&self.name).join(relative);
            tracing::warn!(
                "left {} out of the rebuilt data directory ({reason}); it is in {}",
                path.display(),
                moved_to.display()
            );
            self.items.push(Quarantined { path: path.to_path_buf(), moved_to, reason });
            Ok(())
        }
    }

    /// Why what the file behind `file` holds may not be trusted: an account
    /// other than SYSTEM, Administrators and TrustedInstaller owns it or
    /// could change its data or its permissions (or that cannot be told).
    fn untrusted_contents(file: &File, who: &Principals) -> Option<String> {
        let security = match Security::of_handle(file.as_raw_handle()) {
            Ok(security) => security,
            Err(e) => return Some(format!("its permissions cannot be read ({e})")),
        };
        match evaluate_with(security.owner, security.dacl, Role::Contents, who.rules(false, false)) {
            Ok(None) => None,
            Ok(Some((sid, account, what))) => Some(format!("{} {what} it", account.unwrap_or(sid))),
            Err(e) => Some(format!("its permissions cannot be checked ({e})")),
        }
    }

    /// Moves the tree at `root` aside and `fresh` into its place; returns
    /// where the old tree went. On failure `fresh` is deleted and the old
    /// tree is where it was (or, if even that fails, the error says where
    /// both are).
    fn swap(fresh: &Path, root: &Path, parent: &Path, name: &OsStr) -> io::Result<PathBuf> {
        // Fails while anything in the old tree is open: Windows does not
        // rename a folder then. A handle to the root itself that allows
        // deletion follows it to its new name.
        let old = match new_sibling(parent, name, "old", |path| retry_in_use(|| rename_no_replace(root, path))) {
            Ok(old) => old,
            Err(e) => {
                let _ = fs::remove_dir_all(fresh);
                return Err(in_use(root, e));
            }
        };
        let Err(e) = place(fresh, root, parent, name) else { return Ok(old) };
        // Put the old tree back: nothing is lost, nothing elevated uses it
        // (this fails the lockdown), and the next start tries again.
        let whereabouts = if rename_no_replace(&old, root).is_ok() {
            let _ = fs::remove_dir_all(fresh);
            String::new()
        } else {
            format!(" (it is {}, and the old one {})", fresh.display(), old.display())
        };
        Err(io::Error::new(
            e.kind(),
            format!("cannot put the rebuilt data directory in place of {}{whereabouts}: {e}", root.display()),
        ))
    }

    /// Renames the new tree `fresh` to `root`. Between moving the old tree
    /// away and this, anyone who may create folders in the parent can take
    /// the name; whatever they put there is moved aside too, a few times.
    fn place(fresh: &Path, root: &Path, parent: &Path, name: &OsStr) -> io::Result<()> {
        let mut placed = retry_in_use(|| rename_no_replace(fresh, root));
        for _ in 0..ATTEMPTS {
            match &placed {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(taken) = new_sibling(parent, name, "old", |path| rename_no_replace(root, path)) {
                        tracing::warn!("moved {} out of the way of the rebuilt data directory", taken.display());
                        let _ = fs::remove_dir_all(&taken);
                    }
                    placed = retry_in_use(|| rename_no_replace(fresh, root));
                }
                _ => break,
            }
        }
        placed
    }

    /// Runs `op` again, for about a second, while it fails because
    /// something is open (virus scanners open new files for a moment).
    fn retry_in_use<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        for _ in 0..IN_USE_RETRIES {
            match op() {
                Err(e) if is_in_use(&e) => std::thread::sleep(IN_USE_DELAY),
                result => return result,
            }
        }
        op()
    }

    /// What renaming a folder fails with while something in it is open
    /// (access denied), or while it is open without sharing deletion.
    fn is_in_use(e: &io::Error) -> bool {
        let code = e.raw_os_error();
        code == Some(ERROR_ACCESS_DENIED as i32) || code == Some(ERROR_SHARING_VIOLATION as i32)
    }

    /// Makes `.<name>.fastdpi-<tag>-<pid>-<n>` in `parent` with `make`
    /// (which must fail with `AlreadyExists` rather than reuse what is
    /// there), trying the next `n` while names are taken.
    fn new_sibling(
        parent: &Path,
        name: &OsStr,
        tag: &str,
        make: impl Fn(&Path) -> io::Result<()>,
    ) -> io::Result<PathBuf> {
        for n in 0..64 {
            let path = sibling_name(parent, name, tag, n);
            match make(&path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("too many folders are named like {}", name.display())))
    }

    fn sibling_name(parent: &Path, name: &OsStr, tag: &str, n: usize) -> PathBuf {
        parent.join(format!(".{}.fastdpi-{tag}-{}-{n}", name.display(), std::process::id()))
    }

    /// Renames `from` to `to` (a full path on the same volume); fails with
    /// `AlreadyExists` when something is at `to`, a folder included. A link
    /// at `from` is renamed itself. Opened for backup, so the privileges
    /// [`secure`] enables let it move a tree another account denies
    /// administrators.
    fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
        let file = open_no_follow(from, DELETE | SYNCHRONIZE, SHARE_ALL)?;
        let name: Vec<u16> = to.as_os_str().encode_wide().collect();
        let name_bytes = name.len() * size_of::<u16>();
        let size = size_of::<FILE_RENAME_INFO>() + name_bytes;
        // u64 units keep the structure (a handle inside) aligned; zeroed:
        // no replacing, no root directory.
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: the buffer is aligned for FILE_RENAME_INFO and holds it
        // followed by room for `name`, which is written from `FileName` on.
        unsafe {
            (*info).FileNameLength = u32::try_from(name_bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
            ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
        }
        // SAFETY: valid handle opened with DELETE; the buffer holds a
        // FILE_RENAME_INFO of `size` bytes.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                buffer.as_ptr().cast(),
                u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Why the old tree could not be renamed away.
    fn in_use(root: &Path, err: io::Error) -> io::Error {
        if !is_in_use(&err) {
            return with_path(root, "cannot move away", err);
        }
        let user = if loaded_driver_inside(root) {
            "the WinDivert driver loaded from it (unload it with `fastdpi driver unload`, or restart Windows, and try \
             again)"
        } else {
            "another program (close it, or restart Windows, and try again)"
        };
        io::Error::new(
            err.kind(),
            format!(
                "{} must be rebuilt because another account owns part of it or could change it, but it, or \
                 something in it, is in use by {user}",
                root.display()
            ),
        )
    }

    /// Copies the entries of `src` (a folder of the old tree whose final
    /// path, lower-cased, is `src_final`) into the new folder `dst`, as new
    /// folders and files with the staged descriptors of their nodes
    /// ([`Node::staged`]). Links and extra names of hard-linked files are
    /// left out, reported as removed. A file that another account owns or
    /// could change ([`untrusted_contents`]) goes to `quarantine` instead:
    /// whoever planted it must not have it adopted by elevated code.
    ///
    /// Every entry is opened without following links, for reading while
    /// denying writers, and used only once its handle is shown to be at
    /// `src_final\name`: whatever is renamed or swapped meanwhile, nothing
    /// outside the tree is read. A folder stays open while its entries are
    /// copied, which keeps it, and every folder above it, from being
    /// renamed.
    #[allow(clippy::too_many_arguments)]
    fn copy_entries(
        src: &Path,
        src_final: &str,
        dst: &Path,
        node: Node,
        layout: &Layout<'_>,
        who: &Principals,
        report: &mut Secured,
        quarantine: &mut Quarantine,
    ) -> io::Result<()> {
        let relative = src.strip_prefix(&quarantine.root).unwrap_or(Path::new("")).to_path_buf();
        for (path, name) in entries(src)? {
            let access = GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            let Some((file, expected)) = open_entry(&path, &name, src_final, access, FILE_SHARE_READ)? else {
                continue;
            };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                if !is_link(&file)? {
                    return Err(reparse_error(&path));
                }
                // The link stays with the old tree; its target is untouched.
                tracing::warn!("left the link {} out of the rebuilt data directory", path.display());
                report.removed_links.push(path);
                continue;
            }
            let is_dir = is_dir(&info);
            let child = node.child(&name, is_dir, layout);
            let target = dst.join(&name);
            if is_dir {
                create_dir_with(&target, child.staged(), who).map_err(|e| with_path(&target, "cannot create", e))?;
                copy_entries(&path, &expected, &target, child, layout, who, report, quarantine)?;
            } else if info.nNumberOfLinks > 1 {
                tracing::warn!("left the hard link {} out of the rebuilt data directory", path.display());
                report.removed_hard_links.push(path);
            } else if let Some(reason) = untrusted_contents(&file, who) {
                quarantine.put(file, &path, &relative.join(&name), reason, who)?;
            } else {
                copy_file(file, &target, child.staged(), who).map_err(|e| with_path(&path, "cannot copy", e))?;
                report.refreshed += 1;
            }
        }
        Ok(())
    }

    /// Writes what is left to read of `src` into the new file `target`, with
    /// the descriptor of `node`.
    fn copy_file(mut src: File, target: &Path, node: Node, who: &Principals) -> io::Result<()> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(target)?;
        io::copy(&mut src, &mut out)?;
        out.sync_all()?;
        set_security(&out, node, who)
    }

    /// Repairs the tree where it is: one top-down pass that locks every
    /// folder before listing its entries (so nothing new can appear in it
    /// while it is walked) and, with `rewrite`, one that rewrites every
    /// file. The root stays open without sharing deletion throughout, so
    /// nobody can rename it and put something else in its place meanwhile;
    /// each folder stays open while its entries are handled, which keeps it
    /// from being renamed too; and every entry is used only once its handle
    /// is shown to be where the walk expects it ([`open_entry`]). Whatever a
    /// program holding an old handle swaps in, nothing outside the tree is
    /// changed.
    fn repair(
        root: &Path,
        layout: &Layout<'_>,
        who: &Principals,
        report: &mut Secured,
        rewrite: bool,
    ) -> io::Result<()> {
        // Listing access: Windows only enforces sharing between handles
        // that have some data (or delete) access.
        let access = FILE_LIST_DIRECTORY | READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let pinned = open_no_follow(root, access, FILE_SHARE_READ | FILE_SHARE_WRITE)
            .map_err(|e| with_path(root, "cannot open", e))?;
        let info = handle_info(&pinned)?;
        if is_reparse(&info) {
            return Err(if is_link(&pinned)? { link_error(root) } else { reparse_error(root) });
        }
        if !is_dir(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
        }
        let root_final = final_path(&pinned)?.to_lowercase();
        set_security(&pinned, Node::Root, who).map_err(|e| with_path(root, "cannot set the permissions of", e))?;
        for dir in layout.dirs {
            let path = root.join(dir);
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(with_path(&path, "cannot create", e)),
            }
        }
        lock_entries(root, &root_final, Node::Root, layout, who, report)?;
        if rewrite {
            refresh(root, &root_final, Node::Root, layout, who, report)?;
        }
        drop(pinned);
        Ok(())
    }

    /// Opens `path`, the entry `name` of a folder whose final path
    /// (lower-cased) is `dir_final`, without following it, and checks that
    /// the handle is at `dir_final\name`. Returns it with that path; `None`
    /// when the entry is gone.
    fn open_entry(
        path: &Path,
        name: &OsStr,
        dir_final: &str,
        access: u32,
        share: u32,
    ) -> io::Result<Option<(File, String)>> {
        let file = match open_no_follow(path, access, share) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(with_path(path, "cannot open", e)),
        };
        let here = format!("{dir_final}\\{}", name.to_string_lossy().to_lowercase());
        check_place(&file, path, &here)?;
        Ok(Some((file, here)))
    }

    /// Fails unless the handle `file` (opened as `path`) is at `here`.
    fn check_place(file: &File, path: &Path, here: &str) -> io::Result<()> {
        let actual = final_path(file)?.to_lowercase();
        if actual != here {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} leads to {actual}, outside the data directory", path.display()),
            ));
        }
        Ok(())
    }

    fn file_id(info: &BY_HANDLE_FILE_INFORMATION) -> (u32, u32, u32) {
        (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow)
    }

    /// Deletes the name `path` (at `here`) of the object behind `file`: a
    /// link, or a file with more names. Opened again for deletion, and only
    /// deleted if that is still the same object at the same place.
    fn remove_name(file: &File, path: &Path, here: &str) -> io::Result<()> {
        let again = retry_in_use(|| open_no_follow(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL))?;
        check_place(&again, path, here)?;
        if file_id(&handle_info(&again)?) != file_id(&handle_info(file)?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} was replaced while the data directory was being secured", path.display()),
            ));
        }
        delete(&again)
    }

    fn lock_entries(
        dir: &Path,
        dir_final: &str,
        node: Node,
        layout: &Layout<'_>,
        who: &Principals,
        report: &mut Secured,
    ) -> io::Result<()> {
        for (path, name) in entries(dir)? {
            // No data or delete access: nothing that shares the entry can
            // conflict with this handle.
            let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            let Some((file, here)) = open_entry(&path, &name, dir_final, access, SHARE_ALL)? else { continue };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                if !is_link(&file)? {
                    return Err(reparse_error(&path));
                }
                // The link goes; what it points to is never touched.
                remove_name(&file, &path, &here).map_err(|e| with_path(&path, "cannot remove the link", e))?;
                tracing::warn!("removed the link {} from the data directory", path.display());
                report.removed_links.push(path);
                continue;
            }
            let is_dir = is_dir(&info);
            if !is_dir && info.nNumberOfLinks > 1 {
                // Its permissions are shared with the other names, which
                // may be anywhere: leave the file alone, drop this name.
                remove_name(&file, &path, &here).map_err(|e| with_path(&path, "cannot remove the hard link", e))?;
                tracing::warn!("removed the hard link {} from the data directory", path.display());
                report.removed_hard_links.push(path);
                continue;
            }
            let child = node.child(&name, is_dir, layout);
            set_security(&file, child, who).map_err(|e| with_path(&path, "cannot set the permissions of", e))?;
            if is_dir {
                // `file` stays open meanwhile (see `repair`).
                lock_entries(&path, &here, child, layout, who, report)?;
            }
        }
        Ok(())
    }

    /// Rewrites every file as a new one (see the module docs).
    fn refresh(
        dir: &Path,
        dir_final: &str,
        node: Node,
        layout: &Layout<'_>,
        who: &Principals,
        report: &mut Secured,
    ) -> io::Result<()> {
        for (path, name) in entries(dir)? {
            let access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            let Some((file, here)) = open_entry(&path, &name, dir_final, access, SHARE_ALL)? else { continue };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                continue; // Appeared since the lock; the audit reports it.
            }
            let child = node.child(&name, is_dir(&info), layout);
            if is_dir(&info) {
                // `file` stays open meanwhile (see `repair`).
                refresh(&path, &here, child, layout, who, report)?;
            } else {
                drop(file);
                refresh_file(&path, &here, child, who)?;
                report.refreshed += 1;
            }
        }
        Ok(())
    }

    /// Rewrites the file `path`, which must be at `here` (its final path,
    /// lower-cased), as a new file with the descriptor of `node`.
    fn refresh_file(path: &Path, here: &str, node: Node, who: &Principals) -> io::Result<()> {
        let data = {
            // Denying writers: if anyone still has it open for writing,
            // this fails instead of copying what they may change.
            let mut file = open_no_follow(path, GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
                .map_err(|e| with_path(path, "cannot read", e))?;
            check_place(&file, path, here)?;
            let info = handle_info(&file)?;
            if is_reparse(&info) || info.nNumberOfLinks > 1 {
                return Ok(()); // Changed since the lock; the audit reports it.
            }
            let mut data = Vec::new();
            file.read_to_end(&mut data).map_err(|e| with_path(path, "cannot read", e))?;
            data
        };
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{}.fastdpi-new", std::process::id()));
        let temp = path.with_file_name(format!(".{}", name.to_string_lossy()));
        let _ = fs::remove_file(&temp);
        let result = (|| {
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&temp)?;
            out.write_all(&data)?;
            out.sync_all()?;
            set_security(&out, node, who)?;
            drop(out);
            fs::rename(&temp, path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&temp);
            // The WinDivert driver loaded by an earlier run keeps its image
            // mapped, so it cannot be replaced until it unloads (found in a
            // field test). Only that exact case is let through: the driver
            // service runs from this very file. Any other failure is fatal,
            // because a program holding an old handle (with WRITE_DAC, say)
            // can make the replace fail on purpose to keep that handle.
            // Keeping the loaded image is safe: the kernel has it mapped, so
            // it cannot be written, and the next start after the driver
            // unloads replaces it as usual.
            if image_in_use(&e) && is_loaded_driver_image(path) {
                tracing::debug!(path = %path.display(), "kept in place: the loaded WinDivert driver ({e})");
                return Ok(());
            }
            return Err(with_path(path, "cannot replace", e));
        }
        Ok(())
    }

    /// Access denied or a mapped section: what replacing an image the
    /// system has mapped fails with. Not a sharing violation, which only
    /// says that some program holds a handle.
    fn image_in_use(e: &io::Error) -> bool {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_USER_MAPPED_FILE: i32 = 1224;
        matches!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED | ERROR_USER_MAPPED_FILE))
    }

    /// True when the WinDivert driver service is running (or stopping) from
    /// the file at `path`.
    fn is_loaded_driver_image(path: &Path) -> bool {
        use crate::service::{self, ServiceState, WINDIVERT_SERVICE};
        let running =
            matches!(service::query(WINDIVERT_SERVICE), Ok(ServiceState::Running | ServiceState::StopPending));
        running && service::command_line(WINDIVERT_SERVICE).ok().flatten().is_some_and(|image| same_image(&image, path))
    }

    /// True when the WinDivert driver service is running (or stopping) from
    /// a file below `dir`.
    fn loaded_driver_inside(dir: &Path) -> bool {
        use crate::service::{self, ServiceState, WINDIVERT_SERVICE};
        let running =
            matches!(service::query(WINDIVERT_SERVICE), Ok(ServiceState::Running | ServiceState::StopPending));
        running
            && service::command_line(WINDIVERT_SERVICE).ok().flatten().is_some_and(|image| image_inside(&image, dir))
    }

    /// A path (or a driver service's image path, `\??\C:\...`, maybe
    /// quoted) lower-cased, without NT path prefixes.
    fn normalize_image(p: &str) -> String {
        let p = p.trim().trim_matches('"').replace('/', "\\");
        let p = p.strip_prefix(r"\??\").or_else(|| p.strip_prefix(r"\\?\")).unwrap_or(&p);
        p.to_lowercase()
    }

    fn absolute_text(path: &Path) -> String {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned()
    }

    /// Compares a driver service's image path with a file path, ignoring
    /// case and the NT path prefixes.
    fn same_image(image: &str, path: &Path) -> bool {
        normalize_image(image) == normalize_image(&absolute_text(path))
    }

    /// True when the driver image path lies below the folder `dir`.
    fn image_inside(image: &str, dir: &Path) -> bool {
        let dir = normalize_image(&absolute_text(dir));
        normalize_image(image).strip_prefix(dir.trim_end_matches('\\')).is_some_and(|rest| rest.starts_with('\\'))
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub(super) fn audit(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Vec<Finding>> {
        Ok(survey(root, layout, who)?.findings)
    }

    /// What a walk of the tree found.
    #[derive(Debug, Default)]
    struct Survey {
        findings: Vec<Finding>,
        /// Another account owns something in the tree, or may change a
        /// folder of it (or the walk could not tell): it may hold handles
        /// to folders opened back then, which no change of permissions
        /// revokes, so the tree is rebuilt rather than repaired in place.
        compromised: bool,
    }

    impl Survey {
        fn found(&mut self, path: &Path, problem: String) {
            self.findings.push(Finding { path: path.to_path_buf(), problem });
        }

        /// A finding that also says the tree cannot be repaired in place.
        fn unknown(&mut self, path: &Path, problem: String) {
            self.found(path, problem);
            self.compromised = true;
        }
    }

    fn survey(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Survey> {
        let root = std::path::absolute(root)?;
        let mut survey = Survey::default();
        if inspect(&root, Node::Root, who, &mut survey) {
            for dir in layout.dirs {
                let path = root.join(dir);
                if fs::symlink_metadata(&path).is_err() {
                    survey.found(&path, "is missing".into());
                }
            }
            survey_entries(&root, Node::Root, layout, who, &mut survey);
        }
        Ok(survey)
    }

    fn survey_entries(dir: &Path, node: Node, layout: &Layout<'_>, who: &Principals, survey: &mut Survey) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            // Gone since it was seen (a file the engine replaces, say).
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => return survey.unknown(dir, format!("cannot be listed ({e})")),
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return survey.unknown(dir, "cannot be listed".into());
            };
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            let child = node.child(&entry.file_name(), is_dir, layout);
            if inspect(&path, child, who, survey) && is_dir {
                survey_entries(&path, child, layout, who, survey);
            }
        }
    }

    /// Records what is wrong with `path` itself; true when it is a plain
    /// directory or file (worth descending into, for a directory).
    fn inspect(path: &Path, node: Node, who: &Principals, survey: &mut Survey) -> bool {
        let file = match open_no_follow(path, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) {
            Ok(file) => file,
            // Listed, then gone (a file the engine replaces, say): neither
            // a problem nor a sign of another account.
            Err(e) if e.kind() == io::ErrorKind::NotFound && node != Node::Root => return false,
            Err(e) => {
                survey.unknown(path, format!("cannot be checked ({e})"));
                return false;
            }
        };
        let (info, security) =
            match handle_info(&file).and_then(|info| Ok((info, Security::of_handle(file.as_raw_handle())?))) {
                Ok(both) => both,
                Err(e) => {
                    survey.unknown(path, format!("cannot be checked ({e})"));
                    return false;
                }
            };
        let is_dir = is_dir(&info);
        // Signs of handles that the lockdown cannot take back: an owner
        // that is not trusted (it could create the entry, or change its
        // permissions), or a folder that lets others change it.
        match untrusted_owner(security.owner, who.also_trusted.as_deref()) {
            Ok(None) => {}
            Ok(Some(_)) => survey.compromised = true,
            Err(e) => {
                survey.unknown(path, format!("cannot be checked ({e})"));
                return false;
            }
        }
        if !is_reparse(&info) {
            // What a file holds is no better than whoever could write it: a
            // rebuild quarantines such files instead of carrying them over.
            let role = if is_dir { Role::Dir } else { Role::Contents };
            let changes = evaluate_with(security.owner, security.dacl, role, who.rules(false, false));
            if !matches!(changes, Ok(None)) {
                survey.compromised = true;
            }
        }
        if is_reparse(&info) {
            let what = if is_link(&file).unwrap_or(false) {
                "is a junction or symbolic link"
            } else {
                "is a reparse point of another kind"
            };
            survey.found(path, what.into());
            return false;
        }
        if node == Node::Root && !is_dir {
            survey.found(path, "is not a directory".into());
            return false;
        }
        if !is_dir && info.nNumberOfLinks > 1 {
            survey.found(path, format!("has {} names (hard links)", info.nNumberOfLinks));
        }
        match evaluate_with(security.owner, security.dacl, node.role(), who.rules(node.private(), is_dir)) {
            Ok(None) => {}
            Ok(Some((sid, account, what))) => {
                survey.found(path, format!("is unsafe: {} {what} it", account.unwrap_or(sid)));
            }
            Err(e) => survey.unknown(path, format!("cannot be checked ({e})")),
        }
        true
    }

    // ------------------------------------------------------------------
    // Checked access
    // ------------------------------------------------------------------

    /// The root's final path, lower-cased, after checking it.
    pub(super) fn open_root(root: &Path, protected: bool) -> io::Result<String> {
        check_root_path(root)?;
        let file = open_no_follow(root, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
            .map_err(|e| with_path(root, "cannot open the data directory", e))?;
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            return Err(if is_link(&file)? { link_error(root) } else { reparse_error(root) });
        }
        if !is_dir(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
        }
        if protected && let Some(exposure) = writable_by_non_admins(root)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("the data directory is not limited to administrators: {exposure}"),
            ));
        }
        Ok(final_path(&file)?.to_lowercase())
    }

    pub(super) fn why_not_local(path: &Path) -> Option<&'static str> {
        match std::path::absolute(path) {
            Ok(absolute) => local_drive(&absolute).err(),
            Err(_) => Some("is not a full path on a drive"),
        }
    }

    /// The letter of the local drive `absolute` is on, or why it is not on
    /// one (see [`why_not_local`]).
    fn local_drive(absolute: &Path) -> Result<u8, &'static str> {
        use std::path::{Component, Prefix};
        let mut components = absolute.components();
        let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) = (components.next(), components.next()) else {
            return Err("is not a full path on a drive");
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return Err("is a network or device path; only files on local drives are read");
        };
        if !is_local_drive(letter) {
            return Err("is not on a local drive (a network drive, or none); only files on local drives are read");
        }
        Ok(letter)
    }

    pub(super) fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
        use std::path::Component;
        let refuse = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {why}", path.display()));
        let absolute = std::path::absolute(path)?;
        let letter = local_drive(&absolute).map_err(refuse)?;
        let mut names = Vec::new();
        // After the drive and its root.
        for component in absolute.components().skip(2) {
            match component {
                Component::Normal(name) => names.push(name),
                _ => return Err(refuse("is not a plain full path")),
            }
        }
        if names.is_empty() {
            return Err(refuse("is not a file"));
        }
        // From the volume root down, every folder is opened without
        // following it (a link is never followed, least of all to another
        // computer) and judged by its handle: nobody but the trusted
        // accounts may rename it, or, for the file's own folder, add to it.
        let mut current = PathBuf::from(format!("{}:\\", char::from(letter)));
        let meta = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let judge = |file: &File, at: &Path, role: Role| -> io::Result<()> {
            let security = Security::of_handle(file.as_raw_handle())?;
            match evaluate_with(security.owner, security.dacl, role, Rules::default())? {
                None => Ok(()),
                Some((sid, account, what)) => {
                    let exposure = Exposure { path: at.to_path_buf(), sid, account, what };
                    Err(refuse(&format!("can be changed by other accounts: {exposure}")))
                }
            }
        };
        let root = open_no_follow(&current, meta, SHARE_ALL).map_err(|e| with_path(&current, "cannot open", e))?;
        judge(&root, &current, Role::Root)?;
        let mut folders = vec![root];
        let last = names.len() - 1;
        for (index, name) in names.iter().enumerate() {
            current.push(name);
            let (access, share) =
                if index == last { (GENERIC_READ | meta, FILE_SHARE_READ) } else { (meta, SHARE_ALL) };
            let file = match open_no_follow(&current, access, share) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display())));
                }
                Err(e) => return Err(with_path(&current, "cannot open", e)),
            };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                return Err(if is_link(&file)? { link_error(&current) } else { reparse_error(&current) });
            }
            if is_dir(&info) != (index != last) {
                let what = if index == last { "is a directory" } else { "is not a directory" };
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", current.display())));
            }
            let role = match last - index {
                0 => Role::File,
                1 => Role::Dir,
                _ => Role::Ancestor,
            };
            judge(&file, &current, role)?;
            if index != last {
                folders.push(file);
                continue;
            }
            // Other names of the file (System32 shares its files with WinSxS)
            // change nothing: its own permissions, judged above, decide who
            // may write it, and nobody else could have made one.
            //
            // Whatever the folders were when they were opened, this is where
            // the file really is.
            let actual = final_path(&file)?.to_lowercase();
            let expected = format!(r"\\?\{}", absolute.display()).to_lowercase();
            if actual != expected {
                return Err(refuse(&format!("leads to {actual}; give the file's real full path")));
            }
            let mut file = file;
            let mut contents = Vec::new();
            file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
            return Ok(contents);
        }
        Err(refuse("is not a file"))
    }

    /// True when the drive `letter` (`b'C'`) is a local one: not a network
    /// share, and there at all. Asked of the system without opening
    /// anything on the drive.
    fn is_local_drive(letter: u8) -> bool {
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;
        const DRIVE_CDROM: u32 = 5;
        const DRIVE_RAMDISK: u32 = 6;
        let root: Vec<u16> = format!("{}:\\", char::from(letter)).encode_utf16().chain([0]).collect();
        // SAFETY: `root` is NUL-terminated.
        let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
        matches!(kind, DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK)
    }

    pub(super) fn read(data: &DataRoot, path: &Path) -> io::Result<Option<Vec<u8>>> {
        let Some(mut file) = open_checked(data, path, Want::File)? else { return Ok(None) };
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).map_err(|e| with_path(path, "cannot read", e))?;
        Ok(Some(contents))
    }

    pub(super) fn check(data: &DataRoot, path: &Path, want: Want) -> io::Result<bool> {
        Ok(open_checked(data, path, want)?.is_some())
    }

    /// Opens `path` inside the root, checking it and every folder on the
    /// way as described in the module docs; `None` when something on the
    /// way does not exist.
    fn open_checked(data: &DataRoot, path: &Path, want: Want) -> io::Result<Option<File>> {
        let relative = data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        let private = data.is_private(&relative);
        let names: Vec<&OsStr> = relative.iter().collect();
        let mut current = data.root.clone();
        for (index, name) in names.iter().enumerate() {
            current.push(name);
            let last = index + 1 == names.len();
            let reading = last && want == Want::File;
            let (access, share) = if reading {
                // Nobody may write it while it is checked and read.
                (GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
            } else {
                (READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)
            };
            let file = match open_no_follow(&current, access, share) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(with_path(&current, "cannot open", e)),
            };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                return Err(if is_link(&file)? { link_error(&current) } else { reparse_error(&current) });
            }
            let is_dir = is_dir(&info);
            if is_dir != (!last || want == Want::Dir) {
                let what = if is_dir { "is a directory" } else { "is not a directory" };
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} {what}", current.display())));
            }
            if !is_dir && info.nNumberOfLinks > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} has {} names (hard links); fastdpi only uses files that have one",
                        current.display(),
                        info.nNumberOfLinks
                    ),
                ));
            }
            if data.protected {
                let role = if last {
                    if is_dir { Role::Dir } else { Role::File }
                } else if index + 2 == names.len() && want == Want::File {
                    Role::Dir
                } else {
                    Role::Ancestor
                };
                let security = Security::of_handle(file.as_raw_handle())?;
                let rules = Rules { private, ..Rules::default() };
                if let Some((sid, account, what)) = evaluate_with(security.owner, security.dacl, role, rules)? {
                    let exposure = Exposure { path: current.clone(), sid, account, what };
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{exposure}, so fastdpi will not use it with administrator rights"),
                    ));
                }
            }
            if last {
                // Whatever the folders on the way were when they were
                // opened, this is where the file really is.
                let actual = final_path(&file)?.to_lowercase();
                let mut expected = data.final_root.clone();
                for name in &names {
                    expected.push('\\');
                    expected.push_str(&name.to_string_lossy().to_lowercase());
                }
                if actual != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{} leads to {actual}, outside the data directory", current.display()),
                    ));
                }
                return Ok(Some(file));
            }
        }
        Err(outside(&data.root, path))
    }

    // ------------------------------------------------------------------
    // Checked writes
    // ------------------------------------------------------------------

    /// The folders from the root down to the folder of a file being
    /// written, opened without following links and checked to be plain
    /// directories at their places in the tree. They stay open, without
    /// sharing deletion, for as long as this lives: none can be renamed
    /// (and something else put in its place) meanwhile.
    struct Folders {
        /// Root first, the file's folder last.
        open: Vec<File>,
        /// The file's folder, by the path it was opened with.
        path: PathBuf,
        /// Its final path, lower-cased.
        place: String,
    }

    impl Folders {
        /// Opens the folders `names` below the root of `data`; with
        /// `create`, missing ones are created (inheriting the permissions of
        /// their parent), otherwise `None` is returned for them.
        fn open(data: &DataRoot, names: &[&OsStr], create: bool) -> io::Result<Option<Folders>> {
            let mut open = Vec::with_capacity(names.len() + 1);
            let mut path = data.root.clone();
            let Some(root) = open_folder(&path, &data.final_root, false)? else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the data directory {} no longer exists", path.display()),
                ));
            };
            open.push(root);
            let mut place = data.final_root.clone();
            for name in names {
                path.push(name);
                place = format!("{place}\\{}", name.to_string_lossy().to_lowercase());
                match open_folder(&path, &place, create)? {
                    Some(folder) => open.push(folder),
                    None => return Ok(None),
                }
            }
            Ok(Some(Folders { open, path, place }))
        }

        /// The folder's handle.
        fn handle(&self) -> &File {
            self.open.last().expect("the root is always open")
        }

        /// The path and final path (lower-cased) of the entry `name`.
        fn entry(&self, name: &OsStr) -> (PathBuf, String) {
            (self.path.join(name), format!("{}\\{}", self.place, name.to_string_lossy().to_lowercase()))
        }
    }

    /// Opens the folder `path` for [`Folders`], which must be at `place`;
    /// `None` when it does not exist and `create` is false.
    fn open_folder(path: &Path, place: &str, create: bool) -> io::Result<Option<File>> {
        // Listing access: Windows only enforces sharing between handles
        // with some data (or delete) access, so nobody can open the folder
        // for deletion, or rename it, while this handle is open. Writing
        // stays shared: renaming a file into the folder needs that.
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let folder = match retry_sharing(|| open_no_follow(path, access, share)) {
            Ok(folder) => folder,
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                match fs::create_dir(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(with_path(path, "cannot create", e)),
                }
                retry_sharing(|| open_no_follow(path, access, share)).map_err(|e| with_path(path, "cannot open", e))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(with_path(path, "cannot open", e)),
        };
        let info = handle_info(&folder)?;
        if is_reparse(&info) {
            return Err(if is_link(&folder)? { link_error(path) } else { reparse_error(path) });
        }
        if !is_dir(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", path.display())));
        }
        check_place(&folder, path, place)?;
        Ok(Some(folder))
    }

    /// Runs `op` again, for about a second, while it fails with a sharing
    /// violation (virus scanners open new files and folders for a moment).
    fn retry_sharing<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        for _ in 0..IN_USE_RETRIES {
            match op() {
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => std::thread::sleep(IN_USE_DELAY),
                result => return result,
            }
        }
        op()
    }

    /// Creates the new file `path`, which must turn out to be at `place`:
    /// `CREATE_NEW` fails on anything already there, a link included, and
    /// the name is not followed. Nobody else may write, rename or delete it
    /// while the handle is open. A file that was created elsewhere (a folder
    /// on the way became a mount point) is deleted again.
    fn create_new(path: &Path, place: &str) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if let Err(e) = check_place(&file, path, place) {
            let _ = delete(&file);
            return Err(e);
        }
        Ok(file)
    }

    /// Renames the object behind `file` (opened with DELETE) to `name` in
    /// the folder `folder`: the new name is looked up from the folder's
    /// handle, not from a path. (`SetFileInformationByHandle` takes no
    /// folder handle, hence the native call.)
    ///
    /// A file being replaced may be open elsewhere (a reader sharing
    /// deletion keeps what it opened): POSIX semantics allow that, as
    /// `std::fs::rename` does, where the file system supports them.
    fn rename_into(file: &File, folder: &File, name: &OsStr, replace: bool) -> io::Result<()> {
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformation,
            FileRenameInformationEx, NtSetInformationFile,
        };
        use windows_sys::Win32::Foundation::{
            RtlNtStatusToDosError, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
        };
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
        let name: Vec<u16> = name.encode_wide().collect();
        if name.is_empty() || name.iter().any(|&unit| unit == u16::from(b'\\') || unit == u16::from(b'/')) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file name"));
        }
        let name_bytes = name.len() * size_of::<u16>();
        let size = size_of::<FILE_RENAME_INFORMATION>() + name_bytes;
        let rename = |posix: bool| -> io::Result<i32> {
            // u64 units keep the structure (a handle inside) aligned.
            let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
            let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
            // SAFETY: the buffer is aligned for FILE_RENAME_INFORMATION and
            // holds it followed by room for `name`, which is written from
            // `FileName` on.
            unsafe {
                if posix {
                    let replace = if replace { FILE_RENAME_REPLACE_IF_EXISTS } else { 0 };
                    (*info).Anonymous.Flags = replace | FILE_RENAME_POSIX_SEMANTICS;
                } else {
                    (*info).Anonymous.ReplaceIfExists = replace;
                }
                (*info).RootDirectory = folder.as_raw_handle();
                (*info).FileNameLength = u32::try_from(name_bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
                ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
            }
            let class = if posix { FileRenameInformationEx } else { FileRenameInformation };
            let mut status_block = IO_STATUS_BLOCK::default();
            // SAFETY: valid handle opened with DELETE; the buffer holds a
            // FILE_RENAME_INFORMATION of `size` bytes whose folder handle
            // is open; the status block is writable.
            Ok(unsafe {
                NtSetInformationFile(
                    file.as_raw_handle(),
                    &mut status_block,
                    buffer.as_ptr().cast(),
                    u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?,
                    class,
                )
            })
        };
        let mut status = rename(true)?;
        if matches!(status, STATUS_INVALID_PARAMETER | STATUS_INVALID_INFO_CLASS | STATUS_NOT_SUPPORTED) {
            // Older Windows, or a file system without POSIX semantics.
            status = rename(false)?;
        }
        if status < 0 {
            // SAFETY: plain conversion of a status code.
            return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
        }
        Ok(())
    }

    /// Opens the existing entry `path`, which must be at `place`, for
    /// deletion or renaming, without following it; `None` when it does not
    /// exist. Plain folders are refused: these are file operations.
    fn open_existing(path: &Path, place: &str) -> io::Result<Option<File>> {
        let file = match retry_sharing(|| open_no_follow(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(with_path(path, "cannot open", e)),
        };
        check_place(&file, path, place)?;
        let info = handle_info(&file)?;
        if is_dir(&info) && !is_reparse(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a directory", path.display())));
        }
        Ok(Some(file))
    }

    /// The folders and name of `path`, a file inside the root.
    fn locate(data: &DataRoot, path: &Path, create: bool) -> io::Result<Option<(Folders, std::ffi::OsString)>> {
        let relative = data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        let (names, name) = data.split(path, &relative)?;
        Ok(Folders::open(data, &names, create)?.map(|folders| (folders, name.to_os_string())))
    }

    pub(super) fn write(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
        let Some((folders, name)) = locate(data, path, true)? else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("cannot create the folder of {}", path.display()),
            ));
        };
        let (target, place) = folders.entry(&name);
        let mut attempt = 0;
        let (temp, temp_path) = loop {
            let (temp_path, temp_place) = folders.entry(&temp_name(&name));
            match create_new(&temp_path, &temp_place) {
                Ok(file) => break (file, temp_path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt + 1 < TEMP_ATTEMPTS => attempt += 1,
                Err(e) => return Err(with_path(&temp_path, "cannot create", e)),
            }
        };
        let result = (|| {
            (&temp).write_all(contents)?;
            temp.sync_all()?;
            rename_into(&temp, folders.handle(), &name, true)?;
            check_place(&temp, &target, &place)
        })();
        if let Err(e) = result {
            // Wherever it is now, the file is this process's own.
            let _ = delete(&temp);
            return Err(with_path(if temp_path.exists() { &temp_path } else { &target }, "cannot write", e));
        }
        Ok(())
    }

    pub(super) fn create(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
        let Some((folders, name)) = locate(data, path, true)? else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("cannot create the folder of {}", path.display()),
            ));
        };
        let (target, place) = folders.entry(&name);
        let file = create_new(&target, &place)?;
        let result = (&file).write_all(contents).and_then(|()| file.sync_all());
        if let Err(e) = result {
            let _ = delete(&file);
            return Err(with_path(&target, "cannot write", e));
        }
        Ok(())
    }

    pub(super) fn remove(data: &DataRoot, path: &Path) -> io::Result<bool> {
        let Some((folders, name)) = locate(data, path, false)? else { return Ok(false) };
        let (target, place) = folders.entry(&name);
        let Some(file) = open_existing(&target, &place)? else { return Ok(false) };
        delete(&file).map_err(|e| with_path(&target, "cannot delete", e))?;
        Ok(true)
    }

    pub(super) fn rename(data: &DataRoot, from: &Path, to: &Path) -> io::Result<()> {
        let (to_relative, from_relative) = (
            data.relative(to).ok_or_else(|| outside(&data.root, to))?,
            data.relative(from).ok_or_else(|| outside(&data.root, from))?,
        );
        let ((to_names, to_name), (from_names, _)) = (data.split(to, &to_relative)?, data.split(from, &from_relative)?);
        let same_folder = to_names.len() == from_names.len()
            && to_names.iter().zip(&from_names).all(|(a, b)| a.eq_ignore_ascii_case(b));
        if !same_folder {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} and {} are not in the same folder", from.display(), to.display()),
            ));
        }
        let missing = || io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", from.display()));
        let (folders, name) = locate(data, from, false)?.ok_or_else(missing)?;
        let (source, place) = folders.entry(&name);
        let file = open_existing(&source, &place)?.ok_or_else(missing)?;
        rename_into(&file, folders.handle(), to_name, true).map_err(|e| with_path(&source, "cannot rename", e))?;
        let (target, place) = folders.entry(to_name);
        check_place(&file, &target, &place)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::datadir::{DataRoot, is_quarantine};
        use std::process::Command;
        use windows_sys::Win32::Storage::FileSystem::{FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY};

        const LAYOUT: Layout<'static> =
            Layout { dirs: &["profiles", "plugins", "lists", "state", "logs", "driver"], private: &["state", "logs"] };

        /// A fresh directory under the temp folder, removed on drop. Only
        /// SYSTEM, Administrators and the account running the tests may use
        /// it, whatever the temp folder passes on (some grant other
        /// accounts, which would make every tree look compromised).
        struct TempDir(PathBuf);

        impl TempDir {
            fn new(tag: &str) -> TempDir {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                let dir = std::env::temp_dir().join(format!(
                    "fastdpi-datadir-{tag}-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir).unwrap();
                set_dacl(&dir, &private_dacl(""));
                TempDir(dir)
            }

            /// The names in the folder (the root and anything left next to it).
            fn names(&self) -> Vec<String> {
                let mut names: Vec<String> = fs::read_dir(&self.0)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            }
        }

        /// A protected DACL for SYSTEM, Administrators and the account
        /// running the tests, plus `extra` entries.
        fn private_dacl(extra: &str) -> String {
            let me = crate::admin::current_user_sid().unwrap();
            format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me}){extra}")
        }

        /// Writes the DACL of `path` (a file or folder, not below it).
        fn set_dacl(path: &Path, sddl: &str) {
            let file = open_no_follow(path, READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
            set_dacl_of(&file, sddl).unwrap();
        }

        fn set_dacl_of(file: &File, sddl: &str) -> io::Result<()> {
            let descriptor = SecurityDescriptor::from_sddl(sddl)?;
            // SAFETY: valid handle opened with WRITE_DAC; the descriptor
            // outlives the call.
            let ok = unsafe {
                SetKernelObjectSecurity(
                    file.as_raw_handle(),
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    descriptor.as_ptr(),
                )
            };
            if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }

        /// Lets everyone change the folder `path` itself, as a folder a
        /// standard user created in `%ProgramData%` lets them.
        fn expose(path: &Path) {
            set_dacl(path, &private_dacl("(A;;FA;;;WD)"));
        }

        fn id_at(path: &Path) -> (u32, u32, u32) {
            id_of(&open_no_follow(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap())
        }

        fn id_of(file: &File) -> (u32, u32, u32) {
            file_id(&handle_info(file).unwrap())
        }

        /// Where `path` really is, as the walks compare it.
        fn place_of(path: &Path) -> String {
            final_path(&open_no_follow(path, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap()).unwrap().to_lowercase()
        }

        fn compromised(root: &Path) -> bool {
            survey(root, &LAYOUT, &Principals::current_user()).unwrap().compromised
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        /// A directory junction `link` → `target` (no elevation needed).
        fn junction(link: &Path, target: &Path) {
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J {} {}", link.display(), target.display());
        }

        fn secure_as_me(root: &Path) -> io::Result<Secured> {
            secure(root, &LAYOUT, &Principals::current_user())
        }

        fn audit_as_me(root: &Path) -> Vec<Finding> {
            audit(root, &LAYOUT, &Principals::current_user()).unwrap()
        }

        #[test]
        fn descriptors_parse_for_every_node() {
            let nodes = [
                Node::Root,
                Node::PrivateTop,
                Node::Dir { private: false },
                Node::Dir { private: true },
                Node::File { private: false },
                Node::File { private: true },
            ];
            for node in nodes {
                SecurityDescriptor::from_sddl(&node.sddl(&Principals::administrators())).unwrap();
                let sddl = node.sddl(&Principals::current_user());
                SecurityDescriptor::from_sddl(&sddl).unwrap();
                assert_eq!(sddl.contains(";BU)"), !node.private(), "{sddl}");
            }
        }

        #[test]
        fn nodes_follow_the_layout() {
            let child = |parent: Node, name: &str, dir: bool| parent.child(OsStr::new(name), dir, &LAYOUT);
            assert_eq!(child(Node::Root, "State", true), Node::PrivateTop);
            assert_eq!(child(Node::Root, "state", false), Node::File { private: false });
            assert_eq!(child(Node::Root, "profiles", true), Node::Dir { private: false });
            assert_eq!(child(Node::PrivateTop, "learned.json", false), Node::File { private: true });
            assert_eq!(child(Node::Dir { private: true }, "x", true), Node::Dir { private: true });
            assert_eq!(child(Node::Root, "Quarantine-20261209-120000", true), Node::PrivateTop);
            assert_eq!(child(Node::Root, "quarantine-", true), Node::Dir { private: false });
        }

        #[test]
        fn junctions_are_removed_and_their_targets_left_alone() {
            let home = TempDir::new("junction");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("attacker");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::create_dir_all(&elsewhere).unwrap();
            fs::write(elsewhere.join("default.toml"), "name = \"evil\"\n").unwrap();
            fs::write(root.join("lists").join("mine.txt"), "example.com\n").unwrap();
            junction(&root.join("profiles"), &elsewhere);
            fs::create_dir_all(root.join("plugins")).unwrap();
            junction(&root.join("plugins").join("nested"), &elsewhere);

            let findings = audit_as_me(&root);
            assert!(
                findings.iter().any(|f| f.path == root.join("profiles") && f.problem.contains("junction")),
                "{findings:?}"
            );

            let report = secure_as_me(&root).unwrap();
            assert!(report.changed);
            assert_eq!(report.removed_links.len(), 2, "{report:?}");
            assert!(report.removed_links.contains(&root.join("profiles")));
            assert!(report.removed_links.contains(&root.join("plugins").join("nested")));
            // Replaced by a real directory; the target is untouched.
            assert!(!fs::symlink_metadata(root.join("profiles")).unwrap().file_type().is_symlink());
            assert!(root.join("profiles").is_dir());
            assert_eq!(fs::read_to_string(elsewhere.join("default.toml")).unwrap(), "name = \"evil\"\n");
            assert_eq!(fs::read_to_string(root.join("lists").join("mine.txt")).unwrap(), "example.com\n");
            assert!(report.refreshed >= 1);
            assert_eq!(audit_as_me(&root), [], "secure afterwards");
            // Already secure: nothing to do.
            assert_eq!(secure_as_me(&root).unwrap(), Secured::default());
        }

        #[test]
        fn a_junction_root_is_refused_not_followed() {
            let home = TempDir::new("junction-root");
            let target = home.0.join("target");
            fs::create_dir_all(&target).unwrap();
            let root = home.0.join("fastdpi");
            junction(&root, &target);
            let err = secure_as_me(&root).unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");
            assert!(fs::read_dir(&target).unwrap().next().is_none(), "nothing was created in the target");
            let err = DataRoot::open(&root, &[], false).unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");

            // Nor may the path to the root go through a link.
            fs::create_dir_all(target.join("inner")).unwrap();
            let err = DataRoot::open(&root.join("inner"), &[], false).unwrap_err();
            assert!(err.to_string().contains("reached through the link"), "{err}");
        }

        #[test]
        fn hard_links_lose_their_extra_name() {
            let home = TempDir::new("hardlink");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("logs")).unwrap();
            let outside = home.0.join("outside.log");
            fs::write(&outside, b"keep me").unwrap();
            fs::hard_link(&outside, root.join("logs").join("fastdpi.log")).unwrap();
            let report = secure_as_me(&root).unwrap();
            assert_eq!(report.removed_hard_links, [root.join("logs").join("fastdpi.log")]);
            assert!(!root.join("logs").join("fastdpi.log").exists());
            assert_eq!(fs::read(&outside).unwrap(), b"keep me");
            assert_eq!(audit_as_me(&root), []);
        }

        #[test]
        fn private_directories_shut_out_other_accounts() {
            let home = TempDir::new("private");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("state")).unwrap();
            fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
            fs::write(root.join("config.toml"), b"log-to-file = true\n").unwrap();
            secure_as_me(&root).unwrap();
            let me = Principals::current_user();
            let users_may_read = |path: &Path| {
                let file = File::open(path).unwrap();
                let security = Security::of_handle(file.as_raw_handle()).unwrap();
                // Only the account running the tests is trusted besides the
                // administrators, so any finding names another account.
                evaluate_with(security.owner, security.dacl, Role::File, me.rules(true, false)).unwrap().is_some()
            };
            assert!(!users_may_read(&root.join("state").join("learned.json")));
            assert!(users_may_read(&root.join("config.toml")), "the public part stays readable");
            // A file created later in a private folder inherits its privacy.
            fs::write(root.join("logs").join("fastdpi.log"), b"discord.com").unwrap();
            assert!(!users_may_read(&root.join("logs").join("fastdpi.log")));
            assert_eq!(audit_as_me(&root), []);
        }

        #[test]
        fn checked_reads_refuse_links_and_escapes() {
            let home = TempDir::new("checked");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("elsewhere");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::create_dir_all(&elsewhere).unwrap();
            fs::write(root.join("lists").join("mine.txt"), b"example.com").unwrap();
            fs::write(elsewhere.join("x.toml"), b"evil").unwrap();
            junction(&root.join("profiles"), &elsewhere);

            let data = DataRoot::open(&root, &["state"], false).unwrap();
            assert_eq!(data.read(&root.join("lists").join("mine.txt")).unwrap().as_deref(), Some(&b"example.com"[..]));
            // Lexical `..` that stays inside is fine; leaving is not.
            assert!(data.check_file(&root.join("profiles").join("..").join("lists").join("mine.txt")).unwrap());
            let err = data.read(&root.join("..").join("elsewhere").join("x.toml")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
            // Through the junction: refused, never read.
            let err = data.read(&root.join("profiles").join("x.toml")).unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");
            let err = data.check_dir(&root.join("profiles")).unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");
            // Missing things are not errors.
            assert_eq!(data.read(&root.join("lists").join("nope.txt")).unwrap(), None);
            assert!(!data.check_dir(&root.join("plugins")).unwrap());
            // Kinds are checked.
            assert!(data.check_file(&root.join("lists")).is_err());
            assert!(data.check_dir(&root.join("lists").join("mine.txt")).is_err());
        }

        #[test]
        fn checked_reads_refuse_hard_links_and_writers() {
            let home = TempDir::new("checked-hardlink");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::write(home.0.join("outside.txt"), b"x").unwrap();
            fs::hard_link(home.0.join("outside.txt"), root.join("lists").join("linked.txt")).unwrap();
            fs::write(root.join("lists").join("busy.txt"), b"y").unwrap();
            let data = DataRoot::open(&root, &[], false).unwrap();
            let err = data.read(&root.join("lists").join("linked.txt")).unwrap_err();
            assert!(err.to_string().contains("hard links"), "{err}");
            // Someone holding it open for writing could change it after the check.
            let _writer = OpenOptions::new().write(true).open(root.join("lists").join("busy.txt")).unwrap();
            let err = data.read(&root.join("lists").join("busy.txt")).unwrap_err();
            assert!(err.to_string().contains("in use"), "{err}");
        }

        #[test]
        fn protected_roots_refuse_what_other_accounts_can_change() {
            // Everything under the temp folder belongs to the user running
            // the tests: exactly what an elevated engine must not trust.
            let home = TempDir::new("protected");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(&root).unwrap();
            let err = DataRoot::open(&root, &[], true).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            assert!(err.to_string().contains("not limited to administrators"), "{err}");
        }

        #[test]
        fn a_handle_held_by_another_program_still_fails_the_lockdown() {
            // A handle with only WRITE_DAC does not stop the replace (sharing
            // applies to data access), so it ends up on the old file. One
            // that also reads, without sharing delete, makes the replace
            // fail. Accepting that would let the program keep its WRITE_DAC
            // and re-grant itself access later (found by a review). Only the
            // loaded driver image is kept, and this file is not it.
            let home = TempDir::new("in-use");
            let sys = home.0.join("WinDivert64.sys");
            fs::write(&sys, b"driver image").unwrap();
            let held =
                open_no_follow(&sys, GENERIC_READ | READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .unwrap();
            let here = place_of(&sys);
            let err =
                refresh_file(&sys, &here, Node::File { private: false }, &Principals::current_user()).unwrap_err();
            // Windows reports it as access denied (or a sharing violation).
            assert!(err.to_string().contains("WinDivert64.sys"), "{err}");
            assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1, "no temporary copy is left behind");
            drop(held);
            refresh_file(&sys, &here, Node::File { private: false }, &Principals::current_user()).unwrap();
            assert_eq!(fs::read(&sys).unwrap(), b"driver image");
        }

        #[test]
        fn only_mapped_images_count_as_in_use() {
            for code in [5, 1224] {
                assert!(image_in_use(&io::Error::from_raw_os_error(code)), "{code}");
            }
            for code in [2, 32] {
                assert!(!image_in_use(&io::Error::from_raw_os_error(code)), "{code}");
            }
            assert!(!image_in_use(&io::Error::other("x")));
        }

        #[test]
        fn driver_image_paths_compare_without_nt_prefixes() {
            let path = Path::new(r"C:\ProgramData\fastdpi\driver\WinDivert64.sys");
            assert!(same_image(r"\??\C:\ProgramData\fastdpi\driver\WinDivert64.sys", path));
            assert!(same_image(r"\\?\c:\programdata\FASTDPI\driver\windivert64.sys", path));
            assert!(same_image(r#""C:\ProgramData\fastdpi\driver\WinDivert64.sys""#, path));
            assert!(!same_image(r"\??\C:\Users\x\WinDivert64.sys", path));
            let root = Path::new(r"C:\ProgramData\fastdpi");
            assert!(image_inside(r"\??\C:\ProgramData\fastdpi\driver\WinDivert64.sys", root));
            assert!(image_inside(r"\??\c:\programdata\FASTDPI\WinDivert64.sys", Path::new(r"C:\ProgramData\fastdpi\")));
            assert!(!image_inside(r"\??\C:\ProgramData\fastdpi-old\WinDivert64.sys", root));
            assert!(!image_inside(r"\??\C:\ProgramData\fastdpi", root));
            // A file in a temporary folder is never the running driver.
            assert!(!is_loaded_driver_image(&std::env::temp_dir().join("WinDivert64.sys")));
        }

        #[test]
        fn refresh_replaces_files_held_by_old_handles() {
            let home = TempDir::new("refresh");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("profiles")).unwrap();
            let profile = root.join("profiles").join("mine.toml");
            fs::write(&profile, b"original").unwrap();
            // A handle opened before the lockdown that could rewrite the
            // permissions later (no DACL change revokes it).
            let old = open_no_follow(&profile, READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
            let before = handle_info(&old).unwrap();
            let report = secure_as_me(&root).unwrap();
            assert!(report.refreshed >= 1);
            let now = handle_info(&File::open(&profile).unwrap()).unwrap();
            assert_ne!(
                (before.nFileIndexHigh, before.nFileIndexLow),
                (now.nFileIndexHigh, now.nFileIndexLow),
                "the old handle reaches a file that is no longer in use"
            );
            assert_eq!(fs::read(&profile).unwrap(), b"original");
        }

        #[test]
        fn files_held_open_for_writing_stop_the_lockdown() {
            let home = TempDir::new("busy");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("profiles")).unwrap();
            let profile = root.join("profiles").join("mine.toml");
            fs::write(&profile, b"original").unwrap();
            let _writer = OpenOptions::new().write(true).share_mode(SHARE_ALL).open(&profile).unwrap();
            let err = secure_as_me(&root).unwrap_err();
            assert!(err.to_string().contains("in use"), "{err}");
        }

        #[test]
        fn folders_others_could_change_are_rebuilt_and_old_handles_left_behind() {
            let home = TempDir::new("rebuild");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("profiles")).unwrap();
            fs::create_dir_all(root.join("state")).unwrap();
            fs::write(root.join("profiles").join("mine.toml"), b"extends = \"default\"\n").unwrap();
            fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
            expose(&root);
            // Opened while everyone could change the root and kept: access
            // is checked at open, so no change of permissions revokes it.
            let access = READ_CONTROL | WRITE_DAC | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES;
            let old = open_no_follow(&root, access | SYNCHRONIZE, SHARE_ALL).unwrap();
            assert!(compromised(&root));
            assert!(audit_as_me(&root).iter().any(|f| f.path == root && f.problem.contains("Everyone")));

            let report = secure_as_me(&root).unwrap();
            assert!(report.changed && report.rebuilt, "{report:?}");
            assert_eq!(report.refreshed, 2);
            assert_ne!(id_of(&old), id_at(&root), "the old handle reaches a folder no longer in use");
            assert_eq!(fs::read(root.join("profiles").join("mine.toml")).unwrap(), b"extends = \"default\"\n");
            assert_eq!(fs::read(root.join("state").join("learned.json")).unwrap(), b"{}");
            assert_eq!(audit_as_me(&root), [], "secure afterwards");
            assert!(!compromised(&root));
            // Whatever the old handle still does, it does elsewhere.
            let _ = set_dacl_of(&old, "D:(A;OICI;FA;;;WD)");
            assert_eq!(audit_as_me(&root), []);
            drop(old);
            assert_eq!(home.names(), ["fastdpi"], "the old tree is gone, nothing is left next to it");
            // Already secure: nothing to do.
            assert_eq!(secure_as_me(&root).unwrap(), Secured::default());
        }

        #[test]
        fn anything_open_in_a_tree_to_rebuild_stops_the_lockdown() {
            let home = TempDir::new("rebuild-busy");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("state")).unwrap();
            fs::write(root.join("state").join("learned.json"), b"{}").unwrap();
            expose(&root);
            // A folder handle that could re-grant access later; it keeps
            // the tree from being renamed away.
            let held = open_no_follow(&root.join("state"), READ_CONTROL | WRITE_DAC, SHARE_ALL).unwrap();
            let err = secure_as_me(&root).unwrap_err();
            assert!(err.to_string().contains("in use by another program"), "{err}");
            assert!(err.to_string().contains("another account owns part of it or could change it"), "{err}");
            // Nothing was changed, and nothing is left behind.
            assert!(compromised(&root));
            assert_eq!(fs::read(root.join("state").join("learned.json")).unwrap(), b"{}");
            assert_eq!(home.names(), ["fastdpi"]);
            drop(held);
            let report = secure_as_me(&root).unwrap();
            assert!(report.rebuilt);
            assert_eq!(audit_as_me(&root), []);
        }

        /// Who may read `path` besides SYSTEM, the administrators and the
        /// account running the tests, if anyone.
        fn others_may_read(path: &Path, role: Role) -> bool {
            let file = open_no_follow(path, READ_CONTROL, SHARE_ALL).unwrap();
            let security = Security::of_handle(file.as_raw_handle()).unwrap();
            let me = Principals::current_user();
            evaluate_with(security.owner, security.dacl, role, me.rules(true, false)).unwrap().is_some()
        }

        /// The quarantine folders at the top of `root`.
        fn quarantines(root: &Path) -> Vec<PathBuf> {
            fs::read_dir(root)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| is_quarantine(p.file_name().unwrap()))
                .collect()
        }

        #[test]
        fn files_others_could_change_are_quarantined_not_carried_over() {
            // A profile other accounts could write (as one a standard user
            // created would be): its contents are theirs, so the rebuilt
            // tree does not adopt it, wherever the folders came from.
            let home = TempDir::new("quarantine");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::create_dir_all(root.join("profiles")).unwrap();
            let mine = root.join("lists").join("mine.txt");
            fs::write(&mine, b"example.com\n").unwrap();
            let planted = root.join("profiles").join("default.toml");
            fs::write(&planted, b"[dns]\nmode = \"redirect\"\n").unwrap();
            set_dacl(&planted, &private_dacl("(A;;FA;;;WD)"));
            // Only the file: no folder could have been changed, yet the
            // tree is rebuilt, not repaired in place with those contents.
            assert!(compromised(&root));

            let report = secure_as_me(&root).unwrap();
            assert!(report.changed && report.rebuilt, "{report:?}");
            let quarantine = report.quarantine.clone().expect("a quarantine folder");
            assert_eq!(quarantines(&root), std::slice::from_ref(&quarantine));
            assert_eq!(report.quarantined.len(), 1, "{report:?}");
            let item = &report.quarantined[0];
            assert_eq!(item.path, planted);
            assert_eq!(item.moved_to, quarantine.join("profiles").join("default.toml"));
            assert!(item.reason.contains("Everyone"), "{}", item.reason);
            assert!(!planted.exists(), "not adopted");
            assert_eq!(fs::read(&item.moved_to).unwrap(), b"[dns]\nmode = \"redirect\"\n", "kept for review");
            assert_eq!(fs::read(&mine).unwrap(), b"example.com\n", "trusted files are carried over");
            // Only administrators may even read the quarantine.
            assert!(!others_may_read(&quarantine, Role::Dir));
            assert!(!others_may_read(&item.moved_to, Role::File));
            assert!(others_may_read(&mine, Role::File), "the public part stays readable");
            assert_eq!(audit_as_me(&root), [], "secure afterwards");
            assert_eq!(secure_as_me(&root).unwrap(), Secured::default(), "nothing more to do");
            assert_eq!(home.names(), ["fastdpi"]);
        }

        #[test]
        fn planted_files_other_accounts_own_are_quarantined() {
            // Making another account the owner takes the restore privilege.
            if !crate::admin::is_elevated() {
                eprintln!("skipped: needs elevation");
                return;
            }
            let home = TempDir::new("quarantine-owner");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("profiles").join("deep")).unwrap();
            let planted = root.join("profiles").join("deep").join("universal.toml");
            fs::write(&planted, b"planted").unwrap();
            let config = root.join("config.toml");
            fs::write(&config, b"default-profile = \"universal\"\n").unwrap();
            {
                let _privileges = enable_privileges(&[SE_RESTORE_NAME]).unwrap();
                for path in [&planted, &config] {
                    let file = open_no_follow(path, READ_CONTROL | WRITE_OWNER, SHARE_ALL).unwrap();
                    let descriptor = SecurityDescriptor::from_sddl("O:BU").unwrap();
                    // SAFETY: valid handle opened with WRITE_OWNER; the
                    // descriptor outlives the call.
                    let ok = unsafe {
                        SetKernelObjectSecurity(file.as_raw_handle(), OWNER_SECURITY_INFORMATION, descriptor.as_ptr())
                    };
                    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
                }
            }
            assert!(compromised(&root));
            let report = secure_as_me(&root).unwrap();
            assert!(report.rebuilt);
            let mut moved: Vec<&Path> = report.quarantined.iter().map(|q| q.path.as_path()).collect();
            moved.sort();
            assert_eq!(moved, [config.as_path(), planted.as_path()]);
            assert!(report.quarantined.iter().all(|q| q.reason.contains("owns it")), "{report:?}");
            assert!(!planted.exists() && !config.exists());
            let quarantine = report.quarantine.unwrap();
            assert_eq!(fs::read(quarantine.join("profiles").join("deep").join("universal.toml")).unwrap(), b"planted");
            assert!(root.join("profiles").join("deep").is_dir(), "folders are made anew");
            assert_eq!(audit_as_me(&root), []);
        }

        #[test]
        fn outside_reads_stay_on_local_files_only_administrators_change() {
            // Refused before anything is opened: nothing reaches the network.
            for path in [
                r"\\attacker.invalid\share\list.txt",
                r"\\?\UNC\attacker.invalid\share\list.txt",
                r"\\?\C:\Windows\System32\svchost.exe",
                r"\\.\C:\Windows\System32\svchost.exe",
            ] {
                let err = super::super::read_outside(Path::new(path)).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{path}: {err}");
                assert!(err.to_string().contains("network or device path"), "{path}: {err}");
                let why = super::super::why_not_local(Path::new(path));
                assert!(why.is_some_and(|why| err.to_string().ends_with(why)), "{path}: {why:?}");
            }
            assert_eq!(super::super::why_not_local(Path::new(r"C:\Windows\System32\svchost.exe")), None);
            assert!(is_local_drive(b'C') || !Path::new(r"C:\").exists());
            assert!((b'A'..=b'Z').any(|letter| !is_local_drive(letter)), "some drive letter is unused");

            // Only administrators can change System32.
            let system32 = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
            let svchost = system32.join("svchost.exe");
            assert_eq!(super::super::read_outside(&svchost).unwrap(), fs::read(&svchost).unwrap());
            let err = super::super::read_outside(&system32.join("fastdpi-no-such-list.txt")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
            assert!(super::super::read_outside(&system32).is_err(), "a folder is not a list");

            // A file of the account running the tests: it could change it
            // after any check, so it is refused.
            let home = TempDir::new("outside");
            let mine = home.0.join("mine.txt");
            fs::write(&mine, b"example.com").unwrap();
            let err = super::super::read_outside(&mine).unwrap_err();
            assert!(err.to_string().contains("can be changed by other accounts"), "{err}");
            // A link is never followed, wherever it leads.
            junction(&home.0.join("link"), &system32);
            assert!(super::super::read_outside(&home.0.join("link").join("svchost.exe")).is_err());
            fs::remove_dir(home.0.join("link")).unwrap();
        }

        #[test]
        fn quarantine_folders_are_named_by_the_time() {
            assert_eq!(quarantine_name(0), "quarantine-19700101-000000");
            assert_eq!(quarantine_name(1_796_860_798), "quarantine-20261209-235958");
            assert_eq!(quarantine_name(1_709_168_523), "quarantine-20240229-010203");
            assert!(is_quarantine(OsStr::new("Quarantine-20261209-235958")));
            assert!(!is_quarantine(OsStr::new("quarantine-")));
            assert!(!is_quarantine(OsStr::new("profiles")));
        }

        #[test]
        fn in_place_repairs_stay_inside_the_tree() {
            let home = TempDir::new("in-place-escape");
            let tree = home.0.join("tree");
            fs::create_dir_all(tree.join("lists")).unwrap();
            fs::write(tree.join("lists").join("mine.txt"), b"example.com\n").unwrap();
            // What the walks meet when a folder was swapped for a link after
            // it was listed: entries that are not where they are expected.
            let me = Principals::current_user();
            let mut report = Secured::default();
            let elsewhere = r"\\?\c:\elsewhere";
            for result in [
                lock_entries(&tree, elsewhere, Node::Root, &LAYOUT, &me, &mut report),
                refresh(&tree, elsewhere, Node::Root, &LAYOUT, &me, &mut report),
            ] {
                let err = result.unwrap_err();
                assert!(err.to_string().contains("outside the data directory"), "{err}");
            }
            assert_eq!(report, Secured::default(), "nothing was touched");

            // A program that could rename the root while it is walked (and
            // put something else in its place) stops the repair instead.
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("state")).unwrap();
            // Readable by everyone, in a private folder: repaired in place
            // (nobody but the trusted accounts could have written it).
            let learned = root.join("state").join("learned.json");
            fs::write(&learned, b"{}").unwrap();
            set_dacl(&learned, &private_dacl("(A;;FR;;;WD)"));
            assert!(!audit_as_me(&root).is_empty());
            assert!(!compromised(&root));
            let renamer = open_no_follow(&root, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL).unwrap();
            let err = secure_as_me(&root).unwrap_err();
            assert!(err.to_string().contains("in use by another program"), "{err}");
            drop(renamer);
            let report = secure_as_me(&root).unwrap();
            assert!(report.changed && !report.rebuilt, "{report:?}");
            assert_eq!(report.quarantined, []);
            assert_eq!(fs::read(&learned).unwrap(), b"{}");
            assert_eq!(audit_as_me(&root), []);
        }

        #[test]
        fn a_missing_root_is_created_locked_down() {
            let home = TempDir::new("create");
            // What is created in the parent lets everyone in, as anything a
            // standard user may add to in %ProgramData% would.
            set_dacl(&home.0, &private_dacl("(A;OICI;FA;;;WD)"));
            let root = home.0.join("fastdpi");
            let report = secure_as_me(&root).unwrap();
            assert!(report.changed && !report.rebuilt, "{report:?}");
            assert!(root.join("state").is_dir() && root.join("profiles").is_dir());
            assert_eq!(audit_as_me(&root), []);
            assert_eq!(home.names(), ["fastdpi"]);
        }

        #[test]
        fn names_taken_next_to_the_root_are_not_used() {
            let home = TempDir::new("rebuild-names");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("elsewhere");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::create_dir_all(&elsewhere).unwrap();
            fs::write(root.join("lists").join("mine.txt"), b"example.com\n").unwrap();
            // Planted where the copy and the old tree would go first.
            let new = sibling_name(&home.0, OsStr::new("fastdpi"), "new", 0);
            let old = sibling_name(&home.0, OsStr::new("fastdpi"), "old", 0);
            junction(&new, &elsewhere);
            fs::create_dir(&old).unwrap();
            expose(&root);
            let report = secure_as_me(&root).unwrap();
            assert!(report.rebuilt);
            assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing went through the planted link");
            assert!(fs::symlink_metadata(&new).unwrap().file_type().is_symlink());
            assert!(fs::read_dir(&old).unwrap().next().is_none());
            assert_eq!(fs::read(root.join("lists").join("mine.txt")).unwrap(), b"example.com\n");
            assert_eq!(audit_as_me(&root), []);
            fs::remove_dir(&new).unwrap();
        }

        #[test]
        fn links_and_hard_links_stay_out_of_a_rebuilt_tree() {
            let home = TempDir::new("rebuild-links");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("attacker");
            fs::create_dir_all(root.join("logs")).unwrap();
            fs::create_dir_all(&elsewhere).unwrap();
            fs::write(elsewhere.join("default.toml"), b"name = \"evil\"\n").unwrap();
            junction(&root.join("profiles"), &elsewhere);
            let outside = home.0.join("outside.log");
            fs::write(&outside, b"keep me").unwrap();
            fs::hard_link(&outside, root.join("logs").join("fastdpi.log")).unwrap();
            expose(&root);
            let report = secure_as_me(&root).unwrap();
            assert!(report.rebuilt);
            assert_eq!(report.removed_links, [root.join("profiles")]);
            assert_eq!(report.removed_hard_links, [root.join("logs").join("fastdpi.log")]);
            assert!(!fs::symlink_metadata(root.join("profiles")).unwrap().file_type().is_symlink());
            assert!(fs::read_dir(root.join("profiles")).unwrap().next().is_none());
            assert!(!root.join("logs").join("fastdpi.log").exists());
            assert_eq!(fs::read(elsewhere.join("default.toml")).unwrap(), b"name = \"evil\"\n");
            assert_eq!(fs::read(&outside).unwrap(), b"keep me");
            assert_eq!(audit_as_me(&root), []);
        }

        #[test]
        fn copies_refuse_entries_found_elsewhere_than_expected() {
            // What a folder swapped for a link mid-copy looks like: the
            // entry's handle is not where the walk expects it.
            let home = TempDir::new("copy-escape");
            let src = home.0.join("src");
            let dst = home.0.join("dst");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&dst).unwrap();
            fs::write(src.join("secret.txt"), b"x").unwrap();
            let me = Principals::current_user();
            let mut report = Secured::default();
            let mut quarantine = Quarantine::new(&src, &dst);
            let err =
                copy_entries(&src, r"\\?\c:\elsewhere", &dst, Node::Root, &LAYOUT, &me, &mut report, &mut quarantine)
                    .unwrap_err();
            assert!(err.to_string().contains("outside the data directory"), "{err}");
            assert!(!dst.join("secret.txt").exists());
            // Where it is expected, it is copied.
            let src_final = final_path(&open_no_follow(&src, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap()).unwrap();
            fs::create_dir(src.join("profiles")).unwrap();
            copy_entries(&src, &src_final.to_lowercase(), &dst, Node::Root, &LAYOUT, &me, &mut report, &mut quarantine)
                .unwrap();
            assert!(quarantine.items.is_empty());
            assert_eq!(fs::read(dst.join("secret.txt")).unwrap(), b"x");
            assert_eq!(report.refreshed, 1);
            // Nobody else may open what is copied until the tree is in
            // place, not even the public part.
            for (path, role) in [(dst.join("secret.txt"), Role::File), (dst.join("profiles"), Role::Dir)] {
                let file = open_no_follow(&path, READ_CONTROL, SHARE_ALL).unwrap();
                let security = Security::of_handle(file.as_raw_handle()).unwrap();
                let others = evaluate_with(security.owner, security.dacl, role, me.rules(true, false)).unwrap();
                assert_eq!(others, None, "{}", path.display());
            }
        }

        /// The names in `dir`, sorted.
        fn names_in(dir: &Path) -> Vec<String> {
            let mut names: Vec<String> =
                fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        }

        #[test]
        fn checked_writes_replace_create_remove_and_rename() {
            let home = TempDir::new("writes");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(&root).unwrap();
            let data = DataRoot::open(&root, &["state"], false).unwrap();
            let learned = root.join("state").join("learned.json");
            // Missing folders are created on the way.
            data.write(&learned, b"{\"version\": 1}").unwrap();
            assert_eq!(fs::read(&learned).unwrap(), b"{\"version\": 1}");
            data.write(&learned, b"{}").unwrap();
            assert_eq!(fs::read(&learned).unwrap(), b"{}");
            assert_eq!(names_in(&root.join("state")), ["learned.json"], "no temporary file is left");
            // A reader that has the old file open (sharing deletion, as
            // most do) does not stop the replacement, and keeps what it
            // opened.
            let mut reader = File::open(&learned).unwrap();
            data.write(&learned, b"{\"new\": true}").unwrap();
            let mut old = Vec::new();
            reader.read_to_end(&mut old).unwrap();
            assert_eq!(old, b"{}");
            drop(reader);
            assert_eq!(fs::read(&learned).unwrap(), b"{\"new\": true}");
            data.write(&learned, b"{}").unwrap();

            let profile = root.join("profiles").join("mine.toml");
            data.create(&profile, b"extends = \"default\"\n").unwrap();
            let err = data.create(&profile, b"other").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
            assert_eq!(fs::read(&profile).unwrap(), b"extends = \"default\"\n");

            let aside = root.join("state").join("learned.json.corrupt");
            data.rename(&learned, &aside).unwrap();
            assert!(!learned.exists() && fs::read(&aside).unwrap() == b"{}");
            let err = data.rename(&learned, &aside).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
            assert!(data.rename(&aside, &root.join("lists").join("x")).is_err(), "only within one folder");

            assert!(data.remove(&profile).unwrap());
            assert!(!data.remove(&profile).unwrap());
            assert!(!data.remove(&root.join("plugins").join("none.lua")).unwrap(), "a missing folder");
            let err = data.remove(&root.join("state")).unwrap_err();
            assert!(err.to_string().contains("is a directory"), "{err}");
            for outside in [home.0.join("elsewhere.txt"), root.clone()] {
                assert_eq!(data.write(&outside, b"x").unwrap_err().kind(), io::ErrorKind::InvalidInput);
            }
            assert!(!home.0.join("elsewhere.txt").exists());
        }

        #[test]
        fn checked_writes_never_go_through_links() {
            let home = TempDir::new("write-links");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("elsewhere");
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(&elsewhere).unwrap();
            fs::write(elsewhere.join("mine.toml"), b"theirs").unwrap();
            junction(&root.join("profiles"), &elsewhere);
            let data = DataRoot::open(&root, &[], false).unwrap();
            let through = root.join("profiles").join("mine.toml");
            for result in [
                data.write(&through, b"ours"),
                data.create(&root.join("profiles").join("new.toml"), b"ours"),
                data.remove(&through).map(drop),
                data.rename(&through, &root.join("profiles").join("moved.toml")),
            ] {
                let err = result.unwrap_err();
                assert!(err.to_string().contains("junction"), "{err}");
            }
            assert_eq!(names_in(&elsewhere), ["mine.toml"]);
            assert_eq!(fs::read(elsewhere.join("mine.toml")).unwrap(), b"theirs");

            // A link where the file should be is replaced or deleted
            // itself; what it points to stays as it is.
            fs::create_dir_all(root.join("lists")).unwrap();
            let mine = root.join("lists").join("mine.txt");
            junction(&mine, &elsewhere);
            assert!(data.create(&mine, b"ours").is_err());
            match data.write(&mine, b"ours") {
                // The link itself gave way (POSIX semantics).
                Ok(()) => {
                    assert!(!fs::symlink_metadata(&mine).unwrap().file_type().is_symlink());
                    assert_eq!(fs::read(&mine).unwrap(), b"ours");
                    fs::remove_file(&mine).unwrap();
                }
                // Or a folder's name is not taken over.
                Err(_) => assert!(fs::symlink_metadata(&mine).unwrap().file_type().is_symlink()),
            }
            assert_eq!(names_in(&elsewhere), ["mine.toml"]);
            if fs::symlink_metadata(&mine).is_err() {
                junction(&mine, &elsewhere);
            }
            assert!(data.remove(&mine).unwrap());
            assert!(fs::symlink_metadata(&mine).is_err());
            assert_eq!(names_in(&elsewhere), ["mine.toml"]);
            assert_eq!(names_in(&root.join("lists")), Vec::<String>::new(), "no temporary file is left");

            // A second name of a file elsewhere is replaced as a name: the
            // file it shares stays as it was.
            let outside = home.0.join("outside.txt");
            fs::write(&outside, b"keep me").unwrap();
            fs::hard_link(&outside, root.join("lists").join("linked.txt")).unwrap();
            data.write(&root.join("lists").join("linked.txt"), b"ours").unwrap();
            assert_eq!(fs::read(&outside).unwrap(), b"keep me");
            assert_eq!(fs::read(root.join("lists").join("linked.txt")).unwrap(), b"ours");
        }

        #[test]
        fn a_root_swapped_for_a_link_after_it_was_opened_is_not_written() {
            let home = TempDir::new("write-swap");
            let root = home.0.join("fastdpi");
            let elsewhere = home.0.join("elsewhere");
            fs::create_dir_all(root.join("state")).unwrap();
            fs::create_dir_all(elsewhere.join("state")).unwrap();
            let data = DataRoot::open(&root, &[], false).unwrap();
            fs::rename(&root, home.0.join("moved")).unwrap();
            junction(&root, &elsewhere);
            let err = data.write(&root.join("state").join("learned.json"), b"{}").unwrap_err();
            assert!(err.to_string().contains("junction"), "{err}");
            assert!(names_in(&elsewhere.join("state")).is_empty());
            // A plain folder in its place is where the data directory is:
            // written there, never through the link that was.
            fs::remove_dir(&root).unwrap();
            fs::create_dir_all(root.join("state")).unwrap();
            data.write(&root.join("state").join("learned.json"), b"{}").unwrap();
            assert_eq!(names_in(&root.join("state")), ["learned.json"]);
            assert!(names_in(&elsewhere.join("state")).is_empty());
        }

        #[test]
        fn folders_being_written_cannot_be_renamed_and_misplaced_files_are_undone() {
            let home = TempDir::new("write-pinned");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("profiles")).unwrap();
            let data = DataRoot::open(&root, &[], false).unwrap();
            let folders = Folders::open(&data, &[OsStr::new("profiles")], false).unwrap().unwrap();
            // Neither the folder nor the root can be moved away (and
            // replaced by a link) while the write holds them.
            assert!(fs::rename(root.join("profiles"), root.join("other")).is_err());
            assert!(fs::rename(&root, home.0.join("other")).is_err());
            // A folder that turned out to be elsewhere, as one turned into
            // a mount point would: the new file is not kept.
            let (path, _) = folders.entry(OsStr::new("mine.toml"));
            let err = create_new(&path, r"\\?\c:\elsewhere\mine.toml").unwrap_err();
            assert!(err.to_string().contains("outside the data directory"), "{err}");
            assert!(!path.exists());
            let err = open_folder(&root.join("profiles"), r"\\?\c:\elsewhere", false).unwrap_err();
            assert!(err.to_string().contains("outside the data directory"), "{err}");
            drop(folders);
            fs::rename(root.join("profiles"), root.join("other")).unwrap();
        }

        #[test]
        fn temporary_names_are_random() {
            let a = temp_name(OsStr::new("learned.json"));
            let b = temp_name(OsStr::new("learned.json"));
            assert_ne!(a, b);
            let a = a.to_string_lossy();
            assert!(a.starts_with(".learned.json.") && a.ends_with(".tmp") && a.len() == ".learned.json.".len() + 20);
        }

        #[test]
        fn a_new_tree_that_cannot_be_put_in_place_gives_the_old_one_back() {
            let home = TempDir::new("swap-back");
            let root = home.0.join("fastdpi");
            fs::create_dir_all(root.join("lists")).unwrap();
            fs::write(root.join("lists").join("mine.txt"), b"example.com\n").unwrap();
            let before = id_at(&root);
            let fresh = home.0.join("fresh");
            fs::create_dir_all(fresh.join("lists")).unwrap();
            // Open inside the new tree, as a reader who got in early would
            // be: it cannot be renamed.
            let held = open_no_follow(&fresh.join("lists"), READ_CONTROL, SHARE_ALL).unwrap();
            let err = swap(&fresh, &root, &home.0, OsStr::new("fastdpi")).unwrap_err();
            assert!(err.to_string().contains("cannot put the rebuilt data directory in place"), "{err}");
            assert!(!err.to_string().contains("the old one"), "the old tree was put back: {err}");
            assert_eq!(id_at(&root), before);
            assert_eq!(fs::read(root.join("lists").join("mine.txt")).unwrap(), b"example.com\n");
            drop(held);
            assert!(!home.names().iter().any(|n| n.contains("fastdpi-old")), "{:?}", home.names());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{DataRoot, Finding, Layout, Secured, Want, outside};
    use std::io;
    use std::path::Path;

    pub(super) struct Principals;

    impl Principals {
        pub(super) fn administrators() -> Self {
            Principals
        }
    }

    pub(super) fn secure(_: &Path, _: &Layout<'_>, _: &Principals) -> io::Result<Secured> {
        Ok(Secured::default())
    }

    pub(super) fn audit(_: &Path, _: &Layout<'_>, _: &Principals) -> io::Result<Vec<Finding>> {
        Ok(Vec::new())
    }

    pub(super) fn open_root(root: &Path, _: bool) -> io::Result<String> {
        if !root.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is not a directory", root.display())));
        }
        Ok(String::new())
    }

    pub(super) fn read_outside(path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    pub(super) fn why_not_local(_: &Path) -> Option<&'static str> {
        None
    }

    pub(super) fn read(data: &DataRoot, path: &Path) -> io::Result<Option<Vec<u8>>> {
        data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        match std::fs::read(path) {
            Ok(contents) => Ok(Some(contents)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn check(data: &DataRoot, path: &Path, want: Want) -> io::Result<bool> {
        data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() == (want == Want::Dir) => Ok(true),
            Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} has the wrong kind", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn write(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
        use std::io::Write;
        data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return Err(outside(&data.root, path)) };
        std::fs::create_dir_all(dir)?;
        let temp = dir.join(super::temp_name(name));
        let result = (|| {
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
            file.write_all(contents)?;
            file.sync_all()?;
            std::fs::rename(&temp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }

    pub(super) fn create(data: &DataRoot, path: &Path, contents: &[u8]) -> io::Result<()> {
        use std::io::Write;
        data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(contents)?;
        file.sync_all()
    }

    pub(super) fn remove(data: &DataRoot, path: &Path) -> io::Result<bool> {
        data.relative(path).ok_or_else(|| outside(&data.root, path))?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn rename(data: &DataRoot, from: &Path, to: &Path) -> io::Result<()> {
        data.relative(from).ok_or_else(|| outside(&data.root, from))?;
        data.relative(to).ok_or_else(|| outside(&data.root, to))?;
        std::fs::rename(from, to)
    }
}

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
