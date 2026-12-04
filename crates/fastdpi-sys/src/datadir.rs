//! fastdpi's data directory as elevated code may trust it.
//!
//! The engine runs as SYSTEM or as an elevated administrator and loads
//! profiles, plugins, host lists, learned state and driver files from the
//! data directory (`%ProgramData%\fastdpi`), and writes logs and state into
//! it. `%ProgramData%` lets every user create folders, so before the first
//! elevated run the directory, or anything in it, may have been made by a
//! standard user. Two things keep that user out afterwards:
//!
//! * [`secure`] locks the tree down. It walks it without following any
//!   link and, for every entry: removes junctions, symbolic links and mount
//!   points (only the link: what it points to is never touched), removes
//!   extra names of hard-linked files, refuses any other reparse point (a
//!   cloud placeholder, say, whose contents a program supplies), and
//!   writes the owner (Administrators) and an explicit DACL: SYSTEM and
//!   Administrators full control, Users read for the public part, nobody
//!   else at all for the private subdirectories (`state` and `logs`, which
//!   name the hosts users connect to). Every file is then rewritten as a
//!   new file, so handles opened while the user still had access (and
//!   which a DACL change does not revoke) no longer reach anything in use.
//!   The tree is audited again afterwards. A directory that is already
//!   secure is left alone.
//!
//! * [`DataRoot`] checks each file before it is used: inside the root by
//!   its path, no link or other reparse point on the way, a single name,
//!   opened while denying writers, actually located where its path says
//!   (the final path of the handle), and, for a protected root, owned by
//!   and changeable by administrators only (readable too, when private).
//!   [`DataRoot::read`] returns the contents of the very handle that was
//!   checked.
//!
//! Off Windows there is no elevated engine: [`secure`] and [`audit`] do
//! nothing and [`DataRoot`] reads plain files.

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
    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_private(&self, name: &OsStr) -> bool {
        self.private.iter().any(|p| name.eq_ignore_ascii_case(p))
    }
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
    /// Files rewritten so that older handles no longer reach them.
    pub refreshed: usize,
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

/// Locks `root` (which must exist and be a real directory, reached without
/// links) down for elevated use, as described in the module docs, creating
/// the missing `layout.dirs`. Requires elevation; returns quickly, changing
/// nothing, when [`audit`] finds nothing.
///
/// Fails rather than leave a directory that may not be trusted: when the
/// root or a folder above it is a link, when an entry is a reparse point
/// other than a link, when a file is held open by another program, or when
/// the audit afterwards still finds a problem. No-op off Windows.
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

#[cfg(windows)]
mod imp {
    use super::{DataRoot, Finding, Layout, Secured, Want, outside};
    use crate::fsacl::{Exposure, Role, Rules, Security, evaluate_with, link_above, writable_by_non_admins};
    use crate::win::{SecurityDescriptor, enable_privileges};
    use std::ffi::OsStr;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_BACKUP_NAME,
        SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME, SetKernelObjectSecurity, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
        VOLUME_NAME_DOS, WRITE_DAC, WRITE_OWNER,
    };

    /// Open the object a path names, never what it may point to; directories
    /// too.
    const NO_FOLLOW: u32 = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    /// Rounds of lockdown before giving up on a tree someone keeps changing.
    const ATTEMPTS: usize = 3;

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
        let mut findings = audit(&root, layout, who)?;
        if findings.is_empty() {
            return Ok(Secured::default());
        }
        for finding in &findings {
            tracing::debug!("data directory: {finding}");
        }
        // Owner changes, and access to whatever another account locked us
        // out of; skipped silently when the token lacks them (tests).
        let _privileges = enable_privileges(&[SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME])?;
        let mut report = Secured { changed: true, ..Secured::default() };
        for _ in 0..ATTEMPTS {
            lock(&root, layout, who, &mut report)?;
            refresh(&root, Node::Root, layout, who, &mut report)?;
            findings = audit(&root, layout, who)?;
            if findings.is_empty() {
                return Ok(report);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot secure {}: {} (and {} more)", root.display(), findings[0], findings.len() - 1),
        ))
    }

    /// One top-down pass: every directory is locked before its entries are
    /// listed, so nothing new can appear in it while it is walked.
    fn lock(root: &Path, layout: &Layout<'_>, who: &Principals, report: &mut Secured) -> io::Result<()> {
        let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let file = open_no_follow(root, access, SHARE_ALL).map_err(|e| with_path(root, "cannot open", e))?;
        let info = handle_info(&file)?;
        if is_reparse(&info) {
            return Err(if is_link(&file)? { link_error(root) } else { reparse_error(root) });
        }
        if !is_dir(&info) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a directory", root.display())));
        }
        set_security(&file, Node::Root, who).map_err(|e| with_path(root, "cannot set the permissions of", e))?;
        drop(file);
        for dir in layout.dirs {
            let path = root.join(dir);
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(with_path(&path, "cannot create", e)),
            }
        }
        lock_entries(root, Node::Root, layout, who, report)
    }

    fn lock_entries(
        dir: &Path,
        node: Node,
        layout: &Layout<'_>,
        who: &Principals,
        report: &mut Secured,
    ) -> io::Result<()> {
        for (path, name) in entries(dir)? {
            let access = READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
            let file = match open_no_follow(&path, access, SHARE_ALL) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(with_path(&path, "cannot open", e)),
            };
            let info = handle_info(&file)?;
            if is_reparse(&info) {
                if !is_link(&file)? {
                    return Err(reparse_error(&path));
                }
                // The link goes; what it points to is never touched.
                delete(&file).map_err(|e| with_path(&path, "cannot remove the link", e))?;
                tracing::warn!("removed the link {} from the data directory", path.display());
                report.removed_links.push(path);
                continue;
            }
            let is_dir = is_dir(&info);
            if !is_dir && info.nNumberOfLinks > 1 {
                // Its permissions are shared with the other names, which
                // may be anywhere: leave the file alone, drop this name.
                delete(&file).map_err(|e| with_path(&path, "cannot remove the hard link", e))?;
                tracing::warn!("removed the hard link {} from the data directory", path.display());
                report.removed_hard_links.push(path);
                continue;
            }
            let child = node.child(&name, is_dir, layout);
            set_security(&file, child, who).map_err(|e| with_path(&path, "cannot set the permissions of", e))?;
            drop(file);
            if is_dir {
                lock_entries(&path, child, layout, who, report)?;
            }
        }
        Ok(())
    }

    /// Rewrites every file as a new one (see the module docs).
    fn refresh(dir: &Path, node: Node, layout: &Layout<'_>, who: &Principals, report: &mut Secured) -> io::Result<()> {
        for (path, name) in entries(dir)? {
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(with_path(&path, "cannot inspect", e)),
            };
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                continue; // Appeared since the lock; the audit reports it.
            }
            let child = node.child(&name, meta.is_dir(), layout);
            if meta.is_dir() {
                refresh(&path, child, layout, who, report)?;
            } else if meta.is_file() {
                refresh_file(&path, child, who)?;
                report.refreshed += 1;
            }
        }
        Ok(())
    }

    fn refresh_file(path: &Path, node: Node, who: &Principals) -> io::Result<()> {
        let data = {
            // Denying writers: if anyone still has it open for writing,
            // this fails instead of copying what they may change.
            let mut file = open_no_follow(path, GENERIC_READ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
                .map_err(|e| with_path(path, "cannot read", e))?;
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

    /// Compares a driver service's image path (`\??\C:\...`, maybe quoted)
    /// with a file path, ignoring case and the NT path prefixes.
    fn same_image(image: &str, path: &Path) -> bool {
        fn normalize(p: &str) -> String {
            let p = p.trim().trim_matches('"').replace('/', "\\");
            let p = p.strip_prefix(r"\??\").or_else(|| p.strip_prefix(r"\\?\")).unwrap_or(&p);
            p.to_lowercase()
        }
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        normalize(image) == normalize(&path.to_string_lossy())
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub(super) fn audit(root: &Path, layout: &Layout<'_>, who: &Principals) -> io::Result<Vec<Finding>> {
        let root = std::path::absolute(root)?;
        let mut findings = Vec::new();
        if inspect(&root, Node::Root, who, &mut findings) {
            for dir in layout.dirs {
                let path = root.join(dir);
                if fs::symlink_metadata(&path).is_err() {
                    findings.push(Finding { path, problem: "is missing".into() });
                }
            }
            audit_entries(&root, Node::Root, layout, who, &mut findings);
        }
        Ok(findings)
    }

    fn audit_entries(dir: &Path, node: Node, layout: &Layout<'_>, who: &Principals, findings: &mut Vec<Finding>) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                findings.push(Finding { path: dir.to_path_buf(), problem: format!("cannot be listed ({e})") });
                return;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                findings.push(Finding { path: dir.to_path_buf(), problem: "cannot be listed".into() });
                return;
            };
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            let child = node.child(&entry.file_name(), is_dir, layout);
            if inspect(&path, child, who, findings) && is_dir {
                audit_entries(&path, child, layout, who, findings);
            }
        }
    }

    /// Records what is wrong with `path` itself; true when it is a plain
    /// directory or file (worth descending into, for a directory).
    fn inspect(path: &Path, node: Node, who: &Principals, findings: &mut Vec<Finding>) -> bool {
        let mut found = |problem: String| findings.push(Finding { path: path.to_path_buf(), problem });
        let file = match open_no_follow(path, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) {
            Ok(file) => file,
            Err(e) => {
                found(format!("cannot be checked ({e})"));
                return false;
            }
        };
        let info = match handle_info(&file) {
            Ok(info) => info,
            Err(e) => {
                found(format!("cannot be checked ({e})"));
                return false;
            }
        };
        if is_reparse(&info) {
            found(if is_link(&file).unwrap_or(false) {
                "is a junction or symbolic link".into()
            } else {
                "is a reparse point of another kind".into()
            });
            return false;
        }
        let is_dir = is_dir(&info);
        if node == Node::Root && !is_dir {
            found("is not a directory".into());
            return false;
        }
        if !is_dir && info.nNumberOfLinks > 1 {
            found(format!("has {} names (hard links)", info.nNumberOfLinks));
        }
        let verdict = Security::of_handle(file.as_raw_handle()).and_then(|security| {
            evaluate_with(security.owner, security.dacl, node.role(), who.rules(node.private(), is_dir))
        });
        match verdict {
            Ok(None) => {}
            Ok(Some((sid, account, what))) => found(format!("is unsafe: {} {what} it", account.unwrap_or(sid))),
            Err(e) => found(format!("cannot be checked ({e})")),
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::datadir::DataRoot;
        use std::process::Command;

        const LAYOUT: Layout<'static> =
            Layout { dirs: &["profiles", "plugins", "lists", "state", "logs", "driver"], private: &["state", "logs"] };

        /// A fresh directory under the temp folder, removed on drop.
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
                TempDir(dir)
            }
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
            let err = refresh_file(&sys, Node::File { private: false }, &Principals::current_user()).unwrap_err();
            // Windows reports it as access denied (or a sharing violation).
            assert!(err.to_string().contains("WinDivert64.sys"), "{err}");
            assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1, "no temporary copy is left behind");
            drop(held);
            refresh_file(&sys, Node::File { private: false }, &Principals::current_user()).unwrap();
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
