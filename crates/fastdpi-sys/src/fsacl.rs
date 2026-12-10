//! Access control for the folders elevated code uses, and the check that
//! decides whether a file is safe to run or load from an elevated process.
//!
//! [`secure_dir`] gives a folder that only administrators can create
//! entries in (`%ProgramFiles%\fastdpi`) a protected DACL: SYSTEM and
//! Administrators full control, Users read & execute, inherited by children
//! (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`), with
//! ownership moved to Administrators and explicit ACEs below reset. The data
//! directory, which any user may have created first, needs more than that
//! (links, hard links, handles opened in the meantime): see
//! [`crate::datadir`].
//!
//! [`writable_by_non_admins`] is the matching check for code that an
//! elevated process is about to load or register: it reads the owner and
//! DACL of the file, of its directory and of every directory above, and
//! reports the first account other than SYSTEM, Administrators and
//! TrustedInstaller that could change the file or put another in its place.

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

/// Applies the protected DACL to `dir` (must exist) and resets everything
/// below. Only for folders nobody else can have created entries in (the
/// reset does not descend into links, which stay in place): the data
/// directory goes through [`crate::datadir::secure`]. Requires elevation;
/// no-op returning Ok on non-Windows.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    imp::secure_dir(dir)
}

/// True when the current user can create files in `dir` (probe by creating
/// a new file with a random name, deleted when it is closed).
///
/// `doctor` runs this elevated, possibly on a folder others can change: the
/// probe never follows a link (a name that is taken fails `CREATE_NEW`,
/// and the name itself is not followed), never truncates anything, and is
/// deleted through its own handle, not by path. On Windows `dir` is first
/// opened from the volume root down without following anything and held
/// without sharing deletion ([`crate::datadir::walk::hold_dir`]): neither it
/// nor a folder above can be swapped for a link before the probe is made
/// in it by its path; a `dir` that is a link, or is reached through one,
/// is not written to (false).
pub fn can_write(dir: &Path) -> bool {
    #[cfg(windows)]
    let Ok(_held) = crate::datadir::walk::hold_dir(dir) else { return false };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        const DELETE: u32 = 0x0001_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        options
            .access_mode(GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE);
    }
    for _ in 0..4 {
        let probe = dir.join(crate::datadir::temp_name(std::ffi::OsStr::new("fastdpi-write-probe")));
        match options.open(&probe) {
            Ok(_) => {
                #[cfg(not(windows))]
                let _ = std::fs::remove_file(&probe);
                return true;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

/// A way for an account other than SYSTEM, Administrators or TrustedInstaller
/// to change a file or directory, or to replace it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    /// The file or directory whose owner or DACL allows it.
    pub path: PathBuf,
    /// The account's SID (`S-1-5-32-545`).
    pub sid: String,
    /// The account's name (`BUILTIN\Users`), when it resolves.
    pub account: Option<String>,
    /// What the account can do: "can create files or folders in", "owns", …
    pub what: &'static str,
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = self.account.as_deref().unwrap_or(&self.sid);
        write!(f, "{who} {} {}", self.what, self.path.display())
    }
}

/// Checks whether an account other than SYSTEM, Administrators and
/// TrustedInstaller could change `path` (a file or a directory, which must
/// exist) or swap it for another, and returns the first such exposure.
///
/// The decision comes from owners and DACLs, never from the path name:
///
/// * a file must not grant writing, deletion or permission changes;
/// * its directory (or `path` itself, for a directory) must not grant
///   creating files or folders, deleting entries, deletion or permission
///   changes, so nothing can be planted next to it;
/// * every directory above must not grant deleting entries, deletion or
///   permission changes, which would let it be renamed away and recreated;
/// * every owner must be a trusted account (owners can always rewrite the
///   DACL).
///
/// Nothing is followed to find out: every folder from the volume root down,
/// and `path` itself, is opened by its name inside the folder opened before
/// it and judged by its handle ([`crate::datadir::real_path`] says how), so
/// a junction, symbolic link or mount point on the way or at `path` is an
/// error (`PermissionDenied`, [`crate::datadir::refused_link`] names it),
/// as is a path that is not on a local drive, which is not opened at all:
/// elevated code calls this on paths others may control, and a link (one
/// through `\RPC Control`, say) could lead it to another computer, which
/// would get its credentials. `NotFound` when `path` does not exist. Deny
/// entries are ignored (conservative: an allowed right counts even where
/// a deny entry might revoke it); inherit-only entries are skipped because
/// they do not apply to the object itself. Only security descriptors are
/// read, which needs no elevation for the usual locations. `Unsupported`
/// off Windows.
pub fn writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
    imp::writable_by_non_admins(path)
}

/// [`writable_by_non_admins`] for the folders above `path` only, which need
/// not exist (the nearest one that does and every folder above it are
/// checked): the first account other than SYSTEM, Administrators and
/// TrustedInstaller that could delete, rename or re-permission one of them,
/// and so put a folder of its choice where `path` is. Nothing is said about
/// `path` itself, which is not opened. Like [`writable_by_non_admins`] it
/// follows nothing: a link among those folders is an error, and so is a
/// path that is not on a local drive. `Unsupported` off Windows.
pub fn ancestors_writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
    imp::ancestors_writable_by_non_admins(path)
}

/// True when `path` itself, not what it may lead to, is a reparse point:
/// a junction, symbolic link or mount point, or another kind such as a cloud
/// placeholder whose contents a program supplies on access. Off Windows: a
/// symbolic link. `NotFound` when nothing is there.
///
/// On Windows `path` is reached from the volume root down without
/// following anything ([`crate::datadir::real_path`] says how): a link
/// above it is not passed (`PermissionDenied`, naming it), and a path that
/// is not on a local drive is not opened at all.
pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    {
        imp::is_reparse_point(path)
    }
    #[cfg(not(windows))]
    Ok(std::fs::symlink_metadata(path)?.file_type().is_symlink())
}

/// The first directory above `path` (absolute), from the volume root down,
/// that is a junction, symbolic link or mount point, if any: whoever
/// controls it decides where `path` really is. Each folder is looked at
/// only once every folder above it has shown to be none, so no link is
/// followed to look at what lies below it (one may lead to another
/// computer, which would get the credentials of whoever looks). On
/// Windows each folder is opened by its name inside the one opened before
/// it, never through a path, so one swapped for a link meanwhile is not
/// followed either; a path that is not on a local drive is refused
/// (`PermissionDenied`) without being opened.
pub fn link_above(path: &Path) -> io::Result<Option<PathBuf>> {
    #[cfg(windows)]
    {
        imp::link_above(path)
    }
    #[cfg(not(windows))]
    link_above_by_path(path)
}

#[cfg(not(windows))]
fn link_above_by_path(path: &Path) -> io::Result<Option<PathBuf>> {
    let above: Vec<&Path> = path.ancestors().skip(1).filter(|a| a.parent().is_some()).collect();
    // From the volume root (or `/`, neither looked at) down.
    for ancestor in above.into_iter().rev() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(Some(ancestor.to_path_buf())),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// `path` with links resolved ([`std::fs::canonicalize`]), without the
/// `\\?\` prefix when the plain form means the same thing (a drive path
/// shorter than `MAX_PATH`, without device names or trailing dots and
/// spaces): some APIs, and programs that are handed the path, do not accept
/// the prefixed form.
pub fn canonical(path: &Path) -> io::Result<PathBuf> {
    Ok(simplify(&std::fs::canonicalize(path)?))
}

/// Drops a `\\?\X:` prefix when the rest of the path needs no verbatim
/// handling.
pub(crate) fn simplify(path: &Path) -> PathBuf {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else { return path.to_path_buf() };
    let Prefix::VerbatimDisk(letter) = prefix.kind() else { return path.to_path_buf() };
    let mut plain = PathBuf::from(format!("{}:\\", char::from(letter)));
    for component in components {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                let text = name.to_string_lossy();
                if text.ends_with('.') || text.ends_with(' ') || is_device_name(&text) {
                    return path.to_path_buf();
                }
                plain.push(name);
            }
            // canonicalize never produces these; keep the verbatim form.
            _ => return path.to_path_buf(),
        }
    }
    // MAX_PATH (260) counts the terminating NUL.
    if plain.as_os_str().len() >= 260 { path.to_path_buf() } else { plain }
}

/// DOS device names, which a plain path would open as the device.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end().to_ascii_uppercase();
    let numbered =
        |prefix: &str| stem.len() == 4 && stem.starts_with(prefix) && matches!(stem.as_bytes()[3], b'1'..=b'9');
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered("COM") || numbered("LPT")
}

#[cfg(windows)]
const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

#[cfg(windows)]
pub(crate) use imp::{Role, Rules, Security, evaluate_with, untrusted_owner};

#[cfg(windows)]
mod imp {
    use super::{Exposure, SDDL};
    use crate::win::{SecurityDescriptor, account_name, os_error, sid_string, wide};
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, ProgressInvokeNever, SE_FILE_OBJECT, TREE_SEC_INFO_RESET, TreeSetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce,
        INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_READ_DATA,
        FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
    };

    pub(super) fn secure_dir(dir: &Path) -> io::Result<()> {
        if !dir.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is not a directory", dir.display())));
        }
        let descriptor = SecurityDescriptor::from_sddl(SDDL)?;
        let owner = descriptor.owner()?;
        let dacl = descriptor.dacl()?;
        let path = wide(dir);
        // SAFETY: `path` is NUL-terminated; `owner` and `dacl` point into
        // `descriptor`, which outlives the call. No progress callback.
        let status = unsafe {
            TreeSetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null(),
                TREE_SEC_INFO_RESET,
                None,
                ProgressInvokeNever,
                ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(os_error(status));
        }
        Ok(())
    }

    // Accounts that may change what elevated code runs: they are
    // administrators already.
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    // Placeholders that grant nothing on the object itself: CREATOR OWNER
    // and CREATOR GROUP only matter for inheritance, OWNER RIGHTS applies to
    // the owner, which is checked separately.
    const CREATOR_OWNER: &str = "S-1-3-0";
    const CREATOR_GROUP: &str = "S-1-3-1";
    const OWNER_RIGHTS: &str = "S-1-3-4";

    // ACE types (winnt.h) that grant access.
    const ACCESS_ALLOWED: u8 = 0;
    const ACCESS_ALLOWED_COMPOUND: u8 = 4;
    const ACCESS_ALLOWED_OBJECT: u8 = 5;
    const ACCESS_ALLOWED_CALLBACK: u8 = 9;
    const ACCESS_ALLOWED_CALLBACK_OBJECT: u8 = 11;

    /// What the object is to the path being checked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Role {
        /// The file itself.
        File,
        /// The directory the file is in (or the directory being checked).
        Dir,
        /// A directory further up.
        Ancestor,
        /// The volume root: it cannot be deleted or renamed.
        Root,
        /// A file judged only by who could have changed what it holds: its
        /// data, or its permissions (which lets the holder grant itself
        /// the data). Deleting or reading it does not count.
        Contents,
    }

    /// Rights that let their holder read a file (or list a directory).
    const READ: u32 = FILE_READ_DATA | GENERIC_READ;

    impl Role {
        /// Rights that would let their holder change or replace the path,
        /// or, for a `private` one, read it.
        fn dangerous(self, private: bool) -> u32 {
            const PERMISSIONS: u32 = WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
            let change = match self {
                Role::File => PERMISSIONS | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | DELETE,
                Role::Dir => {
                    PERMISSIONS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE | FILE_DELETE_CHILD | DELETE
                }
                Role::Ancestor => PERMISSIONS | FILE_DELETE_CHILD | DELETE,
                Role::Root => PERMISSIONS | FILE_DELETE_CHILD,
                Role::Contents => return PERMISSIONS | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE,
            };
            if private && matches!(self, Role::File | Role::Dir) { change | READ } else { change }
        }
    }

    /// How [`evaluate_with`] judges a descriptor beyond its [`Role`].
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct Rules<'a> {
        /// Reading is an exposure too (learned state and logs name the hosts
        /// users connect to).
        pub(crate) private: bool,
        /// Also judge the inheritable entries of a directory by what they
        /// would grant on files and folders created in it later.
        pub(crate) inheritable: bool,
        /// One more account trusted like the administrators (tests running
        /// without elevation).
        pub(crate) also_trusted: Option<&'a str>,
    }

    fn describe(mask: u32, role: Role) -> &'static str {
        if mask & (WRITE_DAC | WRITE_OWNER | GENERIC_ALL) != 0 {
            "can change the permissions of"
        } else if matches!(role, Role::File | Role::Contents)
            && mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0
        {
            "can modify"
        } else if role == Role::Dir && mask & (FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE) != 0 {
            "can create files or folders in"
        } else if !matches!(role, Role::File | Role::Contents) && mask & FILE_DELETE_CHILD != 0 {
            "can delete or rename what is in"
        } else if mask & (DELETE | FILE_DELETE_CHILD) != 0 {
            "can delete or rename"
        } else if mask & READ != 0 {
            "can read"
        } else {
            "can create or change files in"
        }
    }

    fn is_trusted(sid: &str) -> bool {
        [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].iter().any(|t| t.eq_ignore_ascii_case(sid))
    }

    fn is_placeholder(sid: &str) -> bool {
        [CREATOR_OWNER, CREATOR_GROUP, OWNER_RIGHTS].contains(&sid)
    }

    /// `(sid, account, what)` of the first untrusted account that `owner` and
    /// `dacl` allow to change or replace an object in `role`.
    pub(super) fn evaluate(
        owner: PSID,
        dacl: *const ACL,
        role: Role,
    ) -> io::Result<Option<(String, Option<String>, &'static str)>> {
        evaluate_with(owner, dacl, role, Rules::default())
    }

    /// [`evaluate`] under `rules`.
    pub(crate) fn evaluate_with(
        owner: PSID,
        dacl: *const ACL,
        role: Role,
        rules: Rules<'_>,
    ) -> io::Result<Option<(String, Option<String>, &'static str)>> {
        let trusted = |sid: &str| is_trusted(sid) || rules.also_trusted.is_some_and(|t| t.eq_ignore_ascii_case(sid));
        if let Some((sid, account)) = untrusted_owner(owner, rules.also_trusted)? {
            return Ok(Some((sid, account, "owns")));
        }
        if dacl.is_null() {
            // No DACL at all: everyone has full access.
            return Ok(Some(("S-1-1-0".into(), Some("Everyone".into()), "has unrestricted access to")));
        }
        let own = role.dangerous(rules.private);
        // What an entry passed on to new files / folders would let them do.
        let (files, folders) = if rules.inheritable {
            (Role::File.dangerous(rules.private), Role::Dir.dangerous(rules.private))
        } else {
            (0, 0)
        };
        let dangerous_for = |flags: u32| {
            let mut mask = if flags & INHERIT_ONLY_ACE == 0 { own } else { 0 };
            if flags & OBJECT_INHERIT_ACE != 0 {
                mask |= files;
            }
            if flags & CONTAINER_INHERIT_ACE != 0 {
                mask |= folders;
            }
            mask
        };
        // SAFETY: `dacl` is a valid ACL (from a security descriptor the
        // caller keeps alive).
        let count = unsafe { (*dacl).AceCount };
        for index in 0..u32::from(count) {
            let mut ace: *mut c_void = ptr::null_mut();
            // SAFETY: `index` is below the ACL's ACE count; `ace` receives a
            // pointer into the ACL.
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { ptr::read_unaligned(ace.cast::<ACE_HEADER>()) };
            let dangerous = dangerous_for(u32::from(header.AceFlags));
            if dangerous == 0 {
                continue;
            }
            match header.AceType {
                ACCESS_ALLOWED | ACCESS_ALLOWED_CALLBACK => {
                    let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
                    // SAFETY: both types share the ACCESS_ALLOWED_ACE layout:
                    // the header, the mask, then the SID from `SidStart` on,
                    // all inside the ACE.
                    let (mask, sid) = unsafe {
                        (ptr::read_unaligned(&raw const (*entry).Mask), (&raw mut (*entry).SidStart).cast::<c_void>())
                    };
                    if mask & dangerous == 0 {
                        continue;
                    }
                    let sid_text = sid_string(sid)?;
                    if trusted(&sid_text) || is_placeholder(&sid_text) {
                        continue;
                    }
                    return Ok(Some((sid_text, account_name(sid), describe(mask & dangerous, role))));
                }
                ACCESS_ALLOWED_COMPOUND | ACCESS_ALLOWED_OBJECT | ACCESS_ALLOWED_CALLBACK_OBJECT => {
                    // Not used on files, and the SID's position varies with
                    // the flags: any dangerous grant counts.
                    // SAFETY: the mask follows the header in these types too.
                    let mask = unsafe { ptr::read_unaligned(&raw const (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask) };
                    if mask & dangerous != 0 {
                        return Ok(Some((
                            "unknown".into(),
                            Some("an object-specific entry".into()),
                            describe(mask & dangerous, role),
                        )));
                    }
                }
                // Deny, audit and label entries grant nothing.
                _ => {}
            }
        }
        Ok(None)
    }

    /// `(sid, account)` of `owner` unless it is SYSTEM, Administrators,
    /// TrustedInstaller or `also_trusted`. An owner can always rewrite the
    /// DACL, and owning an entry shows that its account could once create
    /// it there.
    pub(crate) fn untrusted_owner(
        owner: PSID,
        also_trusted: Option<&str>,
    ) -> io::Result<Option<(String, Option<String>)>> {
        if owner.is_null() {
            return Err(io::Error::other("the security descriptor names no owner"));
        }
        let sid = sid_string(owner)?;
        let trusted = is_trusted(&sid) || also_trusted.is_some_and(|t| t.eq_ignore_ascii_case(&sid));
        Ok((!trusted).then(|| (sid, account_name(owner))))
    }

    /// Owner and DACL of a file or directory, freed on drop.
    pub(crate) struct Security {
        descriptor: PSECURITY_DESCRIPTOR,
        pub(crate) owner: PSID,
        pub(crate) dacl: *mut ACL,
    }

    impl Security {
        /// Those of the object behind `handle`, opened with READ_CONTROL.
        pub(crate) fn of_handle(handle: HANDLE) -> io::Result<Self> {
            let mut owner: PSID = ptr::null_mut();
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: valid handle and out-pointers; on success `descriptor`
            // is a LocalAlloc'd buffer that `owner` and `dacl` point into.
            let status = unsafe {
                GetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    ptr::null_mut(),
                    &mut dacl,
                    ptr::null_mut(),
                    &mut descriptor,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(os_error(status));
            }
            Ok(Self { descriptor, owner, dacl })
        }
    }

    impl Drop for Security {
        fn drop(&mut self) {
            // SAFETY: allocated by GetSecurityInfo, freed exactly once;
            // `owner` and `dacl` are not used afterwards.
            unsafe { LocalFree(self.descriptor) };
        }
    }

    use crate::datadir::walk::{End, LOOK, Step, walk};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

    pub(super) fn ancestors_writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
        let absolute = std::path::absolute(path)?;
        let Some(parent) = absolute.parent() else { return Ok(None) };
        let walk = walk(parent, LOOK | READ_CONTROL, LOOK | READ_CONTROL)?;
        walk.refuse_link()?;
        judge_up(&walk.steps, Role::Ancestor)
    }

    pub(super) fn writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
        let walk = walk(path, LOOK | READ_CONTROL, LOOK | READ_CONTROL)?;
        walk.refuse_link()?;
        let Some(target) = walk.target() else {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display())));
        };
        judge_up(&walk.steps, if target.dir { Role::Dir } else { Role::File })
    }

    pub(super) fn is_reparse_point(path: &Path) -> io::Result<bool> {
        let walk = walk(path, LOOK, LOOK)?;
        match &walk.end {
            End::Link { last: true, .. } => Ok(true),
            End::Link { at, .. } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is reached through the junction or symbolic link {}", path.display(), at.display()),
            )),
            End::Missing => Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", path.display()))),
            End::Complete => Ok(walk.target().is_some_and(|step| step.reparse)),
        }
    }

    pub(super) fn link_above(path: &Path) -> io::Result<Option<std::path::PathBuf>> {
        let absolute = std::path::absolute(path)?;
        let Some(parent) = absolute.parent() else { return Ok(None) };
        match walk(parent, LOOK, LOOK)?.end {
            End::Link { at, .. } => Ok(Some(at)),
            End::Complete | End::Missing => Ok(None),
        }
    }

    /// Judges the last of `steps` (held open from the volume root down) in
    /// `role`, and every folder above it as an ancestor (the volume root
    /// as such), from their handles.
    fn judge_up(steps: &[Step], mut role: Role) -> io::Result<Option<Exposure>> {
        for (index, step) in steps.iter().enumerate().rev() {
            let effective = if role == Role::Ancestor && index == 0 { Role::Root } else { role };
            let security = Security::of_handle(step.file.as_raw_handle())?;
            if let Some((sid, account, what)) = evaluate(security.owner, security.dacl, effective)? {
                return Ok(Some(Exposure { path: step.real()?, sid, account, what }));
            }
            role = if role == Role::File { Role::Dir } else { Role::Ancestor };
        }
        Ok(None)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn descriptor_parses_with_owner_and_dacl() {
            let descriptor = SecurityDescriptor::from_sddl(SDDL).unwrap();
            assert!(!descriptor.owner().unwrap().is_null());
            assert!(!descriptor.dacl().unwrap().is_null());
        }

        #[test]
        fn missing_directory_is_rejected() {
            let missing = std::env::temp_dir().join("fastdpi-fsacl-missing-dir-test");
            let err = secure_dir(&missing).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        #[ignore = "requires Administrator; leaves a directory only admins can delete"]
        fn secures_a_directory() {
            let dir = std::env::temp_dir().join(format!("fastdpi-fsacl-{}", std::process::id()));
            std::fs::create_dir_all(dir.join("plugins")).unwrap();
            secure_dir(&dir).unwrap();
            assert_eq!(writable_by_non_admins(&dir).unwrap(), None);
        }

        /// `(sid, what)` that `sddl` exposes an object in `role` to.
        fn exposure(sddl: &str, role: Role) -> Option<(String, &'static str)> {
            let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
            evaluate(descriptor.owner().unwrap(), descriptor.dacl().unwrap(), role)
                .unwrap()
                .map(|(sid, _, what)| (sid, what))
        }

        const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        #[test]
        fn the_secured_data_directory_is_protected_in_every_role() {
            for role in [Role::File, Role::Dir, Role::Ancestor, Role::Root] {
                assert_eq!(exposure(SDDL, role), None, "{role:?}");
            }
        }

        #[test]
        fn program_files_is_protected() {
            // %ProgramFiles% as Windows ships it.
            let sddl = format!(
                "O:{TI}D:P(A;;FA;;;{TI})(A;CIIO;GA;;;{TI})(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)\
                 (A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)\
                 (A;OICIIO;GXGR;;;AC)"
            );
            assert_eq!(exposure(&sddl, Role::Dir), None);
            assert_eq!(exposure(&sddl, Role::Ancestor), None);
        }

        #[test]
        fn program_data_lets_users_create_folders_but_not_replace_them() {
            // %ProgramData%: Users may create entries, not delete them.
            let sddl =
                "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)";
            assert_eq!(exposure(sddl, Role::Ancestor), None);
            assert_eq!(exposure(sddl, Role::Dir), Some(("S-1-5-32-545".into(), "can create files or folders in")));
        }

        #[test]
        fn untrusted_owners_are_exposures() {
            let user = "S-1-5-21-1-2-3-1001";
            let sddl = format!("O:{user}D:P(A;;FA;;;SY)");
            assert_eq!(exposure(&sddl, Role::Ancestor), Some((user.into(), "owns")));
            assert_eq!(exposure(&format!("O:{TI}D:P(A;;FA;;;SY)"), Role::File), None);
        }

        #[test]
        fn a_missing_dacl_exposes_everything_and_an_empty_one_nothing() {
            assert_eq!(exposure("O:BA", Role::Root), Some(("S-1-1-0".into(), "has unrestricted access to")));
            assert_eq!(exposure("O:BAD:P", Role::File), None);
        }

        #[test]
        fn rights_are_judged_by_role() {
            // Modify for Authenticated Users, as on the root of a new volume.
            let modify = "O:BAD:(A;;0x1301bf;;;AU)";
            assert_eq!(exposure(modify, Role::Root), None);
            assert_eq!(exposure(modify, Role::Ancestor), Some(("S-1-5-11".into(), "can delete or rename")));
            assert_eq!(exposure(modify, Role::Dir), Some(("S-1-5-11".into(), "can create files or folders in")));
            assert_eq!(exposure(modify, Role::File), Some(("S-1-5-11".into(), "can modify")));

            let write = "O:BAD:(A;;FW;;;BU)";
            assert_eq!(exposure(write, Role::File), Some(("S-1-5-32-545".into(), "can modify")));
            assert_eq!(exposure(write, Role::Ancestor), None, "creating entries up the tree replaces nothing");

            let delete_child = "O:BAD:(A;;0x40;;;BU)";
            assert_eq!(
                exposure(delete_child, Role::Root),
                Some(("S-1-5-32-545".into(), "can delete or rename what is in"))
            );
            assert_eq!(exposure(delete_child, Role::File), None);

            let permissions = "O:BAD:(A;;WD;;;WD)";
            assert_eq!(exposure(permissions, Role::Root), Some(("S-1-1-0".into(), "can change the permissions of")));

            // What a file holds: writing it or its permissions, not deleting
            // or reading it (even in a private folder).
            assert_eq!(exposure(write, Role::Contents), Some(("S-1-5-32-545".into(), "can modify")));
            assert_eq!(
                exposure(permissions, Role::Contents),
                Some(("S-1-1-0".into(), "can change the permissions of"))
            );
            let delete = "O:BAD:(A;;SD;;;BU)";
            assert_eq!(exposure(delete, Role::File), Some(("S-1-5-32-545".into(), "can delete or rename")));
            assert_eq!(exposure(delete, Role::Contents), None);
            let read = "O:BAD:(A;;FR;;;BU)";
            let private = Rules { private: true, ..Rules::default() };
            assert_eq!(exposure_with(read, Role::Contents, private), None);
            let user = "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;SY)";
            assert_eq!(exposure(user, Role::Contents), Some(("S-1-5-21-1-2-3-1001".into(), "owns")));
        }

        #[test]
        fn trusted_placeholder_deny_and_inherit_only_entries_grant_nothing() {
            let sddl = format!(
                "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{TI})(A;;FA;;;OW)(A;;FA;;;CO)(D;;FA;;;BU)(A;OICIIO;FA;;;BU)"
            );
            for role in [Role::File, Role::Dir, Role::Ancestor] {
                assert_eq!(exposure(&sddl, role), None, "{role:?}");
            }
        }

        /// `(sid, what)` that `sddl` exposes an object in `role` to, under
        /// `rules`.
        fn exposure_with(sddl: &str, role: Role, rules: Rules<'_>) -> Option<(String, &'static str)> {
            let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
            evaluate_with(descriptor.owner().unwrap(), descriptor.dacl().unwrap(), role, rules)
                .unwrap()
                .map(|(sid, _, what)| (sid, what))
        }

        #[test]
        fn private_objects_may_not_be_read_by_others() {
            let private = Rules { private: true, ..Rules::default() };
            let public = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
            assert_eq!(exposure_with(public, Role::File, Rules::default()), None);
            assert_eq!(exposure_with(public, Role::File, private), Some(("S-1-5-32-545".into(), "can read")));
            assert_eq!(exposure_with(public, Role::Dir, private), Some(("S-1-5-32-545".into(), "can read")));
            assert_eq!(exposure_with("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", Role::File, private), None);
            // Reading further up the tree reveals nothing.
            assert_eq!(exposure_with(public, Role::Ancestor, private), None);
        }

        #[test]
        fn inheritable_entries_count_for_what_is_created_later() {
            let inheritable = Rules { inheritable: true, ..Rules::default() };
            // Users may not touch the folder, but files created in it later
            // would be theirs to change.
            let later = "O:BAD:P(A;OICI;FA;;;SY)(A;OIIO;FW;;;BU)";
            assert_eq!(exposure_with(later, Role::Dir, Rules::default()), None);
            assert_eq!(
                exposure_with(later, Role::Dir, inheritable),
                Some(("S-1-5-32-545".into(), "can create files or folders in"))
            );
            // Read access passed on to files only matters in private folders.
            let readable = "O:BAD:P(A;OICI;FA;;;SY)(A;OICIIO;GR;;;BU)";
            assert_eq!(exposure_with(readable, Role::Dir, inheritable), None);
            let both = Rules { private: true, inheritable: true, also_trusted: None };
            assert_eq!(exposure_with(readable, Role::Dir, both), Some(("S-1-5-32-545".into(), "can read")));
            // CREATOR OWNER becomes whoever creates the file: only
            // administrators can, in a protected folder.
            assert_eq!(exposure_with("O:BAD:P(A;OICIIO;GA;;;CO)", Role::Dir, both), None);
        }

        #[test]
        fn owners_are_judged_on_their_own() {
            let owner = |sddl: &str, also: Option<&str>| {
                let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
                untrusted_owner(descriptor.owner().unwrap(), also).unwrap().map(|(sid, _)| sid)
            };
            let user = "S-1-5-21-1-2-3-1001";
            for trusted in ["O:SY", "O:BA", &format!("O:{TI}")] {
                assert_eq!(owner(trusted, None), None, "{trusted}");
            }
            assert_eq!(owner(&format!("O:{user}D:P(A;;FA;;;SY)"), None).as_deref(), Some(user));
            assert_eq!(owner(&format!("O:{user}"), Some(user)), None);
            assert_eq!(owner("O:BU", Some(user)).as_deref(), Some("S-1-5-32-545"));
        }

        #[test]
        fn an_extra_trusted_account_is_trusted_like_administrators() {
            let user = "S-1-5-21-1-2-3-1001";
            let sddl = format!("O:{user}D:P(A;;FA;;;{user})");
            assert_eq!(exposure_with(&sddl, Role::File, Rules::default()), Some((user.into(), "owns")));
            let rules = Rules { also_trusted: Some(user), ..Rules::default() };
            assert_eq!(exposure_with(&sddl, Role::File, rules), None);
        }

        #[test]
        fn conditional_and_object_entries_count() {
            let callback = "O:BAD:(XA;;FA;;;BU;(Member_of {SID(BA)}))";
            assert_eq!(exposure(callback, Role::File), Some(("S-1-5-32-545".into(), "can change the permissions of")));
            let object = "O:BAD:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)";
            assert_eq!(exposure(object, Role::File).map(|(sid, _)| sid).as_deref(), Some("unknown"));
        }

        #[test]
        fn system_files_are_protected() {
            let windows = std::env::var_os("SystemRoot").map_or_else(|| "C:\\Windows".into(), std::path::PathBuf::from);
            let kernel32 = windows.join("System32").join("kernel32.dll");
            assert_eq!(writable_by_non_admins(&kernel32).unwrap(), None);
            assert_eq!(writable_by_non_admins(&windows.join("System32")).unwrap(), None);
        }

        #[test]
        fn the_temp_directory_is_exposed() {
            let dir = std::env::temp_dir().join(format!("fastdpi-fsacl-exposed-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("probe.dll");
            std::fs::write(&file, b"x").unwrap();
            let exposure = writable_by_non_admins(&file).unwrap().expect("a user-writable file");
            assert!(!exposure.sid.is_empty());
            assert!(exposure.to_string().contains(&exposure.path.display().to_string()), "{exposure}");
            assert!(writable_by_non_admins(&dir).unwrap().is_some());
            let _ = std::fs::remove_dir_all(&dir);
            assert!(writable_by_non_admins(&file).is_err(), "missing paths are errors");
        }

        #[test]
        fn folders_above_a_path_are_judged_on_their_own() {
            // The user running the tests owns the temp folder: it could
            // move a data directory there away and put another in its place.
            let below_temp = std::env::temp_dir().join("fastdpi-missing-home").join("fastdpi");
            let exposure = ancestors_writable_by_non_admins(&below_temp).unwrap().expect("the temp folder is exposed");
            assert!(!exposure.path.ends_with("fastdpi-missing-home"), "missing folders are skipped: {exposure}");
            // Nobody but administrators can replace what is below Windows
            // or %ProgramData%, even though users may create folders in the
            // latter; the path itself is not judged.
            let windows = crate::install::windows_dir().unwrap();
            assert_eq!(
                ancestors_writable_by_non_admins(&windows.join("System32").join("no-such-folder")).unwrap(),
                None
            );
            let program_data = crate::install::program_data().unwrap();
            assert_eq!(ancestors_writable_by_non_admins(&program_data.join("fastdpi")).unwrap(), None);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Exposure;
    use std::io;
    use std::path::Path;

    pub(super) fn secure_dir(_: &Path) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn writable_by_non_admins(_: &Path) -> io::Result<Option<Exposure>> {
        Err(crate::unsupported())
    }

    pub(super) fn ancestors_writable_by_non_admins(_: &Path) -> io::Result<Option<Exposure>> {
        Err(crate::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_is_writable() {
        assert!(can_write(&std::env::temp_dir()));
    }

    #[test]
    fn write_probes_leave_nothing_behind_and_touch_nothing() {
        let dir = std::env::temp_dir().join(format!("fastdpi-fsacl-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep.txt"), b"keep me").unwrap();
        assert!(can_write(&dir));
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["keep.txt"]);
        assert_eq!(std::fs::read(dir.join("keep.txt")).unwrap(), b"keep me");
        assert!(!can_write(&dir.join("missing")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_paths_are_not_reparse_points() {
        let temp = std::env::temp_dir();
        assert!(!is_reparse_point(&temp).unwrap());
        assert_eq!(is_reparse_point(&temp.join("fastdpi-no-such-entry")).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(link_above(&temp.join("fastdpi-no-such-entry").join("x")).unwrap(), None);
    }

    #[cfg(windows)]
    #[test]
    fn junctions_are_reparse_points_and_links() {
        let dir = std::env::temp_dir().join(format!("fastdpi-fsacl-junction-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("target").join("inner")).unwrap();
        let link = dir.join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(dir.join("target"))
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(is_reparse_point(&link).unwrap());
        assert!(!is_reparse_point(&dir.join("target")).unwrap());
        assert_eq!(link_above(&link.join("inner").join("file")).unwrap(), Some(link.clone()));
        assert_eq!(link_above(&dir.join("target").join("inner")).unwrap(), None);
        // The topmost link is the one found: the folders below it are not
        // looked at, which would follow it to reach them.
        let deeper = dir.join("target").join("deeper");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&deeper)
            .arg(dir.join("target").join("inner"))
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(link_above(&link.join("deeper").join("x").join("file")).unwrap(), Some(link.clone()));
        let _ = std::fs::remove_dir(&deeper);
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_names_are_recognized() {
        for name in ["CON", "con", "nul.txt", "COM1", "lpt9.log", "AUX ", "CONOUT$"] {
            assert!(is_device_name(name), "{name}");
        }
        for name in ["COM0", "COM10", "community", "console", "fastdpi", "LPT"] {
            assert!(!is_device_name(name), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_drive_paths_are_simplified_when_equivalent() {
        let simple = |p: &str| simplify(Path::new(p)).display().to_string();
        assert_eq!(simple(r"\\?\C:\Program Files\fastdpi"), r"C:\Program Files\fastdpi");
        assert_eq!(simple(r"\\?\C:\"), r"C:\");
        for kept in [r"\\?\C:\a\con", r"\\?\C:\a.", r"\\?\C:\a \b", r"\\?\UNC\server\share\x", r"C:\plain"] {
            assert_eq!(simple(kept), kept);
        }
        let long = format!(r"\\?\C:\{}", "a".repeat(300));
        assert_eq!(simple(&long), long);
    }

    #[cfg(windows)]
    #[test]
    fn canonical_paths_have_no_verbatim_prefix() {
        let temp = canonical(&std::env::temp_dir()).unwrap();
        assert!(!temp.to_string_lossy().starts_with(r"\\?\"), "{}", temp.display());
        assert!(temp.is_absolute());
    }
}
