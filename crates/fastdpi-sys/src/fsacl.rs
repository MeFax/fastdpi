//! Access control for fastdpi's data directory, and the check that decides
//! whether a file is safe to run or load from an elevated process.
//!
//! The daemon runs elevated and executes Lua plugins and reads profiles from
//! `%ProgramData%\fastdpi`. Standard users must not be able to plant files
//! there, so the root gets a protected DACL: SYSTEM and Administrators full
//! control, Users read & execute, inherited by children
//! (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`).
//!
//! Ownership moves to Administrators as well, and explicit ACEs below the
//! root are reset. `%ProgramData%` lets any user create subdirectories, so a
//! standard user could have created the directory (or files in it) before
//! installation; as owner they would keep the implicit right to rewrite its
//! DACL.
//!
//! [`writable_by_non_admins`] is the matching check for code that an
//! elevated process is about to load or register: it reads the owner and
//! DACL of the file, of its directory and of every directory above, and
//! reports the first account other than SYSTEM, Administrators and
//! TrustedInstaller that could change the file or put another in its place.

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

/// Applies the protected DACL to `dir` (must exist). Requires elevation;
/// no-op returning Ok on non-Windows.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    imp::secure_dir(dir)
}

/// True when the current user can create files in `dir` (probe by creating
/// and deleting a temp file).
pub fn can_write(dir: &Path) -> bool {
    let probe = dir.join(format!(".fastdpi-write-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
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
/// Symbolic links and junctions are resolved first and the real location is
/// checked. Deny entries are ignored (conservative: an allowed right counts
/// even where a deny entry might revoke it); inherit-only entries are
/// skipped because they do not apply to the object itself. Only security
/// descriptors are read, which needs no elevation for the usual locations.
/// `Unsupported` off Windows.
pub fn writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
    imp::writable_by_non_admins(path)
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
fn simplify(path: &Path) -> PathBuf {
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
mod imp {
    use super::{Exposure, SDDL, simplify};
    use crate::win::{SecurityDescriptor, account_name, os_error, sid_string, wide};
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, ProgressInvokeNever, SE_FILE_OBJECT, TREE_SEC_INFO_RESET, TreeSetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_DATA, WRITE_DAC,
        WRITE_OWNER,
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
    pub(super) enum Role {
        /// The file itself.
        File,
        /// The directory the file is in (or the directory being checked).
        Dir,
        /// A directory further up.
        Ancestor,
        /// The volume root: it cannot be deleted or renamed.
        Root,
    }

    impl Role {
        /// Rights that would let their holder change or replace the path.
        fn dangerous(self) -> u32 {
            const PERMISSIONS: u32 = WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
            match self {
                Role::File => PERMISSIONS | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | DELETE,
                Role::Dir => {
                    PERMISSIONS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE | FILE_DELETE_CHILD | DELETE
                }
                Role::Ancestor => PERMISSIONS | FILE_DELETE_CHILD | DELETE,
                Role::Root => PERMISSIONS | FILE_DELETE_CHILD,
            }
        }
    }

    fn describe(mask: u32, role: Role) -> &'static str {
        if mask & (WRITE_DAC | WRITE_OWNER | GENERIC_ALL) != 0 {
            "can change the permissions of"
        } else if role == Role::File && mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0 {
            "can modify"
        } else if role == Role::Dir && mask & (FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE) != 0 {
            "can create files or folders in"
        } else if role != Role::File && mask & FILE_DELETE_CHILD != 0 {
            "can delete or rename what is in"
        } else {
            "can delete or rename"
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
        if owner.is_null() {
            return Err(io::Error::other("the security descriptor names no owner"));
        }
        let owner_sid = sid_string(owner)?;
        if !is_trusted(&owner_sid) {
            return Ok(Some((owner_sid, account_name(owner), "owns")));
        }
        if dacl.is_null() {
            // No DACL at all: everyone has full access.
            return Ok(Some(("S-1-1-0".into(), Some("Everyone".into()), "has unrestricted access to")));
        }
        let dangerous = role.dangerous();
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
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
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
                    if is_trusted(&sid_text) || is_placeholder(&sid_text) {
                        continue;
                    }
                    return Ok(Some((sid_text, account_name(sid), describe(mask, role))));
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
                            describe(mask, role),
                        )));
                    }
                }
                // Deny, audit and label entries grant nothing.
                _ => {}
            }
        }
        Ok(None)
    }

    /// Owner and DACL of a file or directory, freed on drop.
    struct NamedSecurity {
        descriptor: PSECURITY_DESCRIPTOR,
        owner: PSID,
        dacl: *mut ACL,
    }

    impl NamedSecurity {
        fn read(path: &Path) -> io::Result<Self> {
            let name = wide(path);
            let mut owner: PSID = ptr::null_mut();
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: `name` is NUL-terminated and every out-pointer is
            // valid; on success `descriptor` is a LocalAlloc'd buffer that
            // `owner` and `dacl` point into.
            let status = unsafe {
                GetNamedSecurityInfoW(
                    name.as_ptr(),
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
                let err = os_error(status);
                return Err(io::Error::new(
                    err.kind(),
                    format!("cannot read the permissions of {}: {err}", simplify(path).display()),
                ));
            }
            Ok(Self { descriptor, owner, dacl })
        }
    }

    impl Drop for NamedSecurity {
        fn drop(&mut self) {
            // SAFETY: allocated by GetNamedSecurityInfoW, freed exactly once;
            // `owner` and `dacl` are not used afterwards.
            unsafe { LocalFree(self.descriptor) };
        }
    }

    pub(super) fn writable_by_non_admins(path: &Path) -> io::Result<Option<Exposure>> {
        let canonical = std::fs::canonicalize(path)?;
        let mut role = if std::fs::metadata(&canonical)?.is_dir() { Role::Dir } else { Role::File };
        let mut current = Some(canonical.as_path());
        while let Some(object) = current {
            let parent = object.parent();
            let effective = if role == Role::Ancestor && parent.is_none() { Role::Root } else { role };
            let security = NamedSecurity::read(object)?;
            if let Some((sid, account, what)) = evaluate(security.owner, security.dacl, effective)? {
                return Ok(Some(Exposure { path: simplify(object), sid, account, what }));
            }
            role = if role == Role::File { Role::Dir } else { Role::Ancestor };
            current = parent;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_is_writable() {
        assert!(can_write(&std::env::temp_dir()));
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
