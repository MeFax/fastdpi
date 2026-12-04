//! Access control for fastdpi's data directory.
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

use std::io;
use std::path::Path;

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

#[cfg(windows)]
const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

#[cfg(windows)]
mod imp {
    use super::SDDL;
    use crate::win::{SecurityDescriptor, os_error, wide};
    use std::io;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{
        ProgressInvokeNever, SE_FILE_OBJECT, TREE_SEC_INFO_RESET, TreeSetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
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
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    pub(super) fn secure_dir(_: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_is_writable() {
        assert!(can_write(&std::env::temp_dir()));
    }
}
