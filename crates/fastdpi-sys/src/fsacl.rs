//! Access control for fastdpi's data directory.
//!
//! The daemon runs elevated and executes Lua plugins and reads profiles from
//! `%ProgramData%\fastdpi`. Standard users must not be able to plant files
//! there, so the root gets a protected DACL: SYSTEM and Administrators full
//! control, Users read & execute, inherited by children
//! (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`).

use std::io;
use std::path::Path;

/// The protected DACL applied by [`secure_dir`].
pub const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Applies the protected DACL to `dir` (must exist). Requires elevation;
/// no-op returning Ok on non-Windows.
///
/// Inherited permissions from the parent are removed (the DACL is
/// protected) and the new inheritable entries are propagated to existing
/// children. Fails with `NotFound` if `dir` does not exist and
/// `NotADirectory` if it is not a directory.
pub fn secure_dir(dir: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        ));
    }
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
mod imp {
    use std::io;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    use super::DATA_DIR_SDDL;
    use crate::win::{self, SecurityDescriptor};

    pub(super) fn secure_dir(dir: &Path) -> io::Result<()> {
        let sd = SecurityDescriptor::from_sddl(DATA_DIR_SDDL)?;
        let dacl = sd.dacl()?;
        let path = win::wide(dir.as_os_str())?;
        // SetNamedSecurityInfoW (unlike SetFileSecurityW) also propagates the
        // inheritable entries to files and folders that already exist.
        // SAFETY: `path` is NUL-terminated; `dacl` points into `sd`, which
        // outlives the call; owner/group/SACL are not being set.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win::os_error(rc));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    pub(super) fn secure_dir(_dir: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("fastdpi-sys-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn secure_dir_requires_existing_directory() {
        let missing = temp_dir("missing");
        assert_eq!(
            secure_dir(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let file = temp_dir("file");
        std::fs::write(&file, b"x").unwrap();
        let err = secure_dir(&file).unwrap_err();
        let _ = std::fs::remove_file(&file);
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
    }

    #[test]
    fn can_write_temp_dir() {
        let dir = temp_dir("writable");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(can_write(&dir));
        assert!(!can_write(&dir.join("does-not-exist")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn sddl_parses() {
        let sd = crate::win::SecurityDescriptor::from_sddl(DATA_DIR_SDDL).unwrap();
        assert!(!sd.dacl().unwrap().is_null());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an elevated (administrator) process"]
    fn secure_dir_applies_protected_dacl() {
        assert!(
            crate::admin::is_elevated(),
            "run this test from an elevated shell"
        );
        let dir = temp_dir("secure");
        std::fs::create_dir_all(dir.join("child")).unwrap();
        std::fs::write(dir.join("child").join("file.txt"), b"x").unwrap();
        secure_dir(&dir).unwrap();
        // Administrators keep full control, so the elevated test can still
        // write and clean up.
        assert!(can_write(&dir));
        assert!(can_write(&dir.join("child")));
        let out = std::process::Command::new("icacls")
            .arg(&dir)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
        // A protected DACL has only explicit entries: none flagged "(I)"
        // (inherited). Account names are localized, the flag is not.
        assert!(out.status.success(), "{text}");
        assert!(!text.contains("(I)"), "{text}");
    }
}
