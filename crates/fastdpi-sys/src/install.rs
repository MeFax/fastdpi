//! Locations and file operations for installing fastdpi system-wide.

use std::io;
use std::path::{Path, PathBuf};

/// `%ProgramFiles%` as the system knows it (SHGetKnownFolderPath), not the
/// environment variable, which the caller's environment could point at a
/// folder anyone can write. `Unsupported` off Windows.
pub fn program_files() -> io::Result<PathBuf> {
    imp::program_files()
}

/// Deletes `path` (a file, or a directory that is empty by then) at the next
/// reboot (MoveFileExW with MOVEFILE_DELAY_UNTIL_REBOOT): for files that are
/// in use, such as the running executable. Requires elevation.
/// `Unsupported` off Windows.
pub fn delete_at_reboot(path: &Path) -> io::Result<()> {
    imp::delete_at_reboot(path)
}

#[cfg(windows)]
mod imp {
    use crate::win::{from_wide_ptr, wide};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    pub(super) fn program_files() -> io::Result<PathBuf> {
        let mut raw: *mut u16 = ptr::null_mut();
        // SAFETY: valid folder id and out-pointer; no token (the current
        // user's view, which for Program Files is the same for everyone).
        let result =
            unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT as u32, ptr::null_mut(), &mut raw) };
        let path = if result >= 0 && !raw.is_null() {
            // SAFETY: on success the API returns a NUL-terminated string.
            Ok(PathBuf::from(unsafe { from_wide_ptr(raw) }))
        } else {
            Err(io::Error::from_raw_os_error(result))
        };
        // SAFETY: the buffer is CoTaskMemAlloc'd by the API, and must be
        // freed even on failure; freeing null is a no-op.
        unsafe { CoTaskMemFree(raw.cast()) };
        path
    }

    pub(super) fn delete_at_reboot(path: &Path) -> io::Result<()> {
        let path = wide(std::path::absolute(path)?);
        // SAFETY: NUL-terminated path; a null target means "delete".
        if unsafe { MoveFileExW(path.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn program_files_is_an_existing_directory() {
            let dir = program_files().unwrap();
            assert!(dir.is_absolute() && dir.is_dir(), "{}", dir.display());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) fn program_files() -> io::Result<PathBuf> {
        Err(crate::unsupported())
    }

    pub(super) fn delete_at_reboot(_: &Path) -> io::Result<()> {
        Err(crate::unsupported())
    }
}
