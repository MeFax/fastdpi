//! Locations and file operations for installing fastdpi system-wide.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// `%ProgramFiles%` as the system knows it (SHGetKnownFolderPath), not the
/// environment variable, which the caller's environment could point at a
/// folder anyone can write. `Unsupported` off Windows.
pub fn program_files() -> io::Result<PathBuf> {
    imp::program_files()
}

/// `%ProgramData%` as the system defines it (the `ProgramData` entry of the
/// machine's profile list, `%SystemDrive%\ProgramData` by default), never
/// from the caller's environment.
///
/// A user's own environment reaches the processes they elevate through UAC,
/// so `ProgramData` (or `SystemDrive`) set at the user level must not move
/// what an elevated process locks down and trusts. Even
/// `SHGetKnownFolderPath(FOLDERID_ProgramData)` expands `%SystemDrive%`
/// from the calling process's environment, so the definition is read from
/// the registry and expanded here with the drive and folder Windows runs
/// from (`GetSystemWindowsDirectoryW`, which no environment changes).
/// A definition that uses any other variable is not followed: the default,
/// `<system drive>\ProgramData`, is returned then. `Unsupported` off
/// Windows.
pub fn program_data() -> io::Result<PathBuf> {
    imp::program_data()
}

/// The folder Windows runs from (`C:\Windows`), as the kernel reports it
/// (`GetSystemWindowsDirectoryW`), never `%SystemRoot%` or `%windir%` from
/// the caller's environment, which a user's own settings reach in the
/// programs they elevate. `Unsupported` off Windows.
pub fn windows_dir() -> io::Result<PathBuf> {
    imp::windows_dir()
}

/// Expands `%SystemDrive%`, `%SystemRoot%` and `%windir%` (any case) in
/// `defined` with `windows` (`C:\Windows`) and its drive; `None` when another
/// variable is left, or the result is not an absolute drive path.
#[cfg_attr(not(windows), allow(dead_code))]
fn expand_system_folder(defined: &str, windows: &Path) -> Option<PathBuf> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = windows.components().next() else { return None };
    let drive = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => format!("{}:", char::from(letter)),
        _ => return None,
    };
    let windows = windows.to_str()?;
    let mut expanded = String::new();
    let mut rest = defined.trim();
    while let Some(start) = rest.find('%') {
        expanded.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let name = &after[..end];
        if name.eq_ignore_ascii_case("SystemDrive") {
            expanded.push_str(&drive);
        } else if name.eq_ignore_ascii_case("SystemRoot") || name.eq_ignore_ascii_case("windir") {
            expanded.push_str(windows);
        } else {
            return None;
        }
        rest = &after[end + 1..];
    }
    expanded.push_str(rest);
    let path = PathBuf::from(expanded);
    let on_a_drive = matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    (on_a_drive && path.is_absolute()).then_some(path)
}

/// `<drive of windows>\ProgramData`, where Windows puts `ProgramData`
/// unless told otherwise.
#[cfg_attr(not(windows), allow(dead_code))]
fn default_program_data(windows: &Path) -> io::Result<PathBuf> {
    expand_system_folder(r"%SystemDrive%\ProgramData", windows).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("Windows runs from {}, not from a drive", windows.display()))
    })
}

/// Deletes `path` (a file, or a directory that is empty by then) at the next
/// reboot (MoveFileExW with MOVEFILE_DELAY_UNTIL_REBOOT): for files that are
/// in use, such as the running executable. Requires elevation.
/// `Unsupported` off Windows.
pub fn delete_at_reboot(path: &Path) -> io::Result<()> {
    imp::delete_at_reboot(path)
}

/// The executable this process runs, open, and checked to be the very file
/// the process was started from.
///
/// `std::env::current_exe` only names the path the process was started
/// from. A running executable cannot be changed, but it can be renamed, so
/// whoever can write its folder can put another file at that path at any
/// time; a process running elevated from such a folder must not copy or
/// start what it finds there. The file is opened without sharing write or
/// delete access, so while this value lives nobody can change, rename or
/// delete it, and NTFS renames no folder above an open file either: its
/// path stays the same. It is the running image when that path is the one
/// Windows reports for the image (GetMappedFileNameW, which follows
/// renames), so other file systems, which may let the folders above move,
/// are refused (`Unsupported`), as is every system off Windows.
pub struct RunningImage {
    file: File,
    path: PathBuf,
}

impl RunningImage {
    pub fn open() -> io::Result<RunningImage> {
        imp::open_running_image()
    }

    /// The file's full path, without links (`\\?\C:\...`): it leads to this
    /// file for as long as the value lives.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file(&self) -> &File {
        &self.file
    }
}

#[cfg(windows)]
mod imp {
    use super::{RunningImage, default_program_data, expand_system_folder};
    use crate::win::{from_wide_ptr, os_error, wide};
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, MAX_PATH};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, FILE_NAME_OPENED, FILE_SHARE_READ, GETFINALPATHNAMEBYHANDLE_FLAGS,
        GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
        VOLUME_NAME_DOS, VOLUME_NAME_NT,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    /// Where the profile list defines `ProgramData` (writable by
    /// administrators only).
    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    pub(super) fn program_data() -> io::Result<PathBuf> {
        let windows = windows_dir()?;
        match defined_program_data() {
            Ok(defined) => match expand_system_folder(&defined, &windows) {
                Some(path) => Ok(path),
                None => {
                    tracing::debug!("ProgramData is defined as {defined:?}; using the default location");
                    default_program_data(&windows)
                }
            },
            Err(e) => {
                tracing::debug!("cannot read the definition of ProgramData ({e}); using the default location");
                default_program_data(&windows)
            }
        }
    }

    /// The folder Windows runs from, as the kernel reports it (not
    /// `%SystemRoot%`).
    pub(super) fn windows_dir() -> io::Result<PathBuf> {
        let mut buffer = vec![0u16; 260];
        loop {
            let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: the buffer holds `capacity` units.
            let len = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), capacity) } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < buffer.len() {
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..len])));
            }
            // Too small: `len` is the size needed, terminator included.
            buffer.resize(len + 1, 0);
        }
    }

    /// The `ProgramData` value of the profile list, unexpanded.
    fn defined_program_data() -> io::Result<String> {
        let key = wide(PROFILE_LIST);
        let value = wide("ProgramData");
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY;
        let mut buffer = vec![0u16; 128];
        loop {
            let mut bytes = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
            // SAFETY: NUL-terminated key and value names; the buffer holds
            // `bytes` bytes, and the API writes the size it used (or needs).
            let status = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    value.as_ptr(),
                    flags,
                    ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    let units = &buffer[..(bytes as usize / 2).min(buffer.len())];
                    let text = units.split(|&u| u == 0).next().unwrap_or_default();
                    return Ok(String::from_utf16_lossy(text));
                }
                ERROR_MORE_DATA if bytes as usize > buffer.len() * 2 && bytes <= 64 * 1024 => {
                    buffer.resize((bytes as usize).div_ceil(2) + 1, 0);
                }
                code => return Err(os_error(code)),
            }
        }
    }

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

    /// Longest path Windows handles, in UTF-16 units.
    const MAX_LONG_PATH: usize = 32_768;

    pub(super) fn open_running_image() -> io::Result<RunningImage> {
        let exe = std::env::current_exe()?;
        let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&exe)?;
        let handle = file.as_raw_handle();
        let file_system = file_system(handle)?;
        if file_system != "NTFS" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} is on a {file_system} drive, where it could be swapped while it runs", exe.display()),
            ));
        }
        // Both name the file the way the object manager does
        // (\Device\HarddiskVolumeN\...), with the case it has on disk.
        if final_path(handle, VOLUME_NAME_NT | FILE_NAME_OPENED)? != image_name()? {
            return Err(io::Error::other(format!(
                "{} is no longer the program that is running: it was moved or replaced",
                exe.display()
            )));
        }
        let path = PathBuf::from(final_path(handle, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED)?);
        Ok(RunningImage { file, path })
    }

    /// Name of the file system `handle` is on (`NTFS`, `FAT32`, ...).
    fn file_system(handle: HANDLE) -> io::Result<String> {
        let mut name = [0u16; MAX_PATH as usize + 1];
        // SAFETY: valid handle; the buffer holds `name.len()` units and the
        // other outputs are not asked for.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                handle,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = name.iter().position(|&u| u == 0).unwrap_or(name.len());
        Ok(String::from_utf16_lossy(&name[..len]))
    }

    fn final_path(handle: HANDLE, flags: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<OsString> {
        let mut buffer = vec![0u16; MAX_PATH as usize];
        loop {
            let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: valid handle; the buffer holds `capacity` units.
            let len = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), capacity, flags) } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < buffer.len() {
                return Ok(OsString::from_wide(&buffer[..len]));
            }
            // Too small: `len` is the size needed, terminator included.
            buffer.resize(len + 1, 0);
        }
    }

    /// The name Windows has now for the file this process's image is mapped
    /// from: unlike the module name, it follows renames.
    fn image_name() -> io::Result<OsString> {
        let mut buffer = vec![0u16; MAX_LONG_PATH];
        // SAFETY: a null name asks for the module of the process's own
        // executable, which stays loaded.
        let image = unsafe { GetModuleHandleW(ptr::null()) };
        if image.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `image` is an address in this process; the buffer holds
        // `buffer.len()` units.
        let len = unsafe {
            K32GetMappedFileNameW(GetCurrentProcess(), image.cast_const(), buffer.as_mut_ptr(), buffer.len() as u32)
        } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len >= buffer.len() {
            return Err(io::Error::other("the running program's path is too long"));
        }
        Ok(OsString::from_wide(&buffer[..len]))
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

        #[test]
        fn the_running_image_is_held_in_place() {
            let exe = std::env::current_exe().unwrap();
            let image = RunningImage::open().unwrap();
            assert!(image.path().to_string_lossy().starts_with(r"\\?\"), "{}", image.path().display());
            assert_eq!(std::fs::canonicalize(image.path()).unwrap(), std::fs::canonicalize(&exe).unwrap());
            assert_eq!(image.file().metadata().unwrap().len(), std::fs::metadata(&exe).unwrap().len());
            // Nobody can put another file in its place while it is open.
            let moved = exe.with_extension("moved");
            let renamed = std::fs::rename(&exe, &moved);
            if renamed.is_ok() {
                std::fs::rename(&moved, &exe).unwrap();
            }
            assert!(renamed.is_err(), "the running image could be renamed while held");
        }

        #[test]
        fn program_data_is_the_system_folder() {
            let dir = program_data().unwrap();
            assert!(dir.is_absolute() && dir.is_dir(), "{}", dir.display());
            // The definition the shell expands as well; only the drive
            // comes from elsewhere.
            let defined = defined_program_data().unwrap();
            assert!(defined.to_ascii_lowercase().contains("programdata"), "{defined}");
            assert!(windows_dir().unwrap().join("System32").is_dir());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_folders_expand_without_the_environment() {
        let windows = Path::new(r"D:\Windows");
        let expand = |defined: &str| expand_system_folder(defined, windows);
        assert_eq!(expand(r"%SystemDrive%\ProgramData"), Some(PathBuf::from(r"D:\ProgramData")));
        assert_eq!(expand(r"%SYSTEMDRIVE%\ProgramData "), Some(PathBuf::from(r"D:\ProgramData")));
        assert_eq!(expand(r"%windir%\..\Data"), Some(PathBuf::from(r"D:\Windows\..\Data")));
        assert_eq!(expand(r"E:\Shared\ProgramData"), Some(PathBuf::from(r"E:\Shared\ProgramData")));
        // Anything the environment would decide is not followed.
        for defined in [r"%USERPROFILE%\x", r"%SystemDrive", r"ProgramData", r"\\server\share\x", r"\ProgramData", ""] {
            assert_eq!(expand(defined), None, "{defined}");
        }
        assert_eq!(default_program_data(windows).unwrap(), PathBuf::from(r"D:\ProgramData"));
        assert!(default_program_data(Path::new(r"\\server\share\Windows")).is_err());
    }
}

#[cfg(not(windows))]
mod imp {
    use super::RunningImage;
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) fn open_running_image() -> io::Result<RunningImage> {
        Err(crate::unsupported())
    }

    pub(super) fn program_files() -> io::Result<PathBuf> {
        Err(crate::unsupported())
    }

    pub(super) fn program_data() -> io::Result<PathBuf> {
        Err(crate::unsupported())
    }

    pub(super) fn windows_dir() -> io::Result<PathBuf> {
        Err(crate::unsupported())
    }

    pub(super) fn delete_at_reboot(_: &Path) -> io::Result<()> {
        Err(crate::unsupported())
    }
}
