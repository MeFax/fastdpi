//! Handles opened without following links, and what is learned from them.

use super::{IN_USE_DELAY, IN_USE_RETRIES, NO_FOLLOW, Node, Principals};
use crate::fsacl::link_above;
use crate::win::SecurityDescriptor;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SetKernelObjectSecurity, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_NAME_NORMALIZED, FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    SetFileInformationByHandle, VOLUME_NAME_DOS,
};

pub(super) fn open_no_follow(path: &Path, access: u32, share: u32) -> io::Result<File> {
    OpenOptions::new().access_mode(access).share_mode(share).custom_flags(NO_FOLLOW).open(path)
}

pub(super) fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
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

pub(super) fn is_reparse(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

pub(super) fn is_dir(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
}

/// True for a junction, symbolic link or mount point (a name-surrogate
/// reparse point): something that only points elsewhere.
pub(super) fn is_link(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.file_type().is_symlink())
}

/// Deletes the object behind `file` (opened with DELETE): for a link,
/// the link itself.
pub(super) fn delete(file: &File) -> io::Result<()> {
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
pub(super) fn set_security(file: &File, node: Node, who: &Principals) -> io::Result<()> {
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
pub(super) fn final_path(file: &File) -> io::Result<String> {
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

pub(super) fn with_path(path: &Path, what: &str, err: io::Error) -> io::Error {
    if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
        return io::Error::new(
            err.kind(),
            format!("{} is in use by another program (close it, or restart Windows, and try again)", path.display()),
        );
    }
    io::Error::new(err.kind(), format!("{what} {}: {err}", path.display()))
}

pub(super) fn link_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is a junction or symbolic link; fastdpi does not follow links in its data directory",
            path.display()
        ),
    )
}

pub(super) fn reparse_error(path: &Path) -> io::Error {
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
pub(super) fn check_root_path(root: &Path) -> io::Result<()> {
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
pub(super) fn entries(dir: &Path) -> io::Result<Vec<(PathBuf, std::ffi::OsString)>> {
    let list =
        || -> io::Result<Vec<_>> { fs::read_dir(dir)?.map(|entry| entry.map(|e| (e.path(), e.file_name()))).collect() };
    list().map_err(|e| with_path(dir, "cannot list", e))
}

/// Runs `op` again, for about a second, while it fails because
/// something is open (virus scanners open new files for a moment).
pub(super) fn retry_in_use<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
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
pub(super) fn is_in_use(e: &io::Error) -> bool {
    let code = e.raw_os_error();
    code == Some(ERROR_ACCESS_DENIED as i32) || code == Some(ERROR_SHARING_VIOLATION as i32)
}

/// Opens `path`, the entry `name` of a folder whose final path
/// (lower-cased) is `dir_final`, without following it, and checks that
/// the handle is at `dir_final\name`. Returns it with that path; `None`
/// when the entry is gone.
pub(super) fn open_entry(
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
pub(super) fn check_place(file: &File, path: &Path, here: &str) -> io::Result<()> {
    let actual = final_path(file)?.to_lowercase();
    if actual != here {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} leads to {actual}, outside the data directory", path.display()),
        ));
    }
    Ok(())
}

/// What tells a file or folder apart from every other while it exists:
/// the volume's serial number and the file index.
pub(super) type FileId = (u32, u32, u32);

pub(super) fn file_id(info: &BY_HANDLE_FILE_INFORMATION) -> FileId {
    (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow)
}
