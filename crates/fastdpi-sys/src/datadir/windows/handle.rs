//! Handles opened without following links, and what is learned from them.

use super::{IN_USE_DELAY, IN_USE_RETRIES, NO_FOLLOW, Node, Principals, SHARE_ALL};
use crate::fsacl::link_above;
use crate::win::SecurityDescriptor;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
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
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FileDispositionInfo, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS,
};

pub(super) fn open_no_follow(path: &Path, access: u32, share: u32) -> io::Result<File> {
    OpenOptions::new().access_mode(access).share_mode(share).custom_flags(NO_FOLLOW).open(path)
}

/// Opens `name`, one entry of the folder open as `parent`, without
/// following it: [`open_no_follow`], but the name is looked up in that
/// folder itself, not through a path. Whatever has become of the folder's
/// path since it was opened (renamed, replaced by a junction), nothing is
/// resolved through it: no link on the way is followed, so none can lead
/// the open to another computer. `name` must be one plain name (no
/// separator, stream, `.` or `..`). Errors as `CreateFileW` reports them
/// (`NotFound` when there is no such entry).
pub(super) fn open_child(parent: &File, name: &OsStr, access: u32, share: u32) -> io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    let units: Vec<u16> = name.encode_wide().collect();
    let separator = |unit: &u16| matches!(*unit, 0 | 0x2f | 0x3a | 0x5c); // NUL / : \
    if units.is_empty() || name == OsStr::new(".") || name == OsStr::new("..") || units.iter().any(separator) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a plain file or folder name", name.to_string_lossy()),
        ));
    }
    open_relative(parent, &units, access, share)
}

/// Opens the object `file` is open on once more, with `access` and
/// `share`: relative to the handle, by no name at all, so nothing is
/// looked up and nothing followed, wherever its path leads by now.
pub(super) fn reopen(file: &File, access: u32, share: u32) -> io::Result<File> {
    open_relative(file, &[], access, share)
}

/// [`open_child`] for the name `units` (empty: `parent` itself).
fn open_relative(parent: &File, units: &[u16], access: u32, share: u32) -> io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let bytes = u16::try_from(units.len() * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let object_name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: units.as_ptr().cast_mut() };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &raw const object_name,
        // Names compare as for Win32 opens; no reparse point, of the
        // file system or the object manager, is followed.
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = std::ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes` points at the open handle `parent` and at a name
    // that outlives the call (or none); the out-pointers are valid. The options are
    // what `CreateFileW` passes for `NO_FOLLOW`, with synchronous I/O.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            std::ptr::null(),
            0,
            share,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: plain conversion of a status code.
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    // SAFETY: a valid file handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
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

/// The entries of the folder open as `dir` (opened as `path`), listed
/// before any of them is changed: from that handle
/// ([`super::walk::list_handle`]), never through the path, so a folder
/// swapped for a link meanwhile is not followed.
pub(super) fn entries(dir: &File, path: &Path) -> io::Result<Vec<(PathBuf, std::ffi::OsString)>> {
    let list = || -> io::Result<Vec<_>> {
        let listing = reopen(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, SHARE_ALL)?;
        Ok(super::walk::list_handle(&listing)?.into_iter().map(|entry| (path.join(&entry.name), entry.name)).collect())
    };
    list().map_err(|e| with_path(path, "cannot list", e))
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

/// Opens `path`, the entry `name` of the folder open as `dir` whose final
/// path (lower-cased) is `dir_final`, by its name inside that folder
/// ([`open_child`]) without following it, and checks that the handle is
/// at `dir_final\name`. Returns it with that path; `None` when the entry
/// is gone.
pub(super) fn open_entry(
    dir: &File,
    path: &Path,
    name: &OsStr,
    dir_final: &str,
    access: u32,
    share: u32,
) -> io::Result<Option<(File, String)>> {
    let file = match open_child(dir, name, access, share) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datadir::windows::SHARE_ALL;
    use crate::datadir::windows::testutil::{TempDir, junction};
    use std::fs;
    use std::io::Read;
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_SHARE_READ};

    /// An entry is found in the folder that was opened, whatever is at its
    /// path by then; a link is opened itself.
    #[test]
    fn children_are_opened_in_the_folder_held_not_through_its_path() {
        let home = TempDir::new("child");
        let dir = home.0.join("dir");
        let elsewhere = home.0.join("elsewhere");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(dir.join("x.txt"), b"real").unwrap();
        fs::write(elsewhere.join("x.txt"), b"planted").unwrap();

        let folder = open_no_follow(&dir, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap();
        fs::rename(&dir, home.0.join("moved")).unwrap();
        junction(&dir, &elsewhere);
        let mut file = open_child(&folder, OsStr::new("X.TXT"), GENERIC_READ, FILE_SHARE_READ).unwrap();
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"real");

        let top = open_no_follow(&home.0, FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap();
        let link = open_child(&top, OsStr::new("dir"), FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap();
        assert!(is_reparse(&handle_info(&link).unwrap()) && is_link(&link).unwrap());
        let err = open_child(&top, OsStr::new("missing"), FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        for name in ["", ".", "..", r"moved\x.txt", "moved/x.txt", "moved:stream", "a\0b"] {
            let err = open_child(&top, OsStr::new(name), FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name:?}: {err}");
        }
        drop(link);
        fs::remove_dir(&dir).unwrap();
    }
}
